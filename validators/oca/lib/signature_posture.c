// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
/**
 * @file
 * @brief The device's signature posture, applied at boot: algorithm-class
 * revocation, group disable and cohort enforcement.
 *
 * Earlier verified manifests OR their signature_class_revoke and
 * signature_cohort_enforce into device state; this is where that state takes
 * effect. The posture fields of the manifest being validated play no part —
 * they govern later boots, once oca_commit_security_state() has folded them in.
 *
 * The posture check records each signature it skips because the device has
 * disabled its group. The confirm of that record and the check of the evidence
 * for a skip, which the signature check runs, are here too, beside the check
 * that writes the record.
 */

#include "oca_validator.h"

#include "algorithms.h"
#include "oca_layout.h"
#include "oca_layout_pqc.h"
#include "oca_verdict.h"
#include "secure_boot.h"

#if !OCA_CFG_SECURE_BOOT_DISABLED
/**
 * @brief The signature_class_revoke bit of a classical signature_type.
 *
 * Both RSA-3072 schemes share one class, as do both RSA-4096 schemes; every
 * integrator-defined type shares the integrator class.
 *
 * @param[in] type  The manifest's signature_type_classic value.
 * @return The bit, or -1 for a type the format does not define.
 */
static int classical_revoke_bit(oca_primitive_type_t type)
{
    switch (type) {
        case 0x01u: case 0x02u: return 0;   /* RSA-3072 */
        case 0x03u: case 0x04u: return 1;   /* RSA-4096 */
        case 0x05u:             return 2;   /* NIST P-256 ECDSA */
        case 0x06u:             return 3;   /* NIST P-384 ECDSA */
        case 0x07u:             return 4;   /* NIST P-521 ECDSA */
        case 0x0Au:             return 5;   /* Ed25519 */
        case 0x0Bu:             return 6;   /* Ed448 */
        default:                return oca_integrator_byte(type) ? 7 : -1;
    }
}

/**
 * @brief The signature_class_revoke bit of a PQC signature_type.
 *
 * The SHA2 and SHAKE parameter sets of each SLH-DSA strength share one class,
 * as do both FN-DSA sizes; every integrator-defined type shares the integrator
 * class.
 *
 * @param[in] type  The manifest's signature_type_pqc value.
 * @return The bit, or -1 for a type the format does not define.
 */
static int pqc_revoke_bit(oca_primitive_type_t type)
{
    switch (type) {
        case 0x31u:             return 24;  /* ML-DSA-44 */
        case 0x32u:             return 25;  /* ML-DSA-65 */
        case 0x33u:             return 26;  /* ML-DSA-87 */
        case 0x41u: case 0x42u: return 27;  /* FN-DSA, reserved */
        case 0x51u: case 0x54u: return 28;  /* SLH-DSA-128 */
        case 0x52u: case 0x55u: return 29;  /* SLH-DSA-192 */
        case 0x53u: case 0x56u: return 30;  /* SLH-DSA-256 */
        default:                return oca_integrator_byte(type) ? 31 : -1;
    }
}

/**
 * @brief Read the device's signature class revocation and say which groups it
 *        wholly disables.
 *
 * A whole group is disabled only by its exact group code. A partly set code
 * byte, which accumulates by OR, disables nothing.
 *
 * The buffer is filled with ones before the read. A reader that reports
 * success without writing then leaves every class disabled and no group code
 * intact, so every enforced class is refused and none is skipped.
 *
 * @param[in]  cb             Callback table. cb->get_signature_class_revoke is
 *                            checked here, where it is called.
 * @param[out] revoke         Receives the device's register.
 * @param[out] out_classical  OCA_SECURE_TRUE when the register holds the intact
 *                            classical group code, OCA_SECURE_FALSE otherwise
 *                            and on a refusal.
 * @param[out] out_pqc        The same, for the PQC group code.
 * @retval OCA_OK                         The register was read.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE  The reader is missing, or failed.
 */
static oca_result_t read_class_revoke(
    const oca_callbacks_t *cb,
    uint8_t revoke[OCA_LEN_SIGNATURE_CLASS_REVOKE],
    oca_secure_bool_t *out_classical,
    oca_secure_bool_t *out_pqc)
{
    *out_classical = OCA_SECURE_FALSE;
    *out_pqc       = OCA_SECURE_FALSE;
    for (unsigned i = 0u; i < OCA_LEN_SIGNATURE_CLASS_REVOKE; ++i) {
        revoke[i] = 0xFFu;
    }
    if (cb == 0 || cb->get_signature_class_revoke == 0
        || cb->get_signature_class_revoke(revoke) != OCA_OK) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    *out_classical =
        (revoke[OCA_CLASS_REVOKE_OFF_CLASSIC_GROUP_CODE] == OCA_CLASS_REVOKE_CLASSIC_GROUP_CODE)
        ? OCA_SECURE_TRUE : OCA_SECURE_FALSE;
    *out_pqc =
        (revoke[OCA_CLASS_REVOKE_OFF_PQC_GROUP_CODE] == OCA_CLASS_REVOKE_PQC_GROUP_CODE)
        ? OCA_SECURE_TRUE : OCA_SECURE_FALSE;
    return OCA_OK;
}

/**
 * @brief Decide what the device's class revocation does to one enforced class.
 *
 * A class whose whole group is disabled by the group's intact code is skipped:
 * its signature is not verified, and it is not a reason to refuse. Otherwise a
 * class disabled by its own bit is refused. The group code is tested first, so
 * it decides when both are set.
 *
 * A type that maps to no class is refused whether or not its group is
 * disabled: the posture can neither vouch for nor skip an algorithm it cannot
 * name.
 *
 * @param[in]  bit             The class's signature_class_revoke bit, or -1.
 * @param[in]  group_disabled  OCA_SECURE_TRUE when the class's whole group is
 *                             disabled by its intact group code.
 * @param[in]  revoke          The device's signature_class_revoke state.
 * @param[out] out_skipped     OCA_SECURE_TRUE when the class is skipped,
 *                             OCA_SECURE_FALSE otherwise and on a refusal.
 * @retval OCA_OK                               The algorithm is usable, or its
 *                                              class is skipped.
 * @retval OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED Its class is disabled and its
 *                                              group is not.
 * @retval OCA_FAIL_ALGORITHM_RESERVED          The type names no class, which
 *                                              only a reserved value does.
 */
static oca_result_t check_class_algorithm(
    int bit,
    oca_secure_bool_t group_disabled,
    const uint8_t revoke[OCA_LEN_SIGNATURE_CLASS_REVOKE],
    oca_secure_bool_t *out_skipped)
{
    *out_skipped = OCA_SECURE_FALSE;
    if (bit < 0) {
        return OCA_FAIL_ALGORITHM_RESERVED;
    }
    /* TRUE is what leaves a signature unverified, so only the exact pattern
     * skips. A corrupted word reaches the refusal below. */
    if (group_disabled == OCA_SECURE_TRUE) {
        *out_skipped = OCA_SECURE_TRUE;
        return OCA_OK;
    }
    oca_secure_bool_t class_disabled =
        (((revoke[bit / 8] >> (bit % 8)) & 1u) != 0u)
        ? OCA_SECURE_TRUE : OCA_SECURE_FALSE;
    /* FALSE is what lets the algorithm be used, so FALSE is the pattern both
     * words must match; anything else, a corrupted word included, refuses. */
    if (group_disabled == OCA_SECURE_FALSE && class_disabled == OCA_SECURE_FALSE) {
        return OCA_OK;
    }
    return OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED;
}

/**
 * @brief Refuse a cohort the device demands of the ROOT key's signatures that
 *        the manifest does not enforce.
 *
 * A demand is met when the manifest enforces the cohort, and withdrawn when the
 * cohort's whole group is disabled: no algorithm remains that could meet it.
 *
 * @param[in] demanded        OCA_SECURE_TRUE when the device demands the
 *                            cohort.
 * @param[in] enforced        The context's enforcement record for the cohort's
 *                            class.
 * @param[in] group_disabled  OCA_SECURE_TRUE when the cohort's whole group is
 *                            disabled by its intact group code.
 * @retval OCA_OK                             Not demanded, met, or withdrawn.
 * @retval OCA_FAIL_SIGNATURE_COHORT_REQUIRED Demanded and not enforced.
 */
static oca_result_t check_cohort(oca_secure_bool_t demanded,
                                 oca_secure_bool_t enforced,
                                 oca_secure_bool_t group_disabled)
{
    /* Each way to pass is tested against the pattern that selects it, so a
     * corrupted word takes none of them. */
    if (demanded == OCA_SECURE_FALSE
        || enforced == OCA_SECURE_TRUE
        || group_disabled == OCA_SECURE_TRUE) {
        return OCA_OK;
    }
    return OCA_FAIL_SIGNATURE_COHORT_REQUIRED;
}

/**
 * @brief What the device's posture refuses of one signature class, worked out
 *        with no branch.
 *
 * Zero only when all of these hold:
 *   - @p enforced holds one of the two patterns;
 *   - a class the manifest declares names an algorithm class, and that class
 *     is not disabled by its own bit while its group is in use;
 *   - a cohort the device demands is declared, or its group is disabled.
 *
 * @param[in] enforced  The context's record that the manifest declares the
 *                      class.
 * @param[in] bit       The class's signature_class_revoke bit, or -1.
 * @param[in] revoke    The device's signature_class_revoke state.
 * @param[in] in_use    All ones while the class's group is in use, and zero
 *                      when the device has disabled it.
 * @param[in] demanded  Not zero when the device demands the class's cohort of
 *                      the ROOT key's signatures.
 * @return Zero when the posture refuses nothing of the class. Any other value
 *         when it refuses.
 */
static uint32_t class_refused(oca_secure_bool_t enforced, int bit,
                              const volatile uint8_t *revoke,
                              uint32_t in_use, uint8_t demanded)
{
    /* All ones when the manifest declares the class, and zero when it does
     * not. */
    const uint32_t declared = enforced ^ OCA_SECURE_FALSE;
    /* -1 has every bit set. Its top bit marks a type that names no class, and
     * the rest still selects a bit inside the register. */
    const uint32_t at = (uint32_t)bit;
    const uint32_t no_class = (uint32_t)0u - (at >> 31);
    const uint32_t own_bit = (uint32_t)0u
        - (((uint32_t)revoke[(at / 8u) % OCA_LEN_SIGNATURE_CLASS_REVOKE] >> (at % 8u)) & 1u);

    /* Rotating a word by one bit leaves it unchanged only when its bits are
     * all alike, so this is zero only when `enforced` holds a pattern. */
    uint32_t refused = declared ^ ((declared << 1) | (declared >> 31));
    refused |= declared & no_class;
    refused |= declared & in_use & own_bit;
    refused |= oca_mask_if_nonzero(demanded) & ~declared & in_use;
    return refused;
}

/**
 * @brief What the device's posture refuses of the manifest, worked out a
 *        second time and with no branch.
 *
 * oca_check_signature_posture() makes each of its decisions on a branch: a
 * group is disabled or not, a class is disabled or not, a class is left to
 * verify or not, a cohort is met or not. A fault that skips one such branch
 * changes the decision, and the result of that decision is all the check then
 * records. This works the same decisions out again from the values
 * themselves, and takes nothing from the check. It reads each value again
 * through a volatile pointer, so it does not rest on what the check loaded
 * either.
 *
 * A signature type is still mapped to its class on branches, here as in the
 * check. The two mappings run apart, each on its own read of the type.
 *
 * The skip record is not held here. oca_check_signature() confirms it against
 * a second read of the device before it leaves a signature unverified.
 *
 * @param[in] body    Manifest body.
 * @param[in] ctx     The validation context, with its class record confirmed.
 * @param[in] revoke  The device's signature_class_revoke state.
 * @param[in] cohort  The device's signature_cohort_enforce state.
 * @return Zero when the posture refuses nothing. Any other value when it
 *         refuses.
 */
static uint32_t posture_refused(const volatile uint8_t *body,
                                const volatile oca_validation_context_t *ctx,
                                const volatile uint8_t *revoke,
                                const volatile uint8_t *cohort)
{
    const oca_secure_bool_t enforce_classic = ctx->secure_boot_enforce_classic;
    const oca_secure_bool_t enforce_pqc     = ctx->secure_boot_enforce_pqc;
    const uint8_t root = (uint8_t)(cohort[0] & OCA_COHORT_ROOT_NIBBLE_MASK);

    /* A whole group is disabled only by its exact code, so any difference
     * from the code leaves the group in use. */
    const uint32_t classic_in_use = oca_mask_if_nonzero(
        (uint32_t)(revoke[OCA_CLASS_REVOKE_OFF_CLASSIC_GROUP_CODE]
                   ^ OCA_CLASS_REVOKE_CLASSIC_GROUP_CODE));
    const uint32_t pqc_in_use = oca_mask_if_nonzero(
        (uint32_t)(revoke[OCA_CLASS_REVOKE_OFF_PQC_GROUP_CODE]
                   ^ OCA_CLASS_REVOKE_PQC_GROUP_CODE));

    /* Only a body with PQC fields has a PQC signature type to read. Without
     * one the class has no bit, and is refused if the manifest declares it. */
    int pqc_bit = -1;
    if (ctx->manifest_is_pqc == OCA_SECURE_TRUE) {
        pqc_bit = pqc_revoke_bit(body[OCA_PQC_OFF_SIGNATURE_TYPE]);
    }

    uint32_t refused = class_refused(
        enforce_classic, classical_revoke_bit(body[OCA_OFF_SIGNATURE_TYPE]), revoke,
        classic_in_use, (uint8_t)(root & OCA_COHORT_CLASSICAL_BIT));
    refused |= class_refused(enforce_pqc, pqc_bit, revoke, pqc_in_use,
                             (uint8_t)(root & OCA_COHORT_PQC_BIT));

    /* One declared class must be left whose group is in use: the signature of
     * any other class is not verified. Each term is all ones for such a
     * class, and zero for any other. */
    refused |= ~(((enforce_classic ^ OCA_SECURE_FALSE) & classic_in_use)
                 | ((enforce_pqc ^ OCA_SECURE_FALSE) & pqc_in_use));
    return refused;
}
#endif /* !OCA_CFG_SECURE_BOOT_DISABLED */

oca_result_t oca_check_signature_posture(const uint8_t *body,
                                         const oca_callbacks_t *cb,
                                         oca_validation_context_t *ctx)
{
    /* Decided afresh by every call, and withdrawn before anything can refuse:
     * a vouching or a skip record an earlier check left in the context must
     * not outlive a refusal here. */
    if (ctx != 0) {
        ctx->secure_boot_posture_met  = OCA_SECURE_FALSE;
        ctx->secure_boot_skip_classic = OCA_SECURE_FALSE;
        ctx->secure_boot_skip_pqc     = OCA_SECURE_FALSE;
    }
#if OCA_CFG_SECURE_BOOT_DISABLED
    return oca_secure_boot_not_built(body, cb, ctx);
#else
    oca_secure_bool_t engaged;
    oca_result_t confirmed = oca_secure_boot_confirm(body, cb, ctx, &engaged);
    if (confirmed != OCA_OK) {
        return confirmed;
    }
    if (engaged == OCA_SECURE_FALSE) {
        return OCA_OK;
    }
    if (cb == 0 || cb->get_signature_class_revoke == 0
        || cb->get_signature_cohort_enforce == 0) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    oca_result_t classes = oca_secure_boot_confirm_classes(body, ctx);
    if (classes != OCA_OK) {
        return classes;
    }

    /* Each of the two group words is consumed three ways: FALSE lets an
     * algorithm be used, TRUE skips a signature, and TRUE withdraws a cohort
     * demand. Each consumer matches only the pattern that permits, so a
     * corrupted word permits none of them. */
    uint8_t revoke[OCA_LEN_SIGNATURE_CLASS_REVOKE];
    oca_secure_bool_t classical_disabled;
    oca_secure_bool_t pqc_disabled;
    if (read_class_revoke(cb, revoke, &classical_disabled, &pqc_disabled) != OCA_OK) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    /* Pre-filled with every cohort demanded, so a reader that reports success
     * without writing fails closed. Checked again where it is called: the
     * first reader can change the table. */
    uint8_t cohort[OCA_LEN_SIGNATURE_COHORT_ENFORCE];
    for (unsigned i = 0u; i < OCA_LEN_SIGNATURE_COHORT_ENFORCE; ++i) {
        cohort[i] = 0xFFu;
    }
    if (cb->get_signature_cohort_enforce == 0
        || cb->get_signature_cohort_enforce(cohort) != OCA_OK) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }

    /* The result of every check below is OR-ed into this word before the
     * check's refusal, and the vouching at the end is worked out from it. A
     * refusal whose return is skipped then leaves a vouching that is not
     * OCA_SECURE_TRUE. */
    volatile uint32_t refusals = OCA_OK;

    /* Algorithm revocation, for each class the manifest declares. A class's
     * check is left out only on an exact OCA_SECURE_FALSE, so a corrupted
     * enforcement word runs the check. */
    oca_secure_bool_t skip_classic = OCA_SECURE_FALSE;
    oca_secure_bool_t skip_pqc     = OCA_SECURE_FALSE;
    if (ctx->secure_boot_enforce_classic != OCA_SECURE_FALSE) {
        oca_result_t r = check_class_algorithm(
            classical_revoke_bit(body[OCA_OFF_SIGNATURE_TYPE]),
            classical_disabled, revoke, &skip_classic);
        refusals |= (uint32_t)r;
        if (r != OCA_OK) {
            return r;
        }
    }
    if (ctx->secure_boot_enforce_pqc != OCA_SECURE_FALSE) {
        /* Reads the confirmed variant record, so no PQC offset is read from a
         * body without PQC fields. */
        if (ctx->manifest_is_pqc != OCA_SECURE_TRUE) {
            return OCA_FAIL_SIGNATURE_CLASS_CONTROL;
        }
        oca_result_t r = check_class_algorithm(
            pqc_revoke_bit(body[OCA_PQC_OFF_SIGNATURE_TYPE]), pqc_disabled, revoke,
            &skip_pqc);
        refusals |= (uint32_t)r;
        if (r != OCA_OK) {
            return r;
        }
    }

    /* A skipped signature is not verified, so one declared class must be left
     * that is. A class counts only on both exact patterns: enforced, and not
     * skipped. */
    oca_secure_bool_t left_to_verify = OCA_SECURE_FALSE;
    if (ctx->secure_boot_enforce_classic == OCA_SECURE_TRUE
        && skip_classic == OCA_SECURE_FALSE) {
        left_to_verify = OCA_SECURE_TRUE;
    }
    if (ctx->secure_boot_enforce_pqc == OCA_SECURE_TRUE
        && skip_pqc == OCA_SECURE_FALSE) {
        left_to_verify = OCA_SECURE_TRUE;
    }
    refusals |= left_to_verify ^ OCA_SECURE_TRUE;
    if (left_to_verify != OCA_SECURE_TRUE) {
        return OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE;
    }

    /* Cohort enforcement, for the ROOT key's signatures: the only entity this
     * library verifies. */
    const uint8_t root = (uint8_t)(cohort[0] & OCA_COHORT_ROOT_NIBBLE_MASK);
    oca_result_t met = check_cohort(
        ((root & OCA_COHORT_CLASSICAL_BIT) != 0u) ? OCA_SECURE_TRUE : OCA_SECURE_FALSE,
        ctx->secure_boot_enforce_classic, classical_disabled);
    refusals |= (uint32_t)met;
    if (met != OCA_OK) {
        return met;
    }
    met = check_cohort(
        ((root & OCA_COHORT_PQC_BIT) != 0u) ? OCA_SECURE_TRUE : OCA_SECURE_FALSE,
        ctx->secure_boot_enforce_pqc, pqc_disabled);
    refusals |= (uint32_t)met;
    if (met != OCA_OK) {
        return met;
    }

    /* Each decision above is made on a branch, and `refusals` holds only the
     * result that branch gave. The decisions are worked out a second time
     * here, with no branch, so the vouching does not rest on any one of
     * them. */
    refusals |= posture_refused(body, ctx, revoke, cohort);

    /* The vouching is written last, so it never stands over a skip record
     * that is not yet written. */
    ctx->secure_boot_skip_classic = skip_classic;
    ctx->secure_boot_skip_pqc     = skip_pqc;
    ctx->secure_boot_posture_met  = oca_vouching_from_results(refusals);
    return OCA_OK;
#endif /* !OCA_CFG_SECURE_BOOT_DISABLED */
}

#if !OCA_CFG_SECURE_BOOT_DISABLED
oca_result_t oca_secure_boot_confirm_skips(
    const oca_callbacks_t *cb,
    const oca_validation_context_t *ctx,
    oca_secure_bool_t *out_skip_classic,
    oca_secure_bool_t *out_skip_pqc,
    uint8_t out_revoke[OCA_LEN_SIGNATURE_CLASS_REVOKE])
{
    *out_skip_classic = OCA_SECURE_FALSE;
    *out_skip_pqc     = OCA_SECURE_FALSE;
    for (unsigned i = 0u; i < OCA_LEN_SIGNATURE_CLASS_REVOKE; ++i) {
        out_revoke[i] = 0xFFu;
    }
    if (ctx == 0) {
        return OCA_FAIL_SECURE_BOOT_STATE_CHANGED;
    }

    /* With nothing recorded as skipped, every declared class is verified.
     * That is the defensive path and needs no confirming. Only the exact
     * FALSE pattern in both words takes it. */
    if (ctx->secure_boot_skip_classic == OCA_SECURE_FALSE
        && ctx->secure_boot_skip_pqc == OCA_SECURE_FALSE) {
        return OCA_OK;
    }

    oca_secure_bool_t classical_disabled;
    oca_secure_bool_t pqc_disabled;
    if (read_class_revoke(cb, out_revoke, &classical_disabled, &pqc_disabled) != OCA_OK) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }

    /* What the posture check would record from this read: a class is skipped
     * when the manifest enforces it and the device disables its group. */
    const oca_secure_bool_t live_classic =
        (ctx->secure_boot_enforce_classic == OCA_SECURE_TRUE
         && classical_disabled == OCA_SECURE_TRUE)
        ? OCA_SECURE_TRUE : OCA_SECURE_FALSE;
    const oca_secure_bool_t live_pqc =
        (ctx->secure_boot_enforce_pqc == OCA_SECURE_TRUE
         && pqc_disabled == OCA_SECURE_TRUE)
        ? OCA_SECURE_TRUE : OCA_SECURE_FALSE;
    if (ctx->secure_boot_skip_classic != live_classic
        || ctx->secure_boot_skip_pqc != live_pqc) {
        return OCA_FAIL_SECURE_BOOT_STATE_CHANGED;
    }

    *out_skip_classic = live_classic;
    *out_skip_pqc     = live_pqc;
    return OCA_OK;
}

uint32_t oca_skip_evidence_mismatch(oca_secure_bool_t declared,
                                    oca_secure_bool_t recorded,
                                    oca_secure_bool_t confirmed,
                                    uint8_t device_code,
                                    uint8_t group_code)
{
    /* The two patterns are complements, so this is all ones when the confirm
     * says skipped and zero when it says not skipped. */
    const uint32_t skipped = confirmed ^ OCA_SECURE_FALSE;

    /* Rotating a word by one bit leaves it unchanged only when its bits are
     * all alike, so this is zero only when `confirmed` holds a pattern. */
    uint32_t mismatch = skipped ^ ((skipped << 1) | (skipped >> 31));
    mismatch |= recorded ^ confirmed;
    /* The last two hold a skipped class only, which the mask selects. */
    mismatch |= skipped & (declared ^ OCA_SECURE_TRUE);
    mismatch |= skipped & (uint32_t)(device_code ^ group_code);
    return mismatch;
}
#endif /* !OCA_CFG_SECURE_BOOT_DISABLED */
