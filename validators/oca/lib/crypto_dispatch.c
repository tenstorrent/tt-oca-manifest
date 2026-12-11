// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
/**
 * @file
 * @brief Crypto callback dispatch for manifest_hash and signature_classic.
 */

#include "oca_validator.h"

#include "algorithms.h"
#include "oca_compare.h"
#include "oca_layout.h"
#include "oca_variant.h"
#include "oca_verdict.h"
#include "parser.h"
#include "secure_boot.h"

oca_result_t oca_check_manifest_hash(const uint8_t *body,
                                     const oca_callbacks_t *cb,
                                     oca_validation_context_t *ctx)
{
    if (ctx == 0) {
        return OCA_FAIL_INVALID_ARG;
    }
    /* The callback writes into the context, so the digest the verifier is
     * later handed is the one compared here. The record is cleared, and the
     * buffer marked unwritten, before any other return: a check that refuses
     * leaves no digest, and a callback that reports success without writing
     * leaves a value no signature is over.
     *
     * A build without secure boot has no verifier to hand a digest to. It
     * computes the digest in the same buffer and records nothing about it. */
    uint8_t *const digest = ctx->manifest_digest;
#if !OCA_CFG_SECURE_BOOT_DISABLED
    ctx->manifest_digest_type = 0u;
    ctx->manifest_digest_body = 0;
#endif
    oca_digest_mark_unwritten(digest, sizeof ctx->manifest_digest);

    if (body == 0) {
        return OCA_FAIL_INVALID_ARG;
    }
    oca_result_t status;
    const oca_variant_t *v = oca_variant_for_body(body, &status);
    if (v == 0) {
        return status;
    }
    /* Refused before hashing: a digest compared against one of another
     * algorithm would report a sound manifest as corrupt. */
    const oca_hash_algorithm_t *hash =
        oca_hash_algorithm(body[OCA_OFF_MANIFEST_HASH_TYPE], &status);
    if (hash == 0) {
        return status;
    }
    const size_t size = oca_hash_digest_size(hash);
    if (size == 0u) {
        return OCA_FAIL_MANIFEST_HASH;
    }
    if (cb == 0 || cb->hash == 0) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    oca_result_t r = cb->hash(hash->type, body,
                              v->signed_region_end, digest, size);
    if (r != OCA_OK) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    /* Fixed-time compare (see oca_compare.h): both the digest match and the
     * trailing-padding check fold every byte before deciding. */
    const uint8_t *embedded = body + v->off_manifest_hash;
    if (oca_ct_diff(embedded, digest, size) != 0) {
        return OCA_FAIL_MANIFEST_HASH;
    }
    /* The rest of the 64-byte field, past the digest, must be zero. */
    if (oca_ct_any_nonzero(embedded + size, OCA_LEN_HASH_FIELD - size) != 0) {
        return OCA_FAIL_MANIFEST_HASH;
    }
#if !OCA_CFG_SECURE_BOOT_DISABLED
    ctx->manifest_digest_type = hash->type;
    ctx->manifest_digest_body = body;
#endif
    return OCA_OK;
}

#if !OCA_CFG_SECURE_BOOT_DISABLED
/**
 * @brief Verify one class's signature through the caller's verifier.
 *
 * Hands the verifier the class's signature and public key blobs as
 * oca_check_class_description() returns them, built from the values it
 * checked, with the signed region. Both classes verify over the same region,
 * [0, signed_region_end).
 *
 * The verifier is also handed the digest the manifest hash check recorded,
 * under the four conditions oca_check_signature() documents, each tested on
 * its own. The record is cleared once the verifier has returned, so a digest
 * is handed over once.
 *
 * @param[in] body  Whole variant body.
 * @param[in] v     Resolved variant descriptor; supplies the signed-region
 *                  extent.
 * @param[in] cb    Callback table. cb->verify_signature is checked here as well
 *                  as by the caller, so a path that skipped the caller's check
 *                  fails closed instead of calling through NULL — on a part
 *                  with code mapped at address zero, a jump into it.
 * @param[in,out] ctx  The context, read for the recorded digest. The record
 *                     is cleared when the digest was handed over.
 * @param[in] algo  Which class's signature to verify.
 * @retval OCA_OK                          The signature verified.
 * @retval OCA_FAIL_SIGNATURE              It did not — or the callback answered
 *                                         with a code it has no business
 *                                         returning, which is treated as a
 *                                         failure rather than silently passing
 *                                         the manifest.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   The verifier is not wired, or could
 *                                         not run.
 * @retval OCA_FAIL_SIGNATURE_DIGEST_REQUIRED  The verifier was handed no digest
 *                                         and said it needs one. From a
 *                                         verifier that was handed a digest it
 *                                         is a code it has no business
 *                                         returning.
 * @return Otherwise oca_check_class_description()'s refusal, checked here so
 *         the verifier is only ever handed an algorithm the build enables and
 *         the lengths that check held to their fields; else
 *         cb->verify_signature's verdict, normalized to the four codes above.
 */
static oca_result_t verify_signature_by_class(const uint8_t *body,
                                     const oca_variant_t *v,
                                     const oca_callbacks_t *cb,
                                     oca_validation_context_t *ctx,
                                     oca_key_algorithm_t algo)
{
    oca_class_description_t description;
    oca_result_t described =
        oca_check_class_description(body, algo, &description);
    if (described != OCA_OK) {
        return described;
    }
    if (cb == 0 || cb->verify_signature == 0) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    oca_signed_message_t message;
    message.region      = body;
    message.region_len  = v->signed_region_end;
    message.digest      = 0;
    message.digest_len  = 0u;
    message.digest_type = 0u;
    if (description.digest_size != 0u
        && ctx->manifest_digest_type == description.digest_type
        && ctx->manifest_digest_body == body
        && oca_ct_any_nonzero(ctx->manifest_digest, description.digest_size) != 0) {
        message.digest      = ctx->manifest_digest;
        message.digest_len  = description.digest_size;
        message.digest_type = description.digest_type;
    }
    oca_result_t r = cb->verify_signature(&description.signature,
                                          &description.public_key, &message);
    if (message.digest != 0) {
        ctx->manifest_digest_type = 0u;
        ctx->manifest_digest_body = 0;
    } else if (r == OCA_FAIL_SIGNATURE_DIGEST_REQUIRED) {
        return r;
    }
    if (r == OCA_OK || r == OCA_FAIL_SIGNATURE
        || r == OCA_FAIL_CALLBACK_UNAVAILABLE) {
        return r;
    }
    return OCA_FAIL_SIGNATURE;
}

/**
 * @brief Whether one class's signature is due: declared, and not skipped.
 *
 * Worked out without a branch, so no single comparison decides it. The two
 * secure-bool patterns are complements: `declared ^ FALSE` is all ones for a
 * declared class and zero otherwise, and `skipped ^ TRUE` is all ones for a
 * class that is not skipped and zero for one that is.
 *
 * @param[in] declared  Whether the manifest declares the class.
 * @param[in] skipped   Whether the device's posture skips the class.
 * @return OCA_SECURE_TRUE when the class is declared and not skipped;
 *         OCA_SECURE_FALSE when it is not declared, or is skipped. A declared
 *         class whose @p skipped word holds neither pattern gives a word that
 *         holds neither.
 */
static oca_secure_bool_t class_is_due(oca_secure_bool_t declared,
                                      oca_secure_bool_t skipped)
{
    return (oca_secure_bool_t)(OCA_SECURE_FALSE
        ^ ((declared ^ OCA_SECURE_FALSE) & (skipped ^ OCA_SECURE_TRUE)));
}
#endif /* !OCA_CFG_SECURE_BOOT_DISABLED */

oca_result_t oca_check_signature(const uint8_t *body,
                                 const oca_callbacks_t *cb,
                                 oca_validation_context_t *ctx)
{
#if OCA_CFG_SECURE_BOOT_DISABLED
    return oca_secure_boot_not_built(body, cb, ctx);
#else
    if (body == 0) {
        return OCA_FAIL_INVALID_ARG;
    }
    oca_result_t status;
    const oca_variant_t *v = oca_variant_for_body(body, &status);
    if (v == 0) {
        return status;
    }
    /* Time-of-use confirmation of the secure-boot determination — the same
     * prologue the revocation and anti-rollback checks run. Only the intact
     * FALSE pattern skips verification. */
    oca_secure_bool_t engaged;
    oca_result_t confirmed = oca_secure_boot_confirm(body, cb, ctx, &engaged);
    if (confirmed != OCA_OK) {
        return confirmed;
    }
    if (engaged == OCA_SECURE_FALSE) {
        /* Nothing to verify. secure_boot_authenticated stays unset, which is
         * the distinction the encryption gate depends on. */
        return OCA_OK;
    }
    if (cb == 0 || cb->verify_signature == 0) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }

    /* The recorded class enforcement is confirmed at time of use — one
     * glitched context word must not downgrade a hybrid manifest to
     * single-class verification. */
    oca_result_t classes = oca_secure_boot_confirm_classes(body, ctx);
    if (classes != OCA_OK) {
        return classes;
    }

    /* The device's posture comes before any signature: a context the posture
     * check did not vouch for is refused, so a hand-composed sequence cannot
     * verify a manifest that relies on a disabled algorithm or lacks a cohort
     * the device demands. */
    if (ctx->secure_boot_posture_met != OCA_SECURE_TRUE) {
        return OCA_FAIL_SIGNATURE_COHORT_REQUIRED;
    }

    /* Which declared classes the device's posture skips. Each decision is held
     * in two copies, from two reads of the device: the record the posture
     * check wrote in the context, and these two words, which the confirm
     * derives from a second read. A signature goes unverified only when both
     * copies say so, at its class block and again in the final verdict, which
     * also holds them to the group code bytes of the register read here. The
     * words start as "not skipped" and the register with no group code, so a
     * fault that jumps the confirm leaves every declared class due. */
    oca_secure_bool_t skip_confirmed_classic = OCA_SECURE_FALSE;
    oca_secure_bool_t skip_confirmed_pqc     = OCA_SECURE_FALSE;
    uint8_t device_revoke[OCA_LEN_SIGNATURE_CLASS_REVOKE] = { 0u };
    oca_result_t skips = oca_secure_boot_confirm_skips(
        cb, ctx, &skip_confirmed_classic, &skip_confirmed_pqc, device_revoke);
    if (skips != OCA_OK) {
        return skips;
    }

    /* The skip record is read through this pointer wherever it is used, so
     * each use reads the context again, and the compiler cannot treat the
     * record and the confirmed word as one value. */
    const volatile oca_validation_context_t *record = ctx;

    /* Derived again here, independently of the confirm, for the final verdict
     * fold below. Volatile so the fold works on the stored words: the compiler
     * cannot turn its arithmetic back into a branch on the manifest's bits. */
    uint8_t control = body[OCA_OFF_SECURE_BOOT_CONTROL];
    volatile oca_secure_bool_t bit_classic =
        ((control & OCA_SECURE_BOOT_CLASSIC_BIT) != 0u)
        ? OCA_SECURE_TRUE : OCA_SECURE_FALSE;
    volatile oca_secure_bool_t bit_pqc =
        ((control & OCA_SECURE_BOOT_PQC_BIT) != 0u)
        ? OCA_SECURE_TRUE : OCA_SECURE_FALSE;

    /* Per-class verdict words, folded into the final result below. Each class
     * block must SET its word, to "verified" or to "not due", so the zero
     * initializer, which is neither verdict pattern, marks a block that was
     * glitched past rather than executed. Volatile so the fold is genuinely
     * computed at runtime instead of proven constant and optimized into a
     * plain store of TRUE. */
    volatile uint32_t verdict_classic = 0u;
    volatile uint32_t verdict_pqc     = 0u;

    /* --- CLASSICAL signature verification (when secure_boot_classic) ---
     * Gated on the classical key's own authorization flag: a key nothing
     * vouched for is never exercised, and the key of a skipped signature must
     * be vouched for too. The block is left out only on an exact
     * OCA_SECURE_FALSE, so a corrupted enforcement word runs it. Within it,
     * the signature goes unverified only on an exact OCA_SECURE_TRUE in both
     * the skip record and the confirmed word.
     *
     * "Verified" is worked out from the verifier's result, which is read again
     * for it after the refusal, so a refusal whose return is skipped leaves a
     * word that is not the verified pattern. */
    if (ctx->secure_boot_enforce_classic != OCA_SECURE_FALSE) {
        if (ctx->secure_boot_key_authorized_classic != OCA_SECURE_TRUE) {
            return OCA_FAIL_ROOT_KEY_UNAUTHORIZED;
        }
        if (record->secure_boot_skip_classic == OCA_SECURE_TRUE
            && skip_confirmed_classic == OCA_SECURE_TRUE) {
            verdict_classic = OCA_VERDICT_NOT_DUE;   /* its group is disabled */
        } else {
            volatile oca_result_t verification =
                verify_signature_by_class(body, v, cb, ctx, OCA_KEY_ALGO_CLASSIC);
            if (verification != OCA_OK) {
                return verification;
            }
            verdict_classic = oca_verdict_from_result(verification);
        }
    } else {
        verdict_classic = OCA_VERDICT_NOT_DUE;       /* not declared */
    }

    /* --- PQC signature verification (when secure_boot_pqc) ---
     * Same gates, on the PQC flags: a classical vouching never unlocks a PQC
     * verify. A variant with no PQC crypto region fails closed — the
     * structural invariant already rejects that manifest outright. */
    if (ctx->secure_boot_enforce_pqc != OCA_SECURE_FALSE) {
        if (ctx->manifest_is_pqc != OCA_SECURE_TRUE) {
            return OCA_FAIL_SIGNATURE_CLASS_CONTROL;
        }
        if (ctx->secure_boot_key_authorized_pqc != OCA_SECURE_TRUE) {
            return OCA_FAIL_ROOT_KEY_UNAUTHORIZED;
        }
        if (record->secure_boot_skip_pqc == OCA_SECURE_TRUE
            && skip_confirmed_pqc == OCA_SECURE_TRUE) {
            verdict_pqc = OCA_VERDICT_NOT_DUE;       /* its group is disabled */
        } else {
            volatile oca_result_t verification =
                verify_signature_by_class(body, v, cb, ctx, OCA_KEY_ALGO_PQC);
            if (verification != OCA_OK) {
                return verification;
            }
            verdict_pqc = oca_verdict_from_result(verification);
        }
    } else {
        verdict_pqc = OCA_VERDICT_NOT_DUE;           /* not declared */
    }

    /* A class is due when the manifest declares it and the device does not
     * skip it. */
    const oca_secure_bool_t due_classic =
        class_is_due(bit_classic, skip_confirmed_classic);
    const oca_secure_bool_t due_pqc = class_is_due(bit_pqc, skip_confirmed_pqc);

    /* Branchless final verdict: reaching this line is not success — the VALUE
     * is. mismatch is zero only when each class's verdict word is the one its
     * due word calls for, at least one class is due, and the evidence for each
     * skip agrees: the record as the context holds it now, the confirmed word
     * and the device's group code. A glitch past any block above arrives here
     * with a word the XOR turns into neither secure-bool pattern, and every
     * consumer of the flag compares == OCA_SECURE_TRUE. Hybrid stays a
     * logical AND over the classes that are due; the encryption gate reads
     * this flag. */
    uint32_t mismatch = (verdict_classic ^ oca_verdict_expected(due_classic))
                      | (verdict_pqc ^ oca_verdict_expected(due_pqc))
                      | ((due_classic ^ OCA_SECURE_TRUE)
                         & (due_pqc ^ OCA_SECURE_TRUE));
    mismatch |= oca_skip_evidence_mismatch(
        bit_classic, record->secure_boot_skip_classic, skip_confirmed_classic,
        device_revoke[OCA_CLASS_REVOKE_OFF_CLASSIC_GROUP_CODE],
        OCA_CLASS_REVOKE_CLASSIC_GROUP_CODE);
    mismatch |= oca_skip_evidence_mismatch(
        bit_pqc, record->secure_boot_skip_pqc, skip_confirmed_pqc,
        device_revoke[OCA_CLASS_REVOKE_OFF_PQC_GROUP_CODE],
        OCA_CLASS_REVOKE_PQC_GROUP_CODE);
    ctx->secure_boot_authenticated =
        (oca_secure_bool_t)(OCA_SECURE_TRUE ^ mismatch);

    /* Coherence check on the value just computed: a fold that did not come
     * out TRUE is a fault, and failing on it here costs an attacker a second,
     * independent glitch on top of whichever one poisoned it. */
    if (ctx->secure_boot_authenticated != OCA_SECURE_TRUE) {
        return OCA_FAIL_SIGNATURE;
    }
    return OCA_OK;
#endif /* !OCA_CFG_SECURE_BOOT_DISABLED */
}
