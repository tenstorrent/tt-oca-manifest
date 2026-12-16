// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
/**
 * @file
 * @brief Top-level entry point, public oca_check_* wrappers, and the
 * canonical-order composition.
 *
 * Per-check logic lives in the per-field translation units (parser.c,
 * selector.c, identity.c, lifecycle.c, version_range.c, demotion.c,
 * crypto_dispatch.c). This file does the wiring.
 */

#include "oca_validator.h"

#include "algorithms.h"
#include "identity.h"
#include "lifecycle.h"
#include "oca_layout.h"
#include "oca_variant.h"
#include "oca_verdict.h"
#include "parser.h"
#include "selector.h"
#include "version_range.h"

/** The guard every file compiled against this build's header refers to; see
 *  oca_config_check.h. */
const char OCA_BUILD_GUARD = 0;

/** Stops the build if the minor or patch version exceeds 255, the most its 8
 *  bits of OCA_VALIDATOR_VERSION can hold. */
typedef char oca_validator_version_fits[
    (OCA_VALIDATOR_VERSION_MINOR <= 0xffu && OCA_VALIDATOR_VERSION_PATCH <= 0xffu) ? 1 : -1];

uint32_t oca_validator_version(void)
{
    return OCA_VALIDATOR_VERSION;
}

/** The portfolio digest the generated header states. */
static const uint8_t PORTFOLIO_DIGEST[] = { OCA_CFG_PORTFOLIO_DIGEST };

/** Stops the build when the header states other than a whole digest, which an
 *  initializer short of it would otherwise pad with zeros. */
typedef char oca_portfolio_digest_is_whole[
    (sizeof PORTFOLIO_DIGEST == OCA_PORTFOLIO_DIGEST_SIZE) ? 1 : -1];

const uint8_t *oca_build_portfolio_digest(void)
{
    return PORTFOLIO_DIGEST;
}

uint32_t oca_build_portfolio_id(void)
{
    return ((uint32_t)PORTFOLIO_DIGEST[0] << 24) | ((uint32_t)PORTFOLIO_DIGEST[1] << 16)
           | ((uint32_t)PORTFOLIO_DIGEST[2] << 8) | (uint32_t)PORTFOLIO_DIGEST[3];
}

const char *oca_result_str(oca_result_t r)
{
    switch (r) {
        case OCA_OK:                            return "OK";
        case OCA_FAIL_TRUNCATED:                return "TRUNCATED";
        case OCA_FAIL_MAGIC:                    return "MAGIC";
        case OCA_FAIL_TRAILER:                  return "TRAILER";
        case OCA_FAIL_FORMAT_VERSION_MISMATCH:  return "FORMAT_VERSION_MISMATCH";
        case OCA_FAIL_RESERVED_BITS:            return "RESERVED_BITS";
        case OCA_FAIL_SECURE_BOOT_INVARIANT:    return "SECURE_BOOT_INVARIANT";
        case OCA_FAIL_CHIPLET_ID:               return "CHIPLET_ID";
        case OCA_FAIL_PACKAGE_ID:               return "PACKAGE_ID";
        case OCA_FAIL_SYSTEM_ID:                return "SYSTEM_ID";
        case OCA_FAIL_LIFECYCLE:                return "LIFECYCLE";
        case OCA_FAIL_VERSION_RANGE:            return "VERSION_RANGE";
        case OCA_FAIL_DEMOTION_CONTROL:         return "DEMOTION_CONTROL";
        case OCA_FAIL_MANIFEST_HASH:            return "MANIFEST_HASH";
        case OCA_FAIL_SIGNATURE:                return "SIGNATURE";
        case OCA_FAIL_CALLBACK_UNAVAILABLE:     return "CALLBACK_UNAVAILABLE";
        case OCA_FAIL_INVALID_ARG:              return "INVALID_ARG";
        case OCA_FAIL_UNSUPPORTED_VARIANT:      return "UNSUPPORTED_VARIANT";
        case OCA_FAIL_PAYLOAD_HASH:             return "PAYLOAD_HASH";
        case OCA_FAIL_DECRYPT:                  return "DECRYPT";
        case OCA_FAIL_PAYLOAD_HASH_CHAIN:       return "PAYLOAD_HASH_CHAIN";
        case OCA_FAIL_PAYLOAD_TOC:              return "PAYLOAD_TOC";
        case OCA_FAIL_PAYLOAD_ENTRY_HASH:       return "PAYLOAD_ENTRY_HASH";
        case OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES:  return "PAYLOAD_TOO_MANY_IMAGES";
        case OCA_FAIL_PAYLOAD_LOCATION:         return "PAYLOAD_LOCATION";
        case OCA_FAIL_MANIFEST_LENGTH:          return "MANIFEST_LENGTH";
        case OCA_FAIL_ROOT_KEY_REVOKED:         return "ROOT_KEY_REVOKED";
        case OCA_FAIL_SECURITY_VERSION:         return "SECURITY_VERSION";
        case OCA_FAIL_SECURITY_STATE_UPDATE:    return "SECURITY_STATE_UPDATE";
        case OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT:
                                                return "ENCRYPTION_REQUIRES_SECURE_BOOT";
        case OCA_FAIL_NO_PROVISIONED_SECRET:    return "NO_PROVISIONED_SECRET";
        case OCA_FAIL_SECURE_BOOT_UNDETERMINED: return "SECURE_BOOT_UNDETERMINED";
        case OCA_FAIL_SECURE_BOOT_STATE_CHANGED:
                                                return "SECURE_BOOT_STATE_CHANGED";
        case OCA_FAIL_GROUP_CODE:               return "GROUP_CODE";
        case OCA_FAIL_CRYPTO_FIELD_SIZE:        return "CRYPTO_FIELD_SIZE";
        case OCA_FAIL_ROOT_KEY_UNAUTHORIZED:    return "ROOT_KEY_UNAUTHORIZED";
        case OCA_FAIL_SIGNATURE_CLASS_CONTROL:  return "SIGNATURE_CLASS_CONTROL";
        case OCA_FAIL_SIGNATURE_COHORT_REQUIRED: return "SIGNATURE_COHORT_REQUIRED";
        case OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED:
                                                return "SIGNATURE_ALGORITHM_REVOKED";
        case OCA_FAIL_ALGORITHM_NOT_ENABLED:    return "ALGORITHM_NOT_ENABLED";
        case OCA_FAIL_ALGORITHM_RESERVED:       return "ALGORITHM_RESERVED";
        case OCA_FAIL_SIGNATURE_DIGEST_REQUIRED: return "SIGNATURE_DIGEST_REQUIRED";
        case OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE:
                                                return "SIGNATURE_NO_ALGORITHMS_AVAILABLE";
        case OCA_FAIL_AUTHENTICATION_INCOMPLETE:
                                                return "AUTHENTICATION_INCOMPLETE";
        case OCA_FAIL_PAYLOAD_NOT_VERIFIED:     return "PAYLOAD_NOT_VERIFIED";
        case OCA_FAIL_MANIFEST_NOT_VERIFIED:    return "MANIFEST_NOT_VERIFIED";
    }
    return "UNKNOWN";
}

/* ------------------------------------------------------------------ */
/* Public oca_check_* wrappers                                        */
/* ------------------------------------------------------------------ */

/* The structural checks live in parser.c, demotion_control in demotion.c, and
 * the manifest hash and signature in crypto_dispatch.c, each under its public
 * name; nothing to add here. */

oca_result_t oca_check_identity(const uint8_t *body,
                                oca_id_kind_t kind,
                                const oca_callbacks_t *cb)
{
    oca_selector_bits_t sb;
    oca_selector_decode(body, &sb);
    uint32_t mask;
    unsigned offset;
    switch (kind) {
        case OCA_ID_CHIPLET:
            mask   = sb.chiplet_id_mask;
            offset = OCA_OFF_CHIPLET_ID;
            break;
        case OCA_ID_PACKAGE:
            mask   = sb.package_id_mask;
            offset = OCA_OFF_PACKAGE_ID;
            break;
        case OCA_ID_SYSTEM:
            mask   = sb.system_id_mask;
            offset = OCA_OFF_SYSTEM_ID;
            break;
        default:
            return OCA_FAIL_INVALID_ARG;
    }
    return oca_identity_compare(body, offset, kind, mask, cb);
}

oca_result_t oca_check_lifecycle(const uint8_t *body,
                                 oca_lifecycle_level_t level,
                                 const oca_callbacks_t *cb)
{
    oca_selector_bits_t sb;
    oca_selector_decode(body, &sb);
    bool enabled = false;
    switch (level) {
        case OCA_LIFECYCLE_LEVEL_CHIPLET: enabled = sb.lifecycle_chiplet_enabled; break;
        case OCA_LIFECYCLE_LEVEL_PACKAGE: enabled = sb.lifecycle_package_enabled; break;
        case OCA_LIFECYCLE_LEVEL_SYSTEM:  enabled = sb.lifecycle_system_enabled;  break;
        default: return OCA_FAIL_INVALID_ARG;
    }
    if (!enabled) {
        return OCA_OK;
    }
    return oca_lifecycle_check(body, level, cb);
}

oca_result_t oca_check_version_range(const uint8_t *body,
                                     oca_version_level_t level,
                                     const oca_callbacks_t *cb)
{
    oca_selector_bits_t sb;
    oca_selector_decode(body, &sb);
    bool min_specified = false;
    bool max_specified = false;
    switch (level) {
        case OCA_VERSION_LEVEL_CHIPLET:
            min_specified = sb.version_chiplet_min_enabled;
            max_specified = sb.version_chiplet_max_enabled;
            break;
        case OCA_VERSION_LEVEL_PACKAGE:
            min_specified = sb.version_package_min_enabled;
            max_specified = sb.version_package_max_enabled;
            break;
        case OCA_VERSION_LEVEL_SYSTEM:
            min_specified = sb.version_system_min_enabled;
            max_specified = sb.version_system_max_enabled;
            break;
        default:
            return OCA_FAIL_INVALID_ARG;
    }
    return oca_version_range_check(body, level, min_specified, max_specified, cb);
}

void oca_validation_context_init(oca_validation_context_t *ctx)
{
    if (ctx == 0) {
        return;
    }
    ctx->secure_boot_determined              = OCA_SECURE_FALSE;
    ctx->secure_boot_enabled                 = OCA_SECURE_FALSE;
    ctx->manifest_is_classic                 = OCA_SECURE_FALSE;
    ctx->manifest_is_pqc                     = OCA_SECURE_FALSE;
    ctx->secure_boot_enforce_classic         = OCA_SECURE_FALSE;
    ctx->secure_boot_enforce_pqc             = OCA_SECURE_FALSE;
    ctx->secure_boot_key_authorized_classic  = OCA_SECURE_FALSE;
    ctx->secure_boot_key_authorized_pqc      = OCA_SECURE_FALSE;
    ctx->secure_boot_posture_met             = OCA_SECURE_FALSE;
    ctx->secure_boot_skip_classic            = OCA_SECURE_FALSE;
    ctx->secure_boot_skip_pqc                = OCA_SECURE_FALSE;
    ctx->secure_boot_authenticated           = OCA_SECURE_FALSE;
    ctx->secure_boot_device_disabled         = OCA_SECURE_FALSE;
    ctx->manifest_verified                   = OCA_SECURE_FALSE;
    ctx->payload_verified                    = OCA_SECURE_FALSE;
    ctx->manifest_digest_type                = 0u;
    ctx->manifest_digest_body                = 0;
#if !OCA_CFG_SECURE_BOOT_DISABLED
    /* The signature check must never find zeros in a buffer nothing wrote. A
     * build without secure boot hands the digest to no verifier, and its hash
     * check marks the buffer before the callback writes it. */
    oca_digest_mark_unwritten(ctx->manifest_digest, sizeof ctx->manifest_digest);
#endif
}

/* ------------------------------------------------------------------ */
/* Canonical-order composition                                        */
/* ------------------------------------------------------------------ */

oca_result_t oca_validate_manifest(const uint8_t *body,
                                   size_t         body_length,
                                   const oca_callbacks_t *cb,
                                   oca_validation_context_t *ctx)
{
    /* The secure boot determination has to land somewhere every check below can
     * read it, whether or not the caller wanted the record. A caller passing NULL
     * is declining the REPORT, not the determination, so the composition owns a
     * context for that case and every check downstream is reached identically on
     * both paths. One composition, not one for callers who supply a context and
     * another for callers who do not: two would be free to drift. */
    oca_validation_context_t owned;
    oca_validation_context_t *vctx = (ctx != 0) ? ctx : &owned;

    /* Cleared here rather than trusting the caller, and BEFORE the argument
     * guard so every exit — including the earliest — leaves a context saying
     * "nothing established".
     *
     * The context records what THIS validation established; anything carried in
     * from a previous run is never correct. One field that would carry is
     * secure_boot_authenticated, which is exactly the one deciding whether an
     * encrypted payload may be decrypted, so a forgotten
     * oca_validation_context_init() must not be the difference between refusing
     * and decrypting. Another is the recorded digest, which a signature is
     * verified against. */
    oca_validation_context_init(vctx);

    if (body == 0) {
        return OCA_FAIL_INVALID_ARG;
    }
    /* A NULL pointer cb is deliberately NOT an error. Each check reports
     * OCA_FAIL_CALLBACK_UNAVAILABLE for the callback IT needs, which names the
     * missing capability; a blanket refusal here would collapse a dozen specific
     * diagnoses into one, and would reject the legitimate composition where a
     * permissive manifest constrains nothing and needs no callbacks. */

    /* The result of every check below is OR-ed into this record before the
     * result is tested. Each refusal is one branch, and a fault that skips it
     * lets the stage run on. The record still holds the refusal, and the
     * stage works its own result and the word it leaves out from the
     * record. */
    oca_record_t refusals = 0u;
    oca_result_t r;

    /* Structural framing. Every later check assumes valid framing. */
    r = oca_check_length(body_length);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    r = oca_check_magic(body);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* Magic is valid and the variant is supported: resolve it and require
     * the full per-variant body before any later check reads a high-offset
     * (e.g., PQC) field. */
    oca_result_t variant_status;
    const oca_variant_t *variant = oca_variant_for_body(body, &variant_status);
    refusals |= oca_refusal_bits(variant_status);
    if (variant == 0) return variant_status;
    r = (body_length < variant->body_size) ? OCA_FAIL_TRUNCATED : OCA_OK;
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* The format requires manifest_length to be verified right after the magic
     * and the major version, before any further field is parsed. The version
     * comes first because a newer major could redefine field semantics, the
     * length among them; the trailer follows. */
    r = oca_check_format_version(body);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    r = oca_check_manifest_length(body);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    r = oca_check_trailer(body);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* Integrity check , before anything utilizes the contents. manifest_hash covers
     * [0, signed_region_end); if it does not match, every field decoded below
     * is being read out of damaged bytes, including the secure_boot_control bit
     * the determination is about to read as its highest-priority input and the
     * identity/lifecycle/version checks would spend hardware callbacks on it
     * only to report a mismatch that misstates the real fault.
     *
     * This is NOT a trust boundary. manifest_hash sits in the unsigned tail, so
     * anyone editing the manifest recomputes it freely — it catches corruption,
     * not tampering. Authenticity is established by oca_check_signature below.
     * The digest computed here is kept in the context for it: the verifier is
     * handed that digest, and never the manifest_hash field. */
    r = oca_check_manifest_hash(body, cb, vctx);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* Structural statements about the manifest's own fields, decided from the
     * manifest alone and therefore ahead of the determination — neither asks
     * what secure boot resolved to. The signing fields are not among them: they
     * are Secure-Boot-only, ignored while secure boot is disabled, and validated
     * by oca_check_signing_description() once the determination is made. */
    r = oca_check_reserved_bits(body);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    r = oca_check_signature_class_variant(body);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    /* Confirm the signature revocation group codes are consistent; a manifest
     * with malformed ones is suspect. Which algorithms are revoked does not
     * matter here: that can only be checked against the device's fuse values. */
    r = oca_check_signature_class_group_codes(body);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* Secure boot determination
     *
     * Every check below that gates on secure boot re-derives the same values as
     * this and requires the answer to still match what was recorded (see
     * oca_secure_boot_confirm()). So this establishes a REFERENCE, not a verdict
     * they inherit.
     *
     * That combination is the point. Deriving independently at each check would
     * let a single glitched reporter read at the signature site skip signature
     * verification alone, with revocation and anti-rollback none the wiser and
     * nothing comparing the two. Recording once and having everyone simply READ
     * it would be worse: one glitched determination would disarm all of them at
     * once. Doing both costs an attacker a consistent fault at the determination
     * AND at every confirm.
     *
     * Placed after framing, integrity, and the structural checks, because the
     * determination's highest-priority input is a manifest bit and settling the
     * question out of a body that failed its integrity check would settle it from
     * damage. Placed before every check that consults it, because there is
     * otherwise nothing for them to confirm against.
     *
     * This CAN fail: a manifest whose effective secure boot is in force while
     * its secure_boot_control names no signature class is rejected here with
     * OCA_FAIL_SIGNATURE_CLASS_CONTROL, before the determination settles —
     * the context stays unsettled, so nothing downstream can act on it. */
    r = oca_determine_secure_boot(body, cb, vctx);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* Cheapest gated check in the library, so it goes first among them: a
     * manifest read and a context comparison, no hardware identity read and no
     * public-key operation. An encrypted payload declared on a part where secure
     * boot is not in force cannot boot, and finding that out here costs nothing.
     *
     * Necessary but not sufficient. The payload stage applies the confirmed
     * form, oca_check_payload_encryption_policy(), before it reads a payload
     * byte, and the requirement that ends this stage demands the word that
     * rule reads. */
    r = oca_check_payload_encryption_precondition(body, cb, vctx);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* Refuse a payload whose hash, cipher, KDF or key source this build does
     * not enable. These are manifest fields, so a manifest read is enough to
     * reject it before any expensive check runs. It comes after the encryption
     * precondition so that an encrypted payload on a part without secure boot
     * reports that failure instead. oca_check_payload_at() checks again at the
     * point of use. */
    r = oca_check_payload_algorithms(body);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* The signing description, under secure boot only, keyed on the
     * determination rather than the manifest's enforced bit: a part that
     * enforces secure boot itself uses these fields whatever that bit says. A
     * manifest read, no device or key operation, and it must precede ROOT-key
     * authorization, which presents these fields to the trust anchor. */
    r = oca_check_signing_description(body, cb, vctx);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* The device's signature posture: an algorithm it has disabled, or a
     * cohort it demands that this manifest does not enforce, is refused here —
     * a manifest read and two device-state reads, before any identity, key or
     * public-key work. Follows the signing-description check, which makes the
     * signature_type bytes meaningful. */
    r = oca_check_signature_posture(body, cb, vctx);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* Identity-byte checks per family. The check functions short-circuit
     * when the corresponding selector_bits mask is zero. */
    r = oca_check_identity(body, OCA_ID_CHIPLET, cb);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    r = oca_check_identity(body, OCA_ID_PACKAGE, cb);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    r = oca_check_identity(body, OCA_ID_SYSTEM, cb);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* Lifecycle (per level). */
    r = oca_check_lifecycle(body, OCA_LIFECYCLE_LEVEL_CHIPLET, cb);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    r = oca_check_lifecycle(body, OCA_LIFECYCLE_LEVEL_PACKAGE, cb);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    r = oca_check_lifecycle(body, OCA_LIFECYCLE_LEVEL_SYSTEM, cb);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* Version range (per level). */
    r = oca_check_version_range(body, OCA_VERSION_LEVEL_CHIPLET, cb);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    r = oca_check_version_range(body, OCA_VERSION_LEVEL_PACKAGE, cb);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    r = oca_check_version_range(body, OCA_VERSION_LEVEL_SYSTEM, cb);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* demotion_control reserved-bit rule. */
    r = oca_check_demotion_control(body);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* Authenticity check based on cryptographic signatures.
     * Integrity was settled earlier, by oca_check_manifest_hash.
     *
     * ROOT-key authorization runs first, so a key the device does not trust is
     * never used to verify and never costs a modexp; revocation follows, so a
     * key that was trusted and has since been withdrawn is caught too. The two
     * are different questions -- ever trusted, still trusted -- in that order.
     *
     * Anti-rollback also run before the signature, so a replayed manifest is
     * rejected without paying for a public-key operation. Rejecting on
     * not-yet-authenticated data is sound in the rejection direction ONLY: a
     * manifest altered to change this outcome fails verification below, and one
     * that genuinely fails is a rollback whoever wrote it. A *pass* here is not
     * a decision — it becomes one retroactively when the signature verifies over
     * the region that contains the compared value.
     *
     * The comparison then runs again on the authenticated manifest. That repeat
     * is defense in depth against a fault that skipped or glitched the first,
     * not a correction for unauthenticated data; it re-reads the DEVICE value
     * rather than reusing one, so a faulted read cannot be carried forward into
     * the check meant to catch it. What it deliberately does not re-derive
     * afresh is the secure-boot determination: that it confirms against the
     * record instead, so a reporter that has started disagreeing fails the
     * validation rather than quietly disarming this check.
     *
     * All four are no-ops when the determination came back not-in-force, and all
     * four refuse outright if it no longer matches the device. There is no
     * `if (secure)` around them: the confirm lives inside each check, because
     * each is public and has to be safe when composed by hand, and a second copy
     * of the condition here would be free to drift from the one with a test
     * naming it. */
    r = oca_check_root_key_authorized(body, cb, vctx);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    r = oca_check_root_key_revocation(body, cb, vctx);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    r = oca_check_security_version(body, cb, vctx);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
    r = oca_check_signature(body, cb, vctx);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
#if OCA_RECHECK_SECURITY_VERSION
    r = oca_check_security_version(body, cb, vctx);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;
#endif

    /* Under secure boot this check requires every word the checks above
     * leave in the context. */
    r = oca_check_authentication_complete(body, cb, vctx);
    refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) return r;

    /* Reaching this line does not mean the manifest passed: each refusal
     * above is one branch. The word the stage leaves, and its result, are
     * each worked out from the record, read again for each. */
    vctx->manifest_verified = oca_vouching_from_results(refusals);
    return oca_result_from_record(&refusals, OCA_FAIL_MANIFEST_NOT_VERIFIED);
}

oca_result_t oca_validate(const uint8_t *body,
                          size_t         body_length,
                          const oca_callbacks_t *cb,
                          oca_validation_context_t *ctx,
                          oca_payload_plaintext_t *out_plaintext)
{
    /* Manifest first, in canonical order, then the payload stage. The payload
     * stage here assumes the payload sits immediately after the body — true
     * only when payload_offset == body_size. A consumer whose payload lives
     * elsewhere runs oca_validate_manifest(), then oca_locate_payload(), then
     * oca_check_payload_at().
     *
     * The context is the caller's record of the validation. With NULL this
     * function owns one, every check runs the same way, and the record is gone
     * when it returns. Two later steps read that record, so a boot path
     * supplies a context. oca_validation_verdict() reads what both stages
     * recorded. oca_commit_security_state() confirms against the determination
     * this validation made, and would otherwise need a second one, made at a
     * different moment.
     *
     * This is still not where a plaintext report belongs: out_plaintext stays a
     * separate out-parameter because a field on the context would be filled and
     * then destroyed with this frame on the NULL path, which is the problem the
     * report exists to fix. */
    oca_validation_context_t owned;
    oca_validation_context_t *vctx = (ctx != 0) ? ctx : &owned;

    /* No init here: oca_validate_manifest() clears the context before its first
     * guard, so both paths start from "nothing established". */
    oca_result_t r = oca_validate_manifest(body, body_length, cb, vctx);
    if (r != OCA_OK) return r;
    return oca_check_payload(body, body_length, cb, vctx, out_plaintext);
}
