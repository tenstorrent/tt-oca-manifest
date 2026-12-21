// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
/**
 * @file
 * @brief Validate an OCA boot manifest against caller-supplied cryptographic
 * and hardware-identity callbacks.
 *
 * The library is freestanding: it requires only <stdint.h>, <stddef.h>, and
 * <stdbool.h> from the toolchain, makes no heap allocations, and holds no
 * static state across calls. Every external operation (cryptography, hardware
 * ID readback) is delegated to a caller-supplied callback table.
 *
 * A single library handles every OCA format variant. The format-specific
 * dispatch is internal, keyed on the manifest's magic bytes; integrators
 * never pick a variant at build time.
 */

#ifndef OCA_VALIDATOR_H
#define OCA_VALIDATOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "oca_config_check.h"
#include "oca_secure_bool.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Two entry points — pick one                                        */
/*                                                                    */
/* STAGED — booting from external storage. Nothing is verified        */
/* where an attacker can still reach it: each region is copied        */
/* into internal memory first, then checked there.                    */
/*                                                                    */
/*   oca_peek_manifest()      size the body from a 20-byte head       */
/*     -> copy body_size bytes inward                                 */
/*   oca_validate_manifest()  authenticate the copy                   */
/*   oca_locate_payload()     bound the untrusted payload_offset      */
/*     -> copy the payload span inward                                */
/*   oca_check_payload_at()   verify the copy                         */
/*                                                                    */
/* WHOLE-BUNDLE — host tools, tests, and targets already holding      */
/* the bundle in trusted memory. oca_validate() runs the same         */
/* checks in the same order, but needs the body and payload           */
/* contiguous in one buffer and requires payload_offset to equal      */
/* the body size, so it cannot boot an image whose payload sits       */
/* at an arbitrary flash offset.                                      */
/*                                                                    */
/* Either way, a boot path then tests oca_validation_verdict() on     */
/* the context: what the stages recorded, as well as their result.    */
/* oca_validate() leaves that record only in a context the caller     */
/* supplies, so a boot path does not pass it NULL.                    */
/*                                                                    */
/* Full treatment: INTEGRATION.md, "Choosing an entry point".         */
/* Reference implementation: test/main.c                              */
/* validate_from_storage(), run by `make check`.                      */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Library version                                                    */
/* ------------------------------------------------------------------ */

/**
 * @brief Manifest format major version the library was built against.
 *
 * Compatibility policy:
 *   - manifest_version_major  > OCA_LIB_MANIFEST_MAJOR  ->  FAIL.
 *   - manifest_version_major  <= OCA_LIB_MANIFEST_MAJOR ->  validate.
 */
#define OCA_LIB_MANIFEST_MAJOR  1u

/**
 * @brief Manifest format minor version the library was built against.
 *
 * A manifest_version_minor above this one is accepted, on the producer-side
 * contract that minor bumps are additive only.
 */
#define OCA_LIB_MANIFEST_MINOR  0u

/**
 * @brief Payload TOC format major version the library was built against.
 *
 * A toc_version_major above this one is rejected; a larger minor is accepted.
 */
#define OCA_LIB_TOC_MAJOR       1u

/* ------------------------------------------------------------------ */
/* Consumer resource limits                                           */
/* ------------------------------------------------------------------ */

/**
 * @brief Maximum payload TOC entries this build will process.
 *
 * The manifest format puts no upper bound on image_count — the spec says only
 * that it is a uint64 greater than zero — so the only structural bound is that
 * the TOC span fit inside the payload. That bound scales linearly with the
 * payload, while the TOC's pairwise overlap check is O(image_count^2): a
 * payload of 8 MiB admits 30393 entries and 4.6e8 pair comparisons.
 *
 * That work is reachable BEFORE any signature check when secure boot is
 * disabled, because manifest_hash and payload_hash are unkeyed digests that
 * anyone able to write flash can recompute. Left uncapped it is an availability
 * problem on non-secure parts, not merely a fuzzing artifact.
 *
 * The default, 256 entries, is far above any real boot payload (a handful of
 * images) and bounds the overlap scan at ~32k comparisons. Set by
 * `[limits] toc_max_images` in the build configuration file; lower it for a
 * tighter budget.
 *
 * Exceeding it fails with OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES — deliberately
 * distinct from OCA_FAIL_PAYLOAD_TOC so an integrator can tell "this consumer
 * refuses to process a manifest this large" from "this TOC is malformed".
 */
#define OCA_TOC_MAX_IMAGES  OCA_CFG_TOC_MAX_IMAGES

/**
 * @brief Re-evaluate the anti-rollback comparison after the signature verified.
 *
 * The comparison runs once BEFORE signature verification so a replayed manifest
 * is rejected without paying for a public-key operation. That early evaluation
 * is sound: the compared value lies inside the signed region, so a manifest
 * altered to change the outcome fails verification, and one that genuinely fails
 * is a rollback either way.
 *
 * This second evaluation is therefore defence in depth, not correctness — it
 * catches a fault that skipped, corrupted, or glitched past the first. Set by
 * `[hardening] recheck_security_version` in the build configuration file; on
 * by default. Turn it off only on a target that cannot afford one extra
 * device-state read and one 16-byte compare.
 */
#define OCA_RECHECK_SECURITY_VERSION  OCA_CFG_RECHECK_SECURITY_VERSION

/* ------------------------------------------------------------------ */
/* Result codes                                                       */
/* ------------------------------------------------------------------ */

/**
 * @brief Outcome of a validation step: OCA_OK, or the specific reason it failed.
 *
 * Every check function and both entry points return one of these. The codes are
 * deliberately fine-grained rather than a single generic failure, because a
 * field failure is diagnosed from this value alone and several pairs of causes
 * would otherwise be indistinguishable while needing entirely different
 * remedies. Where two codes are easily confused, the enumerator below says what
 * separates them.
 *
 * Any code other than OCA_OK means the manifest or payload MUST NOT be booted.
 *
 * OCA_OK is not zero. It is a pattern sixteen bits away from zero, from all
 * ones and from every other pattern this library compares, and no refusal is
 * near it. A result that a fault zeroes, sets to all ones or changes by a few
 * bits is therefore a refusal, and so is the result of a callback that
 * returned without setting one. Compare a result with OCA_OK by name. Never
 * test one for truth, and never return a literal 0 for success.
 *
 * Every type in this header that names a value from a list is a fixed-width
 * integer, and a like-named enum lists its values. A compiler chooses an
 * enum's size — under -fshort-enums, or an ABI that makes it the default, one
 * byte — so an enum type in a struct, a callback's signature or a pointer a
 * callback writes through would differ between a library and a callback built
 * with different settings. Compare a value against the enumerators as usual; a
 * switch over one gets no -Wswitch check for a missing enumerator. This type
 * is 32 bits wide, as oca_secure_bool_t is, and the others 16.
 */
typedef uint32_t oca_result_t;

/** @brief The values of oca_result_t. */
enum oca_result {
    /** Every check in this step passed. A pattern, not zero: see above. */
    OCA_OK                              = 0x1B398BA6,
    /** Buffer is shorter than the structure being read. */
    OCA_FAIL_TRUNCATED                  = 1,
    /** Magic bytes match no known OCA variant. */
    OCA_FAIL_MAGIC                      = 2,
    /** Trailer closing the signed region is wrong. */
    OCA_FAIL_TRAILER                    = 3,
    /** Manifest major version exceeds this build's. */
    OCA_FAIL_FORMAT_VERSION_MISMATCH    = 4,
    /** A reserved bit is set; the manifest uses a feature this build cannot honour. */
    OCA_FAIL_RESERVED_BITS              = 5,
    /** Signing fields left non-zero on a manifest declaring secure_boot = 0.
     *  Not returned by this library, which ignores those fields while secure
     *  boot is disabled; available to a Consumer that enforces a stricter
     *  policy. */
    OCA_FAIL_SECURE_BOOT_INVARIANT      = 6,
    /** Hardware chiplet ID does not satisfy the manifest constraint. */
    OCA_FAIL_CHIPLET_ID                 = 7,
    /** Hardware package ID does not satisfy the manifest constraint. */
    OCA_FAIL_PACKAGE_ID                 = 8,
    /** Hardware system ID does not satisfy the manifest constraint. */
    OCA_FAIL_SYSTEM_ID                  = 9,
    /** Device lifecycle state is not permitted by the manifest. */
    OCA_FAIL_LIFECYCLE                  = 10,
    /** Hardware version falls outside the manifest's permitted range. */
    OCA_FAIL_VERSION_RANGE              = 11,
    /** Demotion control field is malformed or disallowed. */
    OCA_FAIL_DEMOTION_CONTROL           = 12,
    /** Recomputed manifest hash does not match the stored digest. */
    OCA_FAIL_MANIFEST_HASH              = 13,
    /** Signature verification over the signed region failed. */
    OCA_FAIL_SIGNATURE                  = 14,
    /** A callback required by this check is NULL or reported unavailable. */
    OCA_FAIL_CALLBACK_UNAVAILABLE       = 15,
    /** A NULL pointer or otherwise unusable argument was passed. */
    OCA_FAIL_INVALID_ARG                = 16,
    /** The manifest's magic names a format variant this build was not compiled
     *  to support (see `[variants]` in the build configuration). Distinct from
     *  OCA_FAIL_MAGIC, which means the magic matches no known variant. */
    OCA_FAIL_UNSUPPORTED_VARIANT        = 17,
    /** The hash over the stored payload did not match — the ciphertext when
     *  encrypted (checked BEFORE decryption), the TOC region when cleartext —
     *  or payload_hash is not zero past the digest. */
    OCA_FAIL_PAYLOAD_HASH               = 18,
    /** Key derivation, AES-CBC decryption, or PKCS#7 unpadding failed. */
    OCA_FAIL_DECRYPT                    = 19,
    /** The chained hash over the plaintext payload did not match, or
     *  payload_hash_chain is not zero past the digest. Distinct from
     *  OCA_FAIL_PAYLOAD_TOC: this is a cryptographic mismatch on a
     *  structurally-valid TOC, not a malformed one. */
    OCA_FAIL_PAYLOAD_HASH_CHAIN         = 20,
    /** Payload TOC structural validation failed: image_count == 0; the TOC
     *  length (TOC_Header_Size + image_count*TOC_Entry_Size) overflows or
     *  exceeds the payload; a TOC entry's [offset, offset+length) runs out of
     *  bounds or overflows; a TOC entry's offset is not a multiple of 8; or two
     *  entries' image ranges overlap. */
    OCA_FAIL_PAYLOAD_TOC                = 21,
    /** A ROOT key selected in public_key_select is revoked, in the manifest
     *  revoke bitmap or the device-stored revocation state. Decided BEFORE the
     *  key is used to verify the signature. Secure boot only. */
    OCA_FAIL_ROOT_KEY_REVOKED           = 22,
    /** manifest_security_version is not a bit-superset of the device-stored
     *  value — an anti-rollback rejection. Secure boot only. */
    OCA_FAIL_SECURITY_VERSION           = 23,
    /** The post-verify device-state commit write-back failed. Secure boot only. */
    OCA_FAIL_SECURITY_STATE_UPDATE      = 24,
    /** A TOC entry's stored `hash` field does not match the digest of the image
     *  bytes it describes. Distinct from OCA_FAIL_PAYLOAD_HASH_CHAIN: the chain
     *  proves the payload is the one the manifest signed, but it covers the
     *  stored hash field as data, so a producer-side mismatch survives it. This
     *  is the per-image check a Consumer owes before loading or executing an
     *  image. */
    OCA_FAIL_PAYLOAD_ENTRY_HASH         = 25,
    /** image_count exceeds OCA_TOC_MAX_IMAGES — this build refuses to process a
     *  TOC that large. A policy limit, NOT a malformed manifest: the TOC may be
     *  perfectly well-formed and spec-legal. Kept distinct from
     *  OCA_FAIL_PAYLOAD_TOC so a field failure points at the right cause. */
    OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES    = 26,
    /** payload_offset does not resolve to a usable storage location: the
     *  arithmetic overflowed, the range falls outside the caller's permitted
     *  region, or it collides with the manifest and its appended entries. Kept
     *  distinct from OCA_FAIL_PAYLOAD_HASH so that "I was told to look in the
     *  wrong place" never presents as "these bytes are corrupt". */
    OCA_FAIL_PAYLOAD_LOCATION           = 27,
    /** manifest_length disagrees with the body size the magic implies. The
     *  manifest is mislabelled or truncated: distinct from OCA_FAIL_TRUNCATED
     *  (the buffer is short) and from OCA_FAIL_FORMAT_VERSION_MISMATCH (the
     *  format is newer), both of which would misdescribe it. */
    OCA_FAIL_MANIFEST_LENGTH            = 28,
    /** The manifest declares an encrypted payload, but secure-boot
     *  authentication was not CONFIRMED for it — either secure boot is not in
     *  force, or no signature check ran and passed. */
    OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT = 29,
    /** The manifest selected a provisioned-secret slot this part holds no secret
     *  for. With this code, the callback ran, understood the request, and reports
     *  that this part was never provisioned for this manifest. A provisioning
     *  problem, and the manifest may be perfectly valid on a part that was. */
    OCA_FAIL_NO_PROVISIONED_SECRET      = 30,
    /** A check that consumes the secure-boot determination was handed a context
     *  no determination has settled. It REFUSED rather than guessing: with
     *  nothing recorded it cannot tell "secure boot is not in force, skip me"
     *  from "the sequence forgot to determine", and those have opposite safe
     *  answers. Distinct from OCA_FAIL_INVALID_ARG, which reports an unusable
     *  ARGUMENT; this reports a well-formed context in the wrong STATE, and the
     *  fix is a missing oca_determine_secure_boot() call rather than a corrected
     *  pointer. Never produced by oca_validate() or oca_validate_manifest(),
     *  which determine before composing anything that consumes it. */
    OCA_FAIL_SECURE_BOOT_UNDETERMINED   = 31,
    /** The live secure-boot determination stopped matching the one this
     *  validation recorded. Every consumer re-derives the determination
     *  immediately before acting and compares it against the record; this is
     *  that comparison failing.
     *
     *  It means the answer changed mid-validation. A reporter that is not stable
     *  across calls will produce it, and so will an induced fault — which is the
     *  case it exists for, since skipping signature verification by glitching one
     *  reporter read is otherwise indistinguishable from a part that is honestly
     *  not secure. Neither cause is a state in which to decide whether to verify
     *  a signature.
     *
     *  The record of skipped signatures is confirmed the same way.
     *  oca_check_signature() reads the device's signature class revocation
     *  again before it leaves a signature unverified, and returns this when
     *  the device no longer reports what the posture check recorded.
     *
     *  Escalate rather than retry: a retry that succeeds has not established that
     *  the first answer was wrong. */
    OCA_FAIL_SECURE_BOOT_STATE_CHANGED  = 32,
    /** A signature_class_revoke group-code byte holds neither 0x00 nor its
     *  group's constant, or a group sets every class bit the format defines
     *  for it while its code byte is 0x00.
     *
     *  This reports a MALFORMED FIELD, not a revocation verdict — it does not
     *  mean an algorithm class is revoked; a disabled algorithm is
     *  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED. A group code is a single
     *  constant rather than a bitmask, and the device-side register accumulates
     *  by OR, so a manifest carrying a fragment of one would let a group-wide
     *  revocation be assembled across several updates that no single manifest
     *  ever declared. Rejecting fragments is what keeps that from happening,
     *  and refusing a group disabled class by class keeps a whole-group
     *  disable the explicit act the code records. */
    OCA_FAIL_GROUP_CODE                 = 33,
    /** An enforced signature class's description — its encodings and size
     *  fields — does not describe a key and signature of its algorithm.
     *
     *  Each size field bounds how far a Consumer reads into its companion field,
     *  so a value that is zero, overruns the field, or disagrees with the
     *  algorithm is rejected before any parse relies on it, as is a DER
     *  encoding the class defines but the algorithm does not, and a key or
     *  signature field whose padding past its size is not zero. Distinct from
     *  OCA_FAIL_SIGNATURE, which reports a signature that was parsed and did not
     *  verify; this one means the manifest never described a parseable value. */
    OCA_FAIL_CRYPTO_FIELD_SIZE          = 34,
    /** The manifest's ROOT key is not one this device authorizes.
     *
     *  A manifest carries the public key its signature is checked against, so
     *  verifying that signature proves only internal consistency: it says the
     *  holder of some private key signed this manifest, not that the Consumer
     *  trusts that key. Without a separate authorization step any key that signs
     *  its own manifest verifies, which is not secure boot.
     *
     *  Distinct from OCA_FAIL_ROOT_KEY_REVOKED in both direction and meaning.
     *  Revocation withdraws a key the device once trusted and is decided from a
     *  bitmap the format defines; authorization asks whether the device ever
     *  trusted the key at all, and is decided by the Consumer against whatever
     *  anchor it holds — keys embedded in ROM, key digests in OTP, or a
     *  device-specific store this library cannot know about. A key can be
     *  unauthorized without any bit ever being set. */
    OCA_FAIL_ROOT_KEY_UNAUTHORIZED      = 35,
    /** The manifest's signature-class selection cannot be honoured.
     *
     *  secure_boot_control carries two class bits — secure_boot_classic and
     *  secure_boot_pqc — naming which signature families this manifest is
     *  verified by. This code reports every way that selection can be
     *  unusable:
     *
     *    - secure boot is in force but neither class bit is set, so nothing
     *      names a signature to verify (a manifest that demands verification
     *      while describing none);
     *    - a variant with no PQC crypto region sets secure_boot_pqc, which the
     *      format forbids regardless of secure-boot state;
     *    - a check gated on the recorded enforcement finds a context in which
     *      no class is enforced — the fail-closed backstop for a hand-composed
     *      sequence that skipped the determination's rejection. */
    OCA_FAIL_SIGNATURE_CLASS_CONTROL    = 36,
    /** The device's signature posture demands a cohort this manifest is not
     *  verified by.
     *
     *  The device-stored signature_cohort_enforce state names, per signed
     *  entity, which cohorts — classical, PQC, or both — must be present. This
     *  reports a manifest whose secure_boot_control enforces fewer: a
     *  classical-only manifest on a device that now demands a PQC signature,
     *  say. A cohort whose whole group the device has disabled is not demanded.
     *
     *  Also returned by oca_check_signature() for a context no posture check
     *  vouched for, so a hand-composed sequence that skipped the check cannot
     *  verify. Distinct from OCA_FAIL_SIGNATURE_CLASS_CONTROL, which reports a
     *  class selection that cannot be honoured at all. */
    OCA_FAIL_SIGNATURE_COHORT_REQUIRED  = 37,
    /** A signature this manifest relies on uses an algorithm the device has
     *  disabled.
     *
     *  The device-stored signature_class_revoke state disables algorithm
     *  classes, each by its own bit, and whole groups, each by its intact
     *  group code. This reports an enforced class whose signature_type falls
     *  in a class disabled by its own bit, while its group is not disabled.
     *  The algorithm is no longer trusted at all, whatever key signed with it.
     *
     *  A signature of a disabled group is skipped, not refused: a hybrid
     *  manifest is then verified by its other signature alone. A manifest
     *  left with no signature to verify is refused with
     *  OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE. */
    OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED = 38,
    /** The manifest names an algorithm the format defines but this build does
     *  not enable. Which algorithms a build accepts is its security portfolio,
     *  chosen in the build configuration; everything outside it is refused
     *  with this code. It covers a signature_type of an enforced class, a DER
     *  encoding the configuration turns off, an integrator-defined signature or
     *  public-key encoding, which this library implements none of, a
     *  manifest_hash_type or payload_hash_type, and, for an encrypted payload,
     *  an encryption_type, encryption_key_derivation_function or
     *  input_key_source the build does not enable.
     *
     *  Refused before the field is acted on, so the manifest is not reported as
     *  corrupt for an algorithm this build never computes: it may be valid for
     *  a Consumer whose portfolio includes the algorithm. Distinct from
     *  OCA_FAIL_ALGORITHM_RESERVED, which no Consumer accepts. */
    OCA_FAIL_ALGORITHM_NOT_ENABLED      = 39,
    /** The manifest names an algorithm value the format reserves: a
     *  signature_type, signature encoding or public-key encoding of an
     *  enforced class, a manifest_hash_type or payload_hash_type, or for an
     *  encrypted payload an encryption_type, encryption_key_derivation_function
     *  or input_key_source, that the format assigns to nothing and does not
     *  leave to integrators. An encryption_shared_secret_select outside the
     *  eight slots the format names is refused with it too. No Consumer can
     *  accept it, so unlike
     *  OCA_FAIL_ALGORITHM_NOT_ENABLED it says the manifest is malformed rather
     *  than outside this build's portfolio. */
    OCA_FAIL_ALGORITHM_RESERVED         = 40,
    /** A verifier that verifies a classical signature only from the digest the
     *  library hands it was handed none, and did not hash the signed region
     *  itself. The manifest may be sound: its manifest_hash_type is not the
     *  hash its signature is over, or the sequence that reached the signature
     *  check recorded no digest for this body.
     *
     *  Returned by a verify_signature callback. oca_check_signature() passes
     *  it on only when it handed that callback no digest. Distinct from
     *  OCA_FAIL_CALLBACK_UNAVAILABLE, which says no backend is wired for the
     *  algorithm. */
    OCA_FAIL_SIGNATURE_DIGEST_REQUIRED  = 41,
    /** Every signature this manifest declares belongs to a signature group the
     *  device has disabled, so no signature is left to verify.
     *
     *  The device disables a whole group by storing its intact group code in
     *  signature_class_revoke. A signature declared in a disabled group is
     *  skipped, and a manifest must keep one declared signature that is not.
     *  This reports a manifest that keeps none: a manifest whose only
     *  signature is in a disabled group, and every manifest once the device
     *  has disabled both groups.
     *
     *  Distinct from OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED, which reports one
     *  algorithm class disabled by its own bit while its group stays enabled.
     *  A manifest refused with this code is accepted only when it also
     *  declares a signature of a group the device keeps. Once both groups are
     *  disabled the device accepts no manifest under secure boot. */
    OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE = 42,
    /** Secure boot is in force, and the validation context does not record
     *  a complete authentication of this manifest.
     *
     *  Words in the context vouch for a manifest: one for the device's
     *  signature posture, one for the key of each declared signature class,
     *  and one for the signature check. A stage that acts on the manifest
     *  requires all of them, and reports this code when one is missing.
     *
     *  A validation that runs to completion never produces it: the check that
     *  failed has already reported its own code. A caller sees it after
     *  carrying on past a refusal, or after giving a later stage a context
     *  that did not come from a manifest stage that passed. Pass the context
     *  that a successful oca_validate_manifest() filled in for the same
     *  body. */
    OCA_FAIL_AUTHENTICATION_INCOMPLETE  = 43,
    /** The payload stage's record does not show that every payload check
     *  passed.
     *
     *  The stage records the result of each check as it runs. It tests that
     *  record before it calls the decryption callback, and works its OCA_OK
     *  out from the record at the end. Reaching the callback, or the last
     *  line, is not enough.
     *
     *  A validation that runs to completion never produces it: the check that
     *  failed has already reported its own code. It is reported when a
     *  check's refusal did not stop the stage, or when the manifest's payload
     *  fields changed while the stage ran. Treat it as any other refusal. */
    OCA_FAIL_PAYLOAD_NOT_VERIFIED       = 44,
    /** The manifest stage's record does not show that every manifest check
     *  passed.
     *
     *  The stage records the result of each check as it runs, and works its
     *  OCA_OK out from the record at the end. Reaching the last line is not
     *  enough.
     *
     *  A validation that runs to completion never produces it: the check that
     *  failed has already reported its own code. It is reported when a
     *  check's refusal did not stop the stage. Treat it as any other
     *  refusal. */
    OCA_FAIL_MANIFEST_NOT_VERIFIED      = 45
};

/**
 * @brief Human-readable name for a result code.
 *
 * Intended for logging and CLI output. The returned pointer has static lifetime
 * and is never NULL, so it is safe to print without a NULL guard and safe to
 * retain past this call. An unrecognised value yields a placeholder string
 * rather than NULL, so a corrupted code cannot crash a diagnostic path.
 *
 * @param[in] r  Result code to name.
 * @return A NUL-terminated static string. Never NULL.
 */
const char *oca_result_str(oca_result_t r);

/** @brief This library's major version: the version of the package that ships it. */
#define OCA_VALIDATOR_VERSION_MAJOR 0u

/** @brief This library's minor version. At most 255. */
#define OCA_VALIDATOR_VERSION_MINOR 7u

/** @brief This library's patch version. At most 255. */
#define OCA_VALIDATOR_VERSION_PATCH 0u

/**
 * @brief This header's library version as one number.
 *
 * The major version in bits 16 and up, the minor in bits 8 to 15 and the patch
 * in bits 0 to 7, so versions compare in order as numbers.
 */
#define OCA_VALIDATOR_VERSION \
    ((OCA_VALIDATOR_VERSION_MAJOR << 16) | (OCA_VALIDATOR_VERSION_MINOR << 8) \
     | OCA_VALIDATOR_VERSION_PATCH)

/**
 * @brief The version of the library this code is linked with.
 *
 * OCA_VALIDATOR_VERSION as the library was compiled, which is the version of
 * the header it was compiled against. Code compiled against another version's
 * header sees its own OCA_VALIDATOR_VERSION differ from this.
 *
 * Two versions of the library built from one configuration report the same
 * portfolio, and can still decide a manifest differently. A device that
 * reports what it runs, or a list of approved builds, therefore names the
 * version as well as oca_build_portfolio_digest().
 *
 * Nothing else in the library calls this, so a link that collects unused
 * sections drops it from an image that does not.
 *
 * @return OCA_VALIDATOR_VERSION, as the library was compiled.
 */
uint32_t oca_validator_version(void);

/** @brief Size in bytes of the portfolio digest, a SHA-256. */
#define OCA_PORTFOLIO_DIGEST_SIZE 32u

/**
 * @brief The SHA-256 naming the build configuration this library was compiled
 *        from.
 *
 * The generator names each build's portfolio: the settings it states, one
 * name=value line for each that is not zero, which the generated header holds as
 * OCA_CFG_PORTFOLIO_TEXT, and their SHA-256 as OCA_CFG_PORTFOLIO_DIGEST. This is
 * the value to attest, or to hold against a list of approved portfolios: a
 * device can report which portfolio it runs, and a harness can tell which
 * configuration built the library it is driving.
 *
 * The digest depends on the settings alone. Two configuration files that build
 * the same library share it, whatever their names, comments or order, and a
 * library upgrade that adds a switch left off does not change it.
 * `gen_config.py --print-all` lists the settings behind a configuration file.
 *
 * The library reports what its generated header states, and the header
 * cannot state a digest other than its settings': a header edited by hand so
 * that they disagree does not compile. It names the configuration a header was
 * generated from; `gen_config.py --check` is what catches a header that no
 * longer matches its file.
 *
 * The digest does not include the library version, so a release that changes
 * no setting changes no digest. Attest oca_validator_version() beside it.
 *
 * Nothing else in the library calls this, so a link that collects unused
 * sections drops it from an image that does not.
 *
 * @return The OCA_PORTFOLIO_DIGEST_SIZE bytes of the digest, held by the library
 *         for as long as it is loaded. Never NULL.
 */
const uint8_t *oca_build_portfolio_digest(void);

/**
 * @brief A short label for the build configuration this library was compiled
 *        from.
 *
 * The first 32 bits of oca_build_portfolio_digest(), big-endian, for a log line
 * or a version string. Too short to attest a portfolio: a configuration can be
 * searched for whose label matches another's. Attest the digest instead.
 *
 * @return The portfolio label, OCA_CFG_PORTFOLIO_ID.
 */
uint32_t oca_build_portfolio_id(void);

/* ------------------------------------------------------------------ */
/* Digest algorithm                                                   */
/* ------------------------------------------------------------------ */

/**
 * @brief Digest algorithm named by manifest_hash_type or payload_hash_type.
 *
 * As with the other on-disk types here, the values ARE the field's values. Only
 * the algorithms a build can enable are listed; the hash callback is never asked
 * for any other.
 */
typedef uint16_t oca_hash_type_t;

/** @brief The values of oca_hash_type_t. */
enum oca_hash_type {
    OCA_HASH_TYPE_SHA2_256 = 0x01, /**< SHA2-256, a 32-byte digest. */
    OCA_HASH_TYPE_SHA2_384 = 0x02  /**< SHA2-384, a 48-byte digest. */
};

/**
 * @brief Size in bytes of the buffer a validation context keeps the manifest
 *        digest in.
 *
 * The width of the format's hash fields, so it holds the digest of any hash
 * the format defines and the context does not change size when a build
 * enables a wider one.
 */
#define OCA_MANIFEST_DIGEST_BUFFER_SIZE 64u

/* ------------------------------------------------------------------ */
/* Validation context                                                 */
/*                                                                    */
/* What a validation ESTABLISHED, carried across the check sequence.  */
/* The library holds no state between calls, so a later stage asking  */
/* "was this manifest authenticated?" can only be answered if an      */
/* earlier stage wrote it down.                                       */
/* ------------------------------------------------------------------ */



/**
 * @brief What a validation ESTABLISHED, carried across the check sequence.
 *
 * Caller-allocated, one per validation. Zero-initialised means "nothing
 * established", which is the safe default: a consumer that never ran a check
 * sees exactly what one whose check failed would see.
 *
 * Holds no device-read values by design, and one value computed from the
 * manifest: the digest of its signed region. Everything else records what this
 * validation DID, not what it SAW, so a faulted read cannot be carried forward
 * into the very check meant to catch it. The digest is carried forward on
 * purpose, to the signature check, which is the check that judges it. See
 * `manifest_digest`.
 *
 * Not shareable between concurrent validations.
 *
 * `secure_boot_enabled` is a REFERENCE, not a cached answer. Every check that
 * consumes it re-derives the determination immediately before acting and
 * requires the two to agree — see oca_secure_boot_confirm(). A record that has
 * gone stale, by fault or by an unstable reporter, fails the validation rather
 * than deciding it. The class enforcement words and the skip words are
 * references on the same terms: each is confirmed, against the manifest or the
 * device it was taken from, by the check that acts on it.
 *
 * @warning `secure_boot_enabled` and `secure_boot_authenticated` are
 *          INDEPENDENT. Reading one to infer the other defeats the point — see
 *          oca_check_payload_encryption_policy().
 * @warning Every flag below means nothing until `secure_boot_determined` reads
 *          OCA_SECURE_TRUE. The digest record is apart from that: the manifest
 *          hash check writes it, and it is meaningful while
 *          `manifest_digest_type` names a hash.
 */
typedef struct oca_validation_context {
    /** A secure-boot determination has run and settled this context.
     *
     *  Set by oca_determine_secure_boot(), and by nothing else. Set LAST within
     *  it, after the values it vouches for, so it is never observable over a
     *  half-written record.
     *
     *  This exists so a check can tell "secure boot is not in force, so I am
     *  correctly a no-op" from "nobody has asked yet, and I am about to wave a
     *  manifest through on the strength of a field nothing wrote". Those are
     *  identical without it, and the second is a silent bypass: a hand-composed
     *  sequence that omitted the determination would pass the signature,
     *  revocation, and anti-rollback checks by doing none of them. */
    oca_secure_bool_t secure_boot_determined;
    /** Secure boot is in force for this boot. Says nothing about whether a
     *  signature was actually checked. */
    oca_secure_bool_t secure_boot_enabled;
    /** This body is the OCA-Classic variant.
     *
     *  One of a complementary PAIR with `manifest_is_pqc`, decided once by
     *  oca_determine_secure_boot() from the resolved variant descriptor and
     *  held to two invariants in any settled context: exactly one of the pair
     *  is TRUE, and the two are always opposite patterns. The secure-bool
     *  values are bitwise complements, so an intact pair XORs to all-ones and
     *  no single corrupted word can produce a coherent one. The confirm every
     *  gated check runs re-derives the variant class and refuses a record
     *  that disagrees with the body or violates the pair — so a consumer that
     *  only needs the class reads these rather than re-resolving the
     *  variant. */
    oca_secure_bool_t manifest_is_classic;
    /** This body is the OCA-PQC variant — the other half of the pair,
     *  recorded on the same terms as `manifest_is_classic`. Every PQC code
     *  path engages only when this is exactly TRUE. */
    oca_secure_bool_t manifest_is_pqc;
    /** This manifest is verified by its classical signature.
     *
     *  The manifest's secure_boot_classic bit, recorded by
     *  oca_determine_secure_boot() in the same consultation that decided
     *  `secure_boot_enabled`, so the enforcement a later check acts on is the
     *  one the determination actually observed. Meaningful only while secure
     *  boot is in force.
     *
     *  The per-class checks re-read the manifest bit and refuse a record that
     *  disagrees with it, for the same reason the determination itself is
     *  confirmed at time of use: a single corrupted word must not be able to
     *  downgrade a hybrid manifest to single-class verification. */
    oca_secure_bool_t secure_boot_enforce_classic;
    /** This manifest is verified by its PQC signature.
     *
     *  The manifest's secure_boot_pqc bit, recorded exactly as
     *  `secure_boot_enforce_classic` is. When both are TRUE the manifest is
     *  hybrid-signed and BOTH signatures must verify — the policy is a logical
     *  AND, never or-else. */
    oca_secure_bool_t secure_boot_enforce_pqc;
    /** The classical ROOT key was checked against the device's trust anchor
     *  and accepted.
     *
     *  Set by oca_check_root_key_authorized(), and only after
     *  cb->is_key_authorized returned OCA_OK for the classical key — never
     *  optimistically ahead of the call. Read by oca_check_signature(), which
     *  refuses to exercise a key this does not vouch for.
     *
     *  Recorded rather than merely returned because the ordering is the security
     *  property. Authorization before verification only means something if
     *  verification cannot happen without it, and a hand-composed sequence that
     *  omitted the authorization check would otherwise verify against a key
     *  nothing had ever vouched for. This makes that sequence fail instead.
     *
     *  Distinct from `secure_boot_authenticated`: this says the key was one the
     *  device trusts, that says a signature by it verified. Both are required,
     *  and neither implies the other. */
    oca_secure_bool_t secure_boot_key_authorized_classic;
    /** The PQC ROOT key was checked against the device's PQC trust anchor and
     *  accepted.
     *
     *  The PQC counterpart of `secure_boot_key_authorized_classic`, recorded on
     *  the same terms. Kept separate because a hybrid manifest verifies each
     *  class against its own anchor: one flag cannot say which family vouched,
     *  and the signature check must refuse a PQC verify the PQC anchor never
     *  approved even while the classical anchor has. */
    oca_secure_bool_t secure_boot_key_authorized_pqc;
    /** The manifest's signatures were checked against the device's signature
     *  posture and meet it.
     *
     *  Set by oca_check_signature_posture(), and only after both the device's
     *  signature class revocation and cohort enforcement state were read and
     *  satisfied. Read by oca_check_signature(), which refuses to verify a
     *  manifest this does not vouch for — so a hand-composed sequence that
     *  skipped the posture check cannot verify one that relies on a disabled
     *  algorithm, or lacks a demanded cohort. */
    oca_secure_bool_t secure_boot_posture_met;
    /** The manifest declares a classical signature that is not verified,
     *  because the device has disabled the whole classical group.
     *
     *  Set by oca_check_signature_posture(), and only when the classical class
     *  is enforced and the device's signature class revocation holds the
     *  intact classical group code. Read by oca_check_signature(), which does
     *  not verify a class this records as skipped once the device confirms
     *  the record.
     *
     *  A reference, as `secure_boot_enabled` is, and never enough on its own.
     *  Before it acts on a skip, the signature check reads the device's class
     *  revocation again and refuses a record the device does not confirm. It
     *  then leaves the signature unverified only while this record and its
     *  own word from that second read both hold the exact OCA_SECURE_TRUE
     *  pattern. Its verdict requires the two to match, and the device's group
     *  code to be intact. One corrupted word, here or there, cannot turn a
     *  hybrid manifest into a single-signature one.
     *
     *  Only the verification is left out. The key of a skipped signature is
     *  still authorized and still checked for revocation. */
    oca_secure_bool_t secure_boot_skip_classic;
    /** The manifest declares a PQC signature that is not verified, because the
     *  device has disabled the whole PQC group. The PQC counterpart of
     *  `secure_boot_skip_classic`, recorded on the same terms. */
    oca_secure_bool_t secure_boot_skip_pqc;
    /** A signature check actually ran and passed. Set only after the verify
     *  callback returned OCA_OK, never optimistically ahead of the call.
     *
     *  Read by oca_check_authentication_complete(). That check requires this
     *  word, `secure_boot_posture_met` and the key authorization word of each
     *  declared class before a stage passes or acts on the manifest. */
    oca_secure_bool_t secure_boot_authenticated;
    /** The device asserted itself definitively non-secure-boot. Records WHY the
     *  determination came back as it did, which `secure_boot_enabled` alone
     *  cannot say: "not in force because the device is provisioned that way"
     *  and "not in force because nothing established otherwise" have different
     *  remedies but boot identically.
     *
     *  Independent of `secure_boot_enabled`, in both directions. TRUE alongside
     *  `secure_boot_enabled` TRUE is legitimate and worth reading: a part
     *  provisioned as non-secure is being asked to run a manifest built for
     *  secure parts, and the manifest wins. */
    oca_secure_bool_t secure_boot_device_disabled;
    /** The manifest stage ran for this manifest, and every one of its checks
     *  passed.
     *
     *  Written by oca_validate_manifest(), and so by oca_validate(). It is not
     *  a stored OCA_SECURE_TRUE. The stage records the result of each check
     *  before it tests that result, and works this word out from the record
     *  at its end. A check whose refusal did not stop the stage therefore
     *  leaves a word that is not OCA_SECURE_TRUE. The stage clears the word
     *  on entry, with the rest of the context.
     *
     *  oca_validation_verdict() requires it. The payload stage and the commit
     *  do not, so a sequence of checks composed by hand can still be followed
     *  by either. Such a sequence leaves this word clear, and has no verdict
     *  to test. */
    oca_secure_bool_t manifest_verified;
    /** The payload stage ran for this manifest and passed. Every check of the
     *  declared payload passed, or the manifest declares no payload.
     *
     *  Written by oca_check_payload_at(), and so by oca_check_payload() and
     *  oca_validate(). It is not a stored OCA_SECURE_TRUE. The stage works it
     *  out from the result of each check it ran, so a check whose refusal did
     *  not stop the stage leaves a word that is not OCA_SECURE_TRUE. The stage
     *  clears the word on entry, and oca_validate_manifest() clears it with
     *  the rest of the context.
     *
     *  It says nothing about the manifest's authentication. Read it through
     *  oca_validation_verdict(), which requires the other words as well. */
    oca_secure_bool_t payload_verified;
    /** The digest of the signed region, as the hash callback computed it for
     *  oca_check_manifest_hash(). Kept so that oca_check_signature() can hand
     *  it to the verifier, and the region is hashed once.
     *
     *  It is what the callback wrote. It is never the manifest_hash field,
     *  which lies outside the signed region and holds whatever its author
     *  chose. A wrong digest makes the signature fail. Two values would not:
     *  the digest of another signed manifest, and a digest a signature can be
     *  forged for. So oca_validation_context_init() and
     *  oca_check_manifest_hash() fill the buffer with a fixed non-zero byte
     *  before the callback writes it, and oca_check_signature() hands the
     *  digest over only under the conditions it states.
     *
     *  A build without secure boot has no verifier to hand it to. There the
     *  buffer is only where the hash callback writes, and no hash type or
     *  body is ever recorded for it.
     *
     *  Meaningful only while `manifest_digest_type` names a hash. */
    uint8_t manifest_digest[OCA_MANIFEST_DIGEST_BUFFER_SIZE];
    /** The hash `manifest_digest` is a digest of: the manifest's
     *  manifest_hash_type. Zero, a value the format reserves, while no digest
     *  is recorded.
     *
     *  Set by oca_check_manifest_hash() once the digest has matched the
     *  manifest_hash field, and cleared by it on entry, so a check that
     *  refuses leaves no digest recorded. Cleared again by
     *  oca_check_signature() when it hands the digest to a verifier. */
    oca_hash_type_t manifest_digest_type;
    /** The body `manifest_digest` was computed from: the pointer
     *  oca_check_manifest_hash() was given. NULL while no digest is recorded.
     *
     *  oca_check_signature() compares it with the pointer it is given, one of
     *  the conditions it states for handing the digest over. Set and cleared
     *  with `manifest_digest_type`. It names where the bytes were, not what
     *  they were: a buffer rewritten between the two checks is not noticed
     *  here. */
    const uint8_t *manifest_digest_body;
} oca_validation_context_t;

/**
 * @brief Reset a validation context to "nothing established".
 *
 * Call before each validation. Reusing a context without this carries the
 * previous run's verdict forward, which is how a failed validation can be made
 * to look authenticated.
 *
 * @param[out] ctx  Context to reset. Every flag becomes OCA_SECURE_FALSE,
 *                  including `secure_boot_determined` — a reset context is one
 *                  no determination has settled, which is why every check that
 *                  consumes the determination refuses one. No digest is
 *                  recorded and no body is named for one. In a build with
 *                  secure boot the digest buffer is filled with a fixed
 *                  non-zero byte. NULL is tolerated and does nothing.
 */
void oca_validation_context_init(oca_validation_context_t *ctx);

/* ------------------------------------------------------------------ */
/* Identifying a manifest before committing to a full read            */
/*                                                                    */
/* A consumer must know the variant before it knows how many bytes to */
/* copy. This answers that from a 20-byte head.                       */
/*                                                                    */
/* No cryptography, authenticates nothing — which is what makes it    */
/* the one operation safe to run against a mapped flash window.       */
/* Everything it reports is re-derived from the copied bytes by the   */
/* validation path.                                                   */
/*                                                                    */
/* See INTEGRATION.md, "The staged flow".                             */
/* ------------------------------------------------------------------ */

/** @brief manifest_identifier width, excluding the NULL this API appends. */
#define OCA_MANIFEST_IDENTIFIER_LEN  8u

/**
 * @brief Head bytes oca_manifest_peek() requires.
 *
 * Covers magic(0..4), identifier(4..12), version(12..16), and
 * manifest_length(16..20). Pinned to the layout by a compile-time check in
 * parser.c.
 */
#define OCA_MANIFEST_PEEK_MIN  20u

/**
 * @brief What a 20-byte manifest head reveals before anything is authenticated.
 *
 * Enough to size the copy a staged consumer is about to make, and to log what
 * it found. Nothing here is trustworthy — no cryptography has run — and every
 * field is re-derived from the copied bytes by the validation path.
 */
typedef struct oca_manifest_peek {
    /** Bytes to copy for the full body, derived from the MAGIC — not from the
     *  manifest's self-declared length, which is untrusted here. Size your read
     *  from this field. */
    size_t      body_size;
    /** manifest_length as read. Informational: log it, never size from it.
     *  oca_check_manifest_length() confirms it once the body is authenticated. */
    uint32_t    declared_length;
    uint16_t    version_major;   /**< Manifest format major version, as read. */
    uint16_t    version_minor;   /**< Manifest format minor version, as read. */
    /** "OCA-Classic" / "OCA-PQC". Static lifetime, never NULL. For logging; a
     *  consumer that must refuse a variant turns it off in `[variants]` of the
     *  build configuration, after which this reports
     *  OCA_FAIL_UNSUPPORTED_VARIANT instead. */
    const char *variant_name;
    /** NUL-terminated, trailing NULs and spaces trimmed, non-printable bytes
     *  replaced with '?' — unauthenticated data headed for a log. */
    char        identifier[OCA_MANIFEST_IDENTIFIER_LEN + 1u];
} oca_manifest_peek_t;

/**
 * @brief Identify a manifest and learn its body size from a 20-byte head.
 *
 * A staged consumer must know the variant before it knows how many bytes to
 * copy inward. This answers that without cryptography and without trusting the
 * manifest's self-declared length.
 *
 * Because it authenticates nothing, this is the one operation safe to run
 * against a mapped flash window an attacker can still reach. Everything it
 * reports is re-derived from the copied bytes by the validation path, so a
 * tampered head can misdirect the copy but cannot survive validation.
 *
 * Reads at most OCA_MANIFEST_PEEK_MIN bytes and never past `head_len`.
 *
 * @param[in]  head      First bytes of the manifest as stored.
 * @param[in]  head_len  Bytes readable at @p head. May exceed the minimum.
 * @param[out] out       Filled on success; untouched on failure.
 * @retval OCA_OK                        Head parsed; @p out is populated.
 * @retval OCA_FAIL_INVALID_ARG          @p head or @p out was NULL.
 * @retval OCA_FAIL_TRUNCATED            @p head_len is below OCA_MANIFEST_PEEK_MIN.
 * @retval OCA_FAIL_MAGIC                Magic matches no known variant.
 * @retval OCA_FAIL_UNSUPPORTED_VARIANT  Magic names a variant compiled out of this build.
 * @return Otherwise the failure reported by resolving the magic.
 */
oca_result_t oca_peek_manifest(const uint8_t *head, size_t head_len,
                               oca_manifest_peek_t *out);

/* ------------------------------------------------------------------ */
/* Addressing types                                                   */
/* ------------------------------------------------------------------ */

/**
 * @brief Which hardware identity field a check addresses.
 *
 * Selects the identity the library asks the integrator for and compares against
 * the manifest's constraint. The three form a containment hierarchy — a chiplet
 * sits in a package, a package in a system — and a manifest may constrain any
 * combination of them independently.
 */
typedef uint16_t oca_id_kind_t;

/** @brief The values of oca_id_kind_t. */
enum oca_id_kind {
    OCA_ID_CHIPLET = 0,  /**< Per-die identity. */
    OCA_ID_PACKAGE = 1,  /**< Identity of the package the die is assembled into. */
    OCA_ID_SYSTEM  = 2   /**< Identity of the board or system. */
};

/**
 * @brief Which level's lifecycle state a check addresses.
 *
 * Mirrors oca_id_kind_t's hierarchy. Kept as a distinct type rather than reused
 * because the two are read through different callbacks and a mix-up would
 * compare a lifecycle state against an identity constraint.
 */
typedef uint16_t oca_lifecycle_level_t;

/** @brief The values of oca_lifecycle_level_t. */
enum oca_lifecycle_level {
    OCA_LIFECYCLE_LEVEL_CHIPLET = 0,  /**< Per-die lifecycle state. */
    OCA_LIFECYCLE_LEVEL_PACKAGE = 1,  /**< Package-level lifecycle state. */
    OCA_LIFECYCLE_LEVEL_SYSTEM  = 2   /**< System-level lifecycle state. */
};

/**
 * @brief Which level's version a range check addresses.
 *
 * Mirrors oca_id_kind_t's hierarchy, for the same reason oca_lifecycle_level_t
 * does: a separate type keeps the three level types from being interchanged.
 */
typedef uint16_t oca_version_level_t;

/** @brief The values of oca_version_level_t. */
enum oca_version_level {
    OCA_VERSION_LEVEL_CHIPLET = 0,  /**< Per-die version. */
    OCA_VERSION_LEVEL_PACKAGE = 1,  /**< Package-level version. */
    OCA_VERSION_LEVEL_SYSTEM  = 2   /**< System-level version. */
};

/**
 * @brief Lifecycle state a device reports for a given level.
 *
 * The values are the manifest's own lifecycle encoding, so a reported state is
 * compared directly against the manifest's permitted set with no translation.
 */
typedef uint16_t oca_lifecycle_token_t;

/** @brief The values of oca_lifecycle_token_t. */
enum oca_lifecycle_token {
    OCA_LIFECYCLE_TEST_DEV    = 0,     /**< Test or development part. */
    OCA_LIFECYCLE_PROD        = 1,     /**< Production. */
    OCA_LIFECYCLE_PROD_END    = 2,     /**< End of production life. */
    OCA_LIFECYCLE_RMA_SIP     = 3,     /**< Returned for analysis, system-in-package. */
    OCA_LIFECYCLE_RMA_CHIPLET = 4,     /**< Returned for analysis, chiplet. */
    OCA_LIFECYCLE_PROD_DBG_1  = 5,     /**< Production with debug level 1 enabled. */
    OCA_LIFECYCLE_PROD_DBG_2  = 6,     /**< Production with debug level 2 enabled. */
    /** The device could not report a state. Never satisfies a manifest
     *  constraint — an unreadable lifecycle fails the check rather than being
     *  treated as permissive. */
    OCA_LIFECYCLE_UNKNOWN     = 0xFF
};

/**
 * @brief Outcome of a hardware-readback callback.
 *
 * Separate from oca_result_t because these report whether the integrator could
 * supply a value, not whether a manifest check passed.
 *
 * @note The library treats OCA_HW_UNAVAILABLE as a hard failure, never as
 *       "constraint not applicable". A device that cannot report its identity
 *       must not boot a manifest that constrains it.
 */
typedef uint16_t oca_hw_result_t;

/** @brief The values of oca_hw_result_t. */
enum oca_hw_result {
    OCA_HW_OK          = 0x561D,  /**< Value supplied. A pattern, not zero. */
    OCA_HW_UNAVAILABLE = 1,  /**< Caller cannot supply this value (e.g. CLI flag absent). */
    OCA_HW_ERROR       = 2   /**< Read was attempted and failed. */
};

/**
 * @brief Signature algorithm family a key, signature, or device state belongs to.
 *
 * The device maintains classic and PQC state separately, so a key revoked or
 * authorized in one family says nothing about a key in the other. Carried on
 * every oca_crypto_blob_t so a callback knows which anchor family or crypto
 * backend to consult without interpreting primitive bytes — the classical and
 * PQC signature_type value spaces both reserve 0xF0+ for integrators, so the
 * primitive value alone cannot distinguish the families there.

 */
typedef uint16_t oca_key_algorithm_t;

/** @brief The values of oca_key_algorithm_t. */
enum oca_key_algorithm {
    OCA_KEY_ALGO_CLASSIC = 0,  /**< The RSA / ECDSA family. */
    OCA_KEY_ALGO_PQC     = 1   /**< The post-quantum family (ML-DSA / SLH-DSA). */
};

/* ------------------------------------------------------------------ */
/* Crypto blob descriptor                                             */
/* ------------------------------------------------------------------ */

/**
 * @brief Which kind of cryptographic blob a descriptor refers to.
 *
 * Lets one descriptor type carry both operands of a signature check while
 * keeping them distinguishable to the verifying callback.
 */
typedef uint16_t oca_blob_kind_t;

/** @brief The values of oca_blob_kind_t. */
enum oca_blob_kind {
    OCA_BLOB_PUBLIC_KEY = 1,  /**< The public key the signature is checked against. */
    OCA_BLOB_SIGNATURE  = 2   /**< The signature over the signed region. */
};

/**
 * @brief Encoding of a signature or public-key blob.
 *
 * As recorded in the manifest's signature_encoding_classic /
 * public_key_encoding_classic byte.
 *
 * THE ENUMERATOR VALUES ARE THE ON-DISK BYTE VALUES. A manifest byte reaches
 * oca_crypto_blob_t::encoding with no translation, the same convention
 * oca_primitive_type_t follows for signature_type_classic.
 *
 * Two consequences worth keeping in mind before editing this enum:
 *
 *   - 0x00 means the field was never populated — a secure_boot = 0 bundle
 *     zeroes the signing fields. It does NOT mean "raw", which is 0x02; a
 *     raw encoding of 0 would alias "unset" onto a real encoding.
 *   - oca_encoding_t is a uint16_t, so any byte is a value it can hold. Every
 *     value the packer can emit has an enumerator here, so a callback can
 *     name it.
 *
 * @note A drift test fails if these values diverge from the packer's
 *       OcaClassicSignatureEncoding / OcaClassicPublicKeyEncoding. That test
 *       parses this enum line by line and expects nothing after the value, so
 *       each enumerator below documents itself on the PRECEDING line rather
 *       than with a trailing comment.
 */
typedef uint16_t oca_encoding_t;

/** @brief The values of oca_encoding_t. */
enum oca_encoding {
    /** Field never populated. Not an encoding — see the warning above. */
    OCA_ENCODING_UNSET  = 0x00,
    /** ASN.1 DER. */
    OCA_ENCODING_DER    = 0x01,
    /** Raw bytes, in the algorithm's own byte order (big-endian). */
    OCA_ENCODING_RAW    = 0x02
};

/**
 * @brief Signature primitive named by the manifest's signature_type_classic
 *        or signature_type_pqc byte.
 *
 * As with oca_encoding_t, the enumerator values are the on-disk byte values and
 * a manifest byte reaches oca_crypto_blob_t::primitive_type untranslated. The
 * numbering is the format's, which is why it is not contiguous. The classical
 * values (0x01, 0x05, 0x06) and the PQC values (0x31+) come from two different
 * manifest fields with two different value spaces; the blob's key_algorithm
 * says which space a value is from, which matters because both spaces reserve
 * 0xF0+ for integrators.
 */
typedef uint16_t oca_primitive_type_t;

/** @brief The values of oca_primitive_type_t. */
enum oca_primitive_type {
    /** No primitive — the signing fields are unpopulated. */
    OCA_PRIMITIVE_NONE                     = 0x00,
    OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256 = 0x01,  /**< RSA-3072, PKCS#1 v1.5, SHA-256. */
    OCA_PRIMITIVE_ECDSA_P256_SHA256        = 0x05,  /**< ECDSA P-256, SHA-256. */
    OCA_PRIMITIVE_ECDSA_P384_SHA384        = 0x06,  /**< ECDSA P-384, SHA-384. */
    OCA_PRIMITIVE_ML_DSA_44                = 0x31,  /**< FIPS 204 ML-DSA-44. */
    OCA_PRIMITIVE_ML_DSA_65                = 0x32,  /**< FIPS 204 ML-DSA-65. */
    OCA_PRIMITIVE_ML_DSA_87                = 0x33,  /**< FIPS 204 ML-DSA-87. */
    OCA_PRIMITIVE_SLH_DSA_SHA2_128S        = 0x51,  /**< FIPS 205 SLH-DSA-SHA2-128s. */
    OCA_PRIMITIVE_SLH_DSA_SHA2_192S        = 0x52,  /**< FIPS 205 SLH-DSA-SHA2-192s. */
    OCA_PRIMITIVE_SLH_DSA_SHA2_256S        = 0x53,  /**< FIPS 205 SLH-DSA-SHA2-256s. */
    OCA_PRIMITIVE_SLH_DSA_SHAKE_128S       = 0x54,  /**< FIPS 205 SLH-DSA-SHAKE-128s. */
    OCA_PRIMITIVE_SLH_DSA_SHAKE_192S       = 0x55,  /**< FIPS 205 SLH-DSA-SHAKE-192s. */
    OCA_PRIMITIVE_SLH_DSA_SHAKE_256S       = 0x56   /**< FIPS 205 SLH-DSA-SHAKE-256s. */
};

/**
 * @brief A signature or public-key blob, with everything needed to interpret it.
 *
 * Passed to the verify callback so the integrator's crypto backend can select
 * the right primitive and parse the bytes without re-reading the manifest.
 */
typedef struct oca_crypto_blob {
    /** The blob bytes. Point into the manifest body; valid only as long as it is. */
    const uint8_t       *bytes;
    /** Size of the manifest FIELD holding the blob, which for a DER-encoded
     *  value is generally larger than the encoded content. */
    size_t               field_length;
    /** Valid bytes at the start of @c bytes: the manifest's own size field for
     *  this blob (signature_size_* or public_key_size_*), held to the declared
     *  algorithm and encoding as oca_check_signing_description() holds it. The
     *  blob is built from that same read of the field, so this is the length
     *  that was checked even if the body has changed since. Exact for
     *  every raw value and for a DER public key, whose DER must occupy all of
     *  it; for a DER ECDSA signature it is the algorithm's maximum DER length,
     *  and the DER framing gives the encoded length within it. Read no further
     *  than this: the rest of the field is zero padding, which the library has
     *  confirmed. */
    size_t               length;
    oca_blob_kind_t      kind;            /**< Whether this is the key or the signature. */
    oca_encoding_t       encoding;        /**< How @c bytes is encoded. */
    oca_primitive_type_t primitive_type;  /**< Which signature primitive applies. */
    /** Which algorithm family the blob belongs to — the classical fields or the
     *  PQC fields. Says which anchor family an authorization consults and which
     *  backend a verify dispatches to; @c primitive_type alone cannot, because
     *  both families reserve 0xF0+ for integrator-defined primitives. */
    oca_key_algorithm_t  key_algorithm;
} oca_crypto_blob_t;

/* ------------------------------------------------------------------ */
/* Payload decryption descriptor                                      */
/* ------------------------------------------------------------------ */

/**
 * @brief Cipher named by the manifest's encryption_type byte.
 *
 * As with the other on-disk types here, the values ARE the byte values.
 */
typedef uint16_t oca_encryption_type_t;

/** @brief The values of oca_encryption_type_t. */
enum oca_encryption_type {
    OCA_ENCRYPTION_TYPE_NONE        = 0x00,  /**< No encryption. */
    OCA_ENCRYPTION_TYPE_AES_128_CBC = 0x01,  /**< AES-128-CBC. */
    OCA_ENCRYPTION_TYPE_AES_256_CBC = 0x02   /**< AES-256-CBC. */
};

/**
 * @brief Key derivation function named by encryption_key_derivation_function.
 *
 * As with the other on-disk types here, the values ARE the field's values. Only
 * the functions a build can enable are listed; the decryption callback is never
 * handed any other.
 */
typedef uint16_t oca_kdf_t;

/** @brief The values of oca_kdf_t. */
enum oca_kdf {
    OCA_KDF_SP800_108_HMAC_SHA256 = 0x0001  /**< NIST SP 800-108r1 counter mode, HMAC-SHA-256. */
};

/**
 * @brief Where a payload's input key comes from, as input_key_source names it.
 *
 * The values ARE the three-bit field's values. Only the sources a build can
 * enable are listed; the decryption callback is never handed any other.
 */
typedef uint16_t oca_key_source_t;

/** @brief The values of oca_key_source_t. */
enum oca_key_source {
    /** A provisioned secret, chosen by encryption_shared_secret_select. */
    OCA_KEY_SOURCE_PRESHARED = 0x1
};

/**
 * @brief Everything the payload-decryption callback reads, in one place.
 *
 * Follows the same principle as oca_crypto_blob_t: a callback should not have to
 * reach back into the manifest to interpret its own arguments. Every value the
 * operation needs is a named field here, so nothing is derived by offsetting
 * from another field, and nothing requires indexing into the manifest body.
 *
 * Named fields rather than a flat argument list for one further reason: @c iv
 * and @c kdf_input are both @c const @c uint8_t* and would be silently
 * transposable as positional arguments, which no compiler would catch and which
 * would produce a wrong key rather than an error.
 *
 * All of it is read-only to the callback. Every field is either held by the
 * library already or read out of the manifest's signed region, and the callback
 * is reached only after that region has been authenticated.
 */
typedef struct oca_decrypt_input {
    /** Stored ciphertext, already verified against the manifest's payload_hash
     *  before this callback is reached. */
    const uint8_t         *ciphertext;
    /** Length of @c ciphertext. Guaranteed non-zero and a whole number of
     *  the cipher's blocks: the library enforces that shared block-mode
     *  invariant so each backend does not have to re-check it. */
    size_t                 ciphertext_len;
    /** 16-byte AES-CBC initialisation vector. Points into the MANIFEST BODY,
     *  never the payload, which is what makes decrypting in place over the
     *  ciphertext safe. */
    const uint8_t         *iv;
    /** 64-byte KDF context. Also in the manifest body, same reasoning. */
    const uint8_t         *kdf_input;
    /** Which cipher the manifest names. Only a cipher the build enables reaches
     *  here: the library refuses any other before invoking the callback. */
    oca_encryption_type_t  cipher;
    /** How the manifest says to derive the payload key from the input key.
     *  Only a function the build enables reaches here. */
    oca_kdf_t              kdf;
    /** Where the manifest says the input key comes from. Only a source the
     *  build enables reaches here. */
    oca_key_source_t       key_source;
    /** Which provisioned secret the manifest selects, 1 to 8. The library
     *  refuses every other value, which the format reserves, before invoking
     *  the callback.
     *
     *  An INDEX, never a secret. Resolving it against the part's key store is
     *  the callback's job, which is precisely why no key material crosses this
     *  boundary in either direction. A slot this part holds no secret for is
     *  reported with OCA_FAIL_NO_PROVISIONED_SECRET. */
    uint16_t               secret_select;
} oca_decrypt_input_t;

/**
 * @brief Where the validated plaintext payload is, and how long it is.
 *
 * The payload entry points report this so a Consumer can reach the images
 * without the decryption callback having to smuggle the pointer out for itself.
 *
 * Written ONLY when validation succeeded — after the TOC structural pass, the
 * payload hash chain, and every per-entry image hash have all passed. On any
 * failure the struct is left untouched, so a caller cannot act on a location the
 * library had not finished checking.
 *
 * A manifest that declares no payload has no region to report. A validation
 * of one that succeeds writes an empty region, @c bytes NULL and @c len zero,
 * so a location an earlier validation left in the struct is not taken for
 * this manifest's payload.
 *
 * The bytes are not the library's: for an encrypted payload this is whatever
 * address the decryption callback returned (possibly the ciphertext's own, when
 * decrypting in place), and for a cleartext payload it is inside the caller's
 * own buffer. Only the knowledge of where they are is being handed back.
 */
typedef struct oca_payload_plaintext {
    /** First byte of the plaintext payload region — the PTOC header. NULL
     *  when the manifest declares no payload. */
    const uint8_t *bytes;
    /** Bytes readable at @c bytes. For an encrypted payload this is the
     *  recovered length the callback reported, normally SHORTER than the stored
     *  ciphertext because PKCS#7 padding was removed. Zero when the manifest
     *  declares no payload. */
    size_t         len;
} oca_payload_plaintext_t;

/* ------------------------------------------------------------------ */
/* Callback table                                                     */
/* ------------------------------------------------------------------ */

/**
 * @brief The callback table, forward-declared.
 *
 * Every check takes a @c const pointer to one of these, and several of the
 * table's own members take types declared below it, so the name has to exist
 * before the definition. See @c struct @c oca_callbacks for the contract.
 */
typedef struct oca_callbacks oca_callbacks_t;

/**
 * @brief What a signature is over, as the verify callback receives it.
 *
 * The signed region is always given. Its digest is given when the library
 * holds the one the signature is over, so the region need not be hashed again.
 * oca_check_signature() states when that is.
 *
 * The digest is the one the hash callback computed over the region. It is
 * never the manifest_hash field. The structure, and the digest it points to,
 * are valid only until the callback returns: the digest lies in the caller's
 * validation context.
 */
typedef struct oca_signed_message {
    const uint8_t *region;      /**< The signed region. */
    size_t         region_len;  /**< Length of @c region in bytes. */
    const uint8_t *digest;      /**< The digest of @c region under the hash the
                                     signature's primitive type names; NULL
                                     when the library holds none. */
    size_t         digest_len;  /**< Length of @c digest, which is that hash's
                                     digest size; 0 when @c digest is NULL. */
    oca_hash_type_t digest_type; /**< The hash @c digest is a digest of: the
                                     manifest's manifest_hash_type. 0, which
                                     the format reserves, when @c digest is
                                     NULL. */
} oca_signed_message_t;

/**
 * @brief The operations the library delegates to the integrator.
 *
 * Everything the library cannot do itself: cryptography, hardware readback, and
 * device-state access. Populate with memset() first, then assign what you
 * implement. A NULL member is a valid state, not a stub to fill in — a check
 * that needs one fails with OCA_FAIL_CALLBACK_UNAVAILABLE rather than passing.
 *
 * Each member takes only what its operation reads, and the table holds function
 * pointers only. State your implementation needs of its own — an engine handle,
 * a key-store session — lives in your image, not here: a slot on this table is
 * reachable by every callback, so one callback's state becomes another's.
 * Where a callback needs more input than a few arguments, it receives a type
 * the library declares and fills (oca_crypto_blob_t, oca_signed_message_t,
 * oca_decrypt_input_t).
 */
struct oca_callbacks {
    /**
     * @brief Compute a digest with the algorithm the manifest names.
     *
     * Called for the manifest hash (manifest_hash_type), and for the payload
     * hash, the payload hash chain and every TOC entry hash
     * (payload_hash_type), so it is by far the hottest callback in the
     * library. It must be re-entrant with respect to the library, which keeps
     * no state between calls.
     *
     * The library asks only for a hash its build enables, and @p digest_len is
     * always that algorithm's digest size. A backend that implements fewer
     * hashes than the build enables reports the rest with
     * OCA_FAIL_CALLBACK_UNAVAILABLE.
     *
     * The digest computed for the manifest hash is part of authentication:
     * it is the digest a classical signature is verified against (see
     * oca_check_signature()). So the callback must return the digest of the
     * bytes it was given in this call, or a failure. A backend that can
     * return the result of an earlier operation, because a fault skipped the
     * start of this one or its wait for completion, hands the verifier the
     * digest of the earlier message. Clear the engine's result once it is
     * read, and tie its completion to the operation in hand.
     *
     * Every digest buffer holds a fixed non-zero byte when the callback is
     * handed it. A callback that reports success without writing leaves that
     * value to be compared, and not a digest computed earlier.
     *
     * @param[in]  type        Which digest to compute: the manifest's
     *                         manifest_hash_type or payload_hash_type.
     * @param[in]  msg         Bytes to digest.
     * @param[in]  msg_len     Length of @p msg. May be zero.
     * @param[out] out_digest  Receives exactly @p digest_len bytes, and never
     *                         more. For the manifest hash it is a buffer of
     *                         OCA_MANIFEST_DIGEST_BUFFER_SIZE bytes, in the
     *                         validation context the check was given.
     * @param[in]  digest_len  The digest size of @p type.
     * @retval OCA_OK                        Digest written.
     * @retval OCA_FAIL_CALLBACK_UNAVAILABLE No implementation is wired for
     *                                       @p type.
     */
    oca_result_t (*hash)(
        oca_hash_type_t type,
        const uint8_t *msg, size_t msg_len,
        uint8_t *out_digest, size_t digest_len);

    /**
     * @brief Verify a signature over the manifest's signed region.
     *
     * The library has already decided which key slot applies and confirmed it
     * is not revoked; this callback performs only the cryptographic operation.
     * Both blobs carry their own encoding, primitive type, and algorithm
     * family, so the backend need not re-read the manifest to interpret them.
     *
     * Invoked once per signature class the manifest enforces: a hybrid
     * manifest produces one call for the classical signature and one for the
     * PQC signature, and BOTH must verify — the library composes the AND, the
     * backend only ever judges the pair of blobs in front of it. The blobs'
     * key_algorithm says which family a call is about; a backend with no PQC
     * implementation returns OCA_FAIL_CALLBACK_UNAVAILABLE for
     * OCA_KEY_ALGO_PQC and the manifest fails closed.
     *
     * A classical signature is over a digest of the signed region. When
     * @c message->digest is not NULL it is that digest: verify against it and
     * do not hash the region again. A backend should still hold
     * @c message->digest_type and @c message->digest_len to the hash its
     * primitive type names, and refuse any other. When the digest is NULL,
     * hash @c message->region with that hash. A backend that cannot returns
     * OCA_FAIL_SIGNATURE_DIGEST_REQUIRED; it then accepts only a manifest
     * whose manifest_hash_type is the hash its signature is over. A PQC
     * signature is over the region itself, and its digest is always NULL.
     *
     * @param[in] signature   Signature blob and its encoding.
     * @param[in] public_key  Public-key blob and its encoding.
     * @param[in] message     What the signature is over: the signed region,
     *                        and its digest when the library holds the one
     *                        this signature is over.
     * @retval OCA_OK                        Signature verified.
     * @retval OCA_FAIL_SIGNATURE            Verification mismatch.
     * @retval OCA_FAIL_CALLBACK_UNAVAILABLE No real implementation is wired
     *                                       for this algorithm family.
     * @retval OCA_FAIL_SIGNATURE_DIGEST_REQUIRED The backend was handed no
     *                                       digest and does not hash the
     *                                       region itself.
     */
    oca_result_t (*verify_signature)(
        const oca_crypto_blob_t *signature,
        const oca_crypto_blob_t *public_key,
        const oca_signed_message_t *message);

    /**
     * @brief Derive the payload key and decrypt the payload.
     *
     * Obtain the input key from @c in->key_source — for the pre-shared source,
     * resolve @c in->secret_select against the part's provisioned secrets —
     * derive the payload key from it and @c in->kdf_input with @c in->kdf, then
     * decrypt @c in->ciphertext with @c in->cipher and @c in->iv. The library
     * hands over only what the build configuration enables: today SP 800-108r1
     * counter mode with HMAC-SHA-256 over the expanded input block, the
     * pre-shared source, and AES-CBC with PKCS#7 padding removed, the key length
     * following @c in->cipher. A backend that implements fewer reports the rest
     * with OCA_FAIL_CALLBACK_UNAVAILABLE.
     *
     * Everything the operation reads is a named field on @p in, so the callback
     * never re-reads the manifest and never needs state handed to it from
     * elsewhere. The selector is an INDEX: the library holds no secret and no
     * key material crosses this boundary in either direction.
     *
     * The library invokes this ONLY after the ciphertext payload_hash has
     * verified — never on unauthenticated bytes.
     *
     * IN-PLACE DECRYPTION IS SUPPORTED AND EXPECTED ON MEMORY-CONSTRAINED
     * TARGETS. The callback may decrypt over @c in->ciphertext and return that
     * same address as @p out_plaintext, avoiding a second full-size buffer and
     * halving peak memory. @c in->ciphertext is const-qualified only because the
     * library does not write through it; casting it back to a writable pointer
     * is legal when the underlying object is the caller's own mutable bundle
     * buffer — it is, since the caller supplied it to oca_validate(). This is
     * safe because:
     *   - payload_hash has already been verified over the ciphertext, and the
     *     library never reads the ciphertext again after this callback returns;
     *   - @c in->iv and @c in->kdf_input point into the MANIFEST BODY, not the
     *     payload, so overwriting the payload cannot clobber the derivation
     *     inputs;
     *   - oca_check_payload() is the final stage of oca_validate().
     *
     * The one cost of decrypting in place: the bundle buffer no longer holds
     * the ciphertext, so it cannot be validated a second time — payload_hash
     * covers bytes that are gone. A single-shot boot flow does not care; a
     * retry must re-read the payload from flash.
     *
     * @param[in]  in                Everything the operation reads. Read-only;
     *                               see oca_decrypt_input_t for each field and
     *                               where it comes from.
     * @param[out] out_plaintext     Receives a pointer to the recovered
     *                               plaintext, caller-owned and valid until
     *                               teardown. May alias @c in->ciphertext.
     * @param[out] out_plaintext_len Receives the recovered length. Normally
     *                               SHORTER than @c in->ciphertext_len because
     *                               PKCS#7 padding is removed — report the
     *                               recovered length, not the region size.
     * @retval OCA_OK                          Plaintext recovered.
     * @retval OCA_FAIL_NO_PROVISIONED_SECRET  No secret is provisioned for
     *                                         @c in->secret_select.
     * @retval OCA_FAIL_DECRYPT                Derivation, cipher, or padding failure.
     * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   Reserved for an unwired callback;
     *                                         a wired one reports a missing
     *                                         secret with the code above.
     */
    oca_result_t (*decrypt_payload)(
        const oca_decrypt_input_t *in,
        const uint8_t **out_plaintext, size_t *out_plaintext_len);

    /**
     * @brief Report the hardware identity value for a field.
     *
     * Invoked only when the manifest actually constrains @p field, so a
     * permissive manifest never spends a hardware read.
     *
     * @param[in]  field     Which identity to report.
     * @param[out] out       Receives the 32-byte identity value.
     * @retval OCA_HW_OK           Value written to @p out.
     * @retval OCA_HW_UNAVAILABLE  Caller cannot supply this value.
     * @retval OCA_HW_ERROR        Read attempted and failed.
     *
     * @warning The library treats OCA_HW_UNAVAILABLE as a hard failure, not as
     *          "constraint not applicable". A device that cannot report an
     *          identity the manifest constrains must not boot it.
     */
    oca_hw_result_t (*get_identity_bytes)(
        oca_id_kind_t field,
        uint8_t out[32]);

    /**
     * @brief Report the hardware's current lifecycle state for a level.
     *
     * Invoked only when the manifest constrains lifecycle at @p level. As with
     * get_identity_bytes, an unavailable answer fails the check rather than
     * waiving it.
     *
     * @param[in]  level      Which level's lifecycle state to report.
     * @param[out] out_state  Receives the state. Set OCA_LIFECYCLE_UNKNOWN
     *                        rather than leaving it untouched if the value
     *                        cannot be determined.
     * @retval OCA_HW_OK           State written to @p out_state.
     * @retval OCA_HW_UNAVAILABLE  Caller cannot supply this value.
     * @retval OCA_HW_ERROR        Read attempted and failed.
     */
    oca_hw_result_t (*get_lifecycle_state)(
        oca_lifecycle_level_t level,
        oca_lifecycle_token_t *out_state);

    /**
     * @brief Report the hardware's current version for a level.
     *
     * Invoked only when the manifest constrains a version range at @p level.
     * Both output parameters are written together; the library compares the
     * pair as a single ordered version.
     *
     * @param[in]  level      Which level's version to report.
     * @param[out] out_major  Receives the major version.
     * @param[out] out_minor  Receives the minor version.
     * @retval OCA_HW_OK           Version written.
     * @retval OCA_HW_UNAVAILABLE  Caller cannot supply this value.
     * @retval OCA_HW_ERROR        Read attempted and failed.
     */
    oca_hw_result_t (*get_version)(
        oca_version_level_t level,
        uint16_t *out_major,
        uint16_t *out_minor);

    /**
     * @brief Report whether secure boot is enforced for this boot.
     *
     * Secure boot is a global device state that may be enforced by lifecycle,
     * fuses, or other features — the manifest's secure_boot_control bit is only
     * one input, not authoritative — so this callback lets the integrator
     * report it. When it returns OCA_SECURE_TRUE, the signature,
     * ROOT-key-revocation, and anti-rollback checks all engage.
     *
     * OPTIONAL: if NULL, this input simply does not participate.
     *
     * Ranks below the manifest's bit and below is_secure_boot_disabled — see
     * oca_secure_boot_active() for the full precedence.
     *
     * Answers in oca_secure_bool_t rather than `bool` because this is a
     * fuse or life-cycle read on a part an attacker may be glitching, and in a
     * `bool` the answer that disables verification is every byte value except
     * one. Implementing it needs only lib/oca_secure_bool.h, not this header.
     *
     * @return OCA_SECURE_TRUE when secure boot is enforced for this boot,
     *         OCA_SECURE_FALSE when it is not.
     *
     * @warning Return one of the two named constants and nothing else. Anything
     *          the library cannot recognise is read as ENFORCED, on the same
     *          fail-safe reasoning as an absent callback — so a corrupted or
     *          uninitialised answer costs a boot rather than a verification.
     *          `return 1;` is such a value, and it means the opposite of what it
     *          looks like.
     */
    oca_secure_bool_t (*is_secure_boot_active)(void);

    /**
     * @brief Report whether secure boot is DEFINITIVELY DISABLED on this device.
     *
     * Settled in hardware by life-cycle state, a discrete disable fuse, or an
     * equivalent fact about the part itself.
     *
     * Only an affirmative answer carries meaning. Returning OCA_SECURE_FALSE
     * establishes nothing; the remaining inputs decide exactly as they would
     * without this callback. A part that cannot determine the answer returns
     * OCA_SECURE_FALSE.
     *
     * This is the ONLY input that can turn secure boot off. It outranks the one
     * other device-side input, is_secure_boot_active, and the library's
     * default-to-active fail-safe. It does NOT outrank the manifest's own
     * secure_boot_control bit: a manifest built for secure boot can only ever
     * boot via secure boot, and no device-side answer downgrades it.
     *
     * OPTIONAL: NULL means "no opinion", identical to the behaviour before this
     * callback existed.
     *
     * Answers in oca_secure_bool_t rather than `bool`, and here the reasoning is
     * sharper than for its sibling: this is the one input in the whole
     * determination that can turn secure boot OFF, so it is the single most
     * valuable byte on the part to glitch. In a `bool` every value except zero
     * asserts the disable. Implementing it needs only lib/oca_secure_bool.h.
     *
     * @return OCA_SECURE_TRUE only when the device affirmatively reports secure
     *         boot disabled; OCA_SECURE_FALSE otherwise, including when the
     *         answer is unknown.
     *
     * @warning Return one of the two named constants and nothing else. Only an
     *          exact OCA_SECURE_TRUE asserts the disable; every other value,
     *          corrupted or otherwise, is read as "not asserted" and leaves
     *          secure boot to the remaining inputs. That is the safe direction
     *          for this callback and the opposite of the one its sibling takes,
     *          because for both of them the unrecognised answer must be the one
     *          that keeps verification on.
     *
     * @warning Wiring this is a deployment decision that REMOVES a protection.
     *          It does not restrict what the part can boot: a manifest
     *          asserting secure boot still gets full signature verification
     *          and, with it, payload decryption — that pairing is unaffected.
     *          What it withdraws is the device's insistence that this part boot
     *          verified at all. A manifest with the control bit clear then
     *          boots unverified where is_secure_boot_active or the fail-safe
     *          would previously have refused, so anyone able to present such a
     *          manifest gets an unverified boot.
     */
    oca_secure_bool_t (*is_secure_boot_disabled)(void);

    /**
     * @brief Decide whether the manifest's ROOT key is one this device trusts.
     *
     * The trust anchor, and the only callback that can supply one. Everything
     * else about the signature is self-consistent by construction: the manifest
     * carries the public key its own signature is checked against, so
     * verification proves a private key signed this manifest and nothing about
     * whose. Answering this is what makes the difference between a valid
     * signature and an authentic manifest.
     *
     * Consulted BEFORE revocation and before any public-key operation, so an
     * unknown key is refused without being used and without paying for a
     * modexp. Revocation then narrows the authorized set further; the two are
     * different questions and are asked in that order.
     *
     * Invoked once per signature class the manifest enforces — the classical
     * key, the PQC key, or both for a hybrid manifest — each call carrying
     * that class's key and select bitmap, with the blob's key_algorithm naming
     * which anchor family to consult. A device with no PQC anchor returns
     * OCA_FAIL_ROOT_KEY_UNAUTHORIZED for OCA_KEY_ALGO_PQC and the manifest
     * fails closed.
     *
     * The library deliberately holds no opinion on how the answer is reached,
     * because the anchor is not something the format can describe: it may be a
     * key embedded in mask ROM, a digest burned into OTP, an on-die table, or a
     * chain this build does not walk. Whatever its shape, two things are the
     * implementation's to get right:
     *
     *   - **Bind the key to its selected slot.** Return OCA_OK only when the
     *     key matches the anchor of a slot whose bit is set in @p select.
     *     Revocation is decided from that bitmap, so an anchor that ignores it
     *     lets the holder of a revoked key select a different slot and boot.
     *     The library refuses an enforced class that selects no key before
     *     calling this.
     *   - **Bind the whole key.** Compare every byte the verifier will use —
     *     for a raw RSA key the exponent as well as the modulus. An anchor over
     *     the modulus alone accepts the same modulus with exponent 1, under
     *     which an RSA "signature" needs no private key.
     *
     * REQUIRED under secure boot. NULL fails closed with
     * OCA_FAIL_CALLBACK_UNAVAILABLE rather than passing, because a build that
     * forgot to wire its trust anchor must not verify anything.
     *
     * @param[in] public_key  The key from the manifest, as
     *                        oca_check_signature() will present it: @c bytes
     *                        points into the manifest body, @c field_length is
     *                        the field width, and @c encoding /
     *                        @c primitive_type say how to read it.
     * @param[in] select      The 16-byte little-endian public_key_select
     *                        bitmap, verbatim from the manifest.
     *
     * @retval OCA_OK                          The device authorizes this key.
     * @retval OCA_FAIL_ROOT_KEY_UNAUTHORIZED  It does not.
     * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   The anchor could not be read at
     *                                         all (an OTP fault, say) — distinct
     *                                         from an anchor that was read and
     *                                         did not match.
     *
     * @warning Compare in constant time. The anchor is not secret but the
     *          comparison is attacker-driven, and a byte-at-a-time exit leaks
     *          how much of a forged key matched. lib/oca_compare.h holds the
     *          folds the library uses for exactly this.
     *
     * @warning Do not fold revocation in here. Returning "unauthorized" for a
     *          revoked-but-known key loses the distinction the two result codes
     *          exist to draw, and the revocation check reads device state this
     *          one is not given.
     */
    oca_result_t (*is_key_authorized)(
        const oca_crypto_blob_t *public_key,
        const uint8_t            select[16]);

    /* Device-stored secure-boot state (consumed only when secure boot is
     * enabled). The get_* callbacks are read by the read-only revocation,
     * anti-rollback and signature posture checks, and by the commit; the
     * set_* callbacks are used ONLY by oca_commit_security_state() after a
     * successful validation. Each may be NULL where nothing calls it; a get_*
     * reader a check needs under secure boot is required there, and NULL fails
     * that check with OCA_FAIL_CALLBACK_UNAVAILABLE. Each value is the
     * little-endian field mirroring the manifest layout, so the widths differ:
     * 16 bytes for the ROOT-key revocation bitmap and the 128-bit
     * security-version flags, 8 for the two signature posture registers. */

    /**
     * @brief Read the device-stored ROOT-key revocation bitmap.
     *
     * Consulted before the selected key is used to verify anything, so a
     * revoked key is never exercised. The revocation check calls it once per
     * signature class the manifest enforces, with that class's family, and
     * the commit once per bitmap it writes. The two families' bitmaps are
     * separate device state, and an implementation that ignores @p algo would
     * apply classic revocations to PQC keys.
     *
     * Write all of @p out before returning OCA_OK. The revocation check
     * pre-fills it with every key revoked, so a reader that reports success
     * without writing fails closed there; the commit pre-fills zeros, so it
     * then writes back only the manifest's own bits.
     *
     * @param[in]  algo      Which algorithm family's state to read.
     * @param[out] out       Receives the 16-byte little-endian bitmap.
     * @retval OCA_OK  Bitmap written to @p out.
     * @return Any non-OK result fails the revocation check.
     */
    oca_result_t (*get_root_key_revocation)(
        oca_key_algorithm_t algo, uint8_t out[16]);

    /**
     * @brief Read the device-stored security-version flags.
     *
     * The anti-rollback comparison re-reads through this on every call and
     * caches nothing, so a faulted read cannot propagate into a later check.
     *
     * @param[out] out       Receives the 16-byte little-endian flag field.
     * @retval OCA_OK  Flags written to @p out.
     * @return Any non-OK result fails the anti-rollback check.
     */
    oca_result_t (*get_security_version)(
        uint8_t out[16]);

    /**
     * @brief Persist a new device-stored ROOT-key revocation bitmap.
     *
     * Called only by oca_commit_security_state(), after a validation has
     * already succeeded. The value has been bitwise-OR-ed by the library, so it
     * only ever sets bits and never clears one. Called once per revocation
     * bitmap the manifest carries — the classic one, then the PQC one on a PQC
     * manifest — with that bitmap's family; write only that family's state.
     *
     * @param[in] algo      Which algorithm family's state to write.
     * @param[in] in        The 16-byte little-endian bitmap to persist.
     * @retval OCA_OK  Write-back succeeded.
     * @return Any non-OK result surfaces as OCA_FAIL_SECURITY_STATE_UPDATE.
     */
    oca_result_t (*set_root_key_revocation)(
        oca_key_algorithm_t algo, const uint8_t in[16]);

    /**
     * @brief Persist a new device-stored security-version flag field.
     *
     * Same contract as set_root_key_revocation: commit-time only, already
     * OR-ed, sets bits and never clears them.
     *
     * @param[in] in        The 16-byte little-endian flag field to persist.
     * @retval OCA_OK  Write-back succeeded.
     * @return Any non-OK result surfaces as OCA_FAIL_SECURITY_STATE_UPDATE.
     */
    oca_result_t (*set_security_version)(
        const uint8_t in[16]);

    /* The two signature posture registers. Unlike the state above, neither
     * takes part in verifying the manifest that carries them: they are written
     * after a fully verified boot and govern how signatures are treated on
     * SUBSEQUENT boots. Neither is keyed by algorithm family — each carries its
     * classical and post-quantum halves inside one 8-byte word, and splitting
     * them across two calls would let a group code be written in fragments. */

    /**
     * @brief Read the device's signature cohort enforcement register.
     *
     * Which signature cohorts — classical, PQC, or both — the device demands of
     * each signed entity, as a 4-bit nibble per entity in the manifest field's
     * layout. oca_check_signature_posture() reads it on every secure boot and
     * refuses a manifest that does not enforce a cohort the ROOT key's nibble
     * demands; the commit ORs a verified manifest's value into it. Report the
     * device's whole posture here: the accumulated register, and anything the
     * device's own trust anchors (a lifecycle state, say) add to it. A part
     * with no posture state reports zeros.
     *
     * Required under secure boot. Write all of @p out before returning OCA_OK;
     * the posture check pre-fills it with every cohort demanded, so a reader
     * that does not write fails closed.
     *
     * @param[out] out       Receives the 8-byte little-endian register.
     * @retval OCA_OK  Register written to @p out.
     * @return Any non-OK result fails the posture check or the commit.
     */
    oca_result_t (*get_signature_cohort_enforce)(
        uint8_t out[8]);

    /**
     * @brief Persist a new device-stored signature cohort enforcement register.
     *
     * Same contract as set_security_version: commit-time only, already OR-ed by
     * the library, sets bits and never clears them.
     *
     * @param[in] in        The 8-byte little-endian register to persist.
     * @retval OCA_OK  Write-back succeeded.
     * @return Any non-OK result surfaces as OCA_FAIL_SECURITY_STATE_UPDATE.
     */
    oca_result_t (*set_signature_cohort_enforce)(
        const uint8_t in[8]);

    /**
     * @brief Read the device's signature class revocation register.
     *
     * Which signature algorithm classes the device has disabled — a bit per
     * class, and a group code byte per group (0xCA classical, 0xAC PQC) that
     * disables the whole group — in the manifest field's layout.
     * oca_check_signature_posture() reads it on every secure boot. It refuses
     * a manifest that relies on a disabled algorithm, and skips a signature
     * whose whole group is disabled. oca_check_signature() reads it a second
     * time before it leaves a skipped signature unverified, so the two reads
     * must agree. The commit ORs a verified manifest's value into it. As with
     * the cohort register, report the device's whole posture, and zeros on a
     * part with none.
     *
     * Required under secure boot. Write all of @p out before returning OCA_OK;
     * each reader of it pre-fills @p out with every algorithm disabled and no
     * group code, so a reader that does not write fails closed.
     *
     * @param[out] out       Receives the 8-byte little-endian register.
     * @retval OCA_OK  Register written to @p out.
     * @return Any non-OK result fails the posture check, the signature check
     *         or the commit.
     */
    oca_result_t (*get_signature_class_revoke)(
        uint8_t out[8]);

    /**
     * @brief Persist a new device-stored signature class revocation register.
     *
     * Same contract as set_security_version. The library ORs the whole field,
     * reserved bytes included, so that a group code can never be assembled from
     * fragments contributed by separate manifests.
     *
     * @param[in] in        The 8-byte little-endian register to persist.
     * @retval OCA_OK  Write-back succeeded.
     * @return Any non-OK result surfaces as OCA_FAIL_SECURITY_STATE_UPDATE.
     */
    oca_result_t (*set_signature_class_revoke)(
        const uint8_t in[8]);

    /**
     * @brief Human-readable name for an identity field, for error messages.
     *
     * OPTIONAL. Used only when a caller renders diagnostics; the library has no
     * built-in string tables and forwards a NULL result straight up rather than
     * substituting one.
     *
     * @param[in] field     Which identity field to name.
     * @return A caller-owned NUL-terminated string, or NULL if none is
     *         available. The library never dereferences a NULL return.
     */
    const char *(*describe_field)(oca_id_kind_t field);
};

/* ------------------------------------------------------------------ */
/* Composable check functions                                         */
/*                                                                    */
/* Each function operates on a manifest body and an (optional)        */
/* callback table. The body size is variant-specific — 4096 bytes for */
/* Classic, 36864 for PQC — so these functions do NOT hard-code 4096. */
/*                                                                    */
/* LENGTH CONTRACT: the functions taking `body` alone cannot check the */
/* buffer size, so the caller must guarantee `body` addresses a whole  */
/* variant body before calling them. Establish that with              */
/* oca_check_length() (the shared minimum) plus, once the magic has    */
/* selected a variant, that variant's body_size — which is exactly the */
/* order oca_validate() uses. The two functions that DO take a length  */
/* (oca_check_payload, oca_payload_region) validate it themselves.     */
/*                                                                    */
/* Functions that don't read from the callback table accept the body   */
/* pointer alone. Functions that require a callback return             */
/* OCA_FAIL_CALLBACK_UNAVAILABLE rather than silently passing if the   */
/* relevant callback is NULL or returns the unavailable sentinel.      */
/*                                                                    */
/* Composing these in the canonical order below is what oca_validate()*/
/* does. Callers MAY invoke them directly to skip a check or to       */
/* reorder for a specialized flow (e.g., dev builds bypassing         */
/* signature_verify while crypto-engine bring-up is in progress).     */
/* ------------------------------------------------------------------ */

/**
 * @brief Reject a buffer too short to hold any manifest.
 *
 * The shared minimum across every variant, checked before the magic selects
 * one. Passing this does NOT mean the buffer holds a whole body — it means it
 * is long enough to read the magic and decide which variant's size applies.
 * See the length contract above.
 *
 * @param[in] actual_length  Bytes available in the caller's buffer.
 * @retval OCA_OK             Buffer meets the shared minimum.
 * @retval OCA_FAIL_TRUNCATED Buffer is shorter than any variant's body.
 */
oca_result_t oca_check_length         (size_t actual_length);

/**
 * @brief Confirm the manifest's magic names a variant this build supports.
 *
 * The first content check and the one that selects the variant every later
 * check reads through. The two failures are kept distinct because they call for
 * different responses: an unrecognised magic means these are not OCA bytes at
 * all, while an unsupported one means they are, and this build was compiled to
 * refuse them.
 *
 * @param[in] body  Manifest body, at least OCA_MAGIC_LEN bytes readable.
 * @retval OCA_OK                        Magic names a supported variant.
 * @retval OCA_FAIL_INVALID_ARG          @p body was NULL.
 * @retval OCA_FAIL_MAGIC                Magic matches no known variant.
 * @retval OCA_FAIL_UNSUPPORTED_VARIANT  Variant compiled out of this build.
 * @return Otherwise the failure reported by the variant resolver, which is
 *         where this check delegates.
 */
oca_result_t oca_check_magic          (const uint8_t *body);

/**
 * @brief Confirm the trailer closing the signed region is intact.
 *
 * A fixed byte pattern at a variant-specific offset. It bounds the signed
 * region, so a wrong trailer means the region a signature would cover is not
 * the region the producer signed — worth rejecting before spending a
 * public-key operation.
 *
 * @param[in] body  Whole variant body. See the length contract above.
 * @retval OCA_OK                        Trailer matches.
 * @retval OCA_FAIL_INVALID_ARG          @p body was NULL.
 * @retval OCA_FAIL_TRAILER              Trailer bytes are wrong.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_trailer        (const uint8_t *body);

/**
 * @brief Confirm the manifest format version is one this build can validate.
 *
 * Enforces the compatibility policy stated at the top of this header: a greater
 * MAJOR is refused outright, because a format that has changed incompatibly
 * cannot be checked by these rules. A greater MINOR is accepted on the
 * producer-side contract that minor bumps are additive only.
 *
 * @param[in] body  Whole variant body. See the length contract above.
 * @retval OCA_OK                               Version is acceptable.
 * @retval OCA_FAIL_FORMAT_VERSION_MISMATCH     Manifest major exceeds this build's.
 */
oca_result_t oca_check_format_version (const uint8_t *body);

/**
 * @brief Require the manifest's self-declared length to match its variant.
 *
 * manifest_length must equal the body size its magic implies (4096 Classic,
 * 36864 PQC).
 *
 * This closes the loop on a staged read. A consumer sizes its copy from
 * metadata taken out of storage BEFORE anything is authenticated; this is where
 * the copied, authenticated manifest is required to agree about its own size.
 * The field sits inside the signed region, so once the signature verifies this
 * check is an authenticated statement rather than a hint.
 *
 * @param[in] body  Whole variant body. See the length contract above.
 * @retval OCA_OK                        Declared length matches the variant.
 * @retval OCA_FAIL_INVALID_ARG          @p body was NULL.
 * @retval OCA_FAIL_MANIFEST_LENGTH      Declared length disagrees with the magic.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_manifest_length(const uint8_t *body);

/**
 * @brief Reserved-bit stage. Always passes, by design.
 *
 * Reserved bit-ranges inside operative fields — selector_bits[127:105],
 * lifecycle_<level>_states[31:7], demotion_control[15:4] — are the Producer's
 * responsibility to zero. The Consumer does NOT reject a manifest merely
 * because such a bit is set, for two reasons drawn from the format spec:
 * a Consumer must not process, depend on, infer, or act upon a reserved field,
 * and is not obliged to verify reserved regions hold zero; and reserved regions
 * are explicitly available for backward-compatible minor-version extension, so
 * rejecting a set reserved bit would break forward compatibility with a future
 * minor that defines it.
 *
 * The operative decoders already mask to the currently-defined bits, so
 * reserved bits are ignored rather than rejected. This stage is retained as a
 * documented no-op to keep the composable-check API and the canonical
 * validation order stable.
 *
 * @param[in] body  Unused. Accepted so the signature matches the other checks.
 * @retval OCA_OK  Always.
 *
 * @note OCA_FAIL_RESERVED_BITS exists for a Consumer that chooses to enforce a
 *       stricter policy; this function never returns it.
 */
oca_result_t oca_check_reserved_bits  (const uint8_t *body);

/**
 * @brief Reject a manifest whose secure_boot_control names a signature class
 *        its variant cannot carry.
 *
 * secure_boot_pqc set on a variant with no PQC crypto region is a format
 * violation regardless of secure-boot state, so it is decided from the manifest
 * alone, ahead of the determination.
 *
 * The signing fields themselves are not judged here. They are Secure-Boot-only:
 * a Consumer ignores them while secure boot is disabled, whatever they hold, and
 * oca_check_signing_description() validates them once the determination puts
 * secure boot in force.
 *
 * @param[in] body  Whole variant body. See the length contract above.
 * @retval OCA_OK                              No class bit the variant cannot
 *                                             satisfy.
 * @retval OCA_FAIL_INVALID_ARG                @p body was NULL.
 * @retval OCA_FAIL_SIGNATURE_CLASS_CONTROL    secure_boot_pqc set on a variant
 *                                             with no PQC fields to satisfy it.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_signature_class_variant(const uint8_t *body);

/**
 * @brief Former name of oca_check_signature_class_variant().
 *
 * The check once also judged the signing fields of a non-secure manifest, which
 * this library now ignores; what remains is the class-against-variant rule the
 * new name states. Kept so existing callers build for one minor release.
 *
 * @deprecated Use oca_check_signature_class_variant(). Removed in 0.8.
 */
#define oca_check_secure_boot_invariant oca_check_signature_class_variant

/**
 * @brief Reject a signing description, under secure boot, that names a key and
 *        signature this library does not accept.
 *
 * Each class's signature and public-key size fields give the number of valid
 * bytes in their companion fields, which are sized for the largest supported
 * value and zero-padded beyond. They bound how far a Consumer reads, so a size
 * that is zero, overruns its field, or disagrees with what the declared
 * algorithm and encoding can produce is rejected before any parse uses it, as
 * is a primitive or encoding this library does not accept for the class. The
 * primitive and both encodings are resolved before any size, so a value the
 * format reserves, or one it leaves to integrators, is reported as that.
 *
 * Every size is an exact byte count except one: a DER ECDSA signature carries
 * the algorithm's MAXIMUM DER length instead. That field lies inside the region
 * its own signature covers, so its value has to be fixed before the signature
 * exists, and a DER ECDSA length is value-dependent. The DER length octets give
 * the real size within the declared maximum.
 *
 * Every byte of an enforced class's key and signature fields past the declared
 * size must be zero. The format calls the unused bytes of a key field 0x00, and
 * a signature field lies outside the signed region, so anything else in its
 * padding would let byte-distinct bundles share one signed manifest. The
 * padding inside a DER ECDSA signature's declared maximum, after the DER value
 * ends, is the crypto backend's to check: only it parses the DER framing.
 *
 * The signing description is Secure-Boot-only, so this is a gated check: a
 * no-op returning OCA_OK when @p ctx records that secure boot is not in force,
 * whatever the fields hold. In force is the determination's answer, not the
 * manifest's own secure_boot_enforced bit — a part that enforces secure boot
 * itself uses these fields even on a manifest that leaves the bit clear. Each
 * class's description is validated only when that class is enforced: a PQC-only
 * manifest zeroes the classical fields, and the classical rules must not fire
 * on fields the manifest never uses.
 *
 * Compose it after oca_determine_secure_boot() and before
 * oca_check_root_key_authorized(), which presents these fields to the trust
 * anchor.
 *
 * The PQC class accepts ML-DSA-87 only, with both encodings raw: FIPS 204
 * defines no bare ASN.1 structure for an ML-DSA key or signature, so the
 * format reserves DER for PQC. The raw sizes are exact — a 2592-byte public key and a
 * 4627-byte signature.
 *
 * Structural validation of the DER itself belongs to the crypto backend, the
 * only component that parses ASN.1: the value must be well formed, a DER public
 * key must occupy exactly its declared size, and a DER ECDSA signature must
 * end within its declared maximum with only zero bytes after it.
 *
 * @param[in] body  Whole variant body. See the length contract above.
 * @param[in] cb    Callback table. The secure-boot reporters are consulted
 *                  again here to confirm the recorded determination; no other
 *                  callback is used.
 * @param[in] ctx   The determination oca_determine_secure_boot() recorded. Read,
 *                  never written. NULL, or a context it has not settled, is
 *                  refused rather than treated as "not in force".
 * @retval OCA_OK                       Every enforced class's description is
 *                                      consistent, or secure boot is not in
 *                                      force.
 * @retval OCA_FAIL_INVALID_ARG         @p body was NULL.
 * @retval OCA_FAIL_ALGORITHM_NOT_ENABLED  An enforced class names a
 *                                      signature algorithm the format defines
 *                                      but this build does not enable, an
 *                                      integrator-defined encoding, or a DER
 *                                      encoding the build configuration turns
 *                                      off.
 * @retval OCA_FAIL_ALGORITHM_RESERVED  An enforced class's signature_type or
 *                                      an encoding is a value the format
 *                                      reserves.
 * @retval OCA_FAIL_CRYPTO_FIELD_SIZE   An enforced class names a DER encoding
 *                                      the format does not define for its
 *                                      algorithm, a size field is zero,
 *                                      overruns its field, or disagrees with
 *                                      the declared algorithm and encoding, or
 *                                      a key or signature field holds a
 *                                      non-zero byte past its declared size.
 * @retval OCA_FAIL_SECURE_BOOT_UNDETERMINED  @p ctx holds no determination.
 * @retval OCA_FAIL_SECURE_BOOT_STATE_CHANGED The live determination, or the
 *                                      recorded class enforcement, no longer
 *                                      matches the manifest.
 * @retval OCA_FAIL_SIGNATURE_CLASS_CONTROL  @p ctx enforces no class, or the
 *                                      PQC class on a body with no PQC fields
 *                                      — states only a hand-composed context
 *                                      can hold.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_signing_description(
    const uint8_t *body,
    const oca_callbacks_t *cb,
    const oca_validation_context_t *ctx);

/**
 * @brief Former name of oca_check_signing_description().
 *
 * The check judges each enforced class's whole signing description — its
 * primitive, encodings and padding as well as its size fields — which the new
 * name states. Kept so existing callers build for one minor release.
 *
 * @deprecated Use oca_check_signing_description(). Removed in 0.8.
 */
#define oca_check_crypto_field_sizes oca_check_signing_description

/**
 * @brief Reject a malformed signature_class_revoke: a group-code byte that is
 * neither 0x00 nor its group's constant, or a group disabled by its class bits
 * alone.
 *
 * Each half of signature_class_revoke carries a group code alongside its
 * per-algorithm bits: 0xCA for the classical group, 0xAC for the post-quantum
 * one. A group code is a single constant, not a bitmask — an intact code
 * disables every algorithm in its group, which is what makes a group-wide
 * revocation an explicit act rather than something a device accumulates its way
 * into. The device-side register is updated by OR and is typically OTP-backed,
 * so a manifest carrying a FRAGMENT of a code would let fragments from separate
 * manifests add up to an intact constant that no single manifest declared.
 *
 * A group that sets every class bit the format defines for it — b[7:0] for the
 * classical group; b[26:24], b[30:28] and b31 for the PQC group, b27 being
 * reserved for FN-DSA — while its code byte is 0x00 is refused too: that
 * disables the whole group without the code, which only the intact code may
 * do.
 *
 * Un-gated by secure boot on purpose. It reads only manifest bytes, needs no
 * callback and no device state, and the requirement carries no secure-boot
 * qualifier. Gating it on the determination would also mean a single glitched
 * reporter could disarm the one check standing between a malformed group code
 * and an irreversible fuse write. On a conformant non-secure manifest the field
 * is zero, so the check passes trivially and only ever rejects a producer defect.
 *
 * @param[in] body  Whole variant body. See the length contract above.
 * @retval OCA_OK                Both group-code bytes are 0x00 or intact, and
 *                               neither group is disabled by its class bits
 *                               alone.
 * @retval OCA_FAIL_INVALID_ARG  @p body was NULL.
 * @retval OCA_FAIL_GROUP_CODE   A group-code byte held some other value, or a
 *                               group set every defined class bit with a 0x00
 *                               code byte.
 */
oca_result_t oca_check_signature_class_group_codes(const uint8_t *body);

/**
 * @brief Decide whether secure boot is enforced for this boot.
 *
 * The precedence itself, with no side effects. oca_determine_secure_boot() calls
 * it once to establish this validation's reference, and every check that
 * consumes that reference calls it again to confirm the answer has not moved.
 * Exposed so callers composing checks by hand can ask the same question the
 * library asks.
 *
 * Three inputs, consulted in this order, the first to settle the question
 * deciding it:
 *
 *   1. the manifest's secure_boot_control bit 0   -> in force
 *   2. cb->is_secure_boot_disabled() == true      -> NOT in force
 *   3. cb->is_secure_boot_active()                -> its answer
 *
 * If none of the three settles it — neither reporter wired — the answer is IN
 * FORCE. That default is deliberate: an integrator who has not affirmatively
 * established "off" gets the secure path, not a silent bypass.
 *
 * Only (2) can turn secure boot off, and only against (3) and that default. The
 * manifest outranks it: an image built to be verified is never downgraded by
 * anything the device reports, so no fault, mis-provisioned fuse, or defective
 * reporter can cause a secure manifest to run unverified.
 *
 * Consults the callbacks on every call and caches nothing. Nothing in the
 * library treats a previous answer as authoritative either: the recorded
 * determination is a reference to compare against, not a cache to trust, so a
 * misread can neither propagate into a later check nor hide there — the
 * disagreement it causes is itself the failure. See oca_determine_secure_boot().
 *
 * @param[in] body  Whole variant body. See the length contract above.
 * @param[in] cb    Callback table. May be NULL; both reporters are optional.
 * @return OCA_SECURE_TRUE when secure boot is in force for this boot,
 *         OCA_SECURE_FALSE otherwise. Not a plain `bool`: the answer decides
 *         whether a signature is verified, and in a `bool` a single flipped bit
 *         is the difference. Test it per the rule on oca_secure_bool_t rather
 *         than for truthiness.
 */
oca_secure_bool_t oca_secure_boot_active(const uint8_t *body,
                                         const oca_callbacks_t *cb);

/**
 * @brief Settle secure boot for this validation and record it in @p ctx.
 *
 * Runs oca_secure_boot_active()'s precedence once and writes what it observed.
 * Call it before any check that consumes the determination; oca_validate() and
 * oca_validate_manifest() do so themselves, immediately after the integrity and
 * structural checks and before anything that gates on the answer.
 *
 * The recorded verdict is a REFERENCE, not a decision the later checks inherit.
 * Each of them re-derives the determination and requires it to still match, so
 * establishing it here costs an attacker a consistent fault at every consumer
 * rather than a single one at whichever check they prefer to skip.
 *
 * Placed after the manifest-hash check by its callers because the precedence's
 * highest-priority input is a manifest bit, and settling the question out of
 * bytes that failed their integrity check would settle it from damage.
 *
 * Also records which signature classes verify this manifest —
 * secure_boot_enforce_classic and secure_boot_enforce_pqc, from the
 * secure_boot_control class bits — in the same consultation, and rejects the
 * one selection nothing can satisfy: secure boot in force with neither class
 * named. That rejection returns BEFORE secure_boot_determined is set, so a
 * sequence that ignores it holds an unsettled context every gated check
 * refuses.
 *
 * @param[in]  body  Whole variant body. See the length contract above.
 * @param[in]  cb    Callback table. May be NULL; both reporters are optional.
 * @param[out] ctx   Receives secure_boot_enabled always, the two enforcement
 *                   flags always, and secure_boot_device_disabled when input
 *                   (2) of the precedence was both reached and affirmative — a
 *                   manifest that settles the question at (1) never consults
 *                   the device, so that field distinguishes "did not need to
 *                   ask" from "the device said no". secure_boot_determined is
 *                   set last, after the values it vouches for.
 * @retval OCA_OK                  The determination ran and @p ctx holds it.
 * @retval OCA_FAIL_INVALID_ARG    @p body or @p ctx was NULL. Nothing recorded,
 *                                 so every consumer will refuse.
 * @retval OCA_FAIL_SIGNATURE_CLASS_CONTROL  Secure boot is in force and neither
 *                                 class bit is set, or secure_boot_pqc is set
 *                                 on a variant with no PQC crypto region — an
 *                                 enforcement never recorded, so no settled
 *                                 context can claim it. Either way
 *                                 secure_boot_determined is left unset and the
 *                                 context stays unusable.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_determine_secure_boot(const uint8_t *body,
                                       const oca_callbacks_t *cb,
                                       oca_validation_context_t *ctx);

/**
 * @brief Report whether the device asserts secure boot is definitively disabled.
 *
 * Input (2) of oca_secure_boot_active()'s precedence, on its own. Exposed for
 * callers composing their own policy, and so integrators can probe a part's
 * provisioning directly.
 *
 * @param[in] cb  Callback table. NULL, or a NULL is_secure_boot_disabled slot,
 *                yields OCA_SECURE_FALSE.
 * @return OCA_SECURE_TRUE only when the device affirmatively asserts secure boot
 *         disabled; OCA_SECURE_FALSE otherwise. Hardened rather than a plain
 *         `bool` because TRUE here is the one answer that turns secure boot off.
 *
 * @warning OCA_SECURE_FALSE means "not asserted", which is also the answer for
 *          an integration that never wired the reporter. It is not a statement
 *          that secure boot is enabled.
 */
oca_secure_bool_t oca_secure_boot_device_disabled(const oca_callbacks_t *cb);

/**
 * @brief Check one hardware identity against the manifest's constraint.
 *
 * Reads the device value through cb->get_identity_bytes and compares it with
 * the manifest's constraint for @p kind. When the manifest does not constrain
 * this field the check passes without consulting the callback, so a permissive
 * manifest costs no hardware reads.
 *
 * An unavailable device value is a hard failure, never a waiver — see
 * oca_hw_result_t.
 *
 * @param[in] body   Whole variant body. See the length contract above.
 * @param[in] kind   Which identity to check.
 * @param[in] cb     Callback table. Required only when the constraint is active.
 * @retval OCA_OK                          Constraint satisfied or not applicable.
 * @retval OCA_FAIL_INVALID_ARG            @p body was NULL.
 * @retval OCA_FAIL_CHIPLET_ID             Chiplet identity did not match.
 * @retval OCA_FAIL_PACKAGE_ID             Package identity did not match.
 * @retval OCA_FAIL_SYSTEM_ID              System identity did not match.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   Constraint is active but the callback
 *                                         is NULL or reported unavailable.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_identity(
    const uint8_t *body,
    oca_id_kind_t kind,
    const oca_callbacks_t *cb);

/**
 * @brief Check the device's lifecycle state against the manifest's constraint.
 *
 * Reads the device state through cb->get_lifecycle_state and confirms the
 * manifest permits it at @p level. As with oca_check_identity, an unconstrained
 * level passes without a hardware read, and an unavailable state fails.
 *
 * @param[in] body   Whole variant body. See the length contract above.
 * @param[in] level  Which level's lifecycle to check.
 * @param[in] cb     Callback table. Required only when the constraint is active.
 * @retval OCA_OK                          Constraint satisfied or not applicable.
 * @retval OCA_FAIL_INVALID_ARG            @p body was NULL.
 * @retval OCA_FAIL_LIFECYCLE              Device state is not permitted.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   Constraint is active but the callback
 *                                         is NULL or reported unavailable.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_lifecycle(
    const uint8_t *body,
    oca_lifecycle_level_t level,
    const oca_callbacks_t *cb);

/**
 * @brief Check the device's version against the manifest's permitted range.
 *
 * Reads the device version through cb->get_version and confirms it falls within
 * the manifest's minimum and maximum for @p level. Either bound may be enabled
 * independently, so a manifest can set a floor without a ceiling.
 *
 * @param[in] body   Whole variant body. See the length contract above.
 * @param[in] level  Which level's version to check.
 * @param[in] cb     Callback table. Required only when a bound is enabled.
 * @retval OCA_OK                          Version in range, or no bound enabled.
 * @retval OCA_FAIL_INVALID_ARG            @p body was NULL.
 * @retval OCA_FAIL_VERSION_RANGE          Device version is outside the range.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   A bound is enabled but the callback
 *                                         is NULL or reported unavailable.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_version_range(
    const uint8_t *body,
    oca_version_level_t level,
    const oca_callbacks_t *cb);

/**
 * @brief Demotion-control stage. Always passes, by design.
 *
 * demotion_control carries an operative directive in bits [3:0] that the boot
 * ROM consumes device-side, plus reserved bits [15:4]. This host validator acts
 * on neither: the directive is not its to interpret, and reserved bits are
 * ignored rather than rejected for the forward-compatibility reason given on
 * oca_check_reserved_bits(). Retained as a documented no-op so the composable
 * API and the canonical order stay stable.
 *
 * @param[in] body  Unused. Accepted so the signature matches the other checks.
 * @retval OCA_OK  Always.
 *
 * @note OCA_FAIL_DEMOTION_CONTROL exists for a Consumer enforcing a stricter
 *       policy; this function never returns it.
 */
oca_result_t oca_check_demotion_control(const uint8_t *body);

/**
 * @brief Verify the manifest's integrity digest over [0, signed_region_end).
 *
 * Intended to run early in the manifest handling process. oca_validate_manifest()
 * runs it directly after the framing checks and before any field is decoded, so
 * a damaged manifest reports OCA_FAIL_MANIFEST_HASH instead of whichever field happens to
 * decode wrong out of the damaged bytes, and hardware-identity callbacks are
 * not spent on it.
 *
 * The digest is computed in @p ctx, which is therefore required.
 * oca_check_signature() hands it to the verifier when it is the digest the
 * signature is over, so the signed region is hashed once. A build without
 * secure boot computes the digest in the same place and records nothing
 * about it.
 *
 * @param[in]  body  Whole variant body. See the length contract above.
 * @param[in]  cb    Callback table; cb->hash is required.
 * @param[out] ctx   The callback writes the digest here. Its hash type and
 *                   @p body are recorded with it once the digest has matched.
 *                   A record it already held is cleared first, so a check that
 *                   refuses leaves none.
 * @retval OCA_OK                          Recomputed digest matches.
 * @retval OCA_FAIL_INVALID_ARG            @p body or @p ctx was NULL.
 * @retval OCA_FAIL_ALGORITHM_NOT_ENABLED  manifest_hash_type names a digest
 *                                         this build does not enable. Refused
 *                                         before hashing.
 * @retval OCA_FAIL_ALGORITHM_RESERVED     manifest_hash_type holds a value the
 *                                         format reserves, refused likewise.
 * @retval OCA_FAIL_MANIFEST_HASH          Digest mismatch.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   @p cb or cb->hash is NULL, or the
 *                                         callback could not compute the
 *                                         digest.
 * @return Otherwise the magic or variant failure from resolving @p body.
 *
 * @warning NOT a trust boundary. The expected digest lives in the manifest's
 *          UNSIGNED tail, so anyone editing the manifest recomputes it freely.
 *          This catches corruption — a bad flash read, bit rot. Authenticity
 *          comes only from oca_check_signature(). The digest computed here is
 *          part of that, because the verifier is handed it; the manifest_hash
 *          field never is.
 */
oca_result_t oca_check_manifest_hash(
    const uint8_t *body,
    const oca_callbacks_t *cb,
    oca_validation_context_t *ctx);

/**
 * @brief Verify every enforced manifest signature, when secure boot is in force.
 *
 * The source of manifest authenticity. A no-op returning OCA_OK when @p ctx
 * records that secure boot is not in force — and the live determination still
 * agrees, which this re-derives and checks before acting either way.
 *
 * Runs one verification per enforced signature class: the classical signature
 * when secure_boot_classic is set, the PQC signature when secure_boot_pqc is,
 * BOTH when both are — a hybrid manifest is a logical AND, never or-else.
 * Nothing is verified unless oca_check_signature_posture() recorded that the
 * manifest meets the device's signature posture, and each class only if
 * oca_check_root_key_authorized() recorded that class's OWN anchor vouching for
 * its key; a classical vouching never unlocks a PQC verify. The recorded
 * enforcement is confirmed against the manifest's class bits before it is
 * acted on, the same time-of-use rule the secure-boot determination gets, and
 * each class's signing description is held to this build again, as
 * oca_check_signing_description() holds it, before that class's verifier runs.
 *
 * A verifier is handed the digest oca_check_manifest_hash() recorded in
 * @p ctx when all four of these hold, and the signed region alone otherwise:
 *
 *   - the class's algorithm signs a digest, which every classical one does
 *     and ML-DSA does not;
 *   - the recorded digest is of the hash that algorithm signs a digest of;
 *   - it was computed from this @p body: the pointer is the one the hash
 *     check was given;
 *   - it is not all zero. That is what a buffer nothing wrote holds, and
 *     ECDSA accepts a signature forged for it from the public key alone.
 *
 * A digest is handed over once. This check clears the record when it hands
 * the digest to a verifier, so a second call gets the region alone until the
 * hash check has run again.
 *
 * The one exception to the AND is a class the posture check recorded as
 * skipped, because the device has disabled its whole group. That class's
 * signature is not verified, and the manifest is authenticated by the other
 * class. Its key must still have been vouched for. Before a signature is left
 * unverified, the device's signature class revocation is read again and must
 * confirm the record. The record and that second read are then both needed
 * wherever the skip is acted on: where the signature would be verified, and in
 * the final verdict, which also needs the device's group code itself. A record
 * that changes while the check runs fails the verdict. At least one class is
 * always verified.
 *
 * @param[in]     body  Whole variant body. See the length contract above.
 * @param[in]     cb    Callback table; cb->verify_signature is required under
 *                      secure boot — invoked once per enforced class that is
 *                      not skipped, with the blob's key_algorithm naming the
 *                      family — and the secure-boot reporters are consulted
 *                      again here to confirm the recorded determination.
 *                      cb->get_signature_class_revoke is required when a
 *                      class is recorded as skipped.
 * @param[in,out] ctx   Read for the determination, the enforcement, the
 *                      posture vouching, the skip record, the per-class
 *                      authorizations and the recorded digest; written for the
 *                      outcome.
 *                      secure_boot_authenticated is set to OCA_SECURE_TRUE only
 *                      AFTER the verifier has returned OCA_OK for every
 *                      enforced class that is not skipped, never on the
 *                      strength of one signature of a hybrid pair while both
 *                      groups are enabled — this is its sole writer. Must be a
 *                      context oca_determine_secure_boot() has settled; NULL,
 *                      or one it has not, is refused rather than treated as
 *                      "not in force".
 * @retval OCA_OK                          Every enforced signature that is not
 *                                         skipped verified, or secure boot is
 *                                         not in force.
 * @retval OCA_FAIL_INVALID_ARG            @p body was NULL.
 * @retval OCA_FAIL_SIGNATURE              A verification failed, or the
 *                                         evidence for the verdict did not
 *                                         agree, as when a skip record changes
 *                                         while the check runs.
 * @retval OCA_FAIL_ROOT_KEY_UNAUTHORIZED  An enforced class's key was never
 *                                         vouched for by its anchor, a skipped
 *                                         class's included.
 * @retval OCA_FAIL_SIGNATURE_COHORT_REQUIRED  No posture check vouched for
 *                                         @p ctx — only reachable around
 *                                         oca_check_signature_posture().
 * @retval OCA_FAIL_SIGNATURE_CLASS_CONTROL  No class is enforced in an engaged
 *                                         context, or PQC is enforced on a
 *                                         variant with no PQC fields — both
 *                                         only reachable around the checks
 *                                         that reject them earlier.
 * @retval OCA_FAIL_ALGORITHM_NOT_ENABLED  An enforced class's algorithm, an
 *                                         integrator encoding, or a DER
 *                                         encoding it uses is not enabled in
 *                                         this build.
 * @retval OCA_FAIL_ALGORITHM_RESERVED     An enforced class's signature_type
 *                                         or an encoding is reserved.
 * @retval OCA_FAIL_CRYPTO_FIELD_SIZE      An enforced class's size or encoding
 *                                         does not fit its algorithm, or its
 *                                         padding is not zero. This and the
 *                                         two above are only reachable around
 *                                         oca_check_signing_description().
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   Verify callback missing under secure
 *                                         boot, or a class is recorded as
 *                                         skipped and the class revocation
 *                                         reader is missing or failed.
 * @retval OCA_FAIL_SIGNATURE_DIGEST_REQUIRED  A verifier was handed no digest
 *                                         and does not hash the region itself.
 * @retval OCA_FAIL_SECURE_BOOT_UNDETERMINED  @p ctx holds no determination.
 * @retval OCA_FAIL_SECURE_BOOT_STATE_CHANGED The live determination — or the
 *                                         recorded enforcement — no longer
 *                                         matches the manifest, or the device
 *                                         does not confirm the skip record.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_signature(
    const uint8_t *body,
    const oca_callbacks_t *cb,
    oca_validation_context_t *ctx);

/**
 * @brief Reject a manifest whose signatures do not meet the device's signature
 *        posture.
 *
 * A no-op returning OCA_OK when @p ctx records that secure boot is not in force.
 * Otherwise reads the device-stored signature class revocation and cohort
 * enforcement state — the registers earlier verified manifests OR-ed their
 * signature_class_revoke and signature_cohort_enforce into — and applies them to
 * this boot:
 *
 *   - **Algorithm revocation.** Each enforced class's signature_type must not
 *     fall in an algorithm class the device has disabled by that class's own
 *     bit.
 *   - **Group disable.** A class whose whole group the device has disabled, by
 *     the group's intact group code (0xCA classical, 0xAC PQC), is skipped
 *     instead: its signature is not verified, and it is not a reason to
 *     refuse. The group code decides when the class's own bit is set too. A
 *     partially set group-code byte disables nothing. At least one enforced
 *     class must be left to verify, so a manifest whose every signature is in
 *     a disabled group is refused, with its own code.
 *   - **Cohort enforcement.** Each cohort the device demands of the ROOT key's
 *     signatures (the b[3:0] nibble) must be enforced by the manifest's
 *     secure_boot_control. A demand for a cohort whose whole group is disabled
 *     is withdrawn: no algorithm remains that could meet it. The verifier key
 *     and co-signer nibbles are not consulted, because this library verifies
 *     neither entry.
 *
 * The manifest's own posture fields play no part: they govern later boots,
 * once oca_commit_security_state() has folded them in.
 *
 * Compose this after oca_check_signing_description(), whose checks make the
 * signature_type bytes meaningful, and before any key is authorized or used.
 * oca_check_signature() refuses a context this check did not vouch for.
 *
 * @param[in]     body  Whole variant body. See the length contract above.
 * @param[in]     cb    Callback table; cb->get_signature_class_revoke and
 *                      cb->get_signature_cohort_enforce are required under
 *                      secure boot, and the secure-boot reporters are consulted
 *                      again here to confirm the recorded determination.
 * @param[in,out] ctx   Read for the determination and the recorded class
 *                      enforcement, which is confirmed against the manifest's
 *                      class bits before it is acted on, and written for the
 *                      outcome: secure_boot_posture_met is cleared on entry
 *                      and set to OCA_SECURE_TRUE only once the posture is met.
 *                      secure_boot_skip_classic and secure_boot_skip_pqc are
 *                      cleared with it, and written before it to record each
 *                      class skipped. Must be a context
 *                      oca_determine_secure_boot() has settled; NULL, or one it
 *                      has not, is refused.
 * @retval OCA_OK                              The manifest meets the device's
 *                                             posture, or secure boot is not in
 *                                             force.
 * @retval OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED An enforced class's algorithm is
 *                                             disabled by its own bit, and its
 *                                             group is not disabled.
 * @retval OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE Every enforced class is in
 *                                             a disabled group, so no
 *                                             signature is left to verify.
 * @retval OCA_FAIL_SIGNATURE_COHORT_REQUIRED  The device demands a cohort the
 *                                             manifest does not enforce.
 * @retval OCA_FAIL_ALGORITHM_RESERVED         An enforced class names a
 *                                             signature_type the format
 *                                             reserves — only reachable around
 *                                             oca_check_signing_description().
 * @retval OCA_FAIL_SIGNATURE_CLASS_CONTROL    No class is enforced in an engaged
 *                                             context, or PQC is enforced on a
 *                                             variant with no PQC fields.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE       A posture reader is missing under
 *                                             secure boot, or failed.
 * @retval OCA_FAIL_SECURE_BOOT_UNDETERMINED   @p ctx holds no determination.
 * @retval OCA_FAIL_SECURE_BOOT_STATE_CHANGED  The live determination, or the
 *                                             recorded class enforcement, no
 *                                             longer matches the manifest.
 * @retval OCA_FAIL_INVALID_ARG                @p body was NULL.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_signature_posture(
    const uint8_t *body,
    const oca_callbacks_t *cb,
    oca_validation_context_t *ctx);

/**
 * @brief Reject a manifest whose ROOT keys this device does not authorize.
 *
 * A no-op returning OCA_OK when @p ctx records that secure boot is not in force.
 * Otherwise hands each ENFORCED class's public key and public_key_select bitmap
 * to cb->is_key_authorized — the classical key when secure_boot_classic is set,
 * the PQC key when secure_boot_pqc is, both for a hybrid manifest, each blob
 * carrying its key_algorithm so the implementation knows which anchor family to
 * consult — and rejects unless the device claims every one of them. Each
 * class's signing description is held to this build first, as
 * oca_check_signing_description() holds it, so the anchor is only ever shown a
 * key of an enabled algorithm whose length is held to its field.
 *
 * Compose this FIRST of the key checks, before oca_check_root_key_revocation()
 * and oca_check_signature(). Verifying a signature establishes only that some
 * private key signed the manifest; this is the check that says whose. Deciding
 * it first means an unknown key is never used and never costs a modexp.
 *
 * Authorization and revocation are separate questions in that order:
 * authorization asks whether the device ever trusted the key, revocation whether
 * it still does. A key can be unauthorized with no revocation bit set anywhere.
 *
 * @param[in]     body  Whole variant body. See the length contract above.
 * @param[in]     cb    Callback table; cb->is_key_authorized is required under
 *                      secure boot, and the secure-boot reporters are consulted
 *                      again here to confirm the recorded determination.
 * @param[in,out] ctx   Read for the determination and the recorded enforcement
 *                      — which is confirmed against the manifest's class bits
 *                      before it is acted on — and written for the outcome:
 *                      secure_boot_key_authorized_classic /
 *                      secure_boot_key_authorized_pqc are each set to
 *                      OCA_SECURE_TRUE only after the callback vouched for that
 *                      class's key. Must be a context
 *                      oca_determine_secure_boot() has settled; NULL, or one it
 *                      has not, is refused rather than treated as "not in
 *                      force".
 * @retval OCA_OK                          The device authorizes every enforced
 *                                         class's key, or secure boot is not
 *                                         in force.
 * @retval OCA_FAIL_ROOT_KEY_UNAUTHORIZED  An enforced class's key was refused:
 *                                         its public_key_select bitmap selects
 *                                         no key, the device does not
 *                                         authorize the key, or the callback
 *                                         returned a result code it is not
 *                                         allowed to return.
 * @retval OCA_FAIL_SIGNATURE_CLASS_CONTROL  No class is enforced in an engaged
 *                                         context, or PQC is enforced on a
 *                                         variant with no PQC fields — both
 *                                         only reachable around the checks
 *                                         that reject them earlier.
 * @retval OCA_FAIL_ALGORITHM_NOT_ENABLED  An enforced class's algorithm, an
 *                                         integrator encoding, or a DER
 *                                         encoding it uses is not enabled in
 *                                         this build.
 * @retval OCA_FAIL_ALGORITHM_RESERVED     An enforced class's signature_type
 *                                         or an encoding is reserved.
 * @retval OCA_FAIL_CRYPTO_FIELD_SIZE      An enforced class's size or encoding
 *                                         does not fit its algorithm, or its
 *                                         padding is not zero. This and the
 *                                         two above are only reachable around
 *                                         oca_check_signing_description().
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   Callback missing under secure boot, or
 *                                         the anchor could not be read.
 * @retval OCA_FAIL_SECURE_BOOT_UNDETERMINED  @p ctx holds no determination.
 * @retval OCA_FAIL_SECURE_BOOT_STATE_CHANGED The live determination — or the
 *                                         recorded enforcement — no longer
 *                                         matches the manifest.
 * @retval OCA_FAIL_INVALID_ARG            @p body was NULL.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_root_key_authorized(
    const uint8_t *body,
    const oca_callbacks_t *cb,
    oca_validation_context_t *ctx);

/**
 * @brief Reject a manifest whose selected ROOT key has been revoked.
 *
 * A no-op returning OCA_OK when @p ctx records that secure boot is not in force.
 * Otherwise checks the ROOT key of each signature class the manifest enforces
 * against that class's own state, because the device keeps classic and PQC
 * revocation separately: the classical key selected in
 * public_key_select_classic against public_key_classic_revoke and the device's
 * classic state, and the PQC key selected in public_key_select_pqc against
 * public_key_pqc_revoke and the device's PQC state. Device state is read via
 * cb->get_root_key_revocation, once per enforced class. A classic-only manifest
 * never consults PQC state, nor a PQC-only manifest classic state.
 *
 * Decided BEFORE the key is used to verify the signature, so compose it before
 * oca_check_signature() — a revoked key must never be exercised, not merely
 * have its verdict discarded afterwards.
 *
 * Reserved select and revoke bits (127:112) are ignored.
 *
 * @param[in] body  Whole variant body. See the length contract above.
 * @param[in] cb    Callback table; cb->get_root_key_revocation is required
 *                  under secure boot, and the secure-boot reporters are
 *                  consulted again here to confirm the recorded determination.
 * @param[in] ctx   The determination oca_determine_secure_boot() recorded. Read,
 *                  never written. NULL, or a context it has not settled, is
 *                  refused rather than treated as "not in force".
 * @retval OCA_OK                          No selected key is revoked, or secure
 *                                         boot is not in force.
 * @retval OCA_FAIL_ROOT_KEY_REVOKED       A selected ROOT key is revoked.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   Read callback missing under secure
 *                                         boot, or it failed to read a
 *                                         family's state.
 * @retval OCA_FAIL_SECURE_BOOT_UNDETERMINED  @p ctx holds no determination.
 * @retval OCA_FAIL_SECURE_BOOT_STATE_CHANGED The live determination, or the
 *                                         recorded class enforcement, no
 *                                         longer matches the manifest.
 * @retval OCA_FAIL_SIGNATURE_CLASS_CONTROL  @p ctx enforces no class, or the
 *                                         PQC class on a body with no PQC
 *                                         fields — states only a hand-composed
 *                                         context can hold.
 * @retval OCA_FAIL_INVALID_ARG            @p body was NULL.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_root_key_revocation(
    const uint8_t *body,
    const oca_callbacks_t *cb,
    const oca_validation_context_t *ctx);

/**
 * @brief Enforce anti-rollback against the device-stored security version.
 *
 * A no-op returning OCA_OK when secure boot is not in force. Otherwise reads
 * the device-stored security-version flags via cb->get_security_version and
 * requires manifest_security_version to be a bit-superset of the device value
 * (manifest & device == device).
 *
 * oca_validate_manifest() composes this TWICE: once before oca_check_signature(),
 * so a replayed manifest is rejected without paying for a public-key operation,
 * and once after (see OCA_RECHECK_SECURITY_VERSION).
 *
 * Rejecting before authentication is sound in the rejection direction only. The
 * compared value lies inside the signed region, so a manifest altered to change
 * the outcome fails verification, and one that genuinely fails is a rollback
 * whoever wrote it. A *pass* before the signature is not a decision — it
 * becomes one retroactively once the signature verifies over that region.
 *
 * Stateless, and re-reads the DEVICE value on every call, so composing it twice
 * never reuses a possibly-faulted read. The secure-boot determination is handled
 * differently — @p ctx carries it, and this re-derives it only to confirm the
 * record still holds, never to decide afresh.
 *
 * @param[in] body  Whole variant body. See the length contract above.
 * @param[in] cb    Callback table; cb->get_security_version is required under
 *                  secure boot, and the secure-boot reporters are consulted
 *                  again here to confirm the recorded determination.
 * @param[in] ctx   The determination oca_determine_secure_boot() recorded. Read,
 *                  never written. NULL, or a context it has not settled, is
 *                  refused rather than treated as "not in force".
 * @retval OCA_OK                          Manifest is a bit-superset, or secure
 *                                         boot is not in force.
 * @retval OCA_FAIL_SECURITY_VERSION       Anti-rollback rejection.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   Read callback missing under secure boot.
 * @retval OCA_FAIL_SECURE_BOOT_UNDETERMINED  @p ctx holds no determination.
 * @retval OCA_FAIL_SECURE_BOOT_STATE_CHANGED The live determination no longer
 *                                         matches the recorded one.
 * @return Otherwise the magic or variant failure from resolving @p body.
 *
 * @warning When composing by hand, an early call MAY reject, but do NOT treat
 *          an early pass as final unless a signature check has since succeeded.
 */
oca_result_t oca_check_security_version(
    const uint8_t *body,
    const oca_callbacks_t *cb,
    const oca_validation_context_t *ctx);

/**
 * @brief Refuse an encrypted payload on a part where secure boot is not in force.
 *
 * The cheap half of the encryption rule, and the cheapest gated check in the
 * library: a manifest read and a context comparison, no hardware identity read
 * and no public-key operation. Compose it EARLY — oca_validate_manifest() runs
 * it directly after the determination — so an encrypted payload declared on a
 * non-secure part is rejected before anything expensive is spent on it.
 *
 * Necessary but NOT sufficient. Secure boot being in force does not mean a
 * signature was checked, and only the confirmed form may release plaintext, so
 * this never replaces oca_check_payload_encryption_policy(). Both report the
 * same code, because from an integrator's point of view the fault is identical —
 * this bundle needs a secure part and did not get one.
 *
 * The encryption control bit is the sole trigger: neither a zero-length payload
 * nor a stray encryption_type changes whether this rule applies.
 *
 * @param[in] body  Whole variant body. See the length contract above.
 * @param[in] cb    Callback table; the secure-boot reporters are consulted here
 *                  to confirm the recorded determination.
 * @param[in] ctx   The determination oca_determine_secure_boot() recorded. Read,
 *                  never written. NULL, or a context it has not settled, is
 *                  refused rather than treated as "not in force".
 * @retval OCA_OK                                      No encryption declared, or
 *                                                     secure boot is in force.
 * @retval OCA_FAIL_INVALID_ARG                        @p body was NULL.
 * @retval OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT    Encryption declared on a
 *                                                     part where secure boot is
 *                                                     not in force.
 * @retval OCA_FAIL_SECURE_BOOT_UNDETERMINED           @p ctx holds no
 *                                                     determination.
 * @retval OCA_FAIL_SECURE_BOOT_STATE_CHANGED          The live determination no
 *                                                     longer matches the record.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_payload_encryption_precondition(
    const uint8_t *body,
    const oca_callbacks_t *cb,
    const oca_validation_context_t *ctx);

/**
 * @brief Refuse a manifest whose payload uses an algorithm this build does not
 *        enable.
 *
 * Checks payload_hash_type and, for an encrypted payload, encryption_type,
 * input_key_source, encryption_kdf, and for the pre-shared source
 * encryption_shared_secret_select. These are manifest fields, so the check
 * needs only the manifest: no callbacks and no payload. oca_validate_manifest()
 * runs it before any device read or signature check. A manifest whose payload
 * can never be checked is therefore rejected cheaply, and before the caller
 * commits device state for it.
 *
 * oca_check_payload_at() runs the same check again when the payload is
 * verified, so a caller that skips the manifest stage gets the same result.
 *
 * A cleartext manifest with no payload is not checked. For a cleartext payload
 * only the hash type is checked, because the key fields are not used.
 *
 * @param[in] body  Whole variant body. See the length contract above.
 * @retval OCA_OK                          No payload is declared, or every
 *                                         algorithm it names is enabled.
 * @retval OCA_FAIL_INVALID_ARG            @p body was NULL.
 * @retval OCA_FAIL_ALGORITHM_NOT_ENABLED  An algorithm the format defines and
 *                                         this build does not enable.
 * @retval OCA_FAIL_ALGORITHM_RESERVED     A value the format reserves.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_payload_algorithms(const uint8_t *body);

/**
 * @brief Refuse an encrypted payload without CONFIRMED authentication.
 *
 * Reads ctx->secure_boot_authenticated rather than re-deriving anything, so a
 * check sequence that never reached oca_check_signature() is refused exactly
 * like one on a device with secure boot disabled. A NULL or zero-initialised
 * context therefore refuses — the intended default, not an error.
 *
 * This is the authoritative form, and the only one that may gate decryption.
 * oca_check_payload_encryption_precondition() rejects the same manifests earlier
 * and more cheaply, but "secure boot is in force" is a weaker fact than "a
 * signature ran and passed" and the two must not be conflated.
 *
 * The encryption control bit is the sole trigger: neither a zero-length payload
 * nor a stray encryption_type changes whether this rule applies.
 *
 * The payload stage runs it before it reads a payload byte. The manifest
 * stage does not: there it could refuse only a manifest that
 * oca_check_payload_encryption_precondition() or
 * oca_check_authentication_complete() refuses as well. A sequence composed by
 * hand calls it after oca_check_signature(), because it reads what that check
 * recorded.
 *
 * @param[in] body  Whole variant body. See the length contract above.
 * @param[in] cb    Callback table. Unused today; accepted for signature
 *                  symmetry with the other check functions.
 * @param[in] ctx   Validation context. Read, never written. NULL refuses.
 * @retval OCA_OK                                      No encryption declared,
 *                                                     or authentication confirmed.
 * @retval OCA_FAIL_INVALID_ARG                        @p body was NULL.
 * @retval OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT    Encryption declared
 *                                                     without confirmed
 *                                                     authentication.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_payload_encryption_policy(
    const uint8_t *body,
    const oca_callbacks_t *cb,
    const oca_validation_context_t *ctx);

/**
 * @brief Require a complete authentication of the manifest under secure boot.
 *
 * Each check that vouches for a manifest records a word in the context: the
 * posture check, key authorization for each declared signature class, and
 * the signature check. Each of those checks also returns at its refusal, and
 * so does the sequence that composes them. This check does not depend on any
 * of those returns. While secure boot is in force it requires every one of
 * the words, so a sequence that carried on past a refusal, through a fault
 * or through a caller that ignored a result, is refused here.
 *
 * Every stage that acts on a manifest runs it. oca_validate_manifest()
 * returns its result as the manifest stage's own. oca_check_payload_at()
 * runs it before it reads a payload byte. oca_commit_security_state()
 * requires the same words before it writes. A hand-composed sequence calls
 * it last, after oca_check_signature().
 *
 * It requires nothing when secure boot is not in force: no signature is due
 * then, and no word vouches for anything.
 *
 * It does not rest on one refusal of its own either. It reads the words
 * twice and refuses on each reading. The OCA_OK it returns is worked out
 * from both readings, and is not a constant returned at the end.
 *
 * @param[in] body  Whole variant body. See the length contract above.
 * @param[in] cb    Callback table; the secure-boot reporters are consulted
 *                  here to confirm the recorded determination.
 * @param[in] ctx   The context the checks before this one filled in. Read,
 *                  never written. NULL, or a context no determination has
 *                  settled, is refused rather than treated as "not in force".
 * @retval OCA_OK                             Secure boot is not in force, or
 *                                            every word that vouches for the
 *                                            manifest is set.
 * @retval OCA_FAIL_AUTHENTICATION_INCOMPLETE Secure boot is in force, and the
 *                                            posture word, the key
 *                                            authorization word of a declared
 *                                            class, or the signature check's
 *                                            word is not set.
 * @retval OCA_FAIL_INVALID_ARG               @p body was NULL.
 * @retval OCA_FAIL_SECURE_BOOT_UNDETERMINED  @p ctx holds no determination.
 * @retval OCA_FAIL_SECURE_BOOT_STATE_CHANGED The live determination, or the
 *                                            recorded class enforcement, no
 *                                            longer matches the manifest.
 * @retval OCA_FAIL_SIGNATURE_CLASS_CONTROL   @p ctx enforces no class, or the
 *                                            PQC class on a body with no PQC
 *                                            fields.
 * @retval OCA_FAIL_ALGORITHM_NOT_ENABLED     Secure boot is in force in a
 *                                            build that declares
 *                                            `[secure_boot] disabled`, which
 *                                            can authenticate nothing.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_authentication_complete(
    const uint8_t *body,
    const oca_callbacks_t *cb,
    const oca_validation_context_t *ctx);

/**
 * @brief Validate a payload held in one buffer with the manifest body.
 *
 * A convenience entry point for the case where the caller already holds the
 * manifest and its payload adjacent in memory — the layout `oca_validate()`
 * expects, and what a host tool assembling a bundle naturally produces.
 *
 * THIS IS NOT A PROPERTY OF THE FORMAT. A payload may sit at any offset
 * relative to its manifest; that is precisely what the signed-region-external
 * payload_offset field exists to express, and a manifest whose payload lives
 * elsewhere is entirely well-formed. What this function requires is narrower:
 * that the manifest it is handed happens to declare the adjacent layout, so the
 * payload can be found without storage bounds it was not given. The general
 * path is oca_locate_payload() to resolve the offset, then
 * oca_check_payload_at() to verify the bytes wherever they were staged. Reach
 * for that one whenever the layout is not known in advance.
 *
 * Encrypted payloads (payload_encryption_control bit 0 set) enforce
 * authenticate-then-decrypt: verify payload_hash over the stored ciphertext,
 * decrypt via cb->decrypt_payload, then validate the recovered plaintext.
 * Cleartext payloads skip the first two steps and validate the payload in
 * place; payload_hash covers the TOC region, whose length
 * payload_hashed_length records.
 *
 * Both paths then run the same plaintext checks: TOC structural validation,
 * payload_hash_chain, and each TOC entry's stored hash against the image bytes
 * it describes.
 *
 * A manifest declaring payload_offset other than the body size is refused with
 * OCA_FAIL_PAYLOAD_LOCATION rather than validated against the wrong bytes — the
 * mismatch means this entry point is the wrong one for that manifest, not that
 * the manifest is malformed. The test is skipped entirely when no payload is
 * declared, since the question is then moot.
 *
 * @param[in] body         Manifest body with its payload immediately after it,
 *                         in one buffer.
 * @param[in] body_length  Total size of @p body, validated internally.
 * @param[in] cb           Callback table; cb->hash always, cb->decrypt_payload
 *                         when the payload is encrypted.
 * @param[in,out] ctx      The context the manifest stage filled in for
 *                         @p body. Required: see oca_check_payload_at().
 *                         Its `payload_verified` word is cleared on entry and
 *                         written when the stage passes.
 * @param[out] out_plaintext     Receives the validated plaintext location and
 *                               recovered length. Written ONLY when this
 *                               function returns OCA_OK, so a caller is never
 *                               handed a location the payload checks had not
 *                               finished verifying. An empty region when the
 *                               manifest declares no payload. NULL declines
 *                               the report, which is supported and changes no
 *                               verdict.
 * @retval OCA_OK                            Payload validated, or the manifest
 *                                           declares no payload.
 * @retval OCA_FAIL_INVALID_ARG              @p body or @p cb was NULL.
 * @retval OCA_FAIL_TRUNCATED                Declared payload bytes are absent
 *                                           from @p body.
 * @retval OCA_FAIL_PAYLOAD_LOCATION         The manifest places its payload
 *                                           somewhere other than immediately
 *                                           after the body, so this entry point
 *                                           does not apply to it. Use
 *                                           oca_locate_payload() with
 *                                           oca_check_payload_at() instead.
 * @return Otherwise the result of the payload checks it composes —
 *         OCA_FAIL_AUTHENTICATION_INCOMPLETE or another refusal of @p ctx, as
 *         oca_check_payload_at() documents, before any payload byte is read;
 *         OCA_FAIL_ALGORITHM_NOT_ENABLED or OCA_FAIL_ALGORITHM_RESERVED for a
 *         payload_hash_type, or an encrypted payload's cipher, key derivation
 *         or input-key source, this build does not enable, checked before any
 *         digest or decryption;
 *         OCA_FAIL_PAYLOAD_HASH, OCA_FAIL_DECRYPT, OCA_FAIL_PAYLOAD_TOC,
 *         OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES, OCA_FAIL_PAYLOAD_HASH_CHAIN,
 *         OCA_FAIL_PAYLOAD_ENTRY_HASH; OCA_FAIL_PAYLOAD_NOT_VERIFIED when the
 *         stage reached the decryption callback, or its end, without a record
 *         that every check passed —
 *         or the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_payload(
    const uint8_t *body,
    size_t         body_length,
    const oca_callbacks_t *cb,
    oca_validation_context_t *ctx,
    oca_payload_plaintext_t *out_plaintext);

/* ------------------------------------------------------------------ */
/* Payload encryption, from the manifest body alone                   */
/* ------------------------------------------------------------------ */

/**
 * @brief How, and whether, the payload is encrypted.
 *
 * What a Consumer needs to wire decrypt_payload, and afterwards to know whether
 * the payload buffer it holds is ciphertext or plaintext.
 *
 * @warning All three fields lie inside the signed region, so they mean nothing
 *          until oca_check_signature() has verified it.
 */
typedef struct oca_payload_encryption {
    /** payload_encryption_control bit 0. The sole trigger for the encryption
     *  policy check. */
    bool                  encrypted;
    /** The manifest's encryption_type, reported verbatim rather than validated.
     *  OCA_ENCRYPTION_TYPE_NONE unless @c encrypted. A cipher this build does
     *  not enable, enumerated or not, is refused by oca_check_payload() when it
     *  gets there — deciding it here would duplicate that check in a second
     *  place. */
    oca_encryption_type_t type;
    /** Provisioned-secret index, 1-based. Zero unless @c encrypted. Reported
     *  verbatim, like @c type: a value outside 1 to 8 is refused by
     *  oca_check_payload_algorithms(). Resolving this to an actual secret is
     *  the ingestor's job, done before validation. */
    uint16_t              secret_select;
} oca_payload_encryption_t;

/**
 * @brief Report how, and whether, the payload is encrypted, from the body alone.
 *
 * Unlike oca_payload_region()'s @c encrypted out-parameter this needs no
 * payload resident and assumes no contiguity, so it answers in the staged flow
 * too, where the payload is a separate buffer and oca_payload_region() does not
 * apply.
 *
 * NOT needed to drive decryption. The decryption callback receives the cipher
 * and the provisioned-secret selector as named fields on oca_decrypt_input_t, so
 * it never has to read them back out of the manifest for itself. This function is
 * for a consumer deciding something BEFORE the payload stage — most usefully
 * whether to wire decrypt_payload at all, or whether a bundle is encrypted before
 * committing to staging it.
 *
 * @param[in]  body  Whole variant body. See the length contract above.
 * @param[out] out   Filled on success; untouched on failure.
 * @retval OCA_OK                  Fields reported.
 * @retval OCA_FAIL_INVALID_ARG    @p body or @p out was NULL.
 * @return Otherwise the magic or variant failure from resolving @p body.
 *
 * @warning Every field lies inside the signed region and means nothing until
 *          oca_check_signature() has verified it. Reading them off an
 *          unauthenticated manifest is a choice, not a requirement, and not one
 *          this API asks you to make.
 */
oca_result_t oca_payload_encryption_info(const uint8_t *body,
                                         oca_payload_encryption_t *out);

/* ------------------------------------------------------------------ */
/* Payload TOC access (post-validation)                               */
/*                                                                    */
/* Validation decides PASS/FAIL; these read the values a Consumer     */
/* needs afterwards to act on a payload — where to stage each image   */
/* and where to enter it.                                             */
/*                                                                    */
/* THE CALLER MUST HAVE VALIDATED FIRST. These functions are          */
/* stateless: they re-derive the TOC bounds so they can never hand    */
/* back an out-of-range pointer or length, but they verify nothing    */
/* beyond that — they decode structure, and well-formed structure is  */
/* not a trust statement.                                             */
/*                                                                    */
/* The bytes they hand back are made trustworthy in two steps, both   */
/* outside these functions. oca_check_payload() /                     */
/* oca_check_payload_at() verify payload_hash, payload_hash_chain and */
/* each entry hash — that is cryptography, and it establishes         */
/* INTEGRITY. AUTHENTICITY is transitive: those digests live in the   */
/* manifest's signed region, so they are only trustworthy once        */
/* oca_check_signature() has verified it. With secure boot off the    */
/* signature never runs and you have integrity alone — enough to      */
/* catch a corrupt read, not a substituted payload.                   */
/*                                                                    */
/* The library cannot enforce that ordering for you — it holds no     */
/* state across calls by design.                                      */
/*                                                                    */
/* They operate on the PLAINTEXT payload region (the PTOC header, its */
/* entries, and the image bytes), not on the manifest body:           */
/*                                                                    */
/*   - Cleartext payload: use oca_payload_region() to locate it       */
/*     inside the bundle.                                             */
/*   - Encrypted payload: pass the buffer your decrypt_payload        */
/*     callback produced. The library does not retain that pointer    */
/*     after oca_check_payload() returns, so it cannot supply it.     */
/*                                                                    */
/* See INTEGRATION.md, "Reading the payload after validation".        */
/* ------------------------------------------------------------------ */

/**
 * @brief The decoded PTOC header at the start of a plaintext payload.
 *
 * Describes the table of contents itself, not any one image.
 *
 * @note Check @c version_major and @c version_minor before relying on any
 *       oca_image_info_t field: a future major could change the entry encoding
 *       entirely, and the fields would then be decoded under the wrong layout.
 */
typedef struct oca_toc_info {
    uint16_t version_major;   /**< TOC layout major version. */
    uint16_t version_minor;   /**< TOC layout minor version. */
    /** The TOC's own record of the total plaintext payload size. */
    uint64_t payload_length;
    /** Number of image entries. A safe exclusive upper bound for
     *  oca_toc_image_at(), because oca_toc_info() has already confirmed the
     *  entries fit inside the payload. */
    uint64_t image_count;
} oca_toc_info_t;

/**
 * @brief One decoded TOC entry: where an image is, and what it claims to be.
 *
 * Returned by oca_toc_image_at() after that function has bounds-checked the
 * entry, so the pointer and length pair is always safe to use.
 *
 * @warning @c bytes, @c hash, and @c description point INTO the payload buffer
 *          and are valid only as long as it is.
 */
typedef struct oca_image_info {
    /** The image bytes, already bounds-checked against the payload region —
     *  safe to hash, copy, or stage. */
    const uint8_t *bytes;
    /** Length of @c bytes. A size_t because it pairs with @c bytes; the bounds
     *  check guarantees the stored uint64 fits. */
    size_t         length;
    /** The entry's 64-byte hash field. Its leading
     *  bytes, the payload_hash_type's digest size, are the digest, the remainder
     *  padding. oca_check_payload() has ALREADY verified this digest against
     *  @c bytes, so a Consumer re-checking it gains nothing. */
    const uint8_t *hash;
    const uint8_t *description;     /**< The entry's description field. */
    uint64_t       offset;          /**< Image offset within the payload. */
    uint64_t       load_addr;       /**< Address the image should be staged at. */
    uint64_t       entry_point;     /**< Address to enter the image at. */
    uint64_t       security_version;/**< The image's own security version. */
    uint64_t       target_chiplet_id;/**< Chiplet this image is intended for. */
    uint32_t       group;           /**< Image group identifier. */
    uint32_t       version_minor;   /**< Decoded 24-bit minor version. */
    uint32_t       version_patch;   /**< Decoded 24-bit patch version. */
    uint16_t       version_major;   /**< Decoded 16-bit major version. */
    /** The entry's 16-byte ASCII type, trailing spaces and NULs trimmed,
     *  NUL-terminated. */
    char           type[17];
} oca_image_info_t;

/* ------------------------------------------------------------------ */
/* Resolving payload_offset in storage                                */
/*                                                                    */
/* payload_offset is a SIGNED 64-bit byte offset from the start of the */
/* manifest to the start of the payload. It lives in the manifest's    */
/* UNVERIFIED tail by design: the spec permits it to be rewritten when */
/* the manifest and payload are placed in flash so it is never trusted. */
/* A negative value means the payload precedes the manifest.          */
/*                                                                    */
/* Following an untrusted locator is safe only once it is bounded: a   */
/* tampered offset can then do no more than send the Consumer to the   */
/* wrong bytes, which fail the authenticated payload_hash /            */
/* payload_hash_chain. Bounding it is what these functions do.         */
/*                                                                    */
/* See INTEGRATION.md, "The staged flow".                             */
/* ------------------------------------------------------------------ */

/**
 * @brief The Consumer's trusted boot region, and where the manifest sits in it.
 *
 * All three fields are supplied by the integrator and are therefore trusted:
 * they describe the device and the boot policy, not the manifest. They are what
 * bounds the manifest's untrusted payload_offset into something safe to follow.
 *
 * @warning Narrow @c region_base / @c region_limit to the bank being booted,
 *          not the whole device. Otherwise bank A's manifest can name bank B's
 *          payload and the hashes will not object — bank B's payload is
 *          genuinely well-formed. Only these bounds can reject a cross-bank
 *          locator.
 */
typedef struct oca_storage_bounds {
    int64_t manifest_addr;   /**< Address this manifest was read FROM. */
    int64_t region_base;     /**< Lowest address the payload may occupy. */
    int64_t region_limit;    /**< One past the highest address it may occupy. */
} oca_storage_bounds_t;

/**
 * @brief Bytes the manifest and its appended entries occupy in storage.
 *
 * Measured from bounds->manifest_addr. The payload may not overlap this span,
 * which is what oca_locate_payload() uses it for.
 *
 *   body_size
 * + (use_verifier_key      ? verifier_entry_size  : 0)
 * + popcount(co_signer_enable) * co_signer_entry_size
 *
 * Both entry sizes are variant constants and both counts come from fields
 * inside the SIGNED region, so the bound is derivable from authenticated data
 * without reading a single appended byte — which matters, because those bytes
 * are themselves untrusted until hashed. This build does not verify the
 * appended entries, but it must still account for the space they occupy.
 *
 * @param[in]  body     Whole variant body. See the length contract above.
 * @param[out] out_len  Receives the span in bytes. Untouched on failure.
 * @retval OCA_OK                  Length reported.
 * @retval OCA_FAIL_INVALID_ARG    @p body or @p out_len was NULL.
 * @return Otherwise the magic or variant failure from resolving @p body.
 *
 * @note The length comes back through @p out_len rather than the return value
 *       so a failure stays distinguishable: every other function here returns
 *       oca_result_t, and a bare size_t would have to overload 0 as both
 *       "error" and a legitimate length.
 */
oca_result_t oca_manifest_region_len(const uint8_t *body, size_t *out_len);

/**
 * @brief Resolve payload_offset to a bounded, safe-to-follow storage address.
 *
 * payload_offset is a SIGNED 64-bit offset living in the manifest's UNVERIFIED
 * tail — the spec permits it to be rewritten when the manifest and payload are
 * placed in flash, so it is never trusted. Following it is safe only once it is
 * bounded: a tampered offset can then do no more than send the Consumer to the
 * wrong bytes, which fail the authenticated payload_hash. Bounding it is what
 * this function does.
 *
 * Call AFTER the manifest has been authenticated, so payload_length and
 * payload_hashed_length (both in the signed region) can be trusted. The offset
 * itself is never trusted; that is the point.
 *
 * @param[in]  body      Whole variant body. See the length contract above.
 * @param[in]  bounds    The permitted region and this manifest's address in it.
 * @param[out] out_addr  Receives the absolute address to read the payload from.
 * @param[out] out_span  Receives how many bytes to read: payload_hashed_length
 *                       when the payload is encrypted (the ciphertext),
 *                       payload_length otherwise.
 * @retval OCA_OK                        Offset resolved and bounded.
 * @retval OCA_FAIL_INVALID_ARG          A NULL argument, or an inverted or
 *                                       empty region.
 * @retval OCA_FAIL_PAYLOAD_LOCATION     Signed overflow computing
 *                                       manifest_addr + payload_offset or
 *                                       addr + span; resolved address below
 *                                       region_base; resolved end above
 *                                       region_limit; or the payload range
 *                                       intersecting the manifest region.
 * @return Otherwise the magic or variant failure from resolving @p body.
 *
 * @note The intersection case is the one a bare "addr >= region_base" test
 *       misses: a negative offset can land legally inside the region and still
 *       have its length run forward into the manifest or its appended entries.
 */
oca_result_t oca_locate_payload(const uint8_t *body,
                                const oca_storage_bounds_t *bounds,
                                int64_t *out_addr,
                                size_t  *out_span);

/**
 * @brief Verify a payload the caller has already staged, wherever it staged it.
 *
 * @p payload need NOT be contiguous with @p body. That assumption is what
 * oca_check_payload() hardcodes, and it is wrong for any manifest whose
 * payload_offset differs from the variant body size — which oca-combined
 * bundles routinely have. Use oca_locate_payload() to find the payload in
 * storage, copy it into secured memory, then pass both pointers here.
 *
 * This is the payload half of the staged flow, and semantics are otherwise
 * identical to oca_check_payload().
 *
 * The manifest half must come first, and this stage checks that it did.
 * Before it reads a payload byte it runs oca_check_authentication_complete()
 * on @p ctx. Under secure boot the context must record a complete
 * authentication of @p body. That holds whether the payload is encrypted or
 * not, and whether or not the manifest declares a payload. A caller that
 * carried on past oca_validate_manifest()'s refusal is refused again here.
 *
 * The stage records what it found in @p ctx, in `payload_verified`. That
 * word and this function's OCA_OK are both worked out from the result of
 * each check the stage ran, so neither comes from reaching the last line. A
 * caller tests the result, and then tests oca_validation_verdict().
 *
 * @param[in] body         Whole variant body, already authenticated.
 * @param[in] payload      The staged payload bytes. Need not adjoin @p body.
 * @param[in] payload_len  Length of @p payload.
 * @param[in] cb           Callback table; cb->hash always,
 *                         cb->decrypt_payload when the payload is encrypted,
 *                         and the secure-boot reporters, which are consulted
 *                         again to confirm the recorded determination.
 * @param[in,out] ctx      The context oca_validate_manifest() filled in for
 *                         @p body. Required on every part: whether secure boot
 *                         is in force is read from it, so NULL, or a context
 *                         no determination has settled, is refused. Its
 *                         `payload_verified` word is cleared on entry, and
 *                         holds OCA_SECURE_TRUE afterwards only when the stage
 *                         passed.
 * @param[out] out_plaintext  Receives the validated plaintext location and
 *                            recovered length. Written ONLY on OCA_OK, so a
 *                            caller is never handed a location the payload
 *                            checks had not finished verifying. An empty
 *                            region when the manifest declares no payload.
 *                            NULL declines the report and changes no verdict.
 * @retval OCA_OK                          Payload validated, or the manifest
 *                                         declares no payload.
 * @retval OCA_FAIL_PAYLOAD_NOT_VERIFIED   The stage reached the decryption
 *                                         callback, or its end, and its
 *                                         record does not show that every
 *                                         check passed.
 * @retval OCA_FAIL_INVALID_ARG            @p body, @p payload, or @p cb was NULL.
 * @retval OCA_FAIL_TRUNCATED              @p payload_len is short of what the
 *                                         manifest declares.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   A required callback is unavailable.
 * @retval OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT
 *                                         The payload is encrypted and no
 *                                         signature authenticated its manifest,
 *                                         as in every build that declares
 *                                         `[secure_boot] disabled`, which
 *                                         compiles out decryption.
 * @retval OCA_FAIL_AUTHENTICATION_INCOMPLETE
 *                                         Secure boot is in force and @p ctx
 *                                         does not record a complete
 *                                         authentication of @p body. Nothing
 *                                         of the payload was read.
 * @retval OCA_FAIL_SECURE_BOOT_UNDETERMINED  @p ctx was NULL, or holds no
 *                                         determination.
 * @return Otherwise another refusal of @p ctx, as
 *         oca_check_authentication_complete() documents; the result of the
 *         payload checks it composes, as oca_check_payload() documents; or
 *         the magic or variant failure from resolving @p body.
 */
oca_result_t oca_check_payload_at(
    const uint8_t *body,
    const uint8_t *payload,
    size_t         payload_len,
    const oca_callbacks_t *cb,
    oca_validation_context_t *ctx,
    oca_payload_plaintext_t *out_plaintext);

/**
 * @brief The verdict of a validation, as a hardened word.
 *
 * A stage reports through its result. The caller's test of that result is
 * one branch, and a fault that skips it carries a refused bundle on. This function gives the caller a second thing to test. It does
 * not depend on any result: it reads what the stages recorded in @p ctx.
 *
 * It answers OCA_SECURE_TRUE only when @p ctx records all of these:
 *   - a secure-boot determination;
 *   - a manifest stage that passed, in `manifest_verified`: the stage works
 *     that word out from the result of every check it ran;
 *   - unless the determination is an exact "not in force", a complete
 *     authentication of the manifest: every word
 *     oca_check_authentication_complete() requires;
 *   - a payload stage that passed, in `payload_verified`.
 *
 * It speaks for the results the stages recorded, and for nothing else. A
 * check that gives the wrong answer is recorded as a pass. And only
 * oca_validate_manifest() leaves the manifest stage's word, so a sequence of
 * checks composed by hand has no verdict. It is a second test beside the
 * result, and does not replace the first.
 *
 * Call it after the payload stage, and act on the bundle only when that
 * stage returned OCA_OK and this returns OCA_SECURE_TRUE. Run the payload
 * stage for a manifest that declares no payload as well. The stage then
 * records that there was nothing to check, and this function requires that
 * record.
 *
 * It reads @p ctx and nothing else. It does not ask the device again whether
 * secure boot is in force: the payload stage does that before it writes its
 * word. The answer is worked out without a branch.
 *
 * A build that declares `[secure_boot] disabled` can authenticate nothing.
 * There it answers OCA_SECURE_TRUE only for a context that records secure
 * boot as not in force.
 *
 * @param[in] ctx  The context the validation filled in. Read, never written.
 * @return OCA_SECURE_TRUE when @p ctx records everything listed above. Any
 *         other value when it does not, and that value need not be
 *         OCA_SECURE_FALSE, so test for equality with OCA_SECURE_TRUE.
 *         OCA_SECURE_FALSE for a NULL @p ctx.
 */
oca_secure_bool_t oca_validation_verdict(const oca_validation_context_t *ctx);

/**
 * @brief Locate the stored payload region that follows the manifest body.
 *
 * The whole-bundle counterpart to oca_locate_payload(): it assumes the payload
 * adjoins the body in one buffer, so it reports a pointer rather than a storage
 * address.
 *
 * @param[in]  body                Full bundle: body followed by the payload.
 * @param[in]  body_length         Total size of @p body.
 * @param[out] out_payload         Receives a pointer to the stored payload.
 * @param[out] out_payload_length  Receives the stored payload length. Zero when
 *                                 the manifest declares no payload.
 * @param[out] out_encrypted       Receives whether those bytes are ciphertext.
 * @retval OCA_OK                  Region located, or the manifest declares no
 *                                 payload.
 * @retval OCA_FAIL_INVALID_ARG    A NULL argument.
 * @retval OCA_FAIL_TRUNCATED      Buffer is shorter than the variant body or
 *                                 the declared payload.
 * @return Otherwise the magic or variant failure from resolving @p body.
 *
 * @warning WHEN @p out_encrypted IS TRUE THE REGION IS CIPHERTEXT. Do not pass
 *          it to oca_toc_info() or oca_toc_image_at(). Decrypt it first — the
 *          same derivation your decrypt_payload callback performs — and pass
 *          the plaintext instead.
 */
oca_result_t oca_payload_region(
    const uint8_t  *body,
    size_t          body_length,
    const uint8_t **out_payload,
    size_t         *out_payload_length,
    bool           *out_encrypted);

/**
 * @brief Decode the PTOC header at the start of a plaintext payload region.
 *
 * Verifies the PTOC magic and that the header plus image_count entries fit
 * inside @p payload_length, which is what makes out->image_count a safe
 * exclusive upper bound for oca_toc_image_at().
 *
 * Stateless and re-derives its bounds, so it can never hand back an
 * out-of-range count — but it verifies nothing cryptographic. The caller must
 * have validated the payload first; well-formed structure is not a trust
 * statement.
 *
 * @param[in]  payload         Plaintext payload region.
 * @param[in]  payload_length  Length of @p payload.
 * @param[out] out             Receives the decoded header.
 * @retval OCA_OK                    Header decoded.
 * @retval OCA_FAIL_INVALID_ARG      @p payload or @p out was NULL.
 * @retval OCA_FAIL_PAYLOAD_TOC      Bad magic, or an unrepresentable span.
 * @return Otherwise the span-bounding result, which also reports
 *         OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES when image_count exceeds this
 *         build's OCA_TOC_MAX_IMAGES.
 */
oca_result_t oca_toc_info(
    const uint8_t   *payload,
    size_t           payload_length,
    oca_toc_info_t  *out);

/**
 * @brief Decode one TOC entry, bounds-checked against the payload.
 *
 * Validates the entry's offset alignment and that [offset, offset+length) lies
 * within the payload before filling @p out, so out->bytes and out->length are
 * always in range and safe to hash, copy, or stage.
 *
 * Entries are addressed in STORED order, which the format does not require to
 * be sorted by offset.
 *
 * @param[in]  payload         Plaintext payload region.
 * @param[in]  payload_length  Length of @p payload.
 * @param[in]  index           Entry to decode. 0-based, below
 *                             oca_toc_info()'s image_count.
 * @param[out] out             Receives the decoded entry.
 * @retval OCA_OK                    Entry decoded.
 * @retval OCA_FAIL_INVALID_ARG      A NULL argument, or @p index at or beyond
 *                                   image_count.
 * @retval OCA_FAIL_PAYLOAD_TOC      Entry is structurally invalid.
 * @return Otherwise the span-bounding result, which also reports
 *         OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES when image_count exceeds this
 *         build's OCA_TOC_MAX_IMAGES.
 */
oca_result_t oca_toc_image_at(
    const uint8_t     *payload,
    size_t             payload_length,
    uint64_t           index,
    oca_image_info_t  *out);

/* ------------------------------------------------------------------ */
/* Device-state commit (post-verify; NOT part of oca_validate)        */
/* ------------------------------------------------------------------ */

/**
 * @brief Advance device secure-boot state after a SUCCESSFUL validation.
 *
 * A no-op returning OCA_OK when @p ctx records that secure boot is not in force.
 * Otherwise, unless the matching manifest_security_control disable bit is set, it
 * bitwise-ORs each revocation bitmap the manifest carries into its family's
 * device revocation state (bit 1) — public_key_classic_revoke into the classic
 * state and, on a PQC manifest, public_key_pqc_revoke into the PQC state — and
 * manifest_security_version into the device security-version flags (bit 0),
 * writing back via cb->set_*. The OR-in only ever sets bits, never clears one,
 * so state cannot be rolled backwards by a commit.
 *
 * Which signature class authenticated the manifest does not limit what it may
 * revoke: a PQC-only manifest commits its public_key_classic_revoke, and a
 * classic-only PQC manifest its public_key_pqc_revoke.
 *
 * Writes nothing unless @p ctx records a complete authentication: every word
 * oca_check_authentication_complete() requires, the signature check's
 * `secure_boot_authenticated` among them. The format allows these updates only
 * after the manifest is authenticated with every required signature, and a
 * context whose check failed or never ran must not be able to burn fuses.
 *
 * The library never calls this itself: validation is read-only and mutates no
 * device state, which is what lets a caller validate speculatively.
 *
 * @param[in] body  Whole variant body that has just validated.
 * @param[in] cb    Callback table; cb->set_root_key_revocation and
 *                  cb->set_security_version are required under secure boot, and
 *                  the secure-boot reporters are consulted again here to confirm
 *                  the recorded determination.
 * @param[in] ctx   The determination the validation of @p body recorded — pass
 *                  the same context, not a fresh one. Read, never written. NULL,
 *                  or a context no determination has settled, is refused rather
 *                  than treated as "not in force": this function burns fuses,
 *                  and guessing is not available to it.
 * @retval OCA_OK                            Committed, or secure boot not in
 *                                           force.
 * @retval OCA_FAIL_AUTHENTICATION_INCOMPLETE @p ctx does not record a complete
 *                                           authentication: the signature
 *                                           check, the posture check, or the
 *                                           key authorization of a declared
 *                                           class did not run and pass.
 *                                           Nothing was written.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE     A needed callback is NULL, or a
 *                                           device state could not be read.
 * @retval OCA_FAIL_SECURITY_STATE_UPDATE    A write-back failed.
 * @retval OCA_FAIL_SECURE_BOOT_UNDETERMINED  @p ctx holds no determination.
 * @retval OCA_FAIL_SECURE_BOOT_STATE_CHANGED The live determination, or the
 *                                           recorded class enforcement, no
 *                                           longer matches the manifest.
 *                                           Nothing was written.
 * @retval OCA_FAIL_SIGNATURE_CLASS_CONTROL  @p ctx enforces no class, or the
 *                                           PQC class on a body with no PQC
 *                                           fields. Nothing was written.
 * @return Otherwise the magic or variant failure from resolving @p body.
 *
 * @warning Call this only after the whole validation of @p body passed: the
 *          payload stage returned OCA_OK and oca_validation_verdict() is
 *          OCA_SECURE_TRUE. This function requires the manifest's
 *          authentication and not the payload stage's record, so that order
 *          is the caller's to keep. A commit made before the payload is
 *          checked advances device state for a bundle whose payload may then
 *          be refused. A failed commit does not retroactively invalidate the
 *          manifest.
 * @warning Determining afresh here instead of passing the validation's context
 *          is available and discouraged: it is a second determination, taken at
 *          a different moment from the one the validation was decided on, which
 *          is the disagreement the confirm mechanism exists to detect.
 */
oca_result_t oca_commit_security_state(
    const uint8_t *body,
    const oca_callbacks_t *cb,
    const oca_validation_context_t *ctx);

/* ------------------------------------------------------------------ */
/* Convenience wrapper                                                */
/* ------------------------------------------------------------------ */

/**
 * @brief Run every MANIFEST-level check in canonical order, without the payload.
 *
 * The first half of the staged boot flow: authenticate the manifest from a
 * body-sized buffer (4096 / 36864 B) with no payload resident, then use
 * oca_locate_payload() to find the payload in storage and
 * oca_check_payload_at() to verify it once copied. Because it stops before the
 * payload, @p body_length need only cover the variant body.
 *
 * oca_validate() is exactly this followed by oca_check_payload(), so the
 * canonical order lives in one place and the two entry points cannot drift.
 *
 * Cheapest first, so a manifest that cannot boot costs as little as possible to
 * reject. Ordering that matters and is easy to get wrong when composing by hand:
 *   - oca_check_format_version() and then oca_check_manifest_length() run
 *     right after the magic, before any further field is parsed — the trailer
 *     included — as the format requires, so a body of the wrong length is
 *     reported as such whichever variant it claims to be;
 *   - oca_check_manifest_hash() runs EARLY, right after the framing checks
 *     and before any field is decoded, so
 *     corruption is reported as corruption rather than as whichever field
 *     decodes wrong out of the damaged bytes;
 *   - oca_determine_secure_boot() runs ONCE, after the integrity and structural
 *     checks — its highest-priority input is a manifest bit, so it must not read
 *     one out of a body that failed its hash — and before every check that
 *     consumes the determination. Those checks each re-derive it and require the
 *     record to still match, so this establishes a reference rather than a
 *     verdict they inherit;
 *   - oca_check_payload_encryption_precondition() runs directly after the
 *     determination: it is the only gated check that spends no hardware read at
 *     all, so an encrypted payload on a non-secure part is rejected before any
 *     identity callback and long before a public-key operation;
 *   - oca_check_payload_algorithms() runs next. It reads only the manifest,
 *     and rejects a payload whose hash, cipher, key source or KDF this build
 *     does not enable before the signature check, and before the caller
 *     commits device state for a manifest that can never boot;
 *   - oca_check_signature_posture() runs after oca_check_signing_description(),
 *     whose checks make the signature_type bytes meaningful, and before any key
 *     is authorized or used: a manifest relying on an algorithm the device has
 *     disabled, or lacking a cohort it demands, costs two device-state reads;
 *   - the identity, lifecycle, and version-range checks run BEFORE the crypto
 *     block. They are cheap device reads against manifest constraints, and a
 *     manifest aimed at the wrong part is not worth a signature verification;
 *   - oca_check_root_key_revocation() runs BEFORE oca_check_signature(), so a
 *     revoked key is never exercised;
 *   - oca_check_security_version() runs BEFORE the signature as a cheap early
 *     reject, and again after it by default;
 *   - oca_check_authentication_complete() runs LAST. Under secure boot it
 *     requires every word the checks above leave in the context.
 *
 * The stage does not pass just by reaching its end. It ORs the result of
 * each check into a record before it tests that result, and works both its
 * own OCA_OK and `manifest_verified` out from the record. A check whose
 * refusal did not stop the stage therefore still leaves the stage refusing,
 * with OCA_FAIL_MANIFEST_NOT_VERIFIED, and the word clear.
 *
 * Each of those orderings is pinned by a test in test/unit_test.c that observes
 * callback invocation counts, not just result codes — an ordering claim a
 * return value alone cannot substantiate.
 *
 * @param[in]     body         Manifest body. See the length contract above.
 * @param[in]     body_length  Bytes available; need only cover the body.
 * @param[in]     cb           Callback table. May be NULL: each check reports
 *                             OCA_FAIL_CALLBACK_UNAVAILABLE for the callback IT
 *                             needs, which names the missing capability, and a
 *                             permissive manifest that constrains nothing needs
 *                             no callbacks at all.
 * @param[in,out] ctx          Caller-owned, so the staged flow can carry what
 *                             this established into a later
 *                             oca_check_payload_at() or
 *                             oca_commit_security_state(). Reset on entry, so a
 *                             forgotten oca_validation_context_init() cannot
 *                             carry a previous run's verdict into this one. NULL
 *                             declines the record, not the determination — an
 *                             internal context is used and every check runs
 *                             identically.
 * @retval OCA_OK                  Every manifest-level check passed, and
 *                                 `manifest_verified` in the context holds
 *                                 OCA_SECURE_TRUE.
 * @retval OCA_FAIL_MANIFEST_NOT_VERIFIED  The stage reached its end, and its
 *                                 record of the checks holds a refusal that
 *                                 did not stop it.
 * @retval OCA_FAIL_INVALID_ARG    @p body was NULL.
 * @retval OCA_FAIL_TRUNCATED      @p body_length is short of the variant body.
 * @retval OCA_FAIL_SECURE_BOOT_STATE_CHANGED  A secure-boot reporter stopped
 *                                 agreeing with the determination made for this
 *                                 validation, or the device's class revocation
 *                                 stopped agreeing with a skip it recorded.
 * @return Otherwise the result of the first failing check, in the order listed
 *         above — any manifest-level code, from OCA_FAIL_MAGIC through
 *         OCA_FAIL_AUTHENTICATION_INCOMPLETE. Never a payload-stage code
 *         (OCA_FAIL_PAYLOAD_*, OCA_FAIL_DECRYPT, OCA_FAIL_NO_PROVISIONED_SECRET)
 *         or OCA_FAIL_SECURITY_STATE_UPDATE, which only the payload check and
 *         the commit return.
 */
oca_result_t oca_validate_manifest(
    const uint8_t *body,
    size_t         body_length,
    const oca_callbacks_t *cb,
    oca_validation_context_t *ctx);

/**
 * @brief Validate a whole bundle: every check, including the payload stage.
 *
 * The WHOLE-BUNDLE entry point. Composes every oca_check_* function in the
 * canonical order and stops on the first failure.
 *
 * Applies to manifests whose payload adjoins the body in one already-trusted
 * buffer — the bundle layout a host tool produces. It is one code path, not the
 * only legal arrangement: payload_offset lets a manifest place its payload
 * anywhere, and one that does is refused here with OCA_FAIL_PAYLOAD_LOCATION
 * rather than mis-validated. Booting from external storage, where the offset
 * has to be bounded before it is followed, wants the staged flow described at
 * the top of this header — oca_validate_manifest(), oca_locate_payload(),
 * oca_check_payload_at().
 *
 * @param[in] body         Manifest body with its payload immediately after it,
 *                         in one buffer.
 * @param[in] body_length  Total size of @p body.
 * @param[in] cb           Callback table.
 * @param[in,out] ctx      The caller's record of this validation. A boot path
 *                         supplies one. oca_validation_verdict() reads it
 *                         after this returns. oca_commit_security_state()
 *                         needs the determination it holds: without it the
 *                         commit would have to determine afresh, at a
 *                         different moment from the decision it is committing.
 *                         NULL uses an internal context. Every check runs the
 *                         same way, and the caller is left with the result
 *                         alone: no verdict to test and nothing to commit
 *                         with. That suits a host tool.
 * @param[out] out_plaintext  Receives the validated plaintext location and
 *                            recovered length — where the payload's images are.
 *                            Written ONLY on OCA_OK, so a caller is never handed
 *                            a location the payload checks had not finished
 *                            verifying. NULL declines the report and changes no
 *                            verdict. Supplied for a cleartext payload as well
 *                            as an encrypted one, so finding the images does not
 *                            require asking which it was. An empty region when
 *                            the manifest declares no payload.
 * @retval OCA_OK  Every check passed. A boot path acts on the bundle only
 *                 when oca_validation_verdict() on @p ctx is OCA_SECURE_TRUE
 *                 as well.
 * @return Otherwise the result of the first failing check — everything
 *         oca_validate_manifest() can return, followed by the payload-stage
 *         codes oca_check_payload() documents.
 */
oca_result_t oca_validate(
    const uint8_t *body,
    size_t         body_length,
    const oca_callbacks_t *cb,
    oca_validation_context_t *ctx,
    oca_payload_plaintext_t *out_plaintext);

#ifdef __cplusplus
}
#endif

#endif /* OCA_VALIDATOR_H */
