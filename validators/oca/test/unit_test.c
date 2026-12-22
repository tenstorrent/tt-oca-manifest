// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
/*
 * unit_test.c — In-tree C unit tests for the OCA validator library.
 *
 * Host-side only. Links against liboca_validator.a and the
 * unit_helpers.h framework. Run via `make unit_test`.
 *
 * These tests exercise every check function in isolation plus the
 * canonical-order composition. Cryptographic correctness (real SHA-256
 * digests, real signature verification) is the integration-test layer's
 * job; here we use a tautological hash stub that always returns the
 * embedded hash so the dispatch path is exercised end-to-end without
 * needing OpenSSL in the unit-test binary.
 */

#include <stdint.h>
#include <string.h>

#include "oca_validator.h"
#include "algorithms.h"
#include "oca_compare.h"
#include "oca_layout.h"
#include "oca_layout_classic.h"
#include "oca_layout_pqc.h"   /* PQC body size, for the cross-variant checks */
#include "oca_verdict.h"
#include "parser.h"
#include "secure_boot.h"
#include "unit_helpers.h"

/* What a test's fixtures need the build configuration to enable, for
 * RUN_TEST_IF and for the tests of each setting's off branch: the variant a
 * fixture's body is framed as, and the algorithms its description or payload
 * names. */
#define CFG_CLASSIC    OCA_CFG_VARIANT_CLASSIC
#define CFG_PQC        OCA_CFG_VARIANT_PQC
#define CFG_RSA        OCA_CFG_SIG_RSA_3072_PKCS1V15_SHA256
#define CFG_ECDSA_P256 OCA_CFG_SIG_ECDSA_P256_SHA256
#define CFG_ECDSA_P384 OCA_CFG_SIG_ECDSA_P384_SHA384
#define CFG_ML_DSA_87  OCA_CFG_SIG_ML_DSA_87
#define CFG_DER_RSA    OCA_CFG_DER_RSA_PUBLIC_KEY
#define CFG_DER_ECDSA  OCA_CFG_DER_ECDSA_SIGNATURE
#define CFG_AES_128    OCA_CFG_CIPHER_AES_128_CBC
#define CFG_AES_256    OCA_CFG_CIPHER_AES_256_CBC
#define CFG_SECURE_BOOT (!OCA_CFG_SECURE_BOOT_DISABLED)
#define CFG_SHA2_256   OCA_CFG_HASH_SHA2_256
#define CFG_SHA2_384   OCA_CFG_HASH_SHA2_384

/* The hash the fixtures declare: SHA2-256 where the build enables it, and
 * SHA2-384 in a build that has only that. The stub digests are whatever the
 * fixture stores, so a test that is not about one hash works with either. */
#if CFG_SHA2_256
#define TEST_HASH_TYPE   OCA_HASH_TYPE_SHA2_256
#define TEST_DIGEST_SIZE 32u
#else
#define TEST_HASH_TYPE   OCA_HASH_TYPE_SHA2_384
#define TEST_DIGEST_SIZE 48u
#endif

/* The cap tests build a TOC one entry past the cap, and the malformed-TOC case
 * writes four entries, so the fixture's TOC holds whichever is more. A cap past
 * CAP_TOC_MAX_TESTED would need a TOC too large to hold, so those tests are not
 * run under it; the entry count is then never used, and the cap + 1 that wraps
 * at the largest cap is never taken. */
#define CAP_TOC_MAX_TESTED 4096u
#define CAP_TOC_TESTED     (OCA_TOC_MAX_IMAGES <= CAP_TOC_MAX_TESTED)
#define CAP_TOC_ENTRIES    (!CAP_TOC_TESTED ? 4u \
                            : OCA_TOC_MAX_IMAGES < 4u ? 4u : OCA_TOC_MAX_IMAGES + 1u)

int g_unit_total = 0;
int g_unit_failed = 0;
int g_unit_current_failed = 0;
int g_unit_not_run = 0;

/* Registered tests, in declaration order. A test registered with needs this
 * build does not meet keeps its slot, so --reverse still reverses one list. */
static const char   *g_reg_names[OCA_UNIT_MAX_TESTS];
static unit_test_fn  g_reg_fns[OCA_UNIT_MAX_TESTS];
static const char   *g_reg_unmet[OCA_UNIT_MAX_TESTS];
static int           g_reg_count;

void unit_register_if(int met, const char *needs, const char *name, unit_test_fn fn)
{
    if (g_reg_count >= OCA_UNIT_MAX_TESTS) {
        fprintf(stderr, "unit_register: OCA_UNIT_MAX_TESTS (%d) exceeded; "
                        "raise it rather than dropping tests\n", OCA_UNIT_MAX_TESTS);
        return;
    }
    g_reg_names[g_reg_count] = name;
    g_reg_fns[g_reg_count]   = fn;
    g_reg_unmet[g_reg_count] = met ? NULL : needs;
    g_reg_count++;
}

void unit_register(const char *name, unit_test_fn fn)
{
    unit_register_if(1, NULL, name, fn);
}

void unit_run_all(int reverse)
{
    for (int n = 0; n < g_reg_count; ++n) {
        int i = reverse ? (g_reg_count - 1 - n) : n;
        if (g_reg_unmet[i] != NULL) {
            g_unit_not_run++;
            fprintf(stderr, "NOT RUN: %s (needs %s)\n", g_reg_names[i], g_reg_unmet[i]);
            continue;
        }
        g_unit_total++;
        g_unit_current_failed = 0;
        test_fixture_reset();
        g_reg_fns[i]();
        if (g_unit_current_failed) {
            g_unit_failed++;
            fprintf(stderr, "FAIL: %s\n", g_reg_names[i]);
        } else {
            fprintf(stderr, "PASS: %s\n", g_reg_names[i]);
        }
    }
}

/* ------------------------------------------------------------------ */
/* Fixed-time comparison primitives (oca_compare.h)                   */
/*                                                                    */
/* Timing itself is not asserted here — a wall-clock assertion would   */
/* be flaky and platform-dependent. What these pin down is the         */
/* functional contract, including the cases where a naive fold gets it */
/* wrong: a difference in the FINAL byte must still be detected (an    */
/* accumulator that is tested inside the loop would miss it), and      */
/* mask-excluded positions must be ignored no matter how they differ.  */
/* ------------------------------------------------------------------ */

TEST(test_ct_diff_detects_difference_at_any_position)
{
    uint8_t a[32], b[32];
    memset(a, 0x5A, sizeof a);

    memcpy(b, a, sizeof b);
    ASSERT_EQ_INT(oca_ct_diff(a, b, sizeof a), 0);        /* equal */

    for (unsigned i = 0u; i < sizeof a; ++i) {
        memcpy(b, a, sizeof b);
        b[i] ^= 0x01u;
        ASSERT_TRUE(oca_ct_diff(a, b, sizeof a) != 0);    /* incl. first + last */
    }
}

TEST(test_ct_diff_zero_length_is_equal)
{
    uint8_t a[1] = { 0x11u }, b[1] = { 0x22u };
    ASSERT_EQ_INT(oca_ct_diff(a, b, 0u), 0);
}

TEST(test_ct_diff_masked_ignores_unselected_bytes)
{
    uint8_t a[32], b[32];
    memset(a, 0xAAu, sizeof a);
    memset(b, 0xAAu, sizeof b);

    /* Differ everywhere, select nothing → equal. */
    memset(b, 0x55u, sizeof b);
    ASSERT_EQ_INT(oca_ct_diff_masked(a, b, sizeof a, 0x00000000u), 0);

    /* Differ only at byte 7; selecting byte 7 catches it, selecting others does not. */
    memcpy(b, a, sizeof b);
    b[7] ^= 0xFFu;
    ASSERT_TRUE(oca_ct_diff_masked(a, b, sizeof a, 1u << 7) != 0);
    ASSERT_EQ_INT(oca_ct_diff_masked(a, b, sizeof a, 1u << 6), 0);
    ASSERT_TRUE(oca_ct_diff_masked(a, b, sizeof a, 0xFFFFFFFFu) != 0);

    /* Highest selectable position (byte 31) is reachable — an off-by-one in the
     * shift would silently stop enforcing the last byte. */
    memcpy(b, a, sizeof b);
    b[31] ^= 0xFFu;
    ASSERT_TRUE(oca_ct_diff_masked(a, b, sizeof a, 1u << 31) != 0);
    ASSERT_EQ_INT(oca_ct_diff_masked(a, b, sizeof a, 1u << 30), 0);
}

TEST(test_ct_any_nonzero)
{
    uint8_t buf[32];
    memset(buf, 0, sizeof buf);
    ASSERT_EQ_INT(oca_ct_any_nonzero(buf, sizeof buf), 0);
    for (unsigned i = 0u; i < sizeof buf; ++i) {
        memset(buf, 0, sizeof buf);
        buf[i] = 0x01u;
        ASSERT_TRUE(oca_ct_any_nonzero(buf, sizeof buf) != 0);
    }
}

TEST(test_ct_any_overlap)
{
    uint8_t a[14], b[14];
    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    ASSERT_EQ_INT(oca_ct_any_overlap(a, b, sizeof a), 0);

    /* Disjoint bits in the same byte do not overlap. */
    a[3] = 0x0Fu;
    b[3] = 0xF0u;
    ASSERT_EQ_INT(oca_ct_any_overlap(a, b, sizeof a), 0);

    /* A single shared bit, in the last byte, does. */
    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    a[13] = 0x80u;
    b[13] = 0x80u;
    ASSERT_TRUE(oca_ct_any_overlap(a, b, sizeof a) != 0);
}

/* ------------------------------------------------------------------ */
/* Manifest-builder helpers                                           */
/* ------------------------------------------------------------------ */

/* A producer fills every unselected identity byte with MANIFEST_UNUSED_BYTE. */
static void fill_unused_identity(uint8_t *buf)
{
    memset(buf + OCA_OFF_CHIPLET_ID, OCA_MANIFEST_UNUSED_BYTE, OCA_LEN_IDENTITY);
    memset(buf + OCA_OFF_PACKAGE_ID, OCA_MANIFEST_UNUSED_BYTE, OCA_LEN_IDENTITY);
    memset(buf + OCA_OFF_SYSTEM_ID,  OCA_MANIFEST_UNUSED_BYTE, OCA_LEN_IDENTITY);
}

/* The algorithms the fixtures declare: TEST_HASH_TYPE for both digests, and
 * the SP 800-108r1 KDF an encrypted payload uses. */
static void declare_supported_algorithms(uint8_t *buf)
{
    buf[OCA_OFF_MANIFEST_HASH_TYPE] = TEST_HASH_TYPE;
    buf[OCA_OFF_PAYLOAD_HASH_TYPE] = TEST_HASH_TYPE;
    buf[OCA_OFF_ENCRYPTION_KDF] =
        (uint8_t)(OCA_KDF_SP800_108_HMAC_SHA256 & 0xFFu);
    buf[OCA_OFF_ENCRYPTION_KDF + 1] =
        (uint8_t)(OCA_KDF_SP800_108_HMAC_SHA256 >> 8);
}

/* payload_encryption_control for an encrypted payload keyed by the pre-shared
 * secret, as the packer writes it. */
#define ENCRYPTED_PRESHARED \
    (OCA_ENCRYPTION_ENCRYPTED_PAYLOAD_BIT \
     | (OCA_KEY_SOURCE_PRESHARED << OCA_ENCRYPTION_INPUT_KEY_SOURCE_SHIFT))

static void build_minimal_manifest(uint8_t buf[OCA_CLASSIC_BODY_SIZE])
{
    memset(buf, 0, OCA_CLASSIC_BODY_SIZE);
    memcpy(buf + OCA_OFF_MAGIC,
           OCA_CLASSIC_MAGIC, OCA_MAGIC_LEN);
    memcpy(buf + OCA_OFF_MANIFEST_IDENTIFIER, "UNIT", 4);
    /* version major/minor */
    buf[OCA_OFF_MANIFEST_VERSION_MAJOR + 0] =
        (uint8_t)(OCA_LIB_MANIFEST_MAJOR & 0xFF);
    buf[OCA_OFF_MANIFEST_VERSION_MINOR + 0] =
        (uint8_t)(OCA_LIB_MANIFEST_MINOR & 0xFF);
    /* manifest_length = 4096 */
    buf[OCA_OFF_MANIFEST_LENGTH + 1] = 0x10;
    fill_unused_identity(buf);
    declare_supported_algorithms(buf);
    /* payload_offset = body_size: what every producer writes for a contiguous
     * bundle, and what oca_check_payload requires before it will assume the
     * payload follows the body. Leaving it zero models no real manifest. */
    buf[OCA_CLASSIC_OFF_PAYLOAD_OFFSET + 1] = 0x10;
    /* trailer */
    memset(buf + OCA_CLASSIC_OFF_TRAILER,
           OCA_CLASSIC_TRAILER_BYTE, OCA_CLASSIC_TRAILER_LEN);
    /* manifest_hash: set to a recognizable sentinel and have the stub
     * hash callback below return the same bytes. */
    for (unsigned i = 0; i < 32; ++i) {
        buf[OCA_CLASSIC_OFF_MANIFEST_HASH + i] = (uint8_t)i;
    }
}

static void set_selector_bit(uint8_t buf[OCA_CLASSIC_BODY_SIZE], unsigned n)
{
    buf[OCA_OFF_SELECTOR_BITS + (n / 8)] |=
        (uint8_t)(1u << (n % 8));
}

static void set_lifecycle_states(uint8_t buf[OCA_CLASSIC_BODY_SIZE],
                                 oca_lifecycle_level_t level,
                                 uint32_t bitmap)
{
    unsigned off;
    switch (level) {
        case OCA_LIFECYCLE_LEVEL_CHIPLET:
            off = OCA_OFF_LIFECYCLE_CHIPLET_STATES; break;
        case OCA_LIFECYCLE_LEVEL_PACKAGE:
            off = OCA_OFF_LIFECYCLE_PACKAGE_STATES; break;
        case OCA_LIFECYCLE_LEVEL_SYSTEM:
            off = OCA_OFF_LIFECYCLE_SYSTEM_STATES; break;
        default: return;
    }
    buf[off + 0] = (uint8_t)(bitmap & 0xFF);
    buf[off + 1] = (uint8_t)((bitmap >> 8) & 0xFF);
    buf[off + 2] = (uint8_t)((bitmap >> 16) & 0xFF);
    buf[off + 3] = (uint8_t)((bitmap >> 24) & 0xFF);
}

static void set_version_range(uint8_t buf[OCA_CLASSIC_BODY_SIZE],
                              oca_version_level_t level,
                              uint16_t major_min, uint16_t minor_min,
                              uint16_t major_max, uint16_t minor_max)
{
    unsigned off;
    switch (level) {
        case OCA_VERSION_LEVEL_CHIPLET:
            off = OCA_OFF_VERSION_RANGE_CHIPLET; break;
        case OCA_VERSION_LEVEL_PACKAGE:
            off = OCA_OFF_VERSION_RANGE_PACKAGE; break;
        case OCA_VERSION_LEVEL_SYSTEM:
            off = OCA_OFF_VERSION_RANGE_SYSTEM; break;
        default: return;
    }
    /* minor_min, major_min, minor_max, major_max — each LE u16. */
    buf[off + 0] = (uint8_t)(minor_min & 0xFF);
    buf[off + 1] = (uint8_t)((minor_min >> 8) & 0xFF);
    buf[off + 2] = (uint8_t)(major_min & 0xFF);
    buf[off + 3] = (uint8_t)((major_min >> 8) & 0xFF);
    buf[off + 4] = (uint8_t)(minor_max & 0xFF);
    buf[off + 5] = (uint8_t)((minor_max >> 8) & 0xFF);
    buf[off + 6] = (uint8_t)(major_max & 0xFF);
    buf[off + 7] = (uint8_t)((major_max >> 8) & 0xFF);
}

/* ------------------------------------------------------------------ */
/* Callback stubs                                                     */
/* ------------------------------------------------------------------ */

/* A context object recording a completed, successful authentication of a
 * classic manifest that names the classical class.
 *
 * Tests about the mechanics of an encrypted payload — decryption, and the TOC
 * and hash chain of what it recovers — are not about what the payload stage
 * requires of its context, so they pass a copy of this, from
 * authenticated_ctx(), and go on exercising what they were written for. Their
 * bundles name the classical class to match it. Tests of a cleartext payload
 * pass a copy of g_determined_nonsecure, from nonsecure_ctx(). Tests that ARE
 * about the context build their own, so the state under test is visible at
 * the call site. */
static const oca_validation_context_t g_authenticated = {
    .secure_boot_determined              = OCA_SECURE_TRUE,  /* a validation ran to completion */
    .secure_boot_enabled                 = OCA_SECURE_TRUE,
    .manifest_is_classic                 = OCA_SECURE_TRUE,
    .manifest_is_pqc                     = OCA_SECURE_FALSE,
    .secure_boot_enforce_classic         = OCA_SECURE_TRUE,
    .secure_boot_enforce_pqc             = OCA_SECURE_FALSE,
    .secure_boot_key_authorized_classic  = OCA_SECURE_TRUE,  /* implied: verification needs it */
    .secure_boot_key_authorized_pqc      = OCA_SECURE_FALSE,
    .secure_boot_posture_met             = OCA_SECURE_TRUE,  /* implied: verification needs it too */
    .secure_boot_skip_classic            = OCA_SECURE_FALSE,
    .secure_boot_skip_pqc                = OCA_SECURE_FALSE,
    .secure_boot_authenticated           = OCA_SECURE_TRUE,
    .secure_boot_device_disabled         = OCA_SECURE_FALSE,
    .manifest_verified                   = OCA_SECURE_TRUE   /* the manifest stage passed */
};

/* A context recording a completed determination that came back IN FORCE, with
 * nothing yet authenticated. What oca_determine_secure_boot() leaves behind on a
 * secure part, and therefore what a check gated on the determination must be
 * handed to engage at all. */
static const oca_validation_context_t g_determined_secure = {
    .secure_boot_determined              = OCA_SECURE_TRUE,
    .secure_boot_enabled                 = OCA_SECURE_TRUE,
    .manifest_is_classic                 = OCA_SECURE_TRUE,
    .manifest_is_pqc                     = OCA_SECURE_FALSE,
    .secure_boot_enforce_classic         = OCA_SECURE_TRUE,
    .secure_boot_enforce_pqc             = OCA_SECURE_FALSE,
    .secure_boot_key_authorized_classic  = OCA_SECURE_FALSE,
    .secure_boot_key_authorized_pqc      = OCA_SECURE_FALSE,
    .secure_boot_authenticated           = OCA_SECURE_FALSE,
    .secure_boot_device_disabled         = OCA_SECURE_FALSE
};

/* A determination in force with the device posture met and the ROOT key
 * already authorized, and nothing yet authenticated. This is what
 * oca_check_signature() is handed in the composed pipeline, and the minimum it
 * will act on: authorization is recorded precisely so a context lacking it
 * cannot reach the verifier. Distinct from g_determined_secure, which stops one
 * check earlier. */
static const oca_validation_context_t g_authorized_secure = {
    .secure_boot_determined              = OCA_SECURE_TRUE,
    .secure_boot_enabled                 = OCA_SECURE_TRUE,
    .manifest_is_classic                 = OCA_SECURE_TRUE,
    .manifest_is_pqc                     = OCA_SECURE_FALSE,
    .secure_boot_enforce_classic         = OCA_SECURE_TRUE,
    .secure_boot_enforce_pqc             = OCA_SECURE_FALSE,
    .secure_boot_key_authorized_classic  = OCA_SECURE_TRUE,
    .secure_boot_key_authorized_pqc      = OCA_SECURE_FALSE,
    .secure_boot_posture_met             = OCA_SECURE_TRUE,
    .secure_boot_skip_classic            = OCA_SECURE_FALSE,
    .secure_boot_skip_pqc                = OCA_SECURE_FALSE,
    .secure_boot_authenticated           = OCA_SECURE_FALSE,
    .secure_boot_device_disabled         = OCA_SECURE_FALSE
};

/* The same, for a part where the determination came back NOT in force. Distinct
 * from a zero-initialised context, which records no determination at all — the
 * difference this field exists to express.
 *
 * Tests of a cleartext payload pass a copy of this to the payload stage, from
 * nonsecure_ctx(). A part without
 * secure boot is a case every build can check. The callbacks used with it must
 * report secure boot as not in force, as cleartext_cb() does: with no reporter
 * the library takes secure boot as in force, and this record would not match. */
static const oca_validation_context_t g_determined_nonsecure = {
    .secure_boot_determined              = OCA_SECURE_TRUE,
    .secure_boot_enabled                 = OCA_SECURE_FALSE,
    .manifest_is_classic                 = OCA_SECURE_TRUE,
    .manifest_is_pqc                     = OCA_SECURE_FALSE,
    .secure_boot_enforce_classic         = OCA_SECURE_FALSE,
    .secure_boot_enforce_pqc             = OCA_SECURE_FALSE,
    .secure_boot_key_authorized_classic  = OCA_SECURE_FALSE,
    .secure_boot_key_authorized_pqc      = OCA_SECURE_FALSE,
    .secure_boot_authenticated           = OCA_SECURE_FALSE,
    .secure_boot_device_disabled         = OCA_SECURE_FALSE,
    .manifest_verified                   = OCA_SECURE_TRUE   /* the manifest stage passed */
};

/* The payload stage writes its word in the context it is given. Each call
 * that passes a shared context therefore passes a fresh copy of it, held
 * here, and the shared contexts stay as they are written above. */
static oca_validation_context_t g_stage_ctx;

static oca_validation_context_t *nonsecure_ctx(void)
{
    g_stage_ctx = g_determined_nonsecure;
    return &g_stage_ctx;
}

static oca_validation_context_t *authenticated_ctx(void)
{
    g_stage_ctx = g_authenticated;
    return &g_stage_ctx;
}

/**
 * @brief Run the real determination over this manifest and callback table.
 *
 * What a check gated on secure boot must be handed before it will act. Using the
 * library's own determination rather than a hand-built context is deliberate: the
 * checks re-derive and compare, so a constant that happened to disagree with the
 * fixture's wiring would report OCA_FAIL_SECURE_BOOT_STATE_CHANGED and the test
 * would fail for a reason that has nothing to do with what it is testing.
 *
 * It also keeps each test honest about its own premise — the context it gets is
 * the one a real validation of this fixture would have produced.
 *
 * @param[in] body  Manifest body the check will be run against.
 * @param[in] cb    Callback table the check will be given.
 * @return A context holding this fixture's determination.
 */
static oca_validation_context_t determined_for(const uint8_t *body,
                                               const oca_callbacks_t *cb)
{
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    (void)oca_determine_secure_boot(body, cb, &ctx);
    /* The posture check and authorization too, because oca_check_signature()
     * refuses a context that does not record both. A test handed this context
     * is testing something DOWNSTREAM of them, so reaching it having skipped
     * either would not be a state the composed pipeline can produce. Tests that
     * are about either check itself build their own context, the same
     * convention the encryption-gate tests follow. */
    (void)oca_check_signature_posture(body, cb, &ctx);
    (void)oca_check_root_key_authorized(body, cb, &ctx);
    return ctx;
}

/**
 * @brief Run the determination, authorization and signature check over this
 *        manifest and callback table.
 *
 * What oca_commit_security_state() must be handed: it writes device state only
 * for a manifest whose signatures were actually checked, so a commit test that
 * started from determined_for() would be refused before reaching what it tests.
 *
 * @param[in] body  Manifest body the commit will be run against.
 * @param[in] cb    Callback table the commit will be given; its verify callback
 *                  decides whether the context comes back authenticated.
 * @return A context holding this fixture's determination, authorization and
 *         signature verdict.
 */
static oca_validation_context_t verified_for(const uint8_t *body,
                                             const oca_callbacks_t *cb)
{
    oca_validation_context_t ctx = determined_for(body, cb);
    (void)oca_check_signature(body, cb, &ctx);
    return ctx;
}

/* ------------------------------------------------------------------ */
/* Test fixture — everything the stub callbacks report                */
/*                                                                    */
/* The library reaches device state, crypto material, and a hash      */
/* engine through callbacks, none of which exist on a host. Every     */
/* value the stubs below hand back therefore has to be invented by    */
/* the case under test, and it lives here.                            */
/*                                                                    */
/* One struct, one reset, and RUN_TEST performs the reset before      */
/* every case, so a case cannot observe values another case set. That */
/* matters more than it looks: several cases assert on how many times */
/* a callback fired, and a counter that outlived the clearing it      */
/* appeared to be covered by would make one case's assertion depend   */
/* on which cases ran before it.                                     */
/*                                                                    */
/* Zeroed means "the device answers nothing": every *_present flag is */
/* false, so each readback stub reports OCA_HW_UNAVAILABLE, which the */
/* validator treats as a hard failure rather than a waiver. A case    */
/* that neglects to set a value it depends on therefore fails, rather */
/* than passing on a value left behind by an earlier case.            */
/*                                                                    */
/* Reset explicitly with test_fixture_reset() only when a single case */
/* needs fresh state partway through — two validations in one case,   */
/* say. Normal cases need no call at all.                             */
/* ------------------------------------------------------------------ */
typedef struct {
    /* Manifest body the tautological hash stubs read their answer out of. */
    const uint8_t *hash_body;
    /* Where that body keeps its manifest_hash. Zero — never a real offset —
     * means the Classic position, so classical tests set nothing; a PQC-body
     * test sets OCA_PQC_OFF_MANIFEST_HASH. */
    size_t manifest_hash_off;

    /* Hardware identity, as the readback stub reports it. */
    uint8_t chiplet_id[32];
    uint8_t package_id[32];
    uint8_t system_id[32];
    bool    identity_present;

    /* Lifecycle state, as the readback stub reports it. */
    oca_lifecycle_token_t lifecycle_token;
    bool                  lifecycle_present;

    /* Hardware version, as the readback stub reports it. */
    uint16_t version_major;
    uint16_t version_minor;
    bool     version_present;

    /* Device-stored secure-boot state — an in-memory stand-in for fuses and
     * OTP: one ROOT-key revocation bitmap per algorithm family, plus the
     * 128-bit security-version flags. */
    uint8_t revoke[16];
    uint8_t revoke_pqc[16];
    uint8_t secver[16];
    /* The two signature posture registers are 8 bytes, not 16 — they mirror
     * their manifest fields, and those are u64. */
    uint8_t cohort[8];
    uint8_t class_revoke[8];
    bool    fail_set;
    bool    fail_set_revoke_pqc;
    /* Fail the ROOT-key revocation READ for one family, so a case can drive the
     * check and the commit down their unreadable-state paths per family. */
    bool    fail_get_revoke_classic;
    bool    fail_get_revoke_pqc;

    /* Ciphertext-aware digest state. The payload digest stub returns
     * `ct_digest` when hashing the ciphertext (matched by pointer and length)
     * and all-zero for anything else, so the plaintext hash chain recomputes to
     * a known all-zero value. Clearing `return_ct_digest` is how a case makes
     * the ciphertext hash fail to match. */
    const uint8_t *ciphertext;
    size_t         ciphertext_len;
    uint8_t        ct_digest[OCA_LEN_HASH_FIELD];
    bool           return_ct_digest;

    /* Invocation counters, deliberately inside the fixture rather than beside
     * it. `set_calls` lets a case assert the commit behaviour and validation's
     * read-only contract; the rest let a case assert WHICH input was consulted,
     * which a verdict alone cannot show — "the manifest outranked the device"
     * and "the device happened to agree" produce the same verdict. */
    int set_calls;
    int secver_calls;
    int sb_disabled_calls;
    int sb_active_calls;
    int decrypt_calls;
    int sig_calls;
    /* The hardware readers and the revocation reader. Counted so a case can
     * assert that a check was reached, or that it was not — which is the only
     * way to state an ordering claim about work that has no other side effect. */
    int identity_calls;
    int lifecycle_calls;
    int version_calls;
    int revoke_calls;
    /* Per-family split of the revocation reader and writer, so a case can
     * assert which family's state a check consulted or a commit wrote. */
    int revoke_pqc_calls;
    int set_revoke_classic_calls;
    int set_revoke_pqc_calls;

    /* What the decryption descriptor carried, captured for assertions. Inside
     * the fixture rather than beside it for the same reason the counters are:
     * a stale observation from an earlier case is indistinguishable from this
     * case's. */
    oca_encryption_type_t seen_cipher;
    oca_kdf_t             seen_kdf;
    oca_key_source_t      seen_key_source;
    uint16_t              seen_secret_select;
    const uint8_t        *seen_iv;
    const uint8_t        *seen_kdf_input;
    size_t                seen_ciphertext_len;

    /* Plaintext a decrypt stub hands back. A caller-shaped buffer, so its
     * address is what a report assertion compares against. */
    const uint8_t *struct_pt;
    size_t         struct_pt_len;

    /* Scratch payload buffers the stubs return. Cleared with everything else, so
     * a case that forgets to build one gets an empty TOC rather than whatever
     * the previous case left. */
    uint8_t plaintext_toc[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE + 8u];
    uint8_t cap_toc[OCA_TOC_HEADER_SIZE + CAP_TOC_ENTRIES * (OCA_TOC_ENTRY_SIZE + 8u)];
} test_fixture_t;

static test_fixture_t g_fx;

void test_fixture_reset(void)
{
    memset(&g_fx, 0, sizeof g_fx);
}

/* Tautological hash: copy the manifest's embedded manifest_hash bytes back
 * out as the "computed" digest. Lets dispatch tests succeed without a real
 * hash implementation. */
static oca_result_t stub_hash_pass(oca_hash_type_t type,
                                   const uint8_t *msg, size_t msg_len,
                                   uint8_t *out, size_t digest_len)
{
    size_t hash_off = g_fx.manifest_hash_off != 0u
        ? g_fx.manifest_hash_off : OCA_CLASSIC_OFF_MANIFEST_HASH;
    (void)type; (void)msg; (void)msg_len;
    memcpy(out, g_fx.hash_body + hash_off, digest_len);
    return OCA_OK;
}

/* Authorizes whatever key it is handed, and counts the calls.
 *
 * Under the check ordering a signature cannot be verified without the key first
 * being authorized, so every table that wires verify_signature wires this too.
 * Tests specifically about authorization substitute their own. */
static int g_authorize_calls;
static oca_result_t authorize_any_cb(const oca_crypto_blob_t *public_key,
                                     const uint8_t select[16])
{
    (void)public_key; (void)select;
    g_authorize_calls++;
    return OCA_OK;
}

/* Refuses every key, for the negative direction. */
static oca_result_t authorize_none_cb(const oca_crypto_blob_t *public_key,
                                      const uint8_t select[16])
{
    (void)public_key; (void)select;
    g_authorize_calls++;
    return OCA_FAIL_ROOT_KEY_UNAUTHORIZED;
}

/* Captures which key each authorization call was handed — bytes, select, and
 * algorithm family — so the per-class tests can assert each class consulted
 * its OWN anchor rather than merely that the callback ran twice. Outside the
 * fixture like g_authorize_calls, so reset both by hand where asserted on. */
static const uint8_t *g_auth_key_bytes[2];
static const uint8_t *g_auth_select[2];
static oca_key_algorithm_t g_auth_algo[2];
static oca_crypto_blob_t g_auth_pk_blob[2];
static oca_result_t authorize_capture_cb(const oca_crypto_blob_t *public_key,
                                         const uint8_t select[16])
{
    if (g_authorize_calls >= 0 && g_authorize_calls < 2) {
        g_auth_key_bytes[g_authorize_calls] = public_key->bytes;
        g_auth_select[g_authorize_calls]   = select;
        g_auth_algo[g_authorize_calls]     = public_key->key_algorithm;
        g_auth_pk_blob[g_authorize_calls]  = *public_key;
    }
    g_authorize_calls++;
    return OCA_OK;
}

/* Hash-like behavior for the tamper test: returns a different digest if any
 * byte in msg differs from a baseline. */
static oca_result_t stub_hash_fail(oca_hash_type_t type,
                                   const uint8_t *msg, size_t msg_len,
                                   uint8_t *out, size_t digest_len)
{
    (void)type; (void)msg; (void)msg_len;
    memset(out, 0xFF, digest_len);
    return OCA_OK;
}

/* Identity readback: reports whatever the case put in the fixture.
 *
 * A case that set no identity gets OCA_HW_UNAVAILABLE, which the validator
 * hard-fails — so forgetting to set one is a test failure, not a silent pass on
 * a zeroed identity that some manifest might happen to match. */
static oca_hw_result_t fixed_identity_cb(oca_id_kind_t field,
                                         uint8_t out[32])
{
    g_fx.identity_calls++;
    if (!g_fx.identity_present) return OCA_HW_UNAVAILABLE;
    switch (field) {
        case OCA_ID_CHIPLET: memcpy(out, g_fx.chiplet_id, 32); break;
        case OCA_ID_PACKAGE: memcpy(out, g_fx.package_id, 32); break;
        case OCA_ID_SYSTEM:  memcpy(out, g_fx.system_id,  32); break;
        default: return OCA_HW_ERROR;
    }
    return OCA_HW_OK;
}

/* Lifecycle readback. Reports UNKNOWN alongside the unavailable sentinel rather
 * than leaving the output untouched, which is what the callback contract asks
 * of a real implementation that cannot determine the state. */
static oca_hw_result_t fixed_lifecycle_cb(oca_lifecycle_level_t level,
                                          oca_lifecycle_token_t *out)
{
    (void)level;
    g_fx.lifecycle_calls++;
    if (!g_fx.lifecycle_present) {
        *out = OCA_LIFECYCLE_UNKNOWN;
        return OCA_HW_UNAVAILABLE;
    }
    *out = g_fx.lifecycle_token;
    return OCA_HW_OK;
}

/* Version readback. */
static oca_hw_result_t fixed_version_cb(oca_version_level_t level,
                                        uint16_t *out_major,
                                        uint16_t *out_minor)
{
    (void)level;
    g_fx.version_calls++;
    if (!g_fx.version_present) return OCA_HW_UNAVAILABLE;
    *out_major = g_fx.version_major;
    *out_minor = g_fx.version_minor;
    return OCA_HW_OK;
}

/* verify_signature stub returning OCA_OK, so secure-boot tests need no OpenSSL. */
static oca_result_t pass_signature_cb(const oca_crypto_blob_t *sig,
                                      const oca_crypto_blob_t *pk,
                                      const oca_signed_message_t *message)
{
    (void)sig; (void)pk; (void)message;
    return OCA_OK;
}

/* Secure-boot-state predicates. Since secure boot is secure-by-default when
 * undetermined, a non-secure test manifest must explicitly report "off". */
static oca_secure_bool_t sb_inactive_cb(void) { return OCA_SECURE_FALSE; }
static oca_secure_bool_t sb_active_cb(void)   { return OCA_SECURE_TRUE; }

/* ------------------------------------------------------------------ */
/* Device-asserted secure-boot disable                                */
/*                                                                    */
/* The determination has three inputs plus a default, and seven distinct
 * combinations. */
/* All seven are enumerated below: rows 1-5 are decided without       */
/* the device-disable input, rows 6-7 by it.                          */
/*                                                                    */
/* Counting reporters are used wherever the property is about WHICH   */
/* input was consulted rather than what came back — a verdict alone   */
/* cannot distinguish "the manifest outranked the device" from "the   */
/* device happened to agree".                                         */
/* ------------------------------------------------------------------ */

static oca_secure_bool_t sb_disabled_true_cb(void)
{
    g_fx.sb_disabled_calls++; return OCA_SECURE_TRUE;
}
static oca_secure_bool_t sb_disabled_false_cb(void)
{
    g_fx.sb_disabled_calls++; return OCA_SECURE_FALSE;
}
static oca_secure_bool_t sb_active_counting_cb(void)
{
    g_fx.sb_active_calls++; return OCA_SECURE_TRUE;
}

/* A manifest whose secure_boot_control bit is set — used to prove the manifest
 * outranks every device-side answer. */
static void build_sb_asserting_manifest(uint8_t buf[OCA_CLASSIC_BODY_SIZE])
{
    build_minimal_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] |= 0x01u;
}

/* ---- oca_secure_boot_device_disabled() ---- */

TEST(test_device_disabled_defaults_to_false)
{
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);

    ASSERT_TRUE(oca_secure_boot_device_disabled(NULL) == OCA_SECURE_FALSE);   /* no table */
    ASSERT_TRUE(oca_secure_boot_device_disabled(&cb) == OCA_SECURE_FALSE);    /* slot unwired */

    cb.is_secure_boot_disabled = sb_disabled_false_cb;
    ASSERT_TRUE(oca_secure_boot_device_disabled(&cb) == OCA_SECURE_FALSE);

    cb.is_secure_boot_disabled = sb_disabled_true_cb;
    ASSERT_TRUE(oca_secure_boot_device_disabled(&cb) == OCA_SECURE_TRUE);
}

/* ---- the determination: rows unchanged by the new input ---- */

TEST(test_determination_rows_unchanged_by_the_new_input)
{
    uint8_t clear[OCA_CLASSIC_BODY_SIZE];
    uint8_t asserted[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(clear);
    build_sb_asserting_manifest(asserted);

    oca_callbacks_t cb;

    /* manifest bit set, nothing else wired -> in force */
    memset(&cb, 0, sizeof cb);
    ASSERT_TRUE(oca_secure_boot_active(asserted, &cb) == OCA_SECURE_TRUE);

    /* bit clear, active reporter true -> in force */
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_active_cb;
    ASSERT_TRUE(oca_secure_boot_active(clear, &cb) == OCA_SECURE_TRUE);

    /* bit clear, active reporter false -> not in force */
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_inactive_cb;
    ASSERT_TRUE(oca_secure_boot_active(clear, &cb) == OCA_SECURE_FALSE);

    /* bit clear, nothing wired -> in force (fail-safe) */
    memset(&cb, 0, sizeof cb);
    ASSERT_TRUE(oca_secure_boot_active(clear, &cb) == OCA_SECURE_TRUE);

    /* bit clear, disable reporter answers false -> the rest decide */
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_disabled = sb_disabled_false_cb;
    ASSERT_TRUE(oca_secure_boot_active(clear, &cb) == OCA_SECURE_TRUE);        /* fail-safe */
    cb.is_secure_boot_active = sb_inactive_cb;
    ASSERT_TRUE(oca_secure_boot_active(clear, &cb) == OCA_SECURE_FALSE);       /* active decides */
}

/* ---- the disable answer outranks the active reporter and the fail-safe ---- */

TEST(test_disable_outranks_the_active_reporter)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);

    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_disabled = sb_disabled_true_cb;
    cb.is_secure_boot_active   = sb_active_cb;   /* would say "in force" */

    ASSERT_TRUE(oca_secure_boot_active(buf, &cb) == OCA_SECURE_FALSE);
}

/* The case an implementation is most likely to miss: consulting the disable
 * reporter only inside the existing active-reporter branch passes the test above
 * and fails only here — and "no active reporter wired" is the common
 * integration. */
TEST(test_disable_outranks_the_fail_safe_default)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);

    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_disabled = sb_disabled_true_cb;
    /* no active reporter at all */

    ASSERT_TRUE(oca_secure_boot_active(buf, &cb) == OCA_SECURE_FALSE);
}

/* ---- the manifest outranks the device ---- */

TEST(test_manifest_bit_outranks_a_device_disable)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_sb_asserting_manifest(buf);

    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_disabled = sb_disabled_true_cb;

    /* If this ever returns false the feature has become a downgrade path: a
     * production image built to be verified would run unverified on any part
     * that can be induced to report itself disabled. */
    ASSERT_TRUE(oca_secure_boot_active(buf, &cb) == OCA_SECURE_TRUE);
}

TEST(test_manifest_bit_short_circuits_the_device_reporters)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_sb_asserting_manifest(buf);

    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_disabled = sb_disabled_true_cb;
    cb.is_secure_boot_active   = sb_active_counting_cb;
    test_fixture_reset();

    ASSERT_TRUE(oca_secure_boot_active(buf, &cb) == OCA_SECURE_TRUE);
    /* Not merely "the manifest won" — the device was never asked. A verdict
     * alone cannot tell that apart from the device happening to agree. */
    ASSERT_EQ_INT(g_fx.sb_disabled_calls, 0);
    ASSERT_EQ_INT(g_fx.sb_active_calls, 0);
}

TEST(test_disable_short_circuits_the_active_reporter)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);

    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_disabled = sb_disabled_true_cb;
    cb.is_secure_boot_active   = sb_active_counting_cb;
    test_fixture_reset();

    ASSERT_TRUE(oca_secure_boot_active(buf, &cb) == OCA_SECURE_FALSE);
    ASSERT_EQ_INT(g_fx.sb_disabled_calls, 1);
    ASSERT_EQ_INT(g_fx.sb_active_calls, 0);   /* short-circuited, not just outvoted */
}

/* ---- a wired reporter answering false is indistinguishable from absent ---- */

TEST(test_disable_answering_false_matches_no_reporter)
{
    uint8_t clear[OCA_CLASSIC_BODY_SIZE];
    uint8_t asserted[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(clear);
    build_sb_asserting_manifest(asserted);

    const uint8_t *bodies[2];
    bodies[0] = clear;
    bodies[1] = asserted;

    for (unsigned i = 0; i < 2u; ++i) {
        oca_callbacks_t absent, wired;
        memset(&absent, 0, sizeof absent);
        memset(&wired,  0, sizeof wired);
        wired.is_secure_boot_disabled = sb_disabled_false_cb;

        /* with no active reporter */
        ASSERT_TRUE(oca_secure_boot_active(bodies[i], &absent)
                    == oca_secure_boot_active(bodies[i], &wired));

        /* and with one, in both directions */
        absent.is_secure_boot_active = sb_active_cb;
        wired.is_secure_boot_active  = sb_active_cb;
        ASSERT_TRUE(oca_secure_boot_active(bodies[i], &absent)
                    == oca_secure_boot_active(bodies[i], &wired));

        absent.is_secure_boot_active = sb_inactive_cb;
        wired.is_secure_boot_active  = sb_inactive_cb;
        ASSERT_TRUE(oca_secure_boot_active(bodies[i], &absent)
                    == oca_secure_boot_active(bodies[i], &wired));
    }
}

TEST(test_null_callback_table_still_fail_safes)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    ASSERT_TRUE(oca_secure_boot_active(buf, NULL) == OCA_SECURE_TRUE);
}

/* ---- secure boot off: signing fields are ignored, not judged ----
 *
 * A Consumer ignores the Secure-Boot-only fields while secure boot is disabled,
 * so a manifest that does not assert secure boot is not refused for carrying
 * them. */
TEST(test_secure_boot_invariant_ignores_signing_fields)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_CLASSIC_OFF_SIGNATURE] = 0x01u;
    buf[OCA_OFF_PUBLIC_KEY] = 0x01u;
    buf[OCA_OFF_PUBLIC_KEY_SELECT] = 0x01u;
    buf[OCA_OFF_SIGNATURE_TYPE] = 0xF0u;
    buf[OCA_OFF_SIGNATURE_ENCODING] = 0xF0u;
    buf[OCA_OFF_PUBLIC_KEY_ENCODING] = 0xF0u;
    ASSERT_EQ_INT(oca_check_signature_class_variant(buf), OCA_OK);
}

/* Composite callback table for full-pipeline tests. Every stub reads the one
 * fixture, so the stubs go straight into the table with no forwarding wrappers.
 *
 * Marks all three readbacks available, because this helper stands for a device
 * that answers. Values stay zero unless the case sets them, so "the hardware
 * reports all-zero" remains expressible — which is what a mismatch test wants.
 * A case exercising an unreadable device wires its own table rather than using
 * this. */
static void build_full_cb(oca_callbacks_t *cb, const uint8_t *body)
{
    memset(cb, 0, sizeof(*cb));
    g_fx.hash_body          = body;
    g_fx.identity_present   = true;
    g_fx.lifecycle_present  = true;
    g_fx.version_present    = true;
    cb->hash              = stub_hash_pass;
    cb->verify_signature    = pass_signature_cb;
    cb->is_key_authorized = authorize_any_cb;
    cb->is_secure_boot_active = sb_inactive_cb;  /* this pipeline manifest is non-secure */
    cb->get_identity_bytes  = fixed_identity_cb;
    cb->get_lifecycle_state = fixed_lifecycle_cb;
    cb->get_version         = fixed_version_cb;
}

/* ------------------------------------------------------------------ */
/* Callback-boundary dispatch tests                                   */
/* ------------------------------------------------------------------ */

TEST(test_permissive_manifest_passes_with_only_a_hash_callback)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    g_fx.hash_body = buf;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.hash = stub_hash_pass;
    cb.is_secure_boot_active = sb_inactive_cb;  /* non-secure manifest */
    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL), OCA_OK);
}

TEST(test_null_callback_fails_when_constraint_enabled)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, 0);
    buf[OCA_OFF_CHIPLET_ID] = 0xDE;
    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, NULL, NULL, NULL),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
}

TEST(test_null_hash_callback_fails_manifest_hash)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
}

/* ------------------------------------------------------------------ */
/* Per-case isolation                                                 */
/*                                                                    */
/* The stubs read one file-scope fixture, cleared before every case by */
/* the runner. These three cases assert the properties that makes      */
/* possible, because a suite whose cases can see each other's state is */
/* not evidence of anything — it passes or fails on run order.         */
/* ------------------------------------------------------------------ */

/* A case that neglects to set a device value it depends on must FAIL, not pass
 * on whatever an earlier case left behind. The zeroed fixture reports every
 * readback unavailable, and the validator treats unavailable as a hard failure
 * rather than a waiver — so the omission surfaces as a refusal. */
TEST(test_omitting_a_device_value_fails_rather_than_inheriting_one)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, 0);                 /* constrain the chiplet ID */
    buf[OCA_OFF_CHIPLET_ID] = 0xDE;

    g_fx.hash_body = buf;
    /* identity_present deliberately left false — this is the omission. */
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.hash                = stub_hash_pass;
    cb.get_identity_bytes    = fixed_identity_cb;
    cb.is_secure_boot_active = sb_inactive_cb;

    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
}

/* The reset clears EVERY field, scalars and scratch buffers alike.
 *
 * Dirties the whole fixture and resets within the one case, deliberately: a
 * version that merely asserted "these are zero at entry" would pass for free
 * whenever it happened to run before anything dirtied them, which depends on
 * registration order rather than on the reset working. Written this way it has
 * teeth wherever it runs.
 *
 * This is the property the counters were folded in for. A value living beside
 * the fixture rather than inside it survives a reset that appears to cover
 * everything, and the surviving value is indistinguishable from one this case
 * set itself. */
TEST(test_the_reset_clears_every_fixture_field)
{
    /* Dirty every field, including the ones a careless reset would miss. */
    memset(&g_fx, 0xA5, sizeof g_fx);
    g_fx.sb_disabled_calls = 7;
    g_fx.sb_active_calls   = 7;
    g_fx.decrypt_calls     = 7;
    g_fx.secver_calls      = 7;
    g_fx.set_calls         = 7;
    g_fx.identity_present  = true;
    g_fx.lifecycle_present = true;
    g_fx.version_present   = true;

    test_fixture_reset();

    /* Byte-wise, so a field added later without a reset entry is caught too —
     * the reset zeroes the whole struct, so this holds for free only while that
     * remains true. */
    const unsigned char *raw = (const unsigned char *)&g_fx;
    for (size_t i = 0u; i < sizeof g_fx; ++i) {
        ASSERT_EQ_INT(raw[i], 0);
    }

    /* And the properties that zeroing is chosen FOR: every readback reports
     * unavailable, which the validator hard-fails rather than waiving. */
    ASSERT_TRUE(!g_fx.identity_present);
    ASSERT_TRUE(!g_fx.lifecycle_present);
    ASSERT_TRUE(!g_fx.version_present);
    ASSERT_EQ_INT(g_fx.sb_active_calls, 0);
}

/* A complete integration needs no caller-defined structure and no cast from an
 * untyped pointer. This replaces a test that asserted the table's caller-context
 * pointer reached a callback unchanged — there is no such pointer now, so the
 * property worth pinning is the opposite one: that nothing needs it. */
TEST(test_a_full_integration_needs_no_caller_defined_state)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, 0);
    buf[OCA_OFF_CHIPLET_ID] = 0xDE;

    /* Every value these callbacks report is reached from this translation unit's
     * own state, exactly as a target reaches fuses from its own image. */
    g_fx.hash_body        = buf;
    g_fx.identity_present = true;
    g_fx.chiplet_id[0]    = 0xDE;

    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.hash                = stub_hash_pass;
    cb.get_identity_bytes    = fixed_identity_cb;
    cb.is_secure_boot_active = sb_inactive_cb;

    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL), OCA_OK);
}

/* ------------------------------------------------------------------ */
/* Structural-check tests                                             */
/* ------------------------------------------------------------------ */

TEST(test_check_length_rejects_short_buffer)
{
    ASSERT_EQ_INT(oca_check_length(4095), OCA_FAIL_TRUNCATED);
    ASSERT_EQ_INT(oca_check_length(4096), OCA_OK);
    ASSERT_EQ_INT(oca_check_length(8192), OCA_OK);
}

TEST(test_check_magic_rejects_bad_bytes)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[0] = 'X';
    ASSERT_EQ_INT(oca_check_magic(buf), OCA_FAIL_MAGIC);
}

TEST(test_check_trailer_rejects_bad_pattern)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_CLASSIC_OFF_TRAILER + 2] = 0xFFu;
    ASSERT_EQ_INT(oca_check_trailer(buf), OCA_FAIL_TRAILER);
}

TEST(test_check_format_version_accepts_newer_minor)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_MANIFEST_VERSION_MINOR + 0] =
        (uint8_t)(OCA_LIB_MANIFEST_MINOR + 1);
    ASSERT_EQ_INT(oca_check_format_version(buf), OCA_OK);
}

TEST(test_check_format_version_rejects_newer_major)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_MANIFEST_VERSION_MAJOR + 0] =
        (uint8_t)(OCA_LIB_MANIFEST_MAJOR + 1);
    ASSERT_EQ_INT(oca_check_format_version(buf),
                  OCA_FAIL_FORMAT_VERSION_MISMATCH);
}

/* Reserved bit-ranges inside operative fields are ignored, not rejected (v2:
 * the Consumer shall not act on reserved fields, and reserved regions are
 * available for additive minor-version extension). oca_check_reserved_bits is
 * a documented no-op; a set reserved bit must not fail validation. */
TEST(test_reserved_selector_bit_ignored)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, 110);
    ASSERT_EQ_INT(oca_check_reserved_bits(buf), OCA_OK);
}

TEST(test_reserved_lifecycle_bit_ignored)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_lifecycle_states(buf, OCA_LIFECYCLE_LEVEL_CHIPLET, 0x80u);
    ASSERT_EQ_INT(oca_check_reserved_bits(buf), OCA_OK);
}

TEST(test_reserved_demotion_bit_ignored)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_DEMOTION_CONTROL] = 0x10u;
    ASSERT_EQ_INT(oca_check_reserved_bits(buf), OCA_OK);
}

TEST(test_secure_boot_invariant_clean_zero_path)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    ASSERT_EQ_INT(oca_check_signature_class_variant(buf), OCA_OK);
}

/* ------------------------------------------------------------------ */
/* Identity tests                                                     */
/* ------------------------------------------------------------------ */

TEST(test_identity_match_passes)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, 0);
    buf[OCA_OFF_CHIPLET_ID + 0] = 0xDEu;
    g_fx.identity_present = true;   /* a device that answers; bytes stay zero */
    g_fx.chiplet_id[0] = 0xDEu;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.get_identity_bytes = fixed_identity_cb;
    ASSERT_EQ_INT(oca_check_identity(buf, OCA_ID_CHIPLET, &cb), OCA_OK);
}

TEST(test_identity_mismatch_fails)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, 0);
    buf[OCA_OFF_CHIPLET_ID + 0] = 0xDEu;
    g_fx.identity_present = true;   /* a device that answers; bytes stay zero */
    /* hardware reports 0x00 — mismatches the manifest's 0xDE */
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.get_identity_bytes = fixed_identity_cb;
    ASSERT_EQ_INT(oca_check_identity(buf, OCA_ID_CHIPLET, &cb),
                  OCA_FAIL_CHIPLET_ID);
}

/* A selected byte that matches the device does not excuse an unselected byte
 * that is not MANIFEST_UNUSED_BYTE, even when the device holds that value. */
TEST(test_identity_unselected_byte_rejected_with_selection)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, 0);
    buf[OCA_OFF_CHIPLET_ID + 0] = 0xDEu;
    buf[OCA_OFF_CHIPLET_ID + 3] = 0x00u;
    g_fx.identity_present = true;
    g_fx.chiplet_id[0] = 0xDEu;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.get_identity_bytes = fixed_identity_cb;
    ASSERT_EQ_INT(oca_check_identity(buf, OCA_ID_CHIPLET, &cb),
                  OCA_FAIL_CHIPLET_ID);
}

/* With no selector bit set every byte is unselected, so all 32 must be
 * MANIFEST_UNUSED_BYTE; no identity callback is needed to reject. */
TEST(test_identity_unselected_byte_rejected_without_selection)
{
    static const struct {
        oca_id_kind_t kind;
        unsigned      offset;
        oca_result_t  code;
    } fields[] = {
        { OCA_ID_CHIPLET, OCA_OFF_CHIPLET_ID, OCA_FAIL_CHIPLET_ID },
        { OCA_ID_PACKAGE, OCA_OFF_PACKAGE_ID, OCA_FAIL_PACKAGE_ID },
        { OCA_ID_SYSTEM,  OCA_OFF_SYSTEM_ID,  OCA_FAIL_SYSTEM_ID  },
    };
    static const unsigned positions[] = { 0u, 31u };
    for (size_t f = 0u; f < sizeof fields / sizeof fields[0]; ++f) {
        for (size_t p = 0u; p < sizeof positions / sizeof positions[0]; ++p) {
            uint8_t buf[OCA_CLASSIC_BODY_SIZE];
            build_minimal_manifest(buf);
            buf[fields[f].offset + positions[p]] = 0x5Au;
            ASSERT_EQ_INT(oca_check_identity(buf, fields[f].kind, NULL),
                          fields[f].code);
        }
    }
}

TEST(test_identity_all_unused_bytes_accepted)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    ASSERT_EQ_INT(oca_check_identity(buf, OCA_ID_CHIPLET, NULL), OCA_OK);
    ASSERT_EQ_INT(oca_check_identity(buf, OCA_ID_PACKAGE, NULL), OCA_OK);
    ASSERT_EQ_INT(oca_check_identity(buf, OCA_ID_SYSTEM,  NULL), OCA_OK);
}

/* ------------------------------------------------------------------ */
/* Lifecycle tests                                                    */
/* ------------------------------------------------------------------ */

TEST(test_lifecycle_state_in_set_passes)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, OCA_SELECTOR_BIT_LIFECYCLE_CHIPLET);
    /* Allow TEST_DEV (bit 0) + PROD_END (bit 2) = 0x05 */
    set_lifecycle_states(buf, OCA_LIFECYCLE_LEVEL_CHIPLET, 0x05u);
    g_fx.lifecycle_present = true;
    g_fx.lifecycle_token = OCA_LIFECYCLE_TEST_DEV;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.get_lifecycle_state = fixed_lifecycle_cb;
    ASSERT_EQ_INT(oca_check_lifecycle(buf, OCA_LIFECYCLE_LEVEL_CHIPLET, &cb),
                  OCA_OK);
}

TEST(test_lifecycle_state_not_in_set_fails)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, OCA_SELECTOR_BIT_LIFECYCLE_CHIPLET);
    set_lifecycle_states(buf, OCA_LIFECYCLE_LEVEL_CHIPLET, 0x05u);
    g_fx.lifecycle_present = true;
    g_fx.lifecycle_token = OCA_LIFECYCLE_PROD; /* bit 1, not in 0x05 */
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.get_lifecycle_state = fixed_lifecycle_cb;
    ASSERT_EQ_INT(oca_check_lifecycle(buf, OCA_LIFECYCLE_LEVEL_CHIPLET, &cb),
                  OCA_FAIL_LIFECYCLE);
}

/* ------------------------------------------------------------------ */
/* Version-range tests                                                */
/* ------------------------------------------------------------------ */

TEST(test_version_range_in_range_passes)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, OCA_SELECTOR_BIT_VERSION_CHIPLET_MIN);
    set_selector_bit(buf, OCA_SELECTOR_BIT_VERSION_CHIPLET_MAX);
    /* range [1.0, 2.255]; hw reports 2.0 */
    set_version_range(buf, OCA_VERSION_LEVEL_CHIPLET, 1, 0, 2, 255);
    g_fx.version_present = true;
    g_fx.version_major = 2;
    g_fx.version_minor = 0;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.get_version = fixed_version_cb;
    ASSERT_EQ_INT(oca_check_version_range(buf, OCA_VERSION_LEVEL_CHIPLET, &cb),
                  OCA_OK);
}

TEST(test_version_range_below_min_fails)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, OCA_SELECTOR_BIT_VERSION_CHIPLET_MIN);
    set_version_range(buf, OCA_VERSION_LEVEL_CHIPLET, 1, 0, 0, 0);
    g_fx.version_present = true;
    g_fx.version_major = 0;
    g_fx.version_minor = 9;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.get_version = fixed_version_cb;
    ASSERT_EQ_INT(oca_check_version_range(buf, OCA_VERSION_LEVEL_CHIPLET, &cb),
                  OCA_FAIL_VERSION_RANGE);
}

TEST(test_version_range_above_max_fails)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, OCA_SELECTOR_BIT_VERSION_CHIPLET_MAX);
    set_version_range(buf, OCA_VERSION_LEVEL_CHIPLET, 0, 0, 2, 0);
    g_fx.version_present = true;
    g_fx.version_major = 3;
    g_fx.version_minor = 0;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.get_version = fixed_version_cb;
    ASSERT_EQ_INT(oca_check_version_range(buf, OCA_VERSION_LEVEL_CHIPLET, &cb),
                  OCA_FAIL_VERSION_RANGE);
}

/* ------------------------------------------------------------------ */
/* Demotion control                                                   */
/* ------------------------------------------------------------------ */

TEST(test_demotion_control_clean)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_DEMOTION_CONTROL] = 0x03u; /* BL1 valid+enable */
    ASSERT_EQ_INT(oca_check_demotion_control(buf), OCA_OK);
}

TEST(test_demotion_control_reserved_bit_ignored)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_DEMOTION_CONTROL + 1] = 0x80u; /* bit 15 set (reserved) */
    /* Reserved demotion bits are ignored, not rejected. */
    ASSERT_EQ_INT(oca_check_demotion_control(buf), OCA_OK);
}

/* End-to-end guard for the relaxed reserved-bit contract: a manifest that sets
 * reserved bits across selector_bits, lifecycle_states, and demotion_control —
 * with no operative constraint engaged — still validates. This is the behavior
 * a future additive minor-version relies on. */
TEST(test_reserved_bits_ignored_end_to_end)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, 110);                                   /* reserved selector bit */
    set_lifecycle_states(buf, OCA_LIFECYCLE_LEVEL_CHIPLET, 0x80u);/* reserved lifecycle bit */
    buf[OCA_OFF_DEMOTION_CONTROL + 1] = 0x80u;                    /* reserved demotion bit */
    g_fx.hash_body = buf;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.hash = stub_hash_pass;
    cb.is_secure_boot_active = sb_inactive_cb;  /* non-secure manifest */
    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL), OCA_OK);
}

/* ------------------------------------------------------------------ */
/* manifest_hash + signature dispatch                                 */
/* ------------------------------------------------------------------ */

/* The context for tests of the manifest hash check alone. The check writes the
 * digest into it and reads nothing from it. */
static oca_validation_context_t g_hash_ctx;

TEST(test_manifest_hash_match_passes)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    g_fx.hash_body = buf;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.hash = stub_hash_pass;
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &g_hash_ctx), OCA_OK);
}

TEST(test_manifest_hash_mismatch_fails)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.hash = stub_hash_fail; /* returns 0xFFs — doesn't match buf */
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &g_hash_ctx),
                  OCA_FAIL_MANIFEST_HASH);
}

/* Digests requested of counting_hash(), for checks refused before hashing, and
 * the type and length of the last request. */
static int g_hash_calls;
static oca_hash_type_t g_hash_type;
static size_t g_hash_len;

static oca_result_t counting_hash(oca_hash_type_t type,
                                  const uint8_t *msg, size_t msg_len,
                                  uint8_t *out, size_t digest_len)
{
    (void)msg; (void)msg_len;
    g_hash_calls++;
    g_hash_type = type;
    g_hash_len = digest_len;
    memset(out, 0, digest_len);
    return OCA_OK;
}

/* Hash-type values no build enables, with the code each draws: the digests
 * the format defines and this library does not implement are not enabled;
 * unset and the values past them are reserved. */
static const struct {
    uint8_t      type;
    oca_result_t code;
} UNSUPPORTED_HASH_TYPES[] = {
    { 0x00u, OCA_FAIL_ALGORITHM_RESERVED },
    { 0x03u, OCA_FAIL_ALGORITHM_NOT_ENABLED },
    { 0x04u, OCA_FAIL_ALGORITHM_NOT_ENABLED },
    { 0x08u, OCA_FAIL_ALGORITHM_NOT_ENABLED },
    { 0x09u, OCA_FAIL_ALGORITHM_RESERVED },
    { 0xFFu, OCA_FAIL_ALGORITHM_RESERVED },
};
static const size_t UNSUPPORTED_HASH_TYPE_COUNT =
    sizeof UNSUPPORTED_HASH_TYPES / sizeof UNSUPPORTED_HASH_TYPES[0];

/* The library reports the digest its header states, and a label that is the
 * digest's first 32 bits, big-endian, and the header's own label. The CLI test
 * holds both to what the generator says of the configuration file. */
TEST(test_the_library_reports_its_portfolio)
{
    static const uint8_t stated[] = { OCA_CFG_PORTFOLIO_DIGEST };
    const uint8_t *digest = oca_build_portfolio_digest();
    ASSERT_TRUE(digest != NULL);
    ASSERT_EQ_INT(sizeof stated, OCA_PORTFOLIO_DIGEST_SIZE);
    ASSERT_EQ_INT(memcmp(digest, stated, sizeof stated), 0);
    const uint32_t label = ((uint32_t)digest[0] << 24) | ((uint32_t)digest[1] << 16)
                           | ((uint32_t)digest[2] << 8) | (uint32_t)digest[3];
    ASSERT_TRUE(oca_build_portfolio_id() == label);
    ASSERT_TRUE(oca_build_portfolio_id() == OCA_CFG_PORTFOLIO_ID);
}

/* The library reports the version of the header it was compiled against,
 * each part where OCA_VALIDATOR_VERSION puts it. The Python suite holds the
 * header's version to the package's. */
TEST(test_the_library_reports_its_version)
{
    ASSERT_TRUE(oca_validator_version() == OCA_VALIDATOR_VERSION);
    ASSERT_TRUE((oca_validator_version() >> 16) == OCA_VALIDATOR_VERSION_MAJOR);
    ASSERT_TRUE(((oca_validator_version() >> 8) & 0xffu) == OCA_VALIDATOR_VERSION_MINOR);
    ASSERT_TRUE((oca_validator_version() & 0xffu) == OCA_VALIDATOR_VERSION_PATCH);
}

TEST(test_result_string_covers_the_algorithm_codes)
{
    ASSERT_EQ_INT(strcmp(oca_result_str(OCA_FAIL_ALGORITHM_NOT_ENABLED),
                         "ALGORITHM_NOT_ENABLED"), 0);
    ASSERT_EQ_INT(strcmp(oca_result_str(OCA_FAIL_ALGORITHM_RESERVED),
                         "ALGORITHM_RESERVED"), 0);
}

/* The renamed checks are still reachable by their former names for one minor
 * release, and the two names give the same verdict. */
TEST(test_deprecated_check_names_reach_the_renamed_checks)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x05u;   /* PQC class on a Classic body */
    ASSERT_EQ_INT(oca_check_secure_boot_invariant(buf), OCA_FAIL_SIGNATURE_CLASS_CONTROL);
    ASSERT_EQ_INT(oca_check_signature_class_variant(buf), OCA_FAIL_SIGNATURE_CLASS_CONTROL);

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_check_crypto_field_sizes(buf, NULL, &ctx),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
    ASSERT_EQ_INT(oca_check_signing_description(buf, NULL, &ctx),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
}

/* Pipeline: integrity is settled before anything reads the contents, so a
 * corrupt manifest reports MANIFEST_HASH rather than whichever field happens to
 * decode wrong out of the damaged bytes. Move oca_check_manifest_hash() back
 * below the identity checks and the second assertion returns IDENTITY. */
TEST(test_corruption_outranks_a_field_level_violation)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;

    build_minimal_manifest(buf);
    set_selector_bit(buf, 0);                    /* enable the chiplet-ID check */
    buf[OCA_OFF_CHIPLET_ID + 0] = 0xDEu;         /* hardware reports 0x00 */
    build_full_cb(&cb, buf);

    /* The identity mismatch is what a well-formed manifest reports... */
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, NULL),
                  OCA_FAIL_CHIPLET_ID);

    /* ...but not once the bytes are also damaged. */
    cb.hash = stub_hash_fail;                /* digests to a fixed wrong value */
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, NULL),
                  OCA_FAIL_MANIFEST_HASH);
}

TEST(test_manifest_hash_dirty_padding_fails)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_CLASSIC_OFF_MANIFEST_HASH + TEST_DIGEST_SIZE] = 0x01u; /* dirty tail */
    g_fx.hash_body = buf;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.hash = stub_hash_pass;
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &g_hash_ctx),
                  OCA_FAIL_MANIFEST_HASH);
}

/* The manifest hash check refuses a NULL body, and a NULL context, before it
 * asks for a digest: the digest is written into the context, so without one
 * there is nowhere to compute it. A NULL callback table is a missing callback,
 * as an unwired hash is. */
TEST(test_manifest_hash_refuses_null_arguments)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    memset(buf + OCA_CLASSIC_OFF_MANIFEST_HASH, 0, OCA_LEN_HASH_FIELD);
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.hash = counting_hash;    /* digests everything to zero */
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);

    g_hash_calls = 0;
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_hash_calls, 1);

    g_hash_calls = 0;
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, NULL), OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_check_manifest_hash(NULL, &cb, &ctx), OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_check_manifest_hash(NULL, &cb, NULL), OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, NULL, &ctx), OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(g_hash_calls, 0);
}

/* The signature check refuses a NULL body before it reads one, whatever the
 * context records. */
TEST(test_signature_check_refuses_a_null_body)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_signature(NULL, &cb, &ctx), OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_check_signature(NULL, NULL, NULL), OCA_FAIL_INVALID_ARG);
}

TEST(test_signature_secure_boot_zero_skipped)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    /* secure_boot_control bit clear AND the device reports secure boot inactive →
     * signature check is a no-op. (With no such signal it would be secure by
     * default; the manifest bit alone is not authoritative.) */
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_inactive_cb;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
}

/* The same wiring, minus the determination. Previously this returned OCA_OK
 * because the check derived its own answer; now the absence of a determination
 * is itself the finding, and the distinction matters: "secure boot is off" and
 * "nobody established anything" must not look alike to a check deciding whether
 * to verify a signature. */
TEST(test_signature_refuses_an_undetermined_context)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    test_fixture_reset();
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_inactive_cb;
    cb.verify_signature      = pass_signature_cb;
    cb.is_key_authorized = authorize_any_cb;

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, NULL),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
    /* That the refusal costs no device or verifier call is asserted across all
     * four consumers by test_every_gated_check_refuses_an_undetermined_context. */
}

TEST(test_signature_callback_unavailable_when_secure_boot_enabled)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x03u; /* secure_boot on, classic class */
    /* Need to put non-zero in signing fields so secure_boot_invariant
     * doesn't bite — but oca_check_signature doesn't run that check. */
    oca_validation_context_t ctx = determined_for(buf, NULL);
    ASSERT_EQ_INT(oca_check_signature(buf, NULL, &ctx),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
}

/* ------------------------------------------------------------------ */
/* Canonical-order short-circuit                                      */
/* ------------------------------------------------------------------ */

TEST(test_validate_short_circuits_on_first_fail)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[0] = 'X';                                    /* break magic */
    buf[OCA_CLASSIC_OFF_TRAILER + 2] = 0xFFu;        /* also break trailer */
    /* magic is checked before trailer */
    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, NULL, NULL, NULL),
                  OCA_FAIL_MAGIC);
}

TEST(test_validate_happy_path_full_pipeline)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_selector_bit(buf, 0);
    set_selector_bit(buf, OCA_SELECTOR_BIT_LIFECYCLE_CHIPLET);
    buf[OCA_OFF_CHIPLET_ID + 0] = 0xDEu;
    set_lifecycle_states(buf, OCA_LIFECYCLE_LEVEL_CHIPLET, 0x05u);

    oca_callbacks_t cb;
    build_full_cb(&cb, buf);
    g_fx.chiplet_id[0] = 0xDEu;
    g_fx.lifecycle_token = OCA_LIFECYCLE_TEST_DEV;
    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL), OCA_OK);
}

/* ------------------------------------------------------------------ */
/* Encrypted-payload stage                                            */
/* ------------------------------------------------------------------ */

/* Synthetic ciphertext length: the 320-byte plaintext TOC fixture (one TOC
 * entry and its 8-byte image) plus the full AES block of PKCS#7 padding that a
 * block-aligned plaintext gets. */
#define ENC_CT_LEN 336u

/* Write a little-endian u64. Declared here because the encrypted-bundle builder
 * below needs it; defined with the other TOC writers. */
static void toc_put_u64(uint8_t *p, uint64_t v);

/* Ciphertext-aware digest stub: returns `ct_digest` when hashing the
 * ciphertext (matched by pointer + length), all-zero for every other input —
 * so the plaintext hash-chain recomputes to a known all-zero value. */
static oca_result_t payload_hash_stub(oca_hash_type_t type,
                                      const uint8_t *msg, size_t msg_len,
                                      uint8_t *out, size_t digest_len)
{
    (void)type;
    if (g_fx.return_ct_digest && msg == g_fx.ciphertext && msg_len == g_fx.ciphertext_len) {
        memcpy(out, g_fx.ct_digest, digest_len);
    } else {
        memset(out, 0, digest_len);
    }
    return OCA_OK;
}


static void build_plaintext_toc(void)
{
    memset(g_fx.plaintext_toc, 0, sizeof g_fx.plaintext_toc);
    memcpy(g_fx.plaintext_toc, "PTOC", 4);
    g_fx.plaintext_toc[OCA_TOC_OFF_IMAGE_COUNT] = 1u;
    /* ENC_CT_LEN exceeds this plaintext by less than one AES block, as PKCS#7
     * padding would. */
    toc_put_u64(g_fx.plaintext_toc + OCA_TOC_OFF_PAYLOAD_LENGTH, sizeof g_fx.plaintext_toc);
    /* One 8-byte image straight after the TOC. The stub hash digests
     * everything to all-zero, so the zeroed hash field still matches. */
    toc_put_u64(g_fx.plaintext_toc + OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_OFF_OFFSET,
                OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE);
    toc_put_u64(g_fx.plaintext_toc + OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_OFF_LENGTH,
                8u);
}

static oca_result_t decrypt_ok(const oca_decrypt_input_t *in,
                               const uint8_t **out_pt, size_t *out_pt_len)
{
    (void)in;
    g_fx.decrypt_calls++;
    *out_pt = g_fx.plaintext_toc;
    *out_pt_len = sizeof g_fx.plaintext_toc;
    return OCA_OK;
}

static oca_result_t decrypt_fail(const oca_decrypt_input_t *in,
                                 const uint8_t **out_pt, size_t *out_pt_len)
{
    (void)in; (void)out_pt; (void)out_pt_len;
    g_fx.decrypt_calls++;
    return OCA_FAIL_DECRYPT;
}

/* A wired callback reporting that the part holds no secret for the slot the
 * manifest selected. Distinct from an unwired callback, and distinct from a
 * decryption that ran and failed — three causes, three remedies. */
static oca_result_t decrypt_no_secret(const oca_decrypt_input_t *in,
                                      const uint8_t **out_pt, size_t *out_pt_len)
{
    (void)in; (void)out_pt; (void)out_pt_len;
    g_fx.decrypt_calls++;
    return OCA_FAIL_NO_PROVISIONED_SECRET;
}

/* Classic bundle: manifest body + ENC_CT_LEN-byte ciphertext, encrypted bit
 * set, payload_hashed_length = payload_length = ENC_CT_LEN, given payload_hash /
 * chain fields. The two lengths must agree: for an encrypted payload they
 * describe the same stored ciphertext. */
static void build_encrypted_bundle_len(uint8_t *buf, size_t ct_len,
                                       const uint8_t payload_hash[TEST_DIGEST_SIZE],
                                       const uint8_t chain[TEST_DIGEST_SIZE])
{
    memset(buf, 0, OCA_CLASSIC_BODY_SIZE + ct_len);
    build_minimal_manifest(buf);
    /* The manifest names the classical class and leaves the enforced bit
     * clear, so the device's reporter decides whether secure boot is in
     * force. */
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = OCA_SECURE_BOOT_CLASSIC_BIT;
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;  /* encrypted_payload */
    buf[OCA_OFF_ENCRYPTION_TYPE] = OCA_ENCRYPTION_TYPE_AES_128_CBC;  /* supported cipher */
    buf[OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT] = 0x01u;            /* the first slot */
    toc_put_u64(buf + OCA_OFF_PAYLOAD_HASHED_LENGTH, ct_len);
    toc_put_u64(buf + OCA_OFF_PAYLOAD_LENGTH, ct_len);
    memcpy(buf + OCA_OFF_PAYLOAD_HASH, payload_hash, TEST_DIGEST_SIZE);
    memcpy(buf + OCA_OFF_PAYLOAD_HASH_CHAIN, chain, TEST_DIGEST_SIZE);
    memset(buf + OCA_CLASSIC_BODY_SIZE, 0xABu, ct_len);          /* ciphertext */
}

static void build_encrypted_bundle(uint8_t *buf,
                                   const uint8_t payload_hash[TEST_DIGEST_SIZE],
                                   const uint8_t chain[TEST_DIGEST_SIZE])
{
    build_encrypted_bundle_len(buf, ENC_CT_LEN, payload_hash, chain);
}

/* ------------------------------------------------------------------ */
/* oca_payload_encryption_info                                        */
/* ------------------------------------------------------------------ */

TEST(test_encryption_info_reports_cleartext)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    /* Non-zero cipher/selector bytes with the control bit clear must still be
     * reported as "not encrypted", so callers can branch on `encrypted` alone. */
    buf[OCA_OFF_ENCRYPTION_TYPE] = OCA_ENCRYPTION_TYPE_AES_256_CBC;
    buf[OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT] = 0x07u;

    oca_payload_encryption_t enc;
    ASSERT_EQ_INT(oca_payload_encryption_info(buf, &enc), OCA_OK);
    ASSERT_TRUE(!enc.encrypted);
    ASSERT_EQ_INT(enc.type, OCA_ENCRYPTION_TYPE_NONE);
    ASSERT_EQ_INT(enc.secret_select, 0);
}

TEST(test_encryption_info_reports_cipher_and_selector)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;
    buf[OCA_OFF_ENCRYPTION_TYPE] = OCA_ENCRYPTION_TYPE_AES_256_CBC;
    /* u16 LE, and deliberately > 8 bits so a byte-wide read is caught. */
    buf[OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT]      = 0x34u;
    buf[OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT + 1u] = 0x12u;

    oca_payload_encryption_t enc;
    ASSERT_EQ_INT(oca_payload_encryption_info(buf, &enc), OCA_OK);
    ASSERT_TRUE(enc.encrypted);
    ASSERT_EQ_INT(enc.type, OCA_ENCRYPTION_TYPE_AES_256_CBC);
    ASSERT_EQ_INT(enc.secret_select, 0x1234);
}

TEST(test_encryption_info_reports_an_unknown_cipher_verbatim)
{
    /* Reported, not rejected — oca_check_payload owns that decision. */
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;
    buf[OCA_OFF_ENCRYPTION_TYPE] = 0x7Fu;

    oca_payload_encryption_t enc;
    ASSERT_EQ_INT(oca_payload_encryption_info(buf, &enc), OCA_OK);
    ASSERT_TRUE(enc.encrypted);
    ASSERT_EQ_INT(enc.type, 0x7F);
}

TEST(test_encryption_info_rejects_bad_magic_and_null_args)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_payload_encryption_t enc;

    build_minimal_manifest(buf);
    ASSERT_EQ_INT(oca_payload_encryption_info(NULL, &enc), OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_payload_encryption_info(buf, NULL), OCA_FAIL_INVALID_ARG);

    buf[0] ^= 0xFFu;
    ASSERT_EQ_INT(oca_payload_encryption_info(buf, &enc), OCA_FAIL_MAGIC);
}

TEST(test_encryption_info_needs_no_payload_resident)
{
    /* The staged case: a body-sized buffer with no payload after it. */
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;
    buf[OCA_OFF_ENCRYPTION_TYPE] = OCA_ENCRYPTION_TYPE_AES_128_CBC;
    buf[OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT] = 0x01u;
    buf[OCA_OFF_PAYLOAD_HASHED_LENGTH] = 0x80u;   /* 128 B of ciphertext, LE u64 */

    /* oca_payload_region cannot answer here — it needs the payload too. */
    const uint8_t *region; size_t region_len; bool region_encrypted;
    ASSERT_EQ_INT(oca_payload_region(buf, sizeof buf, &region, &region_len,
                                     &region_encrypted),
                  OCA_FAIL_TRUNCATED);

    oca_payload_encryption_t enc;
    ASSERT_EQ_INT(oca_payload_encryption_info(buf, &enc), OCA_OK);
    ASSERT_TRUE(enc.encrypted);
    ASSERT_EQ_INT(enc.secret_select, 1);
}

static void payload_cb(oca_callbacks_t *cb,
                       oca_result_t (*decrypt)(const oca_decrypt_input_t *,
                                               const uint8_t **, size_t *))
{
    memset(cb, 0, sizeof(*cb));
    cb->hash = payload_hash_stub;
    cb->decrypt_payload = decrypt;
}

static void payload_hash_ctx_init(const uint8_t *ciphertext,
                                 bool match, uint8_t digest_byte)
{
    g_fx.ciphertext = ciphertext;
    g_fx.ciphertext_len = ENC_CT_LEN;
    g_fx.return_ct_digest = match;
    memset(g_fx.ct_digest, digest_byte, sizeof g_fx.ct_digest);
}

/* A manifest with the encrypted bit clear AND payload_length == 0 declares no
 * payload at all — nothing to check, and no hash or decrypt callback needed. */
TEST(test_payload_no_payload_declared_is_noop)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);  /* encrypted bit clear, payload_length 0 */
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_inactive_cb;
    ASSERT_EQ_INT(oca_check_payload(buf, OCA_CLASSIC_BODY_SIZE, &cb, nonsecure_ctx(),
                                    NULL), OCA_OK);
}

TEST(test_payload_hash_mismatch_before_decrypt)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x11, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle(buf, ph, chain);

    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, false, 0x00);
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_ok);

    g_fx.decrypt_calls = 0;
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), NULL), OCA_FAIL_PAYLOAD_HASH);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 0);  /* never decrypt before the hash passes */
}

TEST(test_payload_null_decrypt_callback_unavailable)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle(buf, ph, chain);

    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    oca_callbacks_t cb;
    payload_cb(&cb, NULL);  /* no decrypt wired */

    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), NULL),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
}

/* A declared payload with no digest to check it by fails closed, whether the
 * hash is unwired or the whole table is missing, and nothing is decrypted. */
TEST(test_payload_without_a_hash_callback_is_unavailable)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle(buf, ph, chain);
    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);

    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_ok);
    cb.hash = 0;
    g_fx.decrypt_calls = 0;
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), NULL),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, NULL, authenticated_ctx(), NULL),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 0);
}

TEST(test_payload_decrypt_failure)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle(buf, ph, chain);

    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_fail);

    g_fx.decrypt_calls = 0;
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), NULL), OCA_FAIL_DECRYPT);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 1);
}

/* ------------------------------------------------------------------ */
/* The decryption callback's declared inputs                          */
/*                                                                    */
/* Everything the callback reads arrives in one read-only descriptor.  */
/* The two fields worth testing specifically are the cipher identity  */
/* and the provisioned-secret selector: both are manifest fields the  */
/* validator already holds, and passing them is what lets a callback  */
/* select a cipher and find its key without being handed state from   */
/* somewhere else.                                                    */
/* ------------------------------------------------------------------ */

/* What the descriptor carried, captured for the assertions below. */

static oca_result_t decrypt_capturing(const oca_decrypt_input_t *in,
                                      const uint8_t **out_pt, size_t *out_pt_len)
{
    g_fx.decrypt_calls++;
    g_fx.seen_cipher         = in->cipher;
    g_fx.seen_kdf            = in->kdf;
    g_fx.seen_key_source     = in->key_source;
    g_fx.seen_secret_select  = in->secret_select;
    g_fx.seen_iv             = in->iv;
    g_fx.seen_kdf_input      = in->kdf_input;
    g_fx.seen_ciphertext_len = in->ciphertext_len;
    *out_pt     = g_fx.plaintext_toc;
    *out_pt_len = sizeof g_fx.plaintext_toc;
    return OCA_OK;
}

TEST(test_decrypt_receives_cipher_and_selector_as_named_fields)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle(buf, ph, chain);
    buf[OCA_OFF_ENCRYPTION_TYPE] = OCA_ENCRYPTION_TYPE_AES_256_CBC;
    buf[OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT] = 0x03u;   /* 1-based slot 3 */
    build_plaintext_toc();

    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_capturing);

    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), NULL), OCA_OK);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 1);
    ASSERT_EQ_INT(g_fx.seen_cipher, OCA_ENCRYPTION_TYPE_AES_256_CBC);
    ASSERT_EQ_INT(g_fx.seen_kdf, OCA_KDF_SP800_108_HMAC_SHA256);
    ASSERT_EQ_INT(g_fx.seen_key_source, OCA_KEY_SOURCE_PRESHARED);
    ASSERT_EQ_INT(g_fx.seen_secret_select, 3);
    ASSERT_EQ_INT(g_fx.seen_ciphertext_len, ENC_CT_LEN);
}

/* A manifest field rewritten while the payload is being hashed, after the
 * payload's algorithms were checked and before the decryption input is built:
 * the change a fault, or another bus master, makes to a checked manifest. */
static uint8_t *g_rewrite_at;
static uint8_t  g_rewrite_bytes[2];
static size_t   g_rewrite_len;

static oca_result_t body_rewriting_hash(oca_hash_type_t type,
                                        const uint8_t *msg, size_t msg_len,
                                        uint8_t *out, size_t digest_len)
{
    if (g_rewrite_at != NULL) {
        memcpy(g_rewrite_at, g_rewrite_bytes, g_rewrite_len);
        g_rewrite_at = NULL;
    }
    return payload_hash_stub(type, msg, msg_len, out, digest_len);
}

/* A payload algorithm field and what each rewrite of it earns. */
typedef struct payload_algorithm_rewrite {
    size_t       off;
    uint8_t      bytes[2];
    size_t       len;
    oca_result_t want;
} payload_algorithm_rewrite_t;

static const payload_algorithm_rewrite_t g_payload_algorithm_rewrites[] = {
    /* AES-128-CBC-HMAC-SHA256: defined, implemented by no build. */
    { OCA_OFF_ENCRYPTION_TYPE, { 0x03u, 0x00u }, 1u,
      OCA_FAIL_ALGORITHM_NOT_ENABLED },
    /* SP 800-108r1 with HMAC-SHA-512: likewise. */
    { OCA_OFF_ENCRYPTION_KDF, { 0x02u, 0x00u }, 2u,
      OCA_FAIL_ALGORITHM_NOT_ENABLED },
    { OCA_OFF_ENCRYPTION_KDF, { 0x09u, 0x00u }, 2u,
      OCA_FAIL_ALGORITHM_RESERVED },
    /* The KEM-unwrapped DEK: defined, implemented by no build. */
    { OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL,
      { (uint8_t)(OCA_ENCRYPTION_ENCRYPTED_PAYLOAD_BIT
                  | (0x2u << OCA_ENCRYPTION_INPUT_KEY_SOURCE_SHIFT)), 0x00u },
      1u, OCA_FAIL_ALGORITHM_NOT_ENABLED },
    /* No source at all. */
    { OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL,
      { (uint8_t)OCA_ENCRYPTION_ENCRYPTED_PAYLOAD_BIT, 0x00u }, 1u,
      OCA_FAIL_ALGORITHM_RESERVED },
    /* A secret slot past the eight the format names. */
    { OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT, { 0x09u, 0x00u }, 2u,
      OCA_FAIL_ALGORITHM_RESERVED },
};

/* Every algorithm the decryption input names is resolved against the build
 * where the input is built, not only before the payload is hashed, so the
 * callback is never handed a cipher, KDF, key source or secret slot it has no
 * case for. */
TEST(test_decrypt_input_holds_only_algorithms_the_build_enables)
{
    for (size_t i = 0u; i < sizeof g_payload_algorithm_rewrites
                            / sizeof g_payload_algorithm_rewrites[0]; ++i) {
        const payload_algorithm_rewrite_t *w = &g_payload_algorithm_rewrites[i];
        uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
        uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
        uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
        build_encrypted_bundle(buf, ph, chain);
        build_plaintext_toc();
        payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
        oca_callbacks_t cb;
        payload_cb(&cb, decrypt_capturing);
        cb.hash = body_rewriting_hash;
        g_rewrite_at = buf + w->off;
        memcpy(g_rewrite_bytes, w->bytes, sizeof g_rewrite_bytes);
        g_rewrite_len = w->len;
        g_fx.decrypt_calls = 0;

        ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(),
                                        NULL),
                      w->want);
        ASSERT_TRUE(g_rewrite_at == NULL);
        ASSERT_EQ_INT(g_fx.decrypt_calls, 0);
    }
}

/* The derivation inputs must point into the manifest body, not the payload —
 * that is what makes decrypting in place over the ciphertext safe. */
TEST(test_decrypt_descriptor_points_derivation_inputs_at_the_manifest)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle(buf, ph, chain);
    build_plaintext_toc();

    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_capturing);

    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), NULL), OCA_OK);
    ASSERT_TRUE(g_fx.seen_iv        == buf + OCA_OFF_ENCRYPTION_IV);
    ASSERT_TRUE(g_fx.seen_kdf_input == buf + OCA_OFF_ENCRYPTION_KDF_INPUT);
    /* Both inside the body, so overwriting the payload cannot clobber them. */
    ASSERT_TRUE(g_fx.seen_iv        <  buf + OCA_CLASSIC_BODY_SIZE);
    ASSERT_TRUE(g_fx.seen_kdf_input <  buf + OCA_CLASSIC_BODY_SIZE);
}

/* Three ways payload decryption can fail to produce plaintext, and they must
 * not collapse into one another. "This part was never provisioned for this
 * manifest", "decryption is not wired at all", and "decryption ran and produced
 * garbage" each need a different response from whoever reads the code, and the
 * code is all a field failure leaves behind. */
TEST(test_no_provisioned_secret_is_distinct_from_other_decrypt_failures)
{
    ASSERT_TRUE(OCA_FAIL_NO_PROVISIONED_SECRET != OCA_FAIL_DECRYPT);
    ASSERT_TRUE(OCA_FAIL_NO_PROVISIONED_SECRET != OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_TRUE(OCA_FAIL_DECRYPT != OCA_FAIL_CALLBACK_UNAVAILABLE);
}

TEST(test_result_string_covers_the_no_provisioned_secret_code)
{
    ASSERT_EQ_INT(strcmp(oca_result_str(OCA_FAIL_NO_PROVISIONED_SECRET),
                         "NO_PROVISIONED_SECRET"), 0);
}

/* The code has to survive the trip out of the payload stage. The encrypted path
 * forwards one code by name and maps everything else to the generic decryption
 * failure, so a new code that is merely declared — and not added to that
 * forwarding — reads correctly in the header and is swallowed in the field. */
TEST(test_no_provisioned_secret_reaches_the_caller)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle(buf, ph, chain);

    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_no_secret);

    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), NULL),
                  OCA_FAIL_NO_PROVISIONED_SECRET);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 1);
}

TEST(test_payload_chain_mismatch)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0x01, sizeof chain);  /* recompute yields all-zero */
    build_encrypted_bundle(buf, ph, chain);
    build_plaintext_toc();

    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_ok);

    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), NULL),
                  OCA_FAIL_PAYLOAD_HASH_CHAIN);
}

TEST(test_payload_happy_path)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);  /* recompute yields all-zero → match */
    build_encrypted_bundle(buf, ph, chain);
    build_plaintext_toc();

    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_ok);

    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), NULL), OCA_OK);
}

/* ------------------------------------------------------------------ */
/* Payload TOC structural validation                                  */
/*                                                                    */
/* These drive oca_check_payload down the encrypted path so it reaches */
/* the plaintext-TOC structural checks. The ciphertext hash is made to */
/* match (so step 1 passes), decryption returns a caller-controlled    */
/* plaintext TOC, and each test shapes that TOC to trip exactly one    */
/* structural rule. A structural violation must fail with the dedicated */
/* OCA_FAIL_PAYLOAD_TOC code — never the reused PAYLOAD_HASH_CHAIN.     */
/* ------------------------------------------------------------------ */

/* decrypt callback that hands back a caller-shaped plaintext TOC. */

static oca_result_t decrypt_returns_struct_pt(const oca_decrypt_input_t *in,
                                              const uint8_t **out_pt,
                                              size_t *out_pt_len)
{
    (void)in;
    *out_pt = g_fx.struct_pt;
    *out_pt_len = g_fx.struct_pt_len;
    return OCA_OK;
}

static void toc_put_u16(uint8_t *p, uint16_t v)
{
    for (unsigned i = 0u; i < 2u; ++i) {
        p[i] = (uint8_t)((v >> (8u * i)) & 0xFFu);
    }
}

static void toc_put_u32(uint8_t *p, uint32_t v)
{
    for (unsigned i = 0u; i < 4u; ++i) {
        p[i] = (uint8_t)((v >> (8u * i)) & 0xFFu);
    }
}

static void toc_put_u64(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0u; i < 8u; ++i) {
        p[i] = (uint8_t)((v >> (8u * i)) & 0xFFu);
    }
}

static void toc_set_header(uint8_t *pt, uint64_t image_count)
{
    memcpy(pt, "PTOC", 4);
    toc_put_u64(pt + OCA_TOC_OFF_IMAGE_COUNT, image_count);
}

static void toc_set_entry(uint8_t *pt, uint64_t idx, uint64_t off, uint64_t len)
{
    uint8_t *e = pt + OCA_TOC_HEADER_SIZE + (size_t)idx * OCA_TOC_ENTRY_SIZE;
    toc_put_u64(e + OCA_TOC_ENTRY_OFF_OFFSET, off);
    toc_put_u64(e + OCA_TOC_ENTRY_OFF_LENGTH, len);
}

#define STRUCT_PT_MAX 1024u

/* Run oca_check_payload over an encrypted bundle whose ciphertext hash
 * matches and whose decryption yields (pt, pt_len) with its TOC payload_length
 * set to @p toc_len. The ciphertext is pt_len plus one PKCS#7 pad. The embedded
 * payload_hash_chain is all-zero and the stub hash recomputes all-zero for
 * any non-ciphertext input, so a structurally-valid TOC reaches OCA_OK. */
static oca_result_t run_struct_payload_toc_len(const uint8_t *pt, size_t pt_len,
                                               uint64_t toc_len)
{
    static uint8_t buf[OCA_CLASSIC_BODY_SIZE + STRUCT_PT_MAX + OCA_AES_BLOCK_SIZE];
    static uint8_t plain[STRUCT_PT_MAX];
    if (pt_len > sizeof plain || pt_len < OCA_TOC_HEADER_SIZE) {
        return OCA_FAIL_INVALID_ARG;   /* fixture misuse: no rule under test returns this */
    }
    memcpy(plain, pt, pt_len);
    toc_put_u64(plain + OCA_TOC_OFF_PAYLOAD_LENGTH, toc_len);

    size_t ct_len = (pt_len / OCA_AES_BLOCK_SIZE + 1u) * OCA_AES_BLOCK_SIZE;
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle_len(buf, ct_len, ph, chain);

    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    g_fx.ciphertext_len = ct_len;
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_returns_struct_pt);

    g_fx.struct_pt = plain;
    g_fx.struct_pt_len = pt_len;
    return oca_check_payload(buf, OCA_CLASSIC_BODY_SIZE + ct_len, &cb, authenticated_ctx(), NULL);
}

/* As above with a TOC payload_length naming the whole plaintext, so a test
 * trips only the rule it shapes. */
static oca_result_t run_struct_payload(const uint8_t *pt, size_t pt_len)
{
    return run_struct_payload_toc_len(pt, pt_len, pt_len);
}

TEST(test_payload_toc_zero_image_count)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 0u);                       /* image_count == 0 */
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_FAIL_PAYLOAD_TOC);
}

TEST(test_payload_toc_length_exceeds_payload)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + 2u * OCA_TOC_ENTRY_SIZE];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 3u);   /* claims 3 entries; buffer holds header + 2 */
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_FAIL_PAYLOAD_TOC);
}

TEST(test_payload_toc_entry_offset_misaligned)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    toc_set_entry(pt, 0u, 4u, 8u);                /* offset 4 not a multiple of 8 */
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_FAIL_PAYLOAD_TOC);
}

/* An empty entry is in bounds and overlaps nothing, so this rule is the only
 * one that rejects it. */
TEST(test_payload_toc_entry_zero_length)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    toc_set_entry(pt, 0u, 0u, 0u);                /* aligned and in bounds, but empty */
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_FAIL_PAYLOAD_TOC);
}

TEST(test_payload_toc_entry_out_of_bounds)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    toc_set_entry(pt, 0u, 8u, (uint64_t)sizeof pt);   /* offset+length past pt_len */
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_FAIL_PAYLOAD_TOC);
}

TEST(test_payload_toc_entries_overlap)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + 2u * OCA_TOC_ENTRY_SIZE];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 2u);
    toc_set_entry(pt, 0u, 8u, 16u);               /* [8, 24) */
    toc_set_entry(pt, 1u, 16u, 16u);              /* [16, 32) overlaps [8, 24) */
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_FAIL_PAYLOAD_TOC);
}

/* Overlap detection must not assume entries are sorted by offset: the same
 * overlapping pair as above but with the entries in descending-offset order. */
TEST(test_payload_toc_entries_overlap_unsorted)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + 2u * OCA_TOC_ENTRY_SIZE];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 2u);
    toc_set_entry(pt, 0u, 16u, 16u);              /* [16, 32) */
    toc_set_entry(pt, 1u, 8u, 16u);               /* [8, 24) overlaps [16, 32) */
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_FAIL_PAYLOAD_TOC);
}

#define TOC2_BYTES (OCA_TOC_HEADER_SIZE + 2u * OCA_TOC_ENTRY_SIZE)   /* 8-byte aligned */

TEST(test_payload_toc_multi_entry_disjoint_passes)
{
    uint8_t pt[TOC2_BYTES + 16u];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 2u);
    toc_set_entry(pt, 0u, TOC2_BYTES, 8u);        /* first image after the TOC */
    toc_set_entry(pt, 1u, TOC2_BYTES + 8u, 8u);   /* aligned, disjoint */
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_OK);
}

/* One 8-byte image straight after a 1-entry TOC: structurally valid, so each
 * test below changes exactly one field. */
static void toc1_valid(uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE + 8u])
{
    memset(pt, 0, OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE + 8u);
    toc_set_header(pt, 1u);
    toc_set_entry(pt, 0u, OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE, 8u);
}

TEST(test_payload_toc_major_at_supported_passes)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE + 8u];
    toc1_valid(pt);
    toc_put_u16(pt + OCA_TOC_OFF_VERSION_MAJOR, OCA_LIB_TOC_MAJOR);
    toc_put_u16(pt + OCA_TOC_OFF_VERSION_MINOR, 7u);   /* a newer minor is compatible */
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_OK);
}

TEST(test_payload_toc_major_above_supported_rejected)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE + 8u];
    toc1_valid(pt);
    toc_put_u16(pt + OCA_TOC_OFF_VERSION_MAJOR, OCA_LIB_TOC_MAJOR + 1u);
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_FAIL_PAYLOAD_TOC);
}

/* An image may not start inside the TOC, even when it overlaps no other image. */
TEST(test_payload_toc_entry_inside_toc_rejected)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE + 8u];
    toc1_valid(pt);
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_OK);

    toc_set_entry(pt, 0u, OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE - 8u, 8u);
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_FAIL_PAYLOAD_TOC);

    oca_image_info_t img;
    ASSERT_EQ_INT(oca_toc_image_at(pt, sizeof pt, 0u, &img), OCA_FAIL_PAYLOAD_TOC);
}

/* Encrypted: the ciphertext exceeds the TOC payload_length by 1..block_size. */
TEST(test_payload_encrypted_toc_length_within_one_block_passes)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE + 8u];   /* 320: ciphertext 336 */
    toc1_valid(pt);
    ASSERT_EQ_INT(run_struct_payload_toc_len(pt, sizeof pt, sizeof pt), OCA_OK);
    ASSERT_EQ_INT(run_struct_payload_toc_len(pt, sizeof pt, sizeof pt + OCA_AES_BLOCK_SIZE - 1u),
                  OCA_OK);
}

TEST(test_payload_encrypted_toc_length_equal_to_ciphertext_rejected)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE + 8u];
    toc1_valid(pt);
    ASSERT_EQ_INT(run_struct_payload_toc_len(pt, sizeof pt, sizeof pt + OCA_AES_BLOCK_SIZE),
                  OCA_FAIL_PAYLOAD_TOC);
}

TEST(test_payload_encrypted_toc_length_more_than_one_block_short_rejected)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE + 8u];
    toc1_valid(pt);
    ASSERT_EQ_INT(run_struct_payload_toc_len(pt, sizeof pt, sizeof pt - 1u),
                  OCA_FAIL_PAYLOAD_TOC);
}

/* Per-entry image hash. The stub hash digests everything to all-zero, so a
 * zero-filled TOC is self-consistent and any non-zero byte in an entry's stored
 * `hash` field is a mismatch the per-entry check must catch. The chain check
 * runs first and passes, which is the point: the chain hashes the stored `hash`
 * field as ordinary TOC data and therefore cannot detect this. */
TEST(test_payload_toc_entry_hash_mismatch)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE + 8u];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    toc_set_entry(pt, 0u, OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE, 8u);
    pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_OFF_HASH] = 0xFFu;  /* wrong digest */
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_FAIL_PAYLOAD_ENTRY_HASH);
}

/* The check covers every entry, not just the first. */
TEST(test_payload_toc_entry_hash_mismatch_second_entry)
{
    uint8_t pt[TOC2_BYTES + 16u];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 2u);
    toc_set_entry(pt, 0u, TOC2_BYTES, 8u);
    toc_set_entry(pt, 1u, TOC2_BYTES + 8u, 8u);
    uint8_t *second = pt + OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE;
    second[OCA_TOC_ENTRY_OFF_HASH] = 0x01u;
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_FAIL_PAYLOAD_ENTRY_HASH);
}

/* Only the leading digest_size bytes of the 64-byte hash field are compared;
 * the trailing padding the library does not interpret must not fail a good entry. */
TEST(test_payload_toc_entry_hash_padding_ignored)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE + 8u];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    toc_set_entry(pt, 0u, OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE, 8u);
    uint8_t *entry = pt + OCA_TOC_HEADER_SIZE;
    memset(entry + OCA_TOC_ENTRY_OFF_HASH + TEST_DIGEST_SIZE, 0xA5u,
           OCA_LEN_HASH_FIELD - TEST_DIGEST_SIZE);
    ASSERT_EQ_INT(run_struct_payload(pt, sizeof pt), OCA_OK);
}

/* ------------------------------------------------------------------ */
/* Cleartext payload stage                                            */
/*                                                                    */
/* A non-encrypted payload is validated in place: payload_hash over   */
/* the TOC region, the payload_hashed_length / payload_length         */
/* agreement rules, structural validation, the chain, and the         */
/* per-entry hashes. The stub hash digests everything to all-zero,  */
/* so a zero-filled manifest hash field matches and each test         */
/* isolates one rule.                                                 */
/* ------------------------------------------------------------------ */

#define CLEAR_TOC_BYTES  (OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE)   /* 312 */
#define CLEAR_IMG_OFF    312u   /* first 8-byte boundary at or after the TOC end */
#define CLEAR_IMG_LEN      8u
#define CLEAR_PAYLOAD_LEN (CLEAR_IMG_OFF + CLEAR_IMG_LEN)             /* 320 */

/* Classic bundle with a well-formed cleartext payload: one image, every hash
 * field left all-zero to match the stub digest. */
static void build_cleartext_bundle(uint8_t *buf)
{
    memset(buf, 0, OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN);
    build_minimal_manifest(buf);
    toc_put_u64(buf + OCA_OFF_PAYLOAD_LENGTH, CLEAR_PAYLOAD_LEN);
    toc_put_u64(buf + OCA_OFF_PAYLOAD_HASHED_LENGTH, CLEAR_TOC_BYTES);

    uint8_t *pt = buf + OCA_CLASSIC_BODY_SIZE;
    toc_set_header(pt, 1u);
    toc_put_u64(pt + OCA_TOC_OFF_PAYLOAD_LENGTH, CLEAR_PAYLOAD_LEN);
    toc_set_entry(pt, 0u, CLEAR_IMG_OFF, CLEAR_IMG_LEN);
}

/* Callbacks for the cleartext path on a part without secure boot: a hash, and
 * a reporter that says secure boot is not in force. No ciphertext, no decrypt.
 * Used with nonsecure_ctx(). */
static void cleartext_cb(oca_callbacks_t *cb)
{
    payload_hash_ctx_init(0, false, 0x00);  /* always digests to all-zero */
    memset(cb, 0, sizeof(*cb));
    cb->hash = payload_hash_stub;
    cb->is_secure_boot_active = sb_inactive_cb;
}

TEST(test_cleartext_payload_happy_path)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(buf);
    oca_callbacks_t cb;
    cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL), OCA_OK);
}

/* payload_hash and payload_hash_chain hold their digest at the start of a
 * 64-byte field and zeros after it, so a byte set past the digest is refused:
 * a digest size read short would otherwise compare only part of the digest. */
TEST(test_payload_digest_fields_must_be_zero_past_the_digest)
{
    static const struct {
        size_t       off;
        oca_result_t want;
    } fields[] = {
        { OCA_OFF_PAYLOAD_HASH + TEST_DIGEST_SIZE, OCA_FAIL_PAYLOAD_HASH },
        { OCA_OFF_PAYLOAD_HASH + OCA_LEN_HASH_FIELD - 1u, OCA_FAIL_PAYLOAD_HASH },
        { OCA_OFF_PAYLOAD_HASH_CHAIN + TEST_DIGEST_SIZE, OCA_FAIL_PAYLOAD_HASH_CHAIN },
        { OCA_OFF_PAYLOAD_HASH_CHAIN + OCA_LEN_HASH_FIELD - 1u, OCA_FAIL_PAYLOAD_HASH_CHAIN },
    };
    for (size_t i = 0u; i < sizeof fields / sizeof fields[0]; ++i) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
        build_cleartext_bundle(buf);
        buf[fields[i].off] = 0x01u;
        oca_callbacks_t cb;
        cleartext_cb(&cb);
        ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL),
                      fields[i].want);
    }
}

/* Every digest the library checks takes its size from the hash row, and a row
 * whose size is not its type's is refused where it is used rather than
 * compared over fewer bytes. The shipped table cannot hold such a row, so in
 * the shipped build this checks each site accepts the sound one;
 * tests/test_oca_hash_row_size.py builds it against a copy of the library
 * with that hash's row rewritten to another size, and requires it to pass
 * there too. */
TEST(test_every_digest_site_holds_the_hash_row_to_its_type)
{
    oca_result_t status;
    const oca_hash_algorithm_t *row = oca_hash_algorithm(TEST_HASH_TYPE, &status);
    ASSERT_TRUE(row != NULL);
    const int sound = row->digest_size == TEST_DIGEST_SIZE;

    uint8_t body[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(body);
    g_fx.hash_body = body;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.hash = stub_hash_pass;
    ASSERT_EQ_INT(oca_check_manifest_hash(body, &cb, &g_hash_ctx), sound ? OCA_OK : OCA_FAIL_MANIFEST_HASH);

    uint8_t clear[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(clear);
    cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_check_payload(clear, sizeof clear, &cb, nonsecure_ctx(), NULL),
                  sound ? OCA_OK : OCA_FAIL_PAYLOAD_HASH);

    if (CFG_AES_128) {
        uint8_t encrypted[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
        uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
        uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
        build_encrypted_bundle(encrypted, ph, chain);
        build_plaintext_toc();
        payload_hash_ctx_init(encrypted + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
        payload_cb(&cb, decrypt_ok);
        ASSERT_EQ_INT(oca_check_payload(encrypted, sizeof encrypted, &cb, authenticated_ctx(),
                                        NULL),
                      sound ? OCA_OK : OCA_FAIL_PAYLOAD_HASH);
    }
}

/* The table self_unwiring_hash clears its own entry from, and after how many
 * digests. */
static oca_callbacks_t *g_unwire_table;
static int g_unwire_after;

/* Digests everything to all-zero, then unwires itself from g_unwire_table once
 * it has answered g_unwire_after times. */
static oca_result_t self_unwiring_hash(oca_hash_type_t type,
                                       const uint8_t *msg, size_t msg_len,
                                       uint8_t *out, size_t digest_len)
{
    (void)type; (void)msg; (void)msg_len;
    memset(out, 0, digest_len);
    if (++g_hash_calls == g_unwire_after) {
        g_unwire_table->hash = 0;
    }
    return OCA_OK;
}

/* A hash callback unwired after the entry point checked it — by the callback
 * itself here, by a fault on a part — fails closed at whichever digest comes
 * next instead of calling through NULL. The one-image cleartext payload
 * digests four times: payload_hash, the chain seed, the entry, the chain step. */
TEST(test_a_hash_callback_unwired_mid_payload_fails_closed)
{
    for (int after = 1; after <= 3; ++after) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
        build_cleartext_bundle(buf);
        oca_callbacks_t cb;
        cleartext_cb(&cb);
        cb.hash = self_unwiring_hash;
        g_unwire_table = &cb;
        g_unwire_after = after;
        g_hash_calls = 0;
        ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL),
                      OCA_FAIL_CALLBACK_UNAVAILABLE);
        ASSERT_EQ_INT(g_hash_calls, after);
    }
}

/* Which digest silent_at_hash leaves unwritten, counted from one; zero for
 * none. And how many buffers it was handed that were not marked unwritten. */
static int g_silent_at;
static int g_unmarked_buffers;

/* The payload fixtures' hash, except that it reports success for the
 * g_silent_at-th digest without writing it. A message that starts with the
 * unwritten mark, as a chain step fed an unwritten digest does, gets a digest
 * of its own: no real hash gives it the digest of the message that should
 * have been there. */
static oca_result_t silent_at_hash(oca_hash_type_t type,
                                   const uint8_t *msg, size_t msg_len,
                                   uint8_t *out, size_t digest_len)
{
    for (size_t i = 0u; i < digest_len; ++i) {
        if (out[i] != OCA_DIGEST_UNWRITTEN_BYTE) {
            g_unmarked_buffers++;
            break;
        }
    }
    if (++g_hash_calls == g_silent_at) {
        return OCA_OK;
    }
    if (msg_len != 0u && msg[0] == OCA_DIGEST_UNWRITTEN_BYTE) {
        memset(out, 0xEEu, digest_len);
        return OCA_OK;
    }
    return payload_hash_stub(type, msg, msg_len, out, digest_len);
}

/* Run the payload stage with silent_at_hash leaving one digest unwritten, or
 * none for zero. The context is the one the bundle's manifest stage would
 * leave: settled as not in force for a cleartext bundle, authenticated for an
 * encrypted one. */
static oca_result_t check_payload_silent_at(const uint8_t *buf, size_t len,
                                            oca_callbacks_t *cb,
                                            oca_validation_context_t *ctx,
                                            int silent_at)
{
    cb->hash = silent_at_hash;
    g_silent_at = silent_at;
    g_unmarked_buffers = 0;
    g_hash_calls = 0;
    return oca_check_payload(buf, len, cb, ctx, NULL);
}

/* Every payload digest buffer is marked unwritten before the hash callback is
 * asked to fill it. A callback that reports success without writing then
 * leaves a value no hash field holds, where it would otherwise leave the
 * digest computed before it: the chain step keeps the chain seed's digest,
 * and the fixtures' hash gives every message that one. The one-image
 * cleartext payload digests four times: payload_hash, the chain seed, the
 * entry, the chain step. */
TEST(test_a_payload_digest_the_callback_did_not_write_never_matches)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(buf);
    oca_callbacks_t cb;
    cleartext_cb(&cb);

    ASSERT_EQ_INT(check_payload_silent_at(buf, sizeof buf, &cb, nonsecure_ctx(), 0),
                  OCA_OK);
    ASSERT_EQ_INT(g_hash_calls, 4);
    ASSERT_EQ_INT(g_unmarked_buffers, 0);

    static const oca_result_t refusals[] = {
        OCA_FAIL_PAYLOAD_HASH,          /* payload_hash */
        OCA_FAIL_PAYLOAD_HASH_CHAIN,    /* the chain seed */
        OCA_FAIL_PAYLOAD_ENTRY_HASH,    /* the entry */
        OCA_FAIL_PAYLOAD_HASH_CHAIN,    /* the chain step */
    };
    for (int silent_at = 1; silent_at <= 4; ++silent_at) {
        ASSERT_EQ_INT(check_payload_silent_at(buf, sizeof buf, &cb, nonsecure_ctx(),
                                              silent_at),
                      refusals[silent_at - 1]);
        ASSERT_EQ_INT(g_unmarked_buffers, 0);
    }
}

/* The same for an encrypted payload, whose first digest is of the ciphertext:
 * left unwritten, it does not match payload_hash and nothing is decrypted. */
TEST(test_an_encrypted_payload_digest_the_callback_did_not_write_never_matches)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle(buf, ph, chain);
    build_plaintext_toc();
    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_ok);

    ASSERT_EQ_INT(check_payload_silent_at(buf, sizeof buf, &cb, authenticated_ctx(), 0),
                  OCA_OK);
    ASSERT_EQ_INT(g_unmarked_buffers, 0);
    const int digests = g_hash_calls;
    ASSERT_TRUE(digests >= 2);

    g_fx.decrypt_calls = 0;
    ASSERT_EQ_INT(check_payload_silent_at(buf, sizeof buf, &cb, authenticated_ctx(), 1),
                  OCA_FAIL_PAYLOAD_HASH);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 0);
    for (int silent_at = 2; silent_at <= digests; ++silent_at) {
        ASSERT_TRUE(check_payload_silent_at(buf, sizeof buf, &cb, authenticated_ctx(),
                                            silent_at) != OCA_OK);
        ASSERT_EQ_INT(g_unmarked_buffers, 0);
    }
}

/* Run an encrypted bundle whose declared algorithms the test has edited, and
 * report what oca_check_payload() returned. Counts digests and decryptions, so
 * the caller can assert a refusal came before either. */
static oca_result_t check_encrypted_algorithms(uint8_t *buf, size_t len)
{
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_ok);
    cb.hash = counting_hash;
    g_hash_calls = 0;
    g_fx.decrypt_calls = 0;
    return oca_check_payload(buf, len, &cb, authenticated_ctx(), NULL);
}

/* Set an encrypted bundle's input_key_source, keeping it marked encrypted. */
static void set_key_source(uint8_t *buf, uint8_t source)
{
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = (uint8_t)(
        OCA_ENCRYPTION_ENCRYPTED_PAYLOAD_BIT
        | (source << OCA_ENCRYPTION_INPUT_KEY_SOURCE_SHIFT));
}

/* Assert one edit to an encrypted bundle is refused with a code, before the
 * ciphertext is hashed or decrypted. */
static void assert_refused_before_hashing(uint8_t *buf, size_t len, oca_result_t code)
{
    ASSERT_EQ_INT(check_encrypted_algorithms(buf, len), code);
    ASSERT_EQ_INT(g_hash_calls, 0);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 0);
}

/* An encrypted payload's cipher, key derivation and input-key source must each
 * be one this build enables, its secret slot one of the eight the format names,
 * and its payload_hash_type SHA2-256. A value the format defines but the build
 * does not enable, and one the format reserves, are each refused before the
 * ciphertext is hashed or decrypted. The enabled combination reaches the
 * payload hash, with every slot, which is the control. */
TEST(test_encrypted_payload_refuses_unsupported_algorithms_before_hashing)
{
    static const uint16_t selects_reserved[] = { 0x0000u, 0x0009u, 0x0100u, 0xFFFFu };
    static const uint8_t ciphers_not_enabled[] = { 0x03u, 0x05u, 0x06u, 0x11u, 0x12u, 0xF0u };
    static const uint8_t ciphers_reserved[] = { 0x00u, 0x07u, 0x10u, 0x13u, 0xEFu };
    static const uint16_t kdfs_not_enabled[] = { 0x0000u, 0x0002u, 0x0008u, 0xFF00u, 0xFFFFu };
    static const uint16_t kdfs_reserved[] = { 0x0009u, 0x0100u, 0xFEFFu };
    static const uint8_t sources_not_enabled[] = { 0x2u };
    static const uint8_t sources_reserved[] = { 0x0u, 0x3u, 0x4u, 0x7u };
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x11, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);

    build_encrypted_bundle(buf, ph, chain);
    ASSERT_EQ_INT(check_encrypted_algorithms(buf, sizeof buf), OCA_FAIL_PAYLOAD_HASH);
    ASSERT_EQ_INT(g_hash_calls, 1);

    for (size_t i = 0u; i < sizeof ciphers_not_enabled; ++i) {
        build_encrypted_bundle(buf, ph, chain);
        buf[OCA_OFF_ENCRYPTION_TYPE] = ciphers_not_enabled[i];
        assert_refused_before_hashing(buf, sizeof buf, OCA_FAIL_ALGORITHM_NOT_ENABLED);
    }
    for (size_t i = 0u; i < sizeof ciphers_reserved; ++i) {
        build_encrypted_bundle(buf, ph, chain);
        buf[OCA_OFF_ENCRYPTION_TYPE] = ciphers_reserved[i];
        assert_refused_before_hashing(buf, sizeof buf, OCA_FAIL_ALGORITHM_RESERVED);
    }
    for (size_t i = 0u; i < sizeof kdfs_not_enabled / sizeof kdfs_not_enabled[0]; ++i) {
        build_encrypted_bundle(buf, ph, chain);
        toc_put_u16(buf + OCA_OFF_ENCRYPTION_KDF, kdfs_not_enabled[i]);
        assert_refused_before_hashing(buf, sizeof buf, OCA_FAIL_ALGORITHM_NOT_ENABLED);
    }
    for (size_t i = 0u; i < sizeof kdfs_reserved / sizeof kdfs_reserved[0]; ++i) {
        build_encrypted_bundle(buf, ph, chain);
        toc_put_u16(buf + OCA_OFF_ENCRYPTION_KDF, kdfs_reserved[i]);
        assert_refused_before_hashing(buf, sizeof buf, OCA_FAIL_ALGORITHM_RESERVED);
    }
    for (size_t i = 0u; i < sizeof sources_not_enabled; ++i) {
        build_encrypted_bundle(buf, ph, chain);
        set_key_source(buf, sources_not_enabled[i]);
        assert_refused_before_hashing(buf, sizeof buf, OCA_FAIL_ALGORITHM_NOT_ENABLED);
    }
    for (size_t i = 0u; i < sizeof sources_reserved; ++i) {
        build_encrypted_bundle(buf, ph, chain);
        set_key_source(buf, sources_reserved[i]);
        assert_refused_before_hashing(buf, sizeof buf, OCA_FAIL_ALGORITHM_RESERVED);
    }
    for (uint16_t slot = 1u; slot <= 8u; ++slot) {
        build_encrypted_bundle(buf, ph, chain);
        toc_put_u16(buf + OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT, slot);
        ASSERT_EQ_INT(check_encrypted_algorithms(buf, sizeof buf), OCA_FAIL_PAYLOAD_HASH);
        ASSERT_EQ_INT(g_hash_calls, 1);
    }
    for (size_t i = 0u; i < sizeof selects_reserved / sizeof selects_reserved[0]; ++i) {
        build_encrypted_bundle(buf, ph, chain);
        toc_put_u16(buf + OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT, selects_reserved[i]);
        assert_refused_before_hashing(buf, sizeof buf, OCA_FAIL_ALGORITHM_RESERVED);
    }
    for (size_t i = 0u; i < UNSUPPORTED_HASH_TYPE_COUNT; ++i) {
        build_encrypted_bundle(buf, ph, chain);
        buf[OCA_OFF_PAYLOAD_HASH_TYPE] = UNSUPPORTED_HASH_TYPES[i].type;
        ASSERT_EQ_INT(check_encrypted_algorithms(buf, sizeof buf),
                      UNSUPPORTED_HASH_TYPES[i].code);
        ASSERT_EQ_INT(g_hash_calls, 0);
    }
}

/* Every encryption_type, KDF, key source and secret slot resolves to exactly
 * one outcome, checked against the format's values written out one by one and
 * the algorithms this build enables. The sweeps cover every value the types can
 * hold, so a value wider than its field is reserved. */
TEST(test_every_payload_algorithm_resolves_against_the_format_and_the_build)
{
    static const uint8_t defined_ciphers[] = {
        0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x11u, 0x12u,
    };
    for (unsigned type = 0u; type <= 0xFFFFu; ++type) {
        int defined = type >= 0xF0u && type <= 0xFFu;
        for (size_t i = 0u; i < sizeof defined_ciphers; ++i) {
            defined |= defined_ciphers[i] == type;
        }
        oca_result_t status = OCA_OK;
        const oca_cipher_algorithm_t *row =
            oca_cipher_algorithm((oca_encryption_type_t)type, &status);
        if ((type == 0x01u && CFG_AES_128) || (type == 0x02u && CFG_AES_256)) {
            ASSERT_EQ_INT(status, OCA_OK);
            ASSERT_TRUE(row != NULL && row->type == type && row->block_size == 16u);
        } else {
            ASSERT_TRUE(row == NULL);
            ASSERT_EQ_INT(status, defined ? OCA_FAIL_ALGORITHM_NOT_ENABLED
                                          : OCA_FAIL_ALGORITHM_RESERVED);
        }
    }
    for (unsigned kdf = 0u; kdf <= 0xFFFFu; ++kdf) {
        oca_result_t expected = (kdf <= 0x0008u || kdf >= 0xFF00u)
                                ? OCA_FAIL_ALGORITHM_NOT_ENABLED : OCA_FAIL_ALGORITHM_RESERVED;
        ASSERT_EQ_INT(oca_kdf_status((oca_kdf_t)kdf),
                      (kdf == 0x0001u && OCA_CFG_KDF_SP800_108_HMAC_SHA256)
                      ? OCA_OK : expected);
    }
    ASSERT_EQ_INT(oca_key_source_status(0x1u), OCA_CFG_KEY_SOURCE_PRESHARED
                                               ? OCA_OK : OCA_FAIL_ALGORITHM_NOT_ENABLED);
    ASSERT_EQ_INT(oca_key_source_status(0x2u), OCA_FAIL_ALGORITHM_NOT_ENABLED);
    static const oca_key_source_t reserved_sources[] = {
        0x0u, 0x3u, 0x4u, 0x5u, 0x6u, 0x7u, 0x8u, 0x9u, 0xFFFFu,
    };
    for (size_t i = 0u; i < sizeof reserved_sources / sizeof reserved_sources[0]; ++i) {
        ASSERT_EQ_INT(oca_key_source_status(reserved_sources[i]), OCA_FAIL_ALGORITHM_RESERVED);
    }
    for (unsigned select = 0u; select <= 0xFFFFu; ++select) {
        ASSERT_EQ_INT(oca_secret_select_status((uint16_t)select),
                      (select >= 1u && select <= 8u) ? OCA_OK
                                                     : OCA_FAIL_ALGORITHM_RESERVED);
    }
}

/* A cipher the build turns off, including every cipher when it turns payload
 * encryption off, is refused before the ciphertext is hashed. One it keeps is
 * accepted, and the bundle then fails only on its deliberately wrong hash. */
TEST(test_a_cipher_the_build_leaves_off_is_refused_before_hashing)
{
    static const struct { uint8_t type; int enabled; } ciphers[] = {
        { OCA_ENCRYPTION_TYPE_AES_128_CBC, CFG_AES_128 },
        { OCA_ENCRYPTION_TYPE_AES_256_CBC, CFG_AES_256 },
    };
    if (!CFG_CLASSIC) {
        return;
    }
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x11, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    for (size_t i = 0u; i < sizeof ciphers / sizeof ciphers[0]; ++i) {
        build_encrypted_bundle(buf, ph, chain);
        buf[OCA_OFF_ENCRYPTION_TYPE] = ciphers[i].type;
        if (ciphers[i].enabled) {
            ASSERT_EQ_INT(check_encrypted_algorithms(buf, sizeof buf),
                          OCA_FAIL_PAYLOAD_HASH);
            ASSERT_EQ_INT(g_hash_calls, 1);
        } else {
            assert_refused_before_hashing(buf, sizeof buf, OCA_FAIL_ALGORITHM_NOT_ENABLED);
        }
    }
}

/* A cleartext payload's digests follow payload_hash_type too. Its key
 * derivation and key source describe no key, so they are not judged; nor is
 * anything when no payload is declared. */
TEST(test_cleartext_payload_judges_only_its_hash_type)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.hash = counting_hash;
    cb.is_secure_boot_active = sb_inactive_cb;

    for (size_t i = 0u; i < UNSUPPORTED_HASH_TYPE_COUNT; ++i) {
        build_cleartext_bundle(buf);
        buf[OCA_OFF_PAYLOAD_HASH_TYPE] = UNSUPPORTED_HASH_TYPES[i].type;
        g_hash_calls = 0;
        ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL),
                      UNSUPPORTED_HASH_TYPES[i].code);
        ASSERT_EQ_INT(g_hash_calls, 0);
    }

    build_cleartext_bundle(buf);
    toc_put_u16(buf + OCA_OFF_ENCRYPTION_KDF, 0xFF00u);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] =
        (uint8_t)(0x2u << OCA_ENCRYPTION_INPUT_KEY_SOURCE_SHIFT);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL), OCA_OK);

    uint8_t bare[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(bare);
    bare[OCA_OFF_PAYLOAD_HASH_TYPE] = 0xFFu;
    g_hash_calls = 0;
    ASSERT_EQ_INT(oca_check_payload(bare, sizeof bare, &cb, nonsecure_ctx(), NULL), OCA_OK);
    ASSERT_EQ_INT(g_hash_calls, 0);
}

/* ------------------------------------------------------------------ */
/* The validated-plaintext report                                     */
/*                                                                    */
/* The validator holds the plaintext location while it checks the     */
/* payload and reports it on return, so a Consumer need not capture   */
/* it from inside the decryption callback. The report lands only once */
/* every plaintext check has passed, so a caller can never act on     */
/* bytes the validator had not finished verifying.                    */
/* ------------------------------------------------------------------ */

TEST(test_encrypted_plaintext_reported_after_success)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle(buf, ph, chain);
    build_plaintext_toc();

    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_ok);

    oca_payload_plaintext_t pt;
    memset(&pt, 0, sizeof pt);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), &pt),
                  OCA_OK);
    /* decrypt_ok hands back the file-scope plaintext TOC; that is what a
     * Consumer must be pointed at, not the ciphertext it replaced. */
    ASSERT_TRUE(pt.bytes == g_fx.plaintext_toc);
    ASSERT_EQ_INT(pt.len, sizeof g_fx.plaintext_toc);
}

TEST(test_cleartext_plaintext_reported_after_success)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(buf);
    oca_callbacks_t cb;
    cleartext_cb(&cb);

    oca_payload_plaintext_t pt;
    memset(&pt, 0, sizeof pt);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), &pt),
                  OCA_OK);
    /* A cleartext payload is already plaintext, in place inside the bundle. */
    ASSERT_TRUE(pt.bytes == buf + OCA_CLASSIC_BODY_SIZE);
    ASSERT_EQ_INT(pt.len, CLEAR_PAYLOAD_LEN);
}

TEST(test_plaintext_reported_from_every_entry_point)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_payload_plaintext_t pt;

    /* Whole-bundle entry point. It runs the manifest checks too, and the digest
     * stub this path shares always answers all-zero, so the stored manifest_hash
     * has to be all-zero for the manifest stage to agree. */
    build_cleartext_bundle(buf);
    memset(buf + OCA_CLASSIC_OFF_MANIFEST_HASH, 0, 32);
    oca_callbacks_t cb;
    cleartext_cb(&cb);
    cb.is_secure_boot_active = sb_inactive_cb;
    memset(&pt, 0, sizeof pt);
    ASSERT_EQ_INT(oca_validate(buf, sizeof buf, &cb, NULL, &pt), OCA_OK);
    ASSERT_TRUE(pt.bytes == buf + OCA_CLASSIC_BODY_SIZE);
    ASSERT_EQ_INT(pt.len, CLEAR_PAYLOAD_LEN);

    /* Composable whole-buffer entry point. */
    memset(&pt, 0, sizeof pt);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), &pt),
                  OCA_OK);
    ASSERT_TRUE(pt.bytes == buf + OCA_CLASSIC_BODY_SIZE);

    /* Staged entry point, payload addressed separately. */
    memset(&pt, 0, sizeof pt);
    ASSERT_EQ_INT(oca_check_payload_at(buf, buf + OCA_CLASSIC_BODY_SIZE,
                                       CLEAR_PAYLOAD_LEN, &cb, nonsecure_ctx(),
                                       &pt),
                  OCA_OK);
    ASSERT_TRUE(pt.bytes == buf + OCA_CLASSIC_BODY_SIZE);
    ASSERT_EQ_INT(pt.len, CLEAR_PAYLOAD_LEN);
}

/* Nothing is reported on any failing path. Checked per distinct failure rather
 * than once with a representative one, because the plaintext checks return from
 * different places and a report leaking on one of them would be invisible from
 * the others. These are written after the report exists on purpose: written
 * earlier they would pass while nothing was reported at all, which proves
 * nothing. test_report_suppression_has_teeth below closes that gap. */
/* NOTE: this one is a boundary check, not a guard on the report site. A
 * structurally invalid TOC is rejected while the span is being bounded, which
 * happens before the plaintext checks and therefore before the report could be
 * written at all — so removing the report's success-gate does NOT make this case
 * fail. It is kept because "the earliest failure reports nothing" is still worth
 * pinning, but the two cases below are the ones with teeth. */
TEST(test_no_report_when_the_toc_is_malformed)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(buf);
    /* image_count = 0 is structurally invalid. */
    memset(buf + OCA_CLASSIC_BODY_SIZE + OCA_TOC_OFF_IMAGE_COUNT, 0, 8);
    oca_callbacks_t cb;
    cleartext_cb(&cb);

    oca_payload_plaintext_t pt;
    memset(&pt, 0, sizeof pt);
    ASSERT_TRUE(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), &pt)
                != OCA_OK);
    ASSERT_TRUE(pt.bytes == NULL);
    ASSERT_EQ_INT(pt.len, 0);
}

TEST(test_no_report_when_the_hash_chain_mismatches)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0x01, sizeof chain);   /* recompute yields all-zero */
    build_encrypted_bundle(buf, ph, chain);
    build_plaintext_toc();

    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_ok);

    oca_payload_plaintext_t pt;
    memset(&pt, 0, sizeof pt);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), &pt),
                  OCA_FAIL_PAYLOAD_HASH_CHAIN);
    ASSERT_TRUE(pt.bytes == NULL);
    ASSERT_EQ_INT(pt.len, 0);
}

TEST(test_no_report_when_an_entry_hash_mismatches)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(buf);
    /* Break the first TOC entry's stored hash: the chain still recomputes,
     * because it hashes this field as ordinary TOC data. */
    uint8_t *entry = buf + OCA_CLASSIC_BODY_SIZE + OCA_TOC_HEADER_SIZE;
    entry[OCA_TOC_ENTRY_OFF_HASH] ^= 0xFFu;
    oca_callbacks_t cb;
    cleartext_cb(&cb);

    oca_payload_plaintext_t pt;
    memset(&pt, 0, sizeof pt);
    oca_result_t r = oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), &pt);
    ASSERT_TRUE(r != OCA_OK);
    ASSERT_TRUE(pt.bytes == NULL);
    ASSERT_EQ_INT(pt.len, 0);
}

/* Declining the report changes no verdict. */
TEST(test_declining_the_report_changes_no_verdict)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    oca_payload_plaintext_t pt;

    build_cleartext_bundle(buf);
    cleartext_cb(&cb);
    memset(&pt, 0, sizeof pt);
    oca_result_t with = oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), &pt);
    oca_result_t without = oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL);
    ASSERT_EQ_INT(with, OCA_OK);
    ASSERT_EQ_INT(without, with);

    /* Same on a failing shape: declining must not turn a refusal into a pass. */
    memset(buf + OCA_CLASSIC_BODY_SIZE + OCA_TOC_OFF_IMAGE_COUNT, 0, 8);
    oca_result_t bad_with = oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), &pt);
    oca_result_t bad_without = oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL);
    ASSERT_TRUE(bad_with != OCA_OK);
    ASSERT_EQ_INT(bad_without, bad_with);
}

/* A declared cleartext payload whose bytes are not present is TRUNCATED, never
 * a silent pass. */
TEST(test_cleartext_payload_missing_bytes_truncated)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(buf);
    oca_callbacks_t cb;
    cleartext_cb(&cb);
    /* Claim the body only — the payload is gone. */
    ASSERT_EQ_INT(oca_check_payload(buf, OCA_CLASSIC_BODY_SIZE, &cb, nonsecure_ctx(), NULL),
                  OCA_FAIL_TRUNCATED);
    /* Present but short by one byte. */
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf - 1u, &cb, nonsecure_ctx(), NULL),
                  OCA_FAIL_TRUNCATED);
}

/* A cleartext payload needs a hash callback; without it the stage cannot proceed. */
TEST(test_cleartext_payload_requires_a_hash_callback)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(buf);
    oca_callbacks_t cb;
    cleartext_cb(&cb);
    cb.hash = NULL;
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
}

TEST(test_cleartext_payload_hash_mismatch)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(buf);
    buf[OCA_OFF_PAYLOAD_HASH] = 0x77u;   /* stub digests to all-zero */
    oca_callbacks_t cb;
    cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL), OCA_FAIL_PAYLOAD_HASH);
}

TEST(test_cleartext_payload_chain_mismatch)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(buf);
    buf[OCA_OFF_PAYLOAD_HASH_CHAIN] = 0x77u;
    oca_callbacks_t cb;
    cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL),
                  OCA_FAIL_PAYLOAD_HASH_CHAIN);
}

TEST(test_cleartext_payload_entry_hash_mismatch)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(buf);
    buf[OCA_CLASSIC_BODY_SIZE + OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_OFF_HASH] = 0xFFu;
    oca_callbacks_t cb;
    cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL),
                  OCA_FAIL_PAYLOAD_ENTRY_HASH);
}

/* payload_hashed_length must equal TOC_Header_Size + image_count*TOC_Entry_Size
 * exactly for a cleartext payload. */
TEST(test_cleartext_payload_hashed_length_must_equal_toc_span)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];

    build_cleartext_bundle(buf);
    toc_put_u64(buf + OCA_OFF_PAYLOAD_HASHED_LENGTH, CLEAR_TOC_BYTES + 8u);
    oca_callbacks_t cb;
    cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL), OCA_FAIL_PAYLOAD_TOC);

    build_cleartext_bundle(buf);
    toc_put_u64(buf + OCA_OFF_PAYLOAD_HASHED_LENGTH, CLEAR_TOC_BYTES - 8u);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL), OCA_FAIL_PAYLOAD_TOC);

    /* Zero is not a valid hashed length for a declared payload. */
    build_cleartext_bundle(buf);
    toc_put_u64(buf + OCA_OFF_PAYLOAD_HASHED_LENGTH, 0u);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL), OCA_FAIL_PAYLOAD_TOC);
}

/* The TOC's payload_length and the manifest's must agree for a cleartext
 * payload. */
TEST(test_cleartext_payload_length_disagreement)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(buf);
    toc_put_u64(buf + OCA_CLASSIC_BODY_SIZE + OCA_TOC_OFF_PAYLOAD_LENGTH,
                CLEAR_PAYLOAD_LEN - 8u);
    oca_callbacks_t cb;
    cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL), OCA_FAIL_PAYLOAD_TOC);
}

/* Structural validation runs on the cleartext path too. */
TEST(test_cleartext_payload_structural_violation)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;

    build_cleartext_bundle(buf);
    toc_set_entry(buf + OCA_CLASSIC_BODY_SIZE, 0u, CLEAR_IMG_OFF + 1u, CLEAR_IMG_LEN);
    cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL),  /* misaligned offset */
                  OCA_FAIL_PAYLOAD_TOC);

    build_cleartext_bundle(buf);
    toc_set_entry(buf + OCA_CLASSIC_BODY_SIZE, 0u, CLEAR_IMG_OFF, CLEAR_PAYLOAD_LEN);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL),  /* out of bounds */
                  OCA_FAIL_PAYLOAD_TOC);

    build_cleartext_bundle(buf);
    toc_put_u64(buf + OCA_CLASSIC_BODY_SIZE + OCA_TOC_OFF_IMAGE_COUNT, 0u);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL),  /* image_count 0 */
                  OCA_FAIL_PAYLOAD_TOC);
}

/* ------------------------------------------------------------------ */
/* Post-validation TOC access                                          */
/*                                                                     */
/* oca_payload_region / oca_toc_info / oca_toc_image_at. These do no    */
/* cryptography, so the tests here shape a TOC directly and check the   */
/* decode plus every bounds rule that keeps a returned pointer in       */
/* range. The contract is that a hostile or malformed TOC can never     */
/* yield an out-of-range bytes/length — not that these functions        */
/* establish authenticity (oca_validate does that).                     */
/* ------------------------------------------------------------------ */

/* First 8-byte-aligned image offset after a 1-entry TOC. Derived rather than
 * hand-computed: an entry offset that is not a multiple of 8 is a structural
 * violation, so a stale literal here would test the wrong rejection path. */
#define TOC_ALIGN8(x)  (((x) + 7u) & ~7u)
#define TOC1_IMG_OFF   TOC_ALIGN8(OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE)
#define TOC1_IMG_LEN   8u
#define TOC1_PT_SIZE   (TOC1_IMG_OFF + TOC1_IMG_LEN)

static void toc_set_entry_u64_field(uint8_t *pt, uint64_t idx, unsigned field_off,
                                    uint64_t value)
{
    uint8_t *e = pt + OCA_TOC_HEADER_SIZE + (size_t)idx * OCA_TOC_ENTRY_SIZE;
    toc_put_u64(e + field_off, value);
}

static void toc_set_entry_type(uint8_t *pt, uint64_t idx, const char *type)
{
    uint8_t *e = pt + OCA_TOC_HEADER_SIZE + (size_t)idx * OCA_TOC_ENTRY_SIZE;
    memset(e + OCA_TOC_ENTRY_OFF_TYPE, ' ', OCA_TOC_ENTRY_LEN_TYPE);
    for (unsigned i = 0u; i < OCA_TOC_ENTRY_LEN_TYPE && type[i] != '\0'; ++i) {
        e[OCA_TOC_ENTRY_OFF_TYPE + i] = (uint8_t)type[i];
    }
}

TEST(test_payload_region_locates_cleartext_payload)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(buf);

    const uint8_t *pl = 0;
    size_t pl_len = 0u;
    bool encrypted = true;
    ASSERT_EQ_INT(oca_payload_region(buf, sizeof buf, &pl, &pl_len, &encrypted),
                  OCA_OK);
    ASSERT_TRUE(pl == buf + OCA_CLASSIC_BODY_SIZE);
    ASSERT_EQ_INT(pl_len, CLEAR_PAYLOAD_LEN);
    ASSERT_TRUE(!encrypted);
}

TEST(test_payload_region_flags_encrypted_and_sizes_by_ciphertext)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle(buf, ph, chain);

    const uint8_t *pl = 0;
    size_t pl_len = 0u;
    bool encrypted = false;
    ASSERT_EQ_INT(oca_payload_region(buf, sizeof buf, &pl, &pl_len, &encrypted),
                  OCA_OK);
    ASSERT_TRUE(encrypted);                    /* caller must decrypt first */
    ASSERT_EQ_INT(pl_len, ENC_CT_LEN);         /* sized by payload_hashed_length */
}

TEST(test_check_payload_rejects_short_buffer_without_reading_past_it)
{
    /* oca_check_payload is part of the composable API and takes a length, so it
     * may be called on its own — without oca_validate() having bounded the
     * buffer first. It reads payload_encryption_control (offset 200) and
     * payload_length (offset 2933), so the length check has to come first or a
     * short buffer reads out of bounds. Sweep sizes across those offsets: every
     * one short of a full body must return TRUNCATED, never OCA_OK. */
    static const size_t short_lengths[] = {
        4u, 8u, 64u, 199u, 200u, 201u, 512u, 2932u, 2933u, 2940u,
        OCA_CLASSIC_BODY_SIZE - 1u,
    };
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.hash = payload_hash_stub;

    for (unsigned i = 0u; i < sizeof short_lengths / sizeof short_lengths[0]; ++i) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        memset(buf, 0, sizeof buf);
        buf[0] = 'O'; buf[1] = 'C'; buf[2] = 'A'; buf[3] = 'C';
        ASSERT_EQ_INT(oca_check_payload(buf, short_lengths[i], &cb, authenticated_ctx(), NULL),
                      OCA_FAIL_TRUNCATED);
    }
    ASSERT_EQ_INT(oca_check_payload(0, OCA_CLASSIC_BODY_SIZE, &cb, authenticated_ctx(), NULL),
                  OCA_FAIL_INVALID_ARG);
}

TEST(test_payload_region_rejects_short_buffer_without_reading_past_it)
{
    /* A buffer far shorter than the body must be refused on the length check,
     * before any field read — the manifest fields this function consults live
     * near offset 2900. */
    uint8_t buf[64];
    memset(buf, 0, sizeof buf);
    buf[0] = 'O'; buf[1] = 'C'; buf[2] = 'A'; buf[3] = 'C';

    const uint8_t *pl = 0;
    size_t pl_len = 0u;
    bool encrypted = false;
    ASSERT_EQ_INT(oca_payload_region(buf, sizeof buf, &pl, &pl_len, &encrypted),
                  OCA_FAIL_TRUNCATED);
}

TEST(test_payload_region_rejects_null_args)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(buf);
    const uint8_t *pl = 0;
    size_t pl_len = 0u;
    bool enc = false;
    ASSERT_EQ_INT(oca_payload_region(0, sizeof buf, &pl, &pl_len, &enc),
                  OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_payload_region(buf, sizeof buf, 0, &pl_len, &enc),
                  OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_payload_region(buf, sizeof buf, &pl, 0, &enc),
                  OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_payload_region(buf, sizeof buf, &pl, &pl_len, 0),
                  OCA_FAIL_INVALID_ARG);
}

TEST(test_toc_info_reads_header)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + 2u * OCA_TOC_ENTRY_SIZE];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 2u);
    pt[OCA_TOC_OFF_VERSION_MAJOR] = 3u;                 /* LE u16 low byte */
    pt[OCA_TOC_OFF_VERSION_MINOR] = 7u;
    toc_put_u64(pt + OCA_TOC_OFF_PAYLOAD_LENGTH, 0x1234u);

    oca_toc_info_t info;
    ASSERT_EQ_INT(oca_toc_info(pt, sizeof pt, &info), OCA_OK);
    ASSERT_EQ_INT(info.version_major, 3);
    ASSERT_EQ_INT(info.version_minor, 7);
    ASSERT_EQ_INT(info.payload_length, 0x1234);
    ASSERT_EQ_INT(info.image_count, 2);
}

TEST(test_toc_info_rejects_bad_ptoc_magic)
{
    uint8_t pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    pt[OCA_TOC_OFF_MAGIC] = 'Q';                        /* not "PTOC" */

    oca_toc_info_t info;
    ASSERT_EQ_INT(oca_toc_info(pt, sizeof pt, &info), OCA_FAIL_PAYLOAD_TOC);
}

TEST(test_toc_info_rejects_bad_span)
{
    oca_toc_info_t info;

    uint8_t zero_count[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE];
    memset(zero_count, 0, sizeof zero_count);
    toc_set_header(zero_count, 0u);
    ASSERT_EQ_INT(oca_toc_info(zero_count, sizeof zero_count, &info),
                  OCA_FAIL_PAYLOAD_TOC);

    uint8_t overrun[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE];
    memset(overrun, 0, sizeof overrun);
    toc_set_header(overrun, 4u);            /* claims 4; buffer holds 1 */
    ASSERT_EQ_INT(oca_toc_info(overrun, sizeof overrun, &info),
                  OCA_FAIL_PAYLOAD_TOC);

    /* Shorter than the header itself. */
    ASSERT_EQ_INT(oca_toc_info(overrun, 8u, &info), OCA_FAIL_PAYLOAD_TOC);

    ASSERT_EQ_INT(oca_toc_info(0, sizeof overrun, &info), OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_toc_info(overrun, sizeof overrun, 0), OCA_FAIL_INVALID_ARG);
}

TEST(test_toc_image_at_decodes_every_entry_field)
{
    uint8_t pt[TOC1_PT_SIZE];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    const uint64_t img_off = TOC1_IMG_OFF;
    toc_set_entry(pt, 0u, img_off, TOC1_IMG_LEN);
    toc_set_entry_type(pt, 0u, "SEPBL1");
    toc_set_entry_u64_field(pt, 0u, OCA_TOC_ENTRY_OFF_LOAD_ADDR, 0xC0000000u);
    toc_set_entry_u64_field(pt, 0u, OCA_TOC_ENTRY_OFF_ENTRY_POINT, 0xC0000100u);
    toc_set_entry_u64_field(pt, 0u, OCA_TOC_ENTRY_OFF_SECURITY_VERSION, 0x2Au);
    toc_set_entry_u64_field(pt, 0u, OCA_TOC_ENTRY_OFF_TARGET_CHIPLET_ID, 0xDEADu);
    /* group is a u32 at its own offset. */
    pt[OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_OFF_GROUP] = 5u;
    /* version packs major:16 | minor:24 | patch:24. */
    toc_set_entry_u64_field(pt, 0u, OCA_TOC_ENTRY_OFF_VERSION,
                            ((uint64_t)2u << 48) | ((uint64_t)11u << 24) | 314u);
    /* Distinctive image bytes so `bytes` can be checked. */
    memset(pt + img_off, 0x77, 8u);

    oca_image_info_t img;
    memset(&img, 0, sizeof img);
    if (oca_toc_image_at(pt, sizeof pt, 0u, &img) != OCA_OK) {
        ASSERT_TRUE(!"oca_toc_image_at should have succeeded");
        return;                 /* fields below would read uninitialized memory */
    }
    ASSERT_TRUE(img.bytes == pt + img_off);
    ASSERT_EQ_INT(img.length, 8);
    ASSERT_EQ_INT(img.offset, (long)img_off);
    ASSERT_EQ_INT(img.load_addr, 0xC0000000u);
    ASSERT_EQ_INT(img.entry_point, 0xC0000100u);
    ASSERT_EQ_INT(img.security_version, 0x2A);
    ASSERT_EQ_INT(img.target_chiplet_id, 0xDEAD);
    ASSERT_EQ_INT(img.group, 5);
    ASSERT_EQ_INT(img.version_major, 2);
    ASSERT_EQ_INT(img.version_minor, 11);
    ASSERT_EQ_INT(img.version_patch, 314);
    ASSERT_EQ_INT(strcmp(img.type, "SEPBL1"), 0);   /* space padding trimmed */
    ASSERT_TRUE(img.bytes[0] == 0x77u);
}

/* Builds a one-entry TOC from the spec's "Payload TOC entry" table using literal
 * byte offsets instead of the OCA_TOC_* macros, so a drift in oca_layout.h fails
 * here rather than being mirrored into the fixture. Both reserved regions
 * (20..24, 272..280) are filled with 0xFF: a Consumer ignores them, and no
 * neighbouring field may read into them. */
TEST(test_toc_image_at_decodes_spec_literal_layout)
{
    uint8_t pt[32u + 280u + 8u];                  /* header + one entry + image */
    memset(pt, 0, sizeof pt);
    memcpy(pt, "PTOC", 4u);
    pt[4] = 1u;                                   /* toc_version_major */
    toc_put_u64(pt + 8u, sizeof pt);              /* payload_length */
    toc_put_u64(pt + 16u, 1u);                    /* image_count */

    uint8_t *e = pt + 32u;
    memcpy(e + 0u, "LITERALXBLSTAGE1", 16u);      /* type */
    e[16] = 0x04u; e[17] = 0x03u; e[18] = 0x02u; e[19] = 0x01u;   /* group */
    memset(e + 20u, 0xFFu, 4u);                   /* reserved */
    toc_put_u64(e + 24u, 312u);                   /* offset */
    toc_put_u64(e + 32u, 8u);                     /* length */
    toc_put_u64(e + 40u, ((uint64_t)1u << 48) | ((uint64_t)2u << 24) | 3u);
    toc_put_u64(e + 48u, 0x11u);                  /* security_version */
    toc_put_u64(e + 56u, 0x2222u);                /* load_addr */
    toc_put_u64(e + 64u, 0x3333u);                /* entry_point */
    toc_put_u64(e + 72u, 0x4444u);                /* target_chiplet_id */
    e[80] = 0xABu;                                /* hash */
    memcpy(e + 144u, "literal", 8u);              /* description */
    memset(e + 272u, 0xFFu, 8u);                  /* reserved */
    memset(pt + 312u, 0x5Au, 8u);                 /* image bytes */

    ASSERT_EQ_INT(OCA_TOC_ENTRY_SIZE, 280);

    oca_image_info_t img;
    memset(&img, 0, sizeof img);
    if (oca_toc_image_at(pt, sizeof pt, 0u, &img) != OCA_OK) {
        ASSERT_TRUE(!"oca_toc_image_at should have succeeded");
        return;
    }
    ASSERT_EQ_INT(strcmp(img.type, "LITERALXBLSTAGE1"), 0);
    ASSERT_EQ_INT(img.group, 0x01020304);
    ASSERT_EQ_INT(img.offset, 312);
    ASSERT_EQ_INT(img.length, 8);
    ASSERT_EQ_INT(img.version_major, 1);
    ASSERT_EQ_INT(img.version_minor, 2);
    ASSERT_EQ_INT(img.version_patch, 3);
    ASSERT_EQ_INT(img.security_version, 0x11);
    ASSERT_EQ_INT(img.load_addr, 0x2222);
    ASSERT_EQ_INT(img.entry_point, 0x3333);
    ASSERT_EQ_INT(img.target_chiplet_id, 0x4444);
    ASSERT_TRUE(img.hash == e + 80u);
    ASSERT_TRUE(img.description == e + 144u);
    ASSERT_TRUE(img.bytes == pt + 312u);
    ASSERT_TRUE(img.bytes[0] == 0x5Au);
}

TEST(test_toc_image_at_hash_and_description_point_into_buffer)
{
    uint8_t pt[TOC1_PT_SIZE];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    toc_set_entry(pt, 0u, TOC1_IMG_OFF, TOC1_IMG_LEN);

    uint8_t *entry = pt + OCA_TOC_HEADER_SIZE;
    memset(entry + OCA_TOC_ENTRY_OFF_HASH, 0xC3, 32);
    memcpy(entry + OCA_TOC_ENTRY_OFF_DESCRIPTION, "stage 1", 8);

    oca_image_info_t img;
    memset(&img, 0, sizeof img);
    if (oca_toc_image_at(pt, sizeof pt, 0u, &img) != OCA_OK) {
        ASSERT_TRUE(!"oca_toc_image_at should have succeeded");
        return;
    }
    ASSERT_TRUE(img.hash == entry + OCA_TOC_ENTRY_OFF_HASH);
    ASSERT_TRUE(img.description == entry + OCA_TOC_ENTRY_OFF_DESCRIPTION);
    ASSERT_EQ_INT(img.hash[0], 0xC3);
    ASSERT_EQ_INT(strcmp((const char *)img.description, "stage 1"), 0);
}

TEST(test_toc_image_at_indexes_in_stored_order_not_offset_order)
{
    /* Two entries stored in descending offset order. Index 0 must return the
     * FIRST STORED entry — the format does not require sorted entries, and the
     * hash chain is computed in stored order. */
    uint8_t pt[OCA_TOC_HEADER_SIZE + 2u * OCA_TOC_ENTRY_SIZE + 32u];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 2u);
    const uint64_t base = OCA_TOC_HEADER_SIZE + 2u * OCA_TOC_ENTRY_SIZE;
    toc_set_entry(pt, 0u, base + 16u, 8u);      /* stored first, higher offset */
    toc_set_entry(pt, 1u, base,       8u);      /* stored second, lower offset */
    toc_set_entry_type(pt, 0u, "SECOND_HALF");
    toc_set_entry_type(pt, 1u, "FIRST_HALF");

    oca_image_info_t a, b;
    ASSERT_EQ_INT(oca_toc_image_at(pt, sizeof pt, 0u, &a), OCA_OK);
    ASSERT_EQ_INT(oca_toc_image_at(pt, sizeof pt, 1u, &b), OCA_OK);
    ASSERT_EQ_INT(strcmp(a.type, "SECOND_HALF"), 0);
    ASSERT_EQ_INT(strcmp(b.type, "FIRST_HALF"), 0);
    ASSERT_TRUE(a.offset > b.offset);
}

TEST(test_toc_image_at_rejects_index_beyond_count)
{
    uint8_t pt[TOC1_PT_SIZE];
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    toc_set_entry(pt, 0u, TOC1_IMG_OFF, TOC1_IMG_LEN);

    oca_image_info_t img;
    ASSERT_EQ_INT(oca_toc_image_at(pt, sizeof pt, 1u, &img),
                  OCA_FAIL_INVALID_ARG);     /* == image_count */
    ASSERT_EQ_INT(oca_toc_image_at(pt, sizeof pt, 0xFFFFFFFFu, &img),
                  OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_toc_image_at(0, sizeof pt, 0u, &img), OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_toc_image_at(pt, sizeof pt, 0u, 0), OCA_FAIL_INVALID_ARG);
}

TEST(test_toc_image_at_rejects_structurally_invalid_entry)
{
    uint8_t pt[TOC1_PT_SIZE];
    const uint64_t good_off = TOC1_IMG_OFF;
    oca_image_info_t img;

    /* Baseline: good_off itself is accepted, so each rejection below is
     * attributable to the one rule it breaks. */
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    toc_set_entry(pt, 0u, good_off, TOC1_IMG_LEN);
    ASSERT_EQ_INT(oca_toc_image_at(pt, sizeof pt, 0u, &img), OCA_OK);

    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    toc_set_entry(pt, 0u, good_off + 1u, 8u);           /* misaligned offset */
    ASSERT_EQ_INT(oca_toc_image_at(pt, sizeof pt, 0u, &img),
                  OCA_FAIL_PAYLOAD_TOC);

    /* This accessor hands bytes/length to a Consumer that has not run
     * oca_check_payload, so it owes the rule directly. */
    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    toc_set_entry(pt, 0u, good_off, 0u);                /* zero length */
    ASSERT_EQ_INT(oca_toc_image_at(pt, sizeof pt, 0u, &img),
                  OCA_FAIL_PAYLOAD_TOC);

    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    toc_set_entry(pt, 0u, good_off, sizeof pt);         /* length out of bounds */
    ASSERT_EQ_INT(oca_toc_image_at(pt, sizeof pt, 0u, &img),
                  OCA_FAIL_PAYLOAD_TOC);

    memset(pt, 0, sizeof pt);
    toc_set_header(pt, 1u);
    toc_set_entry(pt, 0u, 0xFFFFFFFFFFFFFFF8u, 8u);     /* offset + len overflows */
    ASSERT_EQ_INT(oca_toc_image_at(pt, sizeof pt, 0u, &img),
                  OCA_FAIL_PAYLOAD_TOC);
}

TEST(test_toc_image_at_never_returns_out_of_range_bytes)
{
    /* Sweep a hostile offset/length grid: whatever the TOC claims, a successful
     * return must describe a region wholly inside the payload. This is the
     * property a boot ROM depends on before it copies img.bytes anywhere. */
    uint8_t pt[TOC1_PT_SIZE + 56u];
    const uint64_t claims[] = {
        0u, 8u, TOC1_IMG_OFF, TOC1_IMG_OFF + 8u, 336u, 400u,
        0xFFFFFFFFu, 0xFFFFFFFFFFFFFFF8u, 0xFFFFFFFFFFFFFFFFu,
    };
    const unsigned n = (unsigned)(sizeof claims / sizeof claims[0]);

    for (unsigned oi = 0u; oi < n; ++oi) {
        for (unsigned li = 0u; li < n; ++li) {
            memset(pt, 0, sizeof pt);
            toc_set_header(pt, 1u);
            toc_set_entry(pt, 0u, claims[oi], claims[li]);
            oca_image_info_t img;
            if (oca_toc_image_at(pt, sizeof pt, 0u, &img) != OCA_OK) {
                continue;                       /* rejected: fine */
            }
            ASSERT_TRUE(img.bytes >= pt);
            ASSERT_TRUE(img.length <= sizeof pt);
            ASSERT_TRUE((size_t)(img.bytes - pt) <= sizeof pt - img.length);
        }
    }
}

/* ------------------------------------------------------------------ */
/* In-place payload decryption                                         */
/*                                                                     */
/* A memory-constrained consumer decrypts the payload OVER the          */
/* ciphertext rather than into a second full-size buffer. The library    */
/* supports this, and these tests pin down why it is safe:              */
/*                                                                     */
/*   - payload_hash is verified over the ciphertext BEFORE the decrypt  */
/*     callback runs, and the ciphertext is never read again after it    */
/*     returns;                                                        */
/*   - the `iv` and `kdf_input` arguments point into the MANIFEST BODY, */
/*     not the payload, so overwriting the payload cannot clobber the   */
/*     derivation inputs;                                              */
/*   - oca_check_payload is the last stage of oca_validate.             */
/*                                                                     */
/* If any of those ever stops holding, these tests fail.                */
/* ------------------------------------------------------------------ */

/* Ciphertext for a real 1-entry TOC plaintext (so the callback can write a
 * valid plaintext over it): the plaintext plus one full PKCS#7 block, since
 * TOC1_PT_SIZE is itself a whole number of AES blocks. */
#define INPLACE_CT_LEN (TOC1_PT_SIZE + OCA_AES_BLOCK_SIZE)

static void build_inplace_bundle(uint8_t *buf, const uint8_t payload_hash[TEST_DIGEST_SIZE])
{
    memset(buf, 0, OCA_CLASSIC_BODY_SIZE + INPLACE_CT_LEN);
    build_minimal_manifest(buf);
    /* The class g_authenticated records. */
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = OCA_SECURE_BOOT_CLASSIC_BIT;
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;  /* encrypted */
    buf[OCA_OFF_ENCRYPTION_TYPE] = OCA_ENCRYPTION_TYPE_AES_128_CBC;
    buf[OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT] = 0x01u;
    toc_put_u64(buf + OCA_OFF_PAYLOAD_HASHED_LENGTH, INPLACE_CT_LEN);
    toc_put_u64(buf + OCA_OFF_PAYLOAD_LENGTH, INPLACE_CT_LEN);
    memcpy(buf + OCA_OFF_PAYLOAD_HASH, payload_hash, TEST_DIGEST_SIZE);
    /* payload_hash_chain stays all-zero — what the stub hash recomputes. */
    memset(buf + OCA_CLASSIC_BODY_SIZE, 0xABu, INPLACE_CT_LEN);      /* ciphertext */
}

/* Decrypt callback that overwrites the ciphertext with the plaintext and hands
 * back the SAME address — the in-place contract. */
static oca_result_t decrypt_over_ciphertext(const oca_decrypt_input_t *in,
                                            const uint8_t **out_pt,
                                            size_t *out_pt_len)
{
    g_fx.decrypt_calls++;
    uint8_t *region = (uint8_t *)(uintptr_t)in->ciphertext;   /* caller's buffer is mutable */
    memset(region, 0, in->ciphertext_len);
    toc_set_header(region, 1u);
    toc_put_u64(region + OCA_TOC_OFF_PAYLOAD_LENGTH, TOC1_PT_SIZE);
    toc_set_entry(region, 0u, TOC1_IMG_OFF, TOC1_IMG_LEN);
    *out_pt = region;
    *out_pt_len = TOC1_PT_SIZE;
    return OCA_OK;
}

static void inplace_cb(oca_callbacks_t *cb,
                       const uint8_t *ciphertext)
{
    g_fx.ciphertext = ciphertext;
    g_fx.ciphertext_len = INPLACE_CT_LEN;
    g_fx.return_ct_digest = true;
    memset(g_fx.ct_digest, 0x5A, sizeof g_fx.ct_digest);
    memset(cb, 0, sizeof(*cb));
    cb->hash = payload_hash_stub;
    cb->decrypt_payload = decrypt_over_ciphertext;
}

TEST(test_decrypt_in_place_validates)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + INPLACE_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    build_inplace_bundle(buf, ph);

    oca_callbacks_t cb;
    inplace_cb(&cb, buf + OCA_CLASSIC_BODY_SIZE);

    g_fx.decrypt_calls = 0;
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), NULL), OCA_OK);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 1);

    /* The ciphertext really is gone — the plaintext was written over it, not
     * into a separate buffer. */
    ASSERT_TRUE(buf[OCA_CLASSIC_BODY_SIZE] != 0xABu);
    ASSERT_MEM_EQ(buf + OCA_CLASSIC_BODY_SIZE, "PTOC", 4);
}

TEST(test_decrypt_in_place_leaves_manifest_body_untouched)
{
    /* The property that makes in-place safe: iv / kdf_input / payload_hash all
     * live in the manifest body, which the payload overwrite must not reach. */
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + INPLACE_CT_LEN];
    uint8_t pristine[OCA_CLASSIC_BODY_SIZE];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    build_inplace_bundle(buf, ph);
    memcpy(pristine, buf, OCA_CLASSIC_BODY_SIZE);

    oca_callbacks_t cb;
    inplace_cb(&cb, buf + OCA_CLASSIC_BODY_SIZE);

    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), NULL), OCA_OK);
    ASSERT_MEM_EQ(buf, pristine, OCA_CLASSIC_BODY_SIZE);
}

TEST(test_toc_accessors_work_on_in_place_plaintext)
{
    /* The whole boot-ROM flow on one buffer: validate, then read the TOC out of
     * the buffer the ciphertext was decrypted into. */
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + INPLACE_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    build_inplace_bundle(buf, ph);

    oca_callbacks_t cb;
    inplace_cb(&cb, buf + OCA_CLASSIC_BODY_SIZE);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, authenticated_ctx(), NULL), OCA_OK);

    /* oca_payload_region still reports the stored region as encrypted; for
     * in-place the plaintext is at that very address, so only the length
     * differs. */
    const uint8_t *region = 0;
    size_t region_len = 0u;
    bool encrypted = false;
    ASSERT_EQ_INT(oca_payload_region(buf, sizeof buf, &region, &region_len,
                                     &encrypted), OCA_OK);
    ASSERT_TRUE(encrypted);
    ASSERT_TRUE(region == buf + OCA_CLASSIC_BODY_SIZE);

    oca_toc_info_t info;
    ASSERT_EQ_INT(oca_toc_info(region, region_len, &info), OCA_OK);
    ASSERT_EQ_INT(info.image_count, 1);

    oca_image_info_t img;
    ASSERT_EQ_INT(oca_toc_image_at(region, region_len, 0u, &img), OCA_OK);
    ASSERT_EQ_INT(img.offset, TOC1_IMG_OFF);
    ASSERT_EQ_INT(img.length, TOC1_IMG_LEN);
    ASSERT_TRUE(img.bytes == region + TOC1_IMG_OFF);
}

/* ------------------------------------------------------------------ */
/* image_count cap (OCA_TOC_MAX_IMAGES)                                */
/*                                                                     */
/* The format sets no upper bound on image_count, so the only structural */
/* limit is that the TOC fit the payload — which grows with the input,   */
/* while validate_toc_structure()'s overlap check is O(image_count^2).   */
/* An 8 MiB payload admits 30393 entries and 4.6e8 pair comparisons,     */
/* reachable before any signature check when secure boot is off.         */
/*                                                                     */
/* The cap lives in read_toc_span(), the one chokepoint every TOC reader */
/* shares, so these tests exercise it through the public accessors.      */
/* ------------------------------------------------------------------ */

/* The cap TOC buffer lives in the fixture — one entry past the cap, ~70 KB at
 * the default, which is why it is not on the stack. */

static void cap_toc_init(uint64_t image_count)
{
    memset(g_fx.cap_toc, 0, sizeof g_fx.cap_toc);
    toc_set_header(g_fx.cap_toc, image_count);
    toc_put_u64(g_fx.cap_toc + OCA_TOC_OFF_PAYLOAD_LENGTH, sizeof g_fx.cap_toc);
    /* Distinct 8-byte ranges after the TOC: non-zero, aligned, in bounds and
     * disjoint, so nothing but the cap can be the reason for a rejection. */
    const uint64_t first = OCA_TOC_HEADER_SIZE + image_count * OCA_TOC_ENTRY_SIZE;
    for (uint64_t i = 0u; i < image_count; ++i) {
        toc_set_entry(g_fx.cap_toc, i, first + i * 8u, 8u);
    }
}

TEST(test_toc_rejects_image_count_above_the_cap)
{
    cap_toc_init((uint64_t)OCA_TOC_MAX_IMAGES + 1u);

    oca_toc_info_t info;
    ASSERT_EQ_INT(oca_toc_info(g_fx.cap_toc, sizeof g_fx.cap_toc, &info),
                  OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES);

    /* The accessors share the chokepoint, so they are covered by the same cap. */
    oca_image_info_t img;
    ASSERT_EQ_INT(oca_toc_image_at(g_fx.cap_toc, sizeof g_fx.cap_toc, 0u, &img),
                  OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES);
}

TEST(test_toc_accepts_image_count_exactly_at_the_cap)
{
    /* Boundary: the cap is inclusive. A build that rejected its own stated limit
     * would be off by one. */
    cap_toc_init(OCA_TOC_MAX_IMAGES);

    oca_toc_info_t info;
    ASSERT_EQ_INT(oca_toc_info(g_fx.cap_toc, sizeof g_fx.cap_toc, &info), OCA_OK);
    ASSERT_EQ_INT(info.image_count, (long)OCA_TOC_MAX_IMAGES);

    oca_image_info_t img;
    ASSERT_EQ_INT(oca_toc_image_at(g_fx.cap_toc, sizeof g_fx.cap_toc, 0u, &img), OCA_OK);
    ASSERT_EQ_INT(oca_toc_image_at(g_fx.cap_toc, sizeof g_fx.cap_toc,
                                   OCA_TOC_MAX_IMAGES - 1u, &img), OCA_OK);
}

TEST(test_cap_rejection_is_distinct_from_malformed_toc)
{
    /* Too-many-images and malformed-TOC must not collapse into one code: the
     * first says "this consumer will not process a manifest this large", the
     * second says "these bytes are not a valid TOC". */
    oca_toc_info_t info;

    cap_toc_init((uint64_t)OCA_TOC_MAX_IMAGES + 1u);
    ASSERT_EQ_INT(oca_toc_info(g_fx.cap_toc, sizeof g_fx.cap_toc, &info),
                  OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES);

    cap_toc_init(0u);                       /* image_count == 0: malformed */
    ASSERT_EQ_INT(oca_toc_info(g_fx.cap_toc, sizeof g_fx.cap_toc, &info),
                  OCA_FAIL_PAYLOAD_TOC);

    /* A count that clears the cap but overruns the buffer is still malformed,
     * not a cap violation — the structural bound is checked first. */
    cap_toc_init(4u);
    ASSERT_EQ_INT(oca_toc_info(g_fx.cap_toc, OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE,
                               &info),
                  OCA_FAIL_PAYLOAD_TOC);
}

TEST(test_result_string_covers_the_cap_code)
{
    ASSERT_EQ_INT(strcmp(oca_result_str(OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES),
                         "PAYLOAD_TOO_MANY_IMAGES"), 0);
}

/* ------------------------------------------------------------------ */
/* oca_peek_manifest                                                  */
/* ------------------------------------------------------------------ */

TEST(test_peek_reports_classic_from_a_minimal_head)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_manifest_peek_t pk;
    build_minimal_manifest(buf);
    memcpy(buf + OCA_OFF_MANIFEST_IDENTIFIER, "BASIC\0\0\0", 8);

    /* Exactly the advertised minimum, not the whole body. */
    ASSERT_EQ_INT(oca_peek_manifest(buf, OCA_MANIFEST_PEEK_MIN, &pk), OCA_OK);
    ASSERT_EQ_INT(pk.body_size, OCA_CLASSIC_BODY_SIZE);
    ASSERT_EQ_INT(pk.declared_length, OCA_CLASSIC_BODY_SIZE);
    ASSERT_EQ_INT(pk.version_major, OCA_LIB_MANIFEST_MAJOR);
    ASSERT_EQ_INT(strcmp(pk.identifier, "BASIC"), 0);
    ASSERT_EQ_INT(strcmp(pk.variant_name, "OCA-Classic"), 0);
}

TEST(test_peek_reports_pqc_body_size)
{
    uint8_t buf[OCA_MANIFEST_PEEK_MIN];
    oca_manifest_peek_t pk;
    memset(buf, 0, sizeof buf);
    memcpy(buf, "OCAP", 4);
    ASSERT_EQ_INT(oca_peek_manifest(buf, sizeof buf, &pk), OCA_OK);
    ASSERT_EQ_INT(pk.body_size, OCA_PQC_BODY_SIZE);
    ASSERT_EQ_INT(strcmp(pk.variant_name, "OCA-PQC"), 0);
}

/* A variant the build configuration turns off is refused by its magic, ahead
 * of anything else about the manifest, and one it keeps is not. */
TEST(test_a_variant_the_build_leaves_off_is_unsupported)
{
    uint8_t head[OCA_MANIFEST_PEEK_MIN];
    oca_manifest_peek_t pk;
    memset(head, 0, sizeof head);
    memcpy(head, OCA_CLASSIC_MAGIC, OCA_MAGIC_LEN);
    ASSERT_EQ_INT(oca_peek_manifest(head, sizeof head, &pk),
                  CFG_CLASSIC ? OCA_OK : OCA_FAIL_UNSUPPORTED_VARIANT);
    memcpy(head, OCA_PQC_MAGIC, OCA_MAGIC_LEN);
    ASSERT_EQ_INT(oca_peek_manifest(head, sizeof head, &pk),
                  CFG_PQC ? OCA_OK : OCA_FAIL_UNSUPPORTED_VARIANT);

    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    g_fx.hash_body = buf;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.hash = stub_hash_pass;
    cb.is_secure_boot_active = sb_inactive_cb;
    ASSERT_EQ_INT(oca_validate(buf, sizeof buf, &cb, NULL, NULL),
                  CFG_CLASSIC ? OCA_OK : OCA_FAIL_UNSUPPORTED_VARIANT);
}

TEST(test_peek_body_size_comes_from_the_magic_not_declared_length)
{
    /* The property that keeps a staged read safe: declared_length is
     * attacker-controlled at peek time, so it must not size the buffer. */
    uint8_t buf[OCA_MANIFEST_PEEK_MIN];
    oca_manifest_peek_t pk;
    memset(buf, 0, sizeof buf);
    memcpy(buf, "OCAC", 4);
    toc_put_u32(buf + OCA_OFF_MANIFEST_LENGTH, 0xFFFFFFFFu);

    ASSERT_EQ_INT(oca_peek_manifest(buf, sizeof buf, &pk), OCA_OK);
    ASSERT_EQ_INT(pk.body_size, OCA_CLASSIC_BODY_SIZE);   /* NOT 0xFFFFFFFF */
    ASSERT_EQ_INT(pk.declared_length, 0xFFFFFFFF);        /* reported as-is */

    /* And the post-copy check is what rejects it. */
    uint8_t body[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(body);
    toc_put_u32(body + OCA_OFF_MANIFEST_LENGTH, 0xFFFFFFFFu);
    ASSERT_EQ_INT(oca_check_manifest_length(body), OCA_FAIL_MANIFEST_LENGTH);
}

TEST(test_peek_rejects_a_short_head)
{
    uint8_t buf[OCA_MANIFEST_PEEK_MIN];
    oca_manifest_peek_t pk;
    memset(buf, 0, sizeof buf);
    memcpy(buf, "OCAC", 4);
    for (size_t n = 0u; n < OCA_MANIFEST_PEEK_MIN; ++n) {
        ASSERT_EQ_INT(oca_peek_manifest(buf, n, &pk), OCA_FAIL_TRUNCATED);
    }
    ASSERT_EQ_INT(oca_peek_manifest(buf, OCA_MANIFEST_PEEK_MIN, &pk), OCA_OK);
}

TEST(test_peek_rejects_bad_magic_and_null_args)
{
    uint8_t buf[OCA_MANIFEST_PEEK_MIN];
    oca_manifest_peek_t pk;
    memset(buf, 0, sizeof buf);
    memcpy(buf, "XCAC", 4);
    ASSERT_EQ_INT(oca_peek_manifest(buf, sizeof buf, &pk), OCA_FAIL_MAGIC);

    memcpy(buf, "OCAC", 4);
    ASSERT_EQ_INT(oca_peek_manifest(0, sizeof buf, &pk), OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_peek_manifest(buf, sizeof buf, 0), OCA_FAIL_INVALID_ARG);
}

TEST(test_peek_sanitizes_the_identifier)
{
    uint8_t buf[OCA_MANIFEST_PEEK_MIN];
    oca_manifest_peek_t pk;
    memset(buf, 0, sizeof buf);
    memcpy(buf, "OCAC", 4);

    /* Control bytes and high bytes become '?'; trailing NULs/spaces vanish. */
    static const uint8_t raw[8] = { 'A', 0x07u, 'B', 0xFFu, 'C', ' ', 0x00u, 0x00u };
    memcpy(buf + OCA_OFF_MANIFEST_IDENTIFIER, raw, 8);
    ASSERT_EQ_INT(oca_peek_manifest(buf, sizeof buf, &pk), OCA_OK);
    ASSERT_EQ_INT(strcmp(pk.identifier, "A?B?C"), 0);

    /* All padding -> empty string, still NUL-terminated. */
    memset(buf + OCA_OFF_MANIFEST_IDENTIFIER, 0x20u, 8);
    ASSERT_EQ_INT(oca_peek_manifest(buf, sizeof buf, &pk), OCA_OK);
    ASSERT_EQ_INT(strcmp(pk.identifier, ""), 0);

    /* A full-width identifier is not truncated and is terminated. */
    memcpy(buf + OCA_OFF_MANIFEST_IDENTIFIER, "ABCDEFGH", 8);
    ASSERT_EQ_INT(oca_peek_manifest(buf, sizeof buf, &pk), OCA_OK);
    ASSERT_EQ_INT(strcmp(pk.identifier, "ABCDEFGH"), 0);
    ASSERT_EQ_INT(pk.identifier[OCA_MANIFEST_IDENTIFIER_LEN], '\0');
}

/* ------------------------------------------------------------------ */
/* manifest_length self-description                                    */
/*                                                                     */
/* A staged consumer sizes its manifest copy from metadata read out of  */
/* storage before anything is authenticated. This check is where the    */
/* copied, authenticated manifest is required to agree about its own    */
/* size — so a mislabelled or truncated image is caught on that axis.   */
/* The field is inside the signed region, so once the signature         */
/* verifies this is an authenticated statement, not a hint.             */
/* ------------------------------------------------------------------ */

TEST(test_manifest_length_agrees_for_a_well_formed_body)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    ASSERT_EQ_INT(oca_check_manifest_length(buf), OCA_OK);
}

TEST(test_manifest_length_rejects_a_classic_body_claiming_pqc_size)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    /* OCAC magic, but the body claims 36864. */
    toc_put_u32(buf + OCA_OFF_MANIFEST_LENGTH, OCA_PQC_BODY_SIZE);
    ASSERT_EQ_INT(oca_check_manifest_length(buf), OCA_FAIL_MANIFEST_LENGTH);
}

TEST(test_manifest_length_rejects_near_miss_values)
{
    /* Off-by-one in either direction, and zero. A truncated image that still
     * carries a plausible-looking length must not slip through. */
    static const uint32_t bad[] = {
        0u, 1u, OCA_CLASSIC_BODY_SIZE - 1u, OCA_CLASSIC_BODY_SIZE + 1u,
        OCA_CLASSIC_BODY_SIZE / 2u, 0xFFFFFFFFu,
    };
    for (unsigned i = 0u; i < sizeof bad / sizeof bad[0]; ++i) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_minimal_manifest(buf);
        toc_put_u32(buf + OCA_OFF_MANIFEST_LENGTH, bad[i]);
        ASSERT_EQ_INT(oca_check_manifest_length(buf), OCA_FAIL_MANIFEST_LENGTH);
    }
}

TEST(test_manifest_length_propagates_magic_failure)
{
    /* No recognizable variant means no body size to compare against — report
     * why, rather than a length mismatch that would misdescribe it. */
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[0] = 'X';
    ASSERT_EQ_INT(oca_check_manifest_length(buf), OCA_FAIL_MAGIC);
}

TEST(test_validate_manifest_runs_the_length_check)
{
    /* Composed into the canonical order, not merely available. */
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;

    build_minimal_manifest(buf);
    build_full_cb(&cb, buf);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, NULL), OCA_OK);

    toc_put_u32(buf + OCA_OFF_MANIFEST_LENGTH, OCA_CLASSIC_BODY_SIZE + 8u);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, NULL),
                  OCA_FAIL_MANIFEST_LENGTH);
}

TEST(test_both_entry_points_agree_on_a_manifest_level_failure)
{
    /* oca_validate() is oca_validate_manifest() plus the payload stage, so a
     * manifest-level verdict must surface identically through both. Inlining
     * the check list into oca_validate() would let a new check reach the
     * whole-bundle path and silently skip the staged one. */
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;

    build_minimal_manifest(buf);
    build_full_cb(&cb, buf);
    toc_put_u32(buf + OCA_OFF_MANIFEST_LENGTH, OCA_CLASSIC_BODY_SIZE + 8u);

    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, NULL),
                  OCA_FAIL_MANIFEST_LENGTH);
    ASSERT_EQ_INT(oca_validate(buf, sizeof buf, &cb, NULL, NULL),
                  OCA_FAIL_MANIFEST_LENGTH);
}

TEST(test_result_string_covers_the_manifest_length_code)
{
    ASSERT_EQ_INT(strcmp(oca_result_str(OCA_FAIL_MANIFEST_LENGTH),
                         "MANIFEST_LENGTH"), 0);
}

/* ------------------------------------------------------------------ */
/* Resolving payload_offset in storage                                 */
/*                                                                     */
/* payload_offset is a SIGNED i64 in the manifest's UNSIGNED tail, so   */
/* it is attacker-controlled. Following it is safe only once bounded.   */
/* boot-manifest v3 makes the resolution and range validation a         */
/* Consumer `shall`; these tests are that requirement, case by case.    */
/* ------------------------------------------------------------------ */

#define LOC_MANIFEST_ADDR  0x00100000        /* 1 MiB into the device */
#define LOC_REGION_BASE    0x00000000
#define LOC_REGION_LIMIT   0x01000000        /* 16 MiB device */
#define LOC_PAYLOAD_LEN    4096u

static void loc_bounds_init(oca_storage_bounds_t *b)
{
    b->manifest_addr = LOC_MANIFEST_ADDR;
    b->region_base   = LOC_REGION_BASE;
    b->region_limit  = LOC_REGION_LIMIT;
}

/* A cleartext manifest declaring a LOC_PAYLOAD_LEN payload at `offset`. */
static void loc_body_init(uint8_t *buf, int64_t offset)
{
    memset(buf, 0, OCA_CLASSIC_BODY_SIZE);
    build_minimal_manifest(buf);
    toc_put_u64(buf + OCA_OFF_PAYLOAD_LENGTH, LOC_PAYLOAD_LEN);
    toc_put_u64(buf + OCA_CLASSIC_OFF_PAYLOAD_OFFSET, (uint64_t)offset);
}

static oca_result_t loc_run(int64_t offset, int64_t *out_addr, size_t *out_span)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_storage_bounds_t bounds;
    loc_body_init(buf, offset);
    loc_bounds_init(&bounds);
    int64_t addr = 0; size_t span = 0u;
    oca_result_t r = oca_locate_payload(buf, &bounds, &addr, &span);
    if (out_addr) *out_addr = addr;
    if (out_span) *out_span = span;
    return r;
}

TEST(test_locate_payload_accepts_the_ordinary_case)
{
    /* payload_offset == body_size: what every single-bundle manifest carries,
     * and what oca_check_payload has always assumed. */
    int64_t addr = 0; size_t span = 0u;
    ASSERT_EQ_INT(loc_run(OCA_CLASSIC_BODY_SIZE, &addr, &span), OCA_OK);
    ASSERT_EQ_INT(addr, LOC_MANIFEST_ADDR + OCA_CLASSIC_BODY_SIZE);
    ASSERT_EQ_INT(span, LOC_PAYLOAD_LEN);
}

TEST(test_locate_payload_accepts_a_gap_after_the_manifest)
{
    /* The oca-combined case that fails today: payload well past the body. */
    int64_t addr = 0;
    ASSERT_EQ_INT(loc_run(0x8000, &addr, 0), OCA_OK);
    ASSERT_EQ_INT(addr, LOC_MANIFEST_ADDR + 0x8000);
}

TEST(test_locate_payload_accepts_payload_before_the_manifest)
{
    /* Negative offset is legal: the spec says so explicitly. Placed far enough
     * back that it clears the manifest region. */
    int64_t addr = 0;
    ASSERT_EQ_INT(loc_run(-0x8000, &addr, 0), OCA_OK);
    ASSERT_EQ_INT(addr, LOC_MANIFEST_ADDR - 0x8000);
}

TEST(test_locate_payload_rejects_underflow_below_the_region)
{
    /* "-10000000 from the start of the manifest" — resolves below region_base. */
    ASSERT_EQ_INT(loc_run(-10000000, 0, 0), OCA_FAIL_PAYLOAD_LOCATION);
    /* And an offset so negative it would underflow the arithmetic itself. */
    ASSERT_EQ_INT(loc_run(INT64_MIN, 0, 0), OCA_FAIL_PAYLOAD_LOCATION);
    ASSERT_EQ_INT(loc_run(INT64_MIN + 1, 0, 0), OCA_FAIL_PAYLOAD_LOCATION);
}

TEST(test_locate_payload_rejects_running_past_the_region)
{
    /* Starts inside, ends outside: the payload's LENGTH is what runs over. */
    int64_t just_over = LOC_REGION_LIMIT - LOC_MANIFEST_ADDR - (int64_t)LOC_PAYLOAD_LEN + 8;
    ASSERT_EQ_INT(loc_run(just_over, 0, 0), OCA_FAIL_PAYLOAD_LOCATION);
    /* Wholly past the end. */
    ASSERT_EQ_INT(loc_run(LOC_REGION_LIMIT, 0, 0), OCA_FAIL_PAYLOAD_LOCATION);
    /* And an offset large enough to overflow addr + span. */
    ASSERT_EQ_INT(loc_run(INT64_MAX, 0, 0), OCA_FAIL_PAYLOAD_LOCATION);
    ASSERT_EQ_INT(loc_run(INT64_MAX - 16, 0, 0), OCA_FAIL_PAYLOAD_LOCATION);
}

TEST(test_locate_payload_rejects_the_exact_region_boundary_overrun)
{
    /* Ending exactly AT region_limit is legal; one byte past is not. */
    int64_t flush = LOC_REGION_LIMIT - LOC_MANIFEST_ADDR - (int64_t)LOC_PAYLOAD_LEN;
    ASSERT_EQ_INT(loc_run(flush, 0, 0), OCA_OK);
    ASSERT_EQ_INT(loc_run(flush + 8, 0, 0), OCA_FAIL_PAYLOAD_LOCATION);
}

TEST(test_locate_payload_rejects_collision_with_the_manifest)
{
    /* Offset 0 puts the payload on top of the manifest body. */
    ASSERT_EQ_INT(loc_run(0, 0, 0), OCA_FAIL_PAYLOAD_LOCATION);
    /* Inside the body. */
    ASSERT_EQ_INT(loc_run(8, 0, 0), OCA_FAIL_PAYLOAD_LOCATION);
    /* One byte short of clearing the body — the classic off-by-one. */
    ASSERT_EQ_INT(loc_run(OCA_CLASSIC_BODY_SIZE - 8, 0, 0),
                  OCA_FAIL_PAYLOAD_LOCATION);
}

TEST(test_locate_payload_rejects_payload_before_manifest_that_overruns_it)
{
    /* THE case a bounds-only check misses: the payload starts legally before
     * the manifest, inside the region, but its length runs forward into it. */
    int64_t offset = -(int64_t)(LOC_PAYLOAD_LEN / 2);   /* ends mid-manifest */
    ASSERT_EQ_INT(loc_run(offset, 0, 0), OCA_FAIL_PAYLOAD_LOCATION);
    /* Ending exactly where the manifest starts is fine — half-open ranges. */
    ASSERT_EQ_INT(loc_run(-(int64_t)LOC_PAYLOAD_LEN, 0, 0), OCA_OK);
    /* One byte of overlap is not. */
    ASSERT_EQ_INT(loc_run(-(int64_t)LOC_PAYLOAD_LEN + 8, 0, 0),
                  OCA_FAIL_PAYLOAD_LOCATION);
}

TEST(test_locate_payload_rejects_collision_with_appended_entries)
{
    /* With a verifier key entry appended, the manifest's footprint grows by
     * 2048 B, so a payload that clears the bare body no longer clears the
     * manifest. This is the bound that keeps working when the entries land. */
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_storage_bounds_t bounds;
    int64_t addr = 0; size_t span = 0u;

    loc_body_init(buf, OCA_CLASSIC_BODY_SIZE);
    loc_bounds_init(&bounds);
    ASSERT_EQ_INT(oca_locate_payload(buf, &bounds, &addr, &span), OCA_OK);

    buf[OCA_OFF_VERIFIER_KEY_CONTROL] |= OCA_VERIFIER_KEY_CONTROL_USE_BIT;
    ASSERT_EQ_INT(oca_locate_payload(buf, &bounds, &addr, &span),
                  OCA_FAIL_PAYLOAD_LOCATION);

    /* Past the verifier entry, it is legal again. */
    toc_put_u64(buf + OCA_CLASSIC_OFF_PAYLOAD_OFFSET,
                OCA_CLASSIC_BODY_SIZE + OCA_CLASSIC_VERIFIER_ENTRY_SIZE);
    ASSERT_EQ_INT(oca_locate_payload(buf, &bounds, &addr, &span), OCA_OK);
}

static size_t region_len_of(const uint8_t *body)
{
    size_t len = 0u;
    ASSERT_EQ_INT(oca_manifest_region_len(body, &len), OCA_OK);
    return len;
}

TEST(test_manifest_region_len_counts_appended_entries)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    loc_body_init(buf, OCA_CLASSIC_BODY_SIZE);

    /* Deferred features off: the region is just the body. */
    ASSERT_EQ_INT(region_len_of(buf), OCA_CLASSIC_BODY_SIZE);

    buf[OCA_OFF_VERIFIER_KEY_CONTROL] |= OCA_VERIFIER_KEY_CONTROL_USE_BIT;
    ASSERT_EQ_INT(region_len_of(buf),
                  OCA_CLASSIC_BODY_SIZE + OCA_CLASSIC_VERIFIER_ENTRY_SIZE);

    /* Three co-signers enabled -> three appended entries. */
    buf[OCA_OFF_CO_SIGNER_CONTROL] = 0x07u;
    ASSERT_EQ_INT(region_len_of(buf),
                  OCA_CLASSIC_BODY_SIZE + OCA_CLASSIC_VERIFIER_ENTRY_SIZE
                  + 3u * OCA_CLASSIC_CO_SIGNER_ENTRY_SIZE);

    /* All eight, the worst case. */
    buf[OCA_OFF_CO_SIGNER_CONTROL] = 0xFFu;
    ASSERT_EQ_INT(region_len_of(buf),
                  OCA_CLASSIC_BODY_SIZE + OCA_CLASSIC_VERIFIER_ENTRY_SIZE
                  + 8u * OCA_CLASSIC_CO_SIGNER_ENTRY_SIZE);
}

TEST(test_manifest_region_len_reports_why_it_failed)
{
    /* The reason the signature returns oca_result_t: a caller can tell a NULL
     * argument from a bad magic from an unsupported variant, instead of getting
     * an ambiguous 0. */
    size_t len = 12345u;
    ASSERT_EQ_INT(oca_manifest_region_len(0, &len), OCA_FAIL_INVALID_ARG);

    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    loc_body_init(buf, OCA_CLASSIC_BODY_SIZE);
    ASSERT_EQ_INT(oca_manifest_region_len(buf, 0), OCA_FAIL_INVALID_ARG);

    buf[0] = 'X';                       /* magic matches no known variant */
    ASSERT_EQ_INT(oca_manifest_region_len(buf, &len), OCA_FAIL_MAGIC);
}

TEST(test_locate_payload_rejects_bad_arguments)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_storage_bounds_t bounds;
    int64_t addr = 0; size_t span = 0u;
    loc_body_init(buf, OCA_CLASSIC_BODY_SIZE);
    loc_bounds_init(&bounds);

    ASSERT_EQ_INT(oca_locate_payload(0, &bounds, &addr, &span), OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_locate_payload(buf, 0, &addr, &span), OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_locate_payload(buf, &bounds, 0, &span), OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_locate_payload(buf, &bounds, &addr, 0), OCA_FAIL_INVALID_ARG);

    /* An inverted or empty region is the caller's mistake, not the manifest's. */
    oca_storage_bounds_t bad = bounds;
    bad.region_limit = bad.region_base;
    ASSERT_EQ_INT(oca_locate_payload(buf, &bad, &addr, &span), OCA_FAIL_INVALID_ARG);
    bad = bounds; bad.region_limit = bounds.region_base - 1;
    ASSERT_EQ_INT(oca_locate_payload(buf, &bad, &addr, &span), OCA_FAIL_INVALID_ARG);
    /* Manifest outside its own region. */
    bad = bounds; bad.manifest_addr = bounds.region_limit;
    ASSERT_EQ_INT(oca_locate_payload(buf, &bad, &addr, &span), OCA_FAIL_INVALID_ARG);
}

TEST(test_locate_payload_no_payload_declared_is_ok)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_storage_bounds_t bounds;
    int64_t addr = 1; size_t span = 1u;
    memset(buf, 0, sizeof buf);
    build_minimal_manifest(buf);            /* payload_length stays 0 */
    loc_bounds_init(&bounds);
    ASSERT_EQ_INT(oca_locate_payload(buf, &bounds, &addr, &span), OCA_OK);
    ASSERT_EQ_INT(span, 0);
}

TEST(test_locate_payload_spans_the_ciphertext_when_encrypted)
{
    /* Encrypted payloads are sized by payload_hashed_length, not payload_length. */
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_storage_bounds_t bounds;
    int64_t addr = 0; size_t span = 0u;
    loc_body_init(buf, OCA_CLASSIC_BODY_SIZE);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;
    toc_put_u64(buf + OCA_OFF_PAYLOAD_HASHED_LENGTH, 8192u);
    loc_bounds_init(&bounds);
    ASSERT_EQ_INT(oca_locate_payload(buf, &bounds, &addr, &span), OCA_OK);
    ASSERT_EQ_INT(span, 8192);
}

TEST(test_check_payload_at_accepts_a_noncontiguous_payload)
{
    /* The whole point: body and payload in separate buffers. Mirrors the
     * cleartext happy path, but with the payload nowhere near the body. */
    uint8_t body[OCA_CLASSIC_BODY_SIZE];
    uint8_t payload[CLEAR_PAYLOAD_LEN];
    uint8_t bundle[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];

    /* Build the contiguous bundle the old API needs, then split it. */
    build_cleartext_bundle(bundle);
    memcpy(body, bundle, OCA_CLASSIC_BODY_SIZE);
    memcpy(payload, bundle + OCA_CLASSIC_BODY_SIZE, CLEAR_PAYLOAD_LEN);

    oca_callbacks_t cb;
    cleartext_cb(&cb);

    /* Contiguous form still passes, and the split form agrees. */
    ASSERT_EQ_INT(oca_check_payload(bundle, sizeof bundle, &cb, nonsecure_ctx(), NULL), OCA_OK);
    ASSERT_EQ_INT(oca_check_payload_at(body, payload, sizeof payload, &cb, nonsecure_ctx(), NULL), OCA_OK);

    /* A defect in the detached payload is still caught. Corrupt the TOC's own
     * payload_length rather than image bytes: this harness's hash stub digests
     * everything to all-zero, so CONTENT tampering is invisible here by design.
     * Content tampering is covered end-to-end by the CLI integration tests,
     * which use a real SHA-256. */
    toc_put_u64(payload + OCA_TOC_OFF_PAYLOAD_LENGTH, CLEAR_PAYLOAD_LEN + 8u);
    ASSERT_EQ_INT(oca_check_payload_at(body, payload, sizeof payload, &cb, nonsecure_ctx(), NULL),
                  OCA_FAIL_PAYLOAD_TOC);
}

TEST(test_check_payload_at_rejects_bad_arguments)
{
    uint8_t bundle[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    build_cleartext_bundle(bundle);
    cleartext_cb(&cb);

    ASSERT_EQ_INT(oca_check_payload_at(0, bundle + OCA_CLASSIC_BODY_SIZE,
                                       CLEAR_PAYLOAD_LEN, &cb, nonsecure_ctx(), NULL),
                  OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_check_payload_at(bundle, 0, CLEAR_PAYLOAD_LEN, &cb, nonsecure_ctx(), NULL),
                  OCA_FAIL_INVALID_ARG);
    /* Short payload buffer -> TRUNCATED, not a read past the end. */
    ASSERT_EQ_INT(oca_check_payload_at(bundle, bundle + OCA_CLASSIC_BODY_SIZE,
                                       CLEAR_PAYLOAD_LEN - 8u, &cb, nonsecure_ctx(), NULL),
                  OCA_FAIL_TRUNCATED);
}

TEST(test_check_payload_refuses_to_guess_when_offset_disagrees)
{
    /* oca_check_payload assumes the payload follows the body. When the manifest
     * says otherwise, it must refuse rather than hash whatever is there and
     * report PAYLOAD_HASH — the misdiagnosis this whole change exists to kill. */
    uint8_t bundle[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;

    build_cleartext_bundle(bundle);
    cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_check_payload(bundle, sizeof bundle, &cb, nonsecure_ctx(), NULL), OCA_OK);

    /* Payload declared elsewhere -> refuse, with the accurate code. */
    toc_put_u64(bundle + OCA_CLASSIC_OFF_PAYLOAD_OFFSET, 0x8000u);
    ASSERT_EQ_INT(oca_check_payload(bundle, sizeof bundle, &cb, nonsecure_ctx(), NULL),
                  OCA_FAIL_PAYLOAD_LOCATION);

    /* ...but oca_check_payload_at still works, because the caller is telling it
     * where the payload actually is. */
    ASSERT_EQ_INT(oca_check_payload_at(bundle, bundle + OCA_CLASSIC_BODY_SIZE,
                                       CLEAR_PAYLOAD_LEN, &cb, nonsecure_ctx(), NULL), OCA_OK);
}

TEST(test_check_payload_ignores_offset_when_no_payload_declared)
{
    /* With no payload, where it would have been is moot. */
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    memset(buf, 0, sizeof buf);
    build_minimal_manifest(buf);                 /* payload_length == 0 */
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_inactive_cb;
    toc_put_u64(buf + OCA_CLASSIC_OFF_PAYLOAD_OFFSET, 0x8000u);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL), OCA_OK);
}

TEST(test_result_string_covers_the_location_code)
{
    ASSERT_EQ_INT(strcmp(oca_result_str(OCA_FAIL_PAYLOAD_LOCATION),
                         "PAYLOAD_LOCATION"), 0);
}

/* ------------------------------------------------------------------ */
/* Secure-boot device-state: ROOT-key revocation + anti-rollback +    */
/* device-state commit                                                */
/* ------------------------------------------------------------------ */

/* Device-state readers and writers over the fixture's fuse/OTP stand-in. */

/* The fixture's bitmap for one algorithm family. */
static uint8_t *dev_revoke_state(oca_key_algorithm_t algo)
{
    return (algo == OCA_KEY_ALGO_PQC) ? g_fx.revoke_pqc : g_fx.revoke;
}

static oca_result_t dev_get_revoke(oca_key_algorithm_t algo, uint8_t out[16])
{
    g_fx.revoke_calls++;
    if (algo == OCA_KEY_ALGO_PQC) {
        g_fx.revoke_pqc_calls++;
        if (g_fx.fail_get_revoke_pqc) return OCA_FAIL_CALLBACK_UNAVAILABLE;
    } else if (g_fx.fail_get_revoke_classic) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    memcpy(out, dev_revoke_state(algo), 16);
    return OCA_OK;
}

static oca_result_t dev_get_secver(uint8_t out[16])
{
    memcpy(out, g_fx.secver, 16);
    return OCA_OK;
}

static oca_result_t dev_set_revoke(oca_key_algorithm_t algo, const uint8_t in[16])
{
    g_fx.set_calls++;
    if (algo == OCA_KEY_ALGO_PQC) {
        g_fx.set_revoke_pqc_calls++;
    } else {
        g_fx.set_revoke_classic_calls++;
    }
    if (g_fx.fail_set) return OCA_FAIL_SECURITY_STATE_UPDATE;
    if (g_fx.fail_set_revoke_pqc && algo == OCA_KEY_ALGO_PQC) {
        return OCA_FAIL_SECURITY_STATE_UPDATE;
    }
    memcpy(dev_revoke_state(algo), in, 16);
    return OCA_OK;
}

static oca_result_t dev_set_secver(const uint8_t in[16])
{
    g_fx.set_calls++;
    if (g_fx.fail_set) return OCA_FAIL_SECURITY_STATE_UPDATE;
    memcpy(g_fx.secver, in, 16);
    return OCA_OK;
}

static oca_result_t dev_get_cohort(uint8_t out[8])
{
    memcpy(out, g_fx.cohort, 8);
    return OCA_OK;
}

static oca_result_t dev_set_cohort(const uint8_t in[8])
{
    g_fx.set_calls++;
    if (g_fx.fail_set) return OCA_FAIL_SECURITY_STATE_UPDATE;
    memcpy(g_fx.cohort, in, 8);
    return OCA_OK;
}

static oca_result_t dev_get_class_revoke(uint8_t out[8])
{
    memcpy(out, g_fx.class_revoke, 8);
    return OCA_OK;
}

static oca_result_t dev_set_class_revoke(const uint8_t in[8])
{
    g_fx.set_calls++;
    if (g_fx.fail_set) return OCA_FAIL_SECURITY_STATE_UPDATE;
    memcpy(g_fx.class_revoke, in, 8);
    return OCA_OK;
}

/* Sets the fields that make a manifest enforce secure boot with the classical
 * class and one selected ROOT key (group 1, slot 0).
 *
 * The algorithm, encodings, and both `*_size_classic` fields are populated to a
 * self-consistent RSA-3072 raw combination. They have to be: a secure manifest
 * whose size fields do not describe what its declared algorithm and encoding can
 * produce is rejected before the signature callback is ever reached. */
static void enforce_classic_secure_boot(uint8_t buf[OCA_CLASSIC_BODY_SIZE])
{
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x03u;   /* secure boot enabled, classic class */
    buf[OCA_OFF_PUBLIC_KEY_SELECT] = 0x01u;     /* authorize key slot 0 */
    buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256;
    buf[OCA_OFF_SIGNATURE_ENCODING] = OCA_ENCODING_RAW;
    buf[OCA_OFF_PUBLIC_KEY_ENCODING] = OCA_ENCODING_RAW;
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 384u);   /* raw RSA-3072 signature */
    toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 388u);  /* BE modulus || BE exponent */
}

static void build_secure_manifest(uint8_t buf[OCA_CLASSIC_BODY_SIZE])
{
    build_minimal_manifest(buf);
    enforce_classic_secure_boot(buf);
}

static void set_revoke_bit(uint8_t buf[OCA_CLASSIC_BODY_SIZE], unsigned n)
{
    buf[OCA_OFF_PUBLIC_KEY_CLASSIC_REVOKE + (n / 8)] |= (uint8_t)(1u << (n % 8));
}

static oca_result_t counting_signature_cb(const oca_crypto_blob_t *sig,
                                          const oca_crypto_blob_t *pk,
                                          const oca_signed_message_t *message)
{
    (void)sig; (void)pk; (void)message;
    g_fx.sig_calls++;
    return OCA_OK;
}

static oca_result_t failing_signature_cb(const oca_crypto_blob_t *sig,
                                         const oca_crypto_blob_t *pk,
                                         const oca_signed_message_t *message)
{
    (void)sig; (void)pk; (void)message;
    g_fx.sig_calls++;
    return OCA_FAIL_SIGNATURE;
}

/* Captures which signature blob and message each verify call was handed, and
 * optionally fails exactly one algorithm family — the hybrid AND tests need to
 * fail each class in turn while the other verifies. Outside the fixture; tests
 * that assert on these reset them by hand. */
static const uint8_t *g_verify_sig_bytes[2];
static oca_key_algorithm_t g_verify_algo[2];
static size_t g_verify_region_len[2];
static oca_crypto_blob_t g_verify_pk_blob[2];
static oca_crypto_blob_t g_verify_sig_blob[2];
static oca_signed_message_t g_verify_message[2];
static uint8_t g_verify_digest[2][OCA_HASH_MAX_DIGEST_SIZE];
static bool g_verify_fail_enabled;
static oca_key_algorithm_t g_verify_fail_algo;
static oca_result_t verify_capture_cb(const oca_crypto_blob_t *sig,
                                      const oca_crypto_blob_t *pk,
                                      const oca_signed_message_t *message)
{
    if (g_fx.sig_calls >= 0 && g_fx.sig_calls < 2) {
        g_verify_sig_bytes[g_fx.sig_calls]  = sig->bytes;
        g_verify_algo[g_fx.sig_calls]       = sig->key_algorithm;
        g_verify_region_len[g_fx.sig_calls] = message->region_len;
        g_verify_pk_blob[g_fx.sig_calls]    = *pk;
        g_verify_sig_blob[g_fx.sig_calls]   = *sig;
        g_verify_message[g_fx.sig_calls]    = *message;
        /* The digest may live in a context that is gone when the test looks. */
        memset(g_verify_digest[g_fx.sig_calls], 0, OCA_HASH_MAX_DIGEST_SIZE);
        if (message->digest != NULL && message->digest_len <= OCA_HASH_MAX_DIGEST_SIZE) {
            memcpy(g_verify_digest[g_fx.sig_calls], message->digest, message->digest_len);
        }
    }
    g_fx.sig_calls++;
    if (g_verify_fail_enabled && sig->key_algorithm == g_verify_fail_algo) {
        return OCA_FAIL_SIGNATURE;
    }
    return OCA_OK;
}

/* OCAP-framed counterpart of build_minimal_manifest: framing only, secure boot
 * off. The 0x35 classic-trailer slot and the 0x96 PQC trailer are what the
 * structural checks demand of this variant. */
static void build_minimal_pqc_manifest(uint8_t buf[OCA_PQC_BODY_SIZE])
{
    memset(buf, 0, OCA_PQC_BODY_SIZE);
    memcpy(buf + OCA_OFF_MAGIC, OCA_PQC_MAGIC, OCA_MAGIC_LEN);
    memcpy(buf + OCA_OFF_MANIFEST_IDENTIFIER, "UNIT", 4);
    buf[OCA_OFF_MANIFEST_VERSION_MAJOR + 0] =
        (uint8_t)(OCA_LIB_MANIFEST_MAJOR & 0xFF);
    buf[OCA_OFF_MANIFEST_VERSION_MINOR + 0] =
        (uint8_t)(OCA_LIB_MANIFEST_MINOR & 0xFF);
    fill_unused_identity(buf);
    declare_supported_algorithms(buf);
    /* manifest_length = payload_offset = 36864 (0x9000) */
    buf[OCA_OFF_MANIFEST_LENGTH + 1] = 0x90;
    buf[OCA_PQC_OFF_PAYLOAD_OFFSET + 1] = 0x90;
    memset(buf + OCA_PQC_OFF_CLASSIC_TRAILER_SLOT,
           OCA_PQC_CLASSIC_TRAILER_SLOT_BYTE, OCA_PQC_CLASSIC_TRAILER_SLOT_LEN);
    memset(buf + OCA_PQC_OFF_TRAILER, OCA_PQC_TRAILER_BYTE, OCA_PQC_TRAILER_LEN);
    /* manifest_hash sentinel, mirrored back by stub_hash_pass when the test
     * sets g_fx.manifest_hash_off to this variant's hash position. */
    for (unsigned i = 0; i < 32; ++i) {
        buf[OCA_PQC_OFF_MANIFEST_HASH + i] = (uint8_t)i;
    }
}

/* manifest_hash_type names the digest; one this build does not enable, or a
 * reserved value, is refused before anything is hashed, in both variants,
 * rather than reported as a corrupt manifest. */
TEST(test_manifest_hash_refuses_an_unsupported_hash_type_before_hashing)
{
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.hash = counting_hash;
    for (size_t i = 0u; i < UNSUPPORTED_HASH_TYPE_COUNT; ++i) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_minimal_manifest(buf);
        buf[OCA_OFF_MANIFEST_HASH_TYPE] = UNSUPPORTED_HASH_TYPES[i].type;
        g_hash_calls = 0;
        ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &g_hash_ctx), UNSUPPORTED_HASH_TYPES[i].code);
        ASSERT_EQ_INT(g_hash_calls, 0);

        static uint8_t pqc[OCA_PQC_BODY_SIZE];
        build_minimal_pqc_manifest(pqc);
        pqc[OCA_OFF_MANIFEST_HASH_TYPE] = UNSUPPORTED_HASH_TYPES[i].type;
        ASSERT_EQ_INT(oca_check_manifest_hash(pqc, &cb, &g_hash_ctx), UNSUPPORTED_HASH_TYPES[i].code);
        ASSERT_EQ_INT(g_hash_calls, 0);
    }
}

/* The hash callback is asked for the digest the manifest names, at that
 * digest's size: the manifest hash and every payload digest alike. */
TEST(test_the_hash_callback_is_asked_for_the_named_digest)
{
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.hash = counting_hash;
    cb.is_secure_boot_active = sb_inactive_cb;

    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    g_hash_type = 0u;
    g_hash_len = 0u;
    (void)oca_check_manifest_hash(buf, &cb, &g_hash_ctx);
    ASSERT_EQ_INT(g_hash_type, TEST_HASH_TYPE);
    ASSERT_EQ_INT(g_hash_len, TEST_DIGEST_SIZE);

    uint8_t bundle[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    build_cleartext_bundle(bundle);
    g_hash_type = 0u;
    g_hash_len = 0u;
    (void)oca_check_payload(bundle, sizeof bundle, &cb, nonsecure_ctx(), NULL);
    ASSERT_EQ_INT(g_hash_type, TEST_HASH_TYPE);
    ASSERT_EQ_INT(g_hash_len, TEST_DIGEST_SIZE);
}

/* Every oca_hash_type_t value resolves to exactly one outcome, checked against
 * the format's eight digests; the format leaves no range to integrators here. Every
 * row the build compiles in fits the library's digest buffers, which
 * algorithms.h holds within the hash fields. */
TEST(test_every_hash_type_resolves_against_the_format_and_the_build)
{
    for (unsigned type = 0u; type <= 0xFFFFu; ++type) {
        oca_result_t status = OCA_OK;
        const oca_hash_algorithm_t *row = oca_hash_algorithm((oca_hash_type_t)type, &status);
        if (row != NULL) {
            ASSERT_TRUE(row->digest_size >= 1u
                        && row->digest_size <= OCA_HASH_MAX_DIGEST_SIZE);
        }
        if (type == 0x01u && CFG_SHA2_256) {
            ASSERT_EQ_INT(status, OCA_OK);
            ASSERT_TRUE(row != NULL && row->digest_size == 32u);
        } else if (type == 0x02u && CFG_SHA2_384) {
            ASSERT_EQ_INT(status, OCA_OK);
            ASSERT_TRUE(row != NULL && row->digest_size == 48u);
        } else {
            ASSERT_TRUE(row == NULL);
            ASSERT_EQ_INT(status, (type >= 0x01u && type <= 0x08u)
                                  ? OCA_FAIL_ALGORITHM_NOT_ENABLED
                                  : OCA_FAIL_ALGORITHM_RESERVED);
        }
    }
}

/* Every digest the library takes, compares or chains is sized through
 * oca_hash_digest_size(), which answers 0 for anything but a row carrying its
 * type's digest size within what the digest buffers hold, so a corrupted row
 * is refused where it is used rather than overrunning a buffer or comparing
 * fewer bytes than the digest has. */
TEST(test_a_hash_row_is_used_only_at_its_types_digest_size)
{
    oca_result_t status;
    ASSERT_EQ_INT(oca_hash_digest_size(oca_hash_algorithm(TEST_HASH_TYPE, &status)),
                  TEST_DIGEST_SIZE);
    ASSERT_EQ_INT(oca_hash_digest_size(NULL), 0);

    static const struct {
        oca_hash_algorithm_t row;
        size_t               want;
    } rows[] = {
        { { 0x01u, 32u }, 32u },   /* SHA2-256 */
        { { 0x04u, 32u }, 32u },   /* SHA3-256 */
        { { 0x07u, 32u }, 32u },   /* SHAKE256-256 */
        { { 0x01u, 0u }, 0u },
        { { 0x01u, 1u }, 0u },
        { { 0x01u, 31u }, 0u },
        { { 0x01u, 33u }, 0u },
        { { 0x01u, 64u }, 0u },
        { { 0x04u, 48u }, 0u },
        { { 0x02u, 48u }, 48u },   /* SHA2-384 */
        { { 0x05u, 48u }, 48u },   /* SHA3-384 */
        { { 0x02u, 32u }, 0u },    /* SHA2-384 at another type's size */
        { { 0x02u, 47u }, 0u },
        { { 0x02u, 49u }, 0u },
        { { 0x03u, 64u }, 0u },    /* SHA2-512: wider than the buffers */
        { { 0x08u, 64u }, 0u },    /* SHAKE256-512: likewise */
        { { 0x00u, 32u }, 0u },    /* unset */
        { { 0x09u, 32u }, 0u },    /* reserved */
    };
    for (size_t i = 0u; i < sizeof rows / sizeof rows[0]; ++i) {
        ASSERT_EQ_INT(oca_hash_digest_size(&rows[i].row), rows[i].want);
    }
}

/* Each hash this library implements, its digest size, and whether this build
 * enables it. */
static const struct {
    oca_hash_type_t type;
    size_t          digest_size;
    int             enabled;
} IMPLEMENTED_HASHES[] = {
    { OCA_HASH_TYPE_SHA2_256, 32u, CFG_SHA2_256 },
    { OCA_HASH_TYPE_SHA2_384, 48u, CFG_SHA2_384 },
};
static const size_t IMPLEMENTED_HASH_COUNT =
    sizeof IMPLEMENTED_HASHES / sizeof IMPLEMENTED_HASHES[0];

/* The digest pattern_hash() gives every message: a different value in each
 * byte, so a comparison that stops short of the digest's end is caught. */
static void pattern_digest(uint8_t *out, size_t digest_len)
{
    for (size_t i = 0u; i < digest_len; ++i) {
        out[i] = (uint8_t)(0xC0u + i);
    }
}

static oca_result_t pattern_hash(oca_hash_type_t type,
                                 const uint8_t *msg, size_t msg_len,
                                 uint8_t *out, size_t digest_len)
{
    (void)msg; (void)msg_len;
    g_hash_calls++;
    g_hash_type = type;
    g_hash_len = digest_len;
    pattern_digest(out, digest_len);
    return OCA_OK;
}

/* manifest_hash is compared over the whole digest of the hash the manifest
 * names, and the field must be zero past it. The last sixteen bytes of a
 * SHA2-384 digest are the ones a comparison sized for SHA2-256 would miss. A
 * hash the build leaves off is refused before anything is hashed. */
TEST(test_manifest_hash_covers_the_whole_digest_of_each_hash)
{
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.hash = pattern_hash;

    for (size_t h = 0u; h < IMPLEMENTED_HASH_COUNT; ++h) {
        const size_t size = IMPLEMENTED_HASHES[h].digest_size;
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_minimal_manifest(buf);
        buf[OCA_OFF_MANIFEST_HASH_TYPE] = (uint8_t)IMPLEMENTED_HASHES[h].type;
        uint8_t *field = buf + OCA_CLASSIC_OFF_MANIFEST_HASH;
        pattern_digest(field, size);

        g_hash_calls = 0;
        if (!IMPLEMENTED_HASHES[h].enabled) {
            ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &g_hash_ctx), OCA_FAIL_ALGORITHM_NOT_ENABLED);
            ASSERT_EQ_INT(g_hash_calls, 0);
            continue;
        }
        ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &g_hash_ctx), OCA_OK);
        ASSERT_EQ_INT(g_hash_type, IMPLEMENTED_HASHES[h].type);
        ASSERT_EQ_INT(g_hash_len, size);

        for (size_t i = 0u; i < size; ++i) {
            field[i] ^= 0x01u;
            ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &g_hash_ctx), OCA_FAIL_MANIFEST_HASH);
            field[i] ^= 0x01u;
        }
        for (size_t i = size; i < OCA_LEN_HASH_FIELD; ++i) {
            field[i] = 0x01u;
            ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &g_hash_ctx), OCA_FAIL_MANIFEST_HASH);
            field[i] = 0x00u;
        }
        ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &g_hash_ctx), OCA_OK);
    }
}

/* The same for a payload: payload_hash, the hash chain and an image's entry
 * hash are each compared over the whole digest of the hash payload_hash_type
 * names. */
TEST(test_payload_hashes_cover_the_whole_digest_of_each_hash)
{
    oca_callbacks_t cb;
    cleartext_cb(&cb);
    cb.hash = pattern_hash;

    for (size_t h = 0u; h < IMPLEMENTED_HASH_COUNT; ++h) {
        const size_t size = IMPLEMENTED_HASHES[h].digest_size;
        uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
        build_cleartext_bundle(buf);
        buf[OCA_OFF_PAYLOAD_HASH_TYPE] = (uint8_t)IMPLEMENTED_HASHES[h].type;
        const struct { uint8_t *field; oca_result_t refusal; } fields[] = {
            { buf + OCA_OFF_PAYLOAD_HASH, OCA_FAIL_PAYLOAD_HASH },
            { buf + OCA_OFF_PAYLOAD_HASH_CHAIN, OCA_FAIL_PAYLOAD_HASH_CHAIN },
            { buf + OCA_CLASSIC_BODY_SIZE + OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_OFF_HASH,
              OCA_FAIL_PAYLOAD_ENTRY_HASH },
        };
        const size_t field_count = sizeof fields / sizeof fields[0];
        for (size_t f = 0u; f < field_count; ++f) {
            pattern_digest(fields[f].field, size);
        }

        g_hash_calls = 0;
        if (!IMPLEMENTED_HASHES[h].enabled) {
            ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL),
                          OCA_FAIL_ALGORITHM_NOT_ENABLED);
            ASSERT_EQ_INT(g_hash_calls, 0);
            continue;
        }
        ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL), OCA_OK);
        ASSERT_EQ_INT(g_hash_type, IMPLEMENTED_HASHES[h].type);
        ASSERT_EQ_INT(g_hash_len, size);

        for (size_t f = 0u; f < field_count; ++f) {
            for (size_t i = 0u; i < size; ++i) {
                fields[f].field[i] ^= 0x01u;
                ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL),
                              fields[f].refusal);
                fields[f].field[i] ^= 0x01u;
            }
        }
        ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL), OCA_OK);
    }
}

/* The library holds a manifest to no rule between its two hash types: each
 * field is judged by its own type, and the callback is asked for each at its
 * own size. A producer that wants one hash throughout writes one. */
TEST(test_the_manifest_and_payload_hash_types_are_judged_separately)
{
    oca_callbacks_t cb;
    cleartext_cb(&cb);
    cb.hash = pattern_hash;

    for (size_t m = 0u; m < IMPLEMENTED_HASH_COUNT; ++m) {
        const size_t p = (m + 1u) % IMPLEMENTED_HASH_COUNT;
        uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
        build_cleartext_bundle(buf);
        buf[OCA_OFF_MANIFEST_HASH_TYPE] = (uint8_t)IMPLEMENTED_HASHES[m].type;
        buf[OCA_OFF_PAYLOAD_HASH_TYPE] = (uint8_t)IMPLEMENTED_HASHES[p].type;
        pattern_digest(buf + OCA_CLASSIC_OFF_MANIFEST_HASH, IMPLEMENTED_HASHES[m].digest_size);
        pattern_digest(buf + OCA_OFF_PAYLOAD_HASH, IMPLEMENTED_HASHES[p].digest_size);
        pattern_digest(buf + OCA_OFF_PAYLOAD_HASH_CHAIN, IMPLEMENTED_HASHES[p].digest_size);
        pattern_digest(buf + OCA_CLASSIC_BODY_SIZE + OCA_TOC_HEADER_SIZE
                       + OCA_TOC_ENTRY_OFF_HASH, IMPLEMENTED_HASHES[p].digest_size);

        ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &g_hash_ctx), OCA_OK);
        ASSERT_EQ_INT(g_hash_type, IMPLEMENTED_HASHES[m].type);
        ASSERT_EQ_INT(g_hash_len, IMPLEMENTED_HASHES[m].digest_size);

        ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), NULL), OCA_OK);
        ASSERT_EQ_INT(g_hash_type, IMPLEMENTED_HASHES[p].type);
        ASSERT_EQ_INT(g_hash_len, IMPLEMENTED_HASHES[p].digest_size);
    }
}

/* Secure PQC manifest with the given secure_boot_control. BOTH class
 * descriptions are populated self-consistently — raw RSA-3072 classical, raw
 * ML-DSA-87 PQC — so whichever classes the control byte names survive the
 * crypto-field-size check, and a test picks classes with the control byte
 * alone: 0x03 classic-only, 0x05 pqc-only, 0x07 hybrid. */
static void build_secure_pqc_manifest(uint8_t buf[OCA_PQC_BODY_SIZE],
                                      uint8_t control)
{
    build_minimal_pqc_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = control;
    buf[OCA_OFF_PUBLIC_KEY_SELECT] = 0x01u;
    buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256;
    buf[OCA_OFF_SIGNATURE_ENCODING] = OCA_ENCODING_RAW;
    buf[OCA_OFF_PUBLIC_KEY_ENCODING] = OCA_ENCODING_RAW;
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 384u);
    toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 388u);
    buf[OCA_PQC_OFF_PUBLIC_KEY_SELECT] = 0x01u;
    buf[OCA_PQC_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ML_DSA_87;
    buf[OCA_PQC_OFF_SIGNATURE_ENCODING] = OCA_ENCODING_RAW;
    buf[OCA_PQC_OFF_PUBLIC_KEY_ENCODING] = OCA_ENCODING_RAW;
    /* ML-DSA-87: raw public key 2592, signature 4627. */
    toc_put_u16(buf + OCA_PQC_OFF_SIGNATURE_SIZE, 4627u);
    toc_put_u16(buf + OCA_PQC_OFF_PUBLIC_KEY_SIZE, 2592u);
}

/* Full callback table for device-state pipeline tests: passing hash + counting
 * signature + the device-state stub get/set callbacks. */
/* Wire the fixture's signature posture readers into a hand-built table, which
 * every secure-boot signature check needs: the posture check runs first and
 * fails closed without them. */
static void wire_posture(oca_callbacks_t *cb)
{
    cb->get_signature_cohort_enforce = dev_get_cohort;
    cb->get_signature_class_revoke   = dev_get_class_revoke;
}

static void build_devstate_cb(oca_callbacks_t *cb,
                              const uint8_t *body)
{
    memset(cb, 0, sizeof(*cb));
    g_fx.hash_body = body;
    cb->hash                  = stub_hash_pass;
    cb->verify_signature        = counting_signature_cb;
    cb->is_key_authorized = authorize_any_cb;
    cb->get_root_key_revocation = dev_get_revoke;
    cb->get_security_version    = dev_get_secver;
    cb->set_root_key_revocation = dev_set_revoke;
    cb->set_security_version    = dev_set_secver;
    cb->get_signature_cohort_enforce = dev_get_cohort;
    cb->set_signature_cohort_enforce = dev_set_cohort;
    cb->get_signature_class_revoke   = dev_get_class_revoke;
    cb->set_signature_class_revoke   = dev_set_class_revoke;
}

/* ------------------------------------------------------------------ */
/* manifest_length for each variant, and its place in the framing      */
/* ------------------------------------------------------------------ */

/* The PQC variant is held to its own size, exactly as Classic is to 4096. */
TEST(test_manifest_length_holds_a_pqc_body_to_its_own_size)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    static const uint32_t bad[] = {
        0u, OCA_CLASSIC_BODY_SIZE, OCA_PQC_BODY_SIZE - 1u, OCA_PQC_BODY_SIZE + 1u,
        0xFFFFFFFFu,
    };
    build_minimal_pqc_manifest(buf);
    ASSERT_EQ_INT(oca_check_manifest_length(buf), OCA_OK);
    for (unsigned i = 0u; i < sizeof bad / sizeof bad[0]; ++i) {
        build_minimal_pqc_manifest(buf);
        toc_put_u32(buf + OCA_OFF_MANIFEST_LENGTH, bad[i]);
        ASSERT_EQ_INT(oca_check_manifest_length(buf), OCA_FAIL_MANIFEST_LENGTH);
    }
}

/* manifest_length is verified right after the magic and the major version,
 * before any further field is parsed, the trailer included: a body wrong on both
 * counts reports its length, in either variant. */
TEST(test_manifest_length_is_checked_before_the_trailer)
{
    uint8_t classic[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(classic);
    toc_put_u32(classic + OCA_OFF_MANIFEST_LENGTH, OCA_PQC_BODY_SIZE);
    classic[OCA_CLASSIC_OFF_TRAILER + 2] = 0xFFu;
    ASSERT_EQ_INT(oca_validate_manifest(classic, sizeof classic, NULL, NULL),
                  OCA_FAIL_MANIFEST_LENGTH);

    static uint8_t pqc[OCA_PQC_BODY_SIZE];
    build_minimal_pqc_manifest(pqc);
    toc_put_u32(pqc + OCA_OFF_MANIFEST_LENGTH, OCA_CLASSIC_BODY_SIZE);
    pqc[OCA_PQC_OFF_TRAILER] ^= 0xFFu;
    ASSERT_EQ_INT(oca_validate_manifest(pqc, sizeof pqc, NULL, NULL),
                  OCA_FAIL_MANIFEST_LENGTH);
}

/* The major version comes first: a newer major may redefine every later field,
 * manifest_length among them. */
TEST(test_the_major_version_is_checked_before_manifest_length)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_MANIFEST_VERSION_MAJOR + 0] = (uint8_t)(OCA_LIB_MANIFEST_MAJOR + 1);
    toc_put_u32(buf + OCA_OFF_MANIFEST_LENGTH, OCA_PQC_BODY_SIZE);
    buf[OCA_CLASSIC_OFF_TRAILER + 2] = 0xFFu;
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, NULL, NULL),
                  OCA_FAIL_FORMAT_VERSION_MISMATCH);
}

/* ------------------------------------------------------------------ */
/* Encryption requires CONFIRMED secure boot                          */
/*                                                                    */
/* The gate reads what oca_check_signature recorded. Every test here  */
/* that expects a refusal also asserts the decrypt callback was never */
/* invoked: a correct result code with the wrong call pattern would   */
/* leave the device's provisioned secret exercised anyway, which is   */
/* the whole thing being prevented.                                   */
/* ------------------------------------------------------------------ */

/* Counts decrypt invocations so "no decryption occurred" is measured, not
 * inferred from the returned code. */
static oca_result_t counting_decrypt_cb(const oca_decrypt_input_t *in,
                                        const uint8_t **out_pt, size_t *out_pt_len)
{

    g_fx.decrypt_calls++;
    *out_pt = in->ciphertext;
    *out_pt_len = in->ciphertext_len;
    return OCA_OK;
}

/* Secure boot OFF, reported by the device. */
static oca_secure_bool_t sb_off_cb(void) { return OCA_SECURE_FALSE; }

/* Encrypted bundle + callbacks that would decrypt if allowed to. `secure` picks
 * whether the device reports secure boot on or off. */
static void build_gate_case(uint8_t *buf, oca_callbacks_t *cb,
                            bool secure)
{
    uint8_t zero[TEST_DIGEST_SIZE];
    memset(zero, 0, sizeof zero);
    build_encrypted_bundle(buf, zero, zero);
    g_fx.hash_body = buf;
    memset(cb, 0, sizeof(*cb));
    cb->hash = stub_hash_pass;
    cb->decrypt_payload = counting_decrypt_cb;
    cb->verify_signature = counting_signature_cb;
    cb->is_key_authorized = authorize_any_cb;
    cb->is_secure_boot_active = secure ? sb_active_cb : sb_off_cb;
    g_fx.decrypt_calls = 0;
}

TEST(test_encrypted_payload_refused_when_secure_boot_off)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    oca_callbacks_t cb;
    build_gate_case(buf, &cb, false);

    ASSERT_EQ_INT(oca_validate(buf, sizeof buf, &cb, NULL, NULL),
                  OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 0);
}

TEST(test_encrypted_payload_refused_by_validate_manifest_alone)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    oca_callbacks_t cb;
    build_gate_case(buf, &cb, false);

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, OCA_CLASSIC_BODY_SIZE, &cb, &ctx),
                  OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 0);
}

/* Both enforcement points must agree. Compared against each other rather than
 * against a literal, so a regression giving the payload guard its own code is
 * caught even if both codes look plausible in isolation. */
TEST(test_both_enforcement_points_report_the_same_reason)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    oca_callbacks_t cb;
    build_gate_case(buf, &cb, false);

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    oca_result_t from_manifest =
        oca_validate_manifest(buf, OCA_CLASSIC_BODY_SIZE, &cb, &ctx);
    oca_result_t from_payload =
        oca_check_payload_at(buf, buf + OCA_CLASSIC_BODY_SIZE, ENC_CT_LEN, &cb, &ctx, NULL);

    ASSERT_EQ_INT(from_manifest, from_payload);
    ASSERT_EQ_INT(from_manifest, OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
}

/* Positive control, as a controlled A/B: the same bundle and the same callbacks
 * as the working encrypted path, with the signature check's word as the ONLY
 * variable in a context that is otherwise complete. Refused unconfirmed,
 * accepted confirmed — so the gate is demonstrably the cause, not some property
 * of the bundle. A context that records nothing at all is refused the same
 * way. */
TEST(test_encrypted_payload_accepted_when_authenticated)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle(buf, ph, chain);
    build_plaintext_toc();

    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_ok);

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, &ctx, NULL),
                  OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);

    ctx = g_authenticated;
    ctx.secure_boot_authenticated = OCA_SECURE_FALSE;
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, &ctx, NULL),
                  OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);

    ctx.secure_boot_authenticated = OCA_SECURE_TRUE;
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, &ctx, NULL), OCA_OK);
}

TEST(test_cleartext_payload_unaffected_at_either_secure_boot_state)
{
    for (int secure = 0; secure < 2; ++secure) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_minimal_manifest(buf);
        g_fx.hash_body = buf;
        oca_callbacks_t cb;
        memset(&cb, 0, sizeof cb);
        cb.hash = stub_hash_pass;
        cb.verify_signature = counting_signature_cb;
        cb.is_key_authorized = authorize_any_cb;
        cb.is_secure_boot_active = secure ? sb_active_cb : sb_off_cb;

        oca_validation_context_t ctx;
        oca_validation_context_init(&ctx);
        ASSERT_EQ_INT(oca_check_payload_encryption_policy(buf, &cb, &ctx), OCA_OK);
    }
}

/* PQC bodies use the same shared encryption offsets, so the rule must apply
 * identically. This is what makes "variant-agnostic by construction" a verified
 * property rather than an assumption about the layout. */
TEST(test_encryption_gate_applies_to_pqc_variant)
{
    /* The gate needs only the magic (to resolve the variant) and the control
     * bit; a full valid PQC body would add nothing to what is under test. */
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    memset(buf, 0, sizeof buf);
    memcpy(buf, "OCAP", 4);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_check_payload_encryption_policy(buf, NULL, &ctx),
                  OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);

    ctx.secure_boot_authenticated = OCA_SECURE_TRUE;
    ASSERT_EQ_INT(oca_check_payload_encryption_policy(buf, NULL, &ctx), OCA_OK);
}

/* Boundary: the rule is about what the manifest DECLARES, not about whether any
 * decryption work would have happened. An implementation short-circuiting on an
 * empty payload would skip the check and pass every other test here. */
TEST(test_encryption_declared_with_zero_length_payload_still_refused)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;
    /* payload_length and payload_hashed_length both left at zero */

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_check_payload_encryption_policy(buf, NULL, &ctx),
                  OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
}

/* The mirror boundary: only the control bit governs. An implementation testing
 * `encryption_type != 0` would wrongly reject a legitimate cleartext manifest
 * that happens to carry stray values in those fields. */
TEST(test_cleartext_with_stray_encryption_fields_not_refused)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = 0x00u;          /* the governing bit */
    buf[OCA_OFF_ENCRYPTION_TYPE] = OCA_ENCRYPTION_TYPE_AES_256_CBC;
    buf[OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT] = 0x07u;

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);           /* nothing authenticated */
    ASSERT_EQ_INT(oca_check_payload_encryption_policy(buf, NULL, &ctx), OCA_OK);
}

/* ---- composition independence: the gate cannot be skipped by ordering ---- */

TEST(test_payload_at_standalone_refuses_with_zero_init_context)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    oca_callbacks_t cb;
    build_gate_case(buf, &cb, true);   /* secure boot ON */

    /* No manifest checks composed at all: the context is untouched. */
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_check_payload_at(buf, buf + OCA_CLASSIC_BODY_SIZE,
                                       ENC_CT_LEN, &cb, &ctx, NULL),
                  OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 0);
}

TEST(test_check_payload_standalone_refuses_with_zero_init_context)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    oca_callbacks_t cb;
    build_gate_case(buf, &cb, true);

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, &ctx, NULL),
                  OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 0);
}

/* "Enabled" is not "confirmed". This is the distinction the whole feature turns
 * on: a sequence can establish that secure boot is in force and still never have
 * verified anything. */
TEST(test_enabled_without_authenticated_is_refused)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    oca_callbacks_t cb;
    build_gate_case(buf, &cb, true);

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ctx.secure_boot_enabled = OCA_SECURE_TRUE;   /* but nothing authenticated */
    ASSERT_EQ_INT(oca_check_payload_at(buf, buf + OCA_CLASSIC_BODY_SIZE,
                                       ENC_CT_LEN, &cb, &ctx, NULL),
                  OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 0);
}

/* Only the exact OCA_SECURE_TRUE value admits decryption. Testing
 * `!= OCA_SECURE_FALSE` instead would let every one of these through. */
TEST(test_corrupted_confirmation_values_all_refuse)
{
    static const oca_secure_bool_t corrupt[] = {
        0x00000000u, 0xFFFFFFFFu, OCA_SECURE_FALSE,
        OCA_SECURE_TRUE ^ 1u, OCA_SECURE_TRUE ^ 0x80000000u,
        0x5A5A5A5Bu, 0xA5A5A5A4u
    };
    for (unsigned i = 0; i < sizeof corrupt / sizeof corrupt[0]; ++i) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    oca_callbacks_t cb;
        build_gate_case(buf, &cb, true);

        oca_validation_context_t ctx;
        oca_validation_context_init(&ctx);
        ctx.secure_boot_authenticated = corrupt[i];
        ASSERT_EQ_INT(oca_check_payload_at(buf, buf + OCA_CLASSIC_BODY_SIZE,
                                           ENC_CT_LEN, &cb, &ctx, NULL),
                      OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
        ASSERT_EQ_INT(g_fx.decrypt_calls, 0);
    }
}

/* A NULL context is the same as an unconfirmed one — fail closed, not crash. */
TEST(test_null_context_refuses_encrypted_payload)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    oca_callbacks_t cb;
    build_gate_case(buf, &cb, true);

    ASSERT_EQ_INT(oca_check_payload_at(buf, buf + OCA_CLASSIC_BODY_SIZE,
                                       ENC_CT_LEN, &cb, NULL, NULL),
                  OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 0);
}

/* A failed signature must leave the confirmation unset, so a later payload check
 * refuses. Guards against the flag being set ahead of the verify callback. */
TEST(test_failed_signature_leaves_confirmation_unset)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.verify_signature = failing_signature_cb;
    cb.is_key_authorized = authorize_any_cb;

    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_FAIL_SIGNATURE);
    ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_enabled == OCA_SECURE_TRUE);
}

/* Secure boot off makes oca_check_signature return OCA_OK — because there was
 * nothing to verify, NOT because anything did. Recording that as authentication
 * would open the gate for exactly the case it exists to close, and it is the
 * natural way to write the writer wrongly.
 *
 * The determination now writes secure_boot_enabled and oca_check_signature
 * writes secure_boot_authenticated, so this asserts across both: the pair a
 * non-secure part must end a signature check holding. */
TEST(test_secure_boot_off_records_neither_enabled_nor_authenticated)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    g_fx.hash_body = buf;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_off_cb;

    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.secure_boot_enabled != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
}

/* Confirm the initialization of the the validation context does not set
 * any flags to true immediately */
TEST(test_context_init_leaves_nothing_established)
{
    oca_validation_context_t ctx;
    memset(&ctx, 0xFFu, sizeof ctx);          /* worst-case prior contents */
    oca_validation_context_init(&ctx);
    ASSERT_TRUE(ctx.secure_boot_enabled != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.manifest_is_classic != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.manifest_is_pqc != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_enforce_classic != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_enforce_pqc != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_key_authorized_classic != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_key_authorized_pqc != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_device_disabled != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.manifest_verified == OCA_SECURE_FALSE);
    ASSERT_TRUE(ctx.payload_verified == OCA_SECURE_FALSE);

    /* A plain zeroing must mean the same thing, so a caller that memsets its own
     * struct is not accidentally trusted. */
    memset(&ctx, 0, sizeof ctx);
    ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_device_disabled != OCA_SECURE_TRUE);
}

/* oca_result_str falls through to "UNKNOWN" for unhandled codes, so a missing
 * switch case is silent — the CLI would print FAIL: UNKNOWN and every
 * integration test matching on the real string would fail far from the cause.
 * This also pins the exact spelling those tests match. */
TEST(test_result_string_covers_the_encryption_policy_code)
{
    ASSERT_EQ_INT(strcmp(oca_result_str(OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT),
                         "ENCRYPTION_REQUIRES_SECURE_BOOT"), 0);
}

/* Same guard for the signature-class code, for the same reason. */
TEST(test_result_string_covers_the_signature_class_code)
{
    ASSERT_EQ_INT(strcmp(oca_result_str(OCA_FAIL_SIGNATURE_CLASS_CONTROL),
                         "SIGNATURE_CLASS_CONTROL"), 0);
}

/* ---- ROOT-key revocation ---- */

TEST(test_root_key_revoked_by_manifest)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    set_revoke_bit(buf, 0);                 /* revoke the selected key slot 0 */
    test_fixture_reset();
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.get_root_key_revocation = dev_get_revoke;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_FAIL_ROOT_KEY_REVOKED);
}

TEST(test_root_key_revoked_by_device_state)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);             /* manifest revoke = 0 */
    test_fixture_reset();
    g_fx.revoke[0] = 0x01u;                /* device revokes slot 0 */
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.get_root_key_revocation = dev_get_revoke;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_FAIL_ROOT_KEY_REVOKED);
}

TEST(test_root_key_not_revoked_passes)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);             /* select slot 0; revoke = 0; device = 0 */
    test_fixture_reset();
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.get_root_key_revocation = dev_get_revoke;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_OK);
}

/* A reserved bit (127:112) set in BOTH select and revoke must be ignored — if
 * the reserved region were compared, this would falsely report revoked. */
TEST(test_root_key_reserved_bits_ignored)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);                       /* selected key slot 0 */
    buf[OCA_OFF_PUBLIC_KEY_SELECT + 15] |= 0x01u;     /* reserved select bit 120 */
    set_revoke_bit(buf, 120);                         /* reserved revoke bit 120 */
    test_fixture_reset();
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.get_root_key_revocation = dev_get_revoke;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_OK);
}

TEST(test_root_key_revocation_secure_boot_disabled_inert)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);            /* manifest secure_boot enable bit off */
    buf[OCA_OFF_PUBLIC_KEY_SELECT] = 0x01u;
    set_revoke_bit(buf, 0);                 /* would be revoked if engaged */
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_inactive_cb;  /* and device reports secure boot off */
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_OK);
}

/* Device-authoritative: manifest bit clear, but the device reports secure boot
 * active — the revocation check engages and rejects the revoked selected key. */
TEST(test_root_key_revocation_engaged_via_device_callback)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);            /* manifest secure_boot enable bit off */
    /* Classic class named with the enable bit clear: legal, and required — the
     * device is about to put secure boot in force, and an in-force boot with no
     * class named is the determination's SIGNATURE_CLASS_CONTROL rejection. */
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x02u;
    buf[OCA_OFF_PUBLIC_KEY_SELECT] = 0x01u; /* select key slot 0 */
    set_revoke_bit(buf, 0);                 /* revoke it */
    test_fixture_reset();
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active   = sb_active_cb;   /* device enforces secure boot */
    cb.get_root_key_revocation = dev_get_revoke;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_FAIL_ROOT_KEY_REVOKED);
}

/* Secure-by-default: manifest bit clear and no secure-boot callback — the check
 * still engages (fail-safe) and needs the device-state callback. */
TEST(test_root_key_revocation_secure_by_default_when_unset)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);            /* manifest secure_boot enable bit off, no callbacks */
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x02u;  /* class named; fail-safe decides */
    oca_validation_context_t ctx = determined_for(buf, NULL);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, NULL, &ctx),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
}

TEST(test_root_key_revocation_callback_unavailable)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);             /* secure boot ON, no callback wired */
    oca_validation_context_t ctx = determined_for(buf, NULL);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, NULL, &ctx),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
}

/* Pipeline: a revoked selected key is rejected before the signature callback runs. */
TEST(test_revoked_key_skips_signature_in_pipeline)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    set_revoke_bit(buf, 0);                 /* selected key revoked */
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    g_fx.sig_calls = 0;
    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL),
                  OCA_FAIL_ROOT_KEY_REVOKED);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);          /* signature never attempted */
}

/* ---- ROOT-key authorization (the trust anchor) ---- */

/* The whole point of the check. A manifest carries the key its own signature is
 * verified against, so without authorization any self-signed manifest passes.
 * An unauthorized key must be refused, and refused BEFORE the verifier is
 * reached — the call count is what makes the ordering observable, since a result
 * code alone cannot distinguish "rejected first" from "rejected after paying for
 * a modexp". */
TEST(test_an_unauthorized_key_is_refused_before_verification)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_key_authorized = authorize_none_cb;
    g_fx.sig_calls = 0;
    g_authorize_calls = 0;
    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL),
                  OCA_FAIL_ROOT_KEY_UNAUTHORIZED);
    ASSERT_EQ_INT(g_authorize_calls, 1);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);          /* signature never attempted */
}

/* Authorization precedes revocation. A manifest whose key is BOTH unauthorized
 * and revoked reports unauthorized, because "was this key ever trusted" is
 * settled before "is it still trusted". Reverse the two in
 * oca_validate_manifest() and this fails. */
TEST(test_authorization_precedes_revocation)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    set_revoke_bit(buf, 0);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_key_authorized = authorize_none_cb;
    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL),
                  OCA_FAIL_ROOT_KEY_UNAUTHORIZED);
}

/* An unwired callback fails closed. A build that forgot its trust anchor must
 * verify nothing, rather than treating "no anchor" as "anything goes". */
TEST(test_a_missing_authorization_callback_fails_closed)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_key_authorized = NULL;
    g_fx.sig_calls = 0;
    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
}

/* Recording the decision is what makes the ordering enforced rather than merely
 * documented: a hand-composed sequence that skipped authorization must not be
 * able to verify. The context here records a completed determination and no
 * authorization, which is exactly what omitting the check leaves behind. */
TEST(test_signature_refuses_a_context_without_authorization)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    g_fx.sig_calls = 0;

    /* g_determined_secure is exactly this state: determination in force, no
     * authorization recorded. Copied because oca_check_signature writes. */
    oca_validation_context_t ctx = g_determined_secure;
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.secure_boot_key_authorized_classic != OCA_SECURE_TRUE);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx),
                  OCA_FAIL_ROOT_KEY_UNAUTHORIZED);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
}

/* One field of a sound secure manifest's signing description, changed to
 * something this build cannot accept, and the result that earns. */
typedef struct description_case {
    size_t       off;
    uint16_t     value;
    bool         wide;   /* a 16-bit size field rather than a byte */
    oca_result_t want;
} description_case_t;

static const description_case_t g_classic_description_cases[] = {
    /* RSA-3072 PSS: defined by the format, implemented by no build. */
    { OCA_OFF_SIGNATURE_TYPE, 0x02u, false, OCA_FAIL_ALGORITHM_NOT_ENABLED },
    { OCA_OFF_SIGNATURE_TYPE, 0x08u, false, OCA_FAIL_ALGORITHM_RESERVED },
    /* The format defines no DER form for an RSA signature. */
    { OCA_OFF_SIGNATURE_ENCODING, OCA_ENCODING_DER, false,
      OCA_FAIL_CRYPTO_FIELD_SIZE },
    { OCA_OFF_SIGNATURE_SIZE, 0xFFFFu, true, OCA_FAIL_CRYPTO_FIELD_SIZE },
    { OCA_OFF_PUBLIC_KEY_SIZE, 0xFFFFu, true, OCA_FAIL_CRYPTO_FIELD_SIZE },
    { OCA_CLASSIC_OFF_SIGNATURE + 384u, 0x01u, false,
      OCA_FAIL_CRYPTO_FIELD_SIZE },
};

/* ML-DSA-44: defined by the format, implemented by no build. */
static const description_case_t g_pqc_description_case = {
    OCA_PQC_OFF_SIGNATURE_TYPE, 0x31u, false, OCA_FAIL_ALGORITHM_NOT_ENABLED
};

static void apply_description_case(uint8_t *buf, const description_case_t *c)
{
    if (c->wide) {
        toc_put_u16(buf + c->off, c->value);
    } else {
        buf[c->off] = (uint8_t)c->value;
    }
}

/* The key the trust anchor is shown is held to the signing description where
 * it is shown, so a hand-composed sequence that skipped
 * oca_check_signing_description() still never presents a key of an algorithm
 * this build leaves off, or one whose length nothing has bounded. */
TEST(test_authorization_refuses_a_description_the_build_does_not_accept)
{
    oca_callbacks_t cb;
    for (size_t i = 0u; i < sizeof g_classic_description_cases
                            / sizeof g_classic_description_cases[0]; ++i) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_secure_manifest(buf);
        apply_description_case(buf, &g_classic_description_cases[i]);
        test_fixture_reset();
        build_devstate_cb(&cb, buf);
        g_authorize_calls = 0;
        oca_validation_context_t ctx = g_determined_secure;
        ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx),
                      g_classic_description_cases[i].want);
        ASSERT_EQ_INT(g_authorize_calls, 0);
        ASSERT_TRUE(ctx.secure_boot_key_authorized_classic != OCA_SECURE_TRUE);
    }

    static uint8_t pqc[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(pqc, 0x05u);
    apply_description_case(pqc, &g_pqc_description_case);
    test_fixture_reset();
    build_devstate_cb(&cb, pqc);
    g_authorize_calls = 0;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(pqc, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(pqc, &cb, &ctx),
                  g_pqc_description_case.want);
    ASSERT_EQ_INT(g_authorize_calls, 0);
    ASSERT_TRUE(ctx.secure_boot_key_authorized_pqc != OCA_SECURE_TRUE);
}

/* The signature check holds each class to its signing description at the
 * point of use, so the build's portfolio stands even when the description
 * check was skipped or its refusal glitched past: the contexts here record
 * authorization and a met posture, and nothing about the description. */
TEST(test_signature_refuses_a_description_the_build_does_not_accept)
{
    oca_callbacks_t cb;
    for (size_t i = 0u; i < sizeof g_classic_description_cases
                            / sizeof g_classic_description_cases[0]; ++i) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_secure_manifest(buf);
        apply_description_case(buf, &g_classic_description_cases[i]);
        test_fixture_reset();
        build_devstate_cb(&cb, buf);
        g_fx.sig_calls = 0;
        oca_validation_context_t ctx = g_authorized_secure;
        ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx),
                      g_classic_description_cases[i].want);
        ASSERT_EQ_INT(g_fx.sig_calls, 0);
        ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    }

    static uint8_t pqc[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(pqc, 0x05u);
    apply_description_case(pqc, &g_pqc_description_case);
    test_fixture_reset();
    build_devstate_cb(&cb, pqc);
    g_fx.sig_calls = 0;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(pqc, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(pqc, &cb, &ctx), OCA_OK);
    ctx.secure_boot_key_authorized_pqc = OCA_SECURE_TRUE;
    ASSERT_EQ_INT(oca_check_signature(pqc, &cb, &ctx),
                  g_pqc_description_case.want);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
    ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
}

/* Authorization is a no-op on a part where secure boot is not in force, and
 * costs no callback: there is no key to anchor.
 *
 * The device has to REPORT the disable for that. A cleared manifest bit is not
 * enough on its own: with no reporter wired the determination falls through to
 * its fail-safe and comes back in force, which is why this test would otherwise
 * see the key refused. */
TEST(test_authorization_is_a_noop_when_secure_boot_is_off)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);                /* control bit clear */
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_disabled = sb_disabled_true_cb;
    cb.is_key_authorized = authorize_none_cb;   /* would refuse if consulted */
    g_authorize_calls = 0;

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    (void)oca_determine_secure_boot(buf, &cb, &ctx);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_authorize_calls, 0);
}

/* Pipeline, the other half: anti-rollback runs BEFORE signature verification, so
 * a replayed manifest is rejected without paying for a public-key operation. A
 * manifest carrying both a rollback violation and an invalid signature reports
 * the rollback, and the verifier is never reached.
 *
 * The ordering IS the assertion — move oca_check_security_version() after
 * oca_check_signature() and this fails. The callback count is what makes the
 * ordering observable at all: a result code alone cannot distinguish "rejected
 * before verifying" from "rejected after paying for a verification". */
TEST(test_rollback_violation_rejected_before_signature_verification)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);             /* manifest security version = 0 */
    test_fixture_reset();
    g_fx.secver[0] = 0x02u;                /* device holds a flag the manifest lacks */
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.verify_signature = failing_signature_cb;
    cb.is_key_authorized = authorize_any_cb;
    g_fx.sig_calls = 0;
    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL),
                  OCA_FAIL_SECURITY_VERSION);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);          /* never reached — that is the point */
}

/* Counts device-state reads so "each evaluation obtains the value
 * independently" is measured rather than asserted. */
static oca_result_t counting_secver_cb(uint8_t out[16])
{
    g_fx.secver_calls++;
    memset(out, 0, 16);
    return OCA_OK;
}

#if OCA_RECHECK_SECURITY_VERSION
/* Passes on the first read, fails on the second. Only an implementation that
 * ACTS on the second evaluation's verdict rejects this. Defined inside the gate
 * because there is no second evaluation to exercise when it is off, and an
 * unused static is a -Werror failure. */
static oca_result_t varying_secver_cb(uint8_t out[16])
{
    g_fx.secver_calls++;
    memset(out, 0, 16);
    if (g_fx.secver_calls >= 2) {
        out[0] = 0x02u;      /* a device flag the manifest does not carry */
    }
    return OCA_OK;
}

/* The comparison is evaluated twice in a default build, and each evaluation
 * reads the device value afresh — nothing is cached between them, so a faulted
 * read cannot be carried forward into the check meant to catch it. */
TEST(test_accepted_manifest_evaluates_anti_rollback_twice)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.get_security_version = counting_secver_cb;
    g_fx.secver_calls = 0;

    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL), OCA_OK);
    ASSERT_EQ_INT(g_fx.secver_calls, 2);
}

/* The load-bearing test for the re-evaluation. An implementation that calls the
 * second evaluation and discards its result still passes the count test above,
 * while providing none of the defence the re-evaluation exists for. Only this
 * one distinguishes them. */
TEST(test_late_anti_rollback_verdict_is_acted_on)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.get_security_version = varying_secver_cb;
    g_fx.secver_calls = 0;

    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL),
                  OCA_FAIL_SECURITY_VERSION);
    ASSERT_EQ_INT(g_fx.secver_calls, 2);   /* the first passed; the second rejected */
}
#else
/* With the re-evaluation compiled out, the comparison happens once. */
TEST(test_anti_rollback_evaluated_once_when_recheck_disabled)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.get_security_version = counting_secver_cb;
    g_fx.secver_calls = 0;

    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL), OCA_OK);
    ASSERT_EQ_INT(g_fx.secver_calls, 1);
}
#endif

/* An early anti-rollback PASS is not a decision on its own: a manifest that
 * clears the comparison but carries an invalid signature is still refused for
 * the signature. Guards against the early evaluation being treated as
 * authoritative once it happens to succeed. */
TEST(test_early_rollback_pass_does_not_rescue_a_bad_signature)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    test_fixture_reset();                            /* device secver 0 -> comparison passes */
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.verify_signature = failing_signature_cb;
    cb.is_key_authorized = authorize_any_cb;
    g_fx.sig_calls = 0;
    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, NULL, NULL),
                  OCA_FAIL_SIGNATURE);
    ASSERT_EQ_INT(g_fx.sig_calls, 1);          /* reached, and its verdict won */
}

/* ---- anti-rollback security version ---- */

TEST(test_security_version_rollback_rejected)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);             /* manifest security version = 0 */
    test_fixture_reset();
    g_fx.secver[0] = 0x02u;                /* device has flag bit 1; manifest lacks it */
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.get_security_version = dev_get_secver;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_security_version(buf, &cb, &ctx), OCA_FAIL_SECURITY_VERSION);
}

TEST(test_security_version_superset_accepted)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_MANIFEST_SECURITY_VERSION] = 0x03u;  /* manifest flags bit0+bit1 */
    test_fixture_reset();
    g_fx.secver[0] = 0x02u;                         /* device flag bit1 (subset) */
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.get_security_version = dev_get_secver;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_security_version(buf, &cb, &ctx), OCA_OK);
}

TEST(test_security_version_equal_accepted)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_MANIFEST_SECURITY_VERSION] = 0x02u;
    test_fixture_reset();
    g_fx.secver[0] = 0x02u;                         /* equal */
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.get_security_version = dev_get_secver;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_security_version(buf, &cb, &ctx), OCA_OK);
}

TEST(test_security_version_secure_boot_disabled_inert)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);            /* manifest secure_boot enable bit off */
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_inactive_cb;  /* and device reports secure boot off */
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_security_version(buf, &cb, &ctx), OCA_OK);
}

TEST(test_security_version_callback_unavailable)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);             /* secure boot ON, no callback wired */
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_security_version(buf, &cb, &ctx), OCA_FAIL_CALLBACK_UNAVAILABLE);
}

/* ---- device-state commit ---- */

TEST(test_commit_ors_in_revoke_and_secver)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    set_revoke_bit(buf, 5);                          /* manifest revokes slot 5 (byte0 bit5) */
    buf[OCA_OFF_MANIFEST_SECURITY_VERSION] = 0x04u;  /* manifest flag bit2 */
    /* manifest_security_control = 0x00 → both updates enabled */
    test_fixture_reset();
    g_fx.revoke[1] = 0x01u;                         /* device already revokes slot 8 */
    g_fx.secver[0] = 0x01u;                         /* device already has flag bit0 */
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.revoke[0], 0x20u);           /* slot 5 OR-ed in */
    ASSERT_EQ_INT(g_fx.revoke[1], 0x01u);           /* prior slot 8 retained */
    ASSERT_EQ_INT(g_fx.secver[0], 0x05u);           /* bit0 | bit2 */
}

TEST(test_commit_disable_secver_only)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    set_revoke_bit(buf, 5);
    buf[OCA_OFF_MANIFEST_SECURITY_VERSION] = 0x04u;
    buf[OCA_OFF_MANIFEST_SECURITY_CONTROL] = 0x01u;  /* bit0: suppress security-version OR-in */
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.revoke[0], 0x20u);           /* revocation still updated */
    ASSERT_EQ_INT(g_fx.secver[0], 0x00u);           /* security version suppressed */
}

/* ------------------------------------------------------------------ */
/* Signature posture registers (manifest_security_control bits 4 / 5)  */
/* ------------------------------------------------------------------ */

TEST(test_commit_ors_in_the_signature_posture_registers)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_SIGNATURE_COHORT_ENFORCE] = 0x01u;   /* ROOT demands classical */
    buf[OCA_OFF_SIGNATURE_CLASS_REVOKE]   = 0x02u;   /* revoke RSA-4096 class */
    test_fixture_reset();
    g_fx.cohort[1] = 0x02u;                          /* prior verifier-key posture */
    g_fx.class_revoke[0] = 0x04u;                    /* device already revoked P-256 */
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.cohort[0], 0x01u);            /* manifest value OR-ed in */
    ASSERT_EQ_INT(g_fx.cohort[1], 0x02u);            /* prior posture retained */
    ASSERT_EQ_INT(g_fx.class_revoke[0], 0x06u);      /* both classes now revoked */
}

TEST(test_commit_disable_cohort_enforce_only)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_SIGNATURE_COHORT_ENFORCE] = 0x01u;
    buf[OCA_OFF_SIGNATURE_CLASS_REVOKE]   = 0x02u;
    toc_put_u16(buf + OCA_OFF_MANIFEST_SECURITY_CONTROL,
                OCA_SECURITY_CONTROL_COHORT_ENFORCE_DISABLE_BIT);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.cohort[0], 0x00u);            /* suppressed */
    ASSERT_EQ_INT(g_fx.class_revoke[0], 0x02u);      /* the other still committed */
}

TEST(test_commit_disable_class_revoke_only)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_SIGNATURE_COHORT_ENFORCE] = 0x01u;
    buf[OCA_OFF_SIGNATURE_CLASS_REVOKE]   = 0x02u;
    toc_put_u16(buf + OCA_OFF_MANIFEST_SECURITY_CONTROL,
                OCA_SECURITY_CONTROL_CLASS_REVOKE_DISABLE_BIT);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.cohort[0], 0x01u);
    ASSERT_EQ_INT(g_fx.class_revoke[0], 0x00u);      /* suppressed */
}

/* The regression guard for the field's 1 -> 2 byte widening. Bits 4 and 5 live
 * in the low byte, so a stale single-byte read still decodes them; what it
 * cannot see is anything in the HIGH byte. Setting a high-byte bit and
 * requiring every low-byte-driven update to still happen pins the read width
 * without depending on a bit the format has not yet assigned. */
TEST(test_manifest_security_control_is_read_as_a_u16)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    set_revoke_bit(buf, 5);
    buf[OCA_OFF_MANIFEST_SECURITY_VERSION] = 0x04u;
    buf[OCA_OFF_SIGNATURE_COHORT_ENFORCE] = 0x01u;
    buf[OCA_OFF_SIGNATURE_CLASS_REVOKE]   = 0x02u;
    /* Reserved high-byte bits set; every disable bit [5:0] clear. */
    toc_put_u16(buf + OCA_OFF_MANIFEST_SECURITY_CONTROL, 0xFF00u);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.revoke[0], 0x20u);
    ASSERT_EQ_INT(g_fx.secver[0], 0x04u);
    ASSERT_EQ_INT(g_fx.cohort[0], 0x01u);
    ASSERT_EQ_INT(g_fx.class_revoke[0], 0x02u);
}

/* An unwired posture callback fails the commit rather than silently skipping
 * the fold-in — the same fail-closed schedule the other device-state slots use. */
TEST(test_commit_without_posture_callbacks_is_unavailable)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.set_signature_cohort_enforce = 0;
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
}

/* The callbacks oca_commit_security_state() calls, in the order it calls them,
 * and the index COMMIT_CALLBACK_COUNT that stands for a missing table. */
#define COMMIT_CALLBACK_COUNT 8u

/* Unwire one commit callback, by its index in the list above. */
static void unwire_commit_callback(oca_callbacks_t *cb, unsigned which)
{
    switch (which) {
        case 0u: cb->get_root_key_revocation      = 0; break;
        case 1u: cb->set_root_key_revocation      = 0; break;
        case 2u: cb->get_security_version         = 0; break;
        case 3u: cb->set_security_version         = 0; break;
        case 4u: cb->get_signature_cohort_enforce = 0; break;
        case 5u: cb->set_signature_cohort_enforce = 0; break;
        case 6u: cb->get_signature_class_revoke   = 0; break;
        case 7u: cb->set_signature_class_revoke   = 0; break;
        default: break;
    }
}

/* Every callback the commit calls fails closed when unwired — unwired after a
 * validation that needed the readers, so the commit is the code under test —
 * and so does a missing table. A writer missing from the first register's pair
 * stops the commit before anything is written. */
TEST(test_commit_without_any_one_callback_is_unavailable)
{
    for (unsigned which = 0u; which <= COMMIT_CALLBACK_COUNT; ++which) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_secure_manifest(buf);
        test_fixture_reset();
        oca_callbacks_t cb;
        build_devstate_cb(&cb, buf);
        oca_validation_context_t ctx = verified_for(buf, &cb);
        unwire_commit_callback(&cb, which);
        g_fx.set_calls = 0;

        const oca_callbacks_t *table = (which == COMMIT_CALLBACK_COUNT) ? 0 : &cb;
        ASSERT_EQ_INT(oca_commit_security_state(buf, table, &ctx),
                      OCA_FAIL_CALLBACK_UNAVAILABLE);
        if (which <= 1u || which == COMMIT_CALLBACK_COUNT) {
            ASSERT_EQ_INT(g_fx.set_calls, 0);
        }
    }
}

/* ------------------------------------------------------------------ */
/* signature_class_revoke group codes                                  */
/* ------------------------------------------------------------------ */

TEST(test_intact_group_codes_are_accepted)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    ASSERT_EQ_INT(oca_check_signature_class_group_codes(buf), OCA_OK);

    buf[OCA_OFF_SIGNATURE_CLASS_REVOKE + OCA_CLASS_REVOKE_OFF_CLASSIC_GROUP_CODE] =
        OCA_CLASS_REVOKE_CLASSIC_GROUP_CODE;
    ASSERT_EQ_INT(oca_check_signature_class_group_codes(buf), OCA_OK);

    buf[OCA_OFF_SIGNATURE_CLASS_REVOKE + OCA_CLASS_REVOKE_OFF_PQC_GROUP_CODE] =
        OCA_CLASS_REVOKE_PQC_GROUP_CODE;
    ASSERT_EQ_INT(oca_check_signature_class_group_codes(buf), OCA_OK);
}

TEST(test_a_fragment_of_a_group_code_is_rejected)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];

    /* 0xC0 is most of 0xCA. Accepting it would let a later manifest contribute
     * the remaining bits and complete a group-wide revocation by accumulation. */
    build_minimal_manifest(buf);
    buf[OCA_OFF_SIGNATURE_CLASS_REVOKE + OCA_CLASS_REVOKE_OFF_CLASSIC_GROUP_CODE] = 0xC0u;
    ASSERT_EQ_INT(oca_check_signature_class_group_codes(buf), OCA_FAIL_GROUP_CODE);

    build_minimal_manifest(buf);
    buf[OCA_OFF_SIGNATURE_CLASS_REVOKE + OCA_CLASS_REVOKE_OFF_PQC_GROUP_CODE] = 0x0Cu;
    ASSERT_EQ_INT(oca_check_signature_class_group_codes(buf), OCA_FAIL_GROUP_CODE);

    /* Each group code only means anything in its own byte. */
    build_minimal_manifest(buf);
    buf[OCA_OFF_SIGNATURE_CLASS_REVOKE + OCA_CLASS_REVOKE_OFF_CLASSIC_GROUP_CODE] =
        OCA_CLASS_REVOKE_PQC_GROUP_CODE;
    ASSERT_EQ_INT(oca_check_signature_class_group_codes(buf), OCA_FAIL_GROUP_CODE);
}

/* One signature_class_revoke shape, and the verdict on it. */
typedef struct {
    uint8_t      classic_classes;
    uint8_t      classic_code;
    uint8_t      pqc_classes;
    uint8_t      pqc_code;
    oca_result_t want;
} class_revoke_case_t;

/* Write a case's four bytes into a minimal manifest's signature_class_revoke. */
static void set_class_revoke(uint8_t *buf, const class_revoke_case_t *c)
{
    uint8_t *field = buf + OCA_OFF_SIGNATURE_CLASS_REVOKE;
    field[OCA_CLASS_REVOKE_OFF_CLASSIC_CLASSES]    = c->classic_classes;
    field[OCA_CLASS_REVOKE_OFF_CLASSIC_GROUP_CODE] = c->classic_code;
    field[OCA_CLASS_REVOKE_OFF_PQC_CLASSES]        = c->pqc_classes;
    field[OCA_CLASS_REVOKE_OFF_PQC_GROUP_CODE]     = c->pqc_code;
}

/* A group whose every defined class bit is set disables the whole group, so it
 * needs that group's code. b27, reserved for FN-DSA, is not a PQC class: it
 * neither completes a group nor keeps one from being complete. */
TEST(test_a_group_disabled_by_its_class_bits_alone_is_rejected)
{
    static const class_revoke_case_t cases[] = {
        { 0xFFu, 0x00u, 0x00u, 0x00u, OCA_FAIL_GROUP_CODE },
        { 0xFFu, 0xCAu, 0x00u, 0x00u, OCA_OK },
        { 0x7Fu, 0x00u, 0x00u, 0x00u, OCA_OK },
        { 0xFEu, 0x00u, 0x00u, 0x00u, OCA_OK },
        { 0xFFu, 0x00u, 0x00u, 0xACu, OCA_FAIL_GROUP_CODE },  /* other group's code */
        { 0x00u, 0x00u, 0xF7u, 0x00u, OCA_FAIL_GROUP_CODE },
        { 0x00u, 0x00u, 0xFFu, 0x00u, OCA_FAIL_GROUP_CODE },  /* with b27 */
        { 0x00u, 0x00u, 0xF7u, 0xACu, OCA_OK },
        { 0x00u, 0x00u, 0x77u, 0x00u, OCA_OK },               /* no b31 */
        { 0x00u, 0x00u, 0xF3u, 0x00u, OCA_OK },               /* no b26 */
        { 0x00u, 0x00u, 0x08u, 0x00u, OCA_OK },               /* b27 alone */
    };
    for (unsigned i = 0u; i < sizeof cases / sizeof cases[0]; ++i) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_minimal_manifest(buf);
        set_class_revoke(buf, &cases[i]);
        ASSERT_EQ_INT(oca_check_signature_class_group_codes(buf), cases[i].want);
    }
}

/* The check is ungated and cheap, so it must run before anything consults the
 * device. Observing that no identity callback fired pins the ordering. */
TEST(test_a_bad_group_code_is_caught_before_any_device_read)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_SIGNATURE_CLASS_REVOKE + OCA_CLASS_REVOKE_OFF_CLASSIC_GROUP_CODE] = 0x01u;
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.get_identity_bytes = fixed_identity_cb;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                  OCA_FAIL_GROUP_CODE);
    ASSERT_EQ_INT(g_fx.identity_calls, 0);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
}

/* oca_commit_security_state() is public and burns fuses, so it repeats the
 * group-code check rather than trusting that a caller composed it. */
TEST(test_commit_refuses_a_fragmented_group_code)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_SIGNATURE_CLASS_REVOKE + OCA_CLASS_REVOKE_OFF_PQC_GROUP_CODE] = 0xA0u;
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_FAIL_GROUP_CODE);
    ASSERT_EQ_INT(g_fx.class_revoke[0], 0x00u);   /* nothing written */
}

/* The same for a group disabled by its class bits alone. */
TEST(test_commit_refuses_a_group_disabled_by_its_class_bits_alone)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_SIGNATURE_CLASS_REVOKE + OCA_CLASS_REVOKE_OFF_PQC_CLASSES] =
        OCA_CLASS_REVOKE_PQC_DEFINED_CLASSES;
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_FAIL_GROUP_CODE);
    ASSERT_EQ_INT(g_fx.class_revoke[3], 0x00u);   /* nothing written */
}

/* ------------------------------------------------------------------ */
/* Crypto field sizes                                                  */
/* ------------------------------------------------------------------ */

/* The crypto-field-size check against a determination of @p buf on a part that
 * does not enforce secure boot itself, so the manifest's own bit decides. */
static oca_result_t check_sizes(const uint8_t *buf)
{
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_inactive_cb;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    return oca_check_signing_description(buf, &cb, &ctx);
}

TEST(test_consistent_crypto_field_sizes_are_accepted)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);          /* raw RSA-3072: 384 / 388 */
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);

    /* Raw ECDSA P-256: a 64-byte signature and a 65-byte SEC1 point. */
    buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ECDSA_P256_SHA256;
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 64u);
    toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 65u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);

    /* DER ECDSA: the size field carries the algorithm MAXIMUM, not the actual
     * length, because it sits inside the region its own signature covers. */
    buf[OCA_OFF_SIGNATURE_ENCODING] = OCA_ENCODING_DER;
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 72u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);
}

TEST(test_inconsistent_crypto_field_sizes_are_rejected)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];

    /* Zero is never a valid size. */
    build_secure_manifest(buf);
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 0u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);

    /* Larger than the field it bounds. */
    build_secure_manifest(buf);
    toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, OCA_LEN_PUBLIC_KEY + 1u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);

    /* Right shape, wrong algorithm: 384 is the RSA signature length. */
    build_secure_manifest(buf);
    buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ECDSA_P256_SHA256;
    ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);

    /* DER is not defined for an RSA signature — it is a bare integer. */
    build_secure_manifest(buf);
    buf[OCA_OFF_SIGNATURE_ENCODING] = OCA_ENCODING_DER;
    ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);

    /* A DER ECDSA size that is the ACTUAL length rather than the maximum. */
    build_secure_manifest(buf);
    buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ECDSA_P256_SHA256;
    buf[OCA_OFF_SIGNATURE_ENCODING] = OCA_ENCODING_DER;
    toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 65u);
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 70u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);
}

TEST(test_ecdsa_p384_crypto_field_sizes_are_accepted)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);

    /* Raw ECDSA P-384: a 96-byte signature and a 97-byte SEC1 point. */
    buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ECDSA_P384_SHA384;
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 96u);
    toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 97u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);

    /* DER: the size field carries the P-384 maximum. */
    buf[OCA_OFF_SIGNATURE_ENCODING] = OCA_ENCODING_DER;
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 104u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);
}

/* Sets an ECDSA P-384 description on a secure manifest: the signature's
 * encoding and size, and the raw key's size. */
static void describe_ecdsa_p384(uint8_t *buf, oca_encoding_t signature_encoding,
                                uint16_t signature_size, uint16_t public_key_size)
{
    build_secure_manifest(buf);
    buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ECDSA_P384_SHA384;
    buf[OCA_OFF_SIGNATURE_ENCODING] = (uint8_t)signature_encoding;
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, signature_size);
    toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, public_key_size);
}

TEST(test_ecdsa_p384_inconsistent_crypto_field_sizes_are_rejected)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];

    /* The P-256 sizes, together and one at a time. */
    describe_ecdsa_p384(buf, OCA_ENCODING_RAW, 64u, 65u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);
    describe_ecdsa_p384(buf, OCA_ENCODING_RAW, 64u, 97u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);
    describe_ecdsa_p384(buf, OCA_ENCODING_RAW, 96u, 65u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);

    /* A DER size that is an actual length, or the P-256 maximum, rather than
     * the P-384 maximum. */
    describe_ecdsa_p384(buf, OCA_ENCODING_DER, 102u, 97u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);
    describe_ecdsa_p384(buf, OCA_ENCODING_DER, 72u, 97u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);

    /* DER is not defined for an EC public key. */
    describe_ecdsa_p384(buf, OCA_ENCODING_RAW, 96u, 97u);
    buf[OCA_OFF_PUBLIC_KEY_ENCODING] = OCA_ENCODING_DER;
    ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);

    /* The P-384 sizes under the P-256 type. */
    if (CFG_ECDSA_P256) {
        describe_ecdsa_p384(buf, OCA_ENCODING_RAW, 96u, 97u);
        buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ECDSA_P256_SHA256;
        ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);
    }
}

/* The signing description is a Secure-Boot-only field, validated only when
 * secure boot is in force. A non-secure manifest's description is ignored —
 * even a class it names, and even a description that is nonsense. */
TEST(test_crypto_field_sizes_ignored_on_a_non_secure_manifest)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);

    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x02u;   /* classic named, enforced bit clear */
    buf[OCA_OFF_SIGNATURE_TYPE] = 0xF0u;
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 0u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);
}

/* When the device enforces secure boot the same description is in use, so it
 * is validated even though the manifest's own enforced bit is clear. */
TEST(test_crypto_field_sizes_engage_when_the_device_enforces_secure_boot)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_active_cb;

    build_secure_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x02u;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_signing_description(buf, &cb, &ctx), OCA_OK);

    buf[OCA_OFF_SIGNATURE_TYPE] = 0xF0u;
    ASSERT_EQ_INT(oca_check_signing_description(buf, &cb, &ctx),
                  OCA_FAIL_ALGORITHM_NOT_ENABLED);
}

TEST(test_crypto_field_sizes_refuse_an_undetermined_context)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_check_signing_description(buf, NULL, &ctx),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
    ASSERT_EQ_INT(oca_check_signing_description(buf, NULL, NULL),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
}

/* ---- signature-class control (secure_boot_control bits 2:1) ---- */

/* A manifest that demands verification while naming no signature class to
 * verify with describes a policy nothing can satisfy. Rejected at the
 * determination — the one place the effective secure-boot state and the class
 * bits are read together. */
TEST(test_secure_boot_with_no_signature_class_is_rejected)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x01u;   /* enforced, neither class */
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
}

/* Secure boot put in force by the DEVICE, with the manifest enable bit clear,
 * demands a class selection just the same: the requirement is about the
 * effective state, not about which input established it. */
TEST(test_device_enabled_secure_boot_with_no_class_is_rejected)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);            /* control = 0x00, fields zeroed */
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_active_cb;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
}

/* The rejection leaves the context UNSETTLED — determined stays FALSE — so a
 * hand-composed sequence that ignores the failure cannot proceed: every gated
 * check refuses an undetermined context. */
TEST(test_class_rejection_leaves_the_context_unsettled)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x01u;
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    g_fx.sig_calls = 0;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
    ASSERT_TRUE(ctx.secure_boot_determined != OCA_SECURE_TRUE);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
}

/* The determination records WHICH classes the manifest is verified by, in the
 * same consultation that decided secure boot itself. */
TEST(test_determination_records_the_enforced_signature_classes)
{
    uint8_t classic[OCA_CLASSIC_BODY_SIZE];
    static uint8_t pqc[OCA_PQC_BODY_SIZE];
    oca_validation_context_t ctx;

    build_secure_manifest(classic);         /* control = 0x03: classic only */
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(classic, NULL, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.secure_boot_enforce_classic == OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_enforce_pqc != OCA_SECURE_TRUE);

    /* The PQC flag is recordable only on a body whose variant carries PQC
     * fields — a PQC class bit on a classic body is the determination's own
     * rejection, exercised separately. */
    build_secure_pqc_manifest(pqc, 0x05u);
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(pqc, NULL, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.secure_boot_enforce_classic != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_enforce_pqc == OCA_SECURE_TRUE);

    build_secure_pqc_manifest(pqc, 0x07u);
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(pqc, NULL, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.secure_boot_enforce_classic == OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_enforce_pqc == OCA_SECURE_TRUE);
}

/* The determination decides the variant class ONCE and records it as a
 * complementary pair: exactly one TRUE in any settled context, and always
 * opposite patterns of each other. Asserted for exact patterns on both
 * variants, which pins both invariants at their only writer. */
TEST(test_determination_records_the_manifest_variant_pair)
{
    uint8_t classic[OCA_CLASSIC_BODY_SIZE];
    static uint8_t pqc[OCA_PQC_BODY_SIZE];
    oca_validation_context_t ctx;

    build_secure_manifest(classic);
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(classic, NULL, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.manifest_is_classic == OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.manifest_is_pqc == OCA_SECURE_FALSE);

    build_secure_pqc_manifest(pqc, 0x05u);
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(pqc, NULL, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.manifest_is_pqc == OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.manifest_is_classic == OCA_SECURE_FALSE);
}

/* The record is a reference, not a cache: the confirm every gated check runs
 * re-derives the variant class and refuses a record that no longer describes
 * the body — or that is not a complementary pair at all. */
TEST(test_gated_checks_refuse_a_moved_or_incoherent_variant_record)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    test_fixture_reset();
    g_authorize_calls = 0;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t good = determined_for(buf, &cb);
    g_authorize_calls = 0;
    g_fx.sig_calls = 0;

    /* A coherent pair claiming PQC — on a classical body. */
    oca_validation_context_t moved = good;
    moved.manifest_is_classic = OCA_SECURE_FALSE;
    moved.manifest_is_pqc     = OCA_SECURE_TRUE;
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &moved),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);

    /* The complement invariant violated: both claim true. */
    oca_validation_context_t incoherent = good;
    incoherent.manifest_is_pqc = OCA_SECURE_TRUE;
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &incoherent),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);

    ASSERT_EQ_INT(g_fx.sig_calls, 0);
    ASSERT_EQ_INT(g_authorize_calls, 0);
}

/* The determination refuses to RECORD a PQC enforcement no field can satisfy:
 * a classic body with the PQC class bit never settles a context, so a context
 * claiming enforce_pqc on a classic manifest is unrepresentable through the
 * library's own writer — every PQC code path downstream is variant-gated at
 * the source, not just at its own guard. */
TEST(test_determination_refuses_a_pqc_class_on_a_classic_variant)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x05u;    /* pqc named on OCAC */
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, NULL, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
    ASSERT_TRUE(ctx.secure_boot_determined != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_enforce_pqc != OCA_SECURE_TRUE);
}

/* secure_boot_pqc on a variant with no PQC fields is a format violation
 * regardless of secure-boot state — with the enable bit clear and set alike. */
TEST(test_pqc_class_bit_on_a_classic_manifest_is_rejected)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x04u;    /* secure boot OFF */
    ASSERT_EQ_INT(oca_check_signature_class_variant(buf),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x05u;    /* secure boot ON */
    ASSERT_EQ_INT(oca_check_signature_class_variant(buf),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
}

TEST(test_pqc_class_bit_is_permitted_on_a_pqc_manifest)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    memset(buf, 0, sizeof buf);
    memcpy(buf, "OCAP", 4);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x04u;
    ASSERT_EQ_INT(oca_check_signature_class_variant(buf), OCA_OK);
}

/* A PQC-only manifest (bit1 clear) zeroes its classical crypto description;
 * the classical size rules must not fire on fields the manifest never uses. */
TEST(test_pqc_only_manifest_passes_size_check_with_zeroed_classical_fields)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);       /* enforced + pqc only */
    buf[OCA_OFF_SIGNATURE_TYPE] = 0x00u;
    buf[OCA_OFF_SIGNATURE_ENCODING] = 0x00u;
    buf[OCA_OFF_PUBLIC_KEY_ENCODING] = 0x00u;
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 0u);
    toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 0u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);
}

TEST(test_ml_dsa_87_description_passes_the_size_check)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);       /* pqc only */
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);
    build_secure_pqc_manifest(buf, 0x07u);       /* hybrid */
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);
}

/* ML-DSA-87 is the only PQC algorithm this build enables. The format's other
 * parameter sets and the integrator values are not enabled; an unset type, the
 * classical code points and the values held for FN-DSA are reserved. Alike in a
 * PQC-only and a hybrid manifest. */
TEST(test_pqc_description_accepts_only_ml_dsa_87)
{
    static const uint8_t not_enabled[] = {
        0x31u, 0x32u, 0x51u, 0x52u, 0x53u, 0x54u, 0x55u, 0x56u, 0xF0u, 0xFFu,
    };
    static const uint8_t reserved[] = {
        0x00u, 0x01u, 0x05u, 0x30u, 0x34u, 0x41u, 0x42u, 0x50u, 0x57u, 0xEFu,
    };
    static const uint8_t controls[] = { 0x05u, 0x07u };
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    for (size_t c = 0u; c < sizeof controls / sizeof controls[0]; ++c) {
        for (size_t i = 0u; i < sizeof not_enabled / sizeof not_enabled[0]; ++i) {
            build_secure_pqc_manifest(buf, controls[c]);
            buf[OCA_PQC_OFF_SIGNATURE_TYPE] = not_enabled[i];
            ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_ALGORITHM_NOT_ENABLED);
        }
        for (size_t i = 0u; i < sizeof reserved / sizeof reserved[0]; ++i) {
            build_secure_pqc_manifest(buf, controls[c]);
            buf[OCA_PQC_OFF_SIGNATURE_TYPE] = reserved[i];
            ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_ALGORITHM_RESERVED);
        }
    }
}

/* An encoding value and how a description carrying it is refused. */
typedef struct {
    uint8_t      value;
    oca_result_t refused_with;
} refused_encoding_t;

/* FIPS 204 defines no bare ASN.1 structure for an ML-DSA key or signature, so
 * the format reserves DER for PQC and each encoding must be raw. An integrator
 * encoding is one the format defines and this library never enables. */
TEST(test_pqc_description_requires_raw_encodings)
{
    static const refused_encoding_t refused[] = {
        { 0x00u,            OCA_FAIL_ALGORITHM_RESERVED },
        { OCA_ENCODING_DER, OCA_FAIL_ALGORITHM_RESERVED },
        { 0x03u,            OCA_FAIL_ALGORITHM_RESERVED },
        { 0xEFu,            OCA_FAIL_ALGORITHM_RESERVED },
        { 0xF0u,            OCA_FAIL_ALGORITHM_NOT_ENABLED },
        { 0xFFu,            OCA_FAIL_ALGORITHM_NOT_ENABLED },
    };
    static const unsigned fields[] = {
        OCA_PQC_OFF_SIGNATURE_ENCODING, OCA_PQC_OFF_PUBLIC_KEY_ENCODING,
    };
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    for (size_t f = 0u; f < sizeof fields / sizeof fields[0]; ++f) {
        for (size_t i = 0u; i < sizeof refused / sizeof refused[0]; ++i) {
            build_secure_pqc_manifest(buf, 0x05u);
            buf[fields[f]] = refused[i].value;
            ASSERT_EQ_INT(check_sizes(buf), refused[i].refused_with);
        }
    }
}

/* Raw ML-DSA-87 sizes are fixed by the parameter set, so any other value is
 * refused — including one that still fits inside its field. */
TEST(test_pqc_size_fields_must_be_the_exact_ml_dsa_87_sizes)
{
    static const uint16_t bad_signature[] = {
        0u, OCA_PQC_ML_DSA_87_SIGNATURE_BYTES - 1u,
        OCA_PQC_ML_DSA_87_SIGNATURE_BYTES + 1u,
        OCA_PQC_LEN_SIGNATURE_PQC, OCA_PQC_LEN_SIGNATURE_PQC + 1u,
    };
    static const uint16_t bad_key[] = {
        0u, OCA_PQC_ML_DSA_87_PUBLIC_KEY_BYTES - 1u,
        OCA_PQC_ML_DSA_87_PUBLIC_KEY_BYTES + 1u,
        OCA_PQC_LEN_PUBLIC_KEY, OCA_PQC_LEN_PUBLIC_KEY + 1u,
    };
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    for (size_t i = 0u; i < sizeof bad_signature / sizeof bad_signature[0]; ++i) {
        build_secure_pqc_manifest(buf, 0x05u);
        toc_put_u16(buf + OCA_PQC_OFF_SIGNATURE_SIZE, bad_signature[i]);
        ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);
    }
    for (size_t i = 0u; i < sizeof bad_key / sizeof bad_key[0]; ++i) {
        build_secure_pqc_manifest(buf, 0x05u);
        toc_put_u16(buf + OCA_PQC_OFF_PUBLIC_KEY_SIZE, bad_key[i]);
        ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);
    }
}

/* A classic-only OCAP manifest never uses its PQC description, so the PQC
 * rules do not fire on it. */
TEST(test_pqc_description_is_ignored_when_the_pqc_class_is_off)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x03u);
    buf[OCA_PQC_OFF_SIGNATURE_TYPE] = 0xF0u;
    buf[OCA_PQC_OFF_SIGNATURE_ENCODING] = OCA_ENCODING_DER;
    toc_put_u16(buf + OCA_PQC_OFF_SIGNATURE_SIZE, 1u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);
}

/* The signature-algorithm lookups these tests call compile out with secure
 * boot. */
#if CFG_SECURE_BOOT
/* Every signature_type value the format defines, per class, written out value
 * by value from its signature_type tables rather than as ranges, so a range
 * comparison in the library cannot hide an off-by-one. */
static int format_defines_signature(oca_key_algorithm_t family, oca_primitive_type_t type)
{
    static const uint8_t classical[] = {
        0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x0Au, 0x0Bu,
    };
    static const uint8_t pqc[] = {
        0x31u, 0x32u, 0x33u, 0x51u, 0x52u, 0x53u, 0x54u, 0x55u, 0x56u,
    };
    const uint8_t *defined = family == OCA_KEY_ALGO_PQC ? pqc : classical;
    const size_t count = family == OCA_KEY_ALGO_PQC ? sizeof pqc : sizeof classical;
    if (type >= 0xF0u && type <= 0xFFu) {
        return 1;   /* integrator-defined */
    }
    for (size_t i = 0u; i < count; ++i) {
        if (defined[i] == type) {
            return 1;
        }
    }
    return 0;
}

/* Every oca_primitive_type_t value of both classes resolves to exactly one
 * outcome: the algorithms this build enables to their rows, the other defined
 * ones to "not enabled", and the rest, a value wider than the field included,
 * to "reserved". */
TEST(test_every_signature_type_resolves_against_the_format_and_the_build)
{
    static const oca_key_algorithm_t families[] = { OCA_KEY_ALGO_CLASSIC, OCA_KEY_ALGO_PQC };
    for (size_t f = 0u; f < 2u; ++f) {
        for (unsigned value = 0u; value <= 0xFFFFu; ++value) {
            const oca_primitive_type_t type = (oca_primitive_type_t)value;
            oca_result_t status = OCA_OK;
            const oca_signature_algorithm_t *row =
                oca_signature_algorithm(families[f], type, &status);
            const int enabled = families[f] == OCA_KEY_ALGO_PQC
                ? (type == 0x33u && CFG_ML_DSA_87)
                : ((type == 0x01u && CFG_RSA) || (type == 0x05u && CFG_ECDSA_P256)
                   || (type == 0x06u && CFG_ECDSA_P384));
            if (enabled) {
                ASSERT_EQ_INT(status, OCA_OK);
                ASSERT_TRUE(row != NULL && row->type == type);
            } else {
                ASSERT_TRUE(row == NULL);
                ASSERT_EQ_INT(status, format_defines_signature(families[f], type)
                                      ? OCA_FAIL_ALGORITHM_NOT_ENABLED
                                      : OCA_FAIL_ALGORITHM_RESERVED);
            }
        }
    }
}

/* Asserts a signature algorithm has a row exactly when the build enables it.
 * Returns the row, or NULL when there is none to inspect. */
static const oca_signature_algorithm_t *row_if_enabled(oca_key_algorithm_t family,
                                                       oca_primitive_type_t type,
                                                       int enabled)
{
    oca_result_t status = OCA_OK;
    const oca_signature_algorithm_t *row = oca_signature_algorithm(family, type, &status);
    ASSERT_EQ_INT(status, enabled ? OCA_OK : OCA_FAIL_ALGORITHM_NOT_ENABLED);
    ASSERT_TRUE((row != NULL) == (enabled != 0));
    return row;
}

/* Each row the build enables carries the format's encoded lengths, and the DER
 * rules the build chooses; an algorithm it leaves off has no row. A row's DER
 * rules and the hash it signs a digest of are bytes, so on an ABI that aligns
 * a uint16_t to two bytes a row is 10 bytes. */
TEST(test_signature_rows_carry_the_format_encoded_lengths)
{
    ASSERT_EQ_INT(sizeof(oca_signature_algorithm_t), 10);

    const oca_signature_algorithm_t *rsa =
        row_if_enabled(OCA_KEY_ALGO_CLASSIC, 0x01u, CFG_RSA);
    if (rsa != NULL) {
        ASSERT_EQ_INT(rsa->public_key_raw, 388);
        ASSERT_EQ_INT(rsa->signature_raw, 384);
        ASSERT_EQ_INT(rsa->public_key_der,
                      CFG_DER_RSA ? OCA_DER_ENABLED : OCA_DER_DISABLED);
        ASSERT_EQ_INT(rsa->signature_der, OCA_DER_UNDEFINED);
        ASSERT_EQ_INT(rsa->digest_type, OCA_HASH_TYPE_SHA2_256);
        ASSERT_EQ_INT(oca_signature_digest_size(rsa), 32);
    }

    const oca_signature_algorithm_t *ecdsa =
        row_if_enabled(OCA_KEY_ALGO_CLASSIC, 0x05u, CFG_ECDSA_P256);
    if (ecdsa != NULL) {
        ASSERT_EQ_INT(ecdsa->public_key_raw, 65);
        ASSERT_EQ_INT(ecdsa->signature_raw, 64);
        ASSERT_EQ_INT(ecdsa->public_key_der, OCA_DER_UNDEFINED);
        ASSERT_EQ_INT(ecdsa->signature_der,
                      CFG_DER_ECDSA ? OCA_DER_ENABLED : OCA_DER_DISABLED);
        ASSERT_EQ_INT(ecdsa->signature_der_max, 72);
        ASSERT_EQ_INT(ecdsa->digest_type, OCA_HASH_TYPE_SHA2_256);
        ASSERT_EQ_INT(oca_signature_digest_size(ecdsa), 32);
    }

    const oca_signature_algorithm_t *ecdsa_p384 =
        row_if_enabled(OCA_KEY_ALGO_CLASSIC, 0x06u, CFG_ECDSA_P384);
    if (ecdsa_p384 != NULL) {
        ASSERT_EQ_INT(ecdsa_p384->public_key_raw, 97);
        ASSERT_EQ_INT(ecdsa_p384->signature_raw, 96);
        ASSERT_EQ_INT(ecdsa_p384->public_key_der, OCA_DER_UNDEFINED);
        ASSERT_EQ_INT(ecdsa_p384->signature_der,
                      CFG_DER_ECDSA ? OCA_DER_ENABLED : OCA_DER_DISABLED);
        ASSERT_EQ_INT(ecdsa_p384->signature_der_max, 104);
        ASSERT_EQ_INT(ecdsa_p384->digest_type, OCA_HASH_TYPE_SHA2_384);
        ASSERT_EQ_INT(oca_signature_digest_size(ecdsa_p384), 48);
    }

    const oca_signature_algorithm_t *ml_dsa =
        row_if_enabled(OCA_KEY_ALGO_PQC, 0x33u, CFG_ML_DSA_87);
    if (ml_dsa != NULL) {
        ASSERT_EQ_INT(ml_dsa->public_key_raw, 2592);
        ASSERT_EQ_INT(ml_dsa->signature_raw, 4627);
        ASSERT_EQ_INT(ml_dsa->public_key_der, OCA_DER_UNDEFINED);
        ASSERT_EQ_INT(ml_dsa->signature_der, OCA_DER_UNDEFINED);
        ASSERT_EQ_INT(ml_dsa->digest_type, 0);
        ASSERT_EQ_INT(oca_signature_digest_size(ml_dsa), 0);
    }
}

/* The digest a signature row signs is sized by the format's rule for its hash.
 * A row that names no hash, a reserved one, or one wider than the digest
 * buffers has no digest the library can hand over. */
TEST(test_a_signature_rows_digest_is_sized_by_its_hash)
{
    static const struct {
        uint8_t digest_type;
        size_t  want;
    } rows[] = {
        { 0x00u, 0u },    /* signs the message itself */
        { 0x01u, 32u },   /* SHA2-256 */
        { 0x02u, 48u },   /* SHA2-384 */
        { 0x03u, 0u },    /* SHA2-512: wider than the buffers */
        { 0x04u, 32u },   /* SHA3-256 */
        { 0x05u, 48u },   /* SHA3-384 */
        { 0x08u, 0u },    /* SHAKE256-512: wider than the buffers */
        { 0x09u, 0u },    /* reserved */
        { 0xFFu, 0u },
    };
    for (size_t i = 0u; i < sizeof rows / sizeof rows[0]; ++i) {
        oca_signature_algorithm_t row;
        memset(&row, 0, sizeof row);
        row.digest_type = rows[i].digest_type;
        ASSERT_EQ_INT(oca_signature_digest_size(&row), rows[i].want);
    }
}

/* Fill a description with a pattern no check would leave behind, so a field
 * the description check did not write is seen. */
static void scribble_description(oca_class_description_t *description)
{
    memset(description, 0xA5, sizeof *description);
}

/* Whether a blob names nothing: no bytes, no length, no algorithm. */
static int blob_is_empty(const oca_crypto_blob_t *blob)
{
    return blob->bytes == NULL && blob->field_length == 0u && blob->length == 0u
        && blob->kind == 0u && blob->encoding == 0u && blob->primitive_type == 0u
        && blob->key_algorithm == 0u;
}

/* Assert one blob is the given field as the description check validated it. */
static void assert_blob(const oca_crypto_blob_t *blob, const uint8_t *bytes,
                        size_t field_length, size_t length, oca_blob_kind_t kind,
                        oca_primitive_type_t primitive, oca_key_algorithm_t family)
{
    ASSERT_TRUE(blob->bytes == bytes);
    ASSERT_EQ_INT(blob->field_length, field_length);
    ASSERT_EQ_INT(blob->length, length);
    ASSERT_EQ_INT(blob->kind, kind);
    ASSERT_EQ_INT(blob->encoding, OCA_ENCODING_RAW);
    ASSERT_EQ_INT(blob->primitive_type, primitive);
    ASSERT_EQ_INT(blob->key_algorithm, family);
}

/* The description check hands back the classical key and signature exactly as
 * it validated them, so a caller never reads the signing fields a second
 * time. */
TEST(test_the_classical_description_check_returns_the_blobs_it_validated)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    oca_class_description_t description;
    scribble_description(&description);
    ASSERT_EQ_INT(oca_check_class_description(buf, OCA_KEY_ALGO_CLASSIC, &description), OCA_OK);
    assert_blob(&description.signature, buf + OCA_CLASSIC_OFF_SIGNATURE, OCA_LEN_SIGNATURE,
                384u, OCA_BLOB_SIGNATURE, OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256,
                OCA_KEY_ALGO_CLASSIC);
    assert_blob(&description.public_key, buf + OCA_OFF_PUBLIC_KEY, OCA_LEN_PUBLIC_KEY,
                388u, OCA_BLOB_PUBLIC_KEY, OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256,
                OCA_KEY_ALGO_CLASSIC);
    ASSERT_EQ_INT(description.digest_type, OCA_HASH_TYPE_SHA2_256);
    ASSERT_EQ_INT(description.digest_size, 32);
}

TEST(test_the_pqc_description_check_returns_the_blobs_it_validated)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    oca_class_description_t description;
    scribble_description(&description);
    ASSERT_EQ_INT(oca_check_class_description(buf, OCA_KEY_ALGO_PQC, &description), OCA_OK);
    assert_blob(&description.signature, buf + OCA_PQC_OFF_SIGNATURE_PQC,
                OCA_PQC_LEN_SIGNATURE_PQC, 4627u, OCA_BLOB_SIGNATURE,
                OCA_PRIMITIVE_ML_DSA_87, OCA_KEY_ALGO_PQC);
    assert_blob(&description.public_key, buf + OCA_PQC_OFF_PUBLIC_KEY, OCA_PQC_LEN_PUBLIC_KEY,
                2592u, OCA_BLOB_PUBLIC_KEY, OCA_PRIMITIVE_ML_DSA_87, OCA_KEY_ALGO_PQC);
    ASSERT_EQ_INT(description.digest_type, 0);
    ASSERT_EQ_INT(description.digest_size, 0);
}

/* A description the check refuses leaves both blobs empty, whatever they held
 * before, so a refusal a fault skips past hands a callback no length and no
 * algorithm rather than fields nothing checked. */
TEST(test_a_refused_description_returns_empty_blobs)
{
    static const struct {
        size_t       off;
        uint8_t      value;
        oca_result_t want;
    } refusals[] = {
        { OCA_OFF_MAGIC,              0x00u, OCA_FAIL_MAGIC },
        { OCA_OFF_SIGNATURE_TYPE,     0x00u, OCA_FAIL_ALGORITHM_RESERVED },
        { OCA_OFF_SIGNATURE_ENCODING, 0x00u, OCA_FAIL_ALGORITHM_RESERVED },
        { OCA_OFF_SIGNATURE_SIZE,     0x81u, OCA_FAIL_CRYPTO_FIELD_SIZE },
        { OCA_OFF_PUBLIC_KEY_SIZE + 1u, 0x80u, OCA_FAIL_CRYPTO_FIELD_SIZE },
        { OCA_OFF_PUBLIC_KEY + 388u,  0x01u, OCA_FAIL_CRYPTO_FIELD_SIZE },
    };
    for (size_t i = 0u; i < sizeof refusals / sizeof refusals[0]; ++i) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_secure_manifest(buf);
        buf[refusals[i].off] = refusals[i].value;
        oca_class_description_t description;
        scribble_description(&description);
        ASSERT_EQ_INT(oca_check_class_description(buf, OCA_KEY_ALGO_CLASSIC, &description),
                      refusals[i].want);
        ASSERT_TRUE(blob_is_empty(&description.signature));
        ASSERT_TRUE(blob_is_empty(&description.public_key));
        ASSERT_EQ_INT(description.digest_type, 0);
        ASSERT_EQ_INT(description.digest_size, 0);
    }

    uint8_t classic[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(classic);
    oca_class_description_t description;
    scribble_description(&description);
    ASSERT_EQ_INT(oca_check_class_description(classic, OCA_KEY_ALGO_PQC, &description),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
    ASSERT_TRUE(blob_is_empty(&description.signature));
    ASSERT_TRUE(blob_is_empty(&description.public_key));
}
#endif /* CFG_SECURE_BOOT */

/* A secure manifest signed with an algorithm the build turns off is refused by
 * its signing description, and one signed with an algorithm it keeps passes
 * it. Each variant's half runs when the build keeps that variant. */
TEST(test_a_signature_algorithm_the_build_leaves_off_is_refused)
{
    if (CFG_CLASSIC) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_secure_manifest(buf);
        ASSERT_EQ_INT(check_sizes(buf), CFG_RSA ? OCA_OK : OCA_FAIL_ALGORITHM_NOT_ENABLED);

        build_secure_manifest(buf);
        buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ECDSA_P256_SHA256;
        toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 64u);
        toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 65u);
        ASSERT_EQ_INT(check_sizes(buf), CFG_ECDSA_P256 ? OCA_OK : OCA_FAIL_ALGORITHM_NOT_ENABLED);

        build_secure_manifest(buf);
        buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ECDSA_P384_SHA384;
        toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 96u);
        toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 97u);
        ASSERT_EQ_INT(check_sizes(buf),
                      CFG_ECDSA_P384 ? OCA_OK : OCA_FAIL_ALGORITHM_NOT_ENABLED);
    }
    if (CFG_PQC) {
        static uint8_t pqc[OCA_PQC_BODY_SIZE];
        build_secure_pqc_manifest(pqc, 0x05u);       /* pqc only */
        ASSERT_EQ_INT(check_sizes(pqc),
                      CFG_ML_DSA_87 ? OCA_OK : OCA_FAIL_ALGORITHM_NOT_ENABLED);
    }
}

/* Assert every check a build without secure boot compiles out gives one
 * result for this manifest, callback table and context. */
static void assert_every_left_out_check(const uint8_t *body, const oca_callbacks_t *cb,
                                        oca_validation_context_t *ctx,
                                        oca_result_t expected)
{
    ASSERT_EQ_INT(oca_check_signing_description(body, cb, ctx), expected);
    ASSERT_EQ_INT(oca_check_signature_posture(body, cb, ctx), expected);
    ASSERT_EQ_INT(oca_check_root_key_authorized(body, cb, ctx), expected);
    ASSERT_EQ_INT(oca_check_root_key_revocation(body, cb, ctx), expected);
    ASSERT_EQ_INT(oca_check_security_version(body, cb, ctx), expected);
    ASSERT_EQ_INT(oca_check_signature(body, cb, ctx), expected);
    ASSERT_EQ_INT(oca_commit_security_state(body, cb, ctx), expected);
}

/* Every check that needs secure boot confirms the determination: an unsettled
 * context is refused and secure boot not in force leaves nothing to do, in
 * every build. With secure boot in force, a build that verifies signatures
 * verifies the manifest, and one that declares [secure_boot] disabled, which
 * compiles those checks out, refuses it at each of them without reaching a
 * callback the full check would call. */
TEST(test_a_build_without_secure_boot_refuses_every_check_it_left_out)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    const size_t len = CFG_CLASSIC ? OCA_CLASSIC_BODY_SIZE : OCA_PQC_BODY_SIZE;
    oca_callbacks_t cb;
    oca_validation_context_t ctx;

    if (CFG_CLASSIC) {
        build_minimal_manifest(buf);
    } else {
        build_minimal_pqc_manifest(buf);
        g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
    }
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_active = sb_inactive_cb;
    oca_validation_context_init(&ctx);
    assert_every_left_out_check(buf, &cb, &ctx, OCA_FAIL_SECURE_BOOT_UNDETERMINED);

    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    assert_every_left_out_check(buf, &cb, &ctx, OCA_OK);

    if (CFG_CLASSIC) {
        build_secure_manifest(buf);
    } else {
        build_secure_pqc_manifest(buf, 0x05u);   /* the PQC class alone */
    }
    if (!CFG_SECURE_BOOT) {
        oca_validation_context_init(&ctx);
        ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
        g_authorize_calls = 0;
        assert_every_left_out_check(buf, &cb, &ctx, OCA_FAIL_ALGORITHM_NOT_ENABLED);
        ASSERT_EQ_INT(g_authorize_calls, 0);
        ASSERT_TRUE(ctx.secure_boot_posture_met != OCA_SECURE_TRUE);
        ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    }
    const int verifies = CFG_SECURE_BOOT && (CFG_CLASSIC ? CFG_RSA : CFG_ML_DSA_87);
    g_fx.sig_calls = 0;
    ASSERT_EQ_INT(oca_validate_manifest(buf, len, &cb, NULL),
                  verifies ? OCA_OK : OCA_FAIL_ALGORITHM_NOT_ENABLED);
    ASSERT_EQ_INT(g_fx.sig_calls, verifies ? 1 : 0);
}

/* The classical description admits only the algorithms this build enables.
 * The format's other RSA, ECDSA and EdDSA algorithms and the integrator values
 * are not enabled; an unset type, the gaps between them and a PQC code point
 * are reserved. */
TEST(test_classic_description_accepts_only_supported_primitives)
{
    static const uint8_t not_enabled[] = {
        0x02u, 0x03u, 0x04u, 0x07u, 0x0Au, 0x0Bu, 0xF0u, 0xFFu,
    };
    static const uint8_t reserved[] = { 0x00u, 0x08u, 0x09u, 0x0Cu, 0x33u, 0xEFu };
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    for (size_t i = 0u; i < sizeof not_enabled / sizeof not_enabled[0]; ++i) {
        build_secure_manifest(buf);
        buf[OCA_OFF_SIGNATURE_TYPE] = not_enabled[i];
        ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_ALGORITHM_NOT_ENABLED);
    }
    for (size_t i = 0u; i < sizeof reserved / sizeof reserved[0]; ++i) {
        build_secure_manifest(buf);
        buf[OCA_OFF_SIGNATURE_TYPE] = reserved[i];
        ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_ALGORITHM_RESERVED);
    }
}

/* The classical description admits only the encodings its primitive defines.
 * A value the format reserves, unset included, is refused as reserved, and an
 * integrator encoding as one this library never enables. Each is refused even
 * where its size matches another encoding's rule: an RSA key at any size
 * within the field, which a DER key could be, and an ECDSA signature at the
 * raw or DER size. */
TEST(test_classic_description_accepts_only_defined_encodings)
{
    static const refused_encoding_t refused[] = {
        { 0x00u, OCA_FAIL_ALGORITHM_RESERVED },
        { 0x03u, OCA_FAIL_ALGORITHM_RESERVED },
        { 0xEFu, OCA_FAIL_ALGORITHM_RESERVED },
        { 0xF0u, OCA_FAIL_ALGORITHM_NOT_ENABLED },
        { 0xFFu, OCA_FAIL_ALGORITHM_NOT_ENABLED },
    };
    static const uint16_t ecdsa_sig_sizes[] = { 64u, 72u };
    for (size_t i = 0u; i < sizeof refused / sizeof refused[0]; ++i) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_secure_manifest(buf);
        buf[OCA_OFF_PUBLIC_KEY_ENCODING] = refused[i].value;
        ASSERT_EQ_INT(check_sizes(buf), refused[i].refused_with);

        for (size_t s = 0u; s < sizeof ecdsa_sig_sizes / sizeof ecdsa_sig_sizes[0]; ++s) {
            build_secure_manifest(buf);
            buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ECDSA_P256_SHA256;
            buf[OCA_OFF_SIGNATURE_ENCODING] = refused[i].value;
            toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, ecdsa_sig_sizes[s]);
            toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 65u);
            ASSERT_EQ_INT(check_sizes(buf), refused[i].refused_with);
        }

        /* The encoding is judged before the sizes, so a size that no
         * encoding could carry does not mask it. */
        build_secure_manifest(buf);
        buf[OCA_OFF_SIGNATURE_ENCODING] = refused[i].value;
        toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 0u);
        ASSERT_EQ_INT(check_sizes(buf), refused[i].refused_with);
    }

    /* A DER the format defines for the class, but not for this algorithm, is a
     * description at odds with itself rather than a reserved value. */
    uint8_t mismatched[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(mismatched);
    mismatched[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ECDSA_P256_SHA256;
    mismatched[OCA_OFF_PUBLIC_KEY_ENCODING] = OCA_ENCODING_DER;
    toc_put_u16(mismatched + OCA_OFF_SIGNATURE_SIZE, 64u);
    toc_put_u16(mismatched + OCA_OFF_PUBLIC_KEY_SIZE, 65u);
    ASSERT_EQ_INT(check_sizes(mismatched), OCA_FAIL_CRYPTO_FIELD_SIZE);

    /* The defined encodings still pass: a DER RSA key, and an ECDSA signature
     * in each encoding at its own size. */
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_PUBLIC_KEY_ENCODING] = OCA_ENCODING_DER;
    toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 398u);
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);
    static const oca_encoding_t ecdsa_encodings[] = { OCA_ENCODING_RAW, OCA_ENCODING_DER };
    for (size_t e = 0u; e < 2u; ++e) {
        build_secure_manifest(buf);
        buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ECDSA_P256_SHA256;
        buf[OCA_OFF_SIGNATURE_ENCODING] = (uint8_t)ecdsa_encodings[e];
        toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, ecdsa_sig_sizes[e]);
        toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 65u);
        ASSERT_EQ_INT(check_sizes(buf), OCA_OK);
    }
}

/* A DER encoding the build turns off is refused even for an algorithm it
 * keeps, and one it keeps passes. */
TEST(test_a_der_encoding_the_build_leaves_off_is_refused)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    if (CFG_CLASSIC && CFG_RSA) {
        build_secure_manifest(buf);
        buf[OCA_OFF_PUBLIC_KEY_ENCODING] = OCA_ENCODING_DER;
        toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 398u);
        ASSERT_EQ_INT(check_sizes(buf),
                      CFG_DER_RSA ? OCA_OK : OCA_FAIL_ALGORITHM_NOT_ENABLED);
    }
    if (CFG_CLASSIC && CFG_ECDSA_P256) {
        build_secure_manifest(buf);
        buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ECDSA_P256_SHA256;
        buf[OCA_OFF_SIGNATURE_ENCODING] = OCA_ENCODING_DER;
        toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 72u);
        toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 65u);
        ASSERT_EQ_INT(check_sizes(buf),
                      CFG_DER_ECDSA ? OCA_OK : OCA_FAIL_ALGORITHM_NOT_ENABLED);
    }
    if (CFG_CLASSIC && CFG_ECDSA_P384) {
        build_secure_manifest(buf);
        buf[OCA_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_ECDSA_P384_SHA384;
        buf[OCA_OFF_SIGNATURE_ENCODING] = OCA_ENCODING_DER;
        toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 104u);
        toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 97u);
        ASSERT_EQ_INT(check_sizes(buf),
                      CFG_DER_ECDSA ? OCA_OK : OCA_FAIL_ALGORITHM_NOT_ENABLED);
    }
}

/* A key or signature field: its offset, the size its fixture declares valid,
 * and its width. */
typedef struct {
    size_t off;
    size_t valid;
    size_t width;
} padded_field_t;

/* The classical fields of build_secure_manifest(). */
static const padded_field_t CLASSIC_PADDED_FIELDS[] = {
    { OCA_CLASSIC_OFF_SIGNATURE, 384u, OCA_LEN_SIGNATURE },
    { OCA_OFF_PUBLIC_KEY,        388u, OCA_LEN_PUBLIC_KEY },
};

/* Every field of a hybrid build_secure_pqc_manifest(): signature_classic sits
 * at its PQC-variant offset. */
static const padded_field_t HYBRID_PADDED_FIELDS[] = {
    { OCA_PQC_OFF_SIGNATURE,     384u, OCA_LEN_SIGNATURE },
    { OCA_OFF_PUBLIC_KEY,        388u, OCA_LEN_PUBLIC_KEY },
    { OCA_PQC_OFF_SIGNATURE_PQC, OCA_PQC_ML_DSA_87_SIGNATURE_BYTES,
      OCA_PQC_LEN_SIGNATURE_PQC },
    { OCA_PQC_OFF_PUBLIC_KEY,    OCA_PQC_ML_DSA_87_PUBLIC_KEY_BYTES,
      OCA_PQC_LEN_PUBLIC_KEY },
};

/* Assert the padding rule on @p f of @p buf, a body @p rebuild restores: a
 * non-zero last valid byte is content and accepted, while a non-zero first or
 * last padding byte is refused. */
static void assert_padding_must_be_zero(uint8_t *buf, void (*rebuild)(uint8_t *),
                                        const padded_field_t *f)
{
    rebuild(buf);
    buf[f->off + f->valid - 1u] = 0xA5u;
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);

    rebuild(buf);
    buf[f->off + f->valid] = 0x01u;
    ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);

    rebuild(buf);
    buf[f->off + f->width - 1u] = 0x80u;
    ASSERT_EQ_INT(check_sizes(buf), OCA_FAIL_CRYPTO_FIELD_SIZE);
}

static void rebuild_secure_manifest(uint8_t *buf)
{
    build_secure_manifest(buf);
}

static void rebuild_hybrid_manifest(uint8_t *buf)
{
    build_secure_pqc_manifest(buf, 0x07u);
}

TEST(test_classic_padding_past_a_declared_size_must_be_zero)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    for (size_t i = 0u; i < sizeof CLASSIC_PADDED_FIELDS / sizeof CLASSIC_PADDED_FIELDS[0];
         ++i) {
        assert_padding_must_be_zero(buf, rebuild_secure_manifest, &CLASSIC_PADDED_FIELDS[i]);
    }
}

TEST(test_hybrid_padding_past_a_declared_size_must_be_zero)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    for (size_t i = 0u; i < sizeof HYBRID_PADDED_FIELDS / sizeof HYBRID_PADDED_FIELDS[0];
         ++i) {
        assert_padding_must_be_zero(buf, rebuild_hybrid_manifest, &HYBRID_PADDED_FIELDS[i]);
    }
}

/* The padding rule belongs to the signing description, so it is skipped with
 * it: for a class the manifest does not enforce, and while secure boot is not
 * in force. */
TEST(test_padding_is_not_judged_for_a_class_or_boot_that_does_not_use_it)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];

    build_secure_pqc_manifest(buf, 0x05u);          /* PQC only */
    buf[OCA_PQC_OFF_SIGNATURE + 384u] = 0x01u;
    buf[OCA_OFF_PUBLIC_KEY + 388u] = 0x01u;
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);

    build_secure_pqc_manifest(buf, 0x03u);          /* classical only */
    buf[OCA_PQC_OFF_SIGNATURE_PQC + OCA_PQC_ML_DSA_87_SIGNATURE_BYTES] = 0x01u;
    buf[OCA_PQC_OFF_PUBLIC_KEY + OCA_PQC_ML_DSA_87_PUBLIC_KEY_BYTES] = 0x01u;
    ASSERT_EQ_INT(check_sizes(buf), OCA_OK);

    uint8_t classic[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(classic);                /* secure boot off */
    classic[OCA_CLASSIC_OFF_SIGNATURE + OCA_LEN_SIGNATURE - 1u] = 0x01u;
    ASSERT_EQ_INT(check_sizes(classic), OCA_OK);
}

/* The first and last byte of every PQC signing field. */
static const unsigned pqc_signing_field_bytes[] = {
    OCA_PQC_OFF_SIGNATURE_TYPE,
    OCA_PQC_OFF_SIGNATURE_ENCODING,
    OCA_PQC_OFF_PUBLIC_KEY_ENCODING,
    OCA_PQC_OFF_PUBLIC_KEY_SELECT,
    OCA_PQC_OFF_PUBLIC_KEY_SELECT + OCA_PQC_LEN_PUBLIC_KEY_SELECT - 1u,
    OCA_PQC_OFF_PUBLIC_KEY,
    OCA_PQC_OFF_PUBLIC_KEY + OCA_PQC_LEN_PUBLIC_KEY - 1u,
    OCA_PQC_OFF_SIGNATURE_PQC,
    OCA_PQC_OFF_SIGNATURE_PQC + OCA_PQC_LEN_SIGNATURE_PQC - 1u,
};

TEST(test_secure_boot_off_ignores_each_dirty_pqc_signing_field)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    for (size_t i = 0u;
         i < sizeof pqc_signing_field_bytes / sizeof pqc_signing_field_bytes[0]; ++i) {
        build_minimal_pqc_manifest(buf);
        buf[pqc_signing_field_bytes[i]] = 0x5Au;
        ASSERT_EQ_INT(oca_check_signature_class_variant(buf), OCA_OK);
    }
}

/* A part that does not enforce secure boot boots a non-secure manifest whatever
 * its signing fields hold, and never exercises them. */
TEST(test_non_secure_manifest_with_populated_signing_fields_validates)
{
    uint8_t classic[OCA_CLASSIC_BODY_SIZE];
    static uint8_t pqc[OCA_PQC_BODY_SIZE];
    oca_callbacks_t cb;
    oca_validation_context_t ctx;

    build_secure_manifest(classic);
    classic[OCA_OFF_SECURE_BOOT_CONTROL] = 0x00u;
    classic[OCA_CLASSIC_OFF_SIGNATURE] = 0x5Au;
    build_devstate_cb(&cb, classic);
    cb.is_secure_boot_active = sb_inactive_cb;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(classic, sizeof classic, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);

    build_secure_pqc_manifest(pqc, 0x07u);
    pqc[OCA_OFF_SECURE_BOOT_CONTROL] = 0x00u;
    pqc[OCA_PQC_OFF_SIGNATURE_PQC] = 0x5Au;
    pqc[OCA_PQC_OFF_SIGNATURE_TYPE] = 0xF0u;    /* not a primitive anything accepts */
    build_devstate_cb(&cb, pqc);
    cb.is_secure_boot_active = sb_inactive_cb;
    g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(pqc, sizeof pqc, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
}

/* The device-enforced route: the manifest leaves secure_boot_enforced clear but
 * names a class, and the part enforces secure boot itself. The signing fields
 * are then in use, so the manifest validates with its signature verified. */
TEST(test_device_enforced_bit_clear_manifest_validates_end_to_end)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x02u;   /* classic named, enforced bit clear */
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_active = sb_active_cb;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sig_calls, 1);
}

/* On that route the signing description is validated exactly as on a manifest
 * asserting secure boot: a PQC class naming RSA's classical code point, which
 * the PQC class reserves, never reaches the verifier. */
TEST(test_device_enforced_bit_clear_manifest_with_a_bad_description_is_refused)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x04u;   /* pqc named, enforced bit clear */
    buf[OCA_PQC_OFF_SIGNATURE_TYPE] = OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_active = sb_active_cb;
    g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                  OCA_FAIL_ALGORITHM_RESERVED);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
}

/* ---- per-class authorization and the hybrid AND ---- */

/* A hybrid manifest consults each class's OWN anchor: two calls, each handed
 * that class's key, select bitmap, and algorithm family, each recorded in its
 * own context flag. */
TEST(test_hybrid_authorization_consults_each_classes_anchor)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    test_fixture_reset();
    g_authorize_calls = 0;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_key_authorized = authorize_capture_cb;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_authorize_calls, 2);
    ASSERT_TRUE(g_auth_algo[0] == OCA_KEY_ALGO_CLASSIC);
    ASSERT_TRUE(g_auth_key_bytes[0] == buf + OCA_OFF_PUBLIC_KEY);
    ASSERT_TRUE(g_auth_select[0] == buf + OCA_OFF_PUBLIC_KEY_SELECT);
    ASSERT_TRUE(g_auth_algo[1] == OCA_KEY_ALGO_PQC);
    ASSERT_TRUE(g_auth_key_bytes[1] == buf + OCA_PQC_OFF_PUBLIC_KEY);
    ASSERT_TRUE(g_auth_select[1] == buf + OCA_PQC_OFF_PUBLIC_KEY_SELECT);
    ASSERT_TRUE(ctx.secure_boot_key_authorized_classic == OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_key_authorized_pqc == OCA_SECURE_TRUE);
}

/* A single-class manifest authorizes one key and leaves the other class's
 * flag unset — the flags say which family vouched, not merely that one did. */
TEST(test_single_class_authorization_leaves_the_other_flag_unset)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    oca_callbacks_t cb;
    oca_validation_context_t ctx;

    build_secure_pqc_manifest(buf, 0x03u);       /* classic only */
    test_fixture_reset();
    g_authorize_calls = 0;
    memset(&cb, 0, sizeof cb);
    cb.is_key_authorized = authorize_capture_cb;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_authorize_calls, 1);
    ASSERT_TRUE(g_auth_algo[0] == OCA_KEY_ALGO_CLASSIC);
    ASSERT_TRUE(ctx.secure_boot_key_authorized_classic == OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_key_authorized_pqc != OCA_SECURE_TRUE);

    build_secure_pqc_manifest(buf, 0x05u);       /* pqc only */
    test_fixture_reset();
    g_authorize_calls = 0;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_authorize_calls, 1);
    ASSERT_TRUE(g_auth_algo[0] == OCA_KEY_ALGO_PQC);
    ASSERT_TRUE(ctx.secure_boot_key_authorized_pqc == OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_key_authorized_classic != OCA_SECURE_TRUE);
}

/* A refused PQC key is the same refusal a refused classical key is, and the
 * flag it would have set stays unset. */
TEST(test_a_refused_pqc_key_fails_authorization)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    test_fixture_reset();
    g_authorize_calls = 0;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_key_authorized = authorize_none_cb;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx),
                  OCA_FAIL_ROOT_KEY_UNAUTHORIZED);
    ASSERT_TRUE(ctx.secure_boot_key_authorized_pqc != OCA_SECURE_TRUE);
}

/* An engaged context in which NO class is enforced can only be composed by
 * hand around the determination's rejection. Both key checks fail closed on
 * it rather than skipping verification — and without consulting a callback. */
TEST(test_key_checks_backstop_a_context_with_no_enforced_class)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x01u;    /* neither class named */
    test_fixture_reset();
    g_authorize_calls = 0;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);

    /* What ignoring the determination's rejection leaves behind: determined
     * and enabled, with neither enforcement recorded. */
    oca_validation_context_t ctx = g_determined_secure;
    ctx.secure_boot_enforce_classic = OCA_SECURE_FALSE;

    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
    ASSERT_EQ_INT(g_authorize_calls, 0);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
    ASSERT_EQ_INT(g_fx.revoke_calls, 0);
    ASSERT_EQ_INT(oca_check_signing_description(buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
    ctx.secure_boot_key_authorized_classic = OCA_SECURE_TRUE;   /* even vouched-for */
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
}

/* A recorded enforcement that disagrees with the manifest's class bits is the
 * same evidence a flipped secure-boot reporter is: something changed between
 * the determination and its use. Refused as STATE_CHANGED, in both checks —
 * this is what keeps one glitched context word from downgrading a hybrid
 * manifest to single-class verification. */
TEST(test_key_checks_refuse_a_record_disagreeing_with_the_class_bits)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);                  /* control = 0x03 */
    test_fixture_reset();
    g_authorize_calls = 0;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = determined_for(buf, &cb);

    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x07u;    /* bits moved under the record */
    g_authorize_calls = 0;
    g_fx.sig_calls = 0;
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
    ASSERT_EQ_INT(g_authorize_calls, 0);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
    ASSERT_EQ_INT(g_fx.revoke_calls, 0);
    ASSERT_EQ_INT(oca_check_signing_description(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
}

/* The authorization comment claims the key blob is built EXACTLY as the
 * signature check will present it, so an anchor can never vouch for one
 * reading of the field while the verifier exercises another. This is that
 * claim as a drift test: every field of the public-key blob each anchor call
 * received must equal the one the matching verify call received — per class,
 * over a hybrid manifest so both classes are pinned. A change to either
 * function's offset or encoding sources that misses its twin fails here. */
TEST(test_authorization_presents_the_key_the_verifier_receives)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    /* The classical key is DER, so it differs from the classical signature and
     * from the PQC key, both raw: a blob built from either wrong offset
     * differs by value instead of coinciding. Both checks hold the description
     * to the build, so the values must be legal; ML-DSA defines no DER, so the
     * PQC signature and key encodings cannot be told apart this way. A DER RSA
     * key declares its own size, so 388 stands. */
    buf[OCA_OFF_PUBLIC_KEY_ENCODING] = OCA_ENCODING_DER;
    test_fixture_reset();
    g_authorize_calls = 0;
    g_verify_fail_enabled = false;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_key_authorized = authorize_capture_cb;
    cb.verify_signature  = verify_capture_cb;
    wire_posture(&cb);
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_authorize_calls, 2);
    ASSERT_EQ_INT(g_fx.sig_calls, 2);

    /* Both checks walk the classes in the same order, so index i is the same
     * class on both sides. */
    for (unsigned i = 0; i < 2u; ++i) {
        ASSERT_TRUE(g_auth_pk_blob[i].bytes == g_verify_pk_blob[i].bytes);
        ASSERT_TRUE(g_auth_pk_blob[i].field_length
                    == g_verify_pk_blob[i].field_length);
        ASSERT_TRUE(g_auth_pk_blob[i].kind == g_verify_pk_blob[i].kind);
        ASSERT_TRUE(g_auth_pk_blob[i].encoding
                    == g_verify_pk_blob[i].encoding);
        ASSERT_TRUE(g_auth_pk_blob[i].primitive_type
                    == g_verify_pk_blob[i].primitive_type);
        ASSERT_TRUE(g_auth_pk_blob[i].key_algorithm
                    == g_verify_pk_blob[i].key_algorithm);
    }
}

/* Hybrid verification is a logical AND over both signatures, each verified
 * with its own class's blobs over the same signed region. */
TEST(test_hybrid_signature_verifies_both_classes)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    test_fixture_reset();
    g_authorize_calls = 0;
    g_verify_fail_enabled = false;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_key_authorized = authorize_any_cb;
    cb.verify_signature  = verify_capture_cb;
    wire_posture(&cb);
    oca_validation_context_t ctx = determined_for(buf, &cb);

    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sig_calls, 2);
    ASSERT_TRUE(g_verify_algo[0] == OCA_KEY_ALGO_CLASSIC);
    ASSERT_TRUE(g_verify_sig_bytes[0] == buf + OCA_PQC_OFF_SIGNATURE);
    ASSERT_TRUE(g_verify_region_len[0] == OCA_PQC_SIGNED_REGION_END);
    ASSERT_TRUE(g_verify_algo[1] == OCA_KEY_ALGO_PQC);
    ASSERT_TRUE(g_verify_sig_bytes[1] == buf + OCA_PQC_OFF_SIGNATURE_PQC);
    ASSERT_TRUE(g_verify_region_len[1] == OCA_PQC_SIGNED_REGION_END);
    ASSERT_TRUE(ctx.secure_boot_authenticated == OCA_SECURE_TRUE);
}

/* ------------------------------------------------------------------ */
/* The digest the verifier is handed                                  */
/*                                                                    */
/* The manifest hash check records the digest its hash callback       */
/* computed, and the signature check hands it to a classical verifier */
/* when it is the digest that verifier's signature is over. These     */
/* tests hold what is handed over, and what never is: the             */
/* manifest_hash field, a digest left from an earlier use of the      */
/* context, and a digest of all zero.                                 */
/* ------------------------------------------------------------------ */

/* Each classical algorithm as a raw description on a secure manifest, the hash
 * it signs a digest of, and whether the build enables it. */
static const struct {
    oca_primitive_type_t type;
    uint16_t             signature_size;
    uint16_t             public_key_size;
    oca_hash_type_t      digest_type;
    int                  enabled;
} CLASSICAL_SIGNERS[] = {
    { OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256, 384u, 388u, OCA_HASH_TYPE_SHA2_256, CFG_RSA },
    { OCA_PRIMITIVE_ECDSA_P256_SHA256, 64u, 65u, OCA_HASH_TYPE_SHA2_256, CFG_ECDSA_P256 },
    { OCA_PRIMITIVE_ECDSA_P384_SHA384, 96u, 97u, OCA_HASH_TYPE_SHA2_384, CFG_ECDSA_P384 },
};
static const size_t CLASSICAL_SIGNER_COUNT =
    sizeof CLASSICAL_SIGNERS / sizeof CLASSICAL_SIGNERS[0];

/* IMPLEMENTED_HASHES is the library's hash table. Every type the library has a
 * row for is listed as enabled, at the row's digest size, and a listed type
 * with no row is one this build leaves off. A hash given a row and left out of
 * the list fails here, where every test that walks the list would skip it. */
TEST(test_the_hash_list_is_the_librarys_hash_table)
{
    for (unsigned type = 0u; type <= 0xFFu; ++type) {
        oca_result_t status = OCA_OK;
        const oca_hash_algorithm_t *row = oca_hash_algorithm((oca_hash_type_t)type, &status);
        const void *listed = NULL;
        for (size_t i = 0u; i < IMPLEMENTED_HASH_COUNT; ++i) {
            if (IMPLEMENTED_HASHES[i].type != type) {
                continue;
            }
            listed = &IMPLEMENTED_HASHES[i];
            if (row != NULL) {
                ASSERT_TRUE(IMPLEMENTED_HASHES[i].enabled);
                ASSERT_EQ_INT(row->digest_size, IMPLEMENTED_HASHES[i].digest_size);
            } else {
                ASSERT_TRUE(!IMPLEMENTED_HASHES[i].enabled);
                ASSERT_EQ_INT(status, OCA_FAIL_ALGORITHM_NOT_ENABLED);
            }
        }
        if (row != NULL) {
            ASSERT_TRUE(listed != NULL);
        }
    }
}

#if CFG_SECURE_BOOT
/* CLASSICAL_SIGNERS is the library's classical signature table, held the same
 * way: each row is listed as enabled with its raw sizes and the hash it signs
 * a digest of, and a listed type with no row is one this build leaves off. */
TEST(test_the_signer_list_is_the_librarys_classical_signature_table)
{
    for (unsigned type = 0u; type <= 0xFFu; ++type) {
        oca_result_t status = OCA_OK;
        const oca_signature_algorithm_t *row =
            oca_signature_algorithm(OCA_KEY_ALGO_CLASSIC, (oca_primitive_type_t)type, &status);
        const void *listed = NULL;
        for (size_t i = 0u; i < CLASSICAL_SIGNER_COUNT; ++i) {
            if (CLASSICAL_SIGNERS[i].type != type) {
                continue;
            }
            listed = &CLASSICAL_SIGNERS[i];
            if (row != NULL) {
                ASSERT_TRUE(CLASSICAL_SIGNERS[i].enabled);
                ASSERT_EQ_INT(row->signature_raw, CLASSICAL_SIGNERS[i].signature_size);
                ASSERT_EQ_INT(row->public_key_raw, CLASSICAL_SIGNERS[i].public_key_size);
                ASSERT_EQ_INT(row->digest_type, CLASSICAL_SIGNERS[i].digest_type);
            } else {
                ASSERT_TRUE(!CLASSICAL_SIGNERS[i].enabled);
                ASSERT_EQ_INT(status, OCA_FAIL_ALGORITHM_NOT_ENABLED);
            }
        }
        if (row != NULL) {
            ASSERT_TRUE(listed != NULL);
        }
    }
}
#endif /* CFG_SECURE_BOOT */

/* Whether the build enables a classical algorithm together with the hash it
 * signs a digest of: the pairs a digest can be handed over for. */
#define CFG_SIGNER_WITH_ITS_HASH \
    ((CFG_SHA2_256 && (CFG_RSA || CFG_ECDSA_P256)) || (CFG_SHA2_384 && CFG_ECDSA_P384))

/* A secure OCA-Classic manifest signed with one classical algorithm, whose
 * manifest hash is of one type and holds pattern_hash()'s digest. */
static void build_signed_manifest(uint8_t *buf, size_t signer, size_t hash)
{
    build_secure_manifest(buf);
    buf[OCA_OFF_SIGNATURE_TYPE] = (uint8_t)CLASSICAL_SIGNERS[signer].type;
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, CLASSICAL_SIGNERS[signer].signature_size);
    toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, CLASSICAL_SIGNERS[signer].public_key_size);
    buf[OCA_OFF_MANIFEST_HASH_TYPE] = (uint8_t)IMPLEMENTED_HASHES[hash].type;
    memset(buf + OCA_CLASSIC_OFF_MANIFEST_HASH, 0, OCA_LEN_HASH_FIELD);
    pattern_digest(buf + OCA_CLASSIC_OFF_MANIFEST_HASH, IMPLEMENTED_HASHES[hash].digest_size);
}

/* The first enabled classical algorithm whose hash the build also enables, as
 * indexes into CLASSICAL_SIGNERS and IMPLEMENTED_HASHES. Returns 0 when the
 * build has no such pair, which CFG_SIGNER_WITH_ITS_HASH rules out. */
static int signer_with_its_hash(size_t *signer, size_t *hash)
{
    for (size_t s = 0u; s < CLASSICAL_SIGNER_COUNT; ++s) {
        for (size_t h = 0u; h < IMPLEMENTED_HASH_COUNT; ++h) {
            if (CLASSICAL_SIGNERS[s].enabled && IMPLEMENTED_HASHES[h].enabled
                && IMPLEMENTED_HASHES[h].type == CLASSICAL_SIGNERS[s].digest_type) {
                *signer = s;
                *hash = h;
                return 1;
            }
        }
    }
    return 0;
}

/* The callbacks a signature check needs: a hash that gives the pattern
 * digest, and a verifier that records what it is handed. */
static void digest_cb(oca_callbacks_t *cb)
{
    test_fixture_reset();
    memset(cb, 0, sizeof *cb);
    cb->hash              = pattern_hash;
    cb->is_key_authorized = authorize_any_cb;
    cb->verify_signature  = verify_capture_cb;
    wire_posture(cb);
    g_verify_fail_enabled = false;
    g_hash_calls = 0;
    memset(g_verify_message, 0, sizeof g_verify_message);
}

/* Whether every byte of a digest buffer is the unwritten mark. */
static int digest_is_unwritten(const uint8_t *digest)
{
    for (size_t i = 0u; i < OCA_MANIFEST_DIGEST_BUFFER_SIZE; ++i) {
        if (digest[i] != OCA_DIGEST_UNWRITTEN_BYTE) {
            return 0;
        }
    }
    return 1;
}

/* Whether a digest is pattern_hash()'s over its first len bytes. */
static int digest_is_the_pattern(const uint8_t *digest, size_t len)
{
    uint8_t want[OCA_HASH_MAX_DIGEST_SIZE];
    pattern_digest(want, sizeof want);
    return digest != NULL && len >= 1u && len <= sizeof want
        && memcmp(digest, want, len) == 0;
}

/* A classical verifier is handed the digest the manifest hash check recorded
 * when the manifest's hash is the one its algorithm signs a digest of, and the
 * region alone otherwise. Either way the signed region is hashed once. */
TEST(test_the_verifier_is_handed_the_digest_its_signature_is_over)
{
    for (size_t s = 0u; s < CLASSICAL_SIGNER_COUNT; ++s) {
        for (size_t h = 0u; h < IMPLEMENTED_HASH_COUNT; ++h) {
            if (!CLASSICAL_SIGNERS[s].enabled || !IMPLEMENTED_HASHES[h].enabled) {
                continue;
            }
            uint8_t buf[OCA_CLASSIC_BODY_SIZE];
            build_signed_manifest(buf, s, h);
            oca_callbacks_t cb;
            digest_cb(&cb);
            oca_validation_context_t ctx = determined_for(buf, &cb);
            ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_OK);
            ASSERT_EQ_INT(ctx.manifest_digest_type, IMPLEMENTED_HASHES[h].type);
            ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
            ASSERT_EQ_INT(g_fx.sig_calls, 1);
            ASSERT_EQ_INT(g_hash_calls, 1);

            const oca_signed_message_t *message = &g_verify_message[0];
            ASSERT_TRUE(message->region == buf);
            ASSERT_EQ_INT(message->region_len, OCA_CLASSIC_SIGNED_REGION_END);
            if (IMPLEMENTED_HASHES[h].type == CLASSICAL_SIGNERS[s].digest_type) {
                ASSERT_TRUE(message->digest == ctx.manifest_digest);
                ASSERT_EQ_INT(message->digest_len, IMPLEMENTED_HASHES[h].digest_size);
                ASSERT_EQ_INT(message->digest_type, CLASSICAL_SIGNERS[s].digest_type);
                ASSERT_TRUE(digest_is_the_pattern(message->digest, message->digest_len));
            } else {
                ASSERT_TRUE(message->digest == NULL);
                ASSERT_EQ_INT(message->digest_len, 0);
                ASSERT_EQ_INT(message->digest_type, 0);
            }
        }
    }
}

/* ML-DSA signs the region itself, so the verifier of a manifest signed with it
 * alone is handed no digest, whatever the manifest hash check recorded. */
TEST(test_a_pqc_verifier_is_handed_no_digest)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    pattern_digest(buf + OCA_PQC_OFF_MANIFEST_HASH, TEST_DIGEST_SIZE);
    oca_callbacks_t cb;
    digest_cb(&cb);
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(ctx.manifest_digest_type, TEST_HASH_TYPE);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sig_calls, 1);
    ASSERT_EQ_INT(g_hash_calls, 1);

    ASSERT_TRUE(g_verify_algo[0] == OCA_KEY_ALGO_PQC);
    ASSERT_TRUE(g_verify_message[0].region == buf);
    ASSERT_EQ_INT(g_verify_message[0].region_len, OCA_PQC_SIGNED_REGION_END);
    ASSERT_TRUE(g_verify_message[0].digest == NULL);
    ASSERT_EQ_INT(g_verify_message[0].digest_len, 0);
    ASSERT_EQ_INT(g_verify_message[0].digest_type, 0);
}

/* A hybrid OCA-PQC manifest signed with one classical algorithm and with
 * ML-DSA-87, whose manifest hash is of one type and holds pattern_hash()'s
 * digest. */
static void build_hybrid_signed_manifest(uint8_t *buf, size_t signer, size_t hash)
{
    build_secure_pqc_manifest(buf, 0x07u);
    buf[OCA_OFF_SIGNATURE_TYPE] = (uint8_t)CLASSICAL_SIGNERS[signer].type;
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, CLASSICAL_SIGNERS[signer].signature_size);
    toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, CLASSICAL_SIGNERS[signer].public_key_size);
    buf[OCA_OFF_MANIFEST_HASH_TYPE] = (uint8_t)IMPLEMENTED_HASHES[hash].type;
    memset(buf + OCA_PQC_OFF_MANIFEST_HASH, 0, OCA_LEN_HASH_FIELD);
    pattern_digest(buf + OCA_PQC_OFF_MANIFEST_HASH, IMPLEMENTED_HASHES[hash].digest_size);
}

/* In a hybrid manifest the classical verifier is handed the digest under the
 * same rule as when it signs alone, for every classical algorithm and hash the
 * build enables: ECDSA P-384 gets a SHA2-384 digest and no other. The PQC
 * verifier beside it is handed none, and the signed region is hashed once for
 * both. */
TEST(test_a_hybrid_manifest_hands_the_digest_to_its_classical_verifier_alone)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    unsigned handed = 0u;
    for (size_t s = 0u; s < CLASSICAL_SIGNER_COUNT; ++s) {
        for (size_t h = 0u; h < IMPLEMENTED_HASH_COUNT; ++h) {
            if (!CLASSICAL_SIGNERS[s].enabled || !IMPLEMENTED_HASHES[h].enabled) {
                continue;
            }
            build_hybrid_signed_manifest(buf, s, h);
            oca_callbacks_t cb;
            digest_cb(&cb);
            oca_validation_context_t ctx = determined_for(buf, &cb);
            ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_OK);
            ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
            ASSERT_EQ_INT(g_fx.sig_calls, 2);
            ASSERT_EQ_INT(g_hash_calls, 1);

            const oca_signed_message_t *classical = &g_verify_message[0];
            ASSERT_TRUE(g_verify_algo[0] == OCA_KEY_ALGO_CLASSIC);
            ASSERT_EQ_INT(g_verify_sig_blob[0].primitive_type, CLASSICAL_SIGNERS[s].type);
            ASSERT_TRUE(classical->region == buf);
            ASSERT_EQ_INT(classical->region_len, OCA_PQC_SIGNED_REGION_END);
            if (IMPLEMENTED_HASHES[h].type == CLASSICAL_SIGNERS[s].digest_type) {
                ASSERT_TRUE(classical->digest == ctx.manifest_digest);
                ASSERT_EQ_INT(classical->digest_len, IMPLEMENTED_HASHES[h].digest_size);
                ASSERT_EQ_INT(classical->digest_type, CLASSICAL_SIGNERS[s].digest_type);
                ASSERT_TRUE(digest_is_the_pattern(classical->digest, classical->digest_len));
                handed++;
            } else {
                ASSERT_TRUE(classical->digest == NULL);
                ASSERT_EQ_INT(classical->digest_len, 0);
                ASSERT_EQ_INT(classical->digest_type, 0);
            }

            const oca_signed_message_t *pqc = &g_verify_message[1];
            ASSERT_TRUE(g_verify_algo[1] == OCA_KEY_ALGO_PQC);
            ASSERT_TRUE(pqc->region == buf);
            ASSERT_EQ_INT(pqc->region_len, OCA_PQC_SIGNED_REGION_END);
            ASSERT_TRUE(pqc->digest == NULL);
            ASSERT_EQ_INT(pqc->digest_len, 0);
            ASSERT_EQ_INT(pqc->digest_type, 0);
        }
    }
    /* At least one pair was a hand-over, or the test held nothing. */
    ASSERT_TRUE(handed >= 1u);
}

/* The verifier is handed a digest only when the manifest hash check recorded
 * one in the same context. A check that never ran, ran in another context, or
 * refused, records none in this one, and the verifier is handed the region
 * alone. */
TEST(test_no_digest_is_handed_over_that_the_hash_check_did_not_record)
{
    size_t s = 0u;
    size_t h = 0u;
    ASSERT_TRUE(signer_with_its_hash(&s, &h));
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;

    /* The hash check never ran. */
    build_signed_manifest(buf, s, h);
    digest_cb(&cb);
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(g_verify_message[0].digest == NULL);
    ASSERT_EQ_INT(g_verify_message[0].digest_len, 0);

    /* It ran, and passed, in another context. */
    digest_cb(&cb);
    ctx = determined_for(buf, &cb);
    oca_validation_context_t other;
    oca_validation_context_init(&other);
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &other), OCA_OK);
    ASSERT_EQ_INT(other.manifest_digest_type, IMPLEMENTED_HASHES[h].type);
    ASSERT_EQ_INT(ctx.manifest_digest_type, 0);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(g_verify_message[0].digest == NULL);

    /* It refused, and the sequence went on regardless. */
    buf[OCA_CLASSIC_OFF_MANIFEST_HASH] ^= 0x01u;
    digest_cb(&cb);
    ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_FAIL_MANIFEST_HASH);
    ASSERT_EQ_INT(ctx.manifest_digest_type, 0);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(g_verify_message[0].digest == NULL);
    ASSERT_EQ_INT(g_verify_message[0].digest_len, 0);
}

/* The digest is handed over only for the body it was computed from. A sequence
 * that hashes one copy of a manifest and checks the signature of another, with
 * one context, hands the second copy's verifier the region alone: a digest of
 * the first would authenticate the second on the first's signature. */
TEST(test_a_digest_is_not_handed_over_for_another_body)
{
    size_t s = 0u;
    size_t h = 0u;
    ASSERT_TRUE(signer_with_its_hash(&s, &h));
    uint8_t hashed[OCA_CLASSIC_BODY_SIZE];
    uint8_t checked[OCA_CLASSIC_BODY_SIZE];
    build_signed_manifest(hashed, s, h);
    memcpy(checked, hashed, sizeof checked);
    oca_callbacks_t cb;
    digest_cb(&cb);
    oca_validation_context_t ctx = determined_for(checked, &cb);
    ASSERT_EQ_INT(oca_check_manifest_hash(hashed, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature(checked, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sig_calls, 1);
    ASSERT_TRUE(g_verify_message[0].region == checked);
    ASSERT_TRUE(g_verify_message[0].digest == NULL);
    ASSERT_EQ_INT(g_verify_message[0].digest_len, 0);

    /* The body it was computed from is handed it. */
    digest_cb(&cb);
    ctx = determined_for(hashed, &cb);
    ASSERT_EQ_INT(oca_check_manifest_hash(hashed, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature(hashed, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(g_verify_message[0].digest == ctx.manifest_digest);
}

/* A digest is handed over once. The signature check that hands it to a
 * verifier clears the record, so a second signature check with the same
 * context, of this body or of another loaded where it was, gets the region
 * alone until the hash check has run again. */
TEST(test_a_digest_is_handed_over_once)
{
    size_t s = 0u;
    size_t h = 0u;
    ASSERT_TRUE(signer_with_its_hash(&s, &h));
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_signed_manifest(buf, s, h);
    oca_callbacks_t cb;
    digest_cb(&cb);
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(g_verify_message[0].digest != NULL);
    ASSERT_EQ_INT(ctx.manifest_digest_type, 0);

    g_fx.sig_calls = 0;
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sig_calls, 1);
    ASSERT_TRUE(g_verify_message[0].region == buf);
    ASSERT_TRUE(g_verify_message[0].digest == NULL);

    g_fx.sig_calls = 0;
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(g_verify_message[0].digest == ctx.manifest_digest);
}

/* A context filled with zeros by hand, which no hash check has written,
 * records no digest: the verifier is handed the region alone. */
TEST(test_a_zero_filled_context_hands_over_no_digest)
{
    size_t s = 0u;
    size_t h = 0u;
    ASSERT_TRUE(signer_with_its_hash(&s, &h));
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_signed_manifest(buf, s, h);
    oca_callbacks_t cb;
    digest_cb(&cb);
    oca_validation_context_t ctx;
    memset(&ctx, 0, sizeof ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sig_calls, 1);
    ASSERT_TRUE(g_verify_message[0].region == buf);
    ASSERT_TRUE(g_verify_message[0].digest == NULL);
    ASSERT_EQ_INT(g_verify_message[0].digest_len, 0);
}

/* The digest size a partly writing hash callback fills. */
static size_t g_partial_len;

/* Writes the pattern digest over the first g_partial_len bytes only, and
 * reports success. */
static oca_result_t partial_hash(oca_hash_type_t type,
                                 const uint8_t *msg, size_t msg_len,
                                 uint8_t *out, size_t digest_len)
{
    (void)type; (void)msg; (void)msg_len;
    g_hash_calls++;
    pattern_digest(out, g_partial_len < digest_len ? g_partial_len : digest_len);
    return OCA_OK;
}

/* A hash callback that writes part of a digest and reports success leaves the
 * rest as the check marked it. A manifest_hash field holding the whole digest
 * does not match, and no digest is recorded. */
TEST(test_a_partly_written_digest_does_not_match)
{
    for (size_t h = 0u; h < IMPLEMENTED_HASH_COUNT; ++h) {
        if (!IMPLEMENTED_HASHES[h].enabled) {
            continue;
        }
        const size_t size = IMPLEMENTED_HASHES[h].digest_size;
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_minimal_manifest(buf);
        buf[OCA_OFF_MANIFEST_HASH_TYPE] = (uint8_t)IMPLEMENTED_HASHES[h].type;
        memset(buf + OCA_CLASSIC_OFF_MANIFEST_HASH, 0, OCA_LEN_HASH_FIELD);
        pattern_digest(buf + OCA_CLASSIC_OFF_MANIFEST_HASH, size);
        oca_callbacks_t cb;
        memset(&cb, 0, sizeof cb);
        cb.hash = partial_hash;
        oca_validation_context_t ctx;
        oca_validation_context_init(&ctx);

        g_partial_len = size;
        ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_OK);
        for (size_t written = 0u; written < size; ++written) {
            g_partial_len = written;
            ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_FAIL_MANIFEST_HASH);
            ASSERT_EQ_INT(ctx.manifest_digest_type, 0);
            ASSERT_EQ_INT(ctx.manifest_digest[written], OCA_DIGEST_UNWRITTEN_BYTE);
        }
    }
}

/* Says it needs a digest, whatever it was handed. */
static oca_result_t digest_required_cb(const oca_crypto_blob_t *sig,
                                       const oca_crypto_blob_t *pk,
                                       const oca_signed_message_t *message)
{
    (void)verify_capture_cb(sig, pk, message);
    return OCA_FAIL_SIGNATURE_DIGEST_REQUIRED;
}

/* A verifier that verifies only from a handed digest says so with its own
 * code, and the library passes that on when it handed over none. From a
 * verifier that was handed a digest the code means nothing, and is a failed
 * signature like any other answer the verifier has no business giving. */
TEST(test_a_verifier_that_needs_a_digest_is_reported_only_when_handed_none)
{
    size_t s = 0u;
    size_t h = 0u;
    ASSERT_TRUE(signer_with_its_hash(&s, &h));
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_signed_manifest(buf, s, h);
    oca_callbacks_t cb;

    /* No hash check ran, so no digest is handed over. */
    digest_cb(&cb);
    cb.verify_signature = digest_required_cb;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_FAIL_SIGNATURE_DIGEST_REQUIRED);
    ASSERT_TRUE(g_verify_message[0].digest == NULL);
    ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);

    /* The digest is handed over, and the verifier still says it has none. */
    digest_cb(&cb);
    cb.verify_signature = digest_required_cb;
    ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_FAIL_SIGNATURE);
    ASSERT_TRUE(g_verify_message[0].digest != NULL);
    ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);

    ASSERT_TRUE(strcmp(oca_result_str(OCA_FAIL_SIGNATURE_DIGEST_REQUIRED),
                       "SIGNATURE_DIGEST_REQUIRED") == 0);
}

/* Fills the whole digest buffer with the pattern, whatever length was asked
 * for: a driver that copies out a wider engine state. */
static oca_result_t wide_hash(oca_hash_type_t type,
                              const uint8_t *msg, size_t msg_len,
                              uint8_t *out, size_t digest_len)
{
    (void)type; (void)msg; (void)msg_len; (void)digest_len;
    g_hash_calls++;
    for (size_t i = 0u; i < OCA_MANIFEST_DIGEST_BUFFER_SIZE; ++i) {
        out[i] = (uint8_t)(0xC0u + i);
    }
    return OCA_OK;
}

/* The digest buffer is as wide as a hash field, so it holds the digest of any
 * hash the format defines and a callback that writes that much stays inside
 * it. The record beside it is intact, and the digest handed over is still the
 * hash's own length. */
TEST(test_the_manifest_digest_buffer_is_as_wide_as_a_hash_field)
{
    size_t s = 0u;
    size_t h = 0u;
    ASSERT_TRUE(signer_with_its_hash(&s, &h));
    oca_validation_context_t ctx;
    ASSERT_EQ_INT(sizeof ctx.manifest_digest, OCA_LEN_HASH_FIELD);
    ASSERT_EQ_INT(OCA_MANIFEST_DIGEST_BUFFER_SIZE, OCA_LEN_HASH_FIELD);
    ASSERT_TRUE(OCA_HASH_MAX_DIGEST_SIZE <= OCA_MANIFEST_DIGEST_BUFFER_SIZE);

    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_signed_manifest(buf, s, h);
    oca_callbacks_t cb;
    digest_cb(&cb);
    cb.hash = wide_hash;
    ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(ctx.manifest_digest_type, IMPLEMENTED_HASHES[h].type);
    ASSERT_TRUE(ctx.manifest_digest_body == buf);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_verify_message[0].digest_len, IMPLEMENTED_HASHES[h].digest_size);
    ASSERT_TRUE(ctx.secure_boot_authenticated == OCA_SECURE_TRUE);
}

/* A digest recorded for one manifest does not outlive the next use of the
 * context. The hash check clears the record before it can refuse, and so does
 * oca_validation_context_init(). After a refusal that came before the callback
 * ran, the buffer is marked unwritten: it does not hold the earlier digest.
 *
 * A build without secure boot has no verifier to hand a digest to. It computes
 * the digest in the same buffer and marks it the same way, and records no
 * hash type and no body for it. */
TEST(test_a_recorded_digest_is_cleared_before_the_context_is_used_again)
{
    const oca_hash_type_t recorded_type = CFG_SECURE_BOOT ? TEST_HASH_TYPE : 0;
    uint8_t good[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(good);
    pattern_digest(good + OCA_CLASSIC_OFF_MANIFEST_HASH, TEST_DIGEST_SIZE);
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.hash = pattern_hash;
    oca_callbacks_t no_hash;
    memset(&no_hash, 0, sizeof no_hash);

    uint8_t bad_magic[OCA_CLASSIC_BODY_SIZE];
    memcpy(bad_magic, good, sizeof bad_magic);
    bad_magic[OCA_OFF_MAGIC] ^= 0xFFu;
    uint8_t reserved_hash[OCA_CLASSIC_BODY_SIZE];
    memcpy(reserved_hash, good, sizeof reserved_hash);
    reserved_hash[OCA_OFF_MANIFEST_HASH_TYPE] = 0x09u;
    uint8_t mismatch[OCA_CLASSIC_BODY_SIZE];
    memcpy(mismatch, good, sizeof mismatch);
    mismatch[OCA_CLASSIC_OFF_MANIFEST_HASH + TEST_DIGEST_SIZE - 1u] ^= 0x01u;

    const struct {
        const uint8_t         *body;
        const oca_callbacks_t *cb;
        oca_result_t           want;
        int                    callback_ran;
    } refusals[] = {
        { bad_magic,     &cb,      OCA_FAIL_MAGIC,                0 },
        { reserved_hash, &cb,      OCA_FAIL_ALGORITHM_RESERVED,   0 },
        { good,          &no_hash, OCA_FAIL_CALLBACK_UNAVAILABLE, 0 },
        { good,          NULL,     OCA_FAIL_CALLBACK_UNAVAILABLE, 0 },
        { NULL,          &cb,      OCA_FAIL_INVALID_ARG,          0 },
        { mismatch,      &cb,      OCA_FAIL_MANIFEST_HASH,        1 },
    };
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    for (size_t i = 0u; i < sizeof refusals / sizeof refusals[0]; ++i) {
        ASSERT_EQ_INT(oca_check_manifest_hash(good, &cb, &ctx), OCA_OK);
        ASSERT_EQ_INT(ctx.manifest_digest_type, recorded_type);
        ASSERT_TRUE(ctx.manifest_digest_body == (CFG_SECURE_BOOT ? good : NULL));
        ASSERT_TRUE(digest_is_the_pattern(ctx.manifest_digest, TEST_DIGEST_SIZE));

        ASSERT_EQ_INT(oca_check_manifest_hash(refusals[i].body, refusals[i].cb, &ctx),
                      refusals[i].want);
        ASSERT_EQ_INT(ctx.manifest_digest_type, 0);
        ASSERT_TRUE(ctx.manifest_digest_body == NULL);
        if (!refusals[i].callback_ran) {
            ASSERT_TRUE(digest_is_unwritten(ctx.manifest_digest));
        }
    }

    ASSERT_EQ_INT(oca_check_manifest_hash(good, &cb, &ctx), OCA_OK);
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(ctx.manifest_digest_type, 0);
    ASSERT_TRUE(ctx.manifest_digest_body == NULL);
    if (CFG_SECURE_BOOT) {
        ASSERT_TRUE(digest_is_unwritten(ctx.manifest_digest));
    }
}

/* What is handed over is what the callback computed. The manifest_hash field
 * lies outside the signed region, so once the check has passed it may hold
 * anything: rewriting it changes nothing the verifier is handed. */
TEST(test_the_digest_handed_over_is_the_computed_one_not_the_manifest_hash_field)
{
    size_t s = 0u;
    size_t h = 0u;
    ASSERT_TRUE(signer_with_its_hash(&s, &h));
    const size_t size = IMPLEMENTED_HASHES[h].digest_size;
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_signed_manifest(buf, s, h);
    oca_callbacks_t cb;
    digest_cb(&cb);
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_OK);

    memset(buf + OCA_CLASSIC_OFF_MANIFEST_HASH, 0x5Au, size);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    const oca_signed_message_t *message = &g_verify_message[0];
    ASSERT_TRUE(message->digest == ctx.manifest_digest);
    ASSERT_TRUE(!(message->digest >= buf && message->digest < buf + sizeof buf));
    ASSERT_EQ_INT(message->digest_len, size);
    ASSERT_TRUE(digest_is_the_pattern(message->digest, size));
}

/* Reports success and writes nothing. */
static oca_result_t silent_hash(oca_hash_type_t type,
                                const uint8_t *msg, size_t msg_len,
                                uint8_t *out, size_t digest_len)
{
    (void)type; (void)msg; (void)msg_len; (void)out; (void)digest_len;
    g_hash_calls++;
    return OCA_OK;
}

/* A hash callback that reports success without writing leaves the buffer as
 * the check marked it: not zero, and not the digest recorded before. A
 * manifest_hash field of zeros does not match it. One that holds the mark does,
 * and the verifier is then handed the mark, which no signature is over. */
TEST(test_a_hash_callback_that_writes_nothing_leaves_the_buffer_marked_unwritten)
{
    size_t s = 0u;
    size_t h = 0u;
    ASSERT_TRUE(signer_with_its_hash(&s, &h));
    const size_t size = IMPLEMENTED_HASHES[h].digest_size;
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_signed_manifest(buf, s, h);
    oca_callbacks_t cb;
    digest_cb(&cb);
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_OK);

    cb.hash = silent_hash;
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_FAIL_MANIFEST_HASH);
    ASSERT_TRUE(digest_is_unwritten(ctx.manifest_digest));

    memset(buf + OCA_CLASSIC_OFF_MANIFEST_HASH, 0, OCA_LEN_HASH_FIELD);
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_FAIL_MANIFEST_HASH);
    ASSERT_EQ_INT(ctx.manifest_digest_type, 0);

    memset(buf + OCA_CLASSIC_OFF_MANIFEST_HASH, OCA_DIGEST_UNWRITTEN_BYTE, size);
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_verify_message[0].digest_len, size);
    ASSERT_TRUE(digest_is_unwritten(ctx.manifest_digest));
    ASSERT_TRUE(g_verify_message[0].digest == ctx.manifest_digest);
}

/* An all-zero digest is never handed over, recorded or not: ECDSA accepts a
 * signature forged for it from the public key alone. The verifier is handed
 * the region and hashes it. One byte that is not zero is enough for the
 * digest to be handed over. */
TEST(test_an_all_zero_digest_is_never_handed_over)
{
    size_t s = 0u;
    size_t h = 0u;
    ASSERT_TRUE(signer_with_its_hash(&s, &h));
    const size_t size = IMPLEMENTED_HASHES[h].digest_size;
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_signed_manifest(buf, s, h);
    memset(buf + OCA_CLASSIC_OFF_MANIFEST_HASH, 0, OCA_LEN_HASH_FIELD);
    oca_callbacks_t cb;
    digest_cb(&cb);
    cb.hash = counting_hash;    /* digests everything to zero */
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_manifest_hash(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(ctx.manifest_digest_type, IMPLEMENTED_HASHES[h].type);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(g_verify_message[0].region == buf);
    ASSERT_TRUE(g_verify_message[0].digest == NULL);
    ASSERT_EQ_INT(g_verify_message[0].digest_len, 0);

    for (size_t i = 0u; i < size; ++i) {
        digest_cb(&cb);
        ctx = determined_for(buf, &cb);
        memset(ctx.manifest_digest, 0, sizeof ctx.manifest_digest);
        ctx.manifest_digest[i] = 0x01u;
        ctx.manifest_digest_type = IMPLEMENTED_HASHES[h].type;
        ctx.manifest_digest_body = buf;
        ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
        ASSERT_TRUE(g_verify_message[0].digest == ctx.manifest_digest);
    }

    /* Bytes past the digest's own length do not count. */
    if (size < OCA_HASH_MAX_DIGEST_SIZE) {
        digest_cb(&cb);
        ctx = determined_for(buf, &cb);
        memset(ctx.manifest_digest, 0, sizeof ctx.manifest_digest);
        ctx.manifest_digest[size] = 0x01u;
        ctx.manifest_digest_type = IMPLEMENTED_HASHES[h].type;
        ctx.manifest_digest_body = buf;
        ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
        ASSERT_TRUE(g_verify_message[0].digest == NULL);
    }
}

/* The manifest stage records and hands over on its own, in the caller's
 * context or in one it owns: one hash of the signed region for the stage. */
TEST(test_the_manifest_stage_hashes_the_signed_region_once)
{
    size_t s = 0u;
    size_t h = 0u;
    ASSERT_TRUE(signer_with_its_hash(&s, &h));
    const size_t size = IMPLEMENTED_HASHES[h].digest_size;
    for (int owned = 0; owned < 2; ++owned) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_signed_manifest(buf, s, h);
        test_fixture_reset();
        oca_callbacks_t cb;
        build_devstate_cb(&cb, buf);
        cb.hash             = pattern_hash;
        cb.verify_signature = verify_capture_cb;
        g_verify_fail_enabled = false;
        g_hash_calls = 0;
        oca_validation_context_t ctx;
        ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, owned ? NULL : &ctx),
                      OCA_OK);
        ASSERT_EQ_INT(g_fx.sig_calls, 1);
        ASSERT_EQ_INT(g_hash_calls, 1);
        ASSERT_EQ_INT(g_verify_message[0].digest_len, size);
        ASSERT_TRUE(digest_is_the_pattern(g_verify_digest[0], size));
        if (!owned) {
            ASSERT_TRUE(g_verify_message[0].digest == ctx.manifest_digest);
            ASSERT_EQ_INT(ctx.manifest_digest_type, 0);
            ASSERT_TRUE(ctx.manifest_digest_body == NULL);
        }
    }
}

/* Either class failing fails the manifest, authenticated stays unset, and the
 * encryption gate — which reads that flag — refuses downstream. The policy is
 * an AND, never or-else. */
TEST(test_hybrid_signature_fails_when_either_class_fails)
{
    static const oca_key_algorithm_t failing[] = {
        OCA_KEY_ALGO_CLASSIC, OCA_KEY_ALGO_PQC
    };
    unsigned i;
    for (i = 0; i < sizeof failing / sizeof failing[0]; ++i) {
        static uint8_t buf[OCA_PQC_BODY_SIZE];
        build_secure_pqc_manifest(buf, 0x07u);
        buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;
        test_fixture_reset();
        g_authorize_calls = 0;
        g_verify_fail_enabled = true;
        g_verify_fail_algo = failing[i];
        oca_callbacks_t cb;
        memset(&cb, 0, sizeof cb);
        cb.is_key_authorized = authorize_any_cb;
        cb.verify_signature  = verify_capture_cb;
        wire_posture(&cb);
        oca_validation_context_t ctx = determined_for(buf, &cb);

        ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_FAIL_SIGNATURE);
        ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
        /* The gate the AND protects: an encrypted payload must not decrypt on
         * the strength of one signature. */
        ASSERT_EQ_INT(oca_check_payload_encryption_policy(buf, &cb, &ctx),
                      OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
        ASSERT_EQ_INT(g_fx.decrypt_calls, 0);
    }
    g_verify_fail_enabled = false;
}

/* The signature check reads the PER-CLASS authorization flag: a PQC verify is
 * refused when the PQC anchor never vouched, even while the classical one has. */
TEST(test_pqc_signature_requires_the_pqc_authorization)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    test_fixture_reset();
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_key_authorized = authorize_any_cb;
    cb.verify_signature  = verify_capture_cb;
    wire_posture(&cb);
    g_verify_fail_enabled = false;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx), OCA_OK);
    /* No authorization ran; vouch for the OTHER class by hand to prove the
     * check reads the flag for the class it is about to verify. */
    ctx.secure_boot_key_authorized_classic = OCA_SECURE_TRUE;
    g_fx.sig_calls = 0;
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx),
                  OCA_FAIL_ROOT_KEY_UNAUTHORIZED);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
}

/* PQC enforcement on a variant with no PQC crypto region fails closed in both
 * key checks — the hand-composed escape from the invariant's rejection. */
TEST(test_pqc_enforcement_on_a_classic_variant_fails_closed)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x05u;    /* pqc named on OCAC */
    test_fixture_reset();
    g_authorize_calls = 0;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);

    /* The determination itself refuses this body, so the state below can only
     * be composed BY HAND — which is exactly what these in-check guards exist
     * for. Enforcement mirrors the manifest bits so the agreement check is not
     * what fires. */
    oca_validation_context_t ctx = g_determined_secure;
    ctx.secure_boot_enforce_classic = OCA_SECURE_FALSE;
    ctx.secure_boot_enforce_pqc     = OCA_SECURE_TRUE;

    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
    ASSERT_EQ_INT(g_authorize_calls, 0);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
    ASSERT_EQ_INT(g_fx.revoke_calls, 0);
    ASSERT_EQ_INT(oca_check_signing_description(buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
    ctx.secure_boot_key_authorized_pqc = OCA_SECURE_TRUE;   /* even vouched-for */
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
}

/* Hybrid end-to-end through the composed pipeline: both anchors consulted,
 * both signatures verified, authenticated recorded. */
TEST(test_hybrid_manifest_validates_end_to_end)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    test_fixture_reset();
    g_authorize_calls = 0;
    g_verify_fail_enabled = false;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.verify_signature = verify_capture_cb;
    g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_authorize_calls, 2);
    ASSERT_EQ_INT(g_fx.sig_calls, 2);
    ASSERT_TRUE(ctx.secure_boot_authenticated == OCA_SECURE_TRUE);
}

/* ---- PQC ROOT-key revocation, in its own family ---- */

static void set_pqc_revoke_bit(uint8_t buf[OCA_PQC_BODY_SIZE], unsigned n)
{
    buf[OCA_PQC_OFF_PUBLIC_KEY_REVOKE + (n / 8)] |= (uint8_t)(1u << (n % 8));
}

/* The revocation code sizes one buffer and one loop for either family, and the
 * get/set_root_key_revocation callbacks take one width for both, so every
 * ROOT-key bitmap field must have that width. */
TEST(test_every_root_key_bitmap_has_the_shared_width)
{
    ASSERT_EQ_INT(OCA_LEN_PUBLIC_KEY_SELECT, OCA_LEN_ROOT_KEY_BITMAP);
    ASSERT_EQ_INT(OCA_PQC_LEN_PUBLIC_KEY_SELECT, OCA_LEN_ROOT_KEY_BITMAP);
    ASSERT_EQ_INT(OCA_PQC_LEN_PUBLIC_KEY_REVOKE, OCA_LEN_ROOT_KEY_BITMAP);
}

TEST(test_pqc_root_key_revoked_by_manifest)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);       /* PQC key slot 0 selected */
    set_pqc_revoke_bit(buf, 0);
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.get_root_key_revocation = dev_get_revoke;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_FAIL_ROOT_KEY_REVOKED);
}

TEST(test_pqc_root_key_revoked_by_device_pqc_state)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    g_fx.revoke_pqc[0] = 0x01u;                  /* device revokes PQC slot 0 */
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.get_root_key_revocation = dev_get_revoke;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_FAIL_ROOT_KEY_REVOKED);
    ASSERT_EQ_INT(g_fx.revoke_pqc_calls, 1);
}

/* Classic revocation state says nothing about a PQC key. A PQC-only manifest
 * reads only the PQC family's state, so a classic slot 0 revoked in both the
 * manifest and the device leaves PQC slot 0 usable. */
TEST(test_pqc_key_is_not_revoked_by_classic_state)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    buf[OCA_OFF_PUBLIC_KEY_CLASSIC_REVOKE] = 0x01u;
    g_fx.revoke[0] = 0x01u;
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.get_root_key_revocation = dev_get_revoke;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.revoke_calls, 1);
    ASSERT_EQ_INT(g_fx.revoke_pqc_calls, 1);
}

TEST(test_pqc_root_key_reserved_bits_ignored)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    buf[OCA_PQC_OFF_PUBLIC_KEY_SELECT + 15] |= 0x01u;   /* reserved select bit 120 */
    set_pqc_revoke_bit(buf, 120);                       /* reserved revoke bit 120 */
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.get_root_key_revocation = dev_get_revoke;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_OK);
}

/* A hybrid manifest exercises both keys, so either family revoking its own key
 * is enough to refuse it, and an unrevoked hybrid reads both families. */
TEST(test_hybrid_revocation_checks_each_family)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.get_root_key_revocation = dev_get_revoke;

    build_secure_pqc_manifest(buf, 0x07u);
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.revoke_calls, 2);
    ASSERT_EQ_INT(g_fx.revoke_pqc_calls, 1);

    g_fx.revoke[0] = 0x01u;                      /* classic slot 0 revoked */
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_FAIL_ROOT_KEY_REVOKED);

    g_fx.revoke[0] = 0x00u;
    g_fx.revoke_pqc[0] = 0x01u;                  /* PQC slot 0 revoked */
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_FAIL_ROOT_KEY_REVOKED);
}

/* A classic-only OCAP manifest never uses its PQC key, so neither the PQC
 * revocation it carries nor the device's PQC state is consulted. */
TEST(test_classic_only_ocap_manifest_ignores_pqc_revocation)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x03u);
    set_pqc_revoke_bit(buf, 0);
    g_fx.revoke_pqc[0] = 0x01u;
    oca_callbacks_t cb; memset(&cb, 0, sizeof cb);
    cb.get_root_key_revocation = dev_get_revoke;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.revoke_pqc_calls, 0);
}

/* Pipeline: a revoked PQC key is refused before any signature is verified. */
TEST(test_revoked_pqc_key_skips_signature_in_pipeline)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    set_pqc_revoke_bit(buf, 0);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                  OCA_FAIL_ROOT_KEY_REVOKED);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
}

/* ---- device-state commit, per family ---- */

TEST(test_commit_ors_in_each_familys_revocation_for_a_hybrid_manifest)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    buf[OCA_OFF_PUBLIC_KEY_CLASSIC_REVOKE] = 0x20u;    /* manifest revokes classic slot 5 */
    set_pqc_revoke_bit(buf, 9);                        /* and PQC slot 9 */
    g_fx.revoke[1] = 0x01u;                            /* device: classic slot 8 */
    g_fx.revoke_pqc[2] = 0x01u;                        /* device: PQC slot 16 */
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.revoke[0], 0x20u);
    ASSERT_EQ_INT(g_fx.revoke[1], 0x01u);
    ASSERT_EQ_INT(g_fx.revoke_pqc[1], 0x02u);
    ASSERT_EQ_INT(g_fx.revoke_pqc[2], 0x01u);
    ASSERT_EQ_INT(g_fx.set_revoke_classic_calls, 1);
    ASSERT_EQ_INT(g_fx.set_revoke_pqc_calls, 1);
}

/* A verified manifest commits every revocation bitmap it carries, whichever
 * signature class authenticated it: a PQC-only manifest can retire classic
 * keys, and a classic-only OCAP manifest can retire PQC keys. */
TEST(test_commit_pqc_only_manifest_writes_both_families)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    buf[OCA_OFF_PUBLIC_KEY_CLASSIC_REVOKE] = 0x20u;
    set_pqc_revoke_bit(buf, 5);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.revoke[0], 0x20u);
    ASSERT_EQ_INT(g_fx.revoke_pqc[0], 0x20u);
    ASSERT_EQ_INT(g_fx.set_revoke_classic_calls, 1);
    ASSERT_EQ_INT(g_fx.set_revoke_pqc_calls, 1);
}

TEST(test_commit_classic_only_ocap_manifest_writes_both_families)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x03u);
    buf[OCA_OFF_PUBLIC_KEY_CLASSIC_REVOKE] = 0x20u;
    set_pqc_revoke_bit(buf, 5);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.revoke[0], 0x20u);
    ASSERT_EQ_INT(g_fx.revoke_pqc[0], 0x20u);
    ASSERT_EQ_INT(g_fx.set_revoke_classic_calls, 1);
    ASSERT_EQ_INT(g_fx.set_revoke_pqc_calls, 1);
}

/* A classic manifest carries no PQC bitmap, so the PQC family is never read or
 * written for it. */
TEST(test_commit_classic_manifest_writes_only_the_classic_family)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    set_revoke_bit(buf, 5);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.revoke[0], 0x20u);
    ASSERT_EQ_INT(g_fx.revoke_pqc_calls, 0);
    ASSERT_EQ_INT(g_fx.set_revoke_pqc_calls, 0);
}

TEST(test_commit_revoke_disable_suppresses_both_families)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    buf[OCA_OFF_PUBLIC_KEY_CLASSIC_REVOKE] = 0x20u;
    set_pqc_revoke_bit(buf, 5);
    buf[OCA_OFF_MANIFEST_SECURITY_CONTROL] = 0x02u;  /* bit1: suppress revocation OR-in */
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.set_revoke_classic_calls, 0);
    ASSERT_EQ_INT(g_fx.set_revoke_pqc_calls, 0);
    ASSERT_EQ_INT(g_fx.revoke_pqc[0], 0x00u);
}

/* The classic write succeeds and the PQC one fails: the failure surfaces
 * rather than being masked by the write that worked. */
TEST(test_commit_pqc_revocation_write_failure_surfaced)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    set_pqc_revoke_bit(buf, 5);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    g_fx.fail_set_revoke_pqc = true;
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx),
                  OCA_FAIL_SECURITY_STATE_UPDATE);
    ASSERT_EQ_INT(g_fx.set_revoke_classic_calls, 1);
    ASSERT_EQ_INT(g_fx.set_revoke_pqc_calls, 1);
}

/* The commit burns fuses, so it holds the class record to the same standard as
 * the key checks: a record the manifest bits disagree with, a context enforcing
 * no class, or PQC enforcement on a body with no PQC fields is refused before
 * anything is written. */
TEST(test_commit_refuses_a_class_record_it_cannot_trust)
{
    uint8_t classic[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;

    build_secure_manifest(classic);              /* control = 0x03 */
    build_devstate_cb(&cb, classic);
    oca_validation_context_t ctx = verified_for(classic, &cb);
    classic[OCA_OFF_SECURE_BOOT_CONTROL] = 0x07u;    /* bits moved under the record */
    ASSERT_EQ_INT(oca_commit_security_state(classic, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);

    build_secure_manifest(classic);
    classic[OCA_OFF_SECURE_BOOT_CONTROL] = 0x01u;    /* neither class named */
    ctx = g_determined_secure;
    ctx.secure_boot_enforce_classic = OCA_SECURE_FALSE;
    ASSERT_EQ_INT(oca_commit_security_state(classic, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);

    build_secure_manifest(classic);
    classic[OCA_OFF_SECURE_BOOT_CONTROL] = 0x05u;    /* pqc named on OCAC */
    ctx = g_determined_secure;
    ctx.secure_boot_enforce_classic = OCA_SECURE_FALSE;
    ctx.secure_boot_enforce_pqc     = OCA_SECURE_TRUE;
    ASSERT_EQ_INT(oca_commit_security_state(classic, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_CLASS_CONTROL);

    ASSERT_EQ_INT(g_fx.set_calls, 0);
}

TEST(test_commit_disable_revoke_only)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    set_revoke_bit(buf, 5);
    buf[OCA_OFF_MANIFEST_SECURITY_VERSION] = 0x04u;
    buf[OCA_OFF_MANIFEST_SECURITY_CONTROL] = 0x02u;  /* bit1: suppress revocation OR-in */
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.revoke[0], 0x00u);           /* revocation suppressed */
    ASSERT_EQ_INT(g_fx.secver[0], 0x04u);           /* security version still updated */
}

TEST(test_commit_write_failure_surfaced)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    set_revoke_bit(buf, 5);
    test_fixture_reset();
    g_fx.fail_set = true;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_FAIL_SECURITY_STATE_UPDATE);
}

/* Device-state readers that answer, then unwire the callback the library calls
 * next from g_unwire_table: the reader whose answer a writer or a second reader
 * follows. */
static oca_result_t unwiring_get_revoke(oca_key_algorithm_t algo, uint8_t out[16])
{
    oca_result_t r = dev_get_revoke(algo, out);
    g_unwire_table->set_root_key_revocation = 0;
    return r;
}

static oca_result_t unwiring_get_secver(uint8_t out[16])
{
    oca_result_t r = dev_get_secver(out);
    g_unwire_table->set_security_version = 0;
    return r;
}

static oca_result_t unwiring_get_cohort(uint8_t out[8])
{
    oca_result_t r = dev_get_cohort(out);
    g_unwire_table->set_signature_cohort_enforce = 0;
    return r;
}

static oca_result_t unwiring_get_class_revoke(uint8_t out[8])
{
    oca_result_t r = dev_get_class_revoke(out);
    g_unwire_table->set_signature_class_revoke = 0;
    return r;
}

static oca_result_t class_revoke_reader_unwiring_cohort(uint8_t out[8])
{
    oca_result_t r = dev_get_class_revoke(out);
    g_unwire_table->get_signature_cohort_enforce = 0;
    return r;
}

static void install_unwiring_revocation_reader(oca_callbacks_t *cb)
{
    cb->get_root_key_revocation = unwiring_get_revoke;
}

static void install_unwiring_security_version_reader(oca_callbacks_t *cb)
{
    cb->get_security_version = unwiring_get_secver;
}

static void install_unwiring_cohort_reader(oca_callbacks_t *cb)
{
    cb->get_signature_cohort_enforce = unwiring_get_cohort;
}

static void install_unwiring_class_revoke_reader(oca_callbacks_t *cb)
{
    cb->get_signature_class_revoke = unwiring_get_class_revoke;
}

/* Commits a verified secure manifest after install() swaps one reader for one
 * that unwires its writer, so only that pair is exercised past its guard. */
static oca_result_t commit_with_a_reader_that_unwires(
    void (*install)(oca_callbacks_t *cb))
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    install(&cb);
    g_unwire_table = &cb;
    return oca_commit_security_state(buf, &cb, &ctx);
}

/* Each device-state writer is checked where it is called, not only before
 * its reader runs: the reader can change the table, and the writer is then
 * refused instead of being called through NULL. */
TEST(test_a_writer_unwired_by_its_reader_fails_closed)
{
    ASSERT_EQ_INT(commit_with_a_reader_that_unwires(
                      install_unwiring_revocation_reader),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(commit_with_a_reader_that_unwires(
                      install_unwiring_security_version_reader),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(commit_with_a_reader_that_unwires(
                      install_unwiring_cohort_reader),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(commit_with_a_reader_that_unwires(
                      install_unwiring_class_revoke_reader),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
}

/* The posture check reads two registers; the second reader is checked where
 * it is called, after the first has run. */
TEST(test_a_posture_reader_unwired_by_the_first_fails_closed)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.get_signature_class_revoke = class_revoke_reader_unwiring_cohort;
    g_unwire_table = &cb;
    oca_validation_context_t ctx = g_determined_secure;
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_TRUE(ctx.secure_boot_posture_met != OCA_SECURE_TRUE);
}

/* ---- a device-asserted disable reaches every gated path ----
 *
 * The disable answer creates a NEW route to "secure boot off". Everything gated
 * on that determination must take the route, and the two protections below must
 * be inherited across it — one touches provisioned secrets, the other is
 * irreversible, so neither is assumed. */

/* A/B on the reporter alone. The manifest is rigged so that every gated check
 * FAILS if it engages — a revoked key slot and a device anti-rollback flag the
 * manifest lacks — and the signature callback counts its invocations. Run A
 * (reporter unwired) must therefore fail; run B (reporter asserting) must pass
 * with the signature never attempted. */
TEST(test_device_disable_reaches_every_gated_check)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    oca_validation_context_t ctx;

    /* A: nothing establishes the state, so the fail-safe puts secure boot in
     *    force and the rigged checks bite. */
    build_secure_manifest(buf);
    set_revoke_bit(buf, 0);                 /* revoke the selected key slot */
    test_fixture_reset();
    g_fx.secver[0] = 0x02u;                /* device flag the manifest lacks */
    build_devstate_cb(&cb, buf);
    g_fx.sig_calls = 0;
    oca_validation_context_init(&ctx);
    ASSERT_TRUE(oca_validate_manifest(buf, sizeof buf, &cb, &ctx) != OCA_OK);

    /* B: same manifest, same device, one callback added. */
    build_secure_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] &= (uint8_t)~0x07u;  /* non-secure image */
    /* A manifest declaring itself non-secure must zero every signing field, so
     * undo what build_secure_manifest populated. */
    buf[OCA_OFF_PUBLIC_KEY_SELECT] = 0x00u;
    buf[OCA_OFF_SIGNATURE_TYPE] = 0x00u;
    buf[OCA_OFF_SIGNATURE_ENCODING] = 0x00u;
    buf[OCA_OFF_PUBLIC_KEY_ENCODING] = 0x00u;
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 0u);
    toc_put_u16(buf + OCA_OFF_PUBLIC_KEY_SIZE, 0u);
    set_revoke_bit(buf, 0);
    test_fixture_reset();
    g_fx.secver[0] = 0x02u;
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_disabled = sb_disabled_true_cb;
    g_fx.sig_calls = 0;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx), OCA_OK);

    ASSERT_EQ_INT(g_fx.sig_calls, 0);          /* signature never attempted */
    ASSERT_TRUE(ctx.secure_boot_enabled != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_device_disabled == OCA_SECURE_TRUE);
}

/* Encryption declared with the secure boot control bit CLEAR: ingesting a a manifest
 * in this invalid state is the whole test.
 * build_encrypted_bundle() builds on build_minimal_manifest(), so the bit
 * is clear, and that is the only shape this refusal applies to.
 *
 * The producer will not emit this combination (it requires the bit set whenever
 * encryption is declared), so it can only reach a consumer hand-crafted or
 * tampered — which is exactly why the consumer refuses it independently rather
 * than trusting the producer to have prevented it.
 *
 * A normally-produced encrypted manifest has the bit SET, outranks the device,
 * and decrypts normally on a disabled part. This test says nothing about that
 * case; the CLI integration suite covers it. */
TEST(test_encryption_with_bit_clear_refused_on_a_disabled_device)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    oca_callbacks_t cb;
    build_gate_case(buf, &cb, true);      /* device says secure boot ACTIVE */
    cb.is_secure_boot_disabled = sb_disabled_true_cb;   /* but definitively turned off */

    /* The existing reason, not a new one — this route needs no new failure
     * vocabulary — and no provisioned secret exercised. */
    ASSERT_EQ_INT(oca_validate(buf, sizeof buf, &cb, NULL, NULL),
                  OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
}

TEST(test_device_disable_commits_no_security_state)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    set_revoke_bit(buf, 5);
    buf[OCA_OFF_MANIFEST_SECURITY_VERSION] = 0x04u;
    test_fixture_reset();

    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_active   = sb_active_cb;          /* would say "in force" */
    cb.is_secure_boot_disabled = sb_disabled_true_cb;   /* but definitively off */

    /* Fuse programming is irreversible, so this is verified, not assumed. */
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.set_calls, 0);
}

/* ---- what the recorded state says about WHY ---- */

TEST(test_recorded_disable_is_independent_of_enabled)
{
    uint8_t clear[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(clear);
    test_fixture_reset();

    oca_callbacks_t cb;
    oca_validation_context_t ctx;

    /* not in force BECAUSE the device asserted it */
    build_devstate_cb(&cb, clear);
    cb.is_secure_boot_disabled = sb_disabled_true_cb;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(clear, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.secure_boot_enabled != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_device_disabled == OCA_SECURE_TRUE);
    /* And the check gated on it agrees, without asking again for itself. */
    ASSERT_EQ_INT(oca_check_signature(clear, &cb, &ctx), OCA_OK);

    /* not in force via the pre-existing path — same verdict, different reason */
    build_devstate_cb(&cb, clear);
    cb.is_secure_boot_active = sb_inactive_cb;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(clear, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.secure_boot_enabled != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_device_disabled != OCA_SECURE_TRUE);
    ASSERT_EQ_INT(oca_check_signature(clear, &cb, &ctx), OCA_OK);
}

/* A part provisioned as non-secure, running a manifest built for secure parts.
 * The manifest wins at input (1), which means the device is never asked — so the
 * recorded disable stays clear. The field reports what the determination
 * observed, not an independently-obtained second opinion; "the device was not
 * consulted" and "the device answered no" are deliberately the same value,
 * because neither one contributed to the verdict. */
TEST(test_a_manifest_that_outranks_the_device_records_no_disable)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);             /* control bit set */
    test_fixture_reset();

    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_disabled = sb_disabled_true_cb;
    test_fixture_reset();

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx), OCA_OK);

    ASSERT_TRUE(ctx.secure_boot_enabled == OCA_SECURE_TRUE);          /* manifest won */
    ASSERT_TRUE(ctx.secure_boot_device_disabled != OCA_SECURE_TRUE);  /* never asked */
    ASSERT_EQ_INT(g_fx.sb_disabled_calls, 0);

    /* The confirm re-walks the same precedence, so it short-circuits at the
     * manifest bit too: consuming the determination costs no device read either.
     * Authorization is the first consumer and has to run before the signature
     * check will exercise the key at all; both confirms are counted below. */
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sb_disabled_calls, 0);
}

/* The hardened comparison, driven through the library rather than asserted about
 * a struct field this test set itself.
 *
 * secure_boot_determined is the field that decides whether a gated check will act
 * at all, so every value that is not the one intact TRUE pattern has to reach the
 * refusal. Written `!= OCA_SECURE_FALSE` — the mistake the type's @warning names
 * — 0xFFFFFFFF and every other corrupted word would sail through as "determined"
 * and be trusted. */
TEST(test_a_corrupted_determination_flag_refuses_at_every_consumer)
{
    static const oca_secure_bool_t corrupt[] = {
        0x00000000u, 0xFFFFFFFFu, OCA_SECURE_FALSE,
        OCA_SECURE_TRUE ^ 1u, OCA_SECURE_TRUE ^ 0x80000000u
    };
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);

    unsigned i;
    for (i = 0; i < sizeof corrupt / sizeof corrupt[0]; ++i) {
        test_fixture_reset();
        oca_callbacks_t cb;
        build_devstate_cb(&cb, buf);

        oca_validation_context_t ctx = determined_for(buf, &cb);
        ctx.secure_boot_determined = corrupt[i];

        ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx),
                      OCA_FAIL_SECURE_BOOT_UNDETERMINED);
        ASSERT_EQ_INT(oca_check_security_version(buf, &cb, &ctx),
                      OCA_FAIL_SECURE_BOOT_UNDETERMINED);
        ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx),
                      OCA_FAIL_SECURE_BOOT_UNDETERMINED);
        ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx),
                      OCA_FAIL_SECURE_BOOT_UNDETERMINED);

        /* Refused before touching anything, including the fuses. */
        ASSERT_EQ_INT(g_fx.sig_calls, 0);
        ASSERT_EQ_INT(g_fx.set_calls, 0);
    }
}

/* Deciding and recording are one consultation, not two.
 *
 * This is what rules out a caller that asks the device a second time to fill in
 * the record: that shape passes every other test here while allowing the
 * recorded value to disagree with the one the verdict was actually made on. A
 * device whose answer is not stable — a glitched fuse read, a reporter with a
 * side effect — would then be reported as something other than what it decided. */
TEST(test_deciding_and_recording_are_one_consultation)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    test_fixture_reset();

    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_disabled = sb_disabled_true_cb;
    test_fixture_reset();

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);

    ASSERT_EQ_INT(g_fx.sb_disabled_calls, 1);
    ASSERT_TRUE(ctx.secure_boot_device_disabled == OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_determined == OCA_SECURE_TRUE);
}

/* ------------------------------------------------------------------ */
/* Confirming the determination at each use                           */
/*                                                                    */
/* The determination is established once and re-derived by every      */
/* check that consumes it. Deriving independently at each check let a */
/* single glitched reporter read skip signature verification alone,   */
/* with nothing comparing the answers; recording once and merely      */
/* READING it would let one glitched determination disarm all of them.*/
/* Doing both is what these tests pin.                                */
/* ------------------------------------------------------------------ */

/* A reporter whose answer changes after a set number of calls, so a
 * determination and a later confirm can be made to disagree deterministically.
 * Nothing else in the suite can express "the device changed its mind". */
static int  g_flip_after   = 0;
static bool g_flip_initial = false;

static oca_secure_bool_t sb_flipping_active_cb(void)
{
    bool flipped = (g_fx.sb_active_calls >= g_flip_after);
    bool answer  = flipped ? !g_flip_initial : g_flip_initial;
    g_fx.sb_active_calls++;
    return answer ? OCA_SECURE_TRUE : OCA_SECURE_FALSE;
}

/* Arm the flipping reporter: `after` calls of `initial`, then the opposite. */
static void arm_flip(int after, bool initial)
{
    g_flip_after   = after;
    g_flip_initial = initial;
}

/* Every consumer that confirms the determination inside
 * oca_validate_manifest(), in order: the crypto-field-size check, the signature
 * posture, ROOT-key authorization, revocation, security_version, signature,
 * the security_version recheck when it is built in, and last the check that
 * authentication is complete. The encryption precondition confirms too, but
 * only for a manifest that declares encryption. */
#if OCA_RECHECK_SECURITY_VERSION
#define GATED_CONSUMERS 8
#else
#define GATED_CONSUMERS 7
#endif

/* A manifest that names the classical class but leaves secure_boot_enforced
 * clear, so the device's report decides whether secure boot is in force, with a
 * signing description that holds up if it is. */
static void build_device_decided_manifest(uint8_t buf[OCA_CLASSIC_BODY_SIZE])
{
    build_secure_manifest(buf);
    buf[OCA_OFF_SECURE_BOOT_CONTROL] = 0x02u;
}

/* The headline property, checked at EVERY consumer rather than once.
 *
 * Each iteration lets the determination and the confirms before consumer N see
 * the honest answer, then flips the device underneath consumer N. A confirm
 * missing from any one consumer shows up here and nowhere else — the earlier
 * consumers pass, and that consumer silently acts on a stale record.
 */
TEST(test_a_reporter_that_changes_its_answer_is_caught_at_each_consumer)
{
    /* The determination itself is consultation 0, the encryption precondition
     * consultation 1 — which is why the manifest below declares encryption,
     * and names an enabled cipher so the payload algorithm check lets it pass —
     * and the GATED_CONSUMERS follow. Flipping before consultation N means
     * 0..N-1 agree and N does not, so each iteration lands the disagreement on
     * a different consumer. */
    int flip_at;
    for (flip_at = 1; flip_at <= 1 + GATED_CONSUMERS; ++flip_at) {
        uint8_t buf[OCA_CLASSIC_BODY_SIZE];
        build_device_decided_manifest(buf);
        buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;
        buf[OCA_OFF_ENCRYPTION_TYPE] = CFG_AES_128 ? OCA_ENCRYPTION_TYPE_AES_128_CBC
                                                   : OCA_ENCRYPTION_TYPE_AES_256_CBC;
        buf[OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT] = 0x01u;
        test_fixture_reset();

        oca_callbacks_t cb;
        build_devstate_cb(&cb, buf);
        arm_flip(flip_at, true);            /* in force, then not */
        cb.is_secure_boot_active = sb_flipping_active_cb;

        oca_validation_context_t ctx;
        oca_validation_context_init(&ctx);
        ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                      OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
    }
}

/* Both directions. The dangerous flip is secure -> insecure, because that is the
 * one that skips verification, but a checker that only catches one direction is
 * one somebody will later "simplify" into catching neither. */
TEST(test_a_flip_to_secure_is_caught_as_readily_as_a_flip_to_insecure)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    test_fixture_reset();

    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    arm_flip(1, false);                     /* NOT in force, then in force */
    cb.is_secure_boot_active = sb_flipping_active_cb;

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
}

/* The positive control. Without it, every assertion above passes on a build
 * where the confirm hard-fails unconditionally. */
TEST(test_a_stable_reporter_confirms_clean_through_every_consumer)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_device_decided_manifest(buf);
    test_fixture_reset();

    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_active = sb_active_counting_cb;   /* stable: always true */

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx), OCA_OK);

    /* Secure boot was genuinely in force and the gated work genuinely ran, so
     * the clean confirm above is not a clean confirm of nothing. */
    ASSERT_TRUE(ctx.secure_boot_enabled == OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_authenticated == OCA_SECURE_TRUE);
    ASSERT_EQ_INT(g_fx.sig_calls, 1);
}

/* One determination, then one confirm per consumer — stated as an exact count.
 *
 * A loose bound would keep passing if a consumer lost its confirm. The count is
 * the determination plus the GATED_CONSUMERS, and — only when the manifest
 * declares encryption — the encryption precondition. Both cases are
 * asserted, because the difference between them IS the precondition's
 * short-circuit: it tests the control bit before consulting anything, so a
 * cleartext manifest pays nothing for a rule that cannot apply to it.
 *
 * If either number changes, a consumer was added or one stopped confirming.
 * Both deserve a deliberate look at this line rather than a quiet re-baseline.
 */
TEST(test_the_determination_costs_one_consultation_per_consumer)
{
    const int gated = GATED_CONSUMERS;
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    oca_validation_context_t ctx;

    /* Cleartext: the encryption precondition returns before it confirms. */
    build_device_decided_manifest(buf);
    test_fixture_reset();
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_disabled = sb_disabled_false_cb;
    cb.is_secure_boot_active   = sb_active_counting_cb;

    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sb_active_calls,   1 + gated);
    ASSERT_EQ_INT(g_fx.sb_disabled_calls, 1 + gated);
    /* Secure boot really was in force, so the counts above are not the counts of
     * a validation that skipped everything. */
    ASSERT_EQ_INT(g_fx.sig_calls, 1);
    ASSERT_EQ_INT(g_fx.revoke_calls, 1);

    /* Encryption declared: the precondition now confirms too. This half needs
     * a cipher the build enables. A build with none rejects the manifest at the
     * payload algorithm check, so there is no count to compare. */
    if (!(CFG_AES_128 || CFG_AES_256)) {
        return;
    }
    build_device_decided_manifest(buf);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;
    buf[OCA_OFF_ENCRYPTION_TYPE] = CFG_AES_128 ? OCA_ENCRYPTION_TYPE_AES_128_CBC
                                               : OCA_ENCRYPTION_TYPE_AES_256_CBC;
    buf[OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT] = 0x01u;
    test_fixture_reset();
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_disabled = sb_disabled_false_cb;
    cb.is_secure_boot_active   = sb_active_counting_cb;

    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sb_active_calls,   2 + gated);
    ASSERT_EQ_INT(g_fx.sb_disabled_calls, 2 + gated);
}

/* The determination reads the manifest's secure_boot_control bit as its highest
 * priority input, so it must not run on a body that failed its integrity check.
 * Asserted on the reporters rather than the return code: the code alone cannot
 * tell "the hash check ran first" from "the determination ran and agreed". */
TEST(test_the_determination_runs_after_the_manifest_hash)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    test_fixture_reset();

    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.hash                  = stub_hash_fail;
    cb.is_secure_boot_disabled = sb_disabled_false_cb;
    cb.is_secure_boot_active   = sb_active_counting_cb;

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                  OCA_FAIL_MANIFEST_HASH);
    ASSERT_EQ_INT(g_fx.sb_active_calls, 0);
    ASSERT_EQ_INT(g_fx.sb_disabled_calls, 0);
    ASSERT_TRUE(ctx.secure_boot_determined != OCA_SECURE_TRUE);
}

/* Each gated check refuses a context no determination has settled, and refuses it
 * without touching the device. Wired fully, so a CALLBACK_UNAVAILABLE cannot
 * masquerade as the refusal. */
TEST(test_every_gated_check_refuses_an_undetermined_context)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);

    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
    ASSERT_EQ_INT(oca_check_security_version(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);

    ASSERT_EQ_INT(g_fx.revoke_calls, 0);
    ASSERT_EQ_INT(g_fx.secver_calls, 0);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
    ASSERT_EQ_INT(g_fx.set_calls, 0);   /* irreversible; verified, not assumed */

    /* NULL is the same answer, for the same reason. */
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, NULL),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
    ASSERT_EQ_INT(oca_check_security_version(buf, &cb, NULL),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, NULL),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
    ASSERT_EQ_INT(g_fx.set_calls, 0);
}

/* The determination speaks in oca_secure_bool_t all the way out, so a corrupted
 * word can never be mistaken for either answer.
 *
 * This is what a plain `bool` could not give: there, "in force" and "not in
 * force" are 1 and 0, adjacent values one bit apart, and every corrupted byte is
 * one or the other. Here both answers are full-width complements and everything
 * else is neither — which is why the confirm's equality comparison can reject a
 * stale record outright rather than having to guess which side is right. */
TEST(test_the_determination_answers_only_in_hardened_words)
{
    uint8_t secure[OCA_CLASSIC_BODY_SIZE];
    uint8_t clear[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(secure);
    build_minimal_manifest(clear);

    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_inactive_cb;

    /* Both answers are exactly one of the two patterns — never 0 or 1, which is
     * what a bool would have produced and what a truthiness test would accept. */
    ASSERT_TRUE(oca_secure_boot_active(secure, &cb) == OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_secure_boot_active(clear, &cb) == OCA_SECURE_FALSE);
    ASSERT_TRUE(oca_secure_boot_device_disabled(&cb) == OCA_SECURE_FALSE);

    /* And the complement relationship holds, which is the property that makes a
     * small-multiplicity bit fault unable to turn one answer into the other. */
    ASSERT_EQ_INT((long)(OCA_SECURE_TRUE ^ OCA_SECURE_FALSE), 0xFFFFFFFFL);
}

/* Reporters that answer with something the library does not recognise.
 *
 * `return 1;` is the realistic one — the shape an integrator writes from muscle
 * memory, or from a `bool` implementation ported without reading the type. The
 * others stand in for a glitched or uninitialized word. */
static oca_secure_bool_t sb_active_returns_one_cb(void)
{
    g_fx.sb_active_calls++; return 1u;
}
static oca_secure_bool_t sb_active_returns_zero_cb(void)
{
    g_fx.sb_active_calls++; return 0u;
}
static oca_secure_bool_t sb_disabled_returns_one_cb(void)
{
    g_fx.sb_disabled_calls++; return 1u;
}
static oca_secure_bool_t sb_disabled_returns_garbage_cb(void)
{
    g_fx.sb_disabled_calls++; return 0xFFFFFFFFu;
}

/* An unrecognised answer from either reporter leaves secure boot ON.
 *
 * The two callbacks need OPPOSITE normalizations to get there, which is the
 * whole reason this is worth a test. is_secure_boot_active must treat anything
 * that is not exactly FALSE as enforced; is_secure_boot_disabled must treat
 * anything that is not exactly TRUE as not-asserted. Get either backwards and a
 * `return 1;` — or a glitched word — turns verification off.
 *
 * Under the old plain-bool signatures none of this was expressible: `1` and
 * `0xFFFFFFFF` were both simply true, and true from is_secure_boot_disabled
 * meant secure boot off. */
TEST(test_an_unrecognized_reporter_answer_leaves_secure_boot_on)
{
    uint8_t clear[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(clear);          /* bit clear: the device decides */

    oca_callbacks_t cb;

    /* is_secure_boot_active: only an exact FALSE turns verification off. */
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_active_returns_one_cb;
    ASSERT_TRUE(oca_secure_boot_active(clear, &cb) == OCA_SECURE_TRUE);

    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_active_returns_zero_cb;
    ASSERT_TRUE(oca_secure_boot_active(clear, &cb) == OCA_SECURE_TRUE);

    /* The control: an exact FALSE is honored, so the two above are not passing
     * because the reporter is being ignored altogether. */
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_active = sb_inactive_cb;
    ASSERT_TRUE(oca_secure_boot_active(clear, &cb) == OCA_SECURE_FALSE);

    /* is_secure_boot_disabled: only an exact TRUE asserts the disable. */
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_disabled = sb_disabled_returns_one_cb;
    ASSERT_TRUE(oca_secure_boot_device_disabled(&cb) == OCA_SECURE_FALSE);
    ASSERT_TRUE(oca_secure_boot_active(clear, &cb) == OCA_SECURE_TRUE);

    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_disabled = sb_disabled_returns_garbage_cb;
    ASSERT_TRUE(oca_secure_boot_device_disabled(&cb) == OCA_SECURE_FALSE);
    ASSERT_TRUE(oca_secure_boot_active(clear, &cb) == OCA_SECURE_TRUE);

    /* And its control, so the disable path is known to still work. */
    memset(&cb, 0, sizeof cb);
    cb.is_secure_boot_disabled = sb_disabled_true_cb;
    ASSERT_TRUE(oca_secure_boot_device_disabled(&cb) == OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_secure_boot_active(clear, &cb) == OCA_SECURE_FALSE);
}

/* The same property through the pipeline: a `return 1;` reporter must not be the
 * difference between a signature being verified and not. */
TEST(test_a_return_one_reporter_still_gets_signature_verification)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_device_decided_manifest(buf);
    test_fixture_reset();

    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_disabled = sb_disabled_returns_one_cb;  /* "disabled", badly */
    cb.is_secure_boot_active   = sb_active_returns_one_cb;    /* "active", badly */

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.secure_boot_enabled == OCA_SECURE_TRUE);
    ASSERT_EQ_INT(g_fx.sig_calls, 1);
}

/* A corrupted `engaged` word ENGAGES the caller's check rather than skipping it.
 *
 * The confirm hands `engaged` back across a function return, and in a plain bool
 * that value is one byte whose zero state is the one that skips verification.
 * Here zero is neither pattern, so it fails toward running the check. Driven
 * through the real consumers rather than asserted about the helper, because it
 * is the consumers' comparisons that have to be right. */
TEST(test_a_corrupted_engaged_word_runs_the_check_rather_than_skipping_it)
{
    static const oca_secure_bool_t corrupt[] = {
        0x00000000u, 0xFFFFFFFFu, 0x00000001u,
        OCA_SECURE_FALSE ^ 1u, OCA_SECURE_FALSE ^ 0x80000000u
    };
    unsigned i;
    for (i = 0; i < sizeof corrupt / sizeof corrupt[0]; ++i) {
        /* Stand in for the confirm's output and apply each consumer's own test.
         * Only the intact FALSE may skip a gated check... */
        ASSERT_TRUE(corrupt[i] != OCA_SECURE_FALSE);
        /* ...and only the intact TRUE may let the encryption rule pass. */
        ASSERT_TRUE(corrupt[i] != OCA_SECURE_TRUE);
    }

    /* The same property end to end: a manifest declaring encryption on a
     * non-secure part is refused, and the refusal comes from the encryption rule
     * rather than from something upstream having already failed. */
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;
    test_fixture_reset();

    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_active = sb_inactive_cb;

    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                  OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
    ASSERT_EQ_INT(g_fx.identity_calls, 0);
}

/* A recorded determination that disagrees with the device is refused even when
 * the record says the SAFER thing. The rule is that the two must match, not that
 * the record must be permissive — a context claiming "not in force" on a part
 * that reports in force is just as much a fault indication. */
TEST(test_a_record_disagreeing_in_the_safe_direction_is_still_refused)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);          /* manifest bit set: live answer is TRUE */
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);

    /* Copies, because oca_check_signature writes the authentication flag. */
    oca_validation_context_t stale = g_determined_nonsecure;
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &stale),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);

    /* And the matching record is accepted, so the refusal above is about the
     * disagreement rather than about the constant. */
    oca_validation_context_t fresh = g_authorized_secure;
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &fresh), OCA_OK);
    ASSERT_EQ_INT(g_fx.sig_calls, 1);
}

TEST(test_commit_secure_boot_disabled_noop)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(buf);            /* manifest secure_boot enable bit off */
    set_revoke_bit(buf, 5);
    buf[OCA_OFF_MANIFEST_SECURITY_VERSION] = 0x04u;
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_active = sb_inactive_cb;  /* and device reports secure boot off */
    oca_validation_context_t ctx = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.set_calls, 0);      /* nothing written */
}

/* Validation is read-only: a full successful oca_validate must not write device
 * state; only the explicit commit does. */
TEST(test_validate_is_read_only_then_commit)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);             /* not revoked; security version 0 (superset of 0) */
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    g_fx.sig_calls = 0;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate(buf, OCA_CLASSIC_BODY_SIZE, &cb, &ctx, NULL), OCA_OK);
    ASSERT_EQ_INT(g_fx.set_calls, 0);      /* validation never commits */
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(g_fx.set_calls > 0);       /* explicit commit does write */
}

/* ------------------------------------------------------------------ */
/* Device state is committed only for an authenticated manifest       */
/* ------------------------------------------------------------------ */

/* A commit burns fuses, so it acts only on a manifest whose signatures were
 * actually checked. A context that was determined and authorized but never
 * verified is refused, and neither family's state is read or written. */
TEST(test_commit_refuses_a_context_no_signature_check_authenticated)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    buf[OCA_OFF_PUBLIC_KEY_CLASSIC_REVOKE] = 0x20u;
    set_pqc_revoke_bit(buf, 5);
    buf[OCA_OFF_MANIFEST_SECURITY_VERSION] = 0x04u;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx),
                  OCA_FAIL_AUTHENTICATION_INCOMPLETE);
    ASSERT_EQ_INT(g_fx.set_calls, 0);
    ASSERT_EQ_INT(g_fx.revoke_calls, 0);
}

/* The context a failed validation leaves behind cannot advance device state:
 * the integrator who ignores the validation verdict still burns nothing. */
TEST(test_commit_refuses_the_context_of_a_failed_validation)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    set_revoke_bit(buf, 5);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.verify_signature = failing_signature_cb;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx), OCA_FAIL_SIGNATURE);
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx),
                  OCA_FAIL_AUTHENTICATION_INCOMPLETE);
    ASSERT_EQ_INT(g_fx.set_calls, 0);
}

/* Only the intact TRUE pattern authenticates: every other word refuses. */
TEST(test_commit_refuses_a_corrupted_authentication_word)
{
    static const oca_secure_bool_t corrupt[] = {
        0x00000000u, 0xFFFFFFFFu, OCA_SECURE_FALSE,
        OCA_SECURE_TRUE ^ 1u, OCA_SECURE_TRUE ^ 0x80000000u
    };
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    set_revoke_bit(buf, 5);
    for (unsigned i = 0; i < sizeof corrupt / sizeof corrupt[0]; ++i) {
        test_fixture_reset();
        oca_callbacks_t cb;
        build_devstate_cb(&cb, buf);
        oca_validation_context_t ctx = verified_for(buf, &cb);
        ASSERT_EQ_INT(ctx.secure_boot_authenticated, OCA_SECURE_TRUE);
        ctx.secure_boot_authenticated = corrupt[i];
        ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx),
                      OCA_FAIL_AUTHENTICATION_INCOMPLETE);
        ASSERT_EQ_INT(g_fx.set_calls, 0);
    }
}

/* ------------------------------------------------------------------ */
/* An enforced class must select a ROOT key                           */
/* ------------------------------------------------------------------ */

/* With secure boot in force, a class that selects no key authorizes nothing,
 * and would leave revocation nothing to check. Refused before the anchor is
 * consulted, so an anchor that ignores the select bitmap cannot rescue it. */
TEST(test_an_enforced_classic_class_that_selects_no_key_is_unauthorized)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_PUBLIC_KEY_SELECT] = 0x00u;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    g_authorize_calls = 0;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx),
                  OCA_FAIL_ROOT_KEY_UNAUTHORIZED);
    ASSERT_EQ_INT(g_authorize_calls, 0);
    ASSERT_TRUE(ctx.secure_boot_key_authorized_classic != OCA_SECURE_TRUE);
}

TEST(test_an_enforced_pqc_class_that_selects_no_key_is_unauthorized)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    buf[OCA_PQC_OFF_PUBLIC_KEY_SELECT] = 0x00u;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    g_authorize_calls = 0;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx),
                  OCA_FAIL_ROOT_KEY_UNAUTHORIZED);
    ASSERT_EQ_INT(g_authorize_calls, 1);    /* the classical key, which selects one */
    ASSERT_TRUE(ctx.secure_boot_key_authorized_pqc != OCA_SECURE_TRUE);
}

/* The two reserved bytes of the bitmap select nothing: a key "selected" only
 * there is still no key. */
TEST(test_select_bits_only_in_the_reserved_bytes_select_no_key)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_PUBLIC_KEY_SELECT] = 0x00u;
    buf[OCA_OFF_PUBLIC_KEY_SELECT + OCA_ROOT_KEY_BITMAP_USED_BYTES] = 0x01u;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    g_authorize_calls = 0;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx),
                  OCA_FAIL_ROOT_KEY_UNAUTHORIZED);
    ASSERT_EQ_INT(g_authorize_calls, 0);
}

/* ------------------------------------------------------------------ */
/* Device-state reads fail closed                                     */
/* ------------------------------------------------------------------ */

/* Reports success without writing its output. */
static oca_result_t revoke_read_writing_nothing(oca_key_algorithm_t algo,
                                                uint8_t out[16])
{
    (void)algo; (void)out;
    g_fx.revoke_calls++;
    return OCA_OK;
}

static oca_result_t secver_read_writing_nothing(uint8_t out[16])
{
    (void)out;
    return OCA_OK;
}

/* The check reads an unwritten revocation buffer as every key revoked. */
TEST(test_a_revocation_read_that_writes_nothing_revokes_every_key)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.get_root_key_revocation = revoke_read_writing_nothing;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_root_key_revocation(buf, &cb, &ctx),
                  OCA_FAIL_ROOT_KEY_REVOKED);
}

/* The anti-rollback check reads an unwritten flag buffer as every flag set. */
TEST(test_a_security_version_read_that_writes_nothing_is_a_rollback)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.get_security_version = secver_read_writing_nothing;
    oca_validation_context_t ctx = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_security_version(buf, &cb, &ctx),
                  OCA_FAIL_SECURITY_VERSION);
}

/* The commit ORs onto zeros instead, so an unwritten read never burns a bit
 * the manifest did not ask for. */
TEST(test_a_commit_over_an_unwritten_read_writes_only_the_manifest_bits)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    set_revoke_bit(buf, 5);
    buf[OCA_OFF_MANIFEST_SECURITY_CONTROL] = 0x3Du;   /* commit revocation only */
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    cb.get_root_key_revocation = revoke_read_writing_nothing;
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.revoke[0], 0x20u);
    for (unsigned i = 1; i < 16u; ++i) {
        ASSERT_EQ_INT(g_fx.revoke[i], 0x00u);
    }
}

/* ------------------------------------------------------------------ */
/* Unreadable revocation state, per family                            */
/* ------------------------------------------------------------------ */

TEST(test_an_unreadable_revocation_state_fails_the_check_for_each_family)
{
    uint8_t classic[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(classic);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, classic);
    oca_validation_context_t ctx = determined_for(classic, &cb);
    g_fx.fail_get_revoke_classic = true;
    ASSERT_EQ_INT(oca_check_root_key_revocation(classic, &cb, &ctx),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);

    static uint8_t hybrid[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(hybrid, 0x07u);
    test_fixture_reset();
    build_devstate_cb(&cb, hybrid);
    g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
    ctx = determined_for(hybrid, &cb);
    g_fx.fail_get_revoke_pqc = true;
    ASSERT_EQ_INT(oca_check_root_key_revocation(hybrid, &cb, &ctx),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(g_fx.revoke_pqc_calls, 1);
}

/* A classic read failure stops the commit before anything is written. */
TEST(test_commit_writes_nothing_when_the_classic_revocation_read_fails)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    set_revoke_bit(buf, 5);
    buf[OCA_OFF_MANIFEST_SECURITY_VERSION] = 0x04u;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx = verified_for(buf, &cb);
    g_fx.fail_get_revoke_classic = true;
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(g_fx.set_calls, 0);
}

/* A PQC read failure stops the commit after the classic write: the classic
 * revocation is already burned, and nothing after the PQC family — security
 * version, posture registers — is written. */
TEST(test_commit_stops_at_an_unreadable_pqc_revocation_state)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    buf[OCA_OFF_PUBLIC_KEY_CLASSIC_REVOKE] = 0x20u;
    set_pqc_revoke_bit(buf, 5);
    buf[OCA_OFF_MANIFEST_SECURITY_VERSION] = 0x04u;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
    oca_validation_context_t ctx = verified_for(buf, &cb);
    g_fx.fail_get_revoke_pqc = true;
    ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(g_fx.set_revoke_classic_calls, 1);
    ASSERT_EQ_INT(g_fx.set_revoke_pqc_calls, 0);
    ASSERT_EQ_INT(g_fx.set_calls, 1);
    ASSERT_EQ_INT(g_fx.secver[0], 0x00u);
}

/* ------------------------------------------------------------------ */
/* Crypto blobs carry the validated size                              */
/* ------------------------------------------------------------------ */

/* Each blob carries the manifest's own size field, so a backend reads the
 * value's length rather than keeping a per-algorithm table. Index 0 is the
 * classical class and 1 the PQC class, in both checks. */
TEST(test_every_blob_carries_its_declared_size)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    test_fixture_reset();
    g_authorize_calls = 0;
    g_verify_fail_enabled = false;
    oca_callbacks_t cb;
    memset(&cb, 0, sizeof cb);
    cb.is_key_authorized = authorize_capture_cb;
    cb.verify_signature  = verify_capture_cb;
    wire_posture(&cb);
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_auth_pk_blob[0].length, 388);
    ASSERT_EQ_INT(g_auth_pk_blob[1].length, OCA_PQC_ML_DSA_87_PUBLIC_KEY_BYTES);
    ASSERT_EQ_INT(g_verify_pk_blob[0].length, 388);
    ASSERT_EQ_INT(g_verify_pk_blob[1].length, OCA_PQC_ML_DSA_87_PUBLIC_KEY_BYTES);
    ASSERT_EQ_INT(g_verify_sig_blob[0].length, 384);
    ASSERT_EQ_INT(g_verify_sig_blob[1].length, OCA_PQC_ML_DSA_87_SIGNATURE_BYTES);
}

/* ------------------------------------------------------------------ */
/* The device's signature posture                                     */
/* ------------------------------------------------------------------ */

/* Device posture values, in the manifest registers' own bit layout. */
static const uint64_t REVOKE_RSA_3072        = 1ull << 0;
static const uint64_t REVOKE_P256            = 1ull << 2;
static const uint64_t REVOKE_ML_DSA_44       = 1ull << 24;
static const uint64_t REVOKE_ML_DSA_65       = 1ull << 25;
static const uint64_t REVOKE_ML_DSA_87       = 1ull << 26;
static const uint64_t REVOKE_CLASSICAL_BITS  = 0xFFull;
static const uint64_t REVOKE_PQC_BITS        = 0xFFull << 24;
static const uint64_t REVOKE_CLASSICAL_GROUP = 0xCAull << 8;
static const uint64_t REVOKE_PQC_GROUP       = 0xACull << 32;
static const uint64_t COHORT_ROOT_CLASSICAL  = 0x1ull;
static const uint64_t COHORT_ROOT_PQC        = 0x2ull;

/* Store a register value little-endian, as the device reports it. */
static void set_posture_register(uint8_t reg[8], uint64_t value)
{
    for (unsigned i = 0; i < 8u; ++i) {
        reg[i] = (uint8_t)(value >> (8u * i));
    }
}

/* The posture check's verdict on `buf` under this device posture, with
 * secure boot determined for it. */
static oca_result_t posture_verdict(const uint8_t *buf, uint64_t class_revoke,
                                    uint64_t cohort)
{
    test_fixture_reset();
    set_posture_register(g_fx.class_revoke, class_revoke);
    set_posture_register(g_fx.cohort, cohort);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    (void)oca_determine_secure_boot(buf, &cb, &ctx);
    return oca_check_signature_posture(buf, &cb, &ctx);
}

static oca_result_t posture_for_pqc(uint8_t control, uint64_t class_revoke,
                                    uint64_t cohort)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, control);
    return posture_verdict(buf, class_revoke, cohort);
}

static oca_result_t posture_for_pqc_type(uint8_t pqc_type, uint64_t class_revoke)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    buf[OCA_PQC_OFF_SIGNATURE_TYPE] = pqc_type;
    return posture_verdict(buf, class_revoke, 0u);
}

static oca_result_t posture_for_classic(uint8_t classic_type, uint64_t class_revoke,
                                        uint64_t cohort)
{
    static uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    build_secure_manifest(buf);
    buf[OCA_OFF_SIGNATURE_TYPE] = classic_type;
    return posture_verdict(buf, class_revoke, cohort);
}

TEST(test_a_device_with_no_posture_accepts_every_signature_choice)
{
    ASSERT_EQ_INT(posture_for_pqc(0x03u, 0u, 0u), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, 0u, 0u), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, 0u, 0u), OCA_OK);
    ASSERT_EQ_INT(posture_for_classic(OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256, 0u, 0u),
                  OCA_OK);
}

/* A disabled algorithm refuses every enforced class that signs with it, and
 * only those. */
TEST(test_a_disabled_algorithm_refuses_the_classes_that_use_it)
{
    ASSERT_EQ_INT(posture_for_pqc(0x05u, REVOKE_ML_DSA_87, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_ML_DSA_87, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_pqc(0x03u, REVOKE_ML_DSA_87, 0u), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x03u, REVOKE_RSA_3072, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, REVOKE_RSA_3072, 0u), OCA_OK);
    ASSERT_EQ_INT(posture_for_classic(OCA_PRIMITIVE_ECDSA_P256_SHA256, REVOKE_P256, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_classic(OCA_PRIMITIVE_ECDSA_P256_SHA256, REVOKE_RSA_3072, 0u),
                  OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, REVOKE_ML_DSA_44 | REVOKE_ML_DSA_65, 0u), OCA_OK);
}

/* Each signature_type the format defines maps to its own algorithm-class bit:
 * that bit refuses it, and every other bit of its group does not. */
TEST(test_every_defined_signature_type_maps_to_its_revocation_bit)
{
    static const struct { uint8_t type; unsigned bit; } classic[] = {
        {0x01u, 0}, {0x02u, 0}, {0x03u, 1}, {0x04u, 1}, {0x05u, 2}, {0x06u, 3},
        {0x07u, 4}, {0x0Au, 5}, {0x0Bu, 6}, {0xF0u, 7}, {0xFFu, 7},
    };
    static const struct { uint8_t type; unsigned bit; } pqc[] = {
        {0x31u, 24}, {0x32u, 25}, {0x33u, 26}, {0x41u, 27}, {0x42u, 27},
        {0x51u, 28}, {0x54u, 28}, {0x52u, 29}, {0x55u, 29}, {0x53u, 30},
        {0x56u, 30}, {0xF0u, 31}, {0xFFu, 31},
    };
    for (unsigned i = 0; i < sizeof classic / sizeof classic[0]; ++i) {
        uint64_t own = 1ull << classic[i].bit;
        ASSERT_EQ_INT(posture_for_classic(classic[i].type, own, 0u),
                      OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
        ASSERT_EQ_INT(posture_for_classic(classic[i].type, REVOKE_CLASSICAL_BITS & ~own, 0u),
                      OCA_OK);
    }
    for (unsigned i = 0; i < sizeof pqc / sizeof pqc[0]; ++i) {
        uint64_t own = 1ull << pqc[i].bit;
        ASSERT_EQ_INT(posture_for_pqc_type(pqc[i].type, own),
                      OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
        ASSERT_EQ_INT(posture_for_pqc_type(pqc[i].type, REVOKE_PQC_BITS & ~own), OCA_OK);
    }
}

/* A type the format does not define names no algorithm class, and is refused
 * as reserved rather than waved through. */
TEST(test_an_undefined_signature_type_is_refused_by_the_posture_check)
{
    ASSERT_EQ_INT(posture_for_classic(0x08u, 0u, 0u), OCA_FAIL_ALGORITHM_RESERVED);
    ASSERT_EQ_INT(posture_for_pqc_type(0x34u, 0u), OCA_FAIL_ALGORITHM_RESERVED);
}

/* Only the intact group code disables a whole group; a fragment of it, which
 * can accumulate by OR, disables nothing. */
TEST(test_only_an_intact_group_code_disables_its_group)
{
    ASSERT_EQ_INT(posture_for_pqc(0x05u, REVOKE_PQC_GROUP, 0u),
                  OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE);
    ASSERT_EQ_INT(posture_for_pqc(0x03u, REVOKE_PQC_GROUP, 0u), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x03u, REVOKE_CLASSICAL_GROUP, 0u),
                  OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, REVOKE_CLASSICAL_GROUP, 0u), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, 0x8Cull << 32, 0u), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x03u, 0x4Aull << 8, 0u), OCA_OK);
}

/* The ROOT nibble names the cohorts the device demands; a manifest must
 * enforce each of them. */
TEST(test_the_root_cohort_demands_its_signature_classes)
{
    ASSERT_EQ_INT(posture_for_pqc(0x03u, 0u, COHORT_ROOT_PQC),
                  OCA_FAIL_SIGNATURE_COHORT_REQUIRED);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, 0u, COHORT_ROOT_PQC), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, 0u, COHORT_ROOT_PQC), OCA_OK);
    ASSERT_EQ_INT(posture_for_classic(OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256, 0u,
                                      COHORT_ROOT_PQC),
                  OCA_FAIL_SIGNATURE_COHORT_REQUIRED);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, 0u, COHORT_ROOT_CLASSICAL),
                  OCA_FAIL_SIGNATURE_COHORT_REQUIRED);
    ASSERT_EQ_INT(posture_for_pqc(0x03u, 0u, COHORT_ROOT_CLASSICAL), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, 0u, COHORT_ROOT_CLASSICAL | COHORT_ROOT_PQC), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, 0u, COHORT_ROOT_CLASSICAL | COHORT_ROOT_PQC),
                  OCA_FAIL_SIGNATURE_COHORT_REQUIRED);
}

/* A wholly disabled group withdraws the device's demand for that cohort, and
 * a manifest whose only signature is in that group is still refused. */
TEST(test_a_disabled_group_withdraws_its_cohort_demand)
{
    ASSERT_EQ_INT(posture_for_pqc(0x03u, REVOKE_PQC_GROUP, COHORT_ROOT_PQC), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, REVOKE_PQC_GROUP, COHORT_ROOT_PQC),
                  OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, REVOKE_CLASSICAL_GROUP, COHORT_ROOT_CLASSICAL),
                  OCA_OK);
    /* Every per-algorithm bit without the group code is not a group disable:
     * the demand stands. */
    ASSERT_EQ_INT(posture_for_pqc(0x03u, REVOKE_PQC_BITS, COHORT_ROOT_PQC),
                  OCA_FAIL_SIGNATURE_COHORT_REQUIRED);
}

/* Bits for entities this library does not engage — the verifier key and the
 * co-signers — and the nibble's reserved bits demand nothing. */
TEST(test_cohort_bits_outside_the_root_demand_are_ignored)
{
    ASSERT_EQ_INT(posture_for_pqc(0x03u, 0u, 0x2ull << 4), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x03u, 0u, 0x3333333333ull & ~0xFull), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x03u, 0u, 0xCull), OCA_OK);
}

/* Run the posture check on `buf` under each device state below: every ROOT
 * nibble, against class bits, group codes, a group code with a class bit, and
 * a fragment of each group code. True when the word each run leaves says what
 * its result says: set for OCA_OK, and not set for a refusal. `runs` and
 * `passed` count the runs and those that returned OCA_OK. */
static bool posture_word_follows_the_result(const uint8_t *buf, unsigned *runs,
                                            unsigned *passed)
{
    const uint64_t revocations[] = {
        0u, REVOKE_RSA_3072, REVOKE_P256, REVOKE_ML_DSA_65, REVOKE_ML_DSA_87,
        REVOKE_CLASSICAL_BITS, REVOKE_PQC_BITS, REVOKE_CLASSICAL_BITS | REVOKE_PQC_BITS,
        REVOKE_CLASSICAL_GROUP, REVOKE_PQC_GROUP, REVOKE_CLASSICAL_GROUP | REVOKE_PQC_GROUP,
        REVOKE_CLASSICAL_GROUP | REVOKE_RSA_3072, REVOKE_PQC_GROUP | REVOKE_ML_DSA_87,
        REVOKE_CLASSICAL_GROUP | REVOKE_ML_DSA_87, REVOKE_PQC_GROUP | REVOKE_RSA_3072,
        0x4Aull << 8, 0x8Cull << 32,
    };
    bool follows = true;
    for (unsigned i = 0u; i < sizeof revocations / sizeof revocations[0]; ++i) {
        for (uint64_t cohort = 0u; cohort <= OCA_COHORT_ROOT_NIBBLE_MASK; ++cohort) {
            test_fixture_reset();
            set_posture_register(g_fx.class_revoke, revocations[i]);
            set_posture_register(g_fx.cohort, cohort);
            oca_callbacks_t cb;
            build_devstate_cb(&cb, buf);
            oca_validation_context_t ctx;
            oca_validation_context_init(&ctx);
            (void)oca_determine_secure_boot(buf, &cb, &ctx);
            const bool ok = oca_check_signature_posture(buf, &cb, &ctx) == OCA_OK;
            follows = follows && (ok == (ctx.secure_boot_posture_met == OCA_SECURE_TRUE));
            *runs += 1u;
            *passed += ok ? 1u : 0u;
        }
    }
    return follows;
}

/* The posture check decides on branches, and then works the same decisions
 * out a second time from the values themselves for the word it writes. The
 * two workings must agree: the word is set when the check passes, and at no
 * other time. */
TEST(test_the_posture_word_is_set_exactly_when_the_posture_check_passes)
{
    static const struct { uint8_t classic; uint8_t pqc; } types[] = {
        { OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256, OCA_PRIMITIVE_ML_DSA_87 },
        { OCA_PRIMITIVE_ECDSA_P256_SHA256,        OCA_PRIMITIVE_ML_DSA_87 },
        { 0x08u,                                  OCA_PRIMITIVE_ML_DSA_87 },  /* no class */
        { OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256, 0x34u },                    /* no class */
    };
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    unsigned runs = 0u;
    unsigned passed = 0u;
    for (unsigned t = 0u; t < sizeof types / sizeof types[0]; ++t) {
        for (uint8_t control = 0x03u; control <= 0x07u; control += 2u) {
            build_secure_pqc_manifest(buf, control);
            buf[OCA_OFF_SIGNATURE_TYPE]     = types[t].classic;
            buf[OCA_PQC_OFF_SIGNATURE_TYPE] = types[t].pqc;
            ASSERT_TRUE(posture_word_follows_the_result(buf, &runs, &passed));
        }
        if (CFG_CLASSIC) {
            build_secure_manifest(buf);
            buf[OCA_OFF_SIGNATURE_TYPE] = types[t].classic;
            ASSERT_TRUE(posture_word_follows_the_result(buf, &runs, &passed));
        }
    }
    /* Both outcomes occur, so neither half of the comparison is idle. */
    ASSERT_TRUE(passed > 0u);
    ASSERT_TRUE(passed < runs);
}

/* The context under the posture check, and the word the reader below writes
 * over one of its class records. */
static oca_validation_context_t *g_posture_ctx;
static oca_secure_bool_t         g_class_record_written;
static bool                      g_class_record_is_pqc;

/* A cohort reader that also overwrites a class record in the context. The
 * posture check calls it after it has confirmed the class records, so the
 * check goes on with the word written here, as it would after a fault. */
static oca_result_t cohort_reader_rewriting_a_class_record(uint8_t out[8])
{
    if (g_class_record_is_pqc) {
        g_posture_ctx->secure_boot_enforce_pqc = g_class_record_written;
    } else {
        g_posture_ctx->secure_boot_enforce_classic = g_class_record_written;
    }
    return dev_get_cohort(out);
}

/* Run the posture check on a hybrid manifest, on a device with no posture,
 * while one class record is overwritten with `word`. Returns the vouching the
 * check leaves. */
static oca_secure_bool_t posture_word_with_a_class_record_rewritten(bool pqc,
                                                                    oca_secure_bool_t word)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.get_signature_cohort_enforce = cohort_reader_rewriting_a_class_record;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    (void)oca_determine_secure_boot(buf, &cb, &ctx);
    g_posture_ctx          = &ctx;
    g_class_record_is_pqc  = pqc;
    g_class_record_written = word;
    (void)oca_check_signature_posture(buf, &cb, &ctx);
    g_posture_ctx = NULL;
    return ctx.secure_boot_posture_met;
}

/* A class record that holds neither pattern says nothing about the class, so
 * the posture is not vouched for under one. */
TEST(test_a_class_record_that_holds_no_pattern_is_never_vouched_for)
{
    static const oca_secure_bool_t no_pattern[] = {
        0u, 0xFFFFFFFFu, OCA_SECURE_TRUE ^ 1u, OCA_SECURE_FALSE ^ 0x80000000u,
    };
    for (unsigned i = 0u; i < sizeof no_pattern / sizeof no_pattern[0]; ++i) {
        ASSERT_TRUE(posture_word_with_a_class_record_rewritten(false, no_pattern[i])
                    != OCA_SECURE_TRUE);
        ASSERT_TRUE(posture_word_with_a_class_record_rewritten(true, no_pattern[i])
                    != OCA_SECURE_TRUE);
    }
    /* A reader that writes the value the record already holds changes
     * nothing. */
    ASSERT_TRUE(posture_word_with_a_class_record_rewritten(false, OCA_SECURE_TRUE)
                == OCA_SECURE_TRUE);
    ASSERT_TRUE(posture_word_with_a_class_record_rewritten(true, OCA_SECURE_TRUE)
                == OCA_SECURE_TRUE);
}

/* Posture readers that report success without writing leave the buffers as
 * the check pre-filled them: every algorithm disabled, every cohort demanded. */
static oca_result_t posture_read_writing_nothing(uint8_t out[8])
{
    (void)out;
    return OCA_OK;
}

static oca_result_t posture_read_failing(uint8_t out[8])
{
    (void)out;
    return OCA_FAIL_CALLBACK_UNAVAILABLE;
}

/* Run the posture check on a PQC-only manifest with the given readers. */
static oca_result_t posture_with_readers(oca_result_t (*class_revoke)(uint8_t[8]),
                                         oca_result_t (*cohort)(uint8_t[8]))
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.get_signature_class_revoke   = class_revoke;
    cb.get_signature_cohort_enforce = cohort;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    (void)oca_determine_secure_boot(buf, &cb, &ctx);
    oca_result_t r = oca_check_signature_posture(buf, &cb, &ctx);
    if (r != OCA_OK) {
        ASSERT_TRUE(ctx.secure_boot_posture_met != OCA_SECURE_TRUE);
    }
    return r;
}

TEST(test_posture_readers_fail_closed)
{
    ASSERT_EQ_INT(posture_with_readers(NULL, dev_get_cohort),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(posture_with_readers(dev_get_class_revoke, NULL),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(posture_with_readers(posture_read_failing, dev_get_cohort),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(posture_with_readers(dev_get_class_revoke, posture_read_failing),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
    ASSERT_EQ_INT(posture_with_readers(posture_read_writing_nothing, dev_get_cohort),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_with_readers(dev_get_class_revoke, posture_read_writing_nothing),
                  OCA_FAIL_SIGNATURE_COHORT_REQUIRED);
    ASSERT_EQ_INT(posture_with_readers(dev_get_class_revoke, dev_get_cohort), OCA_OK);
}

/* With secure boot not in force there is no posture to meet, and no reader is
 * needed. */
TEST(test_the_posture_is_inert_when_secure_boot_is_off)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_minimal_pqc_manifest(buf);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_active        = sb_inactive_cb;
    cb.get_signature_class_revoke   = NULL;
    cb.get_signature_cohort_enforce = NULL;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx), OCA_OK);
}

TEST(test_the_posture_check_needs_a_settled_context)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t fresh;
    oca_validation_context_init(&fresh);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &fresh),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, NULL),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
}

/* A passing check vouches, a later refusing one withdraws the vouching: the
 * flag reports the latest posture check, never an earlier one. */
TEST(test_a_refused_posture_check_withdraws_an_earlier_vouching)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(ctx.secure_boot_posture_met, OCA_SECURE_TRUE);
    set_posture_register(g_fx.class_revoke, REVOKE_ML_DSA_87);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_TRUE(ctx.secure_boot_posture_met != OCA_SECURE_TRUE);
}

/* A call refused before it reads the posture — here because the recorded
 * determination no longer matches the manifest — withdraws an earlier vouching
 * too: the flag is cleared on entry, not only once the posture is reached. */
TEST(test_a_posture_check_refused_at_the_confirm_withdraws_an_earlier_vouching)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(ctx.secure_boot_posture_met, OCA_SECURE_TRUE);
    ctx.secure_boot_enabled = OCA_SECURE_FALSE;
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
    ASSERT_TRUE(ctx.secure_boot_posture_met != OCA_SECURE_TRUE);
}

/* The signature check refuses a context the posture check never vouched for,
 * before verifying anything. */
TEST(test_the_signature_check_needs_the_posture_vouching)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    test_fixture_reset();
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_FAIL_SIGNATURE_COHORT_REQUIRED);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
}

/* The composed pipeline applies the posture before any key is authorized or
 * used. */
TEST(test_validation_applies_the_posture_before_any_key_is_used)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x05u);
    test_fixture_reset();
    set_posture_register(g_fx.class_revoke, REVOKE_ML_DSA_87);
    g_authorize_calls = 0;
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(g_authorize_calls, 0);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);

    build_secure_pqc_manifest(buf, 0x03u);
    test_fixture_reset();
    set_posture_register(g_fx.cohort, COHORT_ROOT_PQC);
    build_devstate_cb(&cb, buf);
    g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_COHORT_REQUIRED);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
}

/* ------------------------------------------------------------------ */
/* Signatures of a group the device has disabled                      */
/* ------------------------------------------------------------------ */

/* Each group code as the device stores it, with the class it skips and the
 * class it leaves to verify. */
static const struct {
    uint64_t            code;
    oca_key_algorithm_t skipped;
    oca_key_algorithm_t verified;
} GROUP_CASES[] = {
    { 0xCAull << 8,  OCA_KEY_ALGO_CLASSIC, OCA_KEY_ALGO_PQC },
    { 0xACull << 32, OCA_KEY_ALGO_PQC,     OCA_KEY_ALGO_CLASSIC },
};
#define GROUP_CASE_COUNT (sizeof GROUP_CASES / sizeof GROUP_CASES[0])

/* Which family an authorization callback refuses; see authorize_all_but_cb. */
static oca_key_algorithm_t g_authorize_refused_algo;

/* Authorizes every key but those of one family. */
static oca_result_t authorize_all_but_cb(const oca_crypto_blob_t *public_key,
                                         const uint8_t select[16])
{
    (void)select;
    g_authorize_calls++;
    return (public_key->key_algorithm == g_authorize_refused_algo)
           ? OCA_FAIL_ROOT_KEY_UNAUTHORIZED : OCA_OK;
}

/* A callback table for the hand-composed signature sequence: every key is
 * authorized, and the verifier records which class each call was for. */
static void build_skip_cb(oca_callbacks_t *cb)
{
    memset(cb, 0, sizeof *cb);
    cb->is_key_authorized = authorize_any_cb;
    cb->verify_signature  = verify_capture_cb;
    wire_posture(cb);
}

/* The determination, the posture check, key authorization and the signature
 * check, composed by hand on `buf`. Returns the first refusal, or the
 * signature check's verdict. */
static oca_result_t signature_verdict(const uint8_t *buf, const oca_callbacks_t *cb,
                                      oca_validation_context_t *ctx)
{
    oca_validation_context_init(ctx);
    oca_result_t r = oca_determine_secure_boot(buf, cb, ctx);
    if (r == OCA_OK) {
        r = oca_check_signature_posture(buf, cb, ctx);
    }
    if (r == OCA_OK) {
        r = oca_check_root_key_authorized(buf, cb, ctx);
    }
    if (r == OCA_OK) {
        r = oca_check_signature(buf, cb, ctx);
    }
    return r;
}

/* The same sequence, with the device reporting `at_posture` as its class
 * revocation to the posture check and `at_signature` to the signature check. */
static oca_result_t signature_verdict_across(const uint8_t *buf, uint64_t at_posture,
                                             uint64_t at_signature,
                                             oca_validation_context_t *ctx)
{
    test_fixture_reset();
    g_verify_fail_enabled = false;
    set_posture_register(g_fx.class_revoke, at_posture);
    oca_callbacks_t cb;
    build_skip_cb(&cb);
    oca_validation_context_init(ctx);
    oca_result_t r = oca_determine_secure_boot(buf, &cb, ctx);
    if (r == OCA_OK) {
        r = oca_check_signature_posture(buf, &cb, ctx);
    }
    if (r == OCA_OK) {
        r = oca_check_root_key_authorized(buf, &cb, ctx);
    }
    if (r != OCA_OK) {
        return r;
    }
    set_posture_register(g_fx.class_revoke, at_signature);
    return oca_check_signature(buf, &cb, ctx);
}

/* The context's skip record for one class. */
static oca_secure_bool_t skip_record(const oca_validation_context_t *ctx,
                                     oca_key_algorithm_t algo)
{
    return (algo == OCA_KEY_ALGO_PQC) ? ctx->secure_boot_skip_pqc
                                      : ctx->secure_boot_skip_classic;
}

/* A hybrid manifest on a device that has disabled one group is verified by
 * the other group's signature alone. The disabled group's signature is
 * recorded as skipped and never reaches the verifier. */
TEST(test_a_disabled_group_skips_its_declared_signature)
{
    for (unsigned i = 0u; i < GROUP_CASE_COUNT; ++i) {
        static uint8_t buf[OCA_PQC_BODY_SIZE];
        build_secure_pqc_manifest(buf, 0x07u);
        test_fixture_reset();
        g_verify_fail_enabled = false;
        set_posture_register(g_fx.class_revoke, GROUP_CASES[i].code);
        oca_callbacks_t cb;
        build_skip_cb(&cb);
        oca_validation_context_t ctx;

        ASSERT_EQ_INT(signature_verdict(buf, &cb, &ctx), OCA_OK);
        ASSERT_EQ_INT(g_fx.sig_calls, 1);
        ASSERT_TRUE(g_verify_algo[0] == GROUP_CASES[i].verified);
        ASSERT_TRUE(ctx.secure_boot_authenticated == OCA_SECURE_TRUE);
        ASSERT_TRUE(skip_record(&ctx, GROUP_CASES[i].skipped) == OCA_SECURE_TRUE);
        ASSERT_TRUE(skip_record(&ctx, GROUP_CASES[i].verified) == OCA_SECURE_FALSE);
    }
}

/* A verifier that would fail the skipped signature is never asked, so the
 * manifest passes. One that fails the remaining signature fails the manifest,
 * and nothing is authenticated. */
TEST(test_the_remaining_signature_decides_a_manifest_with_a_skipped_one)
{
    for (unsigned i = 0u; i < GROUP_CASE_COUNT; ++i) {
        static uint8_t buf[OCA_PQC_BODY_SIZE];
        build_secure_pqc_manifest(buf, 0x07u);
        oca_callbacks_t cb;
        build_skip_cb(&cb);
        oca_validation_context_t ctx;

        test_fixture_reset();
        set_posture_register(g_fx.class_revoke, GROUP_CASES[i].code);
        g_verify_fail_enabled = true;
        g_verify_fail_algo = GROUP_CASES[i].skipped;
        ASSERT_EQ_INT(signature_verdict(buf, &cb, &ctx), OCA_OK);
        ASSERT_TRUE(ctx.secure_boot_authenticated == OCA_SECURE_TRUE);

        test_fixture_reset();
        set_posture_register(g_fx.class_revoke, GROUP_CASES[i].code);
        g_verify_fail_algo = GROUP_CASES[i].verified;
        ASSERT_EQ_INT(signature_verdict(buf, &cb, &ctx), OCA_FAIL_SIGNATURE);
        ASSERT_EQ_INT(g_fx.sig_calls, 1);
        ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    }
    g_verify_fail_enabled = false;
}

/* Skipping never leaves a manifest unauthenticated. One whose every declared
 * signature belongs to a disabled group is refused, in either variant, and so
 * is every manifest once both groups are disabled. The refusal has its own
 * code, whether or not class bits are set beside the group codes. */
TEST(test_a_manifest_left_with_no_signature_to_verify_is_refused)
{
    const uint64_t both = REVOKE_CLASSICAL_GROUP | REVOKE_PQC_GROUP;
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_CLASSICAL_GROUP, 0u), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_PQC_GROUP, 0u), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x03u, REVOKE_CLASSICAL_GROUP, 0u),
                  OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, REVOKE_PQC_GROUP, 0u),
                  OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE);
    ASSERT_EQ_INT(posture_for_classic(OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256,
                                      REVOKE_CLASSICAL_GROUP, 0u),
                  OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, both, 0u),
                  OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE);
    ASSERT_EQ_INT(posture_for_pqc(0x03u, both, 0u),
                  OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, both, 0u),
                  OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, both | REVOKE_RSA_3072 | REVOKE_ML_DSA_87, 0u),
                  OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE);
}

/* The code for nothing left to verify is kept for a disabled group. A class
 * disabled by its own bit is reported as a revoked algorithm, as is every
 * class bit of a group without its code, and the class bit of the signature
 * that a disabled group leaves to verify. */
TEST(test_a_class_disabled_by_its_own_bit_is_not_reported_as_nothing_left)
{
    ASSERT_EQ_INT(posture_for_pqc(0x03u, REVOKE_RSA_3072, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, REVOKE_ML_DSA_87, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_pqc(0x03u, REVOKE_CLASSICAL_BITS, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, REVOKE_PQC_BITS, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_RSA_3072 | REVOKE_ML_DSA_87, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_CLASSICAL_GROUP | REVOKE_ML_DSA_87, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_PQC_GROUP | REVOKE_RSA_3072, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
}

/* The composed pipeline refuses a manifest with nothing left to verify at the
 * posture check, before any key is authorized or used. */
TEST(test_validation_refuses_a_manifest_with_nothing_left_before_any_key_is_used)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    static const struct { uint8_t control; uint64_t revoke; } nothing_left[] = {
        { 0x07u, (0xCAull << 8) | (0xACull << 32) },
        { 0x03u, 0xCAull << 8 },
        { 0x05u, 0xACull << 32 },
    };
    for (unsigned i = 0u; i < sizeof nothing_left / sizeof nothing_left[0]; ++i) {
        build_secure_pqc_manifest(buf, nothing_left[i].control);
        test_fixture_reset();
        set_posture_register(g_fx.class_revoke, nothing_left[i].revoke);
        g_authorize_calls = 0;
        oca_callbacks_t cb;
        build_devstate_cb(&cb, buf);
        g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
        oca_validation_context_t ctx;
        oca_validation_context_init(&ctx);
        ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                      OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE);
        ASSERT_EQ_INT(g_authorize_calls, 0);
        ASSERT_EQ_INT(g_fx.sig_calls, 0);
        ASSERT_TRUE(ctx.secure_boot_posture_met != OCA_SECURE_TRUE);
        ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    }
}

/* Only the intact group code skips. A class disabled by its own bit refuses a
 * hybrid manifest, the code skips whether or not that bit is set beside it,
 * and it excuses nothing in the other group. */
TEST(test_only_an_intact_group_code_skips_a_signature)
{
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_RSA_3072, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_ML_DSA_87, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_CLASSICAL_BITS, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_CLASSICAL_GROUP | REVOKE_RSA_3072, 0u),
                  OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_PQC_GROUP | REVOKE_ML_DSA_87, 0u), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_CLASSICAL_GROUP | REVOKE_ML_DSA_87, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_PQC_GROUP | REVOKE_RSA_3072, 0u),
                  OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED);
}

/* A fragment of each group code, which can accumulate by OR, skips nothing:
 * both signatures are verified and neither class is recorded as skipped. */
TEST(test_a_fragment_of_a_group_code_skips_nothing)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    test_fixture_reset();
    g_verify_fail_enabled = false;
    set_posture_register(g_fx.class_revoke, (0x4Aull << 8) | (0x8Cull << 32));
    oca_callbacks_t cb;
    build_skip_cb(&cb);
    oca_validation_context_t ctx;

    ASSERT_EQ_INT(signature_verdict(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sig_calls, 2);
    ASSERT_TRUE(ctx.secure_boot_skip_classic == OCA_SECURE_FALSE);
    ASSERT_TRUE(ctx.secure_boot_skip_pqc == OCA_SECURE_FALSE);
}

/* A signature that will be skipped is still held to the format: a type the
 * format does not define is refused as reserved, in a disabled group too. */
TEST(test_a_skipped_signatures_type_must_still_be_defined)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    buf[OCA_OFF_SIGNATURE_TYPE] = 0x08u;
    ASSERT_EQ_INT(posture_verdict(buf, REVOKE_CLASSICAL_GROUP, 0u),
                  OCA_FAIL_ALGORITHM_RESERVED);
    build_secure_pqc_manifest(buf, 0x07u);
    buf[OCA_PQC_OFF_SIGNATURE_TYPE] = 0x34u;
    ASSERT_EQ_INT(posture_verdict(buf, REVOKE_PQC_GROUP, 0u), OCA_FAIL_ALGORITHM_RESERVED);
}

/* A disabled group withdraws its cohort demand and its signature is skipped,
 * so a device that demands both groups accepts a hybrid manifest once either
 * group is disabled. The demand for the group that remains still stands. */
TEST(test_a_device_that_demands_both_groups_accepts_a_hybrid_after_one_is_disabled)
{
    const uint64_t both = COHORT_ROOT_CLASSICAL | COHORT_ROOT_PQC;
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_CLASSICAL_GROUP, both), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x07u, REVOKE_PQC_GROUP, both), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x05u, REVOKE_CLASSICAL_GROUP, both), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x03u, REVOKE_PQC_GROUP, both), OCA_OK);
    ASSERT_EQ_INT(posture_for_pqc(0x03u, REVOKE_CLASSICAL_GROUP, both),
                  OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE);
}

/* Skipping removes the signature verification and nothing else. The key of a
 * skipped signature must still be one the device authorizes, and one that
 * neither the device nor the manifest's own bitmap revokes. */
TEST(test_the_key_of_a_skipped_signature_is_still_checked)
{
    for (unsigned i = 0u; i < GROUP_CASE_COUNT; ++i) {
        static uint8_t buf[OCA_PQC_BODY_SIZE];
        build_secure_pqc_manifest(buf, 0x07u);
        oca_callbacks_t cb;
        oca_validation_context_t ctx;

        test_fixture_reset();
        g_verify_fail_enabled = false;
        set_posture_register(g_fx.class_revoke, GROUP_CASES[i].code);
        build_skip_cb(&cb);
        cb.is_key_authorized = authorize_all_but_cb;
        g_authorize_refused_algo = GROUP_CASES[i].skipped;
        ASSERT_EQ_INT(signature_verdict(buf, &cb, &ctx), OCA_FAIL_ROOT_KEY_UNAUTHORIZED);
        ASSERT_EQ_INT(g_fx.sig_calls, 0);

        test_fixture_reset();
        set_posture_register(g_fx.class_revoke, GROUP_CASES[i].code);
        dev_revoke_state(GROUP_CASES[i].skipped)[0] = 0x01u;   /* slot 0, the selected key */
        build_devstate_cb(&cb, buf);
        g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
        oca_validation_context_init(&ctx);
        ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                      OCA_FAIL_ROOT_KEY_REVOKED);
        ASSERT_EQ_INT(g_fx.sig_calls, 0);

        test_fixture_reset();
        set_posture_register(g_fx.class_revoke, GROUP_CASES[i].code);
        if (GROUP_CASES[i].skipped == OCA_KEY_ALGO_PQC) {
            set_pqc_revoke_bit(buf, 0);
        } else {
            set_revoke_bit(buf, 0);
        }
        build_devstate_cb(&cb, buf);
        g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
        oca_validation_context_init(&ctx);
        ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                      OCA_FAIL_ROOT_KEY_REVOKED);
        ASSERT_EQ_INT(g_fx.sig_calls, 0);
    }
}

/* A hand-composed sequence cannot leave out the key checks of a skipped
 * signature: the signature check refuses while that class's key is not
 * vouched for, though it would not have used the key. */
TEST(test_the_signature_check_needs_the_key_of_a_skipped_class_authorized)
{
    for (unsigned i = 0u; i < GROUP_CASE_COUNT; ++i) {
        static uint8_t buf[OCA_PQC_BODY_SIZE];
        build_secure_pqc_manifest(buf, 0x07u);
        test_fixture_reset();
        set_posture_register(g_fx.class_revoke, GROUP_CASES[i].code);
        oca_callbacks_t cb;
        build_skip_cb(&cb);
        oca_validation_context_t ctx;
        oca_validation_context_init(&ctx);
        ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
        ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx), OCA_OK);
        /* No authorization ran. Vouch by hand for the class that verifies only. */
        if (GROUP_CASES[i].verified == OCA_KEY_ALGO_PQC) {
            ctx.secure_boot_key_authorized_pqc = OCA_SECURE_TRUE;
        } else {
            ctx.secure_boot_key_authorized_classic = OCA_SECURE_TRUE;
        }
        ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_FAIL_ROOT_KEY_UNAUTHORIZED);
        ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    }
}

/* The signature check acts on a skip only while the device still reports that
 * group, and no other, disabled. A device that reports a group disabled only
 * after the posture check costs nothing: every declared signature is still
 * verified. */
TEST(test_a_skip_the_device_no_longer_agrees_with_is_refused)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    oca_validation_context_t ctx;
    static const struct { uint64_t at_posture; uint64_t at_signature; } changed[] = {
        { 0xCAull << 8,  0u },
        { 0xACull << 32, 0u },
        { 0xCAull << 8,  0xACull << 32 },
        { 0xCAull << 8,  (0xCAull << 8) | (0xACull << 32) },
        { 0xACull << 32, (0xCAull << 8) | (0xACull << 32) },
        { 0xCAull << 8,  0x4Aull << 8 },
    };
    for (unsigned i = 0u; i < sizeof changed / sizeof changed[0]; ++i) {
        ASSERT_EQ_INT(signature_verdict_across(buf, changed[i].at_posture,
                                               changed[i].at_signature, &ctx),
                      OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
        ASSERT_EQ_INT(g_fx.sig_calls, 0);
        ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    }

    ASSERT_EQ_INT(signature_verdict_across(buf, 0u, REVOKE_CLASSICAL_GROUP, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sig_calls, 2);
}

/* One corrupted context word does not skip a signature. A record forced to
 * "skipped" on a device that has disabled nothing is refused, and so is a
 * record that holds neither pattern. A record cleared to "not skipped" has
 * the signature verified. */
TEST(test_a_corrupted_skip_record_never_skips_a_signature)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    oca_callbacks_t cb;
    build_skip_cb(&cb);
    oca_validation_context_t settled;
    oca_validation_context_t ctx;

    test_fixture_reset();
    g_verify_fail_enabled = false;
    oca_validation_context_init(&settled);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &settled), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &settled), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &settled), OCA_OK);

    static const oca_secure_bool_t forged[] = { OCA_SECURE_TRUE, 0u, 1u };
    for (unsigned i = 0u; i < sizeof forged / sizeof forged[0]; ++i) {
        ctx = settled;
        ctx.secure_boot_skip_classic = forged[i];
        ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx),
                      OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
        ctx = settled;
        ctx.secure_boot_skip_pqc = forged[i];
        ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx),
                      OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
        ASSERT_EQ_INT(g_fx.sig_calls, 0);
        ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    }

    set_posture_register(g_fx.class_revoke, REVOKE_CLASSICAL_GROUP);
    oca_validation_context_init(&settled);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &settled), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &settled), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &settled), OCA_OK);
    ctx = settled;
    ctx.secure_boot_skip_classic = 0u;
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
    ctx = settled;
    ctx.secure_boot_skip_classic = OCA_SECURE_FALSE;
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(g_fx.sig_calls, 2);
}

/* What verify_then_rewrite_skip_cb writes into a context's skip record: the
 * context, which class's verification it waits for, which class's record it
 * rewrites, and the value. */
static oca_validation_context_t *g_rewrite_ctx;
static oca_key_algorithm_t       g_rewrite_during;
static oca_key_algorithm_t       g_rewrite_record;
static oca_secure_bool_t         g_rewrite_value;

/* A verifier that rewrites one skip record while it verifies one class. It
 * stands in for a fault that lands on the context after the signature check
 * has confirmed the record against the device. */
static oca_result_t verify_then_rewrite_skip_cb(const oca_crypto_blob_t *sig,
                                                const oca_crypto_blob_t *pk,
                                                const oca_signed_message_t *message)
{
    oca_result_t r = verify_capture_cb(sig, pk, message);
    if (sig->key_algorithm == g_rewrite_during) {
        if (g_rewrite_record == OCA_KEY_ALGO_PQC) {
            g_rewrite_ctx->secure_boot_skip_pqc = g_rewrite_value;
        } else {
            g_rewrite_ctx->secure_boot_skip_classic = g_rewrite_value;
        }
    }
    return r;
}

/* The record alone never leaves a signature unverified. On a device that has
 * disabled nothing, a PQC record set to "skipped" after the signature check
 * confirmed it does not stop the PQC signature being verified: a bad one is
 * still caught. The manifest is refused either way, because the record no
 * longer matches what the device confirmed. */
TEST(test_a_skip_record_set_during_the_check_does_not_skip_a_signature)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    oca_callbacks_t cb;
    oca_validation_context_t ctx;
    g_rewrite_ctx    = &ctx;
    g_rewrite_during = OCA_KEY_ALGO_CLASSIC;
    g_rewrite_record = OCA_KEY_ALGO_PQC;
    g_rewrite_value  = OCA_SECURE_TRUE;

    test_fixture_reset();
    g_verify_fail_enabled = false;
    build_skip_cb(&cb);
    cb.verify_signature = verify_then_rewrite_skip_cb;
    ASSERT_EQ_INT(signature_verdict(buf, &cb, &ctx), OCA_FAIL_SIGNATURE);
    ASSERT_EQ_INT(g_fx.sig_calls, 2);
    ASSERT_TRUE(g_verify_algo[1] == OCA_KEY_ALGO_PQC);
    ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);

    test_fixture_reset();
    g_verify_fail_enabled = true;
    g_verify_fail_algo = OCA_KEY_ALGO_PQC;
    ASSERT_EQ_INT(signature_verdict(buf, &cb, &ctx), OCA_FAIL_SIGNATURE);
    ASSERT_EQ_INT(g_fx.sig_calls, 2);
    ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    g_verify_fail_enabled = false;
}

/* The verdict holds the record to what the device confirmed. With one group
 * disabled, a record of the skipped class that changes while the remaining
 * signature is verified refuses the manifest, whatever it changes to. */
TEST(test_a_skip_record_changed_during_the_check_is_refused)
{
    static const oca_secure_bool_t changed[] = { OCA_SECURE_FALSE, 0u, 1u, 0xFFFFFFFFu };
    for (unsigned i = 0u; i < GROUP_CASE_COUNT; ++i) {
        for (unsigned j = 0u; j < sizeof changed / sizeof changed[0]; ++j) {
            static uint8_t buf[OCA_PQC_BODY_SIZE];
            build_secure_pqc_manifest(buf, 0x07u);
            oca_callbacks_t cb;
            oca_validation_context_t ctx;
            g_rewrite_ctx    = &ctx;
            g_rewrite_during = GROUP_CASES[i].verified;
            g_rewrite_record = GROUP_CASES[i].skipped;
            g_rewrite_value  = changed[j];

            test_fixture_reset();
            g_verify_fail_enabled = false;
            set_posture_register(g_fx.class_revoke, GROUP_CASES[i].code);
            build_skip_cb(&cb);
            cb.verify_signature = verify_then_rewrite_skip_cb;
            ASSERT_EQ_INT(signature_verdict(buf, &cb, &ctx), OCA_FAIL_SIGNATURE);
            ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
        }
    }
}

/* The check of this evidence compiles out with secure boot. */
#if CFG_SECURE_BOOT
/* Three things say a class's signature may go unverified: the context's
 * record, the signature check's confirmed word, and the device's group code
 * byte. They agree in two states only. Neither word says skipped; or both do,
 * the class is declared and the byte is the group's intact code. Every other
 * combination is a mismatch, a word that holds neither pattern included. */
TEST(test_skip_evidence_agrees_in_its_two_sound_states_only)
{
    static const oca_secure_bool_t words[] = {
        OCA_SECURE_TRUE, OCA_SECURE_FALSE, 0u, 1u, 0xFFFFFFFFu,
        OCA_SECURE_TRUE ^ 1u, OCA_SECURE_FALSE ^ 0x80000000u,
    };
    static const uint8_t bytes[] = { 0x00u, 0xCAu, 0xACu, 0xCBu, 0x4Au, 0xFFu };
    static const uint8_t codes[] = {
        OCA_CLASS_REVOKE_CLASSIC_GROUP_CODE, OCA_CLASS_REVOKE_PQC_GROUP_CODE,
    };
    const unsigned word_count = sizeof words / sizeof words[0];
    const unsigned byte_count = sizeof bytes / sizeof bytes[0];
    unsigned sound_states = 0u;
    unsigned wrong = 0u;
    for (unsigned d = 0u; d < word_count; ++d) {
        for (unsigned r = 0u; r < word_count; ++r) {
            for (unsigned c = 0u; c < word_count; ++c) {
                for (unsigned b = 0u; b < byte_count; ++b) {
                    for (unsigned k = 0u; k < sizeof codes / sizeof codes[0]; ++k) {
                        const int not_skipped = words[r] == OCA_SECURE_FALSE
                                                && words[c] == OCA_SECURE_FALSE;
                        const int skipped = words[r] == OCA_SECURE_TRUE
                                            && words[c] == OCA_SECURE_TRUE
                                            && words[d] == OCA_SECURE_TRUE
                                            && bytes[b] == codes[k];
                        const int agrees = oca_skip_evidence_mismatch(
                            words[d], words[r], words[c], bytes[b], codes[k]) == 0u;
                        sound_states += (not_skipped || skipped) ? 1u : 0u;
                        wrong += (agrees != (not_skipped || skipped)) ? 1u : 0u;
                    }
                }
            }
        }
    }
    ASSERT_EQ_INT(wrong, 0);
    /* Not skipped: every declared word, byte and code. Skipped: one byte for
     * each code. */
    ASSERT_EQ_INT(sound_states, word_count * byte_count * 2u + 2u);
}
#endif /* CFG_SECURE_BOOT */

/* Acting on a skip takes a second read of the device's class revocation, and
 * fails closed without one. A reader that reports success without writing
 * disables no group, so the skip is refused. With nothing skipped the reader
 * is not needed. */
TEST(test_acting_on_a_skip_reads_the_class_revocation_again)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    oca_callbacks_t cb;
    build_skip_cb(&cb);
    oca_validation_context_t settled;
    oca_validation_context_t ctx;

    test_fixture_reset();
    g_verify_fail_enabled = false;
    set_posture_register(g_fx.class_revoke, REVOKE_CLASSICAL_GROUP);
    oca_validation_context_init(&settled);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &settled), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &settled), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &settled), OCA_OK);

    ctx = settled;
    cb.get_signature_class_revoke = NULL;
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_FAIL_CALLBACK_UNAVAILABLE);
    ctx = settled;
    cb.get_signature_class_revoke = posture_read_failing;
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_FAIL_CALLBACK_UNAVAILABLE);
    ctx = settled;
    cb.get_signature_class_revoke = posture_read_writing_nothing;
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &ctx), OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);
    ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);

    test_fixture_reset();
    build_skip_cb(&cb);
    oca_validation_context_init(&settled);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &settled), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &settled), OCA_OK);
    ASSERT_EQ_INT(oca_check_root_key_authorized(buf, &cb, &settled), OCA_OK);
    cb.get_signature_class_revoke = NULL;
    ASSERT_EQ_INT(oca_check_signature(buf, &cb, &settled), OCA_OK);
    ASSERT_EQ_INT(g_fx.sig_calls, 2);
}

/* The skip record reports the latest posture check. A check that refuses,
 * whether at the posture or before it reads one, withdraws an earlier
 * record. */
TEST(test_a_refused_posture_check_withdraws_an_earlier_skip_record)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    test_fixture_reset();
    set_posture_register(g_fx.class_revoke, REVOKE_CLASSICAL_GROUP);
    oca_callbacks_t cb;
    build_devstate_cb(&cb, buf);
    oca_validation_context_t ctx;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.secure_boot_skip_classic == OCA_SECURE_TRUE);

    set_posture_register(g_fx.class_revoke, REVOKE_CLASSICAL_GROUP | REVOKE_PQC_GROUP);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx),
                  OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE);
    ASSERT_TRUE(ctx.secure_boot_skip_classic != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_skip_pqc != OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.secure_boot_posture_met != OCA_SECURE_TRUE);

    set_posture_register(g_fx.class_revoke, REVOKE_CLASSICAL_GROUP);
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.secure_boot_skip_classic == OCA_SECURE_TRUE);
    ctx.secure_boot_enabled = OCA_SECURE_FALSE;
    ASSERT_EQ_INT(oca_check_signature_posture(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
    ASSERT_TRUE(ctx.secure_boot_skip_classic != OCA_SECURE_TRUE);
}

/* The manifest that retires a group stays bootable. A device that demands
 * both groups accepts it on both signatures and stores its group code.
 * Presented again, the same manifest is accepted on the remaining signature,
 * and committing it again changes nothing. */
TEST(test_a_manifest_that_retires_a_group_boots_again_once_its_code_is_stored)
{
    for (unsigned i = 0u; i < GROUP_CASE_COUNT; ++i) {
        static uint8_t buf[OCA_PQC_BODY_SIZE];
        build_secure_pqc_manifest(buf, 0x07u);
        toc_put_u64(buf + OCA_OFF_SIGNATURE_CLASS_REVOKE, GROUP_CASES[i].code);
        uint8_t stored[8];
        set_posture_register(stored, GROUP_CASES[i].code);

        test_fixture_reset();
        g_verify_fail_enabled = false;
        set_posture_register(g_fx.cohort, COHORT_ROOT_CLASSICAL | COHORT_ROOT_PQC);
        oca_callbacks_t cb;
        build_devstate_cb(&cb, buf);
        cb.verify_signature = verify_capture_cb;
        g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
        oca_validation_context_t ctx;

        oca_validation_context_init(&ctx);
        ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx), OCA_OK);
        ASSERT_EQ_INT(g_fx.sig_calls, 2);
        ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
        ASSERT_MEM_EQ(g_fx.class_revoke, stored, sizeof stored);

        g_fx.sig_calls = 0;
        oca_validation_context_init(&ctx);
        ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx), OCA_OK);
        ASSERT_EQ_INT(g_fx.sig_calls, 1);
        ASSERT_TRUE(g_verify_algo[0] == GROUP_CASES[i].verified);
        ASSERT_TRUE(ctx.secure_boot_authenticated == OCA_SECURE_TRUE);
        ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx), OCA_OK);
        ASSERT_MEM_EQ(g_fx.class_revoke, stored, sizeof stored);
    }
}

/* The encryption gate reads the same verdict. With one class skipped, an
 * encrypted payload is opened by the remaining signature and by nothing
 * less. */
TEST(test_a_skipped_signature_leaves_the_encryption_gate_to_the_remaining_one)
{
    for (unsigned i = 0u; i < GROUP_CASE_COUNT; ++i) {
        static uint8_t buf[OCA_PQC_BODY_SIZE];
        build_secure_pqc_manifest(buf, 0x07u);
        buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;
        oca_callbacks_t cb;
        build_skip_cb(&cb);
        oca_validation_context_t ctx;

        test_fixture_reset();
        set_posture_register(g_fx.class_revoke, GROUP_CASES[i].code);
        g_verify_fail_enabled = true;
        g_verify_fail_algo = GROUP_CASES[i].verified;
        ASSERT_EQ_INT(signature_verdict(buf, &cb, &ctx), OCA_FAIL_SIGNATURE);
        ASSERT_EQ_INT(oca_check_payload_encryption_policy(buf, &cb, &ctx),
                      OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
        ASSERT_EQ_INT(g_fx.decrypt_calls, 0);

        test_fixture_reset();
        set_posture_register(g_fx.class_revoke, GROUP_CASES[i].code);
        g_verify_fail_enabled = false;
        ASSERT_EQ_INT(signature_verdict(buf, &cb, &ctx), OCA_OK);
        ASSERT_EQ_INT(oca_check_payload_encryption_policy(buf, &cb, &ctx), OCA_OK);
    }
    g_verify_fail_enabled = false;
}

/* Payload algorithms are checked from the manifest alone. The hash type is
 * checked whenever a payload is declared, and an encrypted payload's cipher,
 * KDF, key source and secret slot are checked too. A manifest with no payload
 * is not checked, and a cleartext payload's key fields are ignored. */
TEST(test_payload_algorithms_are_judged_from_the_manifest_alone)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];

    ASSERT_EQ_INT(oca_check_payload_algorithms(NULL), OCA_FAIL_INVALID_ARG);
    build_minimal_manifest(buf);
    buf[OCA_OFF_MAGIC] ^= 0xFFu;
    ASSERT_EQ_INT(oca_check_payload_algorithms(buf), oca_check_magic(buf));
    ASSERT_TRUE(oca_check_magic(buf) != OCA_OK);

    build_minimal_manifest(buf);
    buf[OCA_OFF_PAYLOAD_HASH_TYPE] = 0xFFu;
    toc_put_u16(buf + OCA_OFF_ENCRYPTION_KDF, 0x0009u);
    ASSERT_EQ_INT(oca_check_payload_algorithms(buf), OCA_OK);

    for (size_t i = 0u; i < UNSUPPORTED_HASH_TYPE_COUNT; ++i) {
        build_minimal_manifest(buf);
        toc_put_u64(buf + OCA_OFF_PAYLOAD_LENGTH, 1u);
        buf[OCA_OFF_PAYLOAD_HASH_TYPE] = UNSUPPORTED_HASH_TYPES[i].type;
        ASSERT_EQ_INT(oca_check_payload_algorithms(buf), UNSUPPORTED_HASH_TYPES[i].code);
    }
    build_minimal_manifest(buf);
    toc_put_u64(buf + OCA_OFF_PAYLOAD_LENGTH, 1u);
    toc_put_u16(buf + OCA_OFF_ENCRYPTION_KDF, 0x0009u);
    toc_put_u16(buf + OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT, 0x0009u);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] =
        (uint8_t)(0x3u << OCA_ENCRYPTION_INPUT_KEY_SOURCE_SHIFT);
    ASSERT_EQ_INT(oca_check_payload_algorithms(buf), OCA_OK);

    /* Encrypted with a payload length of zero: the encryption bit alone
     * counts as declaring a payload. */
    build_minimal_manifest(buf);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;
    buf[OCA_OFF_ENCRYPTION_TYPE] = OCA_ENCRYPTION_TYPE_AES_128_CBC;
    buf[OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT] = 0x01u;
    ASSERT_EQ_INT(oca_check_payload_algorithms(buf),
                  CFG_AES_128 ? OCA_OK : OCA_FAIL_ALGORITHM_NOT_ENABLED);
    buf[OCA_OFF_ENCRYPTION_TYPE] = 0x00u;
    ASSERT_EQ_INT(oca_check_payload_algorithms(buf), OCA_FAIL_ALGORITHM_RESERVED);
    if (CFG_AES_128) {
        buf[OCA_OFF_ENCRYPTION_TYPE] = OCA_ENCRYPTION_TYPE_AES_128_CBC;
        toc_put_u16(buf + OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT, 0x0008u);
        ASSERT_EQ_INT(oca_check_payload_algorithms(buf), OCA_OK);
        toc_put_u16(buf + OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT, 0x0000u);
        ASSERT_EQ_INT(oca_check_payload_algorithms(buf), OCA_FAIL_ALGORITHM_RESERVED);
        toc_put_u16(buf + OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT, 0x0001u);
        toc_put_u16(buf + OCA_OFF_ENCRYPTION_KDF, 0x0009u);
        ASSERT_EQ_INT(oca_check_payload_algorithms(buf), OCA_FAIL_ALGORITHM_RESERVED);
        build_minimal_manifest(buf);
        buf[OCA_OFF_ENCRYPTION_TYPE] = OCA_ENCRYPTION_TYPE_AES_128_CBC;
        set_key_source(buf, 0x2u);
        ASSERT_EQ_INT(oca_check_payload_algorithms(buf), OCA_FAIL_ALGORITHM_NOT_ENABLED);
    }
}

/* oca_validate_manifest() rejects an unsupported payload algorithm before the
 * signing description check, so no key is authorized, no identity is read and
 * no signature is verified. The manifest also has a signature_size that the
 * signing description check rejects, so the returned code shows which check ran
 * first. With the payload fixed, the signing description's rejection comes
 * back instead, which shows that defect is real. */
TEST(test_validation_refuses_payload_algorithms_before_the_signature)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    oca_validation_context_t ctx;

    for (size_t i = 0u; i < UNSUPPORTED_HASH_TYPE_COUNT; ++i) {
        build_secure_manifest(buf);
        toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 383u);
        toc_put_u64(buf + OCA_OFF_PAYLOAD_LENGTH, 1u);
        buf[OCA_OFF_PAYLOAD_HASH_TYPE] = UNSUPPORTED_HASH_TYPES[i].type;
        test_fixture_reset();
        g_authorize_calls = 0;
        build_devstate_cb(&cb, buf);
        oca_validation_context_init(&ctx);
        ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                      UNSUPPORTED_HASH_TYPES[i].code);
        ASSERT_EQ_INT(g_authorize_calls, 0);
        ASSERT_EQ_INT(g_fx.identity_calls, 0);
        ASSERT_EQ_INT(g_fx.sig_calls, 0);
    }

    build_secure_manifest(buf);
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 383u);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;
    test_fixture_reset();
    build_devstate_cb(&cb, buf);
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                  OCA_FAIL_ALGORITHM_RESERVED);
    ASSERT_EQ_INT(g_fx.sig_calls, 0);

    build_secure_manifest(buf);
    toc_put_u16(buf + OCA_OFF_SIGNATURE_SIZE, 383u);
    toc_put_u64(buf + OCA_OFF_PAYLOAD_LENGTH, 1u);
    test_fixture_reset();
    build_devstate_cb(&cb, buf);
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx),
                  OCA_FAIL_CRYPTO_FIELD_SIZE);
}

/* The encryption precondition runs before the payload algorithm check. An
 * encrypted payload on a part without secure boot is therefore reported as
 * that, even when its cipher is also invalid. */
TEST(test_the_encryption_precondition_is_reported_before_the_payload_algorithms)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    build_minimal_manifest(buf);
    buf[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL] = ENCRYPTED_PRESHARED;
    test_fixture_reset();
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_active = sb_inactive_cb;
    ASSERT_EQ_INT(oca_check_payload_algorithms(buf), OCA_FAIL_ALGORITHM_RESERVED);
    ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, NULL),
                  OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT);
}

/* ------------------------------------------------------------------ */
/* Words worked out from a check's result                             */
/* ------------------------------------------------------------------ */

/* How many bits differ between two words. */
static unsigned bits_apart(uint32_t a, uint32_t b)
{
    unsigned count = 0u;
    for (uint32_t differing = a ^ b; differing != 0u; differing >>= 1) {
        count += (unsigned)(differing & 1u);
    }
    return count;
}

/* The verdict patterns are complements, and each is sixteen bits from every
 * value a verdict word is compared with or starts as. Equal to none of them,
 * a verdict pattern can only be stored as the constant it is. */
TEST(test_the_verdict_patterns_are_far_from_every_other_pattern)
{
    static const uint32_t others[] = {
        OCA_SECURE_TRUE, OCA_SECURE_FALSE, 0u, 0xFFFFFFFFu,
    };
    ASSERT_EQ_INT(bits_apart(OCA_VERDICT_VERIFIED, OCA_VERDICT_NOT_DUE), 32);
    for (unsigned i = 0u; i < sizeof others / sizeof others[0]; ++i) {
        ASSERT_EQ_INT(bits_apart(OCA_VERDICT_VERIFIED, others[i]), 16);
        ASSERT_EQ_INT(bits_apart(OCA_VERDICT_NOT_DUE, others[i]), 16);
    }
}

/* Only OCA_OK gives the verified pattern or a true vouching: every result
 * code the library defines is tried, with values no check returns. Results
 * OR-ed together vouch only when every one of them is OCA_OK. */
TEST(test_only_ok_gives_a_verified_verdict_or_a_true_vouching)
{
    static const uint32_t no_result_code[] = {
        0x00010000u, 0x80000000u, 0xFFFFFFFFu, OCA_SECURE_TRUE, OCA_SECURE_FALSE,
        OCA_VERDICT_VERIFIED, OCA_VERDICT_NOT_DUE,
    };
    unsigned wrong = 0u;

    ASSERT_TRUE(oca_verdict_from_result(OCA_OK) == OCA_VERDICT_VERIFIED);
    ASSERT_TRUE(oca_vouching_from_results(oca_refusal_bits(OCA_OK)) == OCA_SECURE_TRUE);
    for (uint32_t result = 1u; result <= 0xFFFFu; ++result) {
        const uint32_t bits = oca_refusal_bits(result);
        wrong += (oca_verdict_from_result(result) == OCA_VERDICT_VERIFIED);
        wrong += (oca_vouching_from_results(bits) == OCA_SECURE_TRUE);
        wrong += (oca_vouching_from_results(oca_refusal_bits(OCA_OK) | bits)
                  == OCA_SECURE_TRUE);
        wrong += (oca_vouching_from_results(bits | oca_refusal_bits(OCA_FAIL_SIGNATURE))
                  == OCA_SECURE_TRUE);
    }
    for (unsigned i = 0u; i < sizeof no_result_code / sizeof no_result_code[0]; ++i) {
        wrong += (oca_verdict_from_result(no_result_code[i]) == OCA_VERDICT_VERIFIED);
        wrong += (oca_vouching_from_results(no_result_code[i]) == OCA_SECURE_TRUE);
    }
    ASSERT_EQ_INT(wrong, 0);
}

/* The verdict a class must hold follows its due word, and a due word that
 * holds neither secure-bool pattern calls for neither verdict pattern. */
TEST(test_the_expected_verdict_follows_the_due_word)
{
    static const uint32_t corrupted[] = {
        0u, 1u, 0xFFFFFFFFu, OCA_SECURE_TRUE ^ 1u, OCA_SECURE_FALSE ^ 0x80000000u,
        OCA_VERDICT_VERIFIED, OCA_VERDICT_NOT_DUE,
    };
    ASSERT_TRUE(oca_verdict_expected(OCA_SECURE_TRUE) == OCA_VERDICT_VERIFIED);
    ASSERT_TRUE(oca_verdict_expected(OCA_SECURE_FALSE) == OCA_VERDICT_NOT_DUE);
    for (unsigned i = 0u; i < sizeof corrupted / sizeof corrupted[0]; ++i) {
        ASSERT_TRUE(oca_verdict_expected(corrupted[i]) != OCA_VERDICT_VERIFIED);
        ASSERT_TRUE(oca_verdict_expected(corrupted[i]) != OCA_VERDICT_NOT_DUE);
    }
}

/* ------------------------------------------------------------------ */
/* What a refused check leaves in the context                         */
/* ------------------------------------------------------------------ */

/* The determination, the posture check, key authorization and the signature
 * check on `buf`, each run whatever the one before it returned. Returns the
 * signature check's result. */
static oca_result_t run_every_check(const uint8_t *buf, const oca_callbacks_t *cb,
                                    oca_validation_context_t *ctx)
{
    oca_validation_context_init(ctx);
    (void)oca_determine_secure_boot(buf, cb, ctx);
    (void)oca_check_signature_posture(buf, cb, ctx);
    (void)oca_check_root_key_authorized(buf, cb, ctx);
    return oca_check_signature(buf, cb, ctx);
}

/* The context's key authorization record for one class. */
static oca_secure_bool_t authorization_record(const oca_validation_context_t *ctx,
                                              oca_key_algorithm_t algo)
{
    return (algo == OCA_KEY_ALGO_PQC) ? ctx->secure_boot_key_authorized_pqc
                                      : ctx->secure_boot_key_authorized_classic;
}

/* The three tests below hold the context's words and no result code.
 * tests/test_oca_c_validator_skipped_refusals.py runs them against a library
 * with the return taken out of one refusal, or with one of the posture check's
 * branches taken whatever its values are. The refusing check then reports
 * success, and only the words still say what it found. */
TEST(test_a_signature_that_fails_is_never_recorded_as_authenticated)
{
    static const struct { uint8_t control; oca_key_algorithm_t failing; } cases[] = {
        { 0x03u, OCA_KEY_ALGO_CLASSIC },
        { 0x05u, OCA_KEY_ALGO_PQC },
        { 0x07u, OCA_KEY_ALGO_CLASSIC },
        { 0x07u, OCA_KEY_ALGO_PQC },
    };
    for (unsigned i = 0u; i < sizeof cases / sizeof cases[0]; ++i) {
        static uint8_t buf[OCA_PQC_BODY_SIZE];
        build_secure_pqc_manifest(buf, cases[i].control);
        test_fixture_reset();
        g_verify_fail_enabled = true;
        g_verify_fail_algo = cases[i].failing;
        oca_callbacks_t cb;
        build_skip_cb(&cb);
        oca_validation_context_t ctx;
        ASSERT_TRUE(run_every_check(buf, &cb, &ctx) != OCA_OK);
        ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    }
    g_verify_fail_enabled = false;
}

TEST(test_a_key_the_anchor_refuses_is_never_recorded_as_authorized)
{
    static const struct { uint8_t control; oca_key_algorithm_t refused; } cases[] = {
        { 0x03u, OCA_KEY_ALGO_CLASSIC },
        { 0x05u, OCA_KEY_ALGO_PQC },
        { 0x07u, OCA_KEY_ALGO_CLASSIC },
        { 0x07u, OCA_KEY_ALGO_PQC },
    };
    for (unsigned i = 0u; i < sizeof cases / sizeof cases[0]; ++i) {
        static uint8_t buf[OCA_PQC_BODY_SIZE];
        build_secure_pqc_manifest(buf, cases[i].control);
        test_fixture_reset();
        g_verify_fail_enabled = false;
        g_authorize_refused_algo = cases[i].refused;
        oca_callbacks_t cb;
        build_skip_cb(&cb);
        cb.is_key_authorized = authorize_all_but_cb;
        oca_validation_context_t ctx;
        oca_result_t r = run_every_check(buf, &cb, &ctx);
        ASSERT_TRUE(authorization_record(&ctx, cases[i].refused) != OCA_SECURE_TRUE);
        ASSERT_TRUE(r != OCA_OK);
        ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    }
}

TEST(test_a_posture_the_device_refuses_is_never_recorded_as_met)
{
    static const struct {
        uint8_t control; uint8_t classic_type; uint64_t class_revoke; uint64_t cohort;
    } cases[] = {
        /* The classical class's own bit, and then the PQC class's. */
        { 0x07u, OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256, 1ull << 0, 0u },
        { 0x07u, OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256, 1ull << 26, 0u },
        /* Nothing left to verify. */
        { 0x07u, OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256, (0xCAull << 8) | (0xACull << 32), 0u },
        /* A classical signature demanded, and then a PQC one. */
        { 0x05u, OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256, 0u, OCA_COHORT_CLASSICAL_BIT },
        { 0x03u, OCA_PRIMITIVE_RSA_3072_PKCS1V15_SHA256, 0u, OCA_COHORT_PQC_BIT },
        /* A classical type that names no class. */
        { 0x07u, 0x08u, 0u, 0u },
    };
    for (unsigned i = 0u; i < sizeof cases / sizeof cases[0]; ++i) {
        static uint8_t buf[OCA_PQC_BODY_SIZE];
        build_secure_pqc_manifest(buf, cases[i].control);
        buf[OCA_OFF_SIGNATURE_TYPE] = cases[i].classic_type;
        test_fixture_reset();
        g_verify_fail_enabled = false;
        set_posture_register(g_fx.class_revoke, cases[i].class_revoke);
        set_posture_register(g_fx.cohort, cases[i].cohort);
        oca_callbacks_t cb;
        build_skip_cb(&cb);
        oca_validation_context_t ctx;
        oca_result_t r = run_every_check(buf, &cb, &ctx);
        ASSERT_TRUE(ctx.secure_boot_posture_met != OCA_SECURE_TRUE);
        ASSERT_TRUE(r != OCA_OK);
        ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    }
}

/* ------------------------------------------------------------------ */
/* The helpers that hardened decisions share                          */
/* ------------------------------------------------------------------ */

/* A word that holds neither pattern must not read as either. */
static const oca_secure_bool_t g_damaged_words[] = {
    0u, 0xFFFFFFFFu, OCA_SECURE_TRUE ^ 1u, OCA_SECURE_FALSE ^ 0x80000000u,
};

TEST(test_a_secure_bool_becomes_a_mask_and_a_damaged_one_is_found)
{
    ASSERT_TRUE(oca_ones_if_true(OCA_SECURE_TRUE) == 0xFFFFFFFFu);
    ASSERT_TRUE(oca_ones_if_true(OCA_SECURE_FALSE) == 0u);
    ASSERT_TRUE(oca_ones_if_false(OCA_SECURE_FALSE) == 0xFFFFFFFFu);
    ASSERT_TRUE(oca_ones_if_false(OCA_SECURE_TRUE) == 0u);
    ASSERT_TRUE(oca_ones_unless_false(OCA_SECURE_FALSE) == 0u);
    ASSERT_TRUE(oca_ones_unless_false(OCA_SECURE_TRUE) == 0xFFFFFFFFu);
    ASSERT_TRUE(oca_true_if_ones(0xFFFFFFFFu) == OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_true_if_ones(0u) == OCA_SECURE_FALSE);
    ASSERT_TRUE(oca_bits_differ(0u) == 0u);
    ASSERT_TRUE(oca_bits_differ(0xFFFFFFFFu) == 0u);

    for (unsigned i = 0u; i < sizeof g_damaged_words / sizeof g_damaged_words[0]; ++i) {
        const oca_secure_bool_t word = g_damaged_words[i];
        /* Neither mask is all ones or zero, and the check for that finds it. */
        ASSERT_TRUE(oca_bits_differ(oca_ones_if_true(word)) != 0u);
        ASSERT_TRUE(oca_bits_differ(oca_ones_if_false(word)) != 0u);
        /* Only an intact "false" lifts a requirement. */
        ASSERT_TRUE(oca_ones_unless_false(word) == 0xFFFFFFFFu);
        /* A mask from a damaged word gives back neither pattern. */
        const oca_secure_bool_t back = oca_true_if_ones(oca_ones_if_true(word));
        ASSERT_TRUE(back != OCA_SECURE_TRUE && back != OCA_SECURE_FALSE);
    }
}

TEST(test_a_check_that_ends_on_its_record_passes_only_an_empty_one)
{
    static const oca_result_t results[] = {
        OCA_FAIL_TRUNCATED, OCA_FAIL_SIGNATURE, OCA_FAIL_PAYLOAD_NOT_VERIFIED,
    };
    ASSERT_TRUE(oca_refusal_bits(OCA_OK) == 0u);
    ASSERT_TRUE(oca_vouching_from_results(oca_refusal_bits(OCA_OK)) == OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_verdict_from_result(OCA_OK) == OCA_VERDICT_VERIFIED);

    oca_record_t record = 0u;
    ASSERT_EQ_INT(oca_result_from_record(&record, OCA_FAIL_PAYLOAD_NOT_VERIFIED), OCA_OK);
    ASSERT_EQ_INT(oca_refusal_unless_zero(record, OCA_FAIL_PAYLOAD_NOT_VERIFIED), OCA_OK);

    /* One refusal among passes stays in the record, whatever follows it. */
    for (unsigned i = 0u; i < sizeof results / sizeof results[0]; ++i) {
        ASSERT_TRUE(oca_refusal_bits(results[i]) != 0u);
        ASSERT_TRUE(oca_vouching_from_results(oca_refusal_bits(results[i]))
                    != OCA_SECURE_TRUE);
        ASSERT_TRUE(oca_verdict_from_result(results[i]) != OCA_VERDICT_VERIFIED);
        record = 0u;
        record |= oca_refusal_bits(OCA_OK);
        record |= oca_refusal_bits(results[i]);
        record |= oca_refusal_bits(OCA_OK);
        ASSERT_EQ_INT(oca_result_from_record(&record, OCA_FAIL_PAYLOAD_NOT_VERIFIED),
                      OCA_FAIL_PAYLOAD_NOT_VERIFIED);
        ASSERT_TRUE(oca_vouching_from_results(record) != OCA_SECURE_TRUE);
        ASSERT_TRUE(oca_verdict_from_record(record) != OCA_VERDICT_VERIFIED);
    }

    /* Bits that are not a result refuse as well: a second working adds such. */
    static const uint32_t bits[] = { 1u, 0x80000000u, 0x00010000u, 0xFFFFFFFFu };
    for (unsigned i = 0u; i < sizeof bits / sizeof bits[0]; ++i) {
        record = bits[i];
        ASSERT_EQ_INT(oca_result_from_record(&record, OCA_FAIL_PAYLOAD_NOT_VERIFIED),
                      OCA_FAIL_PAYLOAD_NOT_VERIFIED);
    }
}

/* ------------------------------------------------------------------ */
/* A stage passes only a manifest whose authentication is complete    */
/* ------------------------------------------------------------------ */

/* A classic bundle whose manifest enforces secure boot with the classical
 * class and carries a well-formed cleartext payload. The digest stub its
 * callbacks use answers all-zero, so the stored manifest_hash is all-zero. */
static void build_secure_cleartext_bundle(uint8_t *buf)
{
    build_cleartext_bundle(buf);
    enforce_classic_secure_boot(buf);
    memset(buf + OCA_CLASSIC_OFF_MANIFEST_HASH, 0, OCA_LEN_HASH_FIELD);
}

/* Callbacks that pass that bundle: every digest all-zero, any key authorized,
 * the fixture's device state, and a verifier that passes. */
static void secure_cleartext_cb(oca_callbacks_t *cb)
{
    test_fixture_reset();
    payload_hash_ctx_init(0, false, 0x00);
    memset(cb, 0, sizeof *cb);
    cb->hash                    = payload_hash_stub;
    cb->verify_signature        = counting_signature_cb;
    cb->is_key_authorized       = authorize_any_cb;
    cb->get_root_key_revocation = dev_get_revoke;
    cb->get_security_version    = dev_get_secver;
    wire_posture(cb);
}

/* The two tests below are about a stage's result, not one check's.
 * tests/test_oca_c_validator_skipped_refusals.py runs them against a library
 * in which a stage does not stop at a refusal: the manifest stage runs on past
 * a signature that failed, or the whole-bundle validation runs on past a
 * manifest stage that refused. */
TEST(test_a_manifest_that_is_not_authenticated_never_passes_the_manifest_stage)
{
    static const struct { uint8_t control; oca_key_algorithm_t failing; } cases[] = {
        { 0x03u, OCA_KEY_ALGO_CLASSIC },
        { 0x05u, OCA_KEY_ALGO_PQC },
        { 0x07u, OCA_KEY_ALGO_CLASSIC },
        { 0x07u, OCA_KEY_ALGO_PQC },
    };
    for (unsigned i = 0u; i < sizeof cases / sizeof cases[0]; ++i) {
        static uint8_t buf[OCA_PQC_BODY_SIZE];
        build_secure_pqc_manifest(buf, cases[i].control);
        test_fixture_reset();
        oca_callbacks_t cb;
        build_devstate_cb(&cb, buf);
        cb.verify_signature = verify_capture_cb;
        g_fx.manifest_hash_off = OCA_PQC_OFF_MANIFEST_HASH;
        oca_validation_context_t ctx;

        g_verify_fail_enabled = false;
        ASSERT_EQ_INT(oca_validate_manifest(buf, sizeof buf, &cb, &ctx), OCA_OK);
        ASSERT_TRUE(ctx.secure_boot_authenticated == OCA_SECURE_TRUE);

        g_verify_fail_enabled = true;
        g_verify_fail_algo = cases[i].failing;
        ASSERT_TRUE(oca_validate_manifest(buf, sizeof buf, &cb, &ctx) != OCA_OK);
        ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    }
    g_verify_fail_enabled = false;
}

TEST(test_a_payload_is_never_reported_for_a_manifest_that_is_not_authenticated)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    oca_validation_context_t ctx;
    oca_payload_plaintext_t pt;

    build_secure_cleartext_bundle(buf);
    secure_cleartext_cb(&cb);
    memset(&pt, 0, sizeof pt);
    ASSERT_EQ_INT(oca_validate(buf, sizeof buf, &cb, &ctx, &pt), OCA_OK);
    ASSERT_TRUE(pt.bytes == buf + OCA_CLASSIC_BODY_SIZE);

    secure_cleartext_cb(&cb);
    cb.verify_signature = failing_signature_cb;
    memset(&pt, 0, sizeof pt);
    ASSERT_TRUE(oca_validate(buf, sizeof buf, &cb, &ctx, &pt) != OCA_OK);
    ASSERT_TRUE(pt.bytes == NULL);
    ASSERT_EQ_INT(pt.len, 0);
}

/* ------------------------------------------------------------------ */
/* The manifest stage passes only a manifest every check passed       */
/* ------------------------------------------------------------------ */

/* One check of the manifest stage, made to refuse a bundle that every other
 * check passes. */
typedef enum {
    REFUSES_TRUNCATION,
    REFUSES_FORMAT_VERSION,
    REFUSES_MANIFEST_LENGTH,
    REFUSES_TRAILER,
    REFUSES_MANIFEST_HASH,
    REFUSES_GROUP_CODES,
    REFUSES_PAYLOAD_ALGORITHMS,
    REFUSES_CHIPLET_ID,
    REFUSES_PACKAGE_ID,
    REFUSES_SYSTEM_ID,
    REFUSES_CHIPLET_LIFECYCLE,
    REFUSES_PACKAGE_LIFECYCLE,
    REFUSES_SYSTEM_LIFECYCLE,
    REFUSES_CHIPLET_VERSION,
    REFUSES_PACKAGE_VERSION,
    REFUSES_SYSTEM_VERSION,
    REFUSES_KEY_REVOCATION,
    REFUSES_SECURITY_VERSION,
    REFUSES_SECURITY_VERSION_AGAIN,
    REFUSING_CHECK_COUNT
} refusing_check_t;

/* The result each of those checks gives. */
static const oca_result_t g_refusal_of[REFUSING_CHECK_COUNT] = {
    [REFUSES_TRUNCATION]             = OCA_FAIL_TRUNCATED,
    [REFUSES_FORMAT_VERSION]         = OCA_FAIL_FORMAT_VERSION_MISMATCH,
    [REFUSES_MANIFEST_LENGTH]        = OCA_FAIL_MANIFEST_LENGTH,
    [REFUSES_TRAILER]                = OCA_FAIL_TRAILER,
    [REFUSES_MANIFEST_HASH]          = OCA_FAIL_MANIFEST_HASH,
    [REFUSES_GROUP_CODES]            = OCA_FAIL_GROUP_CODE,
    [REFUSES_PAYLOAD_ALGORITHMS]     = OCA_FAIL_ALGORITHM_RESERVED,
    [REFUSES_CHIPLET_ID]             = OCA_FAIL_CHIPLET_ID,
    [REFUSES_PACKAGE_ID]             = OCA_FAIL_PACKAGE_ID,
    [REFUSES_SYSTEM_ID]              = OCA_FAIL_SYSTEM_ID,
    [REFUSES_CHIPLET_LIFECYCLE]      = OCA_FAIL_LIFECYCLE,
    [REFUSES_PACKAGE_LIFECYCLE]      = OCA_FAIL_LIFECYCLE,
    [REFUSES_SYSTEM_LIFECYCLE]       = OCA_FAIL_LIFECYCLE,
    [REFUSES_CHIPLET_VERSION]        = OCA_FAIL_VERSION_RANGE,
    [REFUSES_PACKAGE_VERSION]        = OCA_FAIL_VERSION_RANGE,
    [REFUSES_SYSTEM_VERSION]         = OCA_FAIL_VERSION_RANGE,
    [REFUSES_KEY_REVOCATION]         = OCA_FAIL_ROOT_KEY_REVOKED,
    [REFUSES_SECURITY_VERSION]       = OCA_FAIL_SECURITY_VERSION,
    [REFUSES_SECURITY_VERSION_AGAIN] = OCA_FAIL_SECURITY_VERSION,
};

/* Reports no security version flag the first time it is asked, and the
 * fixture's flags every time after: a device whose state moved between the
 * stage's two anti-rollback checks. */
static unsigned g_secver_reads;
static oca_result_t secver_reader_that_changes(uint8_t out[16])
{
    if (g_secver_reads++ == 0u) {
        memset(out, 0, 16);
        return OCA_OK;
    }
    return dev_get_secver(out);
}

/* Build the bundle that every check passes, with its callbacks, and then make
 * one check refuse it. Returns the body length to give the stage. */
static size_t bundle_one_check_refuses(refusing_check_t which, uint8_t *buf,
                                       oca_callbacks_t *cb)
{
    size_t body_length = OCA_CLASSIC_BODY_SIZE;
    build_secure_cleartext_bundle(buf);
    secure_cleartext_cb(cb);
    /* The device holds an identity of all zeros, the first lifecycle state
     * and version 1.0. */
    g_fx.identity_present  = true;
    g_fx.lifecycle_present = true;
    g_fx.version_present   = true;
    g_fx.lifecycle_token   = OCA_LIFECYCLE_TEST_DEV;
    g_fx.version_major     = 1;
    g_fx.version_minor     = 0;
    cb->get_identity_bytes  = fixed_identity_cb;
    cb->get_lifecycle_state = fixed_lifecycle_cb;
    cb->get_version         = fixed_version_cb;
    g_secver_reads = 0u;

    switch (which) {
        case REFUSES_TRUNCATION:
            body_length = OCA_CLASSIC_BODY_SIZE - 1u;
            break;
        case REFUSES_FORMAT_VERSION:
            buf[OCA_OFF_MANIFEST_VERSION_MAJOR] = (uint8_t)(OCA_LIB_MANIFEST_MAJOR + 1u);
            break;
        case REFUSES_MANIFEST_LENGTH:
            buf[OCA_OFF_MANIFEST_LENGTH] = 0x01u;
            break;
        case REFUSES_TRAILER:
            buf[OCA_CLASSIC_OFF_TRAILER] ^= 0xFFu;
            break;
        case REFUSES_MANIFEST_HASH:
            buf[OCA_CLASSIC_OFF_MANIFEST_HASH] = 0x01u;
            break;
        case REFUSES_GROUP_CODES:
            /* A fragment of the classical group code. */
            buf[OCA_OFF_SIGNATURE_CLASS_REVOKE + OCA_CLASS_REVOKE_OFF_CLASSIC_GROUP_CODE] = 0x01u;
            break;
        case REFUSES_PAYLOAD_ALGORITHMS:
            buf[OCA_OFF_PAYLOAD_HASH_TYPE] = 0x7Fu;
            break;
        case REFUSES_CHIPLET_ID:
            set_selector_bit(buf, 0);
            buf[OCA_OFF_CHIPLET_ID] = 0xDEu;
            break;
        case REFUSES_PACKAGE_ID:
            set_selector_bit(buf, 32);
            buf[OCA_OFF_PACKAGE_ID] = 0xDEu;
            break;
        case REFUSES_SYSTEM_ID:
            set_selector_bit(buf, 64);
            buf[OCA_OFF_SYSTEM_ID] = 0xDEu;
            break;
        case REFUSES_CHIPLET_LIFECYCLE:
            set_selector_bit(buf, OCA_SELECTOR_BIT_LIFECYCLE_CHIPLET);
            set_lifecycle_states(buf, OCA_LIFECYCLE_LEVEL_CHIPLET, 0x02u);
            break;
        case REFUSES_PACKAGE_LIFECYCLE:
            set_selector_bit(buf, OCA_SELECTOR_BIT_LIFECYCLE_PACKAGE);
            set_lifecycle_states(buf, OCA_LIFECYCLE_LEVEL_PACKAGE, 0x02u);
            break;
        case REFUSES_SYSTEM_LIFECYCLE:
            set_selector_bit(buf, OCA_SELECTOR_BIT_LIFECYCLE_SYSTEM);
            set_lifecycle_states(buf, OCA_LIFECYCLE_LEVEL_SYSTEM, 0x02u);
            break;
        case REFUSES_CHIPLET_VERSION:
            set_selector_bit(buf, OCA_SELECTOR_BIT_VERSION_CHIPLET_MIN);
            set_version_range(buf, OCA_VERSION_LEVEL_CHIPLET, 2, 0, 0, 0);
            break;
        case REFUSES_PACKAGE_VERSION:
            set_selector_bit(buf, OCA_SELECTOR_BIT_VERSION_PACKAGE_MIN);
            set_version_range(buf, OCA_VERSION_LEVEL_PACKAGE, 2, 0, 0, 0);
            break;
        case REFUSES_SYSTEM_VERSION:
            set_selector_bit(buf, OCA_SELECTOR_BIT_VERSION_SYSTEM_MIN);
            set_version_range(buf, OCA_VERSION_LEVEL_SYSTEM, 2, 0, 0, 0);
            break;
        case REFUSES_KEY_REVOCATION:
            g_fx.revoke[0] = 0x01u;     /* the slot the manifest selects */
            break;
        case REFUSES_SECURITY_VERSION:
            g_fx.secver[0] = 0x01u;     /* a flag the manifest does not carry */
            break;
        case REFUSES_SECURITY_VERSION_AGAIN:
            g_fx.secver[0] = 0x01u;
            cb->get_security_version = secver_reader_that_changes;
            break;
        case REFUSING_CHECK_COUNT:
            break;
    }
    return body_length;
}

/* Whether the manifest stage runs the case's check in this build. The second
 * anti-rollback check is a build setting. */
static bool stage_runs(refusing_check_t which)
{
    return which != REFUSES_SECURITY_VERSION_AGAIN || OCA_RECHECK_SECURITY_VERSION != 0;
}

/* Each case refuses with its own check's result, so each case exercises the
 * check it is named for. */
TEST(test_each_manifest_check_refuses_the_bundle_made_for_it)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    oca_validation_context_t ctx;
    for (unsigned i = 0u; i < REFUSING_CHECK_COUNT; ++i) {
        if (!stage_runs((refusing_check_t)i)) {
            continue;
        }
        const size_t length = bundle_one_check_refuses((refusing_check_t)i, buf, &cb);
        ASSERT_EQ_INT(oca_validate_manifest(buf, length, &cb, &ctx), g_refusal_of[i]);
    }
}

/* The manifest stage records each check's result, and works its own result
 * and the word it leaves out from that record. A check that refuses therefore
 * leaves the stage refusing, and the word clear.
 * tests/test_oca_c_validator_skipped_refusals.py runs this against a library
 * in which one check's refusal does not stop the stage. */
TEST(test_a_manifest_one_check_refuses_never_passes_the_manifest_stage)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    oca_validation_context_t ctx;

    /* The bundle as it is built passes, and the stage says so in the context. */
    build_secure_cleartext_bundle(buf);
    secure_cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_validate_manifest(buf, OCA_CLASSIC_BODY_SIZE, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.manifest_verified == OCA_SECURE_TRUE);

    for (unsigned i = 0u; i < REFUSING_CHECK_COUNT; ++i) {
        if (!stage_runs((refusing_check_t)i)) {
            continue;
        }
        const size_t length = bundle_one_check_refuses((refusing_check_t)i, buf, &cb);
        ctx.manifest_verified = OCA_SECURE_TRUE;
        ASSERT_TRUE(oca_validate_manifest(buf, length, &cb, &ctx) != OCA_OK);
        ASSERT_TRUE(ctx.manifest_verified != OCA_SECURE_TRUE);
    }
}

/* The verdict requires the manifest stage's word. A caller that carried on
 * past the stage's refusal, with a manifest whose authentication is complete,
 * still has no true verdict.
 * tests/test_oca_c_validator_skipped_refusals.py runs this against a library
 * in which the revocation check does not stop the manifest stage and the
 * whole-bundle validation does not stop at a manifest stage that refused. */
TEST(test_a_bundle_whose_manifest_stage_refused_has_no_true_verdict)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    oca_validation_context_t ctx;

    build_secure_cleartext_bundle(buf);
    secure_cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_validate(buf, sizeof buf, &cb, &ctx, NULL), OCA_OK);
    ASSERT_TRUE(ctx.manifest_verified == OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_validation_verdict(&ctx) == OCA_SECURE_TRUE);

    (void)bundle_one_check_refuses(REFUSES_KEY_REVOCATION, buf, &cb);
    (void)oca_validate(buf, sizeof buf, &cb, &ctx, NULL);
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
}

/* ------------------------------------------------------------------ */
/* The success codes are patterns                                     */
/* ------------------------------------------------------------------ */

/* OCA_OK and OCA_HW_OK are far from zero, from all ones and from every other
 * pattern the library compares. A result that a fault zeroes, sets to all
 * ones or changes by a few bits is then not a pass. */
TEST(test_the_success_codes_are_far_from_every_other_pattern)
{
    static const uint32_t others[] = {
        0u, 0xFFFFFFFFu, OCA_SECURE_TRUE, OCA_SECURE_FALSE,
        OCA_VERDICT_VERIFIED, OCA_VERDICT_NOT_DUE,
    };
    for (unsigned i = 0u; i < sizeof others / sizeof others[0]; ++i) {
        ASSERT_EQ_INT(bits_apart((uint32_t)OCA_OK, others[i]), 16);
    }
    /* Every refusal the library defines is a small number. */
    for (uint32_t refusal = 1u; refusal <= 0xFFu; ++refusal) {
        ASSERT_TRUE(bits_apart((uint32_t)OCA_OK, refusal) >= 8u);
    }
    /* A hardware reader's result is 16 bits wide. */
    ASSERT_EQ_INT(bits_apart((uint32_t)OCA_HW_OK, 0u), 8);
    ASSERT_EQ_INT(bits_apart((uint32_t)OCA_HW_OK, 0xFFFFu), 8);
    ASSERT_TRUE(bits_apart((uint32_t)OCA_HW_OK, (uint32_t)OCA_HW_UNAVAILABLE) >= 6u);
    ASSERT_TRUE(bits_apart((uint32_t)OCA_HW_OK, (uint32_t)OCA_HW_ERROR) >= 6u);
}

/* Each stub below does its job and then returns a plain zero in place of its
 * success code. Zero is what a fault most often leaves in a result register,
 * and what a callback returns when it runs off its end. */
static oca_result_t zero_signature_cb(const oca_crypto_blob_t *sig,
                                      const oca_crypto_blob_t *pk,
                                      const oca_signed_message_t *message)
{
    (void)counting_signature_cb(sig, pk, message);
    return 0u;
}

static oca_result_t zero_authorize_cb(const oca_crypto_blob_t *public_key,
                                      const uint8_t select[16])
{
    (void)authorize_any_cb(public_key, select);
    return 0u;
}

static oca_result_t zero_hash_cb(oca_hash_type_t type,
                                 const uint8_t *msg, size_t msg_len,
                                 uint8_t *out, size_t digest_len)
{
    (void)payload_hash_stub(type, msg, msg_len, out, digest_len);
    return 0u;
}

static oca_result_t zero_revoke_reader(oca_key_algorithm_t algo, uint8_t out[16])
{
    (void)dev_get_revoke(algo, out);
    return 0u;
}

static oca_result_t zero_secver_reader(uint8_t out[16])
{
    (void)dev_get_secver(out);
    return 0u;
}

static oca_hw_result_t zero_identity_cb(oca_id_kind_t field, uint8_t out[32])
{
    (void)fixed_identity_cb(field, out);
    return 0u;
}

TEST(test_a_zero_result_from_a_callback_is_never_a_pass)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    oca_validation_context_t ctx;
    build_secure_cleartext_bundle(buf);

    /* The bundle passes with callbacks that return their success code. */
    secure_cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_validate(buf, sizeof buf, &cb, &ctx, NULL), OCA_OK);
    ASSERT_TRUE(oca_validation_verdict(&ctx) == OCA_SECURE_TRUE);

    /* The verifier. */
    secure_cleartext_cb(&cb);
    cb.verify_signature = zero_signature_cb;
    ASSERT_TRUE(oca_validate(buf, sizeof buf, &cb, &ctx, NULL) != OCA_OK);
    ASSERT_TRUE(ctx.secure_boot_authenticated != OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);

    /* The trust anchor. */
    secure_cleartext_cb(&cb);
    cb.is_key_authorized = zero_authorize_cb;
    ASSERT_TRUE(oca_validate(buf, sizeof buf, &cb, &ctx, NULL) != OCA_OK);
    ASSERT_TRUE(ctx.secure_boot_key_authorized_classic != OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);

    /* The digest. */
    secure_cleartext_cb(&cb);
    cb.hash = zero_hash_cb;
    ASSERT_TRUE(oca_validate(buf, sizeof buf, &cb, &ctx, NULL) != OCA_OK);
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);

    /* The reader of the device's key revocation, and then of its security
     * version. */
    secure_cleartext_cb(&cb);
    cb.get_root_key_revocation = zero_revoke_reader;
    ASSERT_TRUE(oca_validate(buf, sizeof buf, &cb, &ctx, NULL) != OCA_OK);
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);

    secure_cleartext_cb(&cb);
    cb.get_security_version = zero_secver_reader;
    ASSERT_TRUE(oca_validate(buf, sizeof buf, &cb, &ctx, NULL) != OCA_OK);
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
}

TEST(test_a_zero_result_from_a_hardware_reader_is_never_a_pass)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    test_fixture_reset();
    build_minimal_manifest(buf);
    set_selector_bit(buf, 0);
    buf[OCA_OFF_CHIPLET_ID + 0] = 0xDEu;
    build_full_cb(&cb, buf);
    g_fx.chiplet_id[0] = 0xDEu;

    /* The manifest pins an identity byte that the device holds. */
    ASSERT_EQ_INT(oca_validate(buf, sizeof buf, &cb, NULL, NULL), OCA_OK);

    /* The same read, reported with a zero. */
    cb.get_identity_bytes = zero_identity_cb;
    ASSERT_EQ_INT(oca_validate(buf, sizeof buf, &cb, NULL, NULL),
                  OCA_FAIL_CALLBACK_UNAVAILABLE);
}

/* Under secure boot the payload stage checks a payload only for a context
 * that records a complete authentication. A context that stops one check
 * short is refused before any digest is taken, and no plaintext is reported:
 * a caller that carried on past the manifest stage's refusal gets no further. */
TEST(test_the_payload_stage_refuses_a_manifest_that_is_not_authenticated)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    oca_payload_plaintext_t pt;
    build_secure_cleartext_bundle(buf);

    /* This context holds the determination and nothing else. */
    secure_cleartext_cb(&cb);
    oca_validation_context_t determined;
    oca_validation_context_init(&determined);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &determined), OCA_OK);

    /* The posture is met and the key is authorized, but no signature was
     * checked. */
    oca_validation_context_t authorized = determined_for(buf, &cb);
    ASSERT_TRUE(authorized.secure_boot_key_authorized_classic == OCA_SECURE_TRUE);

    /* The signature was checked and refused. */
    cb.verify_signature = failing_signature_cb;
    oca_validation_context_t refused = verified_for(buf, &cb);

    oca_validation_context_t *incomplete[] = { &determined, &authorized, &refused };
    for (unsigned i = 0u; i < sizeof incomplete / sizeof incomplete[0]; ++i) {
        secure_cleartext_cb(&cb);
        g_hash_calls = 0;
        cb.hash = counting_hash;
        memset(&pt, 0, sizeof pt);
        ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, incomplete[i], &pt),
                      OCA_FAIL_AUTHENTICATION_INCOMPLETE);
        ASSERT_EQ_INT(oca_check_payload_at(buf, buf + OCA_CLASSIC_BODY_SIZE,
                                           CLEAR_PAYLOAD_LEN, &cb, incomplete[i], &pt),
                      OCA_FAIL_AUTHENTICATION_INCOMPLETE);
        ASSERT_EQ_INT(g_hash_calls, 0);
        ASSERT_TRUE(pt.bytes == NULL);
    }

    /* The same bundle and callbacks, with the signature verified. */
    secure_cleartext_cb(&cb);
    oca_validation_context_t verified = verified_for(buf, &cb);
    memset(&pt, 0, sizeof pt);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, &verified, &pt), OCA_OK);
    ASSERT_TRUE(pt.bytes == buf + OCA_CLASSIC_BODY_SIZE);
}

/* A manifest with no payload is held to the same rule: under secure boot the
 * payload stage has nothing to check and still does not pass a manifest that
 * is not authenticated. */
TEST(test_the_payload_stage_refuses_an_unauthenticated_manifest_with_no_payload)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    build_secure_manifest(buf);
    test_fixture_reset();
    build_devstate_cb(&cb, buf);

    oca_validation_context_t authorized = determined_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, &authorized, NULL),
                  OCA_FAIL_AUTHENTICATION_INCOMPLETE);

    oca_validation_context_t verified = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, &verified, NULL), OCA_OK);
}

/* Whether secure boot is in force is read from the context, so the payload
 * stage needs one a determination has settled, on a part without secure boot
 * too. No context, or a fresh one, is refused before any digest is taken. */
TEST(test_the_payload_stage_refuses_a_context_no_determination_settled)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    oca_payload_plaintext_t pt;
    build_cleartext_bundle(buf);
    cleartext_cb(&cb);
    cb.is_secure_boot_active = sb_inactive_cb;
    cb.hash = counting_hash;

    oca_validation_context_t fresh;
    oca_validation_context_init(&fresh);
    oca_validation_context_t *unsettled[] = { NULL, &fresh };
    for (unsigned i = 0u; i < sizeof unsettled / sizeof unsettled[0]; ++i) {
        g_hash_calls = 0;
        memset(&pt, 0, sizeof pt);
        ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, unsettled[i], &pt),
                      OCA_FAIL_SECURE_BOOT_UNDETERMINED);
        ASSERT_EQ_INT(g_hash_calls, 0);
        ASSERT_TRUE(pt.bytes == NULL);
    }

    /* With a context that settles secure boot as not in force, the same call
     * checks the payload. */
    oca_validation_context_t settled;
    oca_validation_context_init(&settled);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &settled), OCA_OK);
    ASSERT_TRUE(settled.secure_boot_enabled == OCA_SECURE_FALSE);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, &settled, &pt), OCA_OK);
    ASSERT_TRUE(pt.bytes == buf + OCA_CLASSIC_BODY_SIZE);
}

/* The four words that vouch for a manifest, and the context field that holds
 * each. */
typedef enum {
    WORD_AUTHENTICATED,
    WORD_POSTURE_MET,
    WORD_KEY_AUTHORIZED_CLASSIC,
    WORD_KEY_AUTHORIZED_PQC,
    WORD_COUNT
} vouching_word_t;

static oca_secure_bool_t *vouching_word(oca_validation_context_t *ctx, vouching_word_t word)
{
    switch (word) {
        case WORD_AUTHENTICATED:          return &ctx->secure_boot_authenticated;
        case WORD_POSTURE_MET:            return &ctx->secure_boot_posture_met;
        case WORD_KEY_AUTHORIZED_CLASSIC: return &ctx->secure_boot_key_authorized_classic;
        default:                          return &ctx->secure_boot_key_authorized_pqc;
    }
}

/* Values that must never count as OCA_SECURE_TRUE in a vouching word. */
static const oca_secure_bool_t NOT_VOUCHING[] = {
    OCA_SECURE_FALSE, 0x00000000u, 0xFFFFFFFFu, OCA_SECURE_TRUE ^ 1u,
    OCA_SECURE_TRUE ^ 0x80000000u, OCA_VERDICT_VERIFIED,
};
#define NOT_VOUCHING_COUNT (sizeof NOT_VOUCHING / sizeof NOT_VOUCHING[0])

/* The commit writes device state for a hybrid manifest only while all four
 * words vouch for it. With any one of them holding anything else, nothing is
 * read and nothing is written. */
TEST(test_commit_requires_every_word_that_vouches_for_the_manifest)
{
    static uint8_t buf[OCA_PQC_BODY_SIZE];
    build_secure_pqc_manifest(buf, 0x07u);
    set_revoke_bit(buf, 5);
    for (unsigned word = 0u; word < WORD_COUNT; ++word) {
        for (unsigned i = 0u; i < NOT_VOUCHING_COUNT; ++i) {
            test_fixture_reset();
            oca_callbacks_t cb;
            build_devstate_cb(&cb, buf);
            oca_validation_context_t ctx = verified_for(buf, &cb);
            ASSERT_TRUE(ctx.secure_boot_authenticated == OCA_SECURE_TRUE);
            g_fx.revoke_calls = 0;

            *vouching_word(&ctx, (vouching_word_t)word) = NOT_VOUCHING[i];
            ASSERT_EQ_INT(oca_commit_security_state(buf, &cb, &ctx),
                          OCA_FAIL_AUTHENTICATION_INCOMPLETE);
            ASSERT_EQ_INT(g_fx.set_calls, 0);
            ASSERT_EQ_INT(g_fx.revoke_calls, 0);
        }
    }
}

/* The context of a manifest that passed every check: the determination, the
 * posture check, key authorization and the signature check, composed by hand.
 * The manifest is built into `buf` with the class bits in `control`, on a
 * device whose class revocation holds `class_revoke`. */
static oca_validation_context_t complete_for(uint8_t *buf, uint8_t control,
                                             uint64_t class_revoke, oca_callbacks_t *cb)
{
    oca_validation_context_t ctx;
    build_secure_pqc_manifest(buf, control);
    test_fixture_reset();
    g_verify_fail_enabled = false;
    set_posture_register(g_fx.class_revoke, class_revoke);
    build_skip_cb(cb);
    (void)signature_verdict(buf, cb, &ctx);
    return ctx;
}

/* Every manifest the signature check passes has a complete authentication:
 * one class, both, and a hybrid manifest with one signature skipped. */
TEST(test_a_manifest_every_check_passed_has_a_complete_authentication)
{
    static const struct { uint8_t control; uint64_t class_revoke; } cases[] = {
        { 0x03u, 0u }, { 0x05u, 0u }, { 0x07u, 0u },
        { 0x07u, 0xCAull << 8 },     /* the classical signature skipped */
        { 0x07u, 0xACull << 32 },    /* the PQC signature skipped */
    };
    for (unsigned i = 0u; i < sizeof cases / sizeof cases[0]; ++i) {
        static uint8_t buf[OCA_PQC_BODY_SIZE];
        oca_callbacks_t cb;
        oca_validation_context_t ctx =
            complete_for(buf, cases[i].control, cases[i].class_revoke, &cb);
        ASSERT_TRUE(ctx.secure_boot_authenticated == OCA_SECURE_TRUE);
        ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, &ctx), OCA_OK);
    }

    uint8_t classic[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    build_secure_manifest(classic);
    test_fixture_reset();
    build_devstate_cb(&cb, classic);
    oca_validation_context_t ctx = verified_for(classic, &cb);
    ASSERT_EQ_INT(oca_check_authentication_complete(classic, &cb, &ctx), OCA_OK);
}

/* A hybrid manifest needs all four words, each holding the exact
 * OCA_SECURE_TRUE pattern. The key word of a skipped signature is one of
 * them: its key is still authorized. */
TEST(test_a_complete_authentication_needs_every_word_that_vouches)
{
    static const uint64_t class_revoke[] = { 0u, 0xCAull << 8, 0xACull << 32 };
    for (unsigned device = 0u; device < sizeof class_revoke / sizeof class_revoke[0]; ++device) {
        for (unsigned word = 0u; word < WORD_COUNT; ++word) {
            for (unsigned i = 0u; i < NOT_VOUCHING_COUNT; ++i) {
                static uint8_t buf[OCA_PQC_BODY_SIZE];
                oca_callbacks_t cb;
                oca_validation_context_t ctx =
                    complete_for(buf, 0x07u, class_revoke[device], &cb);
                ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, &ctx), OCA_OK);

                *vouching_word(&ctx, (vouching_word_t)word) = NOT_VOUCHING[i];
                ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, &ctx),
                              OCA_FAIL_AUTHENTICATION_INCOMPLETE);
            }
        }
    }
}

/* A class the manifest does not declare has no key to authorize, so its key
 * word is not required, whatever it holds. The key word of the declared class
 * is still required. */
TEST(test_a_complete_authentication_needs_no_key_word_of_an_undeclared_class)
{
    static const struct { uint8_t control; vouching_word_t undeclared, declared; } cases[] = {
        { 0x03u, WORD_KEY_AUTHORIZED_PQC, WORD_KEY_AUTHORIZED_CLASSIC },
        { 0x05u, WORD_KEY_AUTHORIZED_CLASSIC, WORD_KEY_AUTHORIZED_PQC },
    };
    for (unsigned c = 0u; c < sizeof cases / sizeof cases[0]; ++c) {
        for (unsigned i = 0u; i < NOT_VOUCHING_COUNT; ++i) {
            static uint8_t buf[OCA_PQC_BODY_SIZE];
            oca_callbacks_t cb;
            oca_validation_context_t ctx = complete_for(buf, cases[c].control, 0u, &cb);

            *vouching_word(&ctx, cases[c].undeclared) = NOT_VOUCHING[i];
            ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, &ctx), OCA_OK);

            *vouching_word(&ctx, cases[c].declared) = NOT_VOUCHING[i];
            ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, &ctx),
                          OCA_FAIL_AUTHENTICATION_INCOMPLETE);
        }
    }
}

/* With secure boot not in force no signature is due, so a context in which
 * nothing vouches is complete: for a manifest that names no class, and for one
 * that names a class the device does not enforce. */
TEST(test_a_complete_authentication_needs_nothing_without_secure_boot)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    oca_validation_context_t ctx;

    build_minimal_manifest(buf);
    test_fixture_reset();
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_active = sb_inactive_cb;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_TRUE(ctx.secure_boot_authenticated == OCA_SECURE_FALSE);
    ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, &ctx), OCA_OK);

    build_device_decided_manifest(buf);
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, &ctx), OCA_OK);

    /* The same manifest once the device enforces secure boot. */
    cb.is_secure_boot_active = sb_active_cb;
    oca_validation_context_init(&ctx);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &ctx), OCA_OK);
    ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, &ctx),
                  OCA_FAIL_AUTHENTICATION_INCOMPLETE);
}

/* The check confirms the context before it reads a word from it. Each of these
 * is refused with its own code, however complete its words are: no context, a
 * context no determination settled, a context the device no longer agrees
 * with, and a context whose class record is not this body's. */
TEST(test_a_complete_authentication_is_read_only_from_a_confirmed_context)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    build_device_decided_manifest(buf);
    test_fixture_reset();
    build_devstate_cb(&cb, buf);
    cb.is_secure_boot_active = sb_active_cb;
    const oca_validation_context_t verified = verified_for(buf, &cb);
    ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, &verified), OCA_OK);

    ASSERT_EQ_INT(oca_check_authentication_complete(NULL, &cb, &verified),
                  OCA_FAIL_INVALID_ARG);
    ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, NULL),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);

    oca_validation_context_t ctx = verified;
    ctx.secure_boot_determined = OCA_SECURE_FALSE;
    ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);

    /* The device stops enforcing secure boot after the validation. */
    cb.is_secure_boot_active = sb_inactive_cb;
    ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, &verified),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
    cb.is_secure_boot_active = sb_active_cb;

    /* A record that says secure boot is not in force, on a part where it is. */
    ctx = verified;
    ctx.secure_boot_enabled = OCA_SECURE_FALSE;
    ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);

    /* A class record the body's class bits do not bear out. */
    ctx = verified;
    ctx.secure_boot_enforce_classic = OCA_SECURE_FALSE;
    ASSERT_EQ_INT(oca_check_authentication_complete(buf, &cb, &ctx),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);

    /* A body that names no class, under a context that still holds a complete
     * authentication of the one that did. */
    uint8_t other[OCA_CLASSIC_BODY_SIZE];
    build_device_decided_manifest(other);
    other[OCA_OFF_SECURE_BOOT_CONTROL] = 0x00u;
    ASSERT_EQ_INT(oca_check_authentication_complete(other, &cb, &verified),
                  OCA_FAIL_SECURE_BOOT_STATE_CHANGED);
}

/* ------------------------------------------------------------------ */
/* The payload stage records what it found                            */
/* ------------------------------------------------------------------ */

/* What a caller holds after the payload stage: its result, the word it wrote
 * in the context, the verdict, and the plaintext it reported. */
typedef struct {
    oca_result_t      result;
    oca_secure_bool_t word;
    oca_secure_bool_t verdict;
    const uint8_t    *reported;
} payload_outcome_t;

/* Run the payload stage over a whole bundle with a copy of `from`. The copy
 * starts with its word set, as a context has it after an earlier run that
 * passed. */
static payload_outcome_t payload_outcome(const uint8_t *bundle, size_t len,
                                         const oca_callbacks_t *cb,
                                         const oca_validation_context_t *from)
{
    oca_validation_context_t ctx = *from;
    oca_payload_plaintext_t pt;
    payload_outcome_t outcome;
    memset(&pt, 0, sizeof pt);
    ctx.payload_verified = OCA_SECURE_TRUE;
    outcome.result   = oca_check_payload(bundle, len, cb, &ctx, &pt);
    outcome.word     = ctx.payload_verified;
    outcome.verdict  = oca_validation_verdict(&ctx);
    outcome.reported = pt.bytes;
    return outcome;
}

/* Nothing the caller holds says the payload passed. */
static bool refused_everywhere(payload_outcome_t outcome)
{
    return outcome.result != OCA_OK
        && outcome.word != OCA_SECURE_TRUE
        && outcome.verdict != OCA_SECURE_TRUE
        && outcome.reported == NULL;
}

/* Everything the caller holds says the payload passed. */
static bool passed_everywhere(payload_outcome_t outcome, const uint8_t *plaintext)
{
    return outcome.result == OCA_OK
        && outcome.word == OCA_SECURE_TRUE
        && outcome.verdict == OCA_SECURE_TRUE
        && outcome.reported == plaintext;
}

TEST(test_a_payload_that_passes_is_recorded_as_verified)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    build_cleartext_bundle(buf);
    cleartext_cb(&cb);

    oca_validation_context_t ctx = g_determined_nonsecure;
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, &ctx, NULL), OCA_OK);
    ASSERT_TRUE(ctx.payload_verified == OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_validation_verdict(&ctx) == OCA_SECURE_TRUE);

    ctx = g_determined_nonsecure;
    ASSERT_EQ_INT(oca_check_payload_at(buf, buf + OCA_CLASSIC_BODY_SIZE,
                                       CLEAR_PAYLOAD_LEN, &cb, &ctx, NULL), OCA_OK);
    ASSERT_TRUE(ctx.payload_verified == OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_validation_verdict(&ctx) == OCA_SECURE_TRUE);
}

TEST(test_an_encrypted_payload_that_passes_is_recorded_as_verified)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle(buf, ph, chain);
    build_plaintext_toc();
    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_ok);

    ASSERT_TRUE(passed_everywhere(payload_outcome(buf, sizeof buf, &cb, &g_authenticated),
                                  g_fx.plaintext_toc));

    /* The same payload on a part without secure boot, where no encrypted
     * payload is accepted. */
    cb.is_secure_boot_active = sb_inactive_cb;
    ASSERT_TRUE(refused_everywhere(
        payload_outcome(buf, sizeof buf, &cb, &g_determined_nonsecure)));
    payload_cb(&cb, decrypt_ok);

    /* The ciphertext's digest no longer matches the manifest's. */
    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5B);
    ASSERT_TRUE(refused_everywhere(payload_outcome(buf, sizeof buf, &cb, &g_authenticated)));
}

/* Run the payload stage over an encrypted bundle. True when nothing the
 * caller holds says the payload passed, and the decryption callback was not
 * called. */
static bool refused_before_decryption(const uint8_t *bundle, size_t len,
                                      const oca_callbacks_t *cb,
                                      const oca_validation_context_t *from)
{
    g_fx.decrypt_calls = 0;
    return refused_everywhere(payload_outcome(bundle, len, cb, from))
        && g_fx.decrypt_calls == 0;
}

/* The decryption callback is called only for a payload that every check
 * before it passed: the encryption rule, a complete authentication, the hash
 * of the ciphertext, and the algorithms the callback is told to use.
 * tests/test_oca_c_validator_skipped_refusals.py runs this against a library
 * in which one of those checks does not stop the stage, or a digest that
 * differs is taken as matching. */
TEST(test_an_encrypted_payload_a_check_refuses_is_never_decrypted)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    oca_callbacks_t cb;
    build_plaintext_toc();

    /* The ciphertext's digest does not match the manifest's. */
    build_encrypted_bundle(buf, ph, chain);
    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5B);
    payload_cb(&cb, decrypt_ok);
    ASSERT_TRUE(refused_before_decryption(buf, sizeof buf, &cb, &g_authenticated));

    /* The digest matches, and payload_hash is not zero past it. */
    build_encrypted_bundle(buf, ph, chain);
    buf[OCA_OFF_PAYLOAD_HASH + TEST_DIGEST_SIZE] = 0x01u;
    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    ASSERT_TRUE(refused_before_decryption(buf, sizeof buf, &cb, &g_authenticated));

    /* In every case below the ciphertext matches its hash. */
    build_encrypted_bundle(buf, ph, chain);

    /* A part without secure boot, where no encrypted payload is accepted. */
    cb.is_secure_boot_active = sb_inactive_cb;
    ASSERT_TRUE(refused_before_decryption(buf, sizeof buf, &cb, &g_determined_nonsecure));
    payload_cb(&cb, decrypt_ok);

    /* A signature that verified, with the posture not vouched for, and then
     * with the key not vouched for. */
    oca_validation_context_t incomplete = g_authenticated;
    incomplete.secure_boot_posture_met = OCA_SECURE_FALSE;
    ASSERT_TRUE(refused_before_decryption(buf, sizeof buf, &cb, &incomplete));
    incomplete = g_authenticated;
    incomplete.secure_boot_key_authorized_classic = OCA_SECURE_FALSE;
    ASSERT_TRUE(refused_before_decryption(buf, sizeof buf, &cb, &incomplete));

    /* An algorithm field rewritten while the ciphertext is hashed, after the
     * payload's algorithms were checked. */
    for (size_t i = 0u; i < sizeof g_payload_algorithm_rewrites
                            / sizeof g_payload_algorithm_rewrites[0]; ++i) {
        const payload_algorithm_rewrite_t *w = &g_payload_algorithm_rewrites[i];
        build_encrypted_bundle(buf, ph, chain);
        payload_cb(&cb, decrypt_ok);
        cb.hash = body_rewriting_hash;
        g_rewrite_at = buf + w->off;
        memcpy(g_rewrite_bytes, w->bytes, sizeof g_rewrite_bytes);
        g_rewrite_len = w->len;
        ASSERT_TRUE(refused_before_decryption(buf, sizeof buf, &cb, &g_authenticated));
        ASSERT_TRUE(g_rewrite_at == NULL);
    }

    /* The bundle as it is built is decrypted once, and passes. */
    build_encrypted_bundle(buf, ph, chain);
    payload_cb(&cb, decrypt_ok);
    g_fx.decrypt_calls = 0;
    ASSERT_TRUE(passed_everywhere(payload_outcome(buf, sizeof buf, &cb, &g_authenticated),
                                  g_fx.plaintext_toc));
    ASSERT_EQ_INT(g_fx.decrypt_calls, 1);
}

/* The manifest stage refuses an encrypted payload on a part without secure
 * boot, and the payload stage refuses it again for itself. The second refusal
 * keeps the payload from the decryption callback when the first one does not
 * stop the whole-bundle validation.
 * tests/test_oca_c_validator_skipped_refusals.py runs this against a library
 * whose manifest stage runs on past its refusal. */
TEST(test_an_encrypted_payload_without_secure_boot_is_never_decrypted)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + ENC_CT_LEN];
    uint8_t ph[TEST_DIGEST_SIZE]; memset(ph, 0x5A, sizeof ph);
    uint8_t chain[TEST_DIGEST_SIZE]; memset(chain, 0, sizeof chain);
    build_encrypted_bundle(buf, ph, chain);
    /* The digest stub answers all-zero for the manifest. */
    memset(buf + OCA_CLASSIC_OFF_MANIFEST_HASH, 0, 32);
    build_plaintext_toc();
    payload_hash_ctx_init(buf + OCA_CLASSIC_BODY_SIZE, true, 0x5A);
    oca_callbacks_t cb;
    payload_cb(&cb, decrypt_ok);
    cb.is_secure_boot_active = sb_inactive_cb;

    oca_validation_context_t ctx;
    oca_payload_plaintext_t pt;
    memset(&pt, 0, sizeof pt);
    g_fx.decrypt_calls = 0;
    ASSERT_TRUE(oca_validate(buf, sizeof buf, &cb, &ctx, &pt) != OCA_OK);
    ASSERT_EQ_INT(g_fx.decrypt_calls, 0);
    ASSERT_TRUE(pt.bytes == NULL);
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
}

/* A manifest that declares no payload passes the stage with nothing to check,
 * and the stage records that. No digest is taken. */
TEST(test_a_manifest_with_no_payload_is_recorded_as_verified)
{
    uint8_t bare[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    build_minimal_manifest(bare);
    cleartext_cb(&cb);
    cb.hash = counting_hash;
    g_hash_calls = 0;

    oca_validation_context_t ctx = g_determined_nonsecure;
    ASSERT_EQ_INT(oca_check_payload(bare, sizeof bare, &cb, &ctx, NULL), OCA_OK);
    ASSERT_TRUE(ctx.payload_verified == OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_validation_verdict(&ctx) == OCA_SECURE_TRUE);

    ctx = g_determined_nonsecure;
    ASSERT_EQ_INT(oca_check_payload_at(bare, NULL, 0u, &cb, &ctx, NULL), OCA_OK);
    ASSERT_TRUE(ctx.payload_verified == OCA_SECURE_TRUE);
    ASSERT_EQ_INT(g_hash_calls, 0);
}

/* What a caller's struct holds when it is not cleared between validations:
 * the location an earlier one reported. */
static const uint8_t g_earlier_plaintext[16];

static oca_payload_plaintext_t earlier_report(void)
{
    oca_payload_plaintext_t report = { g_earlier_plaintext, sizeof g_earlier_plaintext };
    return report;
}

static bool holds_the_earlier_report(oca_payload_plaintext_t report)
{
    return report.bytes == g_earlier_plaintext && report.len == sizeof g_earlier_plaintext;
}

static bool reports_no_plaintext(oca_payload_plaintext_t report)
{
    return report.bytes == NULL && report.len == 0u;
}

/* A manifest that declares no payload passes with nothing to locate, and the
 * stage reports that: an empty region. A location an earlier validation left
 * in the caller's struct does not stay there to be taken for this manifest's
 * payload. */
TEST(test_a_manifest_with_no_payload_reports_an_empty_plaintext)
{
    uint8_t bare[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    build_minimal_manifest(bare);
    /* The digest stub answers all-zero for the manifest. */
    memset(bare + OCA_CLASSIC_OFF_MANIFEST_HASH, 0, 32);
    cleartext_cb(&cb);
    cb.is_secure_boot_active = sb_inactive_cb;

    oca_payload_plaintext_t pt = earlier_report();
    ASSERT_EQ_INT(oca_validate(bare, sizeof bare, &cb, NULL, &pt), OCA_OK);
    ASSERT_TRUE(reports_no_plaintext(pt));

    pt = earlier_report();
    ASSERT_EQ_INT(oca_check_payload(bare, sizeof bare, &cb, nonsecure_ctx(), &pt), OCA_OK);
    ASSERT_TRUE(reports_no_plaintext(pt));

    pt = earlier_report();
    ASSERT_EQ_INT(oca_check_payload_at(bare, NULL, 0u, &cb, nonsecure_ctx(), &pt), OCA_OK);
    ASSERT_TRUE(reports_no_plaintext(pt));

    /* Declining the report is as good as before. */
    ASSERT_EQ_INT(oca_check_payload_at(bare, NULL, 0u, &cb, nonsecure_ctx(), NULL), OCA_OK);
}

/* A stage that refuses reports nothing, an empty region included. The
 * caller's struct is as the caller left it. */
TEST(test_a_refused_payload_stage_leaves_an_earlier_report_as_it_was)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    oca_payload_plaintext_t pt = earlier_report();

    /* A declared payload that fails its last check. */
    build_cleartext_bundle(buf);
    buf[OCA_OFF_PAYLOAD_HASH_CHAIN] = 0x77u;
    cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, nonsecure_ctx(), &pt),
                  OCA_FAIL_PAYLOAD_HASH_CHAIN);
    ASSERT_TRUE(holds_the_earlier_report(pt));

    /* No payload declared, and no context a determination settled. */
    uint8_t bare[OCA_CLASSIC_BODY_SIZE];
    build_minimal_manifest(bare);
    ASSERT_EQ_INT(oca_check_payload_at(bare, NULL, 0u, &cb, NULL, &pt),
                  OCA_FAIL_SECURE_BOOT_UNDETERMINED);
    ASSERT_TRUE(holds_the_earlier_report(pt));

    /* No body at all. */
    ASSERT_EQ_INT(oca_check_payload_at(NULL, NULL, 0u, &cb, nonsecure_ctx(), &pt),
                  OCA_FAIL_INVALID_ARG);
    ASSERT_TRUE(holds_the_earlier_report(pt));
}

/* Under secure boot the empty report is for an authenticated manifest only.
 * A manifest with no payload whose signature was not checked is refused, and
 * the caller's struct is as it was. */
TEST(test_an_empty_plaintext_is_reported_only_for_an_authenticated_manifest)
{
    uint8_t bare[OCA_CLASSIC_BODY_SIZE];
    oca_callbacks_t cb;
    build_secure_manifest(bare);
    test_fixture_reset();
    build_devstate_cb(&cb, bare);

    oca_validation_context_t authorized = determined_for(bare, &cb);
    oca_payload_plaintext_t pt = earlier_report();
    ASSERT_EQ_INT(oca_check_payload(bare, sizeof bare, &cb, &authorized, &pt),
                  OCA_FAIL_AUTHENTICATION_INCOMPLETE);
    ASSERT_TRUE(holds_the_earlier_report(pt));

    oca_validation_context_t verified = verified_for(bare, &cb);
    ASSERT_EQ_INT(oca_check_payload(bare, sizeof bare, &cb, &verified, &pt), OCA_OK);
    ASSERT_TRUE(reports_no_plaintext(pt));
}

/* Bytes of the cleartext bundle. A change to any one of them is refused by
 * one payload check: each digest, the bytes each manifest field holds past
 * its digest, an entry's stored hash, and the TOC's image count. */
static const size_t PAYLOAD_BYTES_A_CHECK_HOLDS[] = {
    OCA_OFF_PAYLOAD_HASH,
    OCA_OFF_PAYLOAD_HASH + 32u,
    OCA_OFF_PAYLOAD_HASH_CHAIN,
    OCA_OFF_PAYLOAD_HASH_CHAIN + 32u,
    OCA_CLASSIC_BODY_SIZE + OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_OFF_HASH,
    OCA_CLASSIC_BODY_SIZE + OCA_TOC_OFF_IMAGE_COUNT,
};

/* The three tests below are about what the payload stage leaves a caller
 * holding, not about one check's result code.
 * tests/test_oca_c_validator_skipped_refusals.py runs them, and the two
 * tests of an encrypted payload above, against a library in which the stage
 * does not stop at a refusal, takes a digest that differs as matching, or
 * takes a manifest that declares a payload as one that declares none. */
TEST(test_a_payload_that_fails_a_check_is_never_recorded_as_verified)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    for (unsigned i = 0u; i < sizeof PAYLOAD_BYTES_A_CHECK_HOLDS
                              / sizeof PAYLOAD_BYTES_A_CHECK_HOLDS[0]; ++i) {
        build_cleartext_bundle(buf);
        buf[PAYLOAD_BYTES_A_CHECK_HOLDS[i]] ^= 0xFFu;
        cleartext_cb(&cb);
        ASSERT_TRUE(refused_everywhere(
            payload_outcome(buf, sizeof buf, &cb, &g_determined_nonsecure)));
    }

    /* A payload shorter than the manifest declares. */
    build_cleartext_bundle(buf);
    cleartext_cb(&cb);
    ASSERT_TRUE(refused_everywhere(
        payload_outcome(buf, sizeof buf - 1u, &cb, &g_determined_nonsecure)));

    /* The bundle as it is built passes. */
    build_cleartext_bundle(buf);
    cleartext_cb(&cb);
    ASSERT_TRUE(passed_everywhere(
        payload_outcome(buf, sizeof buf, &cb, &g_determined_nonsecure),
        buf + OCA_CLASSIC_BODY_SIZE));
}

TEST(test_a_payload_is_never_recorded_as_verified_for_an_unauthenticated_manifest)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    build_secure_cleartext_bundle(buf);

    /* This context holds the determination and nothing else. */
    secure_cleartext_cb(&cb);
    oca_validation_context_t determined;
    oca_validation_context_init(&determined);
    ASSERT_EQ_INT(oca_determine_secure_boot(buf, &cb, &determined), OCA_OK);

    /* The posture is met and the key is authorized, but no signature was
     * checked. */
    oca_validation_context_t authorized = determined_for(buf, &cb);

    /* The signature was checked and refused. */
    cb.verify_signature = failing_signature_cb;
    oca_validation_context_t refused = verified_for(buf, &cb);

    const oca_validation_context_t *incomplete[] = { &determined, &authorized, &refused };
    for (unsigned i = 0u; i < sizeof incomplete / sizeof incomplete[0]; ++i) {
        secure_cleartext_cb(&cb);
        ASSERT_TRUE(refused_everywhere(payload_outcome(buf, sizeof buf, &cb, incomplete[i])));
    }

    /* The same bundle and callbacks, after a manifest stage that passed. */
    secure_cleartext_cb(&cb);
    oca_validation_context_t verified;
    ASSERT_EQ_INT(oca_validate_manifest(buf, OCA_CLASSIC_BODY_SIZE, &cb, &verified), OCA_OK);
    ASSERT_TRUE(passed_everywhere(payload_outcome(buf, sizeof buf, &cb, &verified),
                                  buf + OCA_CLASSIC_BODY_SIZE));

    /* The same checks composed by hand, with the signature verified. The
     * payload stage passes, and there is no verdict: only the manifest stage
     * leaves the word the verdict requires. */
    secure_cleartext_cb(&cb);
    oca_validation_context_t by_hand = verified_for(buf, &cb);
    const payload_outcome_t outcome = payload_outcome(buf, sizeof buf, &cb, &by_hand);
    ASSERT_EQ_INT(outcome.result, OCA_OK);
    ASSERT_TRUE(outcome.word == OCA_SECURE_TRUE);
    ASSERT_TRUE(outcome.reported == buf + OCA_CLASSIC_BODY_SIZE);
    ASSERT_TRUE(outcome.verdict != OCA_SECURE_TRUE);
}

/* A manifest that declares a payload passes the stage only after the payload
 * was hashed. */
TEST(test_a_declared_payload_is_never_recorded_as_verified_unchecked)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    build_cleartext_bundle(buf);
    cleartext_cb(&cb);
    cb.hash = counting_hash;
    g_hash_calls = 0;

    payload_outcome_t outcome =
        payload_outcome(buf, sizeof buf, &cb, &g_determined_nonsecure);
    if (g_hash_calls > 0) {
        ASSERT_TRUE(passed_everywhere(outcome, buf + OCA_CLASSIC_BODY_SIZE));
    } else {
        ASSERT_TRUE(refused_everywhere(outcome));
    }
}

/* A secure-boot reporter that rewrites the manifest it is asked about, as a
 * fault or another bus master would between two readings of a field. */
static oca_secure_bool_t body_rewriting_reporter(void)
{
    if (g_rewrite_at != NULL) {
        memcpy(g_rewrite_at, g_rewrite_bytes, g_rewrite_len);
        g_rewrite_at = NULL;
    }
    return OCA_SECURE_FALSE;
}

/* The stage decides once whether the manifest declares a payload, and reads
 * the manifest again before it passes. A manifest whose answer changed in
 * between is refused, in either direction. */
TEST(test_a_manifest_whose_payload_fields_change_under_the_stage_is_refused)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    oca_validation_context_t ctx;
    oca_payload_plaintext_t pt;

    /* It declares a payload when the stage starts, and none once the first
     * digest has been taken. */
    build_cleartext_bundle(buf);
    cleartext_cb(&cb);
    cb.hash = body_rewriting_hash;
    g_rewrite_at = buf + OCA_OFF_PAYLOAD_LENGTH;
    g_rewrite_bytes[0] = 0u;
    g_rewrite_bytes[1] = 0u;
    g_rewrite_len = 2u;
    ctx = g_determined_nonsecure;
    pt = earlier_report();
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, &ctx, &pt),
                  OCA_FAIL_PAYLOAD_NOT_VERIFIED);
    ASSERT_TRUE(g_rewrite_at == NULL);
    ASSERT_TRUE(ctx.payload_verified != OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
    ASSERT_TRUE(holds_the_earlier_report(pt));

    /* It declares none when the stage starts, and one by the time the stage
     * has confirmed the determination. */
    build_cleartext_bundle(buf);
    toc_put_u64(buf + OCA_OFF_PAYLOAD_LENGTH, 0u);
    cleartext_cb(&cb);
    cb.is_secure_boot_active = body_rewriting_reporter;
    g_rewrite_at = buf + OCA_OFF_PAYLOAD_LENGTH;
    g_rewrite_bytes[0] = (uint8_t)(CLEAR_PAYLOAD_LEN & 0xFFu);
    g_rewrite_bytes[1] = (uint8_t)(CLEAR_PAYLOAD_LEN >> 8);
    g_rewrite_len = 2u;
    ctx = g_determined_nonsecure;
    pt = earlier_report();
    ASSERT_EQ_INT(oca_check_payload_at(buf, buf + OCA_CLASSIC_BODY_SIZE,
                                       CLEAR_PAYLOAD_LEN, &cb, &ctx, &pt),
                  OCA_FAIL_PAYLOAD_NOT_VERIFIED);
    ASSERT_TRUE(g_rewrite_at == NULL);
    ASSERT_TRUE(ctx.payload_verified != OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
    ASSERT_TRUE(holds_the_earlier_report(pt));
}

/* A word left set by an earlier run is cleared before the stage looks at its
 * arguments, so every refusal leaves it clear. The manifest stage and the
 * reset clear it too. */
TEST(test_the_payload_stage_clears_its_word_on_entry)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    oca_validation_context_t ctx = g_determined_nonsecure;
    build_cleartext_bundle(buf);
    cleartext_cb(&cb);

    ctx.payload_verified = OCA_SECURE_TRUE;
    ASSERT_EQ_INT(oca_check_payload(NULL, sizeof buf, &cb, &ctx, NULL), OCA_FAIL_INVALID_ARG);
    ASSERT_TRUE(ctx.payload_verified == OCA_SECURE_FALSE);

    ctx.payload_verified = OCA_SECURE_TRUE;
    ASSERT_EQ_INT(oca_check_payload(buf, OCA_CLASSIC_BODY_SIZE - 1u, &cb, &ctx, NULL),
                  OCA_FAIL_TRUNCATED);
    ASSERT_TRUE(ctx.payload_verified == OCA_SECURE_FALSE);

    ctx.payload_verified = OCA_SECURE_TRUE;
    toc_put_u64(buf + OCA_CLASSIC_OFF_PAYLOAD_OFFSET, 0x8000u);
    ASSERT_EQ_INT(oca_check_payload(buf, sizeof buf, &cb, &ctx, NULL),
                  OCA_FAIL_PAYLOAD_LOCATION);
    ASSERT_TRUE(ctx.payload_verified == OCA_SECURE_FALSE);

    ctx.payload_verified = OCA_SECURE_TRUE;
    ASSERT_EQ_INT(oca_check_payload_at(NULL, buf + OCA_CLASSIC_BODY_SIZE,
                                       CLEAR_PAYLOAD_LEN, &cb, &ctx, NULL),
                  OCA_FAIL_INVALID_ARG);
    ASSERT_TRUE(ctx.payload_verified == OCA_SECURE_FALSE);

    ctx.payload_verified = OCA_SECURE_TRUE;
    ASSERT_EQ_INT(oca_check_payload_at(buf, NULL, CLEAR_PAYLOAD_LEN, &cb, &ctx, NULL),
                  OCA_FAIL_INVALID_ARG);
    ASSERT_TRUE(ctx.payload_verified == OCA_SECURE_FALSE);

    ctx.payload_verified = OCA_SECURE_TRUE;
    (void)oca_validate_manifest(buf, OCA_CLASSIC_BODY_SIZE, &cb, &ctx);
    ASSERT_TRUE(ctx.payload_verified == OCA_SECURE_FALSE);

    ctx.payload_verified = OCA_SECURE_TRUE;
    oca_validation_context_init(&ctx);
    ASSERT_TRUE(ctx.payload_verified == OCA_SECURE_FALSE);
}

/* The whole-bundle entry point leaves a caller's context with the verdict of
 * both stages. */
TEST(test_the_whole_bundle_validation_leaves_its_verdict_in_the_context)
{
    uint8_t buf[OCA_CLASSIC_BODY_SIZE + CLEAR_PAYLOAD_LEN];
    oca_callbacks_t cb;
    oca_validation_context_t ctx;

    build_secure_cleartext_bundle(buf);
    secure_cleartext_cb(&cb);
    ASSERT_EQ_INT(oca_validate(buf, sizeof buf, &cb, &ctx, NULL), OCA_OK);
    ASSERT_TRUE(ctx.payload_verified == OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_validation_verdict(&ctx) == OCA_SECURE_TRUE);

    /* The signature fails: the manifest stage refuses, and no payload stage
     * runs. */
    secure_cleartext_cb(&cb);
    cb.verify_signature = failing_signature_cb;
    ASSERT_TRUE(oca_validate(buf, sizeof buf, &cb, &ctx, NULL) != OCA_OK);
    ASSERT_TRUE(ctx.payload_verified != OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);

    /* The signature verifies and the payload does not. */
    secure_cleartext_cb(&cb);
    buf[OCA_OFF_PAYLOAD_HASH_CHAIN] ^= 0xFFu;
    ASSERT_EQ_INT(oca_validate(buf, sizeof buf, &cb, &ctx, NULL),
                  OCA_FAIL_PAYLOAD_HASH_CHAIN);
    ASSERT_TRUE(ctx.secure_boot_authenticated == OCA_SECURE_TRUE);
    ASSERT_TRUE(ctx.payload_verified != OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
}

/* On a part without secure boot the verdict needs a settled determination, an
 * exact "not in force", and the payload stage's word. */
TEST(test_the_verdict_without_secure_boot_needs_the_determination_and_the_payload_word)
{
    oca_validation_context_t ctx = g_determined_nonsecure;
    ctx.payload_verified = OCA_SECURE_TRUE;
    ASSERT_TRUE(oca_validation_verdict(&ctx) == OCA_SECURE_TRUE);
    ASSERT_TRUE(oca_validation_verdict(NULL) == OCA_SECURE_FALSE);

    for (unsigned i = 0u; i < NOT_VOUCHING_COUNT; ++i) {
        ctx = g_determined_nonsecure;
        ctx.payload_verified = NOT_VOUCHING[i];
        ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);

        ctx = g_determined_nonsecure;
        ctx.payload_verified = OCA_SECURE_TRUE;
        ctx.secure_boot_determined = NOT_VOUCHING[i];
        ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);

        ctx = g_determined_nonsecure;
        ctx.payload_verified = OCA_SECURE_TRUE;
        ctx.manifest_verified = NOT_VOUCHING[i];
        ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
    }

    /* A determination that is not an exact "not in force" calls for the
     * authentication words, which this context does not hold. */
    static const oca_secure_bool_t not_false[] = {
        OCA_SECURE_TRUE, 0x00000000u, 0xFFFFFFFFu, OCA_SECURE_FALSE ^ 1u,
        OCA_SECURE_FALSE ^ 0x80000000u,
    };
    for (unsigned i = 0u; i < sizeof not_false / sizeof not_false[0]; ++i) {
        ctx = g_determined_nonsecure;
        ctx.payload_verified = OCA_SECURE_TRUE;
        ctx.secure_boot_enabled = not_false[i];
        ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
    }
}

#if CFG_SECURE_BOOT
/* Under secure boot the verdict needs the payload stage's word and every word
 * that vouches for the manifest. */
TEST(test_the_verdict_under_secure_boot_needs_every_word)
{
    oca_validation_context_t ctx = g_authenticated;
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
    ctx.payload_verified = OCA_SECURE_TRUE;
    ASSERT_TRUE(oca_validation_verdict(&ctx) == OCA_SECURE_TRUE);

    static const vouching_word_t required[] = {
        WORD_AUTHENTICATED, WORD_POSTURE_MET, WORD_KEY_AUTHORIZED_CLASSIC,
    };
    for (unsigned w = 0u; w < sizeof required / sizeof required[0]; ++w) {
        for (unsigned i = 0u; i < NOT_VOUCHING_COUNT; ++i) {
            ctx = g_authenticated;
            ctx.payload_verified = OCA_SECURE_TRUE;
            *vouching_word(&ctx, required[w]) = NOT_VOUCHING[i];
            ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
        }
    }
    for (unsigned i = 0u; i < NOT_VOUCHING_COUNT; ++i) {
        ctx = g_authenticated;
        ctx.payload_verified = NOT_VOUCHING[i];
        ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);

        ctx = g_authenticated;
        ctx.payload_verified = OCA_SECURE_TRUE;
        ctx.manifest_verified = NOT_VOUCHING[i];
        ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
    }

    /* The key word of a class the manifest declares is required as well. */
    ctx = g_authenticated;
    ctx.payload_verified = OCA_SECURE_TRUE;
    ctx.secure_boot_enforce_pqc = OCA_SECURE_TRUE;
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
    ctx.secure_boot_key_authorized_pqc = OCA_SECURE_TRUE;
    ASSERT_TRUE(oca_validation_verdict(&ctx) == OCA_SECURE_TRUE);
}
#else
/* A build that declares secure boot disabled authenticates nothing, and its
 * verdict is never true for a context that records secure boot in force. */
TEST(test_the_verdict_is_never_true_under_secure_boot_in_a_build_without_it)
{
    oca_validation_context_t ctx = g_authenticated;
    ctx.payload_verified = OCA_SECURE_TRUE;
    ASSERT_TRUE(oca_validation_verdict(&ctx) != OCA_SECURE_TRUE);
}
#endif /* CFG_SECURE_BOOT */

/* The helpers that work out the check's result. Only zero gives a zero mask
 * and OCA_OK. Every other word gives all ones and the refusal. */
TEST(test_only_a_zero_word_gives_ok)
{
    static const uint32_t not_zero[] = {
        0x00010000u, 0x7FFFFFFFu, 0x80000000u, 0x80000001u, 0xFFFFFFFFu,
        OCA_SECURE_TRUE, OCA_SECURE_FALSE, OCA_SECURE_TRUE ^ OCA_SECURE_FALSE,
    };
    unsigned wrong = 0u;

    ASSERT_TRUE(oca_mask_if_nonzero(0u) == 0u);
    ASSERT_EQ_INT(oca_refusal_unless_zero(0u, OCA_FAIL_AUTHENTICATION_INCOMPLETE), OCA_OK);
    for (uint32_t word = 1u; word <= 0xFFFFu; ++word) {
        wrong += (oca_mask_if_nonzero(word) != 0xFFFFFFFFu);
        wrong += (oca_mask_if_nonzero(word << 16) != 0xFFFFFFFFu);
        wrong += (oca_refusal_unless_zero(word, OCA_FAIL_AUTHENTICATION_INCOMPLETE)
                  != OCA_FAIL_AUTHENTICATION_INCOMPLETE);
    }
    for (unsigned bit = 0u; bit < 32u; ++bit) {
        wrong += (oca_mask_if_nonzero((uint32_t)1u << bit) != 0xFFFFFFFFu);
    }
    for (unsigned i = 0u; i < sizeof not_zero / sizeof not_zero[0]; ++i) {
        wrong += (oca_mask_if_nonzero(not_zero[i]) != 0xFFFFFFFFu);
        wrong += (oca_refusal_unless_zero(not_zero[i], OCA_FAIL_SIGNATURE)
                  != OCA_FAIL_SIGNATURE);
    }
    ASSERT_EQ_INT(wrong, 0);
}

/* oca_authentication_missing() is compiled out of a build that declares secure
 * boot disabled. */
#if CFG_SECURE_BOOT
/* Any enforcement word other than an exact OCA_SECURE_FALSE requires its
 * class's key word, a corrupted one included. A NULL context is reported as
 * missing its words. */
TEST(test_only_an_exact_not_enforced_excuses_a_key_word)
{
    static const oca_secure_bool_t not_false[] = {
        OCA_SECURE_TRUE, 0x00000000u, 0xFFFFFFFFu, OCA_SECURE_FALSE ^ 1u,
        OCA_SECURE_FALSE ^ 0x80000000u,
    };
    oca_validation_context_t ctx = g_authenticated;
    ASSERT_TRUE(oca_authentication_missing(&ctx) == 0u);
    ASSERT_TRUE(oca_authentication_missing(NULL) != 0u);

    for (unsigned i = 0u; i < sizeof not_false / sizeof not_false[0]; ++i) {
        ctx = g_authenticated;
        ctx.secure_boot_enforce_pqc = not_false[i];
        ASSERT_TRUE(oca_authentication_missing(&ctx) != 0u);
        ctx.secure_boot_key_authorized_pqc = OCA_SECURE_TRUE;
        ASSERT_TRUE(oca_authentication_missing(&ctx) == 0u);

        ctx = g_authenticated;
        ctx.secure_boot_enforce_classic = not_false[i];
        ctx.secure_boot_key_authorized_classic = OCA_SECURE_FALSE;
        ASSERT_TRUE(oca_authentication_missing(&ctx) != 0u);
    }

    ctx = g_authenticated;
    ctx.secure_boot_enforce_classic = OCA_SECURE_FALSE;
    ctx.secure_boot_key_authorized_classic = OCA_SECURE_FALSE;
    ASSERT_TRUE(oca_authentication_missing(&ctx) == 0u);
}
#endif /* CFG_SECURE_BOOT */

/* ------------------------------------------------------------------ */
/* main                                                               */
/* ------------------------------------------------------------------ */

/* `--reverse` runs the registered tests last-to-first. Same tests, same
 * expected results: a difference between the two orders is a case depending on
 * another having run first, which is the failure the shared fixture and its
 * per-case reset exist to prevent. */
int main(int argc, char **argv)
{
    /* Fixed-time comparison primitives */
    RUN_TEST(test_ct_diff_detects_difference_at_any_position);
    RUN_TEST(test_ct_diff_zero_length_is_equal);
    RUN_TEST(test_ct_diff_masked_ignores_unselected_bytes);
    RUN_TEST(test_ct_any_nonzero);
    RUN_TEST(test_ct_any_overlap);

    /* Dispatch + boundary */
    RUN_TEST_IF(CFG_CLASSIC, test_permissive_manifest_passes_with_only_a_hash_callback);
    RUN_TEST_IF(CFG_CLASSIC, test_null_callback_fails_when_constraint_enabled);
    RUN_TEST_IF(CFG_CLASSIC, test_null_hash_callback_fails_manifest_hash);
    RUN_TEST_IF(CFG_CLASSIC,
                test_omitting_a_device_value_fails_rather_than_inheriting_one);
    RUN_TEST(test_the_reset_clears_every_fixture_field);
    RUN_TEST_IF(CFG_CLASSIC, test_a_full_integration_needs_no_caller_defined_state);

    /* Structural */
    RUN_TEST(test_check_length_rejects_short_buffer);

    /* Manifest peek */
    RUN_TEST_IF(CFG_CLASSIC, test_peek_reports_classic_from_a_minimal_head);
    RUN_TEST_IF(CFG_PQC, test_peek_reports_pqc_body_size);
    RUN_TEST(test_a_variant_the_build_leaves_off_is_unsupported);
    RUN_TEST_IF(CFG_CLASSIC,
                test_peek_body_size_comes_from_the_magic_not_declared_length);
    RUN_TEST_IF(CFG_CLASSIC, test_peek_rejects_a_short_head);
    RUN_TEST(test_peek_rejects_bad_magic_and_null_args);
    RUN_TEST_IF(CFG_CLASSIC, test_peek_sanitizes_the_identifier);

    /* manifest_length self-description */
    RUN_TEST_IF(CFG_CLASSIC, test_manifest_length_agrees_for_a_well_formed_body);
    RUN_TEST_IF(CFG_CLASSIC,
                test_manifest_length_rejects_a_classic_body_claiming_pqc_size);
    RUN_TEST_IF(CFG_CLASSIC, test_manifest_length_rejects_near_miss_values);
    RUN_TEST(test_manifest_length_propagates_magic_failure);
    RUN_TEST_IF(CFG_CLASSIC, test_validate_manifest_runs_the_length_check);
    RUN_TEST_IF(CFG_CLASSIC, test_both_entry_points_agree_on_a_manifest_level_failure);
    RUN_TEST(test_result_string_covers_the_manifest_length_code);
    RUN_TEST_IF(CFG_PQC, test_manifest_length_holds_a_pqc_body_to_its_own_size);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC,
                test_manifest_length_is_checked_before_the_trailer);
    RUN_TEST_IF(CFG_CLASSIC, test_the_major_version_is_checked_before_manifest_length);
    RUN_TEST(test_check_magic_rejects_bad_bytes);
    RUN_TEST_IF(CFG_CLASSIC, test_check_trailer_rejects_bad_pattern);
    RUN_TEST(test_check_format_version_accepts_newer_minor);
    RUN_TEST(test_check_format_version_rejects_newer_major);
    RUN_TEST(test_reserved_selector_bit_ignored);
    RUN_TEST(test_reserved_lifecycle_bit_ignored);
    RUN_TEST(test_reserved_demotion_bit_ignored);
    RUN_TEST_IF(CFG_CLASSIC, test_reserved_bits_ignored_end_to_end);
    RUN_TEST_IF(CFG_CLASSIC, test_secure_boot_invariant_clean_zero_path);

    /* Identity */
    RUN_TEST(test_identity_match_passes);
    RUN_TEST(test_identity_mismatch_fails);
    RUN_TEST(test_identity_unselected_byte_rejected_with_selection);
    RUN_TEST(test_identity_unselected_byte_rejected_without_selection);
    RUN_TEST(test_identity_all_unused_bytes_accepted);

    /* Lifecycle */
    RUN_TEST(test_lifecycle_state_in_set_passes);
    RUN_TEST(test_lifecycle_state_not_in_set_fails);

    /* Version range */
    RUN_TEST(test_version_range_in_range_passes);
    RUN_TEST(test_version_range_below_min_fails);
    RUN_TEST(test_version_range_above_max_fails);

    /* Demotion control */
    RUN_TEST(test_demotion_control_clean);
    RUN_TEST(test_demotion_control_reserved_bit_ignored);

    /* manifest_hash + signature dispatch */
    RUN_TEST_IF(CFG_CLASSIC, test_manifest_hash_match_passes);
    RUN_TEST_IF(CFG_CLASSIC, test_manifest_hash_mismatch_fails);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC,
                test_manifest_hash_refuses_an_unsupported_hash_type_before_hashing);
    RUN_TEST_IF(CFG_CLASSIC, test_the_hash_callback_is_asked_for_the_named_digest);
    RUN_TEST(test_every_hash_type_resolves_against_the_format_and_the_build);
    RUN_TEST(test_a_hash_row_is_used_only_at_its_types_digest_size);
    RUN_TEST_IF(CFG_CLASSIC, test_manifest_hash_covers_the_whole_digest_of_each_hash);
    RUN_TEST_IF(CFG_CLASSIC, test_payload_hashes_cover_the_whole_digest_of_each_hash);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SHA2_256 && CFG_SHA2_384,
                test_the_manifest_and_payload_hash_types_are_judged_separately);
    RUN_TEST(test_the_library_reports_its_portfolio);
    RUN_TEST(test_the_library_reports_its_version);
    RUN_TEST(test_result_string_covers_the_algorithm_codes);
    RUN_TEST_IF(CFG_CLASSIC, test_deprecated_check_names_reach_the_renamed_checks);
    RUN_TEST_IF(CFG_CLASSIC, test_corruption_outranks_a_field_level_violation);
    RUN_TEST_IF(CFG_CLASSIC, test_manifest_hash_dirty_padding_fails);
    RUN_TEST_IF(CFG_CLASSIC, test_manifest_hash_refuses_null_arguments);
    RUN_TEST_IF(CFG_CLASSIC, test_signature_check_refuses_a_null_body);

    /* Device-asserted secure-boot disable */
    RUN_TEST(test_device_disabled_defaults_to_false);
    RUN_TEST(test_determination_rows_unchanged_by_the_new_input);
    RUN_TEST(test_disable_outranks_the_active_reporter);
    RUN_TEST(test_disable_outranks_the_fail_safe_default);
    RUN_TEST(test_manifest_bit_outranks_a_device_disable);
    RUN_TEST(test_manifest_bit_short_circuits_the_device_reporters);
    RUN_TEST(test_disable_short_circuits_the_active_reporter);
    RUN_TEST(test_disable_answering_false_matches_no_reporter);
    RUN_TEST(test_null_callback_table_still_fail_safes);
    RUN_TEST_IF(CFG_CLASSIC, test_secure_boot_invariant_ignores_signing_fields);

    /* Encryption requires confirmed secure boot */
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_256,
                test_decrypt_receives_cipher_and_selector_as_named_fields);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_decrypt_input_holds_only_algorithms_the_build_enables);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_decrypt_descriptor_points_derivation_inputs_at_the_manifest);
    RUN_TEST(test_no_provisioned_secret_is_distinct_from_other_decrypt_failures);
    RUN_TEST(test_result_string_covers_the_no_provisioned_secret_code);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_no_provisioned_secret_reaches_the_caller);
    RUN_TEST_IF(CFG_CLASSIC, test_encrypted_payload_refused_when_secure_boot_off);
    RUN_TEST_IF(CFG_CLASSIC, test_encrypted_payload_refused_by_validate_manifest_alone);
    RUN_TEST_IF(CFG_CLASSIC, test_both_enforcement_points_report_the_same_reason);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_encrypted_payload_accepted_when_authenticated);
    RUN_TEST_IF(CFG_CLASSIC,
                test_cleartext_payload_unaffected_at_either_secure_boot_state);
    RUN_TEST_IF(CFG_PQC, test_encryption_gate_applies_to_pqc_variant);
    RUN_TEST_IF(CFG_CLASSIC,
                test_encryption_declared_with_zero_length_payload_still_refused);
    RUN_TEST_IF(CFG_CLASSIC, test_cleartext_with_stray_encryption_fields_not_refused);
    RUN_TEST_IF(CFG_CLASSIC, test_payload_at_standalone_refuses_with_zero_init_context);
    RUN_TEST_IF(CFG_CLASSIC,
                test_check_payload_standalone_refuses_with_zero_init_context);
    RUN_TEST_IF(CFG_CLASSIC, test_enabled_without_authenticated_is_refused);
    RUN_TEST_IF(CFG_CLASSIC, test_corrupted_confirmation_values_all_refuse);
    RUN_TEST_IF(CFG_CLASSIC, test_null_context_refuses_encrypted_payload);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_failed_signature_leaves_confirmation_unset);
    RUN_TEST_IF(CFG_CLASSIC,
                test_secure_boot_off_records_neither_enabled_nor_authenticated);
    RUN_TEST(test_context_init_leaves_nothing_established);
    RUN_TEST(test_result_string_covers_the_encryption_policy_code);
    RUN_TEST(test_result_string_covers_the_signature_class_code);

    /* Payload encryption info */
    RUN_TEST_IF(CFG_CLASSIC, test_encryption_info_reports_cleartext);
    RUN_TEST_IF(CFG_CLASSIC, test_encryption_info_reports_cipher_and_selector);
    RUN_TEST_IF(CFG_CLASSIC, test_encryption_info_reports_an_unknown_cipher_verbatim);
    RUN_TEST(test_encryption_info_rejects_bad_magic_and_null_args);
    RUN_TEST_IF(CFG_CLASSIC, test_encryption_info_needs_no_payload_resident);
    RUN_TEST_IF(CFG_CLASSIC, test_signature_secure_boot_zero_skipped);
    RUN_TEST_IF(CFG_CLASSIC, test_signature_refuses_an_undetermined_context);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT,
                test_signature_callback_unavailable_when_secure_boot_enabled);

    /* Canonical order */
    RUN_TEST(test_validate_short_circuits_on_first_fail);
    RUN_TEST_IF(CFG_CLASSIC, test_validate_happy_path_full_pipeline);

    /* Encrypted-payload stage */
    RUN_TEST_IF(CFG_CLASSIC, test_payload_no_payload_declared_is_noop);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_hash_mismatch_before_decrypt);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_payload_null_decrypt_callback_unavailable);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_payload_without_a_hash_callback_is_unavailable);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_decrypt_failure);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_chain_mismatch);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_happy_path);

    /* Payload TOC structural validation */
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_toc_zero_image_count);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_toc_length_exceeds_payload);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_toc_entry_offset_misaligned);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_toc_entry_zero_length);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_toc_entry_out_of_bounds);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_toc_entries_overlap);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_toc_entries_overlap_unsorted);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_toc_multi_entry_disjoint_passes);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_toc_major_at_supported_passes);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_payload_toc_major_above_supported_rejected);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_toc_entry_inside_toc_rejected);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_payload_encrypted_toc_length_within_one_block_passes);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_payload_encrypted_toc_length_equal_to_ciphertext_rejected);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_payload_encrypted_toc_length_more_than_one_block_short_rejected);

    /* Per-entry image hash */
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_toc_entry_hash_mismatch);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_payload_toc_entry_hash_mismatch_second_entry);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_payload_toc_entry_hash_padding_ignored);

    /* Cleartext payload stage */
    RUN_TEST_IF(CFG_CLASSIC, test_cleartext_payload_happy_path);
    RUN_TEST_IF(CFG_CLASSIC, test_payload_digest_fields_must_be_zero_past_the_digest);
    RUN_TEST_IF(CFG_CLASSIC, test_every_digest_site_holds_the_hash_row_to_its_type);
    RUN_TEST_IF(CFG_CLASSIC, test_a_hash_callback_unwired_mid_payload_fails_closed);
    RUN_TEST_IF(CFG_CLASSIC, test_a_payload_digest_the_callback_did_not_write_never_matches);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_an_encrypted_payload_digest_the_callback_did_not_write_never_matches);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_encrypted_payload_refuses_unsupported_algorithms_before_hashing);
    RUN_TEST(test_every_payload_algorithm_resolves_against_the_format_and_the_build);
    RUN_TEST(test_a_cipher_the_build_leaves_off_is_refused_before_hashing);
    RUN_TEST_IF(CFG_CLASSIC, test_cleartext_payload_judges_only_its_hash_type);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_encrypted_plaintext_reported_after_success);
    RUN_TEST_IF(CFG_CLASSIC, test_cleartext_plaintext_reported_after_success);
    RUN_TEST_IF(CFG_CLASSIC, test_plaintext_reported_from_every_entry_point);
    RUN_TEST(test_no_report_when_the_toc_is_malformed);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_no_report_when_the_hash_chain_mismatches);
    RUN_TEST(test_no_report_when_an_entry_hash_mismatches);
    RUN_TEST_IF(CFG_CLASSIC, test_declining_the_report_changes_no_verdict);
    RUN_TEST_IF(CFG_CLASSIC, test_cleartext_payload_missing_bytes_truncated);
    RUN_TEST_IF(CFG_CLASSIC, test_cleartext_payload_requires_a_hash_callback);
    RUN_TEST_IF(CFG_CLASSIC, test_cleartext_payload_hash_mismatch);
    RUN_TEST_IF(CFG_CLASSIC, test_cleartext_payload_chain_mismatch);
    RUN_TEST_IF(CFG_CLASSIC, test_cleartext_payload_entry_hash_mismatch);
    RUN_TEST_IF(CFG_CLASSIC, test_cleartext_payload_hashed_length_must_equal_toc_span);
    RUN_TEST_IF(CFG_CLASSIC, test_cleartext_payload_length_disagreement);
    RUN_TEST_IF(CFG_CLASSIC, test_cleartext_payload_structural_violation);

    /* Post-validation TOC access */
    RUN_TEST(test_check_payload_rejects_short_buffer_without_reading_past_it);
    RUN_TEST_IF(CFG_CLASSIC, test_payload_region_locates_cleartext_payload);
    RUN_TEST_IF(CFG_CLASSIC, test_payload_region_flags_encrypted_and_sizes_by_ciphertext);
    RUN_TEST(test_payload_region_rejects_short_buffer_without_reading_past_it);
    RUN_TEST(test_payload_region_rejects_null_args);
    RUN_TEST(test_toc_info_reads_header);
    RUN_TEST(test_toc_info_rejects_bad_ptoc_magic);
    RUN_TEST(test_toc_info_rejects_bad_span);
    RUN_TEST(test_toc_image_at_decodes_every_entry_field);
    RUN_TEST(test_toc_image_at_decodes_spec_literal_layout);
    RUN_TEST(test_toc_image_at_hash_and_description_point_into_buffer);
    RUN_TEST(test_toc_image_at_indexes_in_stored_order_not_offset_order);
    RUN_TEST(test_toc_image_at_rejects_index_beyond_count);
    RUN_TEST(test_toc_image_at_rejects_structurally_invalid_entry);
    RUN_TEST(test_toc_image_at_never_returns_out_of_range_bytes);

    /* In-place payload decryption */
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128, test_decrypt_in_place_validates);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_decrypt_in_place_leaves_manifest_body_untouched);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_toc_accessors_work_on_in_place_plaintext);

    /* image_count cap */
    RUN_TEST_IF(CAP_TOC_TESTED, test_toc_rejects_image_count_above_the_cap);
    RUN_TEST_IF(CAP_TOC_TESTED, test_toc_accepts_image_count_exactly_at_the_cap);
    RUN_TEST_IF(CAP_TOC_TESTED, test_cap_rejection_is_distinct_from_malformed_toc);
    RUN_TEST(test_result_string_covers_the_cap_code);

    /* Resolving payload_offset in storage */
    RUN_TEST_IF(CFG_CLASSIC, test_locate_payload_accepts_the_ordinary_case);
    RUN_TEST_IF(CFG_CLASSIC, test_locate_payload_accepts_a_gap_after_the_manifest);
    RUN_TEST_IF(CFG_CLASSIC, test_locate_payload_accepts_payload_before_the_manifest);
    RUN_TEST_IF(CFG_CLASSIC, test_locate_payload_rejects_underflow_below_the_region);
    RUN_TEST_IF(CFG_CLASSIC, test_locate_payload_rejects_running_past_the_region);
    RUN_TEST_IF(CFG_CLASSIC,
                test_locate_payload_rejects_the_exact_region_boundary_overrun);
    RUN_TEST_IF(CFG_CLASSIC, test_locate_payload_rejects_collision_with_the_manifest);
    RUN_TEST_IF(CFG_CLASSIC,
                test_locate_payload_rejects_payload_before_manifest_that_overruns_it);
    RUN_TEST_IF(CFG_CLASSIC, test_locate_payload_rejects_collision_with_appended_entries);
    RUN_TEST_IF(CFG_CLASSIC, test_manifest_region_len_counts_appended_entries);
    RUN_TEST(test_manifest_region_len_reports_why_it_failed);
    RUN_TEST_IF(CFG_CLASSIC, test_locate_payload_rejects_bad_arguments);
    RUN_TEST_IF(CFG_CLASSIC, test_locate_payload_no_payload_declared_is_ok);
    RUN_TEST_IF(CFG_CLASSIC, test_locate_payload_spans_the_ciphertext_when_encrypted);
    RUN_TEST_IF(CFG_CLASSIC, test_check_payload_at_accepts_a_noncontiguous_payload);
    RUN_TEST_IF(CFG_CLASSIC, test_check_payload_at_rejects_bad_arguments);
    RUN_TEST_IF(CFG_CLASSIC, test_check_payload_refuses_to_guess_when_offset_disagrees);
    RUN_TEST_IF(CFG_CLASSIC, test_check_payload_ignores_offset_when_no_payload_declared);
    RUN_TEST(test_result_string_covers_the_location_code);

    /* Secure-boot device-state: ROOT-key revocation */
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT, test_root_key_revoked_by_manifest);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT, test_root_key_revoked_by_device_state);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT, test_root_key_not_revoked_passes);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT, test_root_key_reserved_bits_ignored);
    RUN_TEST_IF(CFG_CLASSIC, test_root_key_revocation_secure_boot_disabled_inert);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT,
                test_root_key_revocation_engaged_via_device_callback);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT,
                test_root_key_revocation_secure_by_default_when_unset);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT, test_root_key_revocation_callback_unavailable);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_an_unauthorized_key_is_refused_before_verification);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_authorization_precedes_revocation);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_a_missing_authorization_callback_fails_closed);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT,
                test_signature_refuses_a_context_without_authorization);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC && CFG_RSA,
                test_authorization_refuses_a_description_the_build_does_not_accept);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC && CFG_RSA,
                test_signature_refuses_a_description_the_build_does_not_accept);
    RUN_TEST_IF(CFG_CLASSIC, test_authorization_is_a_noop_when_secure_boot_is_off);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_revoked_key_skips_signature_in_pipeline);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_rollback_violation_rejected_before_signature_verification);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_early_rollback_pass_does_not_rescue_a_bad_signature);
#if OCA_RECHECK_SECURITY_VERSION
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_accepted_manifest_evaluates_anti_rollback_twice);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_late_anti_rollback_verdict_is_acted_on);
#else
    RUN_TEST(test_anti_rollback_evaluated_once_when_recheck_disabled);
#endif

    /* Anti-rollback security version */
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT, test_security_version_rollback_rejected);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT, test_security_version_superset_accepted);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT, test_security_version_equal_accepted);
    RUN_TEST_IF(CFG_CLASSIC, test_security_version_secure_boot_disabled_inert);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT, test_security_version_callback_unavailable);

    /* Device-state commit */
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_commit_ors_in_revoke_and_secver);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_commit_disable_secver_only);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_commit_ors_in_the_signature_posture_registers);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_commit_disable_cohort_enforce_only);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_commit_disable_class_revoke_only);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_manifest_security_control_is_read_as_a_u16);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_commit_without_posture_callbacks_is_unavailable);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_commit_without_any_one_callback_is_unavailable);
    RUN_TEST(test_intact_group_codes_are_accepted);
    RUN_TEST(test_a_fragment_of_a_group_code_is_rejected);
    RUN_TEST(test_a_group_disabled_by_its_class_bits_alone_is_rejected);
    RUN_TEST_IF(CFG_CLASSIC, test_a_bad_group_code_is_caught_before_any_device_read);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_commit_refuses_a_fragmented_group_code);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_commit_refuses_a_group_disabled_by_its_class_bits_alone);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA && CFG_ECDSA_P256 && CFG_DER_ECDSA,
                test_consistent_crypto_field_sizes_are_accepted);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA && CFG_ECDSA_P256 && CFG_DER_ECDSA,
                test_inconsistent_crypto_field_sizes_are_rejected);
    RUN_TEST_IF(CFG_CLASSIC && CFG_ECDSA_P384 && CFG_DER_ECDSA,
                test_ecdsa_p384_crypto_field_sizes_are_accepted);
    RUN_TEST_IF(CFG_CLASSIC && CFG_ECDSA_P384 && CFG_DER_ECDSA,
                test_ecdsa_p384_inconsistent_crypto_field_sizes_are_rejected);
    RUN_TEST_IF(CFG_CLASSIC, test_crypto_field_sizes_ignored_on_a_non_secure_manifest);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_crypto_field_sizes_engage_when_the_device_enforces_secure_boot);
    RUN_TEST_IF(CFG_CLASSIC, test_crypto_field_sizes_refuse_an_undetermined_context);
    RUN_TEST_IF(CFG_CLASSIC, test_secure_boot_with_no_signature_class_is_rejected);
    RUN_TEST_IF(CFG_CLASSIC, test_device_enabled_secure_boot_with_no_class_is_rejected);
    RUN_TEST_IF(CFG_CLASSIC, test_class_rejection_leaves_the_context_unsettled);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC,
                test_determination_records_the_enforced_signature_classes);
    RUN_TEST_IF(CFG_CLASSIC, test_determination_refuses_a_pqc_class_on_a_classic_variant);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC,
                test_determination_records_the_manifest_variant_pair);
    RUN_TEST_IF(CFG_CLASSIC,
                test_gated_checks_refuse_a_moved_or_incoherent_variant_record);
    RUN_TEST_IF(CFG_CLASSIC, test_pqc_class_bit_on_a_classic_manifest_is_rejected);
    RUN_TEST_IF(CFG_PQC, test_pqc_class_bit_is_permitted_on_a_pqc_manifest);
    RUN_TEST_IF(CFG_PQC && CFG_ML_DSA_87,
                test_pqc_only_manifest_passes_size_check_with_zeroed_classical_fields);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_ml_dsa_87_description_passes_the_size_check);
    RUN_TEST_IF(CFG_PQC && CFG_RSA, test_pqc_description_accepts_only_ml_dsa_87);
    RUN_TEST_IF(CFG_PQC && CFG_ML_DSA_87, test_pqc_description_requires_raw_encodings);
    RUN_TEST_IF(CFG_PQC && CFG_ML_DSA_87,
                test_pqc_size_fields_must_be_the_exact_ml_dsa_87_sizes);
    RUN_TEST_IF(CFG_PQC && CFG_RSA,
                test_pqc_description_is_ignored_when_the_pqc_class_is_off);
#if CFG_SECURE_BOOT
    RUN_TEST(test_every_signature_type_resolves_against_the_format_and_the_build);
    RUN_TEST(test_signature_rows_carry_the_format_encoded_lengths);
    RUN_TEST(test_a_signature_rows_digest_is_sized_by_its_hash);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_the_classical_description_check_returns_the_blobs_it_validated);
    RUN_TEST_IF(CFG_PQC && CFG_ML_DSA_87,
                test_the_pqc_description_check_returns_the_blobs_it_validated);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_a_refused_description_returns_empty_blobs);
#else
    NOT_RUN(CFG_SECURE_BOOT, test_every_signature_type_resolves_against_the_format_and_the_build);
    NOT_RUN(CFG_SECURE_BOOT, test_signature_rows_carry_the_format_encoded_lengths);
    NOT_RUN(CFG_SECURE_BOOT, test_a_signature_rows_digest_is_sized_by_its_hash);
    NOT_RUN(CFG_SECURE_BOOT,
            test_the_classical_description_check_returns_the_blobs_it_validated);
    NOT_RUN(CFG_SECURE_BOOT, test_the_pqc_description_check_returns_the_blobs_it_validated);
    NOT_RUN(CFG_SECURE_BOOT, test_a_refused_description_returns_empty_blobs);
#endif
    RUN_TEST(test_a_signature_algorithm_the_build_leaves_off_is_refused);
    RUN_TEST(test_a_build_without_secure_boot_refuses_every_check_it_left_out);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT,
                test_classic_description_accepts_only_supported_primitives);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA && CFG_ECDSA_P256 && CFG_DER_RSA && CFG_DER_ECDSA,
                test_classic_description_accepts_only_defined_encodings);
    RUN_TEST(test_a_der_encoding_the_build_leaves_off_is_refused);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_classic_padding_past_a_declared_size_must_be_zero);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_hybrid_padding_past_a_declared_size_must_be_zero);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_padding_is_not_judged_for_a_class_or_boot_that_does_not_use_it);
    RUN_TEST_IF(CFG_PQC, test_secure_boot_off_ignores_each_dirty_pqc_signing_field);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC,
                test_non_secure_manifest_with_populated_signing_fields_validates);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_device_enforced_bit_clear_manifest_validates_end_to_end);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT,
                test_device_enforced_bit_clear_manifest_with_a_bad_description_is_refused);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_hybrid_authorization_consults_each_classes_anchor);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_single_class_authorization_leaves_the_other_flag_unset);
    RUN_TEST_IF(CFG_PQC && CFG_ML_DSA_87, test_a_refused_pqc_key_fails_authorization);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT,
                test_key_checks_backstop_a_context_with_no_enforced_class);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT,
                test_key_checks_refuse_a_record_disagreeing_with_the_class_bits);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87 && CFG_DER_RSA,
                test_authorization_presents_the_key_the_verifier_receives);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_hybrid_signature_verifies_both_classes);
    RUN_TEST(test_the_hash_list_is_the_librarys_hash_table);
#if CFG_SECURE_BOOT
    RUN_TEST(test_the_signer_list_is_the_librarys_classical_signature_table);
#else
    NOT_RUN(CFG_SECURE_BOOT, test_the_signer_list_is_the_librarys_classical_signature_table);
#endif
    RUN_TEST_IF(CFG_CLASSIC && CFG_SIGNER_WITH_ITS_HASH,
                test_the_verifier_is_handed_the_digest_its_signature_is_over);
    RUN_TEST_IF(CFG_PQC && CFG_ML_DSA_87, test_a_pqc_verifier_is_handed_no_digest);
    RUN_TEST_IF(CFG_PQC && CFG_ML_DSA_87 && CFG_SIGNER_WITH_ITS_HASH,
                test_a_hybrid_manifest_hands_the_digest_to_its_classical_verifier_alone);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SIGNER_WITH_ITS_HASH,
                test_no_digest_is_handed_over_that_the_hash_check_did_not_record);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SIGNER_WITH_ITS_HASH,
                test_a_digest_is_not_handed_over_for_another_body);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SIGNER_WITH_ITS_HASH, test_a_digest_is_handed_over_once);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SIGNER_WITH_ITS_HASH,
                test_a_zero_filled_context_hands_over_no_digest);
    RUN_TEST_IF(CFG_CLASSIC, test_a_partly_written_digest_does_not_match);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SIGNER_WITH_ITS_HASH,
                test_a_verifier_that_needs_a_digest_is_reported_only_when_handed_none);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SIGNER_WITH_ITS_HASH,
                test_the_manifest_digest_buffer_is_as_wide_as_a_hash_field);
    RUN_TEST_IF(CFG_CLASSIC,
                test_a_recorded_digest_is_cleared_before_the_context_is_used_again);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SIGNER_WITH_ITS_HASH,
                test_the_digest_handed_over_is_the_computed_one_not_the_manifest_hash_field);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SIGNER_WITH_ITS_HASH,
                test_a_hash_callback_that_writes_nothing_leaves_the_buffer_marked_unwritten);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SIGNER_WITH_ITS_HASH,
                test_an_all_zero_digest_is_never_handed_over);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SIGNER_WITH_ITS_HASH,
                test_the_manifest_stage_hashes_the_signed_region_once);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_hybrid_signature_fails_when_either_class_fails);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT, test_pqc_signature_requires_the_pqc_authorization);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT,
                test_pqc_enforcement_on_a_classic_variant_fails_closed);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_hybrid_manifest_validates_end_to_end);
    RUN_TEST(test_every_root_key_bitmap_has_the_shared_width);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT, test_pqc_root_key_revoked_by_manifest);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT, test_pqc_root_key_revoked_by_device_pqc_state);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT, test_pqc_key_is_not_revoked_by_classic_state);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT, test_pqc_root_key_reserved_bits_ignored);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT, test_hybrid_revocation_checks_each_family);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT, test_classic_only_ocap_manifest_ignores_pqc_revocation);
    RUN_TEST_IF(CFG_PQC && CFG_ML_DSA_87,
                test_revoked_pqc_key_skips_signature_in_pipeline);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_commit_ors_in_each_familys_revocation_for_a_hybrid_manifest);
    RUN_TEST_IF(CFG_PQC && CFG_ML_DSA_87,
                test_commit_pqc_only_manifest_writes_both_families);
    RUN_TEST_IF(CFG_PQC && CFG_RSA,
                test_commit_classic_only_ocap_manifest_writes_both_families);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_commit_classic_manifest_writes_only_the_classic_family);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_commit_revoke_disable_suppresses_both_families);
    RUN_TEST_IF(CFG_PQC && CFG_ML_DSA_87,
                test_commit_pqc_revocation_write_failure_surfaced);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT, test_commit_refuses_a_class_record_it_cannot_trust);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_commit_disable_revoke_only);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_commit_write_failure_surfaced);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_a_writer_unwired_by_its_reader_fails_closed);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT,
                test_a_posture_reader_unwired_by_the_first_fails_closed);
    RUN_TEST_IF(CFG_CLASSIC, test_commit_secure_boot_disabled_noop);
    RUN_TEST_IF(CFG_CLASSIC, test_device_disable_reaches_every_gated_check);
    RUN_TEST_IF(CFG_CLASSIC, test_encryption_with_bit_clear_refused_on_a_disabled_device);
    RUN_TEST_IF(CFG_CLASSIC, test_device_disable_commits_no_security_state);
    RUN_TEST_IF(CFG_CLASSIC, test_recorded_disable_is_independent_of_enabled);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_a_manifest_that_outranks_the_device_records_no_disable);
    RUN_TEST_IF(CFG_CLASSIC,
                test_a_corrupted_determination_flag_refuses_at_every_consumer);
    RUN_TEST_IF(CFG_CLASSIC, test_deciding_and_recording_are_one_consultation);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA && (CFG_AES_128 || CFG_AES_256),
                test_a_reporter_that_changes_its_answer_is_caught_at_each_consumer);
    RUN_TEST_IF(CFG_CLASSIC,
                test_a_flip_to_secure_is_caught_as_readily_as_a_flip_to_insecure);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_a_stable_reporter_confirms_clean_through_every_consumer);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_the_determination_costs_one_consultation_per_consumer);
    RUN_TEST_IF(CFG_CLASSIC, test_the_determination_runs_after_the_manifest_hash);
    RUN_TEST_IF(CFG_CLASSIC, test_every_gated_check_refuses_an_undetermined_context);
    RUN_TEST(test_the_determination_answers_only_in_hardened_words);
    RUN_TEST(test_an_unrecognized_reporter_answer_leaves_secure_boot_on);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_a_return_one_reporter_still_gets_signature_verification);
    RUN_TEST_IF(CFG_CLASSIC,
                test_a_corrupted_engaged_word_runs_the_check_rather_than_skipping_it);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_a_record_disagreeing_in_the_safe_direction_is_still_refused);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_validate_is_read_only_then_commit);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT,
                test_commit_refuses_a_context_no_signature_check_authenticated);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_commit_refuses_the_context_of_a_failed_validation);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_commit_refuses_a_corrupted_authentication_word);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_an_enforced_classic_class_that_selects_no_key_is_unauthorized);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_an_enforced_pqc_class_that_selects_no_key_is_unauthorized);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_select_bits_only_in_the_reserved_bytes_select_no_key);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT,
                test_a_revocation_read_that_writes_nothing_revokes_every_key);
    RUN_TEST_IF(CFG_CLASSIC && CFG_SECURE_BOOT,
                test_a_security_version_read_that_writes_nothing_is_a_rollback);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_a_commit_over_an_unwritten_read_writes_only_the_manifest_bits);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC && CFG_SECURE_BOOT,
                test_an_unreadable_revocation_state_fails_the_check_for_each_family);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_commit_writes_nothing_when_the_classic_revocation_read_fails);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_commit_stops_at_an_unreadable_pqc_revocation_state);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_every_blob_carries_its_declared_size);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC && CFG_SECURE_BOOT,
                test_a_device_with_no_posture_accepts_every_signature_choice);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC && CFG_SECURE_BOOT,
                test_a_disabled_algorithm_refuses_the_classes_that_use_it);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC && CFG_SECURE_BOOT,
                test_every_defined_signature_type_maps_to_its_revocation_bit);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC && CFG_SECURE_BOOT,
                test_an_undefined_signature_type_is_refused_by_the_posture_check);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT, test_only_an_intact_group_code_disables_its_group);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC && CFG_SECURE_BOOT,
                test_the_root_cohort_demands_its_signature_classes);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT, test_a_disabled_group_withdraws_its_cohort_demand);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT, test_cohort_bits_outside_the_root_demand_are_ignored);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT,
                test_the_posture_word_is_set_exactly_when_the_posture_check_passes);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT,
                test_a_class_record_that_holds_no_pattern_is_never_vouched_for);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT, test_posture_readers_fail_closed);
    RUN_TEST_IF(CFG_PQC, test_the_posture_is_inert_when_secure_boot_is_off);
    RUN_TEST(test_the_posture_check_needs_a_settled_context);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT,
                test_a_refused_posture_check_withdraws_an_earlier_vouching);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT,
                test_a_posture_check_refused_at_the_confirm_withdraws_an_earlier_vouching);
    RUN_TEST_IF(CFG_PQC && CFG_ML_DSA_87,
                test_the_signature_check_needs_the_posture_vouching);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_validation_applies_the_posture_before_any_key_is_used);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_disabled_group_skips_its_declared_signature);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_the_remaining_signature_decides_a_manifest_with_a_skipped_one);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC && CFG_SECURE_BOOT,
                test_a_manifest_left_with_no_signature_to_verify_is_refused);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT,
                test_a_class_disabled_by_its_own_bit_is_not_reported_as_nothing_left);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_validation_refuses_a_manifest_with_nothing_left_before_any_key_is_used);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT, test_only_an_intact_group_code_skips_a_signature);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_fragment_of_a_group_code_skips_nothing);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT,
                test_a_skipped_signatures_type_must_still_be_defined);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT,
                test_a_device_that_demands_both_groups_accepts_a_hybrid_after_one_is_disabled);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_the_key_of_a_skipped_signature_is_still_checked);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_the_signature_check_needs_the_key_of_a_skipped_class_authorized);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_skip_the_device_no_longer_agrees_with_is_refused);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_corrupted_skip_record_never_skips_a_signature);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_skip_record_set_during_the_check_does_not_skip_a_signature);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_skip_record_changed_during_the_check_is_refused);
#if CFG_SECURE_BOOT
    RUN_TEST(test_skip_evidence_agrees_in_its_two_sound_states_only);
#else
    NOT_RUN(CFG_SECURE_BOOT, test_skip_evidence_agrees_in_its_two_sound_states_only);
#endif
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_acting_on_a_skip_reads_the_class_revocation_again);
    RUN_TEST_IF(CFG_PQC && CFG_SECURE_BOOT,
                test_a_refused_posture_check_withdraws_an_earlier_skip_record);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_manifest_that_retires_a_group_boots_again_once_its_code_is_stored);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_skipped_signature_leaves_the_encryption_gate_to_the_remaining_one);
    RUN_TEST_IF(CFG_CLASSIC, test_payload_algorithms_are_judged_from_the_manifest_alone);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_validation_refuses_payload_algorithms_before_the_signature);
    RUN_TEST_IF(CFG_CLASSIC,
                test_the_encryption_precondition_is_reported_before_the_payload_algorithms);

    /* Words worked out from a check's result */
    RUN_TEST(test_the_verdict_patterns_are_far_from_every_other_pattern);
    RUN_TEST(test_a_secure_bool_becomes_a_mask_and_a_damaged_one_is_found);
    RUN_TEST(test_a_check_that_ends_on_its_record_passes_only_an_empty_one);
    RUN_TEST(test_only_ok_gives_a_verified_verdict_or_a_true_vouching);
    RUN_TEST(test_the_expected_verdict_follows_the_due_word);

    /* What a refused check leaves in the context */
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_signature_that_fails_is_never_recorded_as_authenticated);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_key_the_anchor_refuses_is_never_recorded_as_authorized);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_posture_the_device_refuses_is_never_recorded_as_met);

    /* A stage passes only a manifest whose authentication is complete */
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_manifest_that_is_not_authenticated_never_passes_the_manifest_stage);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_a_payload_is_never_reported_for_a_manifest_that_is_not_authenticated);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_each_manifest_check_refuses_the_bundle_made_for_it);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_a_manifest_one_check_refuses_never_passes_the_manifest_stage);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_a_bundle_whose_manifest_stage_refused_has_no_true_verdict);
    RUN_TEST(test_the_success_codes_are_far_from_every_other_pattern);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA, test_a_zero_result_from_a_callback_is_never_a_pass);
    RUN_TEST_IF(CFG_CLASSIC, test_a_zero_result_from_a_hardware_reader_is_never_a_pass);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_the_payload_stage_refuses_a_manifest_that_is_not_authenticated);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_the_payload_stage_refuses_an_unauthenticated_manifest_with_no_payload);
    RUN_TEST_IF(CFG_CLASSIC, test_the_payload_stage_refuses_a_context_no_determination_settled);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_commit_requires_every_word_that_vouches_for_the_manifest);
    RUN_TEST_IF(CFG_CLASSIC && CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_manifest_every_check_passed_has_a_complete_authentication);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_complete_authentication_needs_every_word_that_vouches);
    RUN_TEST_IF(CFG_PQC && CFG_RSA && CFG_ML_DSA_87,
                test_a_complete_authentication_needs_no_key_word_of_an_undeclared_class);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_a_complete_authentication_needs_nothing_without_secure_boot);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_a_complete_authentication_is_read_only_from_a_confirmed_context);
    RUN_TEST_IF(CFG_CLASSIC, test_a_payload_that_passes_is_recorded_as_verified);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_an_encrypted_payload_that_passes_is_recorded_as_verified);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_an_encrypted_payload_a_check_refuses_is_never_decrypted);
    RUN_TEST_IF(CFG_CLASSIC && CFG_AES_128,
                test_an_encrypted_payload_without_secure_boot_is_never_decrypted);
    RUN_TEST_IF(CFG_CLASSIC, test_a_manifest_with_no_payload_is_recorded_as_verified);
    RUN_TEST_IF(CFG_CLASSIC, test_a_manifest_with_no_payload_reports_an_empty_plaintext);
    RUN_TEST_IF(CFG_CLASSIC, test_a_refused_payload_stage_leaves_an_earlier_report_as_it_was);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_an_empty_plaintext_is_reported_only_for_an_authenticated_manifest);
    RUN_TEST_IF(CFG_CLASSIC,
                test_a_payload_that_fails_a_check_is_never_recorded_as_verified);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_a_payload_is_never_recorded_as_verified_for_an_unauthenticated_manifest);
    RUN_TEST_IF(CFG_CLASSIC,
                test_a_declared_payload_is_never_recorded_as_verified_unchecked);
    RUN_TEST_IF(CFG_CLASSIC,
                test_a_manifest_whose_payload_fields_change_under_the_stage_is_refused);
    RUN_TEST_IF(CFG_CLASSIC, test_the_payload_stage_clears_its_word_on_entry);
    RUN_TEST_IF(CFG_CLASSIC && CFG_RSA,
                test_the_whole_bundle_validation_leaves_its_verdict_in_the_context);
    RUN_TEST(test_the_verdict_without_secure_boot_needs_the_determination_and_the_payload_word);
#if CFG_SECURE_BOOT
    RUN_TEST(test_the_verdict_under_secure_boot_needs_every_word);
#else
    RUN_TEST(test_the_verdict_is_never_true_under_secure_boot_in_a_build_without_it);
#endif
    RUN_TEST(test_only_a_zero_word_gives_ok);
#if CFG_SECURE_BOOT
    RUN_TEST(test_only_an_exact_not_enforced_excuses_a_key_word);
#else
    NOT_RUN(CFG_SECURE_BOOT, test_only_an_exact_not_enforced_excuses_a_key_word);
#endif

    int reverse = (argc > 1 && strcmp(argv[1], "--reverse") == 0);
    unit_run_all(reverse);
    return unit_report();
}
