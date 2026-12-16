# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
"""What the library does when one of its refusals does not return.

A check that refuses returns at once, and the word that vouches for the check
is written further down. A fault that skips that one branch lets the check run
on to the write. The library works each vouching word out from the check's
result, so the word still comes out wrong.

A stage is built the same way: it returns at the first check that refuses. A
fault that skips that branch lets the stage run on. The library ends each
stage by requiring every vouching word, so the stage still refuses. The check
that requires them, and the commit, each refuse twice, so neither rests on one
return of its own.

The manifest stage does the same for the checks that leave no word of their
own: the framing, the manifest hash, the hardware identity, the lifecycle, the
version range, key revocation and anti-rollback. It records each result before
it tests it, and works its own result and the word it leaves out from that
record. The verdict requires that word.

The payload stage records each result it tests, and works its own result and
the word it writes out from that record. A payload check whose refusal does
not return still leaves the stage refusing, and the word clear. So does a
stage that takes a manifest with a payload for one with none.

An encrypted payload is decrypted only after its checks. The stage tests its
record again just before it calls the decryption callback, so a check whose
refusal does not return still keeps the payload from the callback.

A check the library decides for itself decides on a branch as well: a digest
matches or it does not, an algorithm class is disabled or it is not. A fault
at that branch leaves a result that says the check passed, and a word worked
out from that result is wrong with it. The posture check and the payload
stage therefore work those decisions out a second time, from the values
themselves and with no branch, and record that too.

A stage that ends on its record refuses twice: on a branch, and then with a
result worked out from the record with no branch. The branch covers an
instruction lost from the arithmetic, and the arithmetic covers a skipped
branch. Two cases here take out one of the two along with a refusal's return.

The two success codes, OCA_OK and OCA_HW_OK, are patterns and not zero, so a
result that a fault zeroes is a refusal. That holds only while no code assumes
a value for either: a result tested for truth, or OR-ed into a word as it is,
works for one value and not for another. The last tests here give each code a
second value in a copy of the library and require every unit test to pass.

Each test here takes the return out of one refusal in a copy of the library,
or takes one branch whatever the manifest and the device say. It builds the C
unit tests against the copy, and requires the unit test that holds the outcome
to pass all the same. This models the fault in the source. It says nothing
about what a compiler makes of the source.
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass

import pytest

from oca_fixtures.generator import LIB_DIR, VALIDATOR_DIR, require_tools, run_make
from oca_fixtures.toolchain import C_COMPILER


# A refusal that hands back the result it tested, the posture check's refusal
# of a manifest with no signature left to verify, a refusal a stage writes on
# one line, and the refusal of an authentication that is not complete.
RETURNS_ITS_RESULT = (r"if \((?P<result>\w+) != OCA_OK\) \{\s*"
                      r"(?P<returned>return (?P=result);)\s*\}")
RETURNS_NOTHING_LEFT = (r"if \(left_to_verify != OCA_SECURE_TRUE\) \{\s*"
                        r"(?P<returned>return OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE;)\s*\}")
RETURNS_NO_CLASS = (r"if \(bit < 0\) \{\s*"
                    r"(?P<returned>return OCA_FAIL_ALGORITHM_RESERVED;)\s*\}")
RETURNS_ON_ONE_LINE = r"\s*if \((?P<result>\w+) != OCA_OK\) (?P<returned>return (?P=result);)"
RETURNS_INCOMPLETE = (r"\s*if \(\w+ != 0u\) \{\s*"
                      r"(?P<returned>return OCA_FAIL_AUTHENTICATION_INCOMPLETE;)\s*\}")
# The last payload check returns the chain's refusal, and an entry's if the
# chain passed.
RETURNS_CHAIN_OR_ENTRY = r"(?P<returned>return r != OCA_OK \? r : entry_verdict;)"

SIGNATURE_HELD_BY = "test_a_signature_that_fails_is_never_recorded_as_authenticated"
AUTHORIZATION_HELD_BY = "test_a_key_the_anchor_refuses_is_never_recorded_as_authorized"
POSTURE_HELD_BY = "test_a_posture_the_device_refuses_is_never_recorded_as_met"
MANIFEST_STAGE_HELD_BY = (
    "test_a_manifest_that_is_not_authenticated_never_passes_the_manifest_stage")
MANIFEST_CHECKS_HELD_BY = (
    "test_a_manifest_one_check_refuses_never_passes_the_manifest_stage")
MANIFEST_VERDICT_HELD_BY = (
    "test_a_bundle_whose_manifest_stage_refused_has_no_true_verdict")
PAYLOAD_STAGE_HELD_BY = (
    "test_a_payload_is_never_reported_for_a_manifest_that_is_not_authenticated")
COMPLETE_HELD_BY = "test_a_complete_authentication_needs_every_word_that_vouches"
COMMIT_HELD_BY = "test_commit_requires_every_word_that_vouches_for_the_manifest"
PAYLOAD_CHECKS_HELD_BY = "test_a_payload_that_fails_a_check_is_never_recorded_as_verified"
PAYLOAD_AUTHENTICATION_HELD_BY = (
    "test_a_payload_is_never_recorded_as_verified_for_an_unauthenticated_manifest")
PAYLOAD_ENCRYPTION_HELD_BY = "test_an_encrypted_payload_that_passes_is_recorded_as_verified"
PAYLOAD_DECLARED_HELD_BY = "test_a_declared_payload_is_never_recorded_as_verified_unchecked"
NEVER_DECRYPTED_HELD_BY = "test_an_encrypted_payload_a_check_refuses_is_never_decrypted"
WITHOUT_SECURE_BOOT_HELD_BY = (
    "test_an_encrypted_payload_without_secure_boot_is_never_decrypted")


@dataclass(frozen=True)
class Protection:
    """What keeps a skipped return from mattering.

    `present` is its text in `source`, wherever it occurs, and `absent` is
    what a library without it has there.
    """
    source: str
    present: str
    absent: str


# Each word is worked out from a result, where a library without the
# protection stores the pattern. The result is still read there, so that
# library compiles without an unused variable.
VERDICT_FROM_RESULT = Protection(
    "crypto_dispatch.c", "oca_verdict_from_result(verification)",
    "((void)verification, OCA_VERDICT_VERIFIED)")
AUTHORIZATION_FROM_RESULT = Protection(
    "authorization.c", "oca_vouching_from_results(oca_refusal_bits(authorization))",
    "((void)authorization, OCA_SECURE_TRUE)")
POSTURE_FROM_RESULTS = Protection(
    "signature_posture.c", "oca_vouching_from_results(refusals)",
    "((void)refusals, OCA_SECURE_TRUE)")

# Each stage requires a complete authentication, where a library without the
# protection passes whatever reached that line.
MANIFEST_STAGE_GATE = Protection(
    "oca_validator.c", "r = oca_check_authentication_complete(body, cb, vctx);",
    "r = OCA_OK;")

# The manifest stage works the word it leaves, and its result, out from its
# record of the checks. A library without the protection stores the pattern
# and passes whatever reached the stage's last line.
MANIFEST_WORD_FROM_RECORD = Protection(
    "oca_validator.c", "vctx->manifest_verified = oca_vouching_from_results(refusals);",
    "vctx->manifest_verified = OCA_SECURE_TRUE;")
MANIFEST_RESULT_FROM_RECORD = Protection(
    "oca_validator.c",
    "return oca_result_from_record(&refusals, OCA_FAIL_MANIFEST_NOT_VERIFIED);",
    "return ((void)refusals, OCA_OK);")
MANIFEST_RECORD = (MANIFEST_WORD_FROM_RECORD, MANIFEST_RESULT_FROM_RECORD)

# The stage checks anti-rollback a second time after the signature, where a
# library without the protection checks it once.
SECOND_ANTI_ROLLBACK_CHECK = Protection(
    "oca_validator.c", "#if OCA_RECHECK_SECURITY_VERSION", "#if 0")

# The stage refuses a body that is too short twice: against the least length
# of any variant, and then against the length of its own variant. For an
# OCA-Classic body the two refuse the same lengths, so a library without one
# of them still has the other.
LEAST_BODY_LENGTH_CHECK = Protection(
    "oca_validator.c", "r = oca_check_length(body_length);", "r = OCA_OK;")
VARIANT_BODY_LENGTH_CHECK = Protection(
    "oca_validator.c",
    "r = (body_length < variant->body_size) ? OCA_FAIL_TRUNCATED : OCA_OK;", "r = OCA_OK;")

# The verdict requires the manifest stage's word, where a library without the
# protection takes the authentication words and the payload stage's alone.
VERDICT_REQUIRES_THE_MANIFEST_WORD = Protection(
    "secure_boot.c", "    missing |= record->manifest_verified ^ OCA_SECURE_TRUE;\n", "")

# The whole-bundle validation stops at a manifest stage that refused, where a
# library without the protection goes on to the payload stage.
WHOLE_BUNDLE_STOPS_AT_THE_MANIFEST_STAGE = Protection(
    "oca_validator.c",
    "    oca_result_t r = oca_validate_manifest(body, body_length, cb, vctx);\n"
    "    if (r != OCA_OK) return r;\n",
    "    (void)oca_validate_manifest(body, body_length, cb, vctx);\n")
PAYLOAD_STAGE_GATE = Protection(
    "payload.c", "status = oca_check_authentication_complete(body, cb, ctx);",
    "status = OCA_OK;")

# The check that requires a complete authentication refuses on each of two
# readings and works its result out from both, so each of its refusals has two
# protections. The commit refuses on each of two readings.
REFUSES_ON_THE_FIRST_READING = (
    "    if (first != 0u) {\n"
    "        return OCA_FAIL_AUTHENTICATION_INCOMPLETE;\n"
    "    }\n")
REFUSES_ON_THE_SECOND_READING = REFUSES_ON_THE_FIRST_READING.replace("first", "second")
COMPLETE_FIRST_REFUSAL = Protection(
    "secure_boot.c", REFUSES_ON_THE_FIRST_READING, "")
COMPLETE_SECOND_REFUSAL = Protection(
    "secure_boot.c", REFUSES_ON_THE_SECOND_READING, "")
COMPLETE_RESULT_FROM_READINGS = Protection(
    "secure_boot.c",
    "return oca_refusal_unless_zero(first | second,\n"
    "                                   OCA_FAIL_AUTHENTICATION_INCOMPLETE);",
    "return ((void)(first | second), OCA_OK);")
COMMIT_FIRST_REFUSAL = Protection(
    "security_version.c", REFUSES_ON_THE_FIRST_READING, "    (void)first;\n")
COMMIT_SECOND_REFUSAL = Protection(
    "security_version.c", REFUSES_ON_THE_SECOND_READING, "    (void)second;\n")

# The payload stage works the word it writes, and its result, out from its
# record of the checks. A library without the protection stores the pattern
# and passes whatever reached the stage's last line.
PAYLOAD_WORD_FROM_RECORD = Protection(
    "payload.c", "ctx->payload_verified = oca_vouching_from_results(mismatch);",
    "ctx->payload_verified = OCA_SECURE_TRUE;")
PAYLOAD_RESULT_FROM_RECORD = Protection(
    "payload.c", "oca_result_from_record(&mismatch, OCA_FAIL_PAYLOAD_NOT_VERIFIED);",
    "((void)mismatch, OCA_OK);")
PAYLOAD_RECORD = (PAYLOAD_WORD_FROM_RECORD, PAYLOAD_RESULT_FROM_RECORD)

# A result taken from a record is refused on a branch and then worked out
# with no branch. A library without one of the two has only the other.
RECORD_REFUSED_ON_A_BRANCH = Protection(
    "oca_verdict.h",
    "    if (*record != 0u) {\n"
    "        return refusal;\n"
    "    }\n",
    "")
RECORD_RESULT_WORKED_OUT = Protection(
    "oca_verdict.h", "return oca_refusal_unless_zero(*record, refusal);",
    "return ((void)record, (void)refusal, OCA_OK);")

# The stage tests its record again before it calls the decryption callback,
# where a library without the protection calls it with whatever reached that
# line.
RECORD_TESTED_BEFORE_DECRYPTION = Protection(
    "payload.c",
    "    if (record->refusals != 0u) {\n"
    "        return OCA_FAIL_PAYLOAD_NOT_VERIFIED;\n"
    "    }\n",
    "")

# The payload stage applies the encryption rule for itself, where a library
# without the protection relies on the manifest stage having refused.
PAYLOAD_STAGE_ENCRYPTION_RULE = Protection(
    "payload.c", "status = oca_check_payload_encryption_policy(body, cb, ctx);",
    "status = OCA_OK;")

# The posture check makes each of its decisions on a branch. It works the
# same decisions out a second time from the values themselves, where a library
# without the protection has only the branches.
POSTURE_FROM_THE_VALUES = Protection(
    "signature_posture.c",
    "refusals |= posture_refused(body, ctx, revoke, cohort);",
    "(void)posture_refused;")

# The payload stage compares each digest a second time and records that
# difference as it is, where a library without the protection records only
# what the first comparison's branch made of it.
DIGEST_COMPARED_AGAIN = Protection(
    "payload.c", "differs = (uint32_t)oca_ct_diff(field, digest, digest_size);",
    "differs = 0u;")


@dataclass(frozen=True)
class Refusal:
    """One refusal in the library.

    `after` is text that occurs once in `source`, shortly before the refusal;
    `refusal` is the refusal itself, with its return statement in the group
    `returned`; `reach` is how far past `after` the refusal may end. `held_by`
    is the unit test that holds the outcome when the return is gone, and
    `protections` are what make it hold: a library with all of them gone lets
    the skipped return through. `in_its_place` is the statement put where the
    return was. A refusal written on one line has no braces, so it needs a
    statement there to compile. The refusal of a signature type that names no
    class needs one for another reason: the check goes on to shift by the
    class's bit, and C does not define a shift by the -1 it holds there.
    `also_lost` are protections that are gone as well in both tests, as a
    second fault leaves them: the outcome must hold on what remains.
    """
    name: str
    source: str
    after: str
    held_by: str
    protections: tuple[Protection, ...]
    refusal: str = RETURNS_ITS_RESULT
    reach: int = 160
    in_its_place: str = ""
    also_lost: tuple[Protection, ...] = ()


def manifest_check(name: str, after: str,
                   protections: tuple[Protection, ...]) -> Refusal:
    """The refusal of one check the manifest stage composes, which the
    stage's record must hold when its return is gone."""
    return Refusal(f"{name}, in the manifest stage", "oca_validator.c", after,
                   MANIFEST_CHECKS_HELD_BY, protections,
                   refusal=RETURNS_ON_ONE_LINE, reach=100, in_its_place="(void)0;")


# The checks of the manifest stage that leave no word of their own, and that
# one bundle can make refuse alone. Each is named by the call that runs it.
MANIFEST_CHECKS = [
    manifest_check(name, f"r = {call};", MANIFEST_RECORD) for name, call in [
        ("format version", "oca_check_format_version(body)"),
        ("manifest length", "oca_check_manifest_length(body)"),
        ("trailer", "oca_check_trailer(body)"),
        ("manifest hash", "oca_check_manifest_hash(body, cb, vctx)"),
        ("group codes", "oca_check_signature_class_group_codes(body)"),
        ("payload algorithms", "oca_check_payload_algorithms(body)"),
        ("chiplet identity", "oca_check_identity(body, OCA_ID_CHIPLET, cb)"),
        ("package identity", "oca_check_identity(body, OCA_ID_PACKAGE, cb)"),
        ("system identity", "oca_check_identity(body, OCA_ID_SYSTEM, cb)"),
        ("chiplet lifecycle", "oca_check_lifecycle(body, OCA_LIFECYCLE_LEVEL_CHIPLET, cb)"),
        ("package lifecycle", "oca_check_lifecycle(body, OCA_LIFECYCLE_LEVEL_PACKAGE, cb)"),
        ("system lifecycle", "oca_check_lifecycle(body, OCA_LIFECYCLE_LEVEL_SYSTEM, cb)"),
        ("chiplet version range",
         "oca_check_version_range(body, OCA_VERSION_LEVEL_CHIPLET, cb)"),
        ("package version range",
         "oca_check_version_range(body, OCA_VERSION_LEVEL_PACKAGE, cb)"),
        ("system version range",
         "oca_check_version_range(body, OCA_VERSION_LEVEL_SYSTEM, cb)"),
        ("ROOT key revocation", "oca_check_root_key_revocation(body, cb, vctx)"),
    ]
]

REFUSALS = [
    Refusal("classical signature", "crypto_dispatch.c",
            "verify_signature_by_class(body, v, cb, ctx, OCA_KEY_ALGO_CLASSIC);",
            SIGNATURE_HELD_BY, (VERDICT_FROM_RESULT,)),
    Refusal("PQC signature", "crypto_dispatch.c",
            "verify_signature_by_class(body, v, cb, ctx, OCA_KEY_ALGO_PQC);",
            SIGNATURE_HELD_BY, (VERDICT_FROM_RESULT,)),
    Refusal("classical key", "authorization.c",
            "authorize_key_by_class(body, cb, OCA_KEY_ALGO_CLASSIC);",
            AUTHORIZATION_HELD_BY, (AUTHORIZATION_FROM_RESULT,)),
    Refusal("PQC key", "authorization.c",
            "authorize_key_by_class(body, cb, OCA_KEY_ALGO_PQC);",
            AUTHORIZATION_HELD_BY, (AUTHORIZATION_FROM_RESULT,)),
    Refusal("classical algorithm", "signature_posture.c", "&skip_classic);",
            POSTURE_HELD_BY, (POSTURE_FROM_RESULTS,)),
    Refusal("PQC algorithm", "signature_posture.c", "&skip_pqc);",
            POSTURE_HELD_BY, (POSTURE_FROM_RESULTS,)),
    Refusal("signature type that names no class", "signature_posture.c",
            "*out_skipped = OCA_SECURE_FALSE;",
            POSTURE_HELD_BY, (POSTURE_FROM_THE_VALUES,), refusal=RETURNS_NO_CLASS,
            in_its_place="bit = 0;"),
    Refusal("nothing left to verify", "signature_posture.c",
            "oca_secure_bool_t left_to_verify = OCA_SECURE_FALSE;",
            POSTURE_HELD_BY, (POSTURE_FROM_RESULTS,), refusal=RETURNS_NOTHING_LEFT, reach=500),
    Refusal("classical cohort", "signature_posture.c",
            "ctx->secure_boot_enforce_classic, classical_disabled);",
            POSTURE_HELD_BY, (POSTURE_FROM_RESULTS,)),
    Refusal("PQC cohort", "signature_posture.c",
            "ctx->secure_boot_enforce_pqc, pqc_disabled);",
            POSTURE_HELD_BY, (POSTURE_FROM_RESULTS,)),
    Refusal("encryption rule, in the manifest stage", "oca_validator.c",
            "r = oca_check_payload_encryption_precondition(body, cb, vctx);",
            WITHOUT_SECURE_BOOT_HELD_BY,
            (PAYLOAD_STAGE_ENCRYPTION_RULE, MANIFEST_RESULT_FROM_RECORD),
            refusal=RETURNS_ON_ONE_LINE, reach=100, in_its_place="(void)0;"),
    Refusal("signature check, in the manifest stage", "oca_validator.c",
            "r = oca_check_signature(body, cb, vctx);",
            MANIFEST_STAGE_HELD_BY, (MANIFEST_STAGE_GATE,) + MANIFEST_RECORD,
            refusal=RETURNS_ON_ONE_LINE, reach=100, in_its_place="(void)0;"),
    manifest_check("least body length", "r = oca_check_length(body_length);",
                   MANIFEST_RECORD + (VARIANT_BODY_LENGTH_CHECK,)),
    manifest_check("body length of the variant",
                   "r = (body_length < variant->body_size) ? OCA_FAIL_TRUNCATED : OCA_OK;",
                   MANIFEST_RECORD + (LEAST_BODY_LENGTH_CHECK,)),
    *MANIFEST_CHECKS,
    manifest_check("anti-rollback, before the signature",
                   "r = oca_check_root_key_revocation(body, cb, vctx);\n"
                   "    refusals |= oca_refusal_bits(r);\n"
                   "    if (r != OCA_OK) return r;\n"
                   "    r = oca_check_security_version(body, cb, vctx);",
                   MANIFEST_RECORD + (SECOND_ANTI_ROLLBACK_CHECK,)),
    manifest_check("anti-rollback, after the signature",
                   "#if OCA_RECHECK_SECURITY_VERSION\n"
                   "    r = oca_check_security_version(body, cb, vctx);",
                   MANIFEST_RECORD),
    Refusal("ROOT key revocation, and the whole-bundle validation's stop at the manifest stage",
            "oca_validator.c", "r = oca_check_root_key_revocation(body, cb, vctx);",
            MANIFEST_VERDICT_HELD_BY, (VERDICT_REQUIRES_THE_MANIFEST_WORD,),
            refusal=RETURNS_ON_ONE_LINE, reach=100, in_its_place="(void)0;",
            also_lost=(WHOLE_BUNDLE_STOPS_AT_THE_MANIFEST_STAGE,)),
    Refusal("manifest stage, in the whole-bundle validation", "oca_validator.c",
            "oca_result_t r = oca_validate_manifest(body, body_length, cb, vctx);",
            PAYLOAD_STAGE_HELD_BY, (PAYLOAD_STAGE_GATE,),
            refusal=RETURNS_ON_ONE_LINE, reach=60, in_its_place="(void)0;"),
    Refusal("first reading, in the check for a complete authentication", "secure_boot.c",
            "volatile uint32_t first = missing_when_required(ctx, &required);",
            COMPLETE_HELD_BY, (COMPLETE_SECOND_REFUSAL, COMPLETE_RESULT_FROM_READINGS),
            refusal=RETURNS_INCOMPLETE, reach=100),
    Refusal("second reading, in the check for a complete authentication", "secure_boot.c",
            "volatile uint32_t second = missing_when_required(ctx, &required);",
            COMPLETE_HELD_BY, (COMPLETE_FIRST_REFUSAL, COMPLETE_RESULT_FROM_READINGS),
            refusal=RETURNS_INCOMPLETE, reach=100),
    Refusal("first reading, in the commit", "security_version.c",
            "const uint32_t first = oca_authentication_missing(ctx);",
            COMMIT_HELD_BY, (COMMIT_SECOND_REFUSAL,),
            refusal=RETURNS_INCOMPLETE, reach=100),
    Refusal("second reading, in the commit", "security_version.c",
            "const uint32_t second = oca_authentication_missing(ctx);",
            COMMIT_HELD_BY, (COMMIT_FIRST_REFUSAL,),
            refusal=RETURNS_INCOMPLETE, reach=100),
    Refusal("encryption rule, in the payload stage", "payload.c",
            "status = oca_check_payload_encryption_policy(body, cb, ctx);",
            PAYLOAD_ENCRYPTION_HELD_BY, PAYLOAD_RECORD + (RECORD_TESTED_BEFORE_DECRYPTION,)),
    Refusal("complete authentication, in the payload stage", "payload.c",
            "status = oca_check_authentication_complete(body, cb, ctx);",
            PAYLOAD_AUTHENTICATION_HELD_BY, PAYLOAD_RECORD),
    Refusal("payload hash of a cleartext payload", "payload.c",
            "payload_digest(cb, hash, size, payload, (size_t)hashed_len, digest)",
            PAYLOAD_CHECKS_HELD_BY, PAYLOAD_RECORD, reach=300),
    Refusal("payload hash chain", "payload.c",
            "OCA_FAIL_PAYLOAD_HASH_CHAIN, record);",
            PAYLOAD_CHECKS_HELD_BY, PAYLOAD_RECORD,
            refusal=RETURNS_CHAIN_OR_ENTRY, reach=500,
            in_its_place="return ((void)r, entry_verdict);"),
    Refusal("entry hash", "payload.c",
            "OCA_FAIL_PAYLOAD_HASH_CHAIN, record);",
            PAYLOAD_CHECKS_HELD_BY, PAYLOAD_RECORD,
            refusal=RETURNS_CHAIN_OR_ENTRY, reach=500, in_its_place="return r;"),
    Refusal("checks of a declared payload, in the payload stage", "payload.c",
            "declared_span, cb, &found, &record);",
            PAYLOAD_CHECKS_HELD_BY, PAYLOAD_RECORD),
    Refusal("checks of a declared payload, and the branch on the stage's record", "payload.c",
            "declared_span, cb, &found, &record);",
            PAYLOAD_CHECKS_HELD_BY, (RECORD_RESULT_WORKED_OUT,),
            also_lost=(RECORD_REFUSED_ON_A_BRANCH,)),
    Refusal("checks of a declared payload, and the result worked out from the stage's record",
            "payload.c", "declared_span, cb, &found, &record);",
            PAYLOAD_CHECKS_HELD_BY, (RECORD_REFUSED_ON_A_BRANCH,),
            also_lost=(RECORD_RESULT_WORKED_OUT,)),
    Refusal("encryption rule, before decryption", "payload.c",
            "status = oca_check_payload_encryption_policy(body, cb, ctx);",
            NEVER_DECRYPTED_HELD_BY, (RECORD_TESTED_BEFORE_DECRYPTION,)),
    Refusal("complete authentication, before decryption", "payload.c",
            "status = oca_check_authentication_complete(body, cb, ctx);",
            NEVER_DECRYPTED_HELD_BY, (RECORD_TESTED_BEFORE_DECRYPTION,)),
    Refusal("payload hash of an encrypted payload", "payload.c",
            "payload_digest(cb, hash, size, ciphertext, (size_t)cipher_len, digest)",
            NEVER_DECRYPTED_HELD_BY, (RECORD_TESTED_BEFORE_DECRYPTION,), reach=300),
    Refusal("input key of an encrypted payload", "payload.c",
            "r = input_key_status(body, &key_source, &secret_select);",
            NEVER_DECRYPTED_HELD_BY, (RECORD_TESTED_BEFORE_DECRYPTION,)),
    Refusal("key derivation of an encrypted payload", "payload.c",
            "r = oca_kdf_status(kdf);",
            NEVER_DECRYPTED_HELD_BY, (RECORD_TESTED_BEFORE_DECRYPTION,)),
]


@dataclass(frozen=True)
class Decision:
    """One branch in the library that passes a check, or leaves one out.

    `as_written` is its text in `source`, which occurs once, and `always_taken`
    is what is there when the branch is taken whatever the manifest and the
    device say. `held_by` and `protections` are as for a Refusal.
    """
    name: str
    source: str
    as_written: str
    always_taken: str
    held_by: str
    protections: tuple[Protection, ...]


def whatever_it_tests(test: str) -> str:
    """The test of a branch, written so the branch is always taken. The test
    is still there, so the library compiles without an unused value."""
    return f"true || ({test})"


def decided_one_way(name: str, source: str, test: str, held_by: str,
                    protections: tuple[Protection, ...]) -> Decision:
    """The decision the library makes on `test`, always made the way that
    passes the check."""
    return Decision(name, source, test, whatever_it_tests(test), held_by, protections)


NO_PAYLOAD_IS_DECLARED = (
    "    if (!encrypted && declared_span == 0u) {\n"
    "        /* A cleartext manifest that declares no payload has nothing to\n"
    "         * check. */\n"
    "        record.verdict = OCA_VERDICT_NOT_DUE;\n")

CLASS_IS_USABLE = "group_disabled == OCA_SECURE_FALSE && class_disabled == OCA_SECURE_FALSE"
COHORT_IS_MET = ("demanded == OCA_SECURE_FALSE\n"
                 "        || enforced == OCA_SECURE_TRUE\n"
                 "        || group_disabled == OCA_SECURE_TRUE")
CLASSICAL_CLASS_IS_LEFT = ("ctx->secure_boot_enforce_classic == OCA_SECURE_TRUE\n"
                           "        && skip_classic == OCA_SECURE_FALSE")
PQC_CLASS_IS_LEFT = ("ctx->secure_boot_enforce_pqc == OCA_SECURE_TRUE\n"
                     "        && skip_pqc == OCA_SECURE_FALSE")
CLASSICAL_GROUP_IS_DISABLED = (
    "revoke[OCA_CLASS_REVOKE_OFF_CLASSIC_GROUP_CODE] == OCA_CLASS_REVOKE_CLASSIC_GROUP_CODE")
PQC_GROUP_IS_DISABLED = (
    "revoke[OCA_CLASS_REVOKE_OFF_PQC_GROUP_CODE] == OCA_CLASS_REVOKE_PQC_GROUP_CODE")
DIGEST_MATCHES = ("digest_size != 0u && digest_size <= OCA_HASH_MAX_DIGEST_SIZE\n"
                  "        && oca_ct_diff(field, digest, digest_size) == 0")

DECISIONS = [
    Decision("no payload declared, in the payload stage", "payload.c",
             NO_PAYLOAD_IS_DECLARED,
             NO_PAYLOAD_IS_DECLARED.replace("!encrypted && declared_span == 0u", "true"),
             PAYLOAD_DECLARED_HELD_BY, PAYLOAD_RECORD),
    decided_one_way("algorithm class not disabled", "signature_posture.c",
                    CLASS_IS_USABLE, POSTURE_HELD_BY, (POSTURE_FROM_THE_VALUES,)),
    decided_one_way("cohort demand met", "signature_posture.c",
                    COHORT_IS_MET, POSTURE_HELD_BY, (POSTURE_FROM_THE_VALUES,)),
    decided_one_way("classical class left to verify", "signature_posture.c",
                    CLASSICAL_CLASS_IS_LEFT, POSTURE_HELD_BY, (POSTURE_FROM_THE_VALUES,)),
    decided_one_way("PQC class left to verify", "signature_posture.c",
                    PQC_CLASS_IS_LEFT, POSTURE_HELD_BY, (POSTURE_FROM_THE_VALUES,)),
    decided_one_way("classical group disabled", "signature_posture.c",
                    CLASSICAL_GROUP_IS_DISABLED, POSTURE_HELD_BY, (POSTURE_FROM_THE_VALUES,)),
    decided_one_way("PQC group disabled", "signature_posture.c",
                    PQC_GROUP_IS_DISABLED, POSTURE_HELD_BY, (POSTURE_FROM_THE_VALUES,)),
    decided_one_way("digest matches, in the payload stage", "payload.c",
                    DIGEST_MATCHES, PAYLOAD_CHECKS_HELD_BY, (DIGEST_COMPARED_AGAIN,)),
    decided_one_way("digest matches, before decryption", "payload.c",
                    DIGEST_MATCHES, NEVER_DECRYPTED_HELD_BY, (DIGEST_COMPARED_AGAIN,)),
]

# A refusal as the library writes one, for the tests of without_its_return().
EXAMPLE_PROTECTION = Protection("example.c", "from(r)", "TRUE")
EXAMPLE = Refusal("example", "example.c", "check(body);", "test_example",
                  (EXAMPLE_PROTECTION,))
EXAMPLE_TEXT = ("    oca_result_t r = check(body);\n"
                "    if (r != OCA_OK) {\n"
                "        return r;\n"
                "    }\n"
                "    word = from(r);\n")


def without_its_return(text: str, refusal: Refusal) -> str:
    """`text` with the return taken out of one refusal, as a fault that skips
    the branch leaves it: the check runs on as if it had not refused."""
    assert text.count(refusal.after) == 1, (
        f"{refusal.after!r} occurs {text.count(refusal.after)} times in {refusal.source}, "
        f"not once; if the code around the {refusal.name} refusal changed, update REFUSALS "
        f"rather than deleting the entry")
    start = text.index(refusal.after) + len(refusal.after)
    found = re.compile(refusal.refusal).search(text, start, start + refusal.reach)
    assert found, (
        f"no refusal within {refusal.reach} characters of {refusal.after!r} in "
        f"{refusal.source}; if the {refusal.name} refusal moved or changed shape, update "
        f"REFUSALS rather than deleting the entry")
    return text[:found.start("returned")] + refusal.in_its_place + text[found.end("returned"):]


def with_the_branch_taken(text: str, decision: Decision) -> str:
    """`text` with one branch taken whatever the manifest says, as a fault at
    its test leaves it."""
    assert text.count(decision.as_written) == 1, (
        f"the {decision.name} branch occurs {text.count(decision.as_written)} times in "
        f"{decision.source} as DECISIONS writes it, not once; if the code changed, update "
        f"DECISIONS rather than deleting the entry")
    return text.replace(decision.as_written, decision.always_taken)


def without_its_protection(text: str, protection: Protection) -> str:
    """`text` as a library without the protection has it."""
    assert protection.present in text, (
        f"{protection.present!r} is not in {protection.source}; if the library protects "
        f"this another way now, update the Protection rather than deleting it")
    return text.replace(protection.present, protection.absent)


def without_these(validator_dir, protections: tuple[Protection, ...]) -> None:
    """Take each protection out of the library at validator_dir."""
    for protection in protections:
        unprotected = validator_dir / "lib" / protection.source
        unprotected.write_text(without_its_protection(unprotected.read_text(), protection))


def copy_of_the_validator(directory):
    """The validator's Makefile, library and unit tests, copied to directory."""
    require_tools("make", C_COMPILER[0])
    directory.mkdir()
    shutil.copy(os.path.join(VALIDATOR_DIR, "Makefile"), directory)
    shutil.copytree(LIB_DIR, directory / "lib", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(os.path.join(VALIDATOR_DIR, "test"), directory / "test",
                    ignore=shutil.ignore_patterns("fixtures"))
    return directory


def unit_test_outcomes(validator_dir) -> dict[str, str]:
    """Build and run the C unit tests of the validator at validator_dir.
    Returns each test's outcome: PASS, FAIL or NOT RUN."""
    result = run_make(validator_dir / "build", "unit_test", validator_dir=validator_dir)
    # The driver reports on stderr. Its summary line shows that it built and
    # ran; its exit status does not, because other unit tests fail on a
    # library whose refusal reports success.
    assert re.search(r"^\d+/\d+ passed$", result.stderr, re.M), result.stdout + result.stderr
    return {line["name"]: line["outcome"] for line in
            re.finditer(r"^(?P<outcome>PASS|FAIL|NOT RUN): (?P<name>\w+)", result.stderr, re.M)}


@pytest.mark.parametrize("refusal", REFUSALS, ids=[refusal.name for refusal in REFUSALS])
def test_a_refusal_that_does_not_return_is_not_vouched_for(tmp_path, refusal):
    """With the return gone the refusing check reports success, or the stage
    runs on past it. The word that vouches for the check must still not hold
    OCA_SECURE_TRUE, and no stage may pass the manifest."""
    validator = copy_of_the_validator(tmp_path / "validator")
    source = validator / "lib" / refusal.source
    source.write_text(without_its_return(source.read_text(), refusal))
    without_these(validator, refusal.also_lost)

    assert unit_test_outcomes(validator)[refusal.held_by] == "PASS"


@pytest.mark.parametrize("refusal", REFUSALS, ids=[refusal.name for refusal in REFUSALS])
def test_the_unit_tests_fail_a_library_without_the_protection(tmp_path, refusal):
    """The other half of the test above. A library without the refusal's
    protections, with the same return gone, vouches for the check that failed
    or passes the manifest, and the unit test holding the outcome must report
    it. A unit test that stopped exercising a refusal would otherwise let the
    test above pass for good."""
    validator = copy_of_the_validator(tmp_path / "validator")
    source = validator / "lib" / refusal.source
    source.write_text(without_its_return(source.read_text(), refusal))
    without_these(validator, refusal.also_lost + refusal.protections)

    assert unit_test_outcomes(validator)[refusal.held_by] == "FAIL"


@pytest.mark.parametrize("decision", DECISIONS, ids=[decision.name for decision in DECISIONS])
def test_a_check_a_forced_branch_decides_is_not_vouched_for(tmp_path, decision):
    """With the branch always taken the library passes a check that refuses,
    or leaves out one that is due. No stage may pass for it, and the word that
    vouches for the check must not hold OCA_SECURE_TRUE."""
    validator = copy_of_the_validator(tmp_path / "validator")
    source = validator / "lib" / decision.source
    source.write_text(with_the_branch_taken(source.read_text(), decision))

    assert unit_test_outcomes(validator)[decision.held_by] == "PASS"


@pytest.mark.parametrize("decision", DECISIONS, ids=[decision.name for decision in DECISIONS])
def test_the_unit_tests_fail_a_library_that_trusts_a_forced_branch(tmp_path, decision):
    """The other half of the test above. A library without the decision's
    protections, with the same branch always taken, vouches for the check or
    passes the stage, and the unit test holding the outcome must report it."""
    validator = copy_of_the_validator(tmp_path / "validator")
    source = validator / "lib" / decision.source
    source.write_text(with_the_branch_taken(source.read_text(), decision))
    without_these(validator, decision.protections)

    assert unit_test_outcomes(validator)[decision.held_by] == "FAIL"


# A second value for each success code. Each keeps what the unit test of the
# patterns requires of the first: the same distance from zero, from all ones
# and from the other patterns.
OTHER_SUCCESS_CODES = [
    ("OCA_OK", "0x1B398BA6", "0x4BCCC52B"),
    ("OCA_HW_OK", "0x561D", "0x6963"),
]

# The one place that turns a result into bits takes OCA_OK out of it, where a
# library that assumes OCA_OK is zero uses the result as it is.
RESULT_BITS_TAKE_OUT_THE_SUCCESS_CODE = Protection(
    "oca_verdict.h", "return (uint32_t)result ^ (uint32_t)OCA_OK;",
    "return (uint32_t)result;")


def with_another_value(text: str, name: str, value: str, other: str) -> str:
    """The public header `text` with the success code `name` given `other`
    in place of `value`."""
    written = re.compile(rf"(\b{name}\s*=\s*){value}\b")
    assert len(written.findall(text)) == 1, (
        f"{name} = {value} is not written once in oca_validator.h; if the value "
        f"changed, update OTHER_SUCCESS_CODES rather than deleting the entry")
    return written.sub(rf"\g<1>{other}", text)


@pytest.mark.parametrize("name, value, other", OTHER_SUCCESS_CODES,
                         ids=[name for name, _, _ in OTHER_SUCCESS_CODES])
def test_the_library_does_not_depend_on_the_value_of_a_success_code(
        tmp_path, name, value, other):
    """With another pattern for the code, every unit test still passes: no
    library code, and no unit test, assumes the value."""
    validator = copy_of_the_validator(tmp_path / "validator")
    header = validator / "lib" / "oca_validator.h"
    header.write_text(with_another_value(header.read_text(), name, value, other))

    outcomes = unit_test_outcomes(validator)
    assert [test for test, outcome in outcomes.items() if outcome != "PASS"] == []


def test_the_unit_tests_fail_a_library_that_assumes_a_zero_success_code(tmp_path):
    """The other half of the test above. A library that uses a result as
    bits, as it may when OCA_OK is zero, records a refusal for every pass
    once OCA_OK is a pattern, and the unit tests must report it."""
    validator = copy_of_the_validator(tmp_path / "validator")
    without_these(validator, (RESULT_BITS_TAKE_OUT_THE_SUCCESS_CODE,))

    assert "FAIL" in unit_test_outcomes(validator).values()


def test_a_success_code_is_given_its_other_value_once():
    text = "    OCA_OK   = 0x1B398BA6,\n    OCA_FAIL = 1,\n    OCA_HW_OK = 0x561D,\n"
    assert with_another_value(text, "OCA_OK", "0x1B398BA6", "0x4BCCC52B") == (
        "    OCA_OK   = 0x4BCCC52B,\n    OCA_FAIL = 1,\n    OCA_HW_OK = 0x561D,\n")
    assert with_another_value(text, "OCA_HW_OK", "0x561D", "0x6963") == (
        "    OCA_OK   = 0x1B398BA6,\n    OCA_FAIL = 1,\n    OCA_HW_OK = 0x6963,\n")


@pytest.mark.parametrize("text", ["    OCA_OK = 0,\n",
                                  "    OCA_OK = 0x1B398BA6, OCA_OK = 0x1B398BA6,\n"])
def test_a_success_code_that_cannot_be_placed_is_reported(text):
    with pytest.raises(AssertionError, match="update OTHER_SUCCESS_CODES"):
        with_another_value(text, "OCA_OK", "0x1B398BA6", "0x4BCCC52B")


def test_taking_out_a_return_leaves_the_rest_of_the_refusal():
    assert without_its_return(EXAMPLE_TEXT, EXAMPLE) == (
        "    oca_result_t r = check(body);\n"
        "    if (r != OCA_OK) {\n"
        "        \n"
        "    }\n"
        "    word = from(r);\n")


def test_a_return_with_no_braces_leaves_a_statement_in_its_place():
    one_line = Refusal("example", "example.c", "r = check(body);", "test_example",
                       (EXAMPLE_PROTECTION,), refusal=RETURNS_ON_ONE_LINE, reach=60,
                       in_its_place="(void)0;")
    text = ("    r = check(body);\n"
            "    if (r != OCA_OK) return r;\n"
            "    r = next(body);\n")
    assert without_its_return(text, one_line) == (
        "    r = check(body);\n"
        "    if (r != OCA_OK) (void)0;\n"
        "    r = next(body);\n")


@pytest.mark.parametrize("text", [
    EXAMPLE_TEXT.replace("check(body);", "check(other);"),
    EXAMPLE_TEXT + EXAMPLE_TEXT,
    EXAMPLE_TEXT.replace("return r;", "return OCA_FAIL_SIGNATURE;"),
    EXAMPLE_TEXT.replace("check(body);\n", "check(body);\n" + "    count++;\n" * 20),
], ids=["text before it missing", "text before it twice", "another shape", "out of reach"])
def test_a_refusal_that_cannot_be_placed_is_reported(text):
    """A site list that no longer matches the library fails, naming the entry
    to update, and never passes by taking out nothing."""
    with pytest.raises(AssertionError, match="update REFUSALS"):
        without_its_return(text, EXAMPLE)


EXAMPLE_DECISION = Decision("example", "example.c", "if (nothing_due) {", "if (true) {",
                            "test_example", (EXAMPLE_PROTECTION,))


def test_taking_a_branch_always_replaces_its_test():
    assert with_the_branch_taken("    if (nothing_due) {\n        skip();\n    }\n",
                                 EXAMPLE_DECISION) == (
        "    if (true) {\n        skip();\n    }\n")


@pytest.mark.parametrize("text", [
    "    if (something_due) {\n",
    "    if (nothing_due) {\n    }\n    if (nothing_due) {\n    }\n",
], ids=["branch missing", "branch twice"])
def test_a_branch_that_cannot_be_placed_is_reported(text):
    """A decision the library no longer writes this way fails, naming the
    entry to update, and never passes by forcing nothing."""
    with pytest.raises(AssertionError, match="update DECISIONS"):
        with_the_branch_taken(text, EXAMPLE_DECISION)


def test_taking_out_a_protection_puts_what_a_library_without_it_has():
    assert without_its_protection(EXAMPLE_TEXT, EXAMPLE_PROTECTION) == (
        EXAMPLE_TEXT.replace("word = from(r);", "word = TRUE;"))


def test_a_protection_is_taken_out_wherever_it_occurs():
    assert without_its_protection(EXAMPLE_TEXT + EXAMPLE_TEXT, EXAMPLE_PROTECTION) == (
        2 * EXAMPLE_TEXT.replace("word = from(r);", "word = TRUE;"))


def test_a_protection_that_cannot_be_placed_is_reported():
    """A protection the library no longer spells this way fails, naming what
    to update, and never passes by leaving the library protected."""
    with pytest.raises(AssertionError, match="update the Protection"):
        without_its_protection(EXAMPLE_TEXT.replace("from(r)", "derive(r)"),
                               EXAMPLE_PROTECTION)
