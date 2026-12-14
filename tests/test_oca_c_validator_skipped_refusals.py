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

Each test here takes the return out of one refusal in a copy of the library,
builds the C unit tests against the copy, and requires the unit test that
holds the outcome to pass all the same. This models the fault in the source.
It says nothing about what a compiler makes of the source.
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
RETURNS_ON_ONE_LINE = r"\s*if \((?P<result>\w+) != OCA_OK\) (?P<returned>return (?P=result);)"
RETURNS_INCOMPLETE = (r"\s*if \(\w+ != 0u\) \{\s*"
                      r"(?P<returned>return OCA_FAIL_AUTHENTICATION_INCOMPLETE;)\s*\}")

SIGNATURE_HELD_BY = "test_a_signature_that_fails_is_never_recorded_as_authenticated"
AUTHORIZATION_HELD_BY = "test_a_key_the_anchor_refuses_is_never_recorded_as_authorized"
POSTURE_HELD_BY = "test_a_posture_the_device_refuses_is_never_recorded_as_met"
MANIFEST_STAGE_HELD_BY = (
    "test_a_manifest_that_is_not_authenticated_never_passes_the_manifest_stage")
PAYLOAD_STAGE_HELD_BY = (
    "test_a_payload_is_never_reported_for_a_manifest_that_is_not_authenticated")
COMPLETE_HELD_BY = "test_a_complete_authentication_needs_every_word_that_vouches"
COMMIT_HELD_BY = "test_commit_requires_every_word_that_vouches_for_the_manifest"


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
    "authorization.c", "oca_vouching_from_results(authorization)",
    "((void)authorization, OCA_SECURE_TRUE)")
POSTURE_FROM_RESULTS = Protection(
    "signature_posture.c", "oca_vouching_from_results(refusals)",
    "((void)refusals, OCA_SECURE_TRUE)")

# Each stage requires a complete authentication, where a library without the
# protection passes whatever reached that line.
MANIFEST_STAGE_GATE = Protection(
    "oca_validator.c", "return oca_check_authentication_complete(body, cb, vctx);",
    "return OCA_OK;")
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
    statement there to compile.
    """
    name: str
    source: str
    after: str
    held_by: str
    protections: tuple[Protection, ...]
    refusal: str = RETURNS_ITS_RESULT
    reach: int = 160
    in_its_place: str = ""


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
    Refusal("nothing left to verify", "signature_posture.c",
            "oca_secure_bool_t left_to_verify = OCA_SECURE_FALSE;",
            POSTURE_HELD_BY, (POSTURE_FROM_RESULTS,), refusal=RETURNS_NOTHING_LEFT, reach=500),
    Refusal("classical cohort", "signature_posture.c",
            "ctx->secure_boot_enforce_classic, classical_disabled);",
            POSTURE_HELD_BY, (POSTURE_FROM_RESULTS,)),
    Refusal("PQC cohort", "signature_posture.c",
            "ctx->secure_boot_enforce_pqc, pqc_disabled);",
            POSTURE_HELD_BY, (POSTURE_FROM_RESULTS,)),
    Refusal("signature check, in the manifest stage", "oca_validator.c",
            "r = oca_check_signature(body, cb, vctx);",
            MANIFEST_STAGE_HELD_BY, (MANIFEST_STAGE_GATE,),
            refusal=RETURNS_ON_ONE_LINE, reach=60, in_its_place="(void)0;"),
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


def without_its_protection(text: str, protection: Protection) -> str:
    """`text` as a library without the protection has it."""
    assert protection.present in text, (
        f"{protection.present!r} is not in {protection.source}; if the library protects "
        f"this another way now, update the Protection rather than deleting it")
    return text.replace(protection.present, protection.absent)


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
    for protection in refusal.protections:
        unprotected = validator / "lib" / protection.source
        unprotected.write_text(without_its_protection(unprotected.read_text(), protection))

    assert unit_test_outcomes(validator)[refusal.held_by] == "FAIL"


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
