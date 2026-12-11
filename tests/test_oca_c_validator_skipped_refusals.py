# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
"""What the library records when one of its refusals does not return.

A check that refuses returns at once, and the word that vouches for the check
is written further down. A fault that skips that one branch lets the check run
on to the write. The library works each vouching word out from the check's
result, so the word still comes out wrong.

Each test here takes the return out of one refusal in a copy of the library,
builds the C unit tests against the copy, and requires the unit test that
holds the word to pass all the same. This models the fault in the source. It
says nothing about what a compiler makes of the source.
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass

import pytest

from oca_fixtures.generator import LIB_DIR, VALIDATOR_DIR, require_tools, run_make
from oca_fixtures.toolchain import C_COMPILER


# A refusal that hands back the result it tested, and the posture check's
# refusal of a manifest with no signature left to verify.
RETURNS_ITS_RESULT = (r"if \((?P<result>\w+) != OCA_OK\) \{\s*"
                      r"(?P<returned>return (?P=result);)\s*\}")
RETURNS_NOTHING_LEFT = (r"if \(left_to_verify != OCA_SECURE_TRUE\) \{\s*"
                        r"(?P<returned>return OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE;)\s*\}")

SIGNATURE_HELD_BY = "test_a_signature_that_fails_is_never_recorded_as_authenticated"
AUTHORIZATION_HELD_BY = "test_a_key_the_anchor_refuses_is_never_recorded_as_authorized"
POSTURE_HELD_BY = "test_a_posture_the_device_refuses_is_never_recorded_as_met"


@dataclass(frozen=True)
class Refusal:
    """One refusal in the library.

    `after` is text that occurs once in `source`, shortly before the refusal;
    `refusal` is the refusal itself, with its return statement in the group
    `returned`; `reach` is how far past `after` the refusal may end. `held_by`
    is the unit test that holds the word the refusal protects.
    """
    name: str
    source: str
    after: str
    held_by: str
    refusal: str = RETURNS_ITS_RESULT
    reach: int = 160


REFUSALS = [
    Refusal("classical signature", "crypto_dispatch.c",
            "verify_signature_by_class(body, v, cb, ctx, OCA_KEY_ALGO_CLASSIC);", SIGNATURE_HELD_BY),
    Refusal("PQC signature", "crypto_dispatch.c",
            "verify_signature_by_class(body, v, cb, ctx, OCA_KEY_ALGO_PQC);", SIGNATURE_HELD_BY),
    Refusal("classical key", "authorization.c",
            "authorize_key_by_class(body, cb, OCA_KEY_ALGO_CLASSIC);", AUTHORIZATION_HELD_BY),
    Refusal("PQC key", "authorization.c",
            "authorize_key_by_class(body, cb, OCA_KEY_ALGO_PQC);", AUTHORIZATION_HELD_BY),
    Refusal("classical algorithm", "signature_posture.c", "&skip_classic);", POSTURE_HELD_BY),
    Refusal("PQC algorithm", "signature_posture.c", "&skip_pqc);", POSTURE_HELD_BY),
    Refusal("nothing left to verify", "signature_posture.c",
            "oca_secure_bool_t left_to_verify = OCA_SECURE_FALSE;", POSTURE_HELD_BY,
            refusal=RETURNS_NOTHING_LEFT, reach=500),
    Refusal("classical cohort", "signature_posture.c",
            "ctx->secure_boot_enforce_classic, classical_disabled);", POSTURE_HELD_BY),
    Refusal("PQC cohort", "signature_posture.c",
            "ctx->secure_boot_enforce_pqc, pqc_disabled);", POSTURE_HELD_BY),
]


# What each source's computed word is, and the stored pattern a library without
# the computation would have in its place. The result is still read, so that
# library compiles without an unused variable.
STORED_IN_PLACE = {
    "crypto_dispatch.c": ("oca_verdict_from_result(verification)",
                          "((void)verification, OCA_VERDICT_VERIFIED)"),
    "authorization.c": ("oca_vouching_from_results(authorization)",
                        "((void)authorization, OCA_SECURE_TRUE)"),
    "signature_posture.c": ("oca_vouching_from_results(refusals)",
                            "((void)refusals, OCA_SECURE_TRUE)"),
}

# A refusal as the library writes one, for the tests of without_its_return().
EXAMPLE = Refusal("example", "example.c", "check(body);", "test_example")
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
    return text[:found.start("returned")] + text[found.end("returned"):]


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
    """With the return gone the refusing check reports success. The word that
    vouches for it must still not hold OCA_SECURE_TRUE, and the manifest must
    still not be authenticated."""
    validator = copy_of_the_validator(tmp_path / "validator")
    source = validator / "lib" / refusal.source
    source.write_text(without_its_return(source.read_text(), refusal))

    assert unit_test_outcomes(validator)[refusal.held_by] == "PASS"


@pytest.mark.parametrize("refusal", REFUSALS, ids=[refusal.name for refusal in REFUSALS])
def test_the_unit_tests_fail_a_library_that_stores_the_word(tmp_path, refusal):
    """The other half of the test above. A library that stores the vouching
    pattern, with the same return gone, vouches for the check that failed, and
    the unit test holding the word must report it. A unit test that stopped
    exercising a refusal would otherwise let the test above pass for good."""
    computed, stored = STORED_IN_PLACE[refusal.source]
    validator = copy_of_the_validator(tmp_path / "validator")
    source = validator / "lib" / refusal.source
    text = source.read_text()
    assert computed in text, (
        f"{computed!r} is not in {refusal.source}; if the word is worked out another "
        f"way now, update STORED_IN_PLACE rather than deleting the entry")
    source.write_text(without_its_return(text.replace(computed, stored), refusal))

    assert unit_test_outcomes(validator)[refusal.held_by] == "FAIL"


def test_taking_out_a_return_leaves_the_rest_of_the_refusal():
    assert without_its_return(EXAMPLE_TEXT, EXAMPLE) == (
        "    oca_result_t r = check(body);\n"
        "    if (r != OCA_OK) {\n"
        "        \n"
        "    }\n"
        "    word = from(r);\n")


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
