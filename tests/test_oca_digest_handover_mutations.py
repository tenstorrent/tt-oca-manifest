# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
"""Each rule of the digest hand-over is held by a unit test that fails without it.

The manifest hash check computes the digest in the validation context and
records its type and the body it is of. The signature check hands that digest
to a classical verifier when the record matches the signature and the body,
and clears the record. Every digest buffer is marked unwritten before the hash
callback fills it. Each of these rules is a line or two of the library, and a
change that drops one and weakens its unit test in the same edit leaves every
suite passing.

Each case here removes or weakens one rule in a copy of the library, builds
the unit tests against the copy and requires the unit test that holds the rule
to fail. The copy is built once without any change; a case recompiles the one
file it changes.

A case that fails with "has changed" means the library's text for that rule is
no longer the text the case replaces. Rewrite the case for the new text and see
its unit test fail again.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from typing import NamedTuple

import pytest

from oca_fixtures import build_config
from oca_fixtures.generator import require_tools
from oca_fixtures.toolchain import C_COMPILER

SUMMARY = re.compile(r"^(\d+)/(\d+) passed$", re.M)

HASH_CHECK_ENTRY = (
    "#if !OCA_CFG_SECURE_BOOT_DISABLED\n"
    "    ctx->manifest_digest_type = 0u;\n"
    "    ctx->manifest_digest_body = 0;\n"
    "#endif\n"
    "    oca_digest_mark_unwritten(digest, sizeof ctx->manifest_digest);\n")
HAND_OVER_CLEARS_THE_RECORD = (
    "    if (message.digest != 0) {\n"
    "        ctx->manifest_digest_type = 0u;\n"
    "        ctx->manifest_digest_body = 0;\n"
    "    } else if")
DIGEST_REQUIRED_PASSED_ON = (
    "    } else if (r == OCA_FAIL_SIGNATURE_DIGEST_REQUIRED) {\n"
    "        return r;\n"
    "    }")
PAYLOAD_DIGEST_MARKED = "    oca_digest_mark_unwritten(digest, OCA_HASH_MAX_DIGEST_SIZE);\n"
PAYLOAD_TESTS = (
    "test_a_payload_digest_the_callback_did_not_write_never_matches",
    "test_an_encrypted_payload_digest_the_callback_did_not_write_never_matches")
RECORDED_TEST = "test_a_recorded_digest_is_cleared_before_the_context_is_used_again"
HANDED_TEST = "test_the_verifier_is_handed_the_digest_its_signature_is_over"


class Mutation(NamedTuple):
    """One rule taken out of the library: the file it is in, its text, what
    replaces it, and the unit tests that must fail without it. A mutation that
    makes the library read through a NULL pointer may stop the unit tests
    before they report anything."""
    source: str
    rule: str
    without: str
    held_by: tuple
    may_crash: bool = False


MUTATIONS = [
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        "        message.digest      = ctx->manifest_digest;\n"
        "        message.digest_len  = description.digest_size;\n"
        "        message.digest_type = description.digest_type;\n",
        "",
        (HANDED_TEST,
         "test_a_hybrid_manifest_hands_the_digest_to_its_classical_verifier_alone")),
        id="no-digest-is-handed-over"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        "        message.digest      = ctx->manifest_digest;\n",
        "        message.digest      = body + v->off_manifest_hash;\n",
        ("test_the_digest_handed_over_is_the_computed_one_not_the_manifest_hash_field",)),
        id="the-manifest-hash-field-is-handed-over"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        "        message.digest_type = description.digest_type;\n",
        "",
        (HANDED_TEST,)),
        id="the-digests-type-is-not-handed-over"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        "\n        && ctx->manifest_digest_type == description.digest_type",
        "",
        (HANDED_TEST,
         "test_a_hybrid_manifest_hands_the_digest_to_its_classical_verifier_alone")),
        id="a-digest-of-another-hash-is-handed-over"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        "\n        && ctx->manifest_digest_body == body",
        "",
        ("test_a_digest_is_not_handed_over_for_another_body",)),
        id="a-digest-is-handed-over-for-another-body"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        "\n        && oca_ct_any_nonzero(ctx->manifest_digest, description.digest_size) != 0) {",
        ") {",
        ("test_an_all_zero_digest_is_never_handed_over",)),
        id="an-all-zero-digest-is-handed-over"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        HAND_OVER_CLEARS_THE_RECORD,
        "    if (0) {\n"
        "    } else if",
        ("test_a_digest_is_handed_over_once",)),
        id="the-record-outlives-the-hand-over"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        HAND_OVER_CLEARS_THE_RECORD,
        "    if (message.digest != 0) {\n"
        "        ctx->manifest_digest_body = 0;\n"
        "    } else if",
        ("test_a_digest_is_handed_over_once",)),
        id="the-recorded-type-outlives-the-hand-over"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        HAND_OVER_CLEARS_THE_RECORD,
        "    if (message.digest != 0) {\n"
        "        ctx->manifest_digest_type = 0u;\n"
        "    } else if",
        ("test_the_manifest_stage_hashes_the_signed_region_once",)),
        id="the-recorded-body-outlives-the-hand-over"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        DIGEST_REQUIRED_PASSED_ON,
        "    }\n"
        "    if (r == OCA_FAIL_SIGNATURE_DIGEST_REQUIRED) {\n"
        "        return r;\n"
        "    }",
        ("test_a_verifier_that_needs_a_digest_is_reported_only_when_handed_none",)),
        id="digest-required-is-passed-on-from-a-verifier-that-was-handed-one"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        DIGEST_REQUIRED_PASSED_ON,
        "    }",
        ("test_a_verifier_that_needs_a_digest_is_reported_only_when_handed_none",)),
        id="digest-required-is-never-passed-on"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        HASH_CHECK_ENTRY,
        "    ctx->manifest_digest_body = 0;\n"
        "    oca_digest_mark_unwritten(digest, sizeof ctx->manifest_digest);\n",
        (RECORDED_TEST,)),
        id="the-hash-check-leaves-an-earlier-type-recorded"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        HASH_CHECK_ENTRY,
        "    ctx->manifest_digest_type = 0u;\n"
        "    oca_digest_mark_unwritten(digest, sizeof ctx->manifest_digest);\n",
        (RECORDED_TEST,)),
        id="the-hash-check-leaves-an-earlier-body-recorded"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        "    oca_digest_mark_unwritten(digest, sizeof ctx->manifest_digest);\n",
        "",
        ("test_a_hash_callback_that_writes_nothing_leaves_the_buffer_marked_unwritten",
         "test_a_partly_written_digest_does_not_match")),
        id="the-hash-check-does-not-mark-the-buffer"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        "    if (ctx == 0) {\n"
        "        return OCA_FAIL_INVALID_ARG;\n"
        "    }\n",
        "    if (ctx == 0 || body == 0) {\n"
        "        return OCA_FAIL_INVALID_ARG;\n"
        "    }\n",
        (RECORDED_TEST,)),
        id="a-null-body-is-refused-before-the-record-is-cleared"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        "    if (r != OCA_OK) {\n"
        "        return OCA_FAIL_CALLBACK_UNAVAILABLE;\n"
        "    }\n"
        "    /* Fixed-time compare",
        "    if (r != OCA_OK) {\n"
        "        return OCA_FAIL_CALLBACK_UNAVAILABLE;\n"
        "    }\n"
        "    ctx->manifest_digest_type = hash->type;\n"
        "    ctx->manifest_digest_body = body;\n"
        "    /* Fixed-time compare",
        ("test_no_digest_is_handed_over_that_the_hash_check_did_not_record",)),
        id="the-digest-is-recorded-before-it-is-compared"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        "    oca_digest_mark_unwritten(digest, sizeof ctx->manifest_digest);\n"
        "\n"
        "    if (body == 0) {\n"
        "        return OCA_FAIL_INVALID_ARG;\n"
        "    }\n",
        "    oca_digest_mark_unwritten(digest, sizeof ctx->manifest_digest);\n"
        "\n",
        ("test_manifest_hash_refuses_null_arguments",),
        may_crash=True),
        id="the-hash-check-takes-a-null-body"),
    pytest.param(Mutation(
        "lib/crypto_dispatch.c",
        "#else\n"
        "    if (body == 0) {\n"
        "        return OCA_FAIL_INVALID_ARG;\n"
        "    }\n",
        "#else\n",
        ("test_signature_check_refuses_a_null_body",),
        may_crash=True),
        id="the-signature-check-takes-a-null-body"),
    pytest.param(Mutation(
        "lib/oca_validator.c",
        "    ctx->manifest_digest_type                = 0u;\n"
        "    ctx->manifest_digest_body                = 0;\n",
        "",
        (RECORDED_TEST,)),
        id="the-init-leaves-the-record"),
    pytest.param(Mutation(
        "lib/oca_validator.c",
        "    oca_digest_mark_unwritten(ctx->manifest_digest, sizeof ctx->manifest_digest);\n",
        "",
        (RECORDED_TEST,)),
        id="the-init-does-not-mark-the-buffer"),
    pytest.param(Mutation(
        "lib/payload.c", PAYLOAD_DIGEST_MARKED, "", PAYLOAD_TESTS),
        id="a-payload-digest-buffer-is-not-marked"),
    pytest.param(Mutation(
        "lib/payload.c", PAYLOAD_DIGEST_MARKED,
        "    oca_digest_mark_unwritten(digest, 8u);\n", PAYLOAD_TESTS),
        id="a-payload-digest-buffer-is-marked-short"),
    pytest.param(Mutation(
        "lib/algorithms.c",
        "    return (size <= OCA_HASH_MAX_DIGEST_SIZE) ? size : 0u;\n"
        "}\n"
        "#endif",
        "    return (size <= OCA_HASH_MAX_DIGEST_SIZE) ? 32u : 0u;\n"
        "}\n"
        "#endif",
        ("test_a_signature_rows_digest_is_sized_by_its_hash", HANDED_TEST)),
        id="every-signature-rows-digest-is-32-bytes"),
    pytest.param(Mutation(
        "lib/algorithms.c",
        "    { 0x33u, SIGNS_THE_MESSAGE,",
        "    { 0x33u, OCA_HASH_TYPE_SHA2_256,",
        ("test_a_pqc_verifier_is_handed_no_digest",
         "test_a_hybrid_manifest_hands_the_digest_to_its_classical_verifier_alone")),
        id="the-ml-dsa-row-names-a-hash"),
    pytest.param(Mutation(
        "lib/algorithms.c",
        "{ 0x06u, OCA_HASH_TYPE_SHA2_384, 97u, 96u,",
        "{ 0x06u, OCA_HASH_TYPE_SHA2_256, 97u, 96u,",
        ("test_the_signer_list_is_the_librarys_classical_signature_table", HANDED_TEST,
         "test_a_hybrid_manifest_hands_the_digest_to_its_classical_verifier_alone")),
        id="the-p384-row-names-sha2-256"),
]


class Outcome(NamedTuple):
    """What a unit-test run printed: whether it reached its summary, and the
    tests it reported as failed."""
    finished: bool
    all_passed: bool
    failed: frozenset
    output: str


def run_unit_tests(validator_dir) -> Outcome:
    """Build and run the unit tests of one copy of the validator."""
    result = subprocess.run(["make", "-C", str(validator_dir), "unit_test"],
                            capture_output=True, text=True,
                            env={**os.environ, "PYTHON": sys.executable})
    output = result.stdout + result.stderr
    summary = SUMMARY.search(output)
    return Outcome(
        finished=summary is not None,
        all_passed=(result.returncode == 0 and summary is not None
                    and summary.group(1) == summary.group(2)),
        failed=frozenset(line[len("FAIL: "):] for line in output.splitlines()
                         if line.startswith("FAIL: ")),
        output=output)


def object_of(validator_dir, source):
    """Where the Makefile puts the object of one library source."""
    stem = os.path.splitext(os.path.basename(source))[0]
    return validator_dir / "build" / "lib" / f"{stem}.o"


def mutated_copy(built, directory, mutation):
    """A copy of the built validator with one rule replaced. The changed file's
    object, the archive and the unit-test program are removed, so make rebuilds
    them whatever the timestamps say."""
    copy = directory / "oca"
    shutil.copytree(built, copy)
    source = copy / mutation.source
    text = source.read_text()
    assert text.count(mutation.rule) == 1, \
        f"the text of this rule in {mutation.source} has changed"
    source.write_text(text.replace(mutation.rule, mutation.without))
    stale = [object_of(copy, mutation.source),
             copy / "build" / "lib" / "liboca_validator.a",
             copy / "build" / "test" / "unit_test"]
    for path in stale:
        assert path.exists(), f"the build no longer writes {path.relative_to(copy)}"
        path.unlink()
    return copy


@pytest.fixture(scope="module")
def built_validator(tmp_path_factory):
    """A copy of the validator, unchanged, with its unit tests built and
    passing."""
    require_tools("make", C_COMPILER[0])
    copy = tmp_path_factory.mktemp("handover") / "oca"
    shutil.copytree(build_config.VALIDATOR_DIR, copy,
                    ignore=shutil.ignore_patterns("build", "__pycache__"))
    outcome = run_unit_tests(copy)
    assert outcome.all_passed, outcome.output
    return copy


def caught(mutation, outcome) -> bool:
    """Whether a run of the unit tests shows them holding a mutation's rule:
    each test named for it failed, or the run stopped before its summary where
    the mutation may do that."""
    if mutation.may_crash and not outcome.finished:
        return "running unit tests" in outcome.output
    return outcome.finished and set(mutation.held_by) <= outcome.failed


@pytest.mark.parametrize("mutation", MUTATIONS)
def test_a_unit_test_fails_without_the_rule(built_validator, tmp_path, mutation):
    copy = mutated_copy(built_validator, tmp_path, mutation)
    outcome = run_unit_tests(copy)
    assert object_of(copy, mutation.source).exists(), outcome.output
    assert caught(mutation, outcome), outcome.output


def test_a_change_no_unit_test_holds_is_reported(built_validator, tmp_path):
    """The same judgement on a change that alters nothing: an empty statement
    after the payload mark. Every unit test passes, so it is not caught."""
    harmless = Mutation("lib/payload.c", PAYLOAD_DIGEST_MARKED,
                        PAYLOAD_DIGEST_MARKED + "    ;\n", PAYLOAD_TESTS)
    outcome = run_unit_tests(mutated_copy(built_validator, tmp_path, harmless))
    assert outcome.all_passed, outcome.output
    assert not caught(harmless, outcome)


def test_a_rule_whose_text_has_changed_is_reported(built_validator, tmp_path):
    """A case that no longer finds its rule must fail. It must not pass by
    building the library unchanged."""
    gone = Mutation("lib/payload.c", "this text is in no source file\n", "", ())
    with pytest.raises(AssertionError, match="has changed"):
        mutated_copy(built_validator, tmp_path, gone)
