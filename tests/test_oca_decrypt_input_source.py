# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
"""The decryption callback receives the values the library checked.

An encrypted payload's KDF, input key source and secret slot are resolved
against the build where the decryption input is built. A field read from the
manifest a second time to fill that input would carry whatever the manifest
held at the second read, which a fault or another bus master can have changed
since the check.

These tests compile payload.c with a 16-bit reader under which one manifest
field reads as another value once it has been read a chosen number of times,
and require the callback to receive the value that was checked. payload.c is
included in each probe rather than linked: the functions under test are
file-local. The cipher is a single byte the library reads by index, not through
that reader, so it is not covered here.
"""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from tt_boot_manifest.oca import constants as oca_constants
from oca_fixtures.generator import LIB_DIR, default_header, require_tools
from oca_fixtures.toolchain import C_COMPILER

PAYLOAD_SOURCE = "payload.c"

# Calls check_encrypted_payload() on a manifest that names AES-128-CBC, the
# SP 800-108 HMAC-SHA-256 KDF, the pre-shared source and slot 3, and prints the
# result and what the decryption callback received. Given an offset, a read
# count and a value, the 16-bit field at that offset reads as the value once it
# has been read that many times. The callback reports a failure after
# recording its input, so no plaintext is needed.
REREAD_PROBE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "parser.h"

static const uint8_t *g_changing_field;
static unsigned long  g_reads_before_change;
static uint16_t       g_later_value;
static unsigned long  g_field_reads;

static uint16_t changing_le_u16(const uint8_t *p)
{
    if (p == g_changing_field && g_field_reads++ >= g_reads_before_change) {
        return g_later_value;
    }
    return oca_le_u16(p);
}

#define oca_le_u16 changing_le_u16
#include "payload.c"
#undef oca_le_u16

#include "oca_layout_classic.h"

/* Whole AES blocks, and room for a one-image TOC. */
#define CIPHERTEXT_LEN 320u
#define DIGEST_BYTE    0x5A

static uint8_t             g_body[OCA_CLASSIC_BODY_SIZE];
static uint8_t             g_ciphertext[CIPHERTEXT_LEN];
static oca_callbacks_t     g_callbacks;
static unsigned            g_decrypt_calls;
static oca_decrypt_input_t g_received;

static void put_u16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value & 0xFFu);
    p[1] = (uint8_t)(value >> 8);
}

static oca_result_t fixed_hash(oca_hash_type_t type,
                               const uint8_t *msg, size_t msg_len,
                               uint8_t *out_digest, size_t digest_len)
{
    (void)type;
    (void)msg;
    (void)msg_len;
    memset(out_digest, DIGEST_BYTE, digest_len);
    return OCA_OK;
}

static oca_result_t recording_decrypt(const oca_decrypt_input_t *in,
                                      const uint8_t **out_plaintext,
                                      size_t *out_plaintext_len)
{
    (void)out_plaintext;
    (void)out_plaintext_len;
    g_decrypt_calls++;
    g_received = *in;
    return OCA_FAIL_DECRYPT;
}

int main(int argc, char **argv)
{
    put_u16(g_body + OCA_OFF_PAYLOAD_HASHED_LENGTH, CIPHERTEXT_LEN);
    put_u16(g_body + OCA_OFF_PAYLOAD_LENGTH, CIPHERTEXT_LEN);
    g_body[OCA_OFF_PAYLOAD_HASH_TYPE] = OCA_HASH_TYPE_SHA2_256;
    memset(g_body + OCA_OFF_PAYLOAD_HASH, DIGEST_BYTE, 32u);
    g_body[OCA_OFF_ENCRYPTION_TYPE] = OCA_ENCRYPTION_TYPE_AES_128_CBC;
    put_u16(g_body + OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL,
            OCA_ENCRYPTION_ENCRYPTED_PAYLOAD_BIT
            | (OCA_KEY_SOURCE_PRESHARED << OCA_ENCRYPTION_INPUT_KEY_SOURCE_SHIFT));
    put_u16(g_body + OCA_OFF_ENCRYPTION_KDF, OCA_KDF_SP800_108_HMAC_SHA256);
    put_u16(g_body + OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT, 3u);

    if (argc == 4) {
        g_changing_field      = g_body + strtoul(argv[1], NULL, 0);
        g_reads_before_change = strtoul(argv[2], NULL, 0);
        g_later_value         = (uint16_t)strtoul(argv[3], NULL, 0);
    } else if (argc != 1) {
        return 2;
    }

    g_callbacks.hash            = fixed_hash;
    g_callbacks.decrypt_payload = recording_decrypt;
    payload_record_t record;
    record.refusals = 0u;
    record.verdict  = 0u;
    const oca_result_t result = check_encrypted_payload(
        g_ciphertext, sizeof g_ciphertext, g_body, &g_callbacks, NULL, &record);
    printf("%s %u %u %u %u %u\n", oca_result_str(result), g_decrypt_calls,
           (unsigned)g_received.cipher, (unsigned)g_received.kdf,
           (unsigned)g_received.key_source, (unsigned)g_received.secret_select);
    return 0;
}
"""

# Calls input_key_status() on a manifest holding the given
# payload_encryption_control and encryption_shared_secret_select, with both
# outputs filled beforehand, and prints the result and the two outputs.
INPUT_KEY_PROBE = r"""
#include <stdio.h>
#include <stdlib.h>

#include "payload.c"

#include "oca_layout_classic.h"

#define FILLED 0xAAAAu

static uint8_t g_body[OCA_CLASSIC_BODY_SIZE];

static void put_u16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value & 0xFFu);
    p[1] = (uint8_t)(value >> 8);
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        return 2;
    }
    put_u16(g_body + OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL,
            (uint16_t)strtoul(argv[1], NULL, 0));
    put_u16(g_body + OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT,
            (uint16_t)strtoul(argv[2], NULL, 0));

    oca_key_source_t source        = FILLED;
    uint16_t         secret_select = FILLED;
    const oca_result_t result = input_key_status(g_body, &source, &secret_select);
    printf("%s %u %u\n", oca_result_str(result), (unsigned)source,
           (unsigned)secret_select);
    return 0;
}
"""

PRESHARED = oca_constants.ENCRYPTION_INPUT_KEY_SOURCE_PRESHARED
# The KEM-unwrapped DEK: a source the format defines and no build implements.
KEM_UNWRAPPED = 0b010

CONTROL = oca_constants.OFF_PAYLOAD_ENCRYPTION_CONTROL
KDF = oca_constants.OFF_ENCRYPTION_KDF
SECRET_SELECT = oca_constants.OFF_ENCRYPTION_SHARED_SECRET_SELECT

RECEIVED_FIELDS = ("result", "decrypt_calls", "cipher", "kdf", "key_source", "secret_select")

# What the probe's manifest names. The result is the probe callback's own
# failure, reported after it recorded its input.
CHECKED = {"result": "DECRYPT", "decrypt_calls": 1, "cipher": 0x01, "kdf": 0x0001,
           "key_source": PRESHARED, "secret_select": 3}
NOT_CALLED = {"decrypt_calls": 0, "cipher": 0, "kdf": 0, "key_source": 0, "secret_select": 0}


def encrypted_from(source: int) -> int:
    """A payload_encryption_control that marks the payload encrypted and names
    an input key source."""
    return (oca_constants.ENCRYPTION_CONTROL_ENCRYPTED_PAYLOAD_BIT
            | source << oca_constants.ENCRYPTION_INPUT_KEY_SOURCE_SHIFT)


# Each value a field can change to that the library refuses, and the refusal.
REFUSED_CHANGES = [
    pytest.param(KDF, 0x0002, "ALGORITHM_NOT_ENABLED", id="kdf-not-enabled"),
    pytest.param(KDF, 0x0009, "ALGORITHM_RESERVED", id="kdf-reserved"),
    pytest.param(CONTROL, encrypted_from(KEM_UNWRAPPED), "ALGORITHM_NOT_ENABLED",
                 id="key-source-not-enabled"),
    pytest.param(CONTROL, encrypted_from(0), "ALGORITHM_RESERVED", id="key-source-reserved"),
    pytest.param(SECRET_SELECT, 0, "ALGORITHM_RESERVED", id="slot-0"),
    pytest.param(SECRET_SELECT, 9, "ALGORITHM_RESERVED", id="slot-9"),
    pytest.param(SECRET_SELECT, 0xFFFF, "ALGORITHM_RESERVED", id="slot-0xffff"),
]

# A change the library would accept had it been there at the check: another
# slot the format names.
ACCEPTED_CHANGES = [pytest.param(SECRET_SELECT, 5, id="slot-5")]

CHANGES_AFTER_THE_CHECK = [
    *(pytest.param(*param.values[:2], id=param.id) for param in REFUSED_CHANGES),
    *ACCEPTED_CHANGES,
]

# Each decryption input field filled from a second read of the manifest, as an
# edit to payload.c, with the field that then changes, what it changes to and
# what the callback receives.
PLANTED_REREADS = [
    pytest.param(
        ("in.key_source     = key_source;",
         "in.key_source     = (oca_key_source_t)("
         "(oca_le_u16(body + OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL)"
         " & OCA_ENCRYPTION_INPUT_KEY_SOURCE_MASK)"
         " >> OCA_ENCRYPTION_INPUT_KEY_SOURCE_SHIFT);"),
        CONTROL, encrypted_from(KEM_UNWRAPPED), {"key_source": KEM_UNWRAPPED},
        id="key-source"),
    pytest.param(
        ("in.secret_select  = secret_select;",
         "in.secret_select  = oca_le_u16(body + OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT);"),
        SECRET_SELECT, 9, {"secret_select": 9},
        id="secret-slot"),
]


def build_probe(directory, name, source, lib_dir=LIB_DIR) -> str:
    """Compile a probe that includes payload.c, with the rest of the library,
    under the default configuration. Returns the program's path."""
    require_tools(C_COMPILER[0])
    gen = directory / "gen"
    gen.mkdir(exist_ok=True)
    (gen / "oca_config.h").write_text(default_header())
    probe = directory / f"{name}.c"
    probe.write_text(source)
    binary = directory / name
    sources = [os.path.join(lib_dir, entry) for entry in sorted(os.listdir(lib_dir))
               if entry.endswith(".c") and entry != PAYLOAD_SOURCE]
    built = subprocess.run(
        [*C_COMPILER, "-std=c99", "-Wall", "-Werror", "-pedantic", "-I", str(lib_dir),
         "-I", str(gen), str(probe), *sources, "-o", str(binary)],
        capture_output=True, text=True)
    assert built.returncode == 0, built.stderr
    return str(binary)


def decryption_input(probe, *change) -> dict:
    """The result, and what the callback received, with one field changing:
    its offset, how many reads see the manifest's value, and the later value.
    No change leaves the manifest as built."""
    printed = subprocess.run([probe, *(str(word) for word in change)],
                             capture_output=True, text=True, check=True)
    result, *numbers = printed.stdout.split()
    return dict(zip(RECEIVED_FIELDS, [result, *(int(number) for number in numbers)]))


def input_key(probe, control, secret_select) -> tuple[str, int, int]:
    """input_key_status()'s result, source and slot for a manifest."""
    printed = subprocess.run([probe, str(control), str(secret_select)],
                             capture_output=True, text=True, check=True)
    result, source, slot = printed.stdout.split()
    return result, int(source), int(slot)


@pytest.fixture(scope="module")
def reread_probe(tmp_path_factory):
    return build_probe(tmp_path_factory.mktemp("reread"), "reread", REREAD_PROBE)


@pytest.fixture(scope="module")
def input_key_probe(tmp_path_factory):
    return build_probe(tmp_path_factory.mktemp("input_key"), "input_key", INPUT_KEY_PROBE)


def test_the_callback_receives_what_the_manifest_names(reread_probe):
    assert decryption_input(reread_probe) == CHECKED


@pytest.mark.parametrize("offset, later", CHANGES_AFTER_THE_CHECK)
def test_a_field_that_changes_after_its_check_reaches_the_callback_as_checked(
        reread_probe, offset, later):
    """The field's first read is its check. Every later read sees another
    value, and the callback must not."""
    assert decryption_input(reread_probe, offset, 1, later) == CHECKED


@pytest.mark.parametrize("offset, later, refusal", REFUSED_CHANGES)
def test_a_field_that_changes_before_its_check_is_refused(
        reread_probe, offset, later, refusal):
    """The test above is only worth having if the changing reader reaches the
    library's own reads, so the check itself is shown the later value."""
    assert decryption_input(reread_probe, offset, 0, later) \
        == {"result": refusal, **NOT_CALLED}


@pytest.mark.parametrize("edit, offset, later, received", PLANTED_REREADS)
def test_a_decryption_input_read_from_the_manifest_again_is_noticed(
        tmp_path, edit, offset, later, received):
    """The probe is only worth having if it notices a second read, so each is
    planted in a copy of the library."""
    lib = tmp_path / "lib"
    shutil.copytree(LIB_DIR, lib, ignore=shutil.ignore_patterns("scripts"))
    path = lib / PAYLOAD_SOURCE
    text = path.read_text()
    assert text.count(edit[0]) == 1
    path.write_text(text.replace(edit[0], edit[1]))
    probe = build_probe(tmp_path, "reread", REREAD_PROBE, lib_dir=lib)
    assert decryption_input(probe, offset, 1, later) == {**CHECKED, **received}


@pytest.mark.parametrize("slot", range(oca_constants.ENCRYPTION_SHARED_SECRET_SELECT_FIRST,
                                       oca_constants.ENCRYPTION_SHARED_SECRET_SELECT_LAST + 1))
def test_an_accepted_input_key_is_returned_as_checked(input_key_probe, slot):
    assert input_key(input_key_probe, encrypted_from(PRESHARED), slot) \
        == ("OK", PRESHARED, slot)


@pytest.mark.parametrize("control, secret_select, refusal", [
    pytest.param(encrypted_from(KEM_UNWRAPPED), 3, "ALGORITHM_NOT_ENABLED",
                 id="source-not-enabled"),
    pytest.param(encrypted_from(0), 3, "ALGORITHM_RESERVED", id="no-source"),
    pytest.param(encrypted_from(0b011), 3, "ALGORITHM_RESERVED", id="two-sources"),
    pytest.param(encrypted_from(0b111), 3, "ALGORITHM_RESERVED", id="every-source"),
    pytest.param(encrypted_from(PRESHARED), 0, "ALGORITHM_RESERVED", id="slot-0"),
    pytest.param(encrypted_from(PRESHARED), 9, "ALGORITHM_RESERVED", id="slot-9"),
    pytest.param(encrypted_from(PRESHARED), 0x100, "ALGORITHM_RESERVED", id="slot-0x100"),
    pytest.param(encrypted_from(PRESHARED), 0xFFFF, "ALGORITHM_RESERVED", id="slot-0xffff"),
])
def test_a_refused_input_key_returns_no_source_and_no_slot(
        input_key_probe, control, secret_select, refusal):
    """Both outputs hold a value the format reserves after a refusal, so a
    caller that goes on regardless hands a callback nothing it has a case for."""
    assert input_key(input_key_probe, control, secret_select) == (refusal, 0, 0)
