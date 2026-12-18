# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
"""The reference verifier refuses what the library would never hand it.

openssl_verify_signature(), the harness's verify_signature callback, verifies a
classical signature against the digest it is handed, and reads a raw key and a
raw signature at the length the library validated. The library hands it only
the digest its algorithm signs, at that hash's length, and only a raw value of
the algorithm's exact length. The callback's own refusals of anything else are
therefore never reached through the library. Integrators copy this callback,
and a copy may be called by code that checks less.

These tests call the callback directly. A probe built on it takes a key, a
signature and a message, and prints the callback's result. Each key is a
committed development key, and each signature is made here with `cryptography`.
"""

from __future__ import annotations

import hashlib
import os
import subprocess

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from oca_fixtures import openssl_requirement
from oca_fixtures.build_config import PROJECT_ROOT, VALIDATOR_DIR
from oca_fixtures.generator import LIB_DIR, REQUIRE_VALIDATOR_ENV, default_header, require_tools
from oca_fixtures.toolchain import C_COMPILER

HARNESS_DIR = os.path.join(VALIDATOR_DIR, "test")
KEYS = os.path.join(PROJECT_ROOT, "tests", "signing_keys")

SHA2_256 = 0x01
SHA2_384 = 0x02
SHA2_512 = 0x03
HASHLIB = {SHA2_256: hashlib.sha256, SHA2_384: hashlib.sha384}

REGION = bytes(range(200))
NO_DIGEST = "-"

# Calls openssl_verify_signature() on a raw classical key and signature, and
# prints the result's name. The arguments are the primitive type; the key as
# hex and its length; the signature as hex and its length; the signed region as
# hex; then the digest as hex or "-" for none, its length and its hash type.
# Each length is given apart from its bytes so that a test can state a length
# the bytes do not have. Every buffer is longer than any length a test states,
# and each blob's field is its whole buffer.
PROBE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "openssl_crypto.h"

#define DIGEST_BUFFER_SIZE 64u

static size_t from_hex(const char *text, uint8_t *out, size_t capacity)
{
    size_t count = 0u;
    unsigned value = 0u;
    while (count < capacity && sscanf(text + 2u * count, "%2x", &value) == 1) {
        out[count++] = (uint8_t)value;
    }
    return count;
}

int main(int argc, char **argv)
{
    static uint8_t key[512];
    static uint8_t signature[512];
    static uint8_t region[256];
    static uint8_t digest[DIGEST_BUFFER_SIZE];
    if (argc != 10) {
        return 2;
    }

    oca_crypto_blob_t key_blob;
    memset(&key_blob, 0, sizeof key_blob);
    (void)from_hex(argv[2], key, sizeof key);
    key_blob.bytes          = key;
    key_blob.length         = strtoul(argv[3], NULL, 0);
    key_blob.field_length   = sizeof key;
    key_blob.kind           = OCA_BLOB_PUBLIC_KEY;
    key_blob.encoding       = OCA_ENCODING_RAW;
    key_blob.primitive_type = (oca_primitive_type_t)strtoul(argv[1], NULL, 0);
    key_blob.key_algorithm  = OCA_KEY_ALGO_CLASSIC;

    oca_crypto_blob_t signature_blob = key_blob;
    (void)from_hex(argv[4], signature, sizeof signature);
    signature_blob.bytes        = signature;
    signature_blob.length       = strtoul(argv[5], NULL, 0);
    signature_blob.field_length = sizeof signature;
    signature_blob.kind         = OCA_BLOB_SIGNATURE;

    oca_signed_message_t message;
    memset(&message, 0, sizeof message);
    message.region     = region;
    message.region_len = from_hex(argv[6], region, sizeof region);
    if (key_blob.length > sizeof key || signature_blob.length > sizeof signature) {
        return 2;
    }
    if (strcmp(argv[7], "-") != 0) {
        const size_t digest_len = strtoul(argv[8], NULL, 0);
        if (digest_len > sizeof digest) {
            return 2;
        }
        (void)from_hex(argv[7], digest, sizeof digest);
        message.digest      = digest;
        message.digest_len  = digest_len;
        message.digest_type = (oca_hash_type_t)strtoul(argv[9], NULL, 0);
    }

    printf("%s\n", oca_result_str(
        openssl_verify_signature(&signature_blob, &key_blob, &message)));
    return 0;
}
"""


class Signer:
    """One classical algorithm: its primitive type, the hash it signs a digest
    of, and its raw public key and raw signature over REGION."""

    def __init__(self, primitive, hash_type, key_file):
        self.primitive = primitive
        self.hash_type = hash_type
        with open(os.path.join(KEYS, key_file), "rb") as handle:
            private_key = serialization.load_pem_private_key(handle.read(), password=None)
        if isinstance(private_key, ec.EllipticCurvePrivateKey):
            self.public_key, self.signature = raw_ecdsa(private_key, hash_type)
        else:
            self.public_key, self.signature = raw_rsa(private_key)

    @property
    def digest(self) -> bytes:
        return HASHLIB[self.hash_type](REGION).digest()

    @property
    def other_hash_type(self) -> int:
        return SHA2_256 + SHA2_384 - self.hash_type


def raw_ecdsa(private_key, hash_type):
    """An uncompressed point, and r then s at the curve's coordinate width."""
    digest = {SHA2_256: hashes.SHA256, SHA2_384: hashes.SHA384}[hash_type]
    width = (private_key.curve.key_size + 7) // 8
    r, s = decode_dss_signature(private_key.sign(REGION, ec.ECDSA(digest())))
    point = private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return point, r.to_bytes(width, "big") + s.to_bytes(width, "big")


def raw_rsa(private_key):
    """A big-endian modulus then a 4-byte exponent, and the PKCS#1 v1.5
    signature."""
    numbers = private_key.public_key().public_numbers()
    width = (private_key.key_size + 7) // 8
    return (numbers.n.to_bytes(width, "big") + numbers.e.to_bytes(4, "big"),
            private_key.sign(REGION, padding.PKCS1v15(), hashes.SHA256()))


SIGNERS = {
    "rsa-3072": Signer(0x01, SHA2_256, "rsa_private_key.f4.pem"),
    "ecdsa-p256": Signer(0x05, SHA2_256, "ec_private_key.pem"),
    "ecdsa-p384": Signer(0x06, SHA2_384, "ec_p384_private_key.pem"),
}
EVERY_SIGNER = sorted(SIGNERS)

# Each digest length a test states that is not the hash's own: none, one byte
# short, one byte over, the other hash's, and a whole hash field.
WRONG_LENGTHS = [pytest.param(name, length, id=f"{name}-as-{length}")
                 for name in EVERY_SIGNER
                 for length in sorted({0, len(SIGNERS[name].digest) - 1,
                                       len(SIGNERS[name].digest) + 1, 32, 48, 64}
                                      - {len(SIGNERS[name].digest)})]


@pytest.fixture(scope="module")
def probe(tmp_path_factory) -> str:
    """The probe, linked with the harness's OpenSSL backend and the library
    under the default configuration. Returns the program's path."""
    require_tools(C_COMPILER[0], "pkg-config")
    reason = openssl_requirement.too_old_reason()
    if reason is not None:
        if os.environ.get(REQUIRE_VALIDATOR_ENV):
            pytest.fail(f"{reason} ({REQUIRE_VALIDATOR_ENV} is set)")
        pytest.skip(reason)

    directory = tmp_path_factory.mktemp("reference-verifier")
    gen = directory / "gen"
    gen.mkdir()
    (gen / "oca_config.h").write_text(default_header())
    source = directory / "probe.c"
    source.write_text(PROBE)
    binary = directory / "probe"
    library = [os.path.join(LIB_DIR, entry) for entry in sorted(os.listdir(LIB_DIR))
               if entry.endswith(".c")]
    built = subprocess.run(
        [*C_COMPILER, "-std=c99", "-Wall", "-Werror", "-pedantic",
         "-I", LIB_DIR, "-I", str(gen), "-I", HARNESS_DIR,
         *openssl_requirement.pkg_config_flags("--cflags"),
         str(source), os.path.join(HARNESS_DIR, "openssl_crypto.c"), *library,
         *openssl_requirement.pkg_config_flags("--libs"), "-o", str(binary)],
        capture_output=True, text=True)
    assert built.returncode == 0, built.stderr
    return str(binary)


def verdict(probe, signer, digest=None, digest_len=None, digest_type=None,
            region=REGION, key_len=None, signature_len=None) -> str:
    """The callback's result for a signer's key and signature over a region,
    with the digest it is handed, or none. A length left out is the length of
    its bytes."""
    if digest is None:
        handed = [NO_DIGEST, "0", "0"]
    else:
        handed = [digest.hex(),
                  str(len(digest) if digest_len is None else digest_len),
                  str(signer.hash_type if digest_type is None else digest_type)]
    result = subprocess.run(
        [probe, str(signer.primitive),
         signer.public_key.hex(),
         str(len(signer.public_key) if key_len is None else key_len),
         signer.signature.hex(),
         str(len(signer.signature) if signature_len is None else signature_len),
         region.hex(), *handed], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


@pytest.mark.parametrize("name", EVERY_SIGNER)
def test_the_signature_verifies_from_its_digest_and_from_the_region(probe, name):
    """The vectors are sound on both paths, so each refusal below comes from
    the one thing its test changes."""
    signer = SIGNERS[name]
    assert verdict(probe, signer, signer.digest) == "OK"
    assert verdict(probe, signer) == "OK"


@pytest.mark.parametrize("name", EVERY_SIGNER)
def test_a_digest_of_other_bytes_is_refused(probe, name):
    signer = SIGNERS[name]
    other = HASHLIB[signer.hash_type](REGION + b"\x00").digest()
    assert verdict(probe, signer, other) == "SIGNATURE"
    assert verdict(probe, signer, region=REGION + b"\x00") == "SIGNATURE"


@pytest.mark.parametrize("name, length", WRONG_LENGTHS)
def test_a_digest_of_another_length_is_refused(probe, name, length):
    """The digest is the right one and is named as the right hash. Only the
    length the caller states is wrong. OpenSSL refuses such a length itself
    once it is told the signature's hash, so this holds what the callback
    returns and not which of the two refused."""
    signer = SIGNERS[name]
    assert verdict(probe, signer, signer.digest, digest_len=length) == "SIGNATURE"


@pytest.mark.parametrize("name", EVERY_SIGNER)
def test_the_right_digest_named_as_the_other_hash_is_refused(probe, name):
    """The bytes and the length are the ones the signature is over. A caller
    that names them as the other hash has not checked which hash it computed,
    so the callback does not verify against them."""
    signer = SIGNERS[name]
    assert verdict(probe, signer, signer.digest,
                   digest_type=signer.other_hash_type) == "SIGNATURE"


@pytest.mark.parametrize("name", EVERY_SIGNER)
def test_the_other_hashs_digest_is_refused(probe, name):
    """A true digest of the region under the hash the signature is not over,
    stated at its own length and type."""
    signer = SIGNERS[name]
    other = HASHLIB[signer.other_hash_type](REGION).digest()
    assert verdict(probe, signer, other, digest_type=signer.other_hash_type) == "SIGNATURE"


@pytest.mark.parametrize("name", EVERY_SIGNER)
@pytest.mark.parametrize("digest_type", [0x00, SHA2_512, 0xFF])
def test_a_digest_of_a_hash_the_backend_does_not_compute_is_refused(probe, name, digest_type):
    """The reserved value, a hash the format defines and this backend leaves
    out, and a value past the format's list."""
    signer = SIGNERS[name]
    assert verdict(probe, signer, signer.digest, digest_type=digest_type) == "SIGNATURE"


# How a stated length differs from the true one.
WRONG_BLOB_LENGTHS = [pytest.param(name, how, id=f"{name}-{how}")
                      for name in EVERY_SIGNER
                      for how in ("none", "one-short", "one-over", "half")]


def stated_length(true_length: int, how: str) -> int:
    """A length that is not the true one."""
    return {"none": 0, "one-short": true_length - 1, "one-over": true_length + 1,
            "half": true_length // 2}[how]


@pytest.mark.parametrize("name, how", WRONG_BLOB_LENGTHS)
def test_a_raw_key_of_another_length_is_refused(probe, name, how):
    """The whole key is in the field. Only the length the caller states is
    wrong, so a callback that read the key by its field would accept it."""
    signer = SIGNERS[name]
    stated = stated_length(len(signer.public_key), how)
    assert verdict(probe, signer, signer.digest, key_len=stated) == "SIGNATURE"
    assert verdict(probe, signer, key_len=stated) == "SIGNATURE"


@pytest.mark.parametrize("name, how", WRONG_BLOB_LENGTHS)
def test_a_raw_signature_of_another_length_is_refused(probe, name, how):
    """The same for the signature."""
    signer = SIGNERS[name]
    stated = stated_length(len(signer.signature), how)
    assert verdict(probe, signer, signer.digest, signature_len=stated) == "SIGNATURE"
    assert verdict(probe, signer, signature_len=stated) == "SIGNATURE"
