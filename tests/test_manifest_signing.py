#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.

import pytest
import unittest.mock
import os
import subprocess
import sys
import textwrap

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from tt_boot_manifest.utils import load_config, convert_to_int
from tt_boot_manifest.manifest_signing import *
from tt_boot_manifest.pack_images_constants import *
from oca_fixtures import ECC_P256_KEY_PATH, ECC_P384_KEY_PATH, ML_DSA_87_KEY_PATH
from oca_fixtures import fake_kms

# Repo root, so the -O subprocesses below resolve the installed package the same
# way the test session does.
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def load_default_config() -> dict:
    """Minimal signing config (inlined; previously loaded from a packing YAML)."""
    return {
        'primary': {
            'manifest': {
                # "TBL1" — a BL1 manifest, exercising the BL1-must-use-RSA restriction.
                'manifest_identifier': 0x314c4254,
                'boot_arguments': {'secure_boot': 1},
                'signature_type': 1,  # 1: RSA, 2: ECDSA
                'signing_authority': 'local',
                'signing_key_name': 'test_dev_rom_key_0',
                'signing_key_id': '1234567890',
                'signing_key_file': '$ROOT/tests/signing_keys/rsa_private_key.f4.pem',
            }
        }
    }


dummy_message_to_sign = b'Hello Tenstorrent. This is is a test message we will sign \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'

# Testing Only Keys - Loaded from Environment Variables
# Set these in your environment before running AWS tests:
#   export AWS_KMS_TEST_ECC_0="your-ecc-key-id"
#   export AWS_KMS_TEST_RSA_0="your-rsa-key-id"
# The P-384 tests also need a key of spec ECC_NIST_P384, and skip without it:
#   export AWS_KMS_TEST_ECC_P384_0="your-p384-key-id"
AWS_KMS_TEST_ECC_0 = os.environ.get("AWS_KMS_TEST_ECC_0", "")
AWS_KMS_TEST_RSA_0 = os.environ.get("AWS_KMS_TEST_RSA_0", "")
AWS_KMS_TEST_ECC_P384_0 = os.environ.get("AWS_KMS_TEST_ECC_P384_0", "")



@pytest.fixture(autouse=True)
def validate_aws_env_vars(request):
    """Validate that required AWS KMS environment variables are set for AWS tests."""
    # Only run this validation for tests marked with 'aws'
    if 'aws' in [mark.name for mark in request.node.iter_markers()]:
        missing_vars = []

        if not AWS_KMS_TEST_ECC_0:
            missing_vars.append("AWS_KMS_TEST_ECC_0")
        if not AWS_KMS_TEST_RSA_0:
            missing_vars.append("AWS_KMS_TEST_RSA_0")

        if missing_vars:
            pytest.skip(
                f"Missing required environment variables: {', '.join(missing_vars)}\n"
                f"These are required for AWS KMS signing tests.\n"
                f"Please set them before running tests with '-m aws':\n"
                + "\n".join(f"  export {var}=<your-key-id>" for var in missing_vars)
            )


### General Tests ###

def test_prepare_signing_key_unknown_authority():
      test_config = load_default_config()
      test_manifest = test_config['primary']['manifest']
      test_manifest['signing_authority'] = 'unknown'
      secure_boot = 1
      with pytest.raises(ValueError, match="Unknown object type"):
          prepare_signing_key(test_manifest, secure_boot)

def test_signature_size_validation():
      test_config = load_default_config()
      test_manifest = test_config['primary']['manifest']
      signing_key = prepare_signing_key(test_manifest, 1)

      # Test oversized signature
      signing_key.signature_bytes = b'x' * (SIGNATURE_FIELD_SIZE + 1)
      with pytest.raises(ValueError, match="Invalid signature length"):
          signing_key.validate_signature_size()

def test_check_rsa_private_key_invalid():
      # Test with wrong key type
      ec_key = ec.generate_private_key(ec.SECP256R1())

      with pytest.raises(AssertionError):
          check_rsa_private_key(ec_key)

def test_check_ec_private_key_invalid():
    # Test with wrong key type
    rsa_key = rsa.generate_private_key(65537, 2048)

    with pytest.raises(AssertionError):
        check_ec_private_key(rsa_key, ec.SECP256R1)

EC_CURVES = [(ec.SECP256R1, ec.SECP384R1), (ec.SECP384R1, ec.SECP256R1)]

@pytest.mark.parametrize("curve, other_curve", EC_CURVES)
def test_check_ec_private_key_wrong_curve(curve, other_curve):
    key = ec.generate_private_key(curve())

    check_ec_private_key(key, curve)
    with pytest.raises(AssertionError):
        check_ec_private_key(key, other_curve)

@pytest.mark.parametrize("curve, other_curve", EC_CURVES)
def test_check_ec_public_key_wrong_curve(curve, other_curve):
    key = ec.generate_private_key(curve()).public_key()

    check_ec_public_key(key, curve)
    with pytest.raises(AssertionError):
        check_ec_public_key(key, other_curve)

def test_check_ec_public_key_invalid():
    rsa_key = rsa.generate_private_key(65537, 2048).public_key()

    with pytest.raises(AssertionError):
        check_ec_public_key(rsa_key, ec.SECP256R1)

def test_the_ec_key_checks_have_no_default_curve():
    """Each check is told the curve it holds a key to. With a default, a call
    that forgot the curve would pass a P-256 key where another was meant."""
    key = ec.generate_private_key(ec.SECP256R1())

    with pytest.raises(TypeError):
        check_ec_private_key(key)
    with pytest.raises(TypeError):
        check_ec_public_key(key.public_key())

### Local Signing Tests #####

def test_no_signing_key_operations():
    test_config = load_default_config()
    test_manifest = test_config['primary']['manifest']
    secure_boot = 0
    no_key = prepare_signing_key(test_manifest, secure_boot)

    assert isinstance(no_key, NoSigningKey)
    assert no_key.sign_data(dummy_message_to_sign) == bytearray()
    assert no_key.verify_signature(dummy_message_to_sign) == True

def test_prepare_signing_key_local_rsa():
    test_config = load_default_config()
    test_manifest = test_config['primary']['manifest']
    secure_boot = convert_to_int(test_manifest['boot_arguments']['secure_boot'])
    local_signing_key = prepare_signing_key(test_manifest, secure_boot)
    assert isinstance(local_signing_key, LocalKey)
    assert local_signing_key.name == 'test_dev_rom_key_0'
    assert local_signing_key.signature_type == 1
    assert local_signing_key.signing_authority == 'local'
    assert local_signing_key.signature_digest == b''
    assert local_signing_key.public_key_bytes == \
    (b'\xa3\xdf\xd9\xa80\x1d\xfa\xbaDkI\x04t_\x0b\xb3\xa9\xc0\x8fcm\xc9\xb5\xf2'
    +  b'\x02bv\xab\xf4|R\x1aW\xdd\x80\xc1#\x98\xcb\xb0\xe7\xf4\x1b>\x14HW;8\xd9\xacF'
    +  b'\xcb\x8c\xbb\x1eXl<\xd2\xc66\x97\x04\x1aC\xc8\x93\n\xffG\x0eQDi\x94M\x993N'
    +  b'\x9dnL\x97<\x7f\xd1\xfdc\x0c\x0c\xb4_\x15\xa9\xb7\xb2\xc9\xab\xa4'
    +  b'\x9c\x81\xecW0\xb8\x99\xb8\xc5\xd8\x81\xc7\x95\xf8\x98_\xeaB\x197'
    +  b'\x88\x1e\xe8\x81\xf2\xeaVE\x86\xea\xceg\x97\xa0\xd4h\xfb;M\xa5lg-x'
    +  b'D\xac\xef\xa1CSa\xf3k7z_\x1bRjt.L{\xfbR\xecfU(\x1a\x04\xfd\xd3\xda>\xf0'
    +  b"\x86%\xae\x1f\xcc'\x85F-\xfe\xfd\xd3\xea\x05_\xad\xd2\xfcx\x01\x95\xce\n\x83"
    +  b'm\xd0\xab7^L\x98\xbe\x1e\x95\x9d\xb8\x1b\xe5\xba\xad\xeb\x90\xf4<'
    +  b'\xb5\xe2;\xca\xa15\xa0\xb5A\xdb4\x0b\xb0y=\xbe\xd5\x8a\xd6\x97'
    +  b'\xc0\xb1\x0b\xe9\xcc:\xfc4$\xa0|\xc9\x82O \x1de\xb2\x16?D\x98\x18\x0c'
    +  b'M-\x8d\xa2Ct*O_\xbe\x9f\xdb\x8f`\x96<a\xab\xc5\x11k\xc1|\x0f\x9f\xedX\x02'
    +  b'\x87\xec\xceL\xe8h\xfe\x137\xeb\xea\x00\xef\xa0\x04\x03\x84\x19+\x03'
    +  b'\x18\xc0Cutq\xba.}\x10\xcf\xd9i.2wBFyWOP\x16\\v\x80a9\xe3K#\x1e'
    +  b'\x8f\xbd\x18\x97\x97hM\xec\xcduI\x8c\xd5\xca\x01L\xe6\xcf\x05y'
    +  b'\x90\xc5\x9b\xa7y\xac\xd5\xa2\xaf\xf598a\x88}\xf0\x1e\xb9|\x19')


def test_prepare_signing_key_local_ecc():
    test_config = load_default_config()
    test_manifest = test_config['primary']['manifest']
    # override defaults for ECC key and signature type
    test_manifest['signing_key_file'] = "$ROOT/tests/signing_keys/ec_private_key.pem"
    test_manifest['signature_type'] = ManifestSignatureType.ECC_P_256.value
    test_manifest['signing_key_name'] = "ecdsa_test_key"
    # Mark the manifest as being for BL2 to get around ECC signing restrictions
    test_manifest['manifest_identifier'] = 0x324c4254
    secure_boot = convert_to_int(test_manifest['boot_arguments']['secure_boot'])
    local_signing_key = prepare_signing_key(test_manifest, secure_boot)
    assert local_signing_key.name == 'ecdsa_test_key'
    assert local_signing_key.signature_type == ManifestSignatureType.ECC_P_256.value
    assert local_signing_key.signing_authority == 'local'
    assert local_signing_key.signature_digest == b''
    assert local_signing_key.public_key_bytes == \
    (b'\xb0\x76\x05\xe4\x3a\xf7\x50\xb3\xde\x79\xe3\x17\xad\xb8\xde\x07\x76\xda'
    + b'\x58\x8b\xe3\x45\xfe\x63\x08\x17\x46\xdc\xb1\xc1\x8f\xf0\x42\x8f\x38\x32'
    + b'\xf9\x87\x87\x65\x33\xdf\xb8\x08\xa0\x8e\x24\x12\xe4\xd4\xbc\xaa\xfe\xb1'
    + b'\x24\xad\x81\x23\x2f\x42\x0b\x0a\x22\x61')



def test_generate_verified_signature_local_rsa():
    test_config = load_default_config()
    test_manifest = test_config['primary']['manifest']
    secure_boot = convert_to_int(test_manifest['boot_arguments']['secure_boot'])
    local_signing_key = prepare_signing_key(test_manifest, secure_boot)
    signature = local_signing_key.generate_verified_signature(dummy_message_to_sign)
    assert len(signature) == 384


def test_generate_verified_signature_local_ecc():
    test_config = load_default_config()
    test_manifest = test_config['primary']['manifest']
    # override defaults for ECC key and signature type
    test_manifest['signing_key_file'] = "$ROOT/tests/signing_keys/ec_private_key.pem"
    test_manifest['signature_type'] = ManifestSignatureType.ECC_P_256.value
    test_manifest['signing_key_name'] = "ecdsa_test_key"
    # Mark the manifest as being for BL2 to get around ECC signing restrictions
    test_manifest['manifest_identifier'] = 0x324c4254
    secure_boot = convert_to_int(test_manifest['boot_arguments']['secure_boot'])
    local_signing_key = prepare_signing_key(test_manifest, secure_boot)
    signature = local_signing_key.generate_verified_signature(dummy_message_to_sign)
    assert len(signature) == 64


def test_verify_signature_without_signing():
    test_config = load_default_config()
    test_manifest = test_config['primary']['manifest']
    signing_key = prepare_signing_key(test_manifest, 1)

    # Try to verify without having a signature
    with pytest.raises(TypeError):
        signing_key.verify_signature(dummy_message_to_sign)

def test_digest_message():
    test_config = load_default_config()
    test_manifest = test_config['primary']['manifest']
    signing_key = prepare_signing_key(test_manifest, 1)

    signing_key.digest_message(dummy_message_to_sign)
    assert len(signing_key.signature_digest) == 32  # SHA256 digest size
    assert signing_key.signature_digest != b''

### ECDSA P-384 Local Signing Tests #####

ECC_P_384 = ManifestSignatureType.ECC_P_384.value

# RFC 6979 appendix A.2.6: the P-384 key, and its signature over "sample" with
# SHA-384.
RFC_6979_P384_PRIVATE_KEY = int(
    "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA"
    "9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5", 16)
RFC_6979_P384_PUBLIC_KEY = bytes.fromhex(
    "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E"
    "06AAE5286B300C64DEF8F0EA9055866064A254515480BC13"
    "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9"
    "F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720")
RFC_6979_P384_SHA384_SAMPLE_SIGNATURE = bytes.fromhex(
    "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA7"
    "3D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46"
    "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526"
    "203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8")


def _ecdsa_manifest(signature_type, key_file) -> dict:
    """A signing config for an ECDSA key.

    The BL2 identifier sidesteps the BL1-must-use-RSA rule, which is not what
    these tests are about."""
    manifest = load_default_config()['primary']['manifest']
    manifest.update({
        'manifest_identifier': 0x324c4254,
        'signature_type': signature_type,
        'signing_key_name': 'ecdsa_test_key',
        'signing_key_file': str(key_file),
    })
    return manifest


def _ecdsa_signature_valid(public_key, signature: bytes, message: bytes, digest) -> bool:
    """Whether `signature`, as r || s, is a valid ECDSA signature over `message`
    hashed with `digest`, checked independently of the signing layer."""
    half = len(signature) // 2
    der = encode_dss_signature(int.from_bytes(signature[:half], 'big'),
                               int.from_bytes(signature[half:], 'big'))
    try:
        public_key.verify(der, message, ec.ECDSA(digest()))
    except InvalidSignature:
        return False
    return True


def test_prepare_signing_key_local_ecc_p384():
    signing_key = prepare_signing_key(_ecdsa_manifest(ECC_P_384, ECC_P384_KEY_PATH), 1)
    assert isinstance(signing_key, LocalKey)
    assert signing_key.signature_type == ECC_P_384
    assert isinstance(signing_key.public_key.curve, ec.SECP384R1)
    numbers = signing_key.public_key.public_numbers()
    assert signing_key.public_key_bytes == \
        numbers.x.to_bytes(48, 'big') + numbers.y.to_bytes(48, 'big')


def test_generate_verified_signature_local_ecc_p384():
    """The signature is r || s, 48 bytes each, over a SHA-384 digest of the
    message, and checks out independently of the layer that produced it."""
    signing_key = prepare_signing_key(_ecdsa_manifest(ECC_P_384, ECC_P384_KEY_PATH), 1)
    signature = signing_key.generate_verified_signature(dummy_message_to_sign)

    assert len(signature) == 96
    assert _ecdsa_signature_valid(signing_key.public_key, signature,
                                  dummy_message_to_sign, hashes.SHA384)


def test_ecc_p384_signature_rejects_anything_else():
    """The same check fails for a tampered message, another key, and SHA-256 in
    place of SHA-384, so the positive test above is pinned to the digest the
    format names for this type."""
    signing_key = prepare_signing_key(_ecdsa_manifest(ECC_P_384, ECC_P384_KEY_PATH), 1)
    signature = signing_key.generate_verified_signature(dummy_message_to_sign)
    public_key = signing_key.public_key

    tampered = bytearray(dummy_message_to_sign)
    tampered[0] ^= 0x01
    other_key = ec.generate_private_key(ec.SECP384R1()).public_key()

    assert not _ecdsa_signature_valid(public_key, signature, bytes(tampered), hashes.SHA384)
    assert not _ecdsa_signature_valid(other_key, signature, dummy_message_to_sign,
                                      hashes.SHA384)
    assert not _ecdsa_signature_valid(public_key, signature, dummy_message_to_sign,
                                      hashes.SHA256)


def test_ecc_p384_matches_the_rfc_6979_vector(tmp_path):
    """Signing the RFC's message with the RFC's key gives the RFC's r and s.
    That holds the curve, the digest and the deterministic nonce to the
    standard without a round trip through this code's own verifier."""
    key = ec.derive_private_key(RFC_6979_P384_PRIVATE_KEY, ec.SECP384R1())
    key_file = tmp_path / "rfc_6979_p384.pem"
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))

    signing_key = prepare_signing_key(_ecdsa_manifest(ECC_P_384, key_file), 1)

    assert signing_key.public_key_bytes == RFC_6979_P384_PUBLIC_KEY
    assert signing_key.generate_verified_signature(b"sample") == \
        RFC_6979_P384_SHA384_SAMPLE_SIGNATURE


def test_ecc_p384_signs_the_same_message_the_same_way():
    """Two keys built separately give one signature, so a P-384 manifest is
    reproducible."""
    signatures = {
        bytes(prepare_signing_key(_ecdsa_manifest(ECC_P_384, ECC_P384_KEY_PATH), 1)
              .generate_verified_signature(dummy_message_to_sign))
        for _ in range(2)}
    assert len(signatures) == 1


@pytest.mark.parametrize("signature_type,key_file,expected_curve", [
    (ManifestSignatureType.ECC_P_256.value, ECC_P384_KEY_PATH, "secp256r1"),
    (ManifestSignatureType.ECC_P_384.value, ECC_P256_KEY_PATH, "secp384r1"),
])
def test_an_ecdsa_type_refuses_a_key_on_another_curve(signature_type, key_file,
                                                      expected_curve):
    with pytest.raises(AssertionError, match=f"is not using the {expected_curve}"):
        prepare_signing_key(_ecdsa_manifest(signature_type, key_file), 1)


@pytest.mark.parametrize("key_file", [
    '$ROOT/tests/signing_keys/rsa_private_key.f4.pem', ML_DSA_87_KEY_PATH])
def test_ecc_p384_type_refuses_another_algorithms_key(key_file):
    with pytest.raises(AssertionError, match="not an EC private key"):
        prepare_signing_key(_ecdsa_manifest(ECC_P_384, key_file), 1)


### The aws authority's ECDSA requests, against a stand-in for KMS #####

def _private_key_from(key_file):
    with open(key_file, "rb") as handle:
        return serialization.load_pem_private_key(handle.read(), password=None)


def _kms_ecdsa_manifest(signature_type) -> dict:
    manifest = _ecdsa_manifest(signature_type, "")
    manifest.update({'signing_authority': 'aws', 'signing_key_id': 'stand-in-key-id'})
    return manifest


KMS_ECDSA_TYPES = [
    pytest.param(ManifestSignatureType.ECC_P_256.value, ECC_P256_KEY_PATH,
                 "ECDSA_SHA_256", hashes.SHA256, 32, id="p256"),
    pytest.param(ManifestSignatureType.ECC_P_384.value, ECC_P384_KEY_PATH,
                 "ECDSA_SHA_384", hashes.SHA384, 48, id="p384"),
]


@pytest.mark.parametrize("signature_type,key_file,algorithm,digest,width", KMS_ECDSA_TYPES)
def test_the_aws_authority_signs_ecdsa_with_the_types_digest(
        monkeypatch, signature_type, key_file, algorithm, digest, width):
    """KMS is sent the type's digest of the message, as a DIGEST, under the
    algorithm KMS names for the type. Its answer becomes r || s at the curve's
    width, and verifies independently of both."""
    kms = fake_kms.install(monkeypatch, _private_key_from(key_file))

    signing_key = prepare_signing_key(_kms_ecdsa_manifest(signature_type), 1)
    assert isinstance(signing_key, AWSKey)
    numbers = signing_key.public_key.public_numbers()
    assert signing_key.public_key_bytes == \
        numbers.x.to_bytes(width, 'big') + numbers.y.to_bytes(width, 'big')

    signature = signing_key.generate_verified_signature(dummy_message_to_sign)

    hasher = hashes.Hash(digest())
    hasher.update(dummy_message_to_sign)
    assert kms.sign_requests == [("DIGEST", algorithm, hasher.finalize())]
    assert len(signature) == 2 * width
    assert _ecdsa_signature_valid(signing_key.public_key, signature,
                                  dummy_message_to_sign, digest)


@pytest.mark.parametrize("signature_type,kms_key_file,expected_curve", [
    (ManifestSignatureType.ECC_P_256.value, ECC_P384_KEY_PATH, "secp256r1"),
    (ManifestSignatureType.ECC_P_384.value, ECC_P256_KEY_PATH, "secp384r1"),
])
def test_the_aws_authority_refuses_a_kms_key_on_another_curve(
        monkeypatch, signature_type, kms_key_file, expected_curve):
    """Refused when the key is fetched, before anything is sent to be signed."""
    kms = fake_kms.install(monkeypatch, _private_key_from(kms_key_file))
    with pytest.raises(AssertionError, match=f"is not using the {expected_curve}"):
        prepare_signing_key(_kms_ecdsa_manifest(signature_type), 1)
    assert kms.sign_requests == []


def _kms_key_of_type(signature_type) -> AWSKey:
    """An AWS key that holds a signature type and nothing else. No KMS is
    reached: the key is not fetched."""
    key = AWSKey.__new__(AWSKey)
    key.signature_type = signature_type
    return key


@pytest.mark.parametrize("signature_type, algorithm", [
    (ManifestSignatureType.RSA_3072.value, "RSASSA_PKCS1_V1_5_SHA_256"),
    (ManifestSignatureType.ECC_P_256.value, "ECDSA_SHA_256"),
    (ManifestSignatureType.ECC_P_384.value, "ECDSA_SHA_384"),
])
def test_the_aws_key_names_the_kms_algorithm_of_its_type(signature_type, algorithm):
    key = _kms_key_of_type(signature_type)
    key.get_signing_algorithm()
    assert key.signing_algorithm == algorithm


@pytest.mark.parametrize("signature_type", [
    ManifestSignatureType.ML_DSA_87.value, ManifestSignatureType.NO_SIGNATURE.value, 0x7F])
def test_the_aws_key_refuses_a_type_kms_cannot_sign(signature_type):
    """ML-DSA-87 is a supported type with no KMS algorithm; the other two are
    not signing types. prepare_signing_key() refuses each before it builds the
    key, and the key refuses again for a caller that builds one itself."""
    key = _kms_key_of_type(signature_type)
    with pytest.raises(ValueError,
                       match=f"Unsupported signing type {signature_type} for AWS KMS signing"):
        key.get_signing_algorithm()
    assert not hasattr(key, "signing_algorithm")


def test_the_stand_in_kms_refuses_what_kms_refuses():
    """The tests above lean on the stand-in refusing a wrong algorithm or
    digest, so that is held here: a stand-in that signed anything would let a
    wrong request pass."""
    kms = fake_kms.FakeKms(_private_key_from(ECC_P384_KEY_PATH))
    sha256, sha384 = b"\x00" * 32, b"\x00" * 48

    kms.sign("id", sha384, "DIGEST", "ECDSA_SHA_384")
    with pytest.raises(fake_kms.FakeKmsError, match="not valid for a key on secp384r1"):
        kms.sign("id", sha256, "DIGEST", "ECDSA_SHA_256")
    with pytest.raises(fake_kms.FakeKmsError, match="expected a 48-byte DIGEST"):
        kms.sign("id", sha256, "DIGEST", "ECDSA_SHA_384")
    with pytest.raises(fake_kms.FakeKmsError, match="expected a 48-byte DIGEST"):
        kms.sign("id", sha384, "RAW", "ECDSA_SHA_384")


def test_ecc_p384_refuses_the_reserved_hsm_authority():
    manifest = _ecdsa_manifest(ECC_P_384, ECC_P384_KEY_PATH)
    manifest['signing_authority'] = 'hsm'
    with pytest.raises(SigningError,
                       match="ECC_P_384 cannot be produced through the 'hsm'"):
        prepare_signing_key(manifest, 1)


### ML-DSA-87 Local Signing Tests #####

def _ml_dsa_manifest() -> dict:
    """A signing config for the committed ML-DSA-87 development key.

    The BL2 identifier sidesteps the BL1-must-use-RSA rule, which is not what
    these tests are about."""
    manifest = load_default_config()['primary']['manifest']
    manifest.update({
        'manifest_identifier': 0x324c4254,
        'signature_type': ManifestSignatureType.ML_DSA_87.value,
        'signing_key_name': 'ml_dsa_87_test_key',
        'signing_key_file': ML_DSA_87_KEY_PATH,
    })
    return manifest


def _ml_dsa_signature_valid(public_key_raw: bytes, signature: bytes, message: bytes,
                            context: bytes = None) -> bool:
    """Whether `signature` is a valid pure ML-DSA-87 signature over `message`
    under `context`, checked independently of the signing layer."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import mldsa

    public_key = mldsa.MLDSA87PublicKey.from_public_bytes(public_key_raw)
    try:
        public_key.verify(signature, message, context)
    except InvalidSignature:
        return False
    return True


def test_prepare_signing_key_local_ml_dsa_87():
    from cryptography.hazmat.primitives.asymmetric import mldsa

    signing_key = prepare_signing_key(_ml_dsa_manifest(), 1)
    assert isinstance(signing_key, LocalKey)
    assert signing_key.signature_type == ManifestSignatureType.ML_DSA_87.value
    assert isinstance(signing_key.public_key, mldsa.MLDSA87PublicKey)
    assert signing_key.public_key_bytes == signing_key.public_key.public_bytes_raw()
    assert len(signing_key.public_key_bytes) == ML_DSA_87_PUBLIC_KEY_SZ_BYTES


def test_generate_verified_signature_local_ml_dsa_87():
    """The signature is pure ML-DSA-87 over the message itself, with the empty
    context, and checks out independently of the layer that produced it."""
    signing_key = prepare_signing_key(_ml_dsa_manifest(), 1)
    signature = signing_key.generate_verified_signature(dummy_message_to_sign)

    assert len(signature) == ML_DSA_87_SIGNATURE_SZ_BYTES
    assert _ml_dsa_signature_valid(signing_key.public_key_bytes, signature,
                                   dummy_message_to_sign)


def test_ml_dsa_87_signature_rejects_anything_else():
    """The same check fails for a tampered message, another key, a pre-hashed
    message, and a non-empty context — so the positive test above is pinned to
    exactly the construction the format uses."""
    import hashlib

    from cryptography.hazmat.primitives.asymmetric import mldsa

    signing_key = prepare_signing_key(_ml_dsa_manifest(), 1)
    signature = signing_key.generate_verified_signature(dummy_message_to_sign)
    public_key_raw = signing_key.public_key_bytes

    tampered = bytearray(dummy_message_to_sign)
    tampered[0] ^= 0x01
    other_key_raw = mldsa.MLDSA87PrivateKey.generate().public_key().public_bytes_raw()

    assert not _ml_dsa_signature_valid(public_key_raw, signature, bytes(tampered))
    assert not _ml_dsa_signature_valid(other_key_raw, signature, dummy_message_to_sign)
    assert not _ml_dsa_signature_valid(public_key_raw, signature,
                                       hashlib.sha512(dummy_message_to_sign).digest())
    assert not _ml_dsa_signature_valid(public_key_raw, signature,
                                       dummy_message_to_sign, context=b"OCA")


def test_ml_dsa_87_type_refuses_another_algorithms_key():
    manifest = _ml_dsa_manifest()
    manifest['signing_key_file'] = '$ROOT/tests/signing_keys/rsa_private_key.f4.pem'
    with pytest.raises(AssertionError, match="not an ML-DSA-87 private key"):
        prepare_signing_key(manifest, 1)


def test_rsa_type_refuses_an_ml_dsa_87_key():
    manifest = load_default_config()['primary']['manifest']
    manifest['signing_key_file'] = ML_DSA_87_KEY_PATH
    with pytest.raises(AssertionError, match="not an RSA private key"):
        prepare_signing_key(manifest, 1)


@pytest.mark.parametrize("authority", ["aws", "hsm"])
def test_ml_dsa_87_refuses_every_authority_but_local(monkeypatch, authority):
    """Refused before the authority's key is built, so the `aws` case needs no
    boto3: blocking the import proves it is never reached."""
    monkeypatch.setitem(sys.modules, "boto3", None)
    manifest = _ml_dsa_manifest()
    manifest['signing_authority'] = authority
    with pytest.raises(SigningError,
                       match=f"ML_DSA_87 cannot be produced through the '{authority}'"):
        prepare_signing_key(manifest, 1)


def test_every_supported_signature_type_names_its_authorities():
    """Each supported type is checked against its own authorities, and every
    authority named is one prepare_signing_key() can build."""
    assert set(SUPPORTED_SIGNATURE_TYPES) == set(SIGNING_AUTHORITIES_BY_TYPE)
    assert SIGNING_AUTHORITIES_BY_TYPE[ManifestSignatureType.ML_DSA_87.value] == ("local",)
    for authorities in SIGNING_AUTHORITIES_BY_TYPE.values():
        assert authorities and set(authorities) <= {"local", "aws", "hsm"}


def test_every_supported_signature_type_has_a_scheme():
    """Each supported type states what it signs with. A type's authorities are
    read from its scheme: `local` always, and `aws` exactly when the scheme
    names a KMS algorithm. An ECDSA type's coordinate width is its curve's."""
    assert set(SIGNATURE_SCHEMES) == set(SIGNING_AUTHORITIES_BY_TYPE)
    for signature_type, scheme in SIGNATURE_SCHEMES.items():
        assert SIGNING_AUTHORITIES_BY_TYPE[signature_type] == (
            ("local", "aws") if scheme.kms_algorithm is not None else ("local",))
        if scheme.curve is None:
            assert scheme.coordinate_bytes == 0
            assert ecdsa_scheme(signature_type) is None
        else:
            assert scheme.coordinate_bytes == (scheme.curve().key_size + 7) // 8
            assert ecdsa_scheme(signature_type) is scheme


def test_a_type_with_no_scheme_is_not_ecdsa():
    assert ecdsa_scheme(ManifestSignatureType.NO_SIGNATURE.value) is None


def test_ml_dsa_87_has_no_message_digest():
    """Pure ML-DSA hashes inside the signature scheme; a digest computed here
    would be a pre-hash the format does not use."""
    signing_key = prepare_signing_key(_ml_dsa_manifest(), 1)
    with pytest.raises(SigningError, match="no message digest"):
        signing_key.digest_message(dummy_message_to_sign)


@pytest.mark.parametrize("length,valid", [
    (ML_DSA_87_SIGNATURE_SZ_BYTES, True),
    (ML_DSA_87_SIGNATURE_SZ_BYTES - 1, False),
    (ML_DSA_87_SIGNATURE_SZ_BYTES + 1, False),
    (SIGNATURE_FIELD_SIZE, False),
])
def test_ml_dsa_87_signature_size_is_exact(length, valid):
    signing_key = prepare_signing_key(_ml_dsa_manifest(), 1)
    signing_key.signature_bytes = b'x' * length
    if valid:
        signing_key.validate_signature_size()
    else:
        with pytest.raises(ValueError, match="Invalid signature length"):
            signing_key.validate_signature_size()


_UNSUPPORTED_ALGORITHM = UnsupportedAlgorithm("not supported by this backend.")


def _raise_unsupported_algorithm(*args, **kwargs):
    raise _UNSUPPORTED_ALGORITHM


def test_unsupported_algorithm_from_key_loading_propagates_unchanged(monkeypatch):
    """UnsupportedAlgorithm has more than one cause — a backend without ML-DSA, a
    key of an algorithm cryptography does not support at all — and the signing
    layer cannot tell which. It passes the exception through untouched for the
    caller, which knows what was asked for, to interpret."""
    import tt_boot_manifest.manifest_signing as manifest_signing_module

    monkeypatch.setattr(manifest_signing_module.serialization, "load_pem_private_key",
                        _raise_unsupported_algorithm)
    with pytest.raises(UnsupportedAlgorithm) as excinfo:
        prepare_signing_key(_ml_dsa_manifest(), 1)
    assert excinfo.value is _UNSUPPORTED_ALGORITHM


def test_ml_dsa_87_sizes_agree_with_the_layout_constants():
    """The signing layer's ML-DSA-87 sizes are the ones the manifest layout
    reserves and the validator checks."""
    from tt_boot_manifest.oca import constants as oca_consts

    assert ML_DSA_87_PUBLIC_KEY_SZ_BYTES == oca_consts.ML_DSA_87_PUBLIC_KEY_BYTES
    assert ML_DSA_87_SIGNATURE_SZ_BYTES == oca_consts.ML_DSA_87_SIGNATURE_BYTES


### AWS KMS Signing Tests #####

@pytest.mark.aws
def test_aws_credential_probe():
    aws_credentials_verify()

@pytest.mark.aws
def test_aws_credentials_verify_invalid():
    # Mock invalid credentials scenario
    from botocore.exceptions import ClientError

    with unittest.mock.patch('boto3.client') as mock_client:
        mock_sts = unittest.mock.Mock()
        mock_sts.get_caller_identity.side_effect = ClientError(
            {'Error': {'Code': 'InvalidUserID.NotFound'}},
            'GetCallerIdentity'
        )
        mock_client.return_value = mock_sts
        with pytest.raises(SigningError, match="credentials are invalid"):
            aws_credentials_verify()

@pytest.mark.aws
def test_aws_invalid_key_id():
    test_config = load_default_config()
    test_manifest = test_config['primary']['manifest']
    test_manifest['signing_key_id'] = 'invalid-key-id'
    test_manifest['signing_authority'] = 'aws'

    with pytest.raises(SigningError, match="unable to read public key"):
        prepare_signing_key(test_manifest, 1)


@pytest.mark.aws
def test_prepare_signing_key_kms_rsa():
    test_config = load_default_config()
    test_manifest = test_config['primary']['manifest']
    # overrides for test KMS RSA Key
    test_manifest['signing_key_file'] = ""
    test_manifest['signature_type'] = 1
    test_manifest['signing_authority'] = 'aws'
    test_manifest['signing_key_name'] = "kms_test_rsa_0"
    test_manifest['signing_key_id'] = AWS_KMS_TEST_RSA_0
    # Setup KMS RSA Key from updated manifest config
    secure_boot = convert_to_int(test_manifest['boot_arguments']['secure_boot'])
    kms_signing_key = prepare_signing_key(test_manifest, secure_boot)
    assert isinstance(kms_signing_key, AWSKey)
    assert kms_signing_key.name == 'kms_test_rsa_0'
    assert kms_signing_key.signature_type == 1
    assert kms_signing_key.signing_authority == 'aws'
    assert kms_signing_key.keyID == AWS_KMS_TEST_RSA_0
    assert kms_signing_key.signature_digest == b''
    assert len(kms_signing_key.public_key_bytes) == 384


@pytest.mark.aws
def test_generate_verified_signature_kms_rsa():
    test_config = load_default_config()
    test_manifest = test_config['primary']['manifest']
    # overrides for test KMS RSA Key
    test_manifest['signing_key_file'] = ""
    test_manifest['signature_type'] = 1
    test_manifest['signing_authority'] = 'aws'
    test_manifest['signing_key_name'] = "kms_test_rsa_0"
    test_manifest['signing_key_id'] = AWS_KMS_TEST_RSA_0
    # Setup KMS RSA Key from updated manifest config
    secure_boot = convert_to_int(test_manifest['boot_arguments']['secure_boot'])
    kms_signing_key = prepare_signing_key(test_manifest, secure_boot)
    signature = kms_signing_key.generate_verified_signature(dummy_message_to_sign)
    assert len(signature) == 384

@pytest.mark.aws
def test_generate_verified_signature_kms_dev_rsa_0():
    """Test signing with AWS_KMS_TEST_RSA_0 and verifying with release public key"""
    test_config = load_default_config()
    test_manifest = test_config['primary']['manifest']
    # overrides for dev KMS RSA Key
    test_manifest['signing_key_file'] = ""
    test_manifest['signature_type'] = 1
    test_manifest['signing_authority'] = 'aws'
    test_manifest['signing_key_name'] = "kms_rom_rsa_0"
    test_manifest['signing_key_id'] = AWS_KMS_TEST_RSA_0
    # Setup KMS RSA Key from updated manifest config
    secure_boot = convert_to_int(test_manifest['boot_arguments']['secure_boot'])
    kms_signing_key = prepare_signing_key(test_manifest, secure_boot)

    # Sign the dummy message using AWS KMS
    kms_signing_key.sign_data(dummy_message_to_sign)
    assert len(kms_signing_key.signature_bytes) == 384

    # Load the corresponding public key from the AWS key object
    # public_key_bytes contains raw modulus bytes, not ASN.1 encoded
    modulus = int.from_bytes(kms_signing_key.public_key_bytes, byteorder='big')
    public_numbers = rsa.RSAPublicNumbers(PUBLIC_EXPONENT, modulus)
    public_key = public_numbers.public_key()

    # Verify the signature using the loaded public key
    try:
        public_key.verify(
            kms_signing_key.signature,
            dummy_message_to_sign,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        signature_valid = True
    except Exception as e:
        signature_valid = False
        pytest.fail(f"Signature verification failed: {e}")

    assert signature_valid, "Signature verification should succeed"

@pytest.mark.aws
def test_prepare_signing_key_kms_ecc():
    test_config = load_default_config()
    test_manifest = test_config['primary']['manifest']
    # overrides for test KMS RSA Key
    test_manifest['signing_key_file'] = ""
    test_manifest['signature_type'] = ManifestSignatureType.ECC_P_256.value
    test_manifest['signing_authority'] = 'aws'
    test_manifest['signing_key_name'] = "kms_test_ecc_0"
    test_manifest['signing_key_id'] = AWS_KMS_TEST_ECC_0
    # Mark the manifest as being for BL2 to get around ECC signing restrictions
    test_manifest['manifest_identifier'] = 0x324c4254
    # Setup KMS RSA Key from updated manifest config
    secure_boot = convert_to_int(test_manifest['boot_arguments']['secure_boot'])
    kms_signing_key = prepare_signing_key(test_manifest, secure_boot)
    assert kms_signing_key.name == 'kms_test_ecc_0'
    assert kms_signing_key.signature_type == ManifestSignatureType.ECC_P_256.value
    assert kms_signing_key.signing_authority == 'aws'
    assert kms_signing_key.keyID == AWS_KMS_TEST_ECC_0
    assert kms_signing_key.signature_digest == b''
    assert len(kms_signing_key.public_key_bytes) ==  64


@pytest.mark.aws
def test_generate_verified_signature_kms_ecc():
    test_config = load_default_config()
    test_manifest = test_config['primary']['manifest']
    # overrides for test KMS RSA Key
    test_manifest['signing_key_file'] = ""
    test_manifest['signature_type'] = ManifestSignatureType.ECC_P_256.value
    test_manifest['signing_authority'] = 'aws'
    test_manifest['signing_key_name'] = "kms_test_ECC_0"
    test_manifest['signing_key_id'] = AWS_KMS_TEST_ECC_0
    # Mark the manifest as being for BL2 to get around ECC signing restrictions
    test_manifest['manifest_identifier'] = 0x324c4254
    # Setup KMS RSA Key from updated manifest config
    secure_boot = convert_to_int(test_manifest['boot_arguments']['secure_boot'])
    kms_signing_key = prepare_signing_key(test_manifest, secure_boot)
    signature = kms_signing_key.generate_verified_signature(dummy_message_to_sign)
    assert len(signature) == 64


def _kms_p384_manifest() -> dict:
    """A signing config for the live KMS P-384 test key. Skips without one."""
    if not AWS_KMS_TEST_ECC_P384_0:
        pytest.skip("Missing required environment variable: AWS_KMS_TEST_ECC_P384_0\n"
                    "Set it to the id of a KMS key of spec ECC_NIST_P384.")
    manifest = _ecdsa_manifest(ManifestSignatureType.ECC_P_384.value, "")
    manifest.update({'signing_authority': 'aws',
                     'signing_key_name': 'kms_test_ecc_p384_0',
                     'signing_key_id': AWS_KMS_TEST_ECC_P384_0})
    return manifest


@pytest.mark.aws
def test_prepare_signing_key_kms_ecc_p384():
    kms_signing_key = prepare_signing_key(_kms_p384_manifest(), 1)
    assert isinstance(kms_signing_key, AWSKey)
    assert kms_signing_key.signature_type == ManifestSignatureType.ECC_P_384.value
    assert kms_signing_key.keyID == AWS_KMS_TEST_ECC_P384_0
    assert len(kms_signing_key.public_key_bytes) == 96


@pytest.mark.aws
def test_generate_verified_signature_kms_ecc_p384():
    """KMS's own verify passes inside generate_verified_signature(); the check
    after it is independent of KMS."""
    kms_signing_key = prepare_signing_key(_kms_p384_manifest(), 1)
    signature = kms_signing_key.generate_verified_signature(dummy_message_to_sign)
    assert len(signature) == 96
    assert _ecdsa_signature_valid(kms_signing_key.public_key, signature,
                                  dummy_message_to_sign, hashes.SHA384)
    assert not _ecdsa_signature_valid(kms_signing_key.public_key, signature,
                                      dummy_message_to_sign, hashes.SHA256)


### HSM Signing Tests ###

@pytest.mark.hsm
@pytest.mark.parametrize("sig_type", [ManifestSignatureType.RSA_3072.value,
                                      ManifestSignatureType.ECC_P_256.value])
def test_hsm_signing_authority_is_refused(sig_type):
    """No signature type can be produced through `hsm` yet, so the request is
    refused before the reserved key is built."""
    test_manifest = load_default_config()['primary']['manifest']
    test_manifest['signing_authority'] = 'hsm'
    test_manifest['signature_type'] = sig_type
    test_manifest['manifest_identifier'] = 0x324c4254   # BL2: any signature type
    with pytest.raises(SigningError, match="through the 'hsm' signing authority"):
        prepare_signing_key(test_manifest, 1)


@pytest.mark.hsm
def test_hsm_key_refuses_every_operation():
    """The reserved slot itself: a key built directly signs and verifies nothing."""
    hsm_key = HSMKey(load_default_config()['primary']['manifest'], 1)

    with pytest.raises(SigningError, match="HSM Signing Not Yet Supported"):
        hsm_key.sign_data(dummy_message_to_sign)

    with pytest.raises(SigningError, match="HSM Signing Not Yet Supported"):
        hsm_key.verify_signature(dummy_message_to_sign)


# ---------------------------------------------------------------------------
# Validation must not depend on an interpreter flag
#
# `python -O` (PYTHONOPTIMIZE=1) strips every `assert` statement. When check()
# and the OCA layout guards were bare asserts, running the packer under -O
# silently disabled the RSA key-size, EC curve, and signature-algorithm checks
# and every manifest byte-layout invariant — a build could sign with a
# wrong-sized key and report success. These tests run the guards in a real -O
# subprocess so a regression to `assert` fails here rather than in a release.
# ---------------------------------------------------------------------------

def _run_guard_snippet(body: str, optimize: bool) -> subprocess.CompletedProcess:
    """Run `body` in a subprocess, with or without -O.

    A subprocess is the only honest way to test this: -O is decided when the
    interpreter starts, so it cannot be toggled from inside a running test.
    """
    argv = [sys.executable]
    if optimize:
        argv.append("-O")
    argv += ["-c", textwrap.dedent(body)]
    return subprocess.run(argv, capture_output=True, text=True, cwd=PROJECT_ROOT)


_WRONG_KEY_TYPE_SNIPPET = """
    from cryptography.hazmat.primitives.asymmetric import ec
    from tt_boot_manifest.manifest_signing import check_rsa_private_key
    try:
        check_rsa_private_key(ec.generate_private_key(ec.SECP256R1()))
    except Exception as exc:
        print(f"RAISED:{type(exc).__name__}")
    else:
        print("NOT_RAISED")
"""

_BAD_LAYOUT_SNIPPET = """
    from tt_boot_manifest.oca import manifest as oca_manifest
    try:
        # A signed region one byte short must never be accepted: the
        # manifest_hash would cover the wrong span.
        oca_manifest.build_unsigned_tail(
            signed_region=b"\\x00" * 3144,      # 3145 is correct for Classic
            manifest_hash_field=b"\\x00" * 64,
            payload_offset=4096,
        )
    except Exception as exc:
        print(f"RAISED:{type(exc).__name__}")
    else:
        print("NOT_RAISED")
"""


@pytest.mark.parametrize("optimize", [False, True], ids=["no-O", "with-O"])
def test_key_type_check_survives_optimize_flag(optimize):
    """check()-based key validation fires with and without -O."""
    result = _run_guard_snippet(_WRONG_KEY_TYPE_SNIPPET, optimize)
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("RAISED:"), (
        f"an EC key passed to the RSA validator was accepted under "
        f"{'-O' if optimize else 'default'} — check() must not be a bare assert; "
        f"stdout={result.stdout!r}"
    )


@pytest.mark.parametrize("optimize", [False, True], ids=["no-O", "with-O"])
def test_oca_layout_guard_survives_optimize_flag(optimize):
    """OCA manifest byte-layout guards fire with and without -O."""
    result = _run_guard_snippet(_BAD_LAYOUT_SNIPPET, optimize)
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("RAISED:"), (
        f"a short signed region was accepted under "
        f"{'-O' if optimize else 'default'} — the layout guards must not be bare "
        f"asserts; stdout={result.stdout!r}"
    )


def test_check_error_is_still_an_assertion_error():
    """CheckError subclasses AssertionError on purpose, so the many existing
    `pytest.raises(AssertionError)` expectations and any external caller that
    catches AssertionError keep working. Changing the base class is a breaking
    change for them; this test makes that explicit rather than incidental."""
    from tt_boot_manifest.utils import CheckError

    assert issubclass(CheckError, AssertionError)
    with pytest.raises(AssertionError):
        check(False, "boom")
