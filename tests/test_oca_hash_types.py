# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
"""The hash a bundle is packed with: manifest_hash_type and payload_hash_type.

A classical signature is over a digest of the signed region, and manifest_hash
is a digest of the same bytes. The packer writes one algorithm for both, so a
consumer hashes the manifest once and needs one hash engine: ECDSA P-384 gets
SHA2-384, and RSA-3072 and ECDSA P-256 get SHA2-256. The payload's hashes
follow the manifest's.

Each digest here is recomputed with hashlib from the packed bytes, not taken
from the packer.
"""

from __future__ import annotations

import hashlib
import os

import pytest

from oca_fixtures.manifest_reader import (classic_signature_valid, pqc_signature_valid,
                                          signed_region)
from tt_boot_manifest.manifest_signing import SIGNATURE_SCHEMES
from tt_boot_manifest.oca import constants as oca_consts
from tt_boot_manifest.oca import entry as oca_entry
from tt_boot_manifest.oca.validators import OcaConfigError, validate_and_normalize_oca_classic

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYS = os.path.join(PROJECT_ROOT, "tests", "signing_keys")

SHA2_256 = 0x01
SHA2_384 = 0x02
HASHLIB = {SHA2_256: hashlib.sha256, SHA2_384: hashlib.sha384}

# Each classical signature type, a development key for it, and the hash its
# signature is over.
CLASSICAL = [
    pytest.param(0x01, "rsa_private_key.f4.pem", SHA2_256, id="rsa-3072"),
    pytest.param(0x05, "ec_private_key.pem", SHA2_256, id="ecdsa-p256"),
    pytest.param(0x06, "ec_p384_private_key.pem", SHA2_384, id="ecdsa-p384"),
]

FIRST_IMAGE = b"\xDE\xAD\xBE\xEF" * 8
SECOND_IMAGE = b"\x5A" * 24


def unsigned_config(tmp_path):
    """A valid config with two images and no signature."""
    images = []
    for name, data in (("first.bin", FIRST_IMAGE), ("second.bin", SECOND_IMAGE)):
        path = tmp_path / name
        path.write_bytes(data)
        images.append({"type": "DEMO1_X_BLSTAGE1", "path": str(path)})
    return {
        "manifest_format": "oca-classic",
        "manifest_identifier": "DEMO1",
        "description": "hash types",
        "secure_boot": 0,
        "timestamp": 1764633600,
        "payload_images": images,
    }


def signed_config(tmp_path, signature_type, key_file):
    """The same config, signed with one classical type."""
    config = unsigned_config(tmp_path)
    config.update({
        "secure_boot": 1,
        "signature_type": signature_type,
        "signing_authority": "local",
        "signing_key_file": os.path.join(KEYS, key_file),
        "allow_test_signing_key": True,
        "public_key_select_classic": 0x01,
    })
    return config


def ml_dsa_config(tmp_path):
    """The same config as an OCA-PQC manifest signed with ML-DSA-87 alone."""
    config = unsigned_config(tmp_path)
    config.update({
        "manifest_format": "oca-pqc",
        "secure_boot": 1,
        "secure_boot_classic": 0,
        "secure_boot_pqc": 1,
        "signature_type_pqc": 0x33,
        "signing_authority_pqc": "local",
        "signing_key_file_pqc": os.path.join(KEYS, "mldsa87_private_key.pem"),
        "allow_test_signing_key": True,
        "public_key_select_pqc": 0x01,
    })
    return config


# The configs whose hash no classical signature sets: unsigned, and signed with
# ML-DSA-87 alone, which signs the region itself and not a digest of it.
NO_CLASSICAL_SIGNATURE = [
    pytest.param(unsigned_config, id="unsigned"),
    pytest.param(ml_dsa_config, id="ml-dsa-87-alone"),
]


def hash_field(digest: bytes) -> bytes:
    """A digest as a hash field holds it: at the start, zero after it."""
    return digest.ljust(oca_consts.HASH_FIELD_SIZE, b"\x00")


def field(body: bytes, offset: int, length: int = oca_consts.HASH_FIELD_SIZE) -> bytes:
    return body[offset:offset + length]


def toc_entries(payload: bytes):
    """Each TOC entry of a cleartext payload, with its image's bytes."""
    count = int.from_bytes(field(payload, oca_consts.OFF_TOC_IMAGE_COUNT, 8), "little")
    for index in range(count):
        entry = field(payload, oca_consts.TOC_HEADER_SIZE + index * oca_consts.TOC_ENTRY_SIZE,
                      oca_consts.TOC_ENTRY_SIZE)
        offset = int.from_bytes(field(entry, oca_consts.OFF_TOC_ENTRY_OFFSET, 8), "little")
        length = int.from_bytes(field(entry, oca_consts.OFF_TOC_ENTRY_LENGTH, 8), "little")
        yield entry, payload[offset:offset + length]


def body_of(bundle: bytes) -> bytes:
    """The manifest body at the start of a bundle, of either variant."""
    pqc = bundle[:4] == oca_consts.OCAP_MAGIC
    variant = oca_consts.PQC_VARIANT if pqc else oca_consts.CLASSIC_VARIANT
    return bundle[:variant.body_size]


def assert_every_hash_is(bundle: bytes, hash_type: int) -> None:
    """Every hash field of a cleartext bundle, of either variant, holds a
    digest of `hash_type`, over the bytes the format says it covers."""
    digest_of = HASHLIB[hash_type]
    body = body_of(bundle)
    payload = bundle[len(body):]
    assert body[oca_consts.OFF_MANIFEST_HASH_TYPE] == hash_type
    assert body[oca_consts.OFF_PAYLOAD_HASH_TYPE] == hash_type

    manifest_hash = (oca_consts.OFF_PQC_MANIFEST_HASH
                     if len(body) == oca_consts.PQC_VARIANT.body_size
                     else oca_consts.OFF_MANIFEST_HASH)
    assert field(body, manifest_hash) == hash_field(digest_of(signed_region(body)).digest())

    toc_bytes = int.from_bytes(field(body, oca_consts.OFF_PAYLOAD_HASHED_LENGTH, 8), "little")
    assert field(body, oca_consts.OFF_PAYLOAD_HASH) == hash_field(
        digest_of(payload[:toc_bytes]).digest())

    chain = digest_of(payload[:toc_bytes]).digest()
    entries = list(toc_entries(payload))
    assert len(entries) == 2
    for entry, image in entries:
        image_digest = digest_of(image).digest()
        assert field(entry, oca_consts.OFF_TOC_ENTRY_HASH) == hash_field(image_digest)
        chain = digest_of(chain + image_digest).digest()
    assert field(body, oca_consts.OFF_PAYLOAD_HASH_CHAIN) == hash_field(chain)


@pytest.mark.parametrize("signature_type, key_file, hash_type", CLASSICAL)
def test_a_classical_signature_sets_the_hash_of_the_whole_bundle(
        tmp_path, signature_type, key_file, hash_type):
    """With no hash type stated, the manifest and the payload are hashed with
    the algorithm the signature is over, and the signature verifies."""
    bundle = oca_entry.pack_oca_bundle(signed_config(tmp_path, signature_type, key_file))
    assert_every_hash_is(bundle, hash_type)
    assert classic_signature_valid(bundle[:oca_consts.CLASSIC_VARIANT.body_size])


@pytest.mark.parametrize("signature_type, key_file, hash_type", CLASSICAL)
def test_stating_the_hash_the_signature_is_over_changes_nothing(
        tmp_path, signature_type, key_file, hash_type):
    config = signed_config(tmp_path, signature_type, key_file)
    derived = oca_entry.pack_oca_bundle(dict(config))
    config["manifest_hash_type"] = hash_type
    config["payload_hash_type"] = hash_type
    assert oca_entry.pack_oca_bundle(config) == derived


@pytest.mark.parametrize("signature_type, key_file, hash_type", CLASSICAL)
def test_a_manifest_hash_the_signature_is_not_over_is_refused(
        tmp_path, signature_type, key_file, hash_type):
    """The packer does not mix: a manifest hash of another algorithm than the
    classical signature's digest is refused by name, and the message gives the
    value that would be accepted."""
    config = signed_config(tmp_path, signature_type, key_file)
    config["manifest_hash_type"] = SHA2_384 if hash_type == SHA2_256 else SHA2_256
    with pytest.raises(OcaConfigError) as refused:
        oca_entry.pack_oca_bundle(config)
    assert refused.value.field_name == "manifest_hash_type"
    assert "signature_type" in str(refused.value)
    assert f"Remove manifest_hash_type, or set it to {hash_type:#04x}" in str(refused.value)


@pytest.mark.parametrize("config_for", NO_CLASSICAL_SIGNATURE)
@pytest.mark.parametrize("hash_type", [SHA2_256, SHA2_384])
def test_a_bundle_with_no_classical_signature_takes_the_hash_it_states(
        tmp_path, config_for, hash_type):
    config = config_for(tmp_path)
    config["manifest_hash_type"] = hash_type
    assert_every_hash_is(oca_entry.pack_oca_bundle(config), hash_type)


@pytest.mark.parametrize("config_for", NO_CLASSICAL_SIGNATURE)
def test_a_bundle_with_no_classical_signature_is_hashed_with_sha2_256_when_it_states_none(
        tmp_path, config_for):
    assert_every_hash_is(oca_entry.pack_oca_bundle(config_for(tmp_path)), SHA2_256)


@pytest.mark.parametrize("hash_type", [SHA2_256, SHA2_384])
def test_an_ml_dsa_signature_is_over_the_region_whichever_hash_it_states(tmp_path, hash_type):
    """ML-DSA-87 signs the signed region itself. The hash a config states
    changes the hash fields inside that region, and the signature covers them:
    it does not verify over the region relabelled to the other hash."""
    config = ml_dsa_config(tmp_path)
    config["manifest_hash_type"] = hash_type
    body = body_of(oca_entry.pack_oca_bundle(config))
    assert body[oca_consts.OFF_SECURE_BOOT_CONTROL] == 0x05
    assert pqc_signature_valid(body)

    relabelled = bytearray(signed_region(body))
    relabelled[oca_consts.OFF_MANIFEST_HASH_TYPE] = SHA2_256 + SHA2_384 - hash_type
    assert not pqc_signature_valid(body, region=bytes(relabelled))


@pytest.mark.parametrize("config_for", NO_CLASSICAL_SIGNATURE)
@pytest.mark.parametrize("manifest, payload", [(SHA2_256, SHA2_384), (SHA2_384, SHA2_256)])
def test_a_payload_hash_other_than_the_manifests_is_refused(tmp_path, config_for, manifest,
                                                            payload):
    """The refusal names the field and gives the value that would be accepted,
    the manifest's."""
    config = config_for(tmp_path)
    config["manifest_hash_type"] = manifest
    config["payload_hash_type"] = payload
    with pytest.raises(OcaConfigError) as refused:
        oca_entry.pack_oca_bundle(config)
    assert refused.value.field_name == "payload_hash_type"
    assert f"Remove payload_hash_type, or set it to {manifest:#04x}" in str(refused.value)


def test_a_payload_hash_stated_alone_must_be_the_manifests(tmp_path):
    """With only payload_hash_type stated, the manifest's hash is still the
    default, and a payload hash that differs from it is refused."""
    config = unsigned_config(tmp_path)
    config["payload_hash_type"] = SHA2_384
    with pytest.raises(OcaConfigError) as refused:
        oca_entry.pack_oca_bundle(config)
    assert refused.value.field_name == "payload_hash_type"
    assert "Remove payload_hash_type, or set it to 0x01" in str(refused.value)


@pytest.mark.parametrize("name", ["manifest_hash_type", "payload_hash_type"])
@pytest.mark.parametrize("hash_type", [0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
def test_a_hash_the_format_defines_and_the_packer_does_not_write_is_deferred(
        tmp_path, name, hash_type):
    config = unsigned_config(tmp_path)
    config[name] = hash_type
    with pytest.raises(OcaConfigError) as refused:
        oca_entry.pack_oca_bundle(config)
    assert refused.value.field_name == name
    assert refused.value.deferred_feature == "Hash algorithms beyond SHA2-256 and SHA2-384"
    assert "reserves" not in str(refused.value)


@pytest.mark.parametrize("name", ["manifest_hash_type", "payload_hash_type"])
@pytest.mark.parametrize("hash_type", [0x00, 0x09, 0x10, 0xFF, 0x100])
def test_a_hash_type_the_format_reserves_is_refused_as_reserved(tmp_path, name, hash_type):
    """A value the format reserves is not a feature to wait for. The refusal
    says it is reserved and gives the values the packer writes, where a hash
    the format defines and the packer does not write is a deferred feature."""
    config = unsigned_config(tmp_path)
    config[name] = hash_type
    with pytest.raises(OcaConfigError) as refused:
        oca_entry.pack_oca_bundle(config)
    assert refused.value.field_name == name
    assert refused.value.deferred_feature is None
    message = str(refused.value)
    assert "reserves every other value" in message and "deferred" not in message
    assert "0x01 (SHA2-256) and 0x02 (SHA2-384)" in message


def encrypted_config(tmp_path, signature_type, key_file):
    """The signed config with its payload encrypted, and an IV and KDF input
    the packer generates."""
    config = signed_config(tmp_path, signature_type, key_file)
    config.update({
        "encrypted_payload": 1,
        "encryption_type": 0x02,
        "encryption_key_derivation_function": 0x0001,
        "encryption_secret": "00" * 32,
    })
    return config


@pytest.mark.parametrize("signature_type, key_file, hash_type", CLASSICAL)
def test_an_encrypted_payload_is_hashed_with_the_bundles_hash(
        tmp_path, signature_type, key_file, hash_type):
    """payload_hash covers the ciphertext, with the hash the manifest names,
    and the file that records the generated inputs is named for the last
    eight hex digits of the whole manifest digest."""
    output = tmp_path / "out" / "encrypted.bin"
    bundle = oca_entry.pack_oca_bundle(
        encrypted_config(tmp_path, signature_type, key_file), output_path=str(output))
    digest_of = HASHLIB[hash_type]
    body = bundle[:oca_consts.CLASSIC_VARIANT.body_size]
    ciphertext = bundle[oca_consts.CLASSIC_VARIANT.body_size:]
    assert body[oca_consts.OFF_PAYLOAD_HASH_TYPE] == hash_type
    assert field(body, oca_consts.OFF_PAYLOAD_HASH) == hash_field(digest_of(ciphertext).digest())

    manifest_digest = digest_of(signed_region(body)).digest()
    assert field(body, oca_consts.OFF_MANIFEST_HASH) == hash_field(manifest_digest)
    assert [path.name for path in output.parent.glob("encrypt_inputs_*.json")] \
        == [f"encrypt_inputs_{manifest_digest.hex()[-8:]}.json"]


@pytest.mark.parametrize("signature_type", [0x00, 0x02, 0x07, 0xF0])
def test_a_signature_type_the_packer_does_not_sign_is_refused_by_name(tmp_path, signature_type):
    """The manifest's hash is chosen from the signature type, so a type the
    packer has no hash for is refused there, naming the field, whether or not
    the deferred-feature check ran first. Zero passes that check: it reads a
    zero as no type stated."""
    config = signed_config(tmp_path, signature_type, "rsa_private_key.f4.pem")
    with pytest.raises(OcaConfigError) as refused:
        validate_and_normalize_oca_classic(dict(config))
    assert refused.value.field_name == "signature_type"
    with pytest.raises(OcaConfigError) as refused:
        oca_entry.pack_oca_bundle(dict(config))
    assert refused.value.field_name == "signature_type"


def test_the_signature_types_and_the_hash_table_agree():
    """Every classical type the packer signs names the hash it is over, and
    that hash is one the packer writes."""
    written = {hash_type.value for hash_type in oca_consts.OcaClassicHashType}
    assert set(oca_consts.CLASSIC_SIGNATURE_HASH_TYPES) == set(oca_consts.CLASSIC_SIGNING_TYPES)
    assert set(oca_consts.CLASSIC_SIGNATURE_HASH_TYPES.values()) <= written
    assert written == set(HASHLIB)


def test_a_classical_types_hash_is_the_digest_its_signing_scheme_signs():
    """The hash a classical type's bundle is written with is read from the
    signing layer's scheme for the type, so the two cannot name different
    hashes. The values are the format's."""
    for oca_type, signing_type in oca_consts.CLASSIC_SIGNING_TYPES.items():
        signed_digest = SIGNATURE_SCHEMES[signing_type].hash_algorithm
        hash_type = oca_consts.CLASSIC_SIGNATURE_HASH_TYPES[oca_type]
        assert HASHLIB[hash_type]().name == signed_digest.name
        assert oca_consts.hash_digest_size(hash_type) == signed_digest.digest_size
    assert oca_consts.CLASSIC_SIGNATURE_HASH_TYPES == {
        0x01: SHA2_256, 0x05: SHA2_256, 0x06: SHA2_384}
