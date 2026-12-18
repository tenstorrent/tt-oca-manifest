# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
"""The configuration generator, `gen_config.py`.

It turns a TOML configuration into `oca_config.h`, refusing anything it cannot
describe: a missing or unknown setting, a value of the wrong kind, an algorithm
the library has no rules for, or settings no build can use. It also names the
build's portfolio, writes the header only when it changes, and answers
`--check` and `--print`. Pure Python, no compiler.
"""

from __future__ import annotations

import builtins
import os
import re

import pytest

from tt_boot_manifest.oca import constants as oca_constants
from oca_fixtures import build_config
from oca_fixtures.generator import (DEFAULT_CONFIG, BUILD_CONFIG_DIR, gen_config, REQUIRED,
                                    IMPLEMENTED, NOT_IMPLEMENTED, DOCUMENTED,
                                    DEFAULT_VALUES, DECLARATIONS, NO_SECURE_BOOT,
                                    config_text, write_config, problems_for)


# ---------------------------------------------------------------------------
# The generator
# ---------------------------------------------------------------------------


def test_the_readme_documents_every_setting():
    """The Settings table is where the tests read each default from, so a
    setting it leaves out is reported here rather than skipped."""
    assert set(DOCUMENTED) == {s.name for s in IMPLEMENTED}


def test_the_shipped_default_is_the_documented_default():
    document = gen_config.load_config(DEFAULT_CONFIG)
    assert gen_config.resolve_settings(document) == DEFAULT_VALUES


@pytest.mark.parametrize("name, changes", [
    # A Classic-only build carries no PQC signature, so ML-DSA-87 goes too.
    ("classic_only.toml", {"OCA_CFG_VARIANT_PQC": 0, "OCA_CFG_SIG_ML_DSA_87": 0}),
    ("pqc_only.toml", {"OCA_CFG_VARIANT_CLASSIC": 0}),
])
def test_the_variant_build_configs_differ_from_the_default_only_as_their_variants_need(
        name, changes):
    document = gen_config.load_config(os.path.join(BUILD_CONFIG_DIR, name))
    assert gen_config.resolve_settings(document) == {**DEFAULT_VALUES, **changes}


def test_the_hash_only_build_config_verifies_nothing():
    document = gen_config.load_config(os.path.join(BUILD_CONFIG_DIR, "hash_only.toml"))
    algorithms = {macro: 0 for macro in DEFAULT_VALUES
                  if macro.startswith(("OCA_CFG_SIG_", "OCA_CFG_DER_", "OCA_CFG_CIPHER_",
                                       "OCA_CFG_KDF_", "OCA_CFG_KEY_SOURCE_"))}
    # One hash: the least a build can be has no use for a second.
    assert gen_config.resolve_settings(document) == {
        **DEFAULT_VALUES, **algorithms, "OCA_CFG_SECURE_BOOT_DISABLED": 1,
        "OCA_CFG_HASH_SHA2_384": 0}


def test_a_complete_configuration_is_accepted():
    assert problems_for(config_text()) == []


@pytest.mark.parametrize("setting", REQUIRED, ids=[s.name for s in REQUIRED])
def test_a_required_setting_left_out_is_refused(setting):
    """A configuration replaces the default, so leaving a required setting out
    is refused, never filled in from a default nobody reviewed."""
    text = "".join(line + "\n" for line in config_text().splitlines()
                   if not line.startswith(f"{setting.key} ="))
    assert problems_for(text) == [
        f"{setting.name} is required: a configuration replaces the default, "
        f"so it must state every required setting"]


def test_only_algorithms_encodings_and_declarations_are_optional():
    """A setting left out of a configuration is off. That is safe only for one
    whose absence keeps what every existing configuration builds; anything else
    must be required, so an upgrade adding it stops the build until the adopter
    chooses. Setting's docstring states the rule."""
    for setting in gen_config.SETTINGS:
        if not setting.required:
            assert (setting.code is not None or setting.requires
                    or setting.macro in DECLARATIONS), setting.name


def test_an_empty_configuration_names_every_required_setting():
    """Every required setting, and that no hash or signature algorithm is enabled."""
    assert len(problems_for("")) == len(REQUIRED) + 2


def test_an_unknown_section_is_refused():
    assert problems_for(config_text(extra="\n[signing]\nrsa = true\n")) == [
        "unknown section [signing]"]


def test_an_unknown_key_is_refused():
    """A misspelled setting is refused, not ignored while its intended value is
    silently missing."""
    text = config_text().replace("oca_pqc = true", "oca_pqc = true\noca_pcq = false")
    assert problems_for(text) == ["unknown key variants.oca_pcq"]


def test_a_section_that_is_not_a_table_is_refused():
    text = config_text().replace("[limits]\ntoc_max_images = 256\n", "")
    text = "limits = 256\n" + text
    assert "[limits] must be a table" in problems_for(text)


@pytest.mark.parametrize("value", ["1", "0", '"true"', "[]"])
def test_a_true_false_setting_takes_only_true_or_false(value):
    assert problems_for(config_text(oca_classic=value)) == [
        f"variants.oca_classic must be true or false, not "
        f"{gen_config.tomllib.loads('v = ' + value)['v']!r}"]


@pytest.mark.parametrize("value", ["true", '"256"', "256.0"])
def test_a_count_takes_only_an_integer(value):
    problems = problems_for(config_text(toc_max_images=value))
    assert len(problems) == 1
    assert problems[0].startswith("limits.toc_max_images must be an integer")


@pytest.mark.parametrize("value", ["0", "-1", str(2**32)])
def test_a_count_outside_its_range_is_refused(value):
    assert problems_for(config_text(toc_max_images=value)) == [
        f"limits.toc_max_images must be between 1 and {2**32 - 1}, not {value}"]


@pytest.mark.parametrize("value", ["1", str(2**32 - 1)])
def test_a_count_at_either_end_of_its_range_is_accepted(value):
    assert problems_for(config_text(toc_max_images=value)) == []


def test_a_build_that_accepts_no_variant_is_refused():
    assert problems_for(config_text(oca_classic="false", oca_pqc="false", ml_dsa_87="false")) == [
        "[variants] must enable at least one of oca_classic and oca_pqc"]


# ---------------------------------------------------------------------------
# The algorithm portfolio
# ---------------------------------------------------------------------------


def test_an_algorithm_left_out_is_off():
    """An adopter's file names what it accepts; an algorithm it does not name is
    refused, never inherited from the default."""
    text = config_text().replace("ecdsa_p256_sha256 = true\n", "")
    text = text.replace("ecdsa_signature = true", "ecdsa_signature = false")
    values = gen_config.resolve_settings(gen_config.tomllib.loads(text))
    assert values["OCA_CFG_SIG_ECDSA_P256_SHA256"] == 0


def test_an_algorithm_section_may_be_left_out_entirely():
    text = config_text(ml_dsa_87="false").replace("\n[signature_pqc]\nml_dsa_87 = false\n", "")
    values = gen_config.resolve_settings(gen_config.tomllib.loads(text))
    assert values["OCA_CFG_SIG_ML_DSA_87"] == 0


@pytest.mark.parametrize("setting", NOT_IMPLEMENTED, ids=[s.name for s in NOT_IMPLEMENTED])
def test_an_algorithm_the_library_has_no_rules_for_cannot_be_turned_on(setting):
    """Turning one on is a build error, never a request quietly ignored."""
    text = build_config.config_text({setting.name: True})
    assert problems_for(text) == [
        f"{setting.name} ({setting.description}) is not implemented in this "
        f"library; implement its rules before enabling it"]


@pytest.mark.parametrize("setting", NOT_IMPLEMENTED, ids=[s.name for s in NOT_IMPLEMENTED])
def test_an_algorithm_the_library_has_no_rules_for_may_be_stated_off(setting):
    assert problems_for(build_config.config_text({setting.name: False})) == []


def test_every_algorithm_the_packer_writes_is_enabled_by_default():
    """The producer can never emit a signature the default validator refuses."""
    document = gen_config.load_config(DEFAULT_CONFIG)
    values = gen_config.resolve_settings(document)
    by_code = {
        "signature_classic": oca_constants.CLASSIC_SIGNING_TYPES,
        "signature_pqc": oca_constants.PQC_SIGNING_TYPES,
    }
    by_code["hash"] = {hash_type.value for hash_type in oca_constants.OcaClassicHashType}
    by_code["encryption_cipher"] = oca_constants.ENCRYPTION_TYPES_SUPPORTED
    by_code["encryption_kdf"] = {kdf.value for kdf in oca_constants.OcaEncryptionKdf}
    by_code["encryption_key_source"] = {oca_constants.ENCRYPTION_INPUT_KEY_SOURCE_PRESHARED}
    for section, codes in by_code.items():
        for code in codes:
            setting = next(s for s in gen_config.SETTINGS
                           if s.section == section and s.code == code)
            assert setting.implemented and values[setting.macro] == 1, setting.name
    # The packer writes DER RSA keys and DER ECDSA signatures.
    assert values["OCA_CFG_DER_RSA_PUBLIC_KEY"] == 1
    assert values["OCA_CFG_DER_ECDSA_SIGNATURE"] == 1


def test_every_algorithm_is_listed_by_its_format_code():
    """Each class lists the format's algorithms once each, so a configuration can
    name every one."""
    for group in (gen_config.HASHES, gen_config.CLASSICAL_SIGNATURES,
                  gen_config.PQC_SIGNATURES,
                  gen_config.CIPHERS, gen_config.KDFS, gen_config.KEY_SOURCES,
                  gen_config.KEMS):
        codes = [setting.code for setting in group]
        assert len(codes) == len(set(codes))
    assert {s.code for s in gen_config.CLASSICAL_SIGNATURES} == {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0A, 0x0B}
    assert {s.code for s in gen_config.PQC_SIGNATURES} == {
        0x31, 0x32, 0x33, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56}
    assert {s.code for s in gen_config.HASHES} == set(range(0x01, 0x09))
    assert {s.code for s in gen_config.HASHES} == set(oca_constants.FORMAT_HASH_TYPES)
    assert {s.code for s in gen_config.CIPHERS} == {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x11, 0x12}
    assert {s.code for s in gen_config.KDFS} == set(range(0x0000, 0x0009))
    assert {s.code for s in gen_config.KEY_SOURCES} == {0x1, 0x2}
    assert {s.code for s in gen_config.KEMS} == {
        0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0101, 0x0102}


def test_a_build_with_no_hash_is_refused():
    assert problems_for(config_text(sha2_256="false", sha2_384="false")) == [
        "no hash is enabled: [hash] must enable at least one, since every "
        "manifest carries a manifest_hash"]


@pytest.mark.parametrize("declaration", [None, "false"])
def test_a_build_with_no_signature_algorithm_must_declare_secure_boot_disabled(
        declaration):
    """A build that cannot verify a signature is allowed, but only by saying so:
    leaving every algorithm out is otherwise a mistake."""
    text = config_text(**NO_SECURE_BOOT, secure_boot_disabled=declaration)
    assert problems_for(text) == [
        "no signature algorithm is enabled: enable one in [signature_classic] or "
        "[signature_pqc], or declare a build without secure boot with "
        "[secure_boot] disabled = true"]


def test_a_build_that_declares_secure_boot_disabled_needs_only_a_hash():
    assert problems_for(config_text(**NO_SECURE_BOOT, secure_boot_disabled="true")) == []


@pytest.mark.parametrize("enabled, named", [
    pytest.param({"ecdsa_p256": "true"},
                 "signature_classic.ecdsa_p256_sha256 enables one; turn it",
                 id="one"),
    pytest.param({"rsa": "true", "ecdsa_p256": "true"},
                 "signature_classic.rsa_3072_pkcs1v15_sha256, "
                 "signature_classic.ecdsa_p256_sha256 enable them; turn them",
                 id="two"),
])
def test_a_build_that_declares_secure_boot_disabled_verifies_no_signature(enabled, named):
    text = config_text(**{**NO_SECURE_BOOT, **enabled}, secure_boot_disabled="true")
    assert problems_for(text) == [
        "[secure_boot] disabled = true declares a build that verifies no "
        f"signature, but {named} off or remove the declaration"]


def test_a_build_that_declares_secure_boot_disabled_decrypts_nothing():
    """A payload is decrypted only once its manifest's signature verifies, so a
    cipher in a build that verifies none could never be used."""
    text = config_text(**{**NO_SECURE_BOOT, "aes_256": "true", "kdf": "true",
                          "preshared": "true"}, secure_boot_disabled="true")
    assert problems_for(text) == [
        "[secure_boot] disabled = true refuses every encrypted payload, which is "
        "decrypted only once its manifest's signature verifies, but "
        "encryption_cipher.aes_256_cbc, encryption_kdf.sp800_108_hmac_sha256, "
        "encryption_key_source.preshared enable payload encryption; turn them off"]


def test_one_signature_algorithm_is_enough():
    text = config_text(rsa="false", ecdsa_p256="false", ecdsa_p384="false", der_rsa="false",
                       der_ecdsa="false")
    assert problems_for(text) == []


def test_a_pqc_signature_needs_the_pqc_variant():
    assert problems_for(config_text(oca_pqc="false")) == [
        "signature_pqc.ml_dsa_87 needs [variants] oca_pqc, the only variant that "
        "carries a PQC signature"]


@pytest.mark.parametrize("changes, problem", [
    ({"rsa": "false"},
     "der.rsa_public_key needs signature_classic.rsa_3072_pkcs1v15_sha256 enabled"),
    ({"ecdsa_p256": "false", "ecdsa_p384": "false"},
     "der.ecdsa_signature needs one of signature_classic.ecdsa_p256_sha256, "
     "signature_classic.ecdsa_p384_sha384 enabled"),
], ids=["rsa", "ecdsa"])
def test_a_der_encoding_needs_an_algorithm_of_its_family(changes, problem):
    """The message names only the algorithms a configuration can turn on, and
    with more than one to choose from it lists them all."""
    assert problems_for(config_text(**changes)) == [problem]


@pytest.mark.parametrize("turned_off", ["ecdsa_p256", "ecdsa_p384"])
def test_a_der_encoding_needs_only_one_algorithm_of_its_family(turned_off):
    assert problems_for(config_text(**{turned_off: "false"})) == []


@pytest.mark.parametrize("der_rsa, der_ecdsa", [("false", "true"), ("true", "false"),
                                                ("false", "false")])
def test_each_der_encoding_can_be_turned_off_on_its_own(der_rsa, der_ecdsa):
    text = config_text(der_rsa=der_rsa, der_ecdsa=der_ecdsa)
    values = gen_config.resolve_settings(gen_config.tomllib.loads(text))
    assert values["OCA_CFG_DER_RSA_PUBLIC_KEY"] == (der_rsa == "true")
    assert values["OCA_CFG_DER_ECDSA_SIGNATURE"] == (der_ecdsa == "true")


def test_a_build_may_turn_payload_encryption_off():
    """Every encrypted payload is then refused; signed cleartext still boots."""
    text = config_text(aes_128="false", aes_256="false", kdf="false", preshared="false")
    assert problems_for(text) == []


@pytest.mark.parametrize("changes, empty", [
    ({"kdf": "false"}, "[encryption_kdf]"),
    ({"preshared": "false"}, "[encryption_key_source]"),
    ({"aes_128": "false", "aes_256": "false"}, "[encryption_cipher]"),
    ({"aes_128": "false", "aes_256": "false", "kdf": "false"}, "[encryption_cipher]"),
], ids=["no-kdf", "no-key-source", "no-cipher", "key-source-alone"])
def test_payload_encryption_is_enabled_whole_or_not_at_all(changes, empty):
    problems = problems_for(config_text(**changes))
    assert problems and all("enable a cipher, a KDF and a key source together, "
                            "or none of them" in p for p in problems)
    assert any(p.startswith(f"{empty} enables nothing") for p in problems)


def test_one_cipher_is_enough():
    assert problems_for(config_text(aes_128="false")) == []


def test_an_unimplemented_algorithm_generates_no_macro(tmp_path):
    header = gen_config.header_for_config(write_config(tmp_path, config_text()))
    for setting in NOT_IMPLEMENTED:
        assert setting.key.upper() not in header


def test_every_problem_is_reported_at_once():
    problems = problems_for(config_text(oca_classic="1", toc_max_images="0",
                                        extra="\n[extra]\n"))
    assert problems == [
        "unknown section [extra]",
        "variants.oca_classic must be true or false, not 1",
        f"limits.toc_max_images must be between 1 and {2**32 - 1}, not 0",
    ]


@pytest.mark.parametrize("content, message", [
    (b"[variants\n", "is not valid TOML"),
    (b"\xff\xfe[variants]\n", "is not UTF-8 text"),
])
def test_an_unparseable_file_is_refused(tmp_path, content, message):
    path = tmp_path / "board.toml"
    path.write_bytes(content)
    with pytest.raises(gen_config.ConfigError) as caught:
        gen_config.load_config(str(path))
    assert message in caught.value.problems[0]


def test_a_missing_file_is_refused(tmp_path):
    with pytest.raises(gen_config.ConfigError) as caught:
        gen_config.load_config(str(tmp_path / "absent.toml"))
    assert caught.value.problems[0].startswith("cannot read ")


def test_a_missing_relative_path_names_where_it_was_looked_for(tmp_path, monkeypatch):
    """The Makefile resolves CONFIG from its own directory, so a relative path
    can name a file other than the one the user meant. The message says which
    file was tried."""
    monkeypatch.chdir(tmp_path)
    with pytest.raises(gen_config.ConfigError) as caught:
        gen_config.load_config("absent.toml")
    assert f"(looked for {os.path.abspath('absent.toml')})" in caught.value.problems[0]


def test_a_missing_absolute_path_is_named_once(tmp_path):
    path = str(tmp_path / "absent.toml")
    with pytest.raises(gen_config.ConfigError) as caught:
        gen_config.load_config(path)
    assert "looked for" not in caught.value.problems[0]
    assert caught.value.problems[0].startswith(f"cannot read {path}: ")


def test_an_invalid_configuration_raises_before_writing(tmp_path):
    config = write_config(tmp_path, config_text(oca_pqc="2"))
    out = tmp_path / "gen" / "oca_config.h"
    with pytest.raises(gen_config.ConfigError) as caught:
        gen_config.generate(config, str(out))
    assert caught.value.problems == ["variants.oca_pqc must be true or false, not 2"]
    assert not out.exists()


def test_the_header_holds_every_setting_and_its_portfolio(tmp_path):
    config = write_config(tmp_path, config_text(toc_max_images="32", oca_pqc="false",
                                                ml_dsa_87="false"))
    header = gen_config.header_for_config(config)
    assert "#define OCA_CFG_FORMAT 1\n" in header
    assert "#define OCA_CFG_TOC_MAX_IMAGES 32u\n" in header
    assert "#define OCA_CFG_VARIANT_CLASSIC 1\n" in header
    text = header_portfolio_text(header)
    assert "limits.toc_max_images=32\n" in text
    assert "variants.oca_pqc" not in text
    assert text.splitlines() == sorted(text.splitlines())
    digest = gen_config.hashlib.sha256(text.encode("ascii")).digest()
    assert header_portfolio_digest(header) == digest
    assert f"#define OCA_CFG_PORTFOLIO_ID 0x{digest[:4].hex()}u\n" in header


def header_portfolio_text(header):
    """The OCA_CFG_PORTFOLIO_TEXT a header holds, as the string C reads it."""
    block = header[header.index("#define OCA_CFG_PORTFOLIO_TEXT"):
                   header.index("#define OCA_CFG_PORTFOLIO_DIGEST")]
    return "".join(literal.replace("\\n", "\n")
                   for literal in re.findall(r'"([^"]*)"', block))


def header_portfolio_digest(header):
    """The bytes of the OCA_CFG_PORTFOLIO_DIGEST initializer a header holds."""
    block = header[header.index("#define OCA_CFG_PORTFOLIO_DIGEST"):
                   header.index("#define OCA_CFG_PORTFOLIO_ID")]
    return bytes(int(byte, 16) for byte in re.findall(r"0x([0-9a-f]{2})\b", block))


def portfolio_of(directory, text, name="board.toml"):
    """The portfolio digest of the configuration text, read from a file name."""
    document = gen_config.load_config(write_config(directory, text, name))
    return gen_config.portfolio_digest(gen_config.resolve_settings(document))


def toml_spelling(value) -> str:
    """A value as TOML text, an integer in hexadecimal."""
    if isinstance(value, bool):
        return build_config.toml_text(value)
    return hex(value)


def reordered_text(document) -> str:
    """document as TOML with comments, its sections in reverse order, and the
    keys inside each in reverse order too."""
    blocks = [f"# The {section} section.\n[{section}]\n"
              + "".join(f"{key} = {build_config.toml_text(value)}  # {key}\n"
                        for key, value in reversed(table.items()))
              for section, table in reversed(document.items())]
    return "# A board's configuration.\n\n" + "\n".join(blocks)


def dotted_text(document) -> str:
    """document as dotted keys at the top level, every integer in hexadecimal."""
    return "".join(f"{section}.{key} = {toml_spelling(value)}\n"
                   for section, table in document.items() for key, value in table.items())


def inline_text(document) -> str:
    """document as one inline table per section, every integer in hexadecimal."""
    return "".join(f"{section} = {{ "
                   + ", ".join(f"{key} = {toml_spelling(value)}" for key, value in table.items())
                   + " }\n"
                   for section, table in document.items())


@pytest.mark.parametrize("spelling", [reordered_text, dotted_text, inline_text],
                         ids=["reordered", "dotted", "inline"])
def test_the_portfolio_depends_on_the_settings_not_the_file(tmp_path, spelling):
    """Comments, the order of sections and keys, how TOML spells a table or an
    integer, and the file's name all leave the digest alone."""
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    respelled = spelling(gen_config.tomllib.loads(config_text()))
    assert respelled != config_text()
    assert portfolio_of(tmp_path / "a", config_text()) \
        == portfolio_of(tmp_path / "b", respelled, name="other.toml")


# Changes to the shipped default that each leave a valid configuration with a
# portfolio of its own, including two values of one setting and two settings
# turned off alone.
PORTFOLIO_CHANGES = {
    "default": {},
    "toc_max_images=32": {"toc_max_images": "32"},
    "toc_max_images=33": {"toc_max_images": "33"},
    "recheck_security_version off": {"recheck_security_version": "false"},
    "der_rsa off": {"der_rsa": "false"},
    "der_ecdsa off": {"der_ecdsa": "false"},
    "aes_128 off": {"aes_128": "false"},
    "aes_256 off": {"aes_256": "false"},
    "pqc off": {"oca_pqc": "false", "ml_dsa_87": "false"},
}


def test_every_portfolio_has_its_own_digest_and_identifier(tmp_path):
    digests = {}
    for label, changes in PORTFOLIO_CHANGES.items():
        (tmp_path / label).mkdir()
        digests[label] = portfolio_of(tmp_path / label, config_text(**changes))
    assert len(set(digests.values())) == len(digests), digests
    identifiers = {digest[:4] for digest in digests.values()}
    assert len(identifiers) == len(digests), digests


def test_a_switch_left_off_does_not_change_the_portfolio(tmp_path):
    """A switch at zero contributes nothing, whether left out or stated false,
    and whether or not the library implements it: an upgrade that adds one left
    off keeps every existing identifier."""
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    stated = config_text().replace("ml_dsa_87 = true\n",
                                   "ml_dsa_87 = true\nml_dsa_44 = false\n")
    stated = stated.replace("[encryption_cipher]\n", "[encryption_cipher]\nsm4_128_cbc = false\n")
    assert portfolio_of(tmp_path / "a", config_text()) == portfolio_of(tmp_path / "b", stated)


def test_an_optional_setting_stated_false_does_not_change_the_portfolio(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    assert "disabled = false\n" in config_text()
    assert portfolio_of(tmp_path / "a", config_text()) \
        == portfolio_of(tmp_path / "b", config_text(secure_boot_disabled=None))


def test_a_comment_only_edit_leaves_the_header_alone(tmp_path):
    """The header holds nothing of the file but its name, so editing a comment
    rebuilds nothing."""
    out = tmp_path / "oca_config.h"
    assert gen_config.generate(write_config(tmp_path, config_text()), str(out)) is True
    edited = write_config(tmp_path, "# Reviewed.\n" + config_text())
    assert gen_config.generate(edited, str(out)) is False


def test_the_header_depends_only_on_the_configuration(tmp_path):
    """The same file in two directories yields the same header, byte for byte, so a
    committed header does not change with whoever generated it."""
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    first = write_config(tmp_path / "a", config_text())
    second = write_config(tmp_path / "b", config_text())
    assert gen_config.header_for_config(first) == gen_config.header_for_config(second)


def test_generate_creates_the_header_and_its_directory(tmp_path):
    config = write_config(tmp_path, config_text())
    out = tmp_path / "gen" / "nested" / "oca_config.h"
    assert gen_config.generate(config, str(out)) is True
    assert out.read_text() == gen_config.header_for_config(config)


def test_an_unchanged_header_is_not_rewritten(tmp_path):
    """Leaving the file alone keeps its timestamp, which keeps a build incremental."""
    config = write_config(tmp_path, config_text())
    out = tmp_path / "oca_config.h"
    assert gen_config.generate(config, str(out)) is True
    os.utime(out, (1_000_000_000, 1_000_000_000))
    assert gen_config.generate(config, str(out)) is False
    assert out.stat().st_mtime == 1_000_000_000


def test_a_changed_configuration_rewrites_the_header(tmp_path):
    out = tmp_path / "oca_config.h"
    gen_config.generate(write_config(tmp_path, config_text()), str(out))
    changed = write_config(tmp_path, config_text(oca_pqc="false", ml_dsa_87="false"))
    assert gen_config.generate(changed, str(out)) is True
    assert "#define OCA_CFG_VARIANT_PQC 0\n" in out.read_text()


def test_a_switch_the_library_does_not_implement_has_no_value(tmp_path):
    """Stating one off is allowed, and generates nothing: no macro, and no
    entry in the resolved values."""
    text = config_text().replace("ml_dsa_87 = true\n", "ml_dsa_87 = true\nml_dsa_44 = false\n")
    values = gen_config.resolve_settings(gen_config.tomllib.loads(text))
    assert "" not in values
    assert set(values) == {s.macro for s in IMPLEMENTED}


def test_the_header_is_written_with_lf_line_endings(tmp_path):
    config = write_config(tmp_path, config_text())
    out = tmp_path / "oca_config.h"
    gen_config.generate(config, str(out))
    assert b"\r" not in out.read_bytes()


def test_a_header_with_crlf_line_endings_is_not_current(tmp_path):
    """A header converted to CRLF, as a checkout on another host can do, differs
    from what the generator writes, so --check reports it and a build rewrites
    it."""
    out = tmp_path / "oca_config.h"
    text = gen_config.header_for_config(write_config(tmp_path, config_text()))
    out.write_bytes(text.replace("\n", "\r\n").encode())
    assert gen_config.header_is_current(str(out), text) is False


def test_a_header_is_current_only_when_it_matches_exactly(tmp_path):
    out = tmp_path / "oca_config.h"
    text = gen_config.header_for_config(write_config(tmp_path, config_text()))
    assert gen_config.header_is_current(str(out), text) is False
    out.write_text(text)
    assert gen_config.header_is_current(str(out), text) is True
    out.write_text(text + "\n")
    assert gen_config.header_is_current(str(out), text) is False


def refuse_to_replace(source, destination):
    raise OSError(28, "No space left on device")


def test_a_failed_write_keeps_the_previous_header_and_leaves_no_temporary(
        tmp_path, monkeypatch):
    out = tmp_path / "gen" / "oca_config.h"
    gen_config.generate(write_config(tmp_path, config_text()), str(out))
    previous = out.read_text()
    changed = write_config(tmp_path, config_text(oca_pqc="false", ml_dsa_87="false"))
    monkeypatch.setattr(gen_config.os, "replace", refuse_to_replace)
    with pytest.raises(OSError):
        gen_config.generate(changed, str(out))
    assert out.read_text() == previous
    assert sorted(path.name for path in out.parent.iterdir()) == ["oca_config.h"]


@pytest.fixture
def restore_umask():
    """Puts the process umask back after a test that sets its own."""
    previous = os.umask(0o022)
    yield
    os.umask(previous)


@pytest.mark.parametrize("mask, mode", [
    pytest.param(0o022, 0o644, id="umask-022"),
    pytest.param(0o002, 0o664, id="umask-002"),
    pytest.param(0o077, 0o600, id="umask-077"),
])
def test_the_header_gets_the_mode_any_new_file_would(tmp_path, restore_umask, mask, mode):
    """The header is written through a temporary file, which is created private;
    it must not stay private, or a build run by one user cannot be read by
    another, or by a container running as someone else."""
    os.umask(mask)
    out = tmp_path / "gen" / "oca_config.h"
    gen_config.generate(write_config(tmp_path, config_text()), str(out))
    assert out.stat().st_mode & 0o777 == mode
    changed = write_config(tmp_path, config_text(oca_pqc="false", ml_dsa_87="false"))
    assert gen_config.generate(changed, str(out))
    assert out.stat().st_mode & 0o777 == mode


def refuse_to_set_the_umask(mask):
    raise AssertionError("the generator set the process umask")


def test_writing_the_header_leaves_the_umask_alone(tmp_path, monkeypatch):
    """Changing the umask, even briefly, can give another thread's new file the
    wrong mode."""
    monkeypatch.setattr(gen_config.os, "umask", refuse_to_set_the_umask)
    out = tmp_path / "gen" / "oca_config.h"
    assert gen_config.generate(write_config(tmp_path, config_text()), str(out))
    changed = write_config(tmp_path, config_text(oca_pqc="false", ml_dsa_87="false"))
    assert gen_config.generate(changed, str(out))


def repeat_then_vary(values):
    """An os.urandom stand-in that returns each of values in turn."""
    remaining = iter(values)
    return lambda size: next(remaining)


def test_a_file_already_at_the_temporary_name_is_left_alone(tmp_path, monkeypatch):
    """The temporary file is created exclusively, so a name already in use is
    skipped rather than overwritten."""
    out = tmp_path / "oca_config.h"
    taken = tmp_path / f".oca_config.h.{'00' * 6}.tmp"
    taken.write_text("someone else's file")
    monkeypatch.setattr(gen_config.os, "urandom", repeat_then_vary([b"\0" * 6, b"\1" * 6]))
    config = write_config(tmp_path, config_text())
    assert gen_config.generate(config, str(out))
    assert out.read_text() == gen_config.header_for_config(config)
    assert taken.read_text() == "someone else's file"
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        taken.name, "board.toml", "oca_config.h"]


def test_a_header_that_is_not_utf8_is_stale_and_rewritten(tmp_path, capsys):
    """A damaged header must not stop the build that would repair it."""
    config = write_config(tmp_path, config_text())
    out = tmp_path / "oca_config.h"
    out.write_bytes(b"\xff\xfe not a header\n")
    assert gen_config.header_is_current(str(out), gen_config.header_for_config(config)) is False
    assert gen_config.main(["--config", config, "--out", str(out), "--check"]) == 1
    assert "is missing or stale" in capsys.readouterr().err
    assert gen_config.main(["--config", config, "--out", str(out)]) == 0
    assert out.read_text() == gen_config.header_for_config(config)


@pytest.mark.parametrize("check", [False, True], ids=["write", "check"])
def test_a_header_path_that_is_a_directory_is_reported_in_one_line(tmp_path, capsys, check):
    config = write_config(tmp_path, config_text())
    out = tmp_path / "oca_config.h"
    out.mkdir()
    flags = ["--check"] if check else []
    assert gen_config.main(["--config", config, "--out", str(out), *flags]) == 2
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 1, lines
    assert lines[0].startswith(f"gen_config: {out}: ")


def refuse_to_open_the_header(path, *args, **kwargs):
    """An open() stand-in that refuses only oca_config.h."""
    if str(path).endswith("oca_config.h"):
        raise PermissionError(13, "Permission denied")
    return builtins.open(path, *args, **kwargs)


@pytest.mark.parametrize("check", [False, True], ids=["write", "check"])
def test_a_header_that_cannot_be_read_is_reported_in_one_line(
        tmp_path, capsys, monkeypatch, check):
    config = write_config(tmp_path, config_text())
    out = tmp_path / "oca_config.h"
    gen_config.generate(config, str(out))
    monkeypatch.setattr(gen_config, "open", refuse_to_open_the_header, raising=False)
    with pytest.raises(PermissionError):
        gen_config.generate(config, str(out))
    flags = ["--check"] if check else []
    assert gen_config.main(["--config", config, "--out", str(out), *flags]) == 2
    assert capsys.readouterr().err == f"gen_config: {out}: Permission denied\n"


# The command line is what the Makefile and an adopter's build run, so its exit
# codes and messages are part of the contract. Called in-process.


def test_the_command_line_writes_and_reports_only_on_change(tmp_path, capsys):
    config = write_config(tmp_path, config_text())
    out = tmp_path / "oca_config.h"
    assert gen_config.main(["--config", config, "--out", str(out)]) == 0
    assert capsys.readouterr().out == f"gen_config: wrote {out} from {config}\n"
    assert gen_config.main(["--config", config, "--out", str(out)]) == 0
    assert capsys.readouterr().out == ""


def test_the_command_line_exits_2_naming_every_problem(tmp_path, capsys):
    config = write_config(tmp_path, config_text(oca_classic="1", oca_pqc="2"))
    out = tmp_path / "oca_config.h"
    assert gen_config.main(["--config", config, "--out", str(out)]) == 2
    assert not out.exists()
    assert capsys.readouterr().err.splitlines() == [
        f"gen_config: {config}: variants.oca_classic must be true or false, not 1",
        f"gen_config: {config}: variants.oca_pqc must be true or false, not 2",
    ]


def test_check_accepts_a_current_header(tmp_path):
    config = write_config(tmp_path, config_text())
    out = tmp_path / "oca_config.h"
    gen_config.generate(config, str(out))
    assert gen_config.main(["--config", config, "--out", str(out), "--check"]) == 0


def test_check_refuses_a_stale_header_without_touching_it(tmp_path, capsys):
    out = tmp_path / "oca_config.h"
    gen_config.generate(write_config(tmp_path, config_text()), str(out))
    before = out.read_bytes()
    config = write_config(tmp_path, config_text(toc_max_images="8"))
    assert gen_config.main(["--config", config, "--out", str(out), "--check"]) == 1
    assert out.read_bytes() == before
    assert "is missing or stale" in capsys.readouterr().err


def test_check_refuses_a_missing_header_without_creating_it(tmp_path):
    config = write_config(tmp_path, config_text())
    out = tmp_path / "oca_config.h"
    assert gen_config.main(["--config", config, "--out", str(out), "--check"]) == 1
    assert not out.exists()


@pytest.mark.parametrize("name, printed", [
    ("signature_pqc.ml_dsa_87", "1"),
    ("der.ecdsa_signature", "0"),
    ("signature_pqc.ml_dsa_44", "0"),
    ("limits.toc_max_images", "16"),
], ids=["on", "off", "not-implemented", "count"])
def test_print_writes_one_resolved_value(tmp_path, capsys, name, printed):
    config = write_config(tmp_path, config_text(toc_max_images="16", der_ecdsa="false"))
    assert gen_config.main(["--config", config, "--print", name]) == 0
    assert capsys.readouterr().out == f"{printed}\n"
    assert os.listdir(tmp_path) == ["board.toml"]


def test_print_refuses_a_name_that_is_no_setting(tmp_path, capsys):
    config = write_config(tmp_path, config_text())
    assert gen_config.main(["--config", config, "--print", "ml_dsa_87"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "no setting is named ml_dsa_87" in captured.err


def test_print_all_writes_every_setting(tmp_path, capsys):
    config = write_config(tmp_path, config_text(aes_128="false"))
    assert gen_config.main(["--config", config, "--print-all"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [line.split("=")[0] for line in lines] == [s.name for s in gen_config.SETTINGS]
    printed = dict(line.split("=") for line in lines)
    assert printed["encryption_cipher.aes_128_cbc"] == "0"
    assert printed["encryption_cipher.aes_256_cbc"] == "1"
    assert printed["limits.toc_max_images"] == "256"


def test_print_all_states_the_portfolio_the_header_names(tmp_path, capsys):
    """Every line of --print-all that is not zero is a line of the portfolio,
    so a build system can name the header's portfolio from the file alone."""
    config = write_config(tmp_path, config_text(oca_pqc="false", ml_dsa_87="false"))
    assert gen_config.main(["--config", config, "--print-all"]) == 0
    lines = capsys.readouterr().out.splitlines()
    stated = "".join(f"{line}\n" for line in sorted(lines) if not line.endswith("=0"))
    assert stated == header_portfolio_text(gen_config.header_for_config(config))


def test_print_refuses_an_invalid_configuration(tmp_path, capsys):
    config = write_config(tmp_path, config_text(oca_pqc="2"))
    assert gen_config.main(["--config", config, "--print", "variants.oca_pqc"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "variants.oca_pqc must be true or false, not 2" in captured.err


@pytest.mark.parametrize("argv", [
    ["--config", "board.toml"],
    ["--config", "board.toml", "--out", "oca_config.h", "--check", "--print-all"],
    ["--config", "board.toml", "--print", "variants.oca_pqc", "--print-all"],
], ids=["no-out-nothing-to-print", "check-and-print", "print-twice"])
def test_the_command_line_refuses_a_contradictory_request(argv):
    with pytest.raises(SystemExit) as caught:
        gen_config.main(argv)
    assert caught.value.code == 2


# ---------------------------------------------------------------------------
# Notes: configurations that build, and that the generator remarks on
# ---------------------------------------------------------------------------


def notes_for(tmp_path, text):
    """The notes the generator has for a configuration given as TOML text."""
    return gen_config.notes_for_config(write_config(tmp_path, text))


@pytest.mark.parametrize("name", ["oca_config.toml", "classic_only.toml", "pqc_only.toml",
                                  "hash_only.toml"])
def test_the_shipped_configurations_draw_no_note(name):
    directory = os.path.dirname(DEFAULT_CONFIG) if name == "oca_config.toml" else BUILD_CONFIG_DIR
    assert gen_config.notes_for_config(os.path.join(directory, name)) == []


@pytest.mark.parametrize("signature, hash_off, named", [
    ("rsa", "sha2_256", "RSA-3072, RSASSA-PKCS1-v1_5, SHA-256 with SHA2-256"),
    ("ecdsa_p256", "sha2_256", "ECDSA P-256, SHA-256 with SHA2-256"),
    ("ecdsa_p384", "sha2_384", "ECDSA P-384, SHA-384 with SHA2-384"),
])
def test_a_signature_enabled_without_its_hash_draws_a_note(tmp_path, signature, hash_off, named):
    """Such a build is valid, and refuses every bundle the packer signs with
    that algorithm, so the generator says so by name."""
    only = {name: "false" for name in ("rsa", "ecdsa_p256", "ecdsa_p384") if name != signature}
    only.update({"der_rsa": "false", "der_ecdsa": "false", "kdf": "false", "aes_128": "false",
                 "aes_256": "false", "preshared": "false", hash_off: "false"})
    notes = notes_for(tmp_path, config_text(**only))
    assert len(notes) == 1
    assert named in notes[0]
    assert "this build refuses every such bundle" in notes[0]


def test_a_signature_with_its_hash_draws_no_note_when_the_other_hash_is_off(tmp_path):
    assert notes_for(tmp_path, config_text(rsa="false", ecdsa_p256="false", der_rsa="false",
                                           kdf="false", aes_128="false", aes_256="false",
                                           preshared="false", sha2_256="false")) == []


def test_payload_encryption_without_sha2_256_draws_a_note(tmp_path):
    """[hash] does not reach the key derivation, which is HMAC-SHA-256
    whatever hash the manifest names."""
    notes = notes_for(tmp_path, config_text(rsa="false", ecdsa_p256="false", der_rsa="false",
                                            sha2_256="false"))
    assert len(notes) == 1
    assert notes[0].startswith("encryption_kdf.sp800_108_hmac_sha256 is on and "
                               "hash.sha2_256 is off")


def test_the_signature_hashes_are_the_packers():
    """The generator's table of what each classical algorithm signs names the
    hash the packer hashes a bundle with, for every type the packer signs."""
    by_name = {setting.name: setting for setting in gen_config.SETTINGS}
    assert {by_name[signature].code: by_name[signed_hash].code
            for signature, signed_hash in gen_config.SIGNATURE_HASHES.items()} \
        == oca_constants.CLASSIC_SIGNATURE_HASH_TYPES


def test_a_note_is_printed_when_the_header_is_written_and_fails_nothing(tmp_path, capsys):
    config = write_config(tmp_path, config_text(rsa="false", ecdsa_p256="false", der_rsa="false",
                                                sha2_256="false"))
    out = tmp_path / "gen" / "oca_config.h"
    assert gen_config.main(["--config", config, "--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert f"gen_config: {config}: note: encryption_kdf.sp800_108_hmac_sha256 is on" \
        in captured.err
    assert out.exists()
    # An unchanged header is not rewritten, and the note is not repeated.
    assert gen_config.main(["--config", config, "--out", str(out)]) == 0
    assert capsys.readouterr().err == ""
    assert gen_config.main(["--config", config, "--out", str(out), "--check"]) == 0
    assert capsys.readouterr().err == ""

