<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc. -->
# Tenstorrent OCA Boot Manifest

[![CI](https://github.com/tenstorrent/tt-oca-manifest/actions/workflows/ci.yml/badge.svg)](https://github.com/tenstorrent/tt-oca-manifest/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

## Overview

This repository is the home of the **OCA (Open Chiplet Atlas) boot manifest** tooling: the
Python producer and the C consumer/validation library.

- **Specification** — the format itself is specified by the Open Chiplet Atlas project and
  published at
  [openchipletatlas.org/specifications/oca/latest](https://www.openchipletatlas.org/specifications/oca/latest).
  It is the authority this repository implements; it is not maintained here.
- **Producer** — a Python package (`tt_boot_manifest`) that constructs, signs, and
  optionally encrypts OCA boot manifest bundles from YAML configuration files.
- **Consumer** — a freestanding C parser and validator library plus host CLI under
  [validators/oca/](validators/oca/) that reads bundles back the same way the silicon's
  on-chip parser will.

An OCA manifest is a fixed-sized format comprised of metadata describing
security configuration, usage constraints and payload information. The manifest is
followed by a `PTOC`-prefixed payload table-of-contents, with two on-disk variants: 

- `oca-classic` (magic `OCAC`)
- `oca-pqc` (magic `OCAP`)

The combination of the manifest plus associated payload images is referred to a "bundle".
The manifest format provides robust anti-rollback and security controls, layout for 
co-signer and assigned-key (verifier-key) entries, and a managed path for the post-quantum 
cryptography transition.

Key features:
- **Manifest-based packaging**: YAML config files define the bundle; `manifest_format` picks the variant
- **Secure boot / signing**: RSA-3072, ECDSA P-256 and ECDSA P-384 via local keys or AWS KMS, and post-quantum
  signatures (ML-DSA-87 today) via local keys, alone or alongside a classical signature
  (hybrid); HSM is reserved
- **Payload encryption**: AES-256-CBC (default) or AES-128-CBC, keyed by a
  NIST SP 800-108r1 KDF over a 192-byte structured input block
- **Usage constraints**: chiplet/package/system-ID, lifecycle, version-range, and demotion gating
- **Device-state security**: ROOT-key revocation and anti-rollback security version checks, enforced by the OCA validator
- **Python package**: installable via pip for easy integration

Project documents: [CONTRIBUTING.md](CONTRIBUTING.md) ·
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [SECURITY.md](SECURITY.md) ·
[LICENSE](LICENSE) · [LICENSE-DOCS](LICENSE-DOCS) ·
[LICENSE_understanding.txt](LICENSE_understanding.txt) · [NOTICE](NOTICE)

## Prerequisites

For the Python packer:

- **Python 3.11+**
- **pip** (Python package installer)

Additionally, for building and running the OCA C validator (and the test suite's
validator integration tests, which skip without it):

- A host **C toolchain** with `-std=c99` support (gcc 12+ or clang 16+)
- **OpenSSL 3.5 or later** development headers, discovered via **pkg-config**
  (macOS: `brew install openssl@3`; Debian 13+ or Ubuntu 26.04+:
  `apt install libssl-dev pkg-config`). The validator CLI verifies ML-DSA-87,
  which OpenSSL provides from 3.5; with an older OpenSSL its build stops with the
  reason, and the integration tests skip saying so. Ubuntu 24.04's `libssl-dev`
  is 3.0.
- **CMake 3.20+ and Ninja**, for the tests that build the
  [validator integration guide](validators/oca/INTEGRATION.md)'s build snippets,
  which skip without them.
- **doxygen**, for the documentation gate test, which skips without it. Any
  current release works **except 1.9.8** — the version Ubuntu 24.04 LTS currently
  packages — which falsely reports documented functions as undocumented
  ([doxygen/doxygen#11147](https://github.com/doxygen/doxygen/issues/11147),
  fixed in 1.13.0). The test detects that defect and skips with an
  explanation; CI pins 1.18.0.

## Installation

### Package Dependencies

The package is configured via `pyproject.toml` with the following dependencies:

**Core dependencies:**
- `cryptography>=48.0.0` - Cryptographic operations (RSA, ECDSA, ML-DSA, AES, hashing);
  48.0.0 is the first release whose wheels provide ML-DSA
- `ruamel.yaml>=0.17.0` - YAML configuration parsing (preserves comments and formatting)

**Optional dependencies:**
- `boto3>=1.40.0` - AWS KMS integration (install with `[aws]`)
- `pytest>=7.0.0` - Test framework (install with `[dev]`)
- `pytest-cov>=4.0.0` - Test coverage reporting (install with `[dev]`)

### Install as a Python Package

Install the package in your Python environment:

```bash
# Basic installation (core dependencies only)
pip install -e .

# With development dependencies (includes pytest, pytest-cov)
pip install -e ".[dev]"

# With AWS KMS support (includes boto3 for AWS signing)
pip install -e ".[aws]"

# Install everything (dev + AWS dependencies)
pip install -e ".[dev,aws]"
```

The distribution is named `tt-oca-manifest`; the import package is
`tt_boot_manifest`, so existing `python -m tt_boot_manifest.pack_images`
workflows work unchanged.

## Package Structure

The package is organized as follows:

```
tt-oca-manifest/
├── src/                          # tt_boot_manifest package
│   ├── pack_images.py            # CLI entry point; dispatches on manifest_format
│   ├── pack_images_constants.py  # Signing/encryption constants shared by the tooling
│   ├── manifest_signing.py       # Signing infrastructure (local, AWS, HSM)
│   ├── aes128cbc.py              # AES-128-CBC (encryption_type 0x01)
│   ├── aes256cbc.py              # AES-256-CBC (encryption_type 0x02, the default)
│   ├── utils.py                  # Configuration loading and validation
│   └── oca/                      # Producer for oca-classic / oca-pqc
│       ├── entry.py              #   OCA assembly entry point (pack_oca_bundle)
│       ├── constants.py          #   OCA offsets/sizes/enums — source of truth for the C mirror
│       ├── validators.py         #   Config validation + deferred-feature rejection
│       ├── combined.py           #   oca-combined multi-manifest image assembly
│       └── ...                   #   manifest/payload/encryption/usage-constraints builders
├── validators/
│   └── oca/                      # Consumer: freestanding C validator library + host CLI (oca-validate)
│       ├── lib/                  #   The library itself — vendor THIS into a target firmware project
│       └── test/                 #   Host harness (oca-validate CLI, C unit tests, fixtures) — never shipped to silicon
├── tools/
│   └── aws_sso.py                # AWS SSO credential refresh (the `aws-sso` console script)
├── tests/                        # Test suite (pytest) — producer, signing, and C-validator integration
│   ├── signing_keys/             # Development test signing keys only — never production
│   ├── test_manifest_signing.py  # Signing and verification tests
│   ├── test_key_hygiene.py       # The committed-development-key guard
│   ├── test_oca_*.py             # Producer, signing, encryption, PQC, combined, validator tests
│   └── conftest.py               # Pytest configuration
├── configs/                      # Example YAML configs (oca_*.yaml)
├── examples/                     # Usage examples
└── pyproject.toml                # Package metadata and dependencies
```

### Import Structure

**Source files** (`src/`) use **relative imports** to function as a proper Python package:
```python
# Inside src/ files
from .utils import load_config
from .pack_images_constants import *
```

**Test files** (`tests/`) import from the **installed package**:
```python
# Inside tests/ files
from tt_boot_manifest.utils import load_config
from tt_boot_manifest.pack_images import generate_images
```

This structure ensures the package works correctly when installed via pip while maintaining a clean test environment.

## Quick Start

### Using the Package Programmatically

```python
from tt_boot_manifest.pack_images import pack_images

# Generate a signed OCA bundle from a YAML configuration
success = pack_images(
    config_path="configs/oca_classic_example.yaml",
    output_path="out/oca_classic.bin",
    verbose=True
)

if success:
    print("✓ Manifest generation completed!")
```

The config's **required** `manifest_format` field selects the packer:
`oca-classic` or `oca-pqc` builds a single bundle; `oca-combined` assembles
already-configured bundles into one deployable image.

### Command-Line Usage

```bash
python -m tt_boot_manifest.pack_images \
    --config configs/oca_classic_example.yaml \
    --out out/oca_classic.bin \
    -v
```

See [examples/oca_classic_basic/](examples/oca_classic_basic/) for a complete
worked example, including independent verification of the output.

## OCA Manifest Generation

Every OCA manifest is a fixed-layout body followed by a `PTOC`-prefixed payload
TOC (280-byte entries), signed through the `local` / `aws` signing authorities.

### OCA manifest variants

OCA defines two manifest variants that flow through one assembly path and are
read back by one validator. Field names are shared, not variant-prefixed: a
field present in both variants has the same name and (where the layout allows)
the same offset.

| `manifest_format` | Magic | Body size | Description |
|-------------------|-------|-----------|-------------|
| `oca-classic` | `OCAC` | 4096 bytes | Classical-crypto manifest. |
| `oca-pqc` | `OCAP` | 36864 bytes | Post-Quantum manifest — a **superset** of Classic: every shared field keeps its Classic offset, with the PQC-only fields inserted ahead of the unsigned tail. |

A secure-boot manifest carries one or two signatures, each over the variant's
signed region. `secure_boot_classic` and `secure_boot_pqc` choose which:

| Signed with | Variant | `secure_boot_classic` | `secure_boot_pqc` | `secure_boot_control` |
|---|---|---|---|---|
| RSA-3072, ECC P-256 or ECC P-384 | `oca-classic` or `oca-pqc` | 1 (the default) | 0 (the default) | `0x03` |
| Classical **and** PQC (hybrid) | `oca-pqc` | 1 | 1 | `0x07` |
| PQC only | `oca-pqc` | 0 | 1 | `0x05` |

A classically signed manifest needs only the classical fields, and they are the
same on either variant:

```yaml
manifest_format: oca-classic        # or oca-pqc
secure_boot: 1
signature_type: 0x01                # RSA-3072 PKCS#1 v1.5 / SHA-256; 0x05 for ECC P-256, 0x06 for ECC P-384
signing_authority: local            # or aws
signing_key_file: "<path to classical private key>"
public_key_select_classic: 0x01     # authorize classical key slot 0
```

A hybrid manifest adds the PQC class alongside them. The PQC class supports
ML-DSA-87 today: pure FIPS 204 over the signed region with the empty context,
signed through the `local` authority:

```yaml
manifest_format: oca-pqc
secure_boot: 1
secure_boot_classic: 1              # the default, stated for clarity
secure_boot_pqc: 1

# Classical class
signature_type: 0x01
signing_authority: local
signing_key_file: "<path to classical private key>"
public_key_select_classic: 0x01

# PQC class
signature_type_pqc: 0x33            # FIPS 204 ML-DSA-87
signing_authority_pqc: local
signing_key_file_pqc: "<path to ML-DSA-87 private key>"
public_key_select_pqc: 0x01         # authorize PQC key slot 0
```

A consumer verifies a hybrid manifest as a logical AND: both signatures must
verify against authorized, unrevoked keys. The one exception is a device that has
disabled a whole signature group with its group code: it skips that group's
signature and verifies the other. For a PQC-only manifest, set
`secure_boot_classic: 0` and remove the classical fields; the packer rejects a
signing field whose class is off, whatever its value — `0`, an empty string or an
empty YAML value still names the field. With `secure_boot: 0` both classes are
off, so an unsigned build names no signing field at all.

ML-DSA signing is hedged, so the 4627-byte ML-DSA-87 signature value differs from
one build to the next; every other byte of the bundle is reproducible. Other PQC
signature algorithms and KEM (ML-KEM) are deferred and rejected fast (see the
table below).

See [examples/oca_classic_basic/](examples/oca_classic_basic/) for a runnable
Classic demo; [configs/oca_pqc_example.yaml](configs/oca_pqc_example.yaml) for a
non-secure PQC example; and
[configs/oca_pqc_signed_example.yaml](configs/oca_pqc_signed_example.yaml) and
[configs/oca_pqc_hybrid_example.yaml](configs/oca_pqc_hybrid_example.yaml) for
PQC-only and hybrid signing.

### Supported / deferred OCA features (beta release)

| Area | Supported | Deferred to a future feature pass |
|------|-----------|-----------------------------------|
| Format selector | `oca-classic`, `oca-pqc`, `oca-combined` | — |
| Signature algorithm | Classical class: RSA-3072 PKCS#1 v1.5 + SHA-256 (`0x01`), ECC P-256 + SHA-256 (`0x05`), ECC P-384 + SHA-384 (`0x06`), for both variants. PQC class (`oca-pqc`): ML-DSA-87 (`signature_type_pqc: 0x33`). PQC-only and hybrid signing | RSA-PSS, RSA-4096, ECC P-521, Ed25519, Ed448; ML-DSA-44 / -65, FN-DSA, SLH-DSA; KEM (ML-KEM) |
| Hash algorithm | SHA2-256 (`0x01`) and SHA2-384 (`0x02`), one for the whole bundle. A classically signed manifest takes the hash its signature is over; see [Manifest and payload hashes](#manifest-and-payload-hashes) | SHA2-512, SHA3 and SHAKE256; a `manifest_hash_type` other than the hash the classical signature is over; a `payload_hash_type` other than the manifest's |
| Signing authority | `local`, `aws` for the classical class; `local` for ML-DSA-87 | `hsm`; `aws` for ML-DSA-87 |
| Payload encryption | AES-256-CBC (`0x02`, the default) and AES-128-CBC (`0x01`), key derived from a pre-shared secret via SP 800-108r1 CTR-HMAC-SHA-256 over the 192-byte input block (`local` authority) | KEM-wrapped keys, any other cipher or KDF identifier, `aws` / `hsm` encryption authority |
| Multi-image payload | Yes (`PTOC` TOC of 280-byte entries; images 8-byte aligned) | — |
| ROOT-key revocation & anti-rollback | Classic `public_key_classic_revoke`, `manifest_security_version` (128 posture flags), and `manifest_security_control` update controls — the validator enforces revoke-before-key-use, bit-superset anti-rollback, and a post-verify device-state commit, per signature class, and `public_key_pqc_revoke` on a PQC manifest | — |
| Signature posture registers | `signature_cohort_enforce` and `signature_class_revoke` — validated (including the `0xCA` / `0xAC` group-code interlock), folded into device state by the post-verify commit, and the accumulated device state applied at every secure boot: a disabled algorithm class or an unmet ROOT-key cohort is refused | Cohort enforcement for the verifier-key and co-signer entities, which are not verified |
| Public key / signature encodings | Raw bytes (`0x02`, the default) for every algorithm, and the only PQC encoding; ASN.1 DER (`0x01`) for RSA public keys (PKCS#1 `RSAPublicKey`) and ECDSA signatures. Each value is bounded by its size field | Integrator-defined encodings (`0xF0`–`0xFF`) |
| Verifier-key entry | — | `use_verifier_key` and every `verifier_*` field |
| Co-signer entries | — | `co_signers: [...]` and every `co_signer_*` field |

Configs that trigger a deferred feature fail fast with a single-line error of
the form `error: OCA feature deferred to future pass: <feature> (field <field>)`
within one second of tool invocation.

### Manifest and payload hashes

A bundle carries four kinds of hash:

- `manifest_hash`, over the manifest's signed region.
- `payload_hash`, over the payload's table of contents. For an encrypted
  payload it is over the whole ciphertext instead.
- `payload_hash_chain`, a chain over the plaintext table of contents and every
  image.
- One hash per image, in that image's table-of-contents entry.

`manifest_hash_type` names the first and `payload_hash_type` the other three.
The packer writes SHA2-256 (`0x01`) or SHA2-384 (`0x02`), and one of them for
the whole bundle.

A classical signature is over a digest of the signed region, and `manifest_hash`
is a digest of the same bytes. The packer uses one hash for both, so a consumer
hashes the manifest once: the digest that checks `manifest_hash` is the digest
the signature is verified against.

| Signed with | Hash of the bundle |
|---|---|
| RSA-3072 (`0x01`) or ECC P-256 (`0x05`) | SHA2-256 |
| ECC P-384 (`0x06`) | SHA2-384 |
| ML-DSA-87 alone, or nothing | SHA2-256, or SHA2-384 when the config states it |

Leave both fields out and the packer writes the hash in the table. Stating one is
allowed when it agrees:

```yaml
signature_type: 0x06                # ECC P-384, over a SHA2-384 digest
manifest_hash_type: 0x02            # optional: SHA2-384 is what 0x06 gives
payload_hash_type: 0x02             # optional: follows manifest_hash_type
```

The packer rejects a `manifest_hash_type` that is not the hash the classical
signature is over, and a `payload_hash_type` that is not the manifest's, naming
the field. The format allows both combinations. This tooling does not write
them, because each makes a consumer compute a second hash. ML-DSA-87 signs the
signed region itself, not a digest of it, so it sets no hash: a hybrid manifest
takes the hash of its classical signature.

One hash for a bundle is not always one hash for a consumer. An encrypted
payload's key is derived with HMAC-SHA-256 whatever the bundle's hash, so a
consumer of ECC P-384 bundles needs SHA-256 as well if it decrypts.

A consumer accepts only the hashes its build enables. The validator library
checks each field by its own type and holds a manifest to no rule between the
two. It hands the consumer's signature verifier the digest it computed for
`manifest_hash` when that is the digest the signature is over, which is every
bundle this packer signs classically; see
[validators/oca/INTEGRATION.md](validators/oca/INTEGRATION.md), "The digest the
verifier is handed".

### Payload encryption

Set `encrypted_payload: 1` (secure boot required) to encrypt the whole payload
(table of contents + all images) with **AES-256-CBC** or **AES-128-CBC**, selected
by `encryption_type`. Set it explicitly; when omitted it defaults to the stronger
AES-256-CBC. The AES key is derived from a supplied **pre-shared secret** via the
NIST SP 800-108r1 Counter Mode (HMAC-SHA-256) key-derivation function — the secret
is never used directly as the key and never written into the manifest. Applies
identically to the `oca-classic` and `oca-pqc` variants. See
[configs/oca_encrypted_example.yaml](configs/oca_encrypted_example.yaml).

```yaml
secure_boot: 1
encrypted_payload: 1
encryption_type: 0x02                      # 0x02 = AES-256-CBC (default), 0x01 = AES-128-CBC
encryption_key_derivation_function: 0x0001 # SP 800-108r1 CTR HMAC-SHA-256
encryption_shared_secret_select: 1         # which provisioned secret, 1 to 8
encryption_secret: "<64 hex chars>"        # 32-byte secret; OR encryption_secret_file: <path>
encryption_iv: "<32 hex chars>"            # 16-byte IV — optional, generated if omitted
encryption_kdf_input: "<128 hex chars>"    # 64-byte KDF context — optional, generated if omitted
```

`encryption_shared_secret_select` is an index recorded in the manifest that
tells the consumer which of its provisioned pre-shared secrets to feed the KDF;
it is metadata, not a decryption input.

**Key-derivation input block** The KDF does *not*
run over `encryption_kdf_input` alone. It runs over a fixed **192-byte structured
input block** — `header(32) ‖ label(32) ‖ context(64) ‖ entropy(64)` — where the
header carries fixed key-purpose metadata with the derived-key length in its
`out_bits` field, the label is the ASCII string `KM_CLASS_BL` (null-padded), the
context is the manifest's full 64-byte `encryption_kdf_input` field, and the
entropy region is zero. The PRF stream is
`HMAC-SHA-256(secret, be16(i) ‖ block ‖ be16(L))` truncated to `L/8` bytes, with
the 16-bit counter `i` starting at 1 and `L` the derived-key length in bits (256
for AES-256-CBC, 128 for AES-128-CBC). A producer and consumer that do not
assemble these bytes identically cannot exchange an encrypted payload. The
derivation binds no device state, so it is reproducible in every lifecycle state.
Known-answer vectors are locked down in
[tests/test_oca_kdf_kat.py](tests/test_oca_kdf_kat.py).

The IV and KDF input may be supplied for a byte-reproducible build, or omitted
to have the tool generate random values and record them in a side-car file
`encrypt_inputs_<last 8 hex of the manifest hash>.json` (the side-car holds only
those public inputs, never the secret). `payload_hash` covers the stored
ciphertext; `payload_hash_chain` covers the plaintext.

The consumer verifies `payload_hash` over the ciphertext **before** decrypting
(authenticate-then-decrypt), then decrypts and confirms `payload_hash_chain`
over the recovered plaintext. A memory-constrained consumer may decrypt **in
place**, over the ciphertext, so an encrypted payload needs one buffer rather
than two — see [in-place payload
decryption](validators/oca/README.md#in-place-payload-decryption-constrained-targets).
With the host validator:

```bash
oca-validate --manifest bundle.bin \
    --payload-secret <64 hex chars> \    # or [<slot>:]<hex>, or --payload-secret-file
    --payload-out recovered_payload.bin  # decrypted payload on success
```

Supply one secret per provisioned slot with `--payload-secret <slot>:<hex>`
(a bare secret is slot 1); the validator picks the one matching the manifest's
`encryption_shared_secret_select`.

Where the key material comes from is an *encryption authority* abstraction
(`encryption_authority`, default `local`); `aws` and `hsm` are reserved and
rejected today rather than shipping a partial implementation.

### Secure-boot device state (ROOT-key revocation & anti-rollback)

Under secure boot, the manifest carries device-state controls that a consumer
enforces at boot and folds into its own write-once state (fuses/OTP) after a
successful, authenticated verification. See
[configs/oca_secure_boot_device_state_example.yaml](configs/oca_secure_boot_device_state_example.yaml)
for a full worked example.

```yaml
secure_boot: 1
signature_type: 0x01                # RSA-3072 PKCS#1 v1.5 / SHA-256
signing_key_file: "<path to signing key>"
public_key_select_classic: 0x01     # authorize the signing key (group 1, slot 0)
public_key_classic_revoke: 0x06     # revoke retired/compromised slots 1 and 2
manifest_security_version: 0x07     # 128-bit posture flags (one bit per resolved issue)
manifest_security_control: 0x00     # 0x00 = production; 0x3F suppresses device-state updates (dev)
signature_cohort_enforce: 0x01      # ROOT key must present a classical signature
signature_class_revoke: 0x00        # no algorithm class revoked
```

- **ROOT-key revocation** — `public_key_select_classic` authorizes keys and
  `public_key_classic_revoke` marks slots revoked (both 128-bit bitmaps: 7 groups
  of 16, top 16 bits reserved). The validator refuses to use a selected key that
  is revoked — in the manifest **or** the device's stored revocation state —
  *before* verifying the signature. Do not revoke the slot you select.
- **Anti-rollback security version** — `manifest_security_version` is a 128-bit
  field of independent posture flags (not a linear counter). The validator rejects
  a manifest whose flags are not a **bit-superset** of the device's stored value,
  so an older manifest missing a flag the device already recorded is refused as a
  rollback.
- **Signature posture** — `signature_cohort_enforce` and `signature_class_revoke`
  are device control registers for managing the post-quantum transition. The first
  says which signature cohorts (classical, PQC, or both) each signed entity must
  present, with a 4-bit nibble per entity so the ROOT key, verifier key, and each
  co-signer advance independently. The second disables algorithm classes outright,
  and each half carries a group code — `0xCA` classical, `0xAC` PQC — that must be
  written **exactly** or left `0x00`; a fragment is rejected, because these updates
  accumulate by OR and fragments from separate manifests would otherwise add up to
  a group-wide revocation no single manifest declared. Setting every algorithm
  bit of a group without its group code is rejected too — b[7:0] for classical;
  b[26:24], b[30:28] and b31 for PQC — since disabling a whole group takes the
  code itself. Neither register affects the
  boot that carries it: both take effect from the next boot onward, when the
  validator refuses a manifest verified by a disabled algorithm class, or one whose
  `secure_boot_control` does not enforce a cohort the device demands of the ROOT
  key. A group code works differently from a class bit: a signature in a group the
  device has disabled is skipped, not refused. The hybrid manifest that delivers a
  group code therefore keeps booting on its other signature once the code is
  stored, and a manifest with no signature left to verify is refused. Setting both
  group codes under enforced secure boot bricks the device.
- **Device-state updates** — after a successful verification the consumer OR-s the
  manifest's revocations, security-version flags, and signature posture into its
  stored state (bits only ever turn on). The six disable bits in
  `manifest_security_control` suppress those updates: leave `0x00` for production
  so the device advances on each boot; set `0x3F` on development manifests to avoid
  burning fuses while iterating.

These checks engage whenever secure boot is in force — the `secure_boot` enable
bit **or** a device-reported signal (lifecycle/fuses), defaulting to in-force when
neither is present — and share that determination with signature verification.
They are validated end-to-end by [`validators/oca/`](validators/oca/). ROOT-key
revocation is per signature class: a PQC manifest's `public_key_pqc_revoke` is
checked and committed against the device's PQC state, separately from the
classic state. Either bitmap is carried and committed whichever class signs the
manifest, so a PQC-only manifest can still revoke classical keys.

### Usage-constraints control plane

The `usage_constraints` block gates firmware-to-device matching. Producers
can either set the raw `selector_bits` integer directly or use the ergonomic
shapes that auto-derive it:

- **Per-byte identity selection** — pick individual `chiplet_id` / `package_id`
  / `system_id` bytes via sparse mapping (`{0: 0xDE, 1: 0xAD}`) or a dense
  `value` + `selected`/`mask` form. Unselected positions auto-fill with `0xA5`.
- **Lifecycle named-state lists** — declare permitted lifecycle states by
  name (`[TEST_DEV, PROD_END]`); the packer OR's the bits and sets the
  per-level enable bit in `selector_bits[96..98]`.
- **Version-range halves** — independently-optional `min` / `max` halves per
  level (`chiplet`/`package`/`system`); enable bits set in `selector_bits[99..104]`.
- **Demotion control** — accepts either a 16-bit raw integer or a list of
  vendor-defined flags (`BL1_DEMOTION_VALID`, `BL1_DEMOTION_ENABLE`,
  `BL2_DEMOTION_VALID`, `BL2_DEMOTION_ENABLE`).

Combining raw `selector_bits` with an ergonomic-shaped field is rejected with
a single-line error that names both inputs and embeds the equivalent
`selector_bits` value the ergonomic fields would have produced. Legacy
hex-string identity values continue to compose with `selector_bits` for
backward compatibility. See
[examples/oca_classic_basic/README.md](examples/oca_classic_basic/README.md#usage-constraints-control-plane)
for full recipes and the combined example at
[configs/oca_classic_control_plane_example.yaml](configs/oca_classic_control_plane_example.yaml).

### Consumer-side library (C parser / validator, plus host CLI)

The Python packer produces bundles; the C library under
[`validators/oca/`](validators/oca/) serves as a consumer reference design that
reads a manifest before confirming and authenticating it. It is a full manifest 
parser as much as it is validator. A boot ROM that identifies a manifest, locates 
its payload, selects  an image by type and stages it to `load_addr` is a first-class 
use of this library,  not a side effect of asking for a PASS/FAIL verdict. 
Tenstorrent's OCAH SEP boot ROM is one such consumer.

The parsing surface stands on its own:

- `oca_peek_manifest()` identifies the variant and reports how many bytes the
  body occupies, from a 20-byte head and without cryptography. Because it
  authenticates nothing, it is the one operation safe to run directly against a
  flash window an attacker can still reach — which is what lets a staged consumer
  know how much to copy inward before it can trust anything.
- `oca_payload_region()` / `oca_toc_info()` / `oca_toc_image_at()` decode the
  payload table-of-contents, giving each image's `load_addr`, `entry_point`, type
  and version for staging and execution. They re-derive the TOC bounds, so a
  malformed or hostile TOC cannot yield an out-of-range pointer or length
  (`oca-validate --list-images` prints exactly what they read).

The `oca_check_*` functions are individually callable too, so a consumer composes
the policy it needs instead of taking the whole pipeline — but decoding structure
is not a trust statement: the accessors are bounds-safe and verify nothing,
integrity comes from the payload check (`oca_check_payload()` /
`oca_check_payload_at()`), and authenticity from the signature.
[`validators/oca/INTEGRATION.md`](validators/oca/INTEGRATION.md) is the authority
on the staged boot flow and on which guarantee each step actually buys.

The library itself is freestanding; the host CLI (`oca-validate`) wires OpenSSL 3.5+
in for cryptography and takes hardware-identity values via command-line flags. One
library and one binary handle every variant: the manifest magic selects Classic
or PQC at runtime and integrators never pick a variant when calling the library.
`make -C validators/oca check` packs the canonical fixtures via the packer and
round-trips each through the C validator — drift between producer and consumer
fails CI loudly via the layout-sync gate documented in
[`validators/oca/README.md`](validators/oca/README.md).

A consumer that must **never** accept a given variant (for example a pre-PQC
boot ROM) can compile the other out at build time. `make -C
validators/oca classic-only` builds with PQC excluded and `pqc-only`
with Classic excluded (`both`, the default, accepts every variant); an
excluded variant is then reported as an unsupported-variant failure rather
than validated. This is the only build-time variant choice — there is no
per-variant source fork. A variant is a manifest layout, not a signature
class: the `pqc-only` build still verifies an `oca-pqc` manifest signed
classically, alone or beside ML-DSA-87. Which signature algorithms a build
verifies is a separate choice in its build configuration.

A part that does not use secure boot can build the validator with a hash and
nothing else: `make -C validators/oca hash-only` builds
`validators/oca/test/build_configs/hash_only.toml`, which checks integrity,
verifies no signature, and must say so with `[secure_boot] disabled = true`.
See [`validators/oca/INTEGRATION.md`](validators/oca/INTEGRATION.md) for what
such a build refuses.

#### Hardening, and where it stops

The library is built to run in production alongside a fuller software stack, and
it hardens the decisions that gate the boot flow. Every byte-buffer comparison
runs in fixed time, so neither completion time nor a power/EM trace reveals how
many bytes matched. The two-valued states that unlock a check are carried in
`oca_secure_bool_t`, whose true and false are bitwise complements, so no
small-multiplicity bit fault turns one into the other and a zeroed or
uninitialized word is neither — it resolves to false. An unintelligible answer
from a callback lands on the enforcing path rather than the permissive one. C
makes no timing guarantees, so this is best-effort construction rather than proof.

**That hardening stops at the library's boundary.** Hardware-specific
cryptography and identity capability reach the library through callbacks, so 
those guarantees hold only as far as what an adopter supplies. Callbacks should 
use hardware-backed or otherwise hardened primitives, and should themselves resist
tampering and side-channel introspection: an early-exit digest comparison, or a
fuse read that can be glitched, gives away on one side of the call exactly what
the library is preserving on the other.

## Combined deployable images

Multiple manifest+payload bundles can be assembled into a single flat deployable
binary — the full image that initializes a device's flash for an initial
deployment — via the **`oca-combined` packaging mode**, for N software "banks"
(an A/B pair, a primary/secondary/recovery triplet, etc.).

### OCA combined packaging mode

`oca-combined` is a **packaging mode, not a manifest format** — it is *not* a third OCA
variant alongside `oca-classic` / `oca-pqc`, and it builds no manifest of its own. It
places already-built OCA bundles (each with its own `oca-classic` or `oca-pqc` config,
signed independently) at the offsets you choose and checks that nothing overlaps.
Building a single bank on its own (the ordinary single-bundle flow) remains the path
for field updates.

Opt in with `manifest_format: oca-combined`. The configuration lists each bank as a named
combo referencing that bank's own `oca-classic` (or `oca-pqc`) config, plus optional
opaque data regions (such as storage-device parameters or device-state metadata):

```yaml
manifest_format: oca-combined        # packaging mode — assembles the banks below
name: "Full provisioning image"      # optional, descriptive
total_size: 0x2000000                # optional; validate fit + pad to this size
pad_byte: 0xFF                       # optional; gap fill (default 0xFF, flash-erased)

combos:
  - name: primary
    config: configs/bank_a.yaml      # an oca-classic or oca-pqc manifest config
    manifest_offset: 0x0             # absolute byte offset of the manifest body
    payload_offset: 0x1000           # single base, or a list of per-image offsets

  - name: secondary
    config: configs/bank_b.yaml
    manifest_offset: 0x800000
    payload_offset: 0x801000

auxiliary_regions:                   # optional raw blobs, copied verbatim
  - name: storage_params
    path: configs/storage_params.bin
    offset: 0x1F00000
```

Build it through the same entry point used for single bundles:

```bash
python -m tt_boot_manifest.pack_images \
    --config configs/oca_combined_example.yaml \
    --out   out/full_image.bin \
    -v
```

Key properties:

- **Offsets are absolute** byte positions within the output image.
- **No overlaps**: any two regions (manifest body, payload, or auxiliary blob) that
  would collide cause the build to fail with a single-line error naming both regions —
  and no output file is written.
- **Isolated assembly**: a bank built on its own is byte-identical to that same bank
  inside the combined image, so a single-bank build doubles as a field-update artifact.
  Signed manifest bytes are never modified. The one exception is a bank signed with a
  hedged PQC algorithm (ML-DSA): each build signs afresh, so its PQC signature value
  differs between the two, and comparisons mask it at that body's offset.
- **The configuration is the map**: the image is a flat binary with no embedded index or
  header; this YAML describes how it is partitioned.

A runnable example lives at
[configs/oca_combined_example.yaml](configs/oca_combined_example.yaml).

## YAML Configuration

Firmware bundles are defined by a YAML config. The first thing a config establishes is
**which manifest format** to build — the field is required:

```yaml
manifest_format: oca-classic    # or oca-pqc / oca-combined
```

References:

- [OCA Manifest Generation](#oca-manifest-generation) above, and the runnable examples
  [configs/oca_classic_example.yaml](configs/oca_classic_example.yaml),
  [configs/oca_encrypted_example.yaml](configs/oca_encrypted_example.yaml),
  [configs/oca_secure_boot_device_state_example.yaml](configs/oca_secure_boot_device_state_example.yaml),
  [configs/oca_pqc_signed_example.yaml](configs/oca_pqc_signed_example.yaml) and
  [configs/oca_pqc_hybrid_example.yaml](configs/oca_pqc_hybrid_example.yaml).
  To start a real build, copy
  [configs/oca_production_template.yaml](configs/oca_production_template.yaml) instead —
  the examples above are signed with development keys and will not serve as a
  production starting point. The template is classical: ML-DSA-87, the PQC algorithm
  supported today, signs through the `local` authority only, so PQC signing has no
  managed-key production path yet.
- `allow_test_signing_key: true` declares a build deliberately signed with one of the
  development keys committed to this repository. The packer **refuses to sign** with
  those keys unless it is set, so a real build cannot pick one up by accident, and the
  check is on the key material rather than the path. See
  [src/key_hygiene.py](src/key_hygiene.py).
- The byte-level field reference is the OCA boot manifest specification, published at
  [openchipletatlas.org/specifications/oca/latest](https://www.openchipletatlas.org/specifications/oca/latest).

## Using the Lower-Level API

For more control, the packer exposes a lower-level entry point (the
`pack_images` CLI routes to it by `manifest_format`):

```python
from tt_boot_manifest.utils import load_config
from tt_boot_manifest.oca.entry import pack_oca_bundle

config = load_config("configs/oca_classic_example.yaml")  # manifest_format: oca-classic | oca-pqc
bundle = pack_oca_bundle(config)               # bytes: fixed-layout manifest body + PTOC payload
open("out/oca_classic.bin", "wb").write(bundle)
```

`pack_oca_bundle()` returns the complete bundle (manifest body followed by the payload)
for the variant named by `manifest_format`.

No release keys, key digests, or pre-signed manifests are stored in this repository —
obtain them from the signing authority for your program. The keys under
[tests/signing_keys/](tests/signing_keys/) are **development test keys only** and must
never be used for a production build.

This is enforced, not just documented: the packer refuses to sign a manifest with any
key committed to this repository unless the config declares `allow_test_signing_key:
true`. The check fingerprints the key material rather than `signing_key_file`, so
copying a test key to another path and renaming it does not get around it. To start a
real build, copy [configs/oca_production_template.yaml](configs/oca_production_template.yaml),
which carries placeholder paths and no such declaration.

Note the scope of that check. It protects the `local` signing path from one specific
mistake — picking up repository key material — but signing a production manifest from a
local PEM file is poor practice whichever key is in the file. Production builds are
expected to sign through `aws` (KMS) or `hsm`, where the private key never leaves its
boundary. Treat `local` as a development affordance, and reach for it in a production
context only with your security engineering team's explicit sign-off.

The two RSA keys differ only in public exponent, and their filenames record exactly
that: `rsa_private_key.f4.pem` uses F4 (65537) and `rsa_private_key.e3.pem` uses 3.
The e=3 key exists because OCA stores the public exponent explicitly, so a non-F4
exponent is representable and its DER encoding is a different length — see
[tests/oca_fixtures/__init__.py](tests/oca_fixtures/__init__.py).

These names describe key material and nothing else, deliberately. A name suggesting a
slot, index, or deployment role would imply this repository assigns one to a key, and
it does not: which slot a key occupies and what it is trusted for are properties of
your program's signing authority and your target's ROM/OTP, not of a file in here.

## Testing

### Running Tests

The test suite validates packaging logic, signature generation, encryption, and manifest structure. Make sure you have installed the package with development dependencies first:

```bash
# Install with test dependencies (add aws, as ".[dev,aws]", to run the AWS KMS tests)
pip install -e ".[dev]"

# Run all tests (AWS tests skip automatically without the aws extra or credentials)
pytest -vvv

# Run all tests excluding AWS tests explicitly
pytest -vvv -m "not aws"

# Run specific test file
pytest -vvv tests/test_oca_signing.py

# Run AWS KMS tests only (requires AWS credentials; refresh them with `aws-sso`)
pytest -vvv -m aws

# Run with coverage report
pytest -vvv --cov=tt_boot_manifest --cov-report=html
```

A plain `pytest` run needs no host setup beyond the Python dependencies: the OCA
C-validator tests skip, with the reason, when a C toolchain, `make`, `pkg-config`,
`cmake` or `ninja` is absent, or when the OpenSSL `pkg-config` finds is older than 3.5. Set
`TT_BOOT_MANIFEST_REQUIRE_VALIDATOR=1` to make those skips failures, as CI does.

### Test Organization

Tests are grouped by the side they exercise:

**Shared infrastructure:**
- **`tests/test_manifest_signing.py`** — signing-key handling + signature generation/verification
- **`tests/test_optional_aws_dependency.py`** — the suite collects, and the AWS tests skip, with the `aws` extra not installed
- **`tests/conftest.py`** — pytest configuration

**Python producer:**
- **`tests/test_oca_*.py`** — manifest body / TOC, signing, encryption, PQC, combined, determinism, and format dispatch
- **`tests/test_oca_example_configs.py`** — builds each `configs/oca_*.yaml` example and validates the manifest output in pure Python (framing, `manifest_hash` recompute, signature) — no C toolchain needed; also applies the `examples/oca_classic_basic` README's signed-bundle step as written and checks the result with that example's `verify.py`
- **`tests/test_oca_readme_signing_snippets.py`** — packs the signing snippets and the signature-class table in this README's [OCA manifest variants](#oca-manifest-variants) section as written, so the documentation fails a test when it stops matching the packer

**C consumer/validator:**
- **`tests/test_oca_c_validator_integration.py`** — packs fixtures and round-trips them through the compiled `oca-validate` CLI (skips, with the reason, if `make` or `pkg-config` is unavailable or OpenSSL is older than 3.5)
- **`tests/test_oca_c_validator_layout_sync.py`** — fails on any producer↔consumer layout drift
- **`tests/test_oca_c_validator_skipped_refusals.py`** — takes the return out of one refusal at a time in a copy of the validator library, builds the C unit tests against it, and requires that the refusing check is still not vouched for, that no stage passes the manifest, that the payload stage does not record a payload as verified, and that it does not decrypt a payload a check refused. It requires the same with one branch taken whatever its values are, for each decision the posture check makes and for a digest comparison
- **`tests/test_oca_integration_build_snippets.py`** — builds the CMake, Make and shell snippets in [validators/oca/INTEGRATION.md](validators/oca/INTEGRATION.md)'s "Configuring the build" section as written, in an adopter project that vendors `lib/`, and checks that each stays incremental and follows its configuration (skips, with the reason, without `cmake` or `ninja`)
- **`tests/test_oca_build_guard.py`** — compiles the library and an application against different build configuration headers and requires the link to fail on the build guard, in C and C++ and with unused sections collected; and a missing header to stop the compile naming the generator
- **`tests/test_oca_validator_version.py`** — holds the validator library's version macros in `oca_validator.h` to the package version in `pyproject.toml` and `tt_boot_manifest.__version__`
- `make -C validators/oca check` — the validator's own C unit tests + fixture round-trips (see [validators/oca/README.md](validators/oca/README.md))

Tests use the installed `tt_boot_manifest` package, so any changes to source files require the package to be installed/reinstalled (use `pip install -e .` for development mode).

## Secure Boot and Code-Signing

### What is Secure Boot?

Secure boot ensures that only authorized firmware can execute on the device. When enabled:

1. Boot ROM loads the manifest from SPI flash
2. Boot ROM verifies the manifest signature using a public key
3. If signature is valid, Boot ROM verifies payload integrity
4. Boot ROM loads and executes the verified firmware
5. If verification fails, Boot ROM falls back to its recovery strategy (e.g. another bank of a combined image) or halts
6. Verified firmware can extend secure boot to additional images by performing similar verification steps

### Signature Types

**RSA-3072 (`signature_type: 0x01`)**
- 3072-bit RSA keys with PKCS#1 v1.5 padding
- SHA-256 digest
- 384-byte signatures
- Larger signature and key sizes, faster verification
- Used by bootROM exclusively

**ECC P-256 (`signature_type: 0x05`)**
- NIST P-256 curve (secp256r1)
- ECDSA. The `local` authority signs deterministically (RFC 6979). AWS KMS has
  no option for that, so a signature made through `aws` may differ between
  builds of the same config, while every other byte of the bundle is
  reproducible
- SHA-256 digest
- 64-byte signatures (32-byte r + 32-byte s Big Ints)
- Smaller signature and key sizes, higher security

**ECC P-384 (`signature_type: 0x06`)**
- NIST P-384 curve (secp384r1)
- ECDSA, deterministic (RFC 6979) through `local` and not through `aws`, as
  for P-256
- SHA-384 digest of the signed region. `manifest_hash` and the payload hashes
  are SHA2-384 too, so a consumer hashes the manifest once and its integrity
  checks need no second hash. Decrypting a payload still does: the key
  derivation is HMAC-SHA-256
- 96-byte signatures (48-byte r + 48-byte s Big Ints), or DER up to 104 bytes
- About 192-bit security strength, where RSA-3072 and P-256 give about 128

**ML-DSA-87 (`signature_type_pqc: 0x33`, `oca-pqc` only)**
- FIPS 204 ML-DSA-87, the first algorithm supported in the post-quantum signature class
- Pure ML-DSA over the signed region itself, with the empty context: no pre-hash
- 2592-byte public key and 4627-byte signature, both raw
- Hedged signing: the signature value differs between builds of the same config,
  while every other byte of the bundle is reproducible
- Signs through the `local` authority only. There is no managed-key (AWS KMS or
  HSM) path for ML-DSA-87 yet, and so no production template for PQC signing

A PQC manifest carries the classical signature, the PQC signature, or both;
see [OCA manifest variants](#oca-manifest-variants) for choosing between them.

## Contributing

Contributions are welcome. Bugs are reported through
[GitHub Issues](https://github.com/tenstorrent/tt-oca-manifest/issues); bug fixes and
new functionality are submitted as Pull Requests, which are reviewed weekly and
require at least one approving review before merging.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup, the checks a change
is expected to pass, and the coding standards — in particular the layout-sync and
Doxygen gates, which fail a change that is otherwise functionally correct. All
participation is governed by our [Code of Conduct](CODE_OF_CONDUCT.md).

To report a security vulnerability, do **not** open a GitHub Issue — follow the
private disclosure process in [SECURITY.md](SECURITY.md).

## License

This repository carries two licenses.

| File | Applies to |
|---|---|
| [LICENSE](LICENSE) | Overall license for this project, except where specified. Apache License 2.0. |
| [LICENSE-DOCS](LICENSE-DOCS) | License for documentation only. Creative Commons Attribution 4.0 International (CC-BY-4.0), covering the repository's Markdown files. |

Every file carries an SPDX header naming which of the two applies to it.

[LICENSE_understanding.txt](LICENSE_understanding.txt) is Tenstorrent's clarification
of how the Apache 2.0 license applies here; please read it alongside the LICENSE file.
Copyright attribution and the licenses of third-party dependencies are recorded in
[NOTICE](NOTICE).
