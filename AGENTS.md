# Agent Guide for tt-oca-manifest

This guide helps AI agents navigate and work with the Tenstorrent OCA boot manifest
repository — the Python **producer** that packs, signs and encrypts boot bundles, and the
freestanding C **validator** that reads them back the way silicon does. It covers both
audiences: someone integrating the packer or the validator library into their own project, and
someone changing the code and needing to know which gates must be green before the change is
real.

Machine- and site-specific values are left as placeholders; substitute your own.

## Editing this guide

A guide that is confidently wrong costs more than one that is silent, because a reader has no
reason to doubt it. Three rules keep it worth trusting.

- **Keep it current with the repository.** Any change that materially affects what is written
  here — a renamed target, a moved directory, a new gate, a fixed failure mode — should update
  this file in the same pull request. Verify claims against the tree rather than from memory,
  and prefer pointing at the authoritative file over restating it, since a pointer cannot
  drift.
- **Keep key material and secrets out.** No private keys, no key digests, no production
  signing endpoints, no HSM or KMS identifiers. The development keys under
  `tests/signing_keys/` may be named as what they are — non-production test material — and
  nothing else about signing infrastructure belongs here.
- **Keep it generic and self-contained.** No personal paths, hostnames, usernames, or one-off
  workarounds, and no references to internal planning or process directories. This file ships
  to people integrating the package who receive neither. Write so the guidance still holds for
  someone with a bare clone and no site tooling.

## Read the repository documentation first

This repo documents itself heavily, and nearly every question below is answered somewhere in
it at more depth than this guide can carry. Read these files properly rather than grepping
them for keywords — a partial read costs far more time than a full one.

| Document | What it answers |
|---|---|
| `README.md` | The manifest variants, installation, packing, YAML config field reference, signing authorities, secure boot, test organization |
| `validators/oca/README.md` | Validator layout, build targets, the build configuration and its settings, the producer/consumer lock-step gates and what to do when you add a field |
| `validators/oca/INTEGRATION.md` | Building a consumer on the library: vendoring, configuring the build, the callback table, the digest handed to the verifier, entry points, the staged boot flow, reaching the plaintext payload, walking the TOC, secure-boot device state, enabling PQC secure boot, upgrading to 0.7 |
| `validators/oca/HARDENING.md` | Fault hardening in the validator library: the fault model, the criteria for where hardening applies and how much, the patterns and their shared code, where each is applied, and what holds on a compiled target |
| [OCA boot manifest specification](https://www.openchipletatlas.org/specifications/oca/latest) | The format specification itself — the authority the producer and validator both implement. Owned and published by the Open Chiplet Atlas project, not maintained in this repository |
| `validators/oca/lib/oca_validator.h` | The sole public C header; the API contract and every result code |
| `src/oca/constants.py` | OCA offsets, lengths and enums — the **source of truth** the C layout headers mirror |
| `configs/*.yaml` | Worked configs, one per feature area: classic, PQC, encrypted, secure-boot device state, control-plane, and combined — plus `oca_production_template.yaml`, the starting point for a real build, which deliberately does not build from a clean checkout |
| `examples/oca_classic_basic/` | A runnable end-to-end example: config, image, pack and verify |
| `.github/workflows/ci.yml` | The exact commands CI runs and, in unusually good comments, why each guard exists |

## The first thing to get right: two variants and a packaging mode

Everything this repo emits is OCA (Open Chiplet Atlas), a fixed-layout manifest body followed
by a `PTOC`-prefixed payload table-of-contents. The `manifest_format` field at the top of the
YAML config takes **three** values, and the fact that only two of them are formats is the most
common way to reason about this repo incorrectly.

- **`oca-classic`** (magic `OCAC`, 4096-byte body) and **`oca-pqc`** (magic `OCAP`,
  36864-byte body) are the two on-disk variants. PQC is a **superset** of the Classic layout,
  not a sibling exception to it.
- **`oca-combined`** is a **packaging mode, not a manifest format.** It assembles one or more
  already-built manifest+payload combos — software banks — plus optional opaque auxiliary
  regions into a single flat image at caller-chosen offsets. Each combo is produced by the
  ordinary bundle generator and left byte-for-byte unchanged except for its *unsigned*
  `payload_offset`, which is reconciled to the payload's placed location. No signing happens
  there; each referenced config owns its own. The configuration is the authoritative map of
  the image — no header or index is embedded in the output.

There is no default: `manifest_format` is required, and an unknown value is rejected with the
allowed list.

**The C validator is format-agnostic.** One library and one binary handle every OCA variant;
the format-specific dispatch happens inside the library on the manifest magic bytes.
Integrators never select a variant when calling it. Do not describe it as "the OCA-Classic
validator" — Classic is simply the variant implemented most completely today, and PQC and
future variants slot in under `lib/` without a build-system fork.

## Repository Structure

| Path | Contents |
|---|---|
| `src/` | The `tt_boot_manifest` package. `pack_images.py` is the CLI entry point and format dispatch; `manifest_signing.py`, `aes*.py` and `utils.py` are the shared signing, encryption and config-loading layers |
| `src/oca/` | The OCA producer: `entry.py` (`pack_oca_bundle`), `constants.py` (layout source of truth), `validators.py` (config validation), `combined.py` (multi-bank assembly), plus manifest/TOC/payload/encryption/constraint builders |
| `src/manifest_signing.py` | The signing abstraction — `local`, `aws`, `hsm` — that every signing operation goes through |
| `validators/oca/lib/` | The freestanding C validator library. **This is the directory a target firmware project vendors** |
| `validators/oca/lib/scripts/` | `gen_config.py`, which generates the build configuration header, and the drift and documentation checkers pytest drives: `sync_layout.py`, `check_doc_comments.py`, `check_retval_docs.py`, `check_object_equivalence.py` |
| `validators/oca/test/` | Host harness — the `oca-validate` CLI, the in-tree C unit tests, and the fixture configs. **Never shipped to silicon** |
| `tests/` | The pytest suite: OCA producer, signing, and the C-validator integration and drift gates |
| `tests/signing_keys/` | Development test keys **only**. Never production |
| `tools/` | `aws_sso.py`, the `aws-sso` console script |
| `configs/` | Example YAML configs, one per feature area |
| `out/` | Default output directory for packed bundles; git-ignored |

## Environment Setup

### Python

Python 3.11 or newer. Install the package **editable** into whichever Python environment you
already use, with the `dev` extra:

```bash
pip install -e '.[dev]'        # '.[dev,aws]' to also run the AWS KMS tests
```

`dev` alone runs the suite. The `aws` extra (boto3) is needed only by the AWS KMS tests, and a
hook in `tests/conftest.py` skips them when it is absent. Keep boto3 and botocore imports out
of test-module scope: a failed import there is a collection error that stops the whole suite,
and `tests/test_optional_aws_dependency.py` fails if one appears.

Tests import the *installed* package (`from tt_boot_manifest.oca import ...`), while sources
inside `src/` use relative imports. An editable install keeps source edits live; a newly added
module or console script still needs a reinstall.

Note that the distribution is named `tt-oca-manifest` while the import package remains
`tt_boot_manifest`, so existing `python -m tt_boot_manifest.pack_images` workflows are a
drop-in.

### C validator

Needed to build the validator and to run the validator integration tests, which **skip**
rather than fail when it is absent:

- A host C toolchain with `-std=c99` support (gcc 12+ or clang 16+). The tests compile with
  `CC` and `CXX` when they are set, as make does, and with `cc` and `c++` otherwise. Each must
  build programs for the machine running the tests, because the tests run what they build.
  CI runs the test files that compile C under both gcc and clang. They are listed in
  `COMPILER_TESTS` in `.github/workflows/ci.yml`; a test file that imports
  `oca_fixtures.toolchain` must be on that list, and `tests/test_oca_fixtures_toolchain.py`
  fails until it is. CI also builds the library for 32-bit RISC-V with `-fshort-enums`, as
  `validators/oca/README.md`, "Build", shows
- OpenSSL **3.5 or later** development headers, discovered via `pkg-config` (macOS:
  `brew install openssl@3`; Debian 13+ or Ubuntu 26.04+: `apt install libssl-dev pkg-config`).
  The CLI verifies ML-DSA-87, which OpenSSL provides from 3.5. With an older OpenSSL the CLI
  build stops with the reason and the integration tests skip saying so — Ubuntu 24.04's
  `libssl-dev` is 3.0. `TT_BOOT_MANIFEST_REQUIRE_VALIDATOR=1` turns that skip, and the
  missing-toolchain one, into a failure; CI sets it
- CMake 3.20 or later and Ninja, for `tests/test_oca_integration_build_snippets.py`, which
  builds the build snippets in `validators/oca/INTEGRATION.md` as an adopter would
- `doxygen` for the documentation gate — any current release **except 1.9.8**, which falsely
  reports documented functions as undocumented. The test detects that defect and skips with an
  explanation; CI pins 1.18.0

The validator's `make check` needs a Python interpreter that can import `tt_boot_manifest`,
because the fixture sweep packs each fixture with the real producer. The Makefile searches
`$PYTHON`, a repo-local `.venv/` or `venv/`, `$VIRTUAL_ENV`, then `python`/`python3`. If none
of those can import the packer it fails with a clear message. Point it at yours explicitly
when the search order does not find the right one:

```bash
make -C validators/oca PYTHON=<path to interpreter> check
```

## Using the packer

### Packing a bundle

One entry point for every format; the config decides which.

```bash
python -m tt_boot_manifest.pack_images \
    --config configs/oca_classic_example.yaml \
    --out out/oca_classic.bin \
    -v
```

```python
from tt_boot_manifest.pack_images import pack_images

pack_images(config_path="configs/oca_pqc_example.yaml", output_path="out/oca_pqc.bin",
            verbose=True)
```

`python -m tt_boot_manifest.pack_images` is the canonical interface. Ad-hoc top-level scripts
under `src/` are tolerated as utilities but must not become the primary interface for new
features.

`oca-validate` (below) is how you read a packed bundle back and check it.

### Signing

Every signing operation goes through `src/manifest_signing.py` with
`signing_authority ∈ {local, aws, hsm}`. Direct use of raw private keys outside that layer is
forbidden. AWS KMS is the only remote authority currently supported; `hsm` is a reserved slot
and partial implementations must not ship.

**Production manifests are expected to sign through `aws` or `hsm`, not `local`.** A private
key in a PEM file is exposed to every process on the build host, to backups, and to whatever
the build system logs. Treat `local` as a development affordance.

The keys under `tests/signing_keys/` are committed development material and must never sign
anything shipped. `configs/oca_production_template.yaml` is the starting point for a real
secure-boot build.

The packer enforces this. It refuses to sign with any committed key unless the config declares
`allow_test_signing_key: true`, and it matches on the key material, not the path, so a renamed
copy is still refused (`src/key_hygiene.py`). Every config or documentation snippet that signs
with a development key needs that line, and the production template must never carry it.
`tests/conftest.py` sets the equivalent environment override for the whole suite, so a test of
the guard, or of a config or snippet a reader will run, must remove it first; otherwise the
test passes for a reason the reader does not have.

Key material, IVs, plaintext payloads of encrypted sections, and signature internals must
never be written to logs at any verbosity level.

## Using the OCA validator

### Build and run

```bash
make -C validators/oca            # build test/oca-validate (default)
make -C validators/oca lib        # the host static archive only
make -C validators/oca unit_test  # build and run the in-tree C unit tests
make -C validators/oca check      # unit tests + packer-fixture round-trip sweep
make -C validators/oca clean
```

The library compiles `-std=c99 -Wall -Wextra -Werror -pedantic -Wundef -ffreestanding
-nostdlib` to prove target portability; the archive is for the host CLI and CI, not a release
artifact. The CLI links OpenSSL 3.5 or later.

```bash
validators/oca/build/test/oca-validate --manifest out/oca_classic.bin --list-images
validators/oca/build/test/oca-validate --help
```

Exit codes are 0 = PASS, 1 = FAIL, 2 = usage error, 3 = a manifest variant this build compiled
out. `--help` is the authority on the hardware identity, lifecycle, version, payload-secret,
root-key and storage-image flags — read it rather than guessing. Fixture configs under
`validators/oca/test/fixtures/configs/` pair each `<name>.yaml` with a `<name>.flags` file
holding the CLI flags that fixture needs.

### Build configuration

Every compile-time setting of the library comes from one TOML file. `lib/oca_config.toml` is
the default; `CONFIG` names another. A relative path is resolved from `validators/oca`,
not from where you ran `make`:

```bash
make -C validators/oca CONFIG=path/to/board.toml test
```

`lib/scripts/gen_config.py` generates `build/gen/oca_config.h` from it before anything
compiles, and `lib/oca_config_check.h` refuses a header that is missing, malformed or in
another header format, naming any setting it lacks. The generator also seals the header
with a macro named for the portfolio digest and every setting's value, which the check header
rebuilds from what it finds, so a hand edit to a setting, the digest or the portfolio ID fails
the compile. It does not tie a header to its configuration file, so one left behind when the
file changed compiles; `gen_config.py --check` is what catches it. A
configuration **replaces** the default: every required setting must be stated, a switch such as
an algorithm is off when left out, unknown keys are errors, and the settings' former `-D` forms
(`-DOCA_TOC_MAX_IMAGES=32`, `-DOCA_SUPPORT_PQC=0`) fail the compile naming the key that
replaced each. To add a setting, add it to `SETTINGS` in `gen_config.py`, to every file that
states settings (`lib/oca_config.toml` and `test/build_configs/*.toml`), a missing-setting
guard for its macro to `oca_config_check.h` (and, for a switch, its line in that header's
0-or-1 check), and its row to the README's Settings table; the build-configuration tests,
`tests/test_oca_build_config_*.py`, fail until all four agree and a library source reads it.
The setting also joins the build guard's name in `oca_config_check.h`, `OCA_BUILD_GUARD_NAME()`
and `OCA_BUILD_GUARD_PASTE()`, in the generator's order, and `tests/test_oca_build_guard.py`
fails until it does; so does every build, because the seal is pasted from the same name.
Adding a setting does not change `CONFIG_FORMAT`; the comment above it in `gen_config.py` says
what does. That guard
is a symbol the library defines, named for every setting of its header; each file including
`oca_validator.h` refers to the one its own header names, so code compiled against another
header does not link. The tests write their
configurations from the shipped default (`tests/oca_fixtures/build_config.py`) and read each
default from that table, so no test needs the new setting. A new setting is required unless
leaving it out keeps what every existing configuration builds — an algorithm, an encoding, or a
declaration that only admits configurations otherwise refused. The `Setting` docstring states the rule and
a test holds every optional setting to it. `README.md`, "Build configuration", lists the
settings. The header also names the build's portfolio, a digest of the settings that are not
zero rather than of the file: `oca_build_portfolio_digest()` returns it,
`oca_build_portfolio_id()` its first 32 bits as a short label, and `oca-validate --build-info`
prints both. `gen_config.py --print NAME` and `--print-all` give a
build system a setting's value without parsing TOML.

The algorithm sections are the build's portfolio: an algorithm the file does not name is off.
The generator lists every algorithm the format defines, but only those with a row in
`lib/algorithms.c` are implemented, and turning on any other stops the build. A manifest naming
an algorithm the build leaves off is refused with `OCA_FAIL_ALGORITHM_NOT_ENABLED`; one naming
a value the format reserves with `OCA_FAIL_ALGORITHM_RESERVED`. Implementing an algorithm
touches the packer, the public header, the tables, the generator and the check header;
`validators/oca/README.md`, "Implementing an algorithm", lists every step. The
build-configuration tests hold the table rows, the generator and the packer's signing tables
together. They also compile the library and resolve every value of every algorithm field,
holding each to the generator's lists and the format's integrator ranges, every signature and
public-key encoding to the packer's, each signature type to a revocation bit, and each
classical signature's row to the hash the packer signs it over, so a code point changed in one
place fails until every copy agrees. An integrator-defined
encoding is refused as not enabled and a reserved one as reserved, as for an algorithm.

The C unit tests must pass under any configuration, not only the default. A test whose fixture
needs something a configuration can turn off registers with `RUN_TEST_IF(needs, test)` instead
of `RUN_TEST`. A build without it then lists the test as `NOT RUN` rather than failing it, and
the tests of each setting's off branch check what that build refuses instead.
`tests/test_oca_build_config_matrix.py` runs the suite under configurations that turn each
variant, algorithm, DER encoding and cipher off, and under the default, where every test must
run.

The least a build can be is one variant and one hash, for a part without secure boot. A
configuration that enables no signature algorithm must declare `[secure_boot] disabled = true`,
or the generator refuses it; the declaration is in turn refused alongside a signature
algorithm or payload encryption, which is decrypted only once a signature verifies. The check
header holds a hand-written header to the same three rules. The declaration compiles out every
check that needs secure boot; each public entry point stays, as a stub that confirms the
determination and refuses secure boot in force with `OCA_FAIL_ALGORITHM_NOT_ENABLED`.
`tests/test_oca_build_config_matrix.py` reads the compiled symbols to hold the code out, and
`SECURE_BOOT_ONLY` there lists what must go.

A consumer that must **never** accept a variant turns the other off in `[variants]`.
`classic-only` builds from `test/build_configs/classic_only.toml`, `pqc-only` from
`pqc_only.toml`, and `both` from the default, which accepts everything; each lands in its own
build directory. An excluded variant is then reported as an unsupported-variant failure rather
than validated. A variant is a manifest layout, not a signature class: `pqc-only` keeps the
`[signature_classic]` algorithms on, because an OCA-PQC manifest can be signed classically,
with ML-DSA-87, or with both, and it verifies all three. This is the only build-time variant
choice — there is no per-variant source fork, and all three configurations must keep building.
`hash-only` builds the least configuration, `test/build_configs/hash_only.toml`, and must keep
building too. The integration tests run every fixture through its CLI, so a new fixture is
held to what that build accepts and refuses without further work.

`EXTRA_CFLAGS` remains for compiler flags only. Changing it, the compiler, or the configuration
forces a rebuild. Make decides what to recompile from timestamps, never from the last command
line, so the Makefile records the compiler and the flags in a stamp file (`build/lib/.cflags`)
that every object depends on, and regenerates `oca_config.h` on every build but rewrites it
only when its content changes. Both stay untouched when nothing changed, so unchanged builds
stay incremental. The compiler is recorded by its command, its `-dumpmachine` target and its
`--version` line, so `CC=cc` still rebuilds when `cc` names a different compiler.
Without them, a changed setting silently reuses objects compiled with the previous value —
which has produced wrong test verdicts before.

### Integrating the library

Vendor `validators/oca/lib/` — and only that directory — into the target firmware project.
`test/` is host harness and must never reach silicon. `INTEGRATION.md` is the authority on the
callback table, entry points and the staged flow; these layering rules are worth stating here
because they are easy to get backwards:

- **A crypto callback is pure crypto.** The decryption stub receives a secret *value* and does
  the cipher operation. It does not resolve selectors and does not police invariants.
- **The library enforces the common invariants** — AES block alignment, block modes only — so
  every consumer gets them without reimplementing them.
- **The library hashes the signed region once, through `hash`.** `verify_signature` is handed
  that digest when the manifest's hash is the one its signature is over, and the region alone
  otherwise. The digest is the one the callback computed, never the `manifest_hash` field,
  which lies outside the signed region. The conditions for handing it over are written once,
  at `oca_check_signature()` in `lib/oca_validator.h`; point there instead of restating them.
  `INTEGRATION.md`, "The digest the verifier is handed", says what else the library
  guarantees and what it asks of both callbacks.
- **The ingesting application resolves index selectors.** `shared_secret_select` (1 to 8; the
  library refuses every other value as reserved) is resolved to a concrete secret by the
  integrator before crypto is invoked.

## House rules

These are the standing rules for changes to this repository. They supersede ad-hoc
conventions and individual preference: when a principle conflicts with a convenient
implementation, the principle wins and the convenient implementation is the bug.

### Cryptographic correctness (non-negotiable)

All primitives — RSA-3072 PKCS#1 v1.5, ECDSA P-256 and P-384 (RFC 6979 deterministic signing
where the `local` authority signs), ML-DSA-87 (FIPS 204), SHA-256, SHA-384, AES-128-CBC /
AES-256-CBC, KBKDF — are invoked exclusively through the `cryptography` library, the standard
library's `hashlib` for the SHA-2 digests, or a vetted equivalent such as AWS KMS.
No hand-rolled crypto, no ad-hoc constant-time routines, no experimental algorithm choices.

Supported signature algorithms are exactly RSA-3072 PKCS#1 v1.5 + SHA-256
(`signature_type: 0x01`), ECDSA P-256 + SHA-256 (`signature_type: 0x05`) and ECDSA P-384 +
SHA-384 (`signature_type: 0x06`) for the classical class, and ML-DSA-87
(`signature_type_pqc: 0x33`) for the PQC class. An ECDSA signature is over the digest its type
names. `manifest_hash` and the payload hashes are SHA2-256 or SHA2-384, and one of them for a
whole bundle: the packer writes the hash the classical signature is over, SHA2-384 for ECDSA
P-384 and SHA2-256 for the other two, so that a consumer hashes the manifest once. It rejects a
config that states another hash, or a payload hash that is not the manifest's. ML-DSA-87 is
pure FIPS 204 ML-DSA signed over the raw signed region with the empty context. We do not
pre-hash and do not use HashML-DSA. A signer or verifier that computes the message
representative μ itself produces or accepts the same signature, so that is an implementation
choice, not a different construction. ML-DSA-87 signs through the `local` authority only; the
classical class signs through `local` or `aws`. The specification defines more values; the
packer rejects them at config-load time.

That set is what the packer signs and the validator library implements. It does not say what a
consumer accepts. Each consumer accepts only the algorithms its build configuration enables,
and that holds for every algorithm above, so a producer signs with one its target enables.
Adding an algorithm to the set requires the validator library to implement it and a deliberate
amendment to these rules.

Encryption, when enabled, is AES-CBC with KBKDF-derived keys, either 128- or 256-bit per the
manifest's `encryption_type`. The packer fixes the mode, the key length and the KDF parameters,
including the input-block construction; `README.md`, "Payload encryption", states them. A
consumer's decryption callback must derive the key and decrypt the same way, or it cannot read
the payload.

Algorithm and parameter selection is bounded by the set this tooling implements, not by what
is theoretically secure. Any deviation is rejected at config-load time with a precise error
naming the offending field. A consumer's build configuration narrows that set to what it
accepts, for hashes, ciphers and key derivation as for signatures.

### Deterministic and reproducible output

Identical inputs must produce byte-identical output. Non-deterministic inputs — timestamps,
IVs, salts, non-deterministic signature schemes — either default to a stable value or are
supplied explicitly by the caller. They must not silently vary between runs. The `local`
authority signs ECDSA with RFC 6979 specifically to preserve this; the rest of the pipeline
holds the same line.

Two signature values are the exceptions:

- **The PQC signature value.** `cryptography` signs ML-DSA hedged and exposes no deterministic
  mode, so the first `signature_size_pqc` bytes of an OCA-PQC body's `signature_pqc` (offset
  6495; 4627 bytes for ML-DSA-87) may differ between runs.
- **An ECDSA signature made through `aws`.** AWS KMS chooses the ECDSA nonce itself and has no
  option for RFC 6979, so the first `signature_size_classic` bytes of `signature_classic`
  (offset 3172 in an OCA-Classic body, 5903 in an OCA-PQC one) may differ between runs of a
  config that signs P-256 or P-384 through `aws`. An RSA-3072 signature does not: PKCS#1 v1.5
  has no random input, whichever authority signs.

Each span moves with its body in a combined image. Every other byte stays byte-identical,
including `manifest_hash`, a classical signature made by `local`, and the zero padding after
each signature. Tests that pin or compare packed bytes mask exactly the PQC span
(`oca_fixtures.manifest_reader.mask_pqc_signature`) and verify the signature instead of
comparing it; release diffs do the same, for either span.

Release artifacts are audited, re-signed and diffed against rebuilds. A field that varies run
to run destroys that.

### Boot ROM format stability

The on-disk layout, field encoding and signature-block positioning are a contract with the
boot ROM and with public-key digests **burned into silicon**. A layout change that shifts the
signed region invalidates every shipped device's trust anchor, and the cost of an accidental
break is unrecoverable.

Changes to the layout or the digest computation are breaking: bump the package version (while
the package is 0.x, a breaking change bumps the MINOR) and update the layout constants in a
single atomic change. The validator library's version is the package's:
`OCA_VALIDATOR_VERSION_MAJOR`, `_MINOR` and `_PATCH` in `lib/oca_validator.h` move with
`pyproject.toml` and `tt_boot_manifest.__version__`, and `tests/test_oca_validator_version.py`
fails until all three agree. Adding optional fields in reserved or padded regions is permitted
provided existing parsers ignore them. There is no `CHANGELOG.md` in this repository and none
should be created.

Before merging anything that alters generated bytes for an existing config, regenerate from
the `configs/oca_*.yaml` examples, diff the binary output, and put the diff — or its absence —
in the pull request description. `tests/test_oca_config_byte_stability.py` pins the packed
length and digest of every committed config, so such a change fails there, naming the config,
until its pin is updated in the same commit.

### Test-first for security-critical logic (non-negotiable)

Changes to signing, signature verification, encryption, key derivation, or manifest binary
layout ship with tests that **fail before the change and pass after**, covering the positive
path (valid signature accepted, ciphertext round-trips) and the negative path (tampered
manifest rejected, wrong key rejected, malformed input rejected).

Cryptographic regressions are silent: a broken signature check still "works" in the happy
path. Negative-path tests are the only thing that catches a weakened verification routine.

### Comprehensive automated coverage

Every new feature and every refactor ships with tests that meaningfully exercise it — positive
behaviour **and** the negative or error path wherever one can exist. Concretely:

- **Per unit**: representative valid inputs asserting the expected result, and invalid or
  boundary inputs asserting the expected rejection. A happy-path-only test does not satisfy
  this.
- **Error paths**: when a unit calls code that returns specific error codes or raises specific
  exceptions, each case that unit can surface is exercised — not merely the success return.
- **Integration**: manifest assembly, payload/TOC assembly, and end-to-end validation of
  complete manifests, both accepted and rejected.
- **Negative-fixture tooling**: when a negative path needs an artifact the normal builders
  cannot produce — invalid, corrupt, truncated, deliberately unparseable — build the
  generating tooling and use it in the test flow rather than skipping the case. The existing
  checker tests do exactly this, generating malformed C in `tmp_path` to prove each rule still
  fires.

General refactors, CLI ergonomics and non-security helpers may skip the test-first *ordering*,
but they are still bound by this coverage floor. Documentation-only changes are exempt.

"Wherever possible" is a ceiling, not an escape hatch. This project builds exact binary
artifacts with a deterministic producer and a freestanding, callback-injected validator, so a
genuinely untestable code path should be extraordinary — and any claim that one exists must be
justified in the change description.

**Build gates that fail on drift, not checklists reviewers can skip.** Every producer/consumer
and documentation invariant in this repo is enforced by a test for exactly this reason.

### Shipped-artifact hygiene

Distributed artifacts — `src/`, `tools/`, `validators/`, `tests/`, `examples/`, `configs/`,
and all consumer-facing documentation including every `README.md` and this file — must be
free of internal development-process vocabulary and must not reference internal planning
directories. Consumers receive the package without them, so such a
reference is a dangling pointer to a document they will never see and leaks a vocabulary that
is meaningless to an integrator.

Anything a consumer needs lives in the appropriate `README.md`, written for a general audience
and standing alone. Cross-references to internal planning belong in commit messages and pull
request descriptions.

### Review

Changes touching `src/manifest_signing.py`, `src/pack_images.py`, `src/aes128cbc.py`,
`src/aes256cbc.py`, `src/pack_images_constants.py`, `src/oca/`, or `validators/oca/lib/`
require review by someone other than the author before merge.

### Dependencies

New runtime dependencies require justification. The runtime set is deliberately two packages —
`cryptography` and `ruamel.yaml` — and `boto3` only under the `aws` extra. Prefer extending
those over adding a package.

## Producer/consumer lock-step

The Python packer and the C validator must agree byte-for-byte on the manifest layout. That is
enforced by tests that run on every `pytest` invocation, not by review.

**The drift gate.** `tests/test_oca_c_validator_layout_sync.py` runs
`validators/oca/lib/scripts/sync_layout.py`, comparing every offset, length and mask in the C
layout headers against its counterpart in `tt_boot_manifest.oca.constants`. A mismatch fails
with a unified diff and a `sed` fixup suggestion.

**The completeness gate.** The same script enumerates every `OFF_*` / `LEN_*` constant on the
Python side and requires each to be either mapped to a C mirror in `MAPPING` or listed in the
`NOT_REQUIRED_*` allowlist with a one-line rationale. You cannot add a manifest field in
Python and silently leave the validator behind.

**The enum gates.** `tests/test_oca_encoding_enum_sync.py` pins the C `oca_encoding_t`
enumerator values to the packer's on-disk encoding bytes, because `oca_check_signature()`
hands those bytes to the callback with no translation. This gate exists because the
failure it prevents actually happened. `tests/test_oca_primitive_enum_sync.py` does the same
for `oca_primitive_type_t` and the signature-type bytes, and requires every enumerator the
packer cannot write to be a listed format code point.

### Adding a manifest field

1. Add `OFF_FOO` / `LEN_FOO` to `src/oca/constants.py`.
2. Run `pytest tests/test_oca_c_validator_layout_sync.py`. It fails: `OFF_FOO ... not mapped
   to the C side`.
3. Then either:
   - **Validator-relevant**: add the mirror to the right layout header (see the header split
     below) and an entry to `MAPPING` in `sync_layout.py`. If the field is constraint-bearing,
     write the per-field decoder under `lib/` and compose it into `oca_validate_manifest()`
     for a manifest-level check or `oca_check_payload()` for a payload one — **not** into
     `oca_validate()`, which would leave the staged flow skipping it. Compose cheap checks
     before the signature: a manifest that cannot boot should cost as little as possible to
     reject. In `oca_validate_manifest()`, OR the check's result into the stage's record
     through `oca_refusal_bits()` before the result is tested, as every check there does:
     the stage works its result and `manifest_verified` out from that record. Then add
     the check to `MANIFEST_CHECKS` in `tests/test_oca_c_validator_skipped_refusals.py`,
     and a case to `bundle_one_check_refuses()` in `test/unit_test.c` that makes that check
     alone refuse. If the check applies only under secure boot, take an
     `oca_validation_context_t *` and open with `oca_secure_boot_confirm()` rather than
     deriving the answer yourself, and compile its body out under
     `OCA_CFG_SECURE_BOOT_DISABLED`, returning `oca_secure_boot_not_built()` there as the
     other secure-boot checks do. Whether the check needs fault hardening, and which
     pattern, is decided by `validators/oca/HARDENING.md`; see "Fault hardening" below.
     If the check records a context word that vouches for it,
     three things follow. Work that word out from the check's result with the helpers in
     `lib/oca_verdict.h`, never by storing `OCA_SECURE_TRUE`. Require the word in
     `oca_authentication_missing()` in `lib/secure_boot.c`, which
     `oca_check_authentication_complete()` and the commit read, so that no stage passes
     without it. Add each of the check's refusals to `REFUSALS` in
     `tests/test_oca_c_validator_skipped_refusals.py`, which takes the return out of one
     refusal at a time and requires that the check is still not vouched for. Where the
     check decides its result on a branch of its own, and not from a callback's result,
     the result only says which way that branch went: work the decision out a second
     time from its values with no branch, OR that into the same word, and add the
     branch to `DECISIONS` in the same test. A payload
     check takes the stage's record, `payload_record_t` in `lib/payload.c`, and ORs its
     result into the record's refusals, through `oca_refusal_bits()`, before the result is
     tested, because the stage works its result and `payload_verified` out from that
     record. Add a fixture
     under `test/fixtures/configs/` and a matching integration test.
   - **Not validator-relevant**: add the symbol to `NOT_REQUIRED_PREFIXES` in
     `sync_layout.py` with a one-line "why this is OK" comment.
4. `make -C validators/oca check` and `pytest -m "not aws"` both pass → land it.

### The layout header split

`lib/oca_layout.h` holds the offsets, sizes and masks **shared** by every variant, under
neutral `OCA_OFF_*` / `OCA_LEN_*` names. `lib/oca_layout_classic.h` and
`lib/oca_layout_pqc.h` are thin headers carrying only what is variant-specific — fields
present in one variant, or whose offset moves between them. PQC is a superset of Classic, and
this split makes that relationship explicit. Do not treat Classic as the base with PQC as a
sibling exception.

## Fault hardening

`validators/oca/HARDENING.md` is the authority on how the validator library resists fault
injection. It holds the fault model, the criteria for where hardening applies and how much,
the catalogue of patterns with the shared code for each, a table of the decisions that are
hardened and by what, the layers kept beyond the minimum with the reason for each, and what
has been read from compiled code. Read it in full before changing a decision the library
makes while secure boot is in force. Its last section, "Procedure for Adding or Changing
Hardening", is the procedure. What follows is how to apply it.

- **Start from the decision, not from a pattern.** Name the decision and the one fault that
  flips it toward accepting: which instruction is lost, or which word is changed. Then
  answer the four questions in "Criteria for Applying Hardening". If the consequence is
  "No Security Impact", or if a hardened decision covers it later, add nothing and say so
  in the change.
  The minimum is that no single fault flips the decision. The target is that no two do,
  where the cost of the further layer is not prohibitive.
- **Use a pattern from the catalogue, through its shared code.** The helpers are in
  `lib/oca_verdict.h`, `lib/oca_secure_bool.h` and `lib/oca_compare.h`, and the confirms are
  declared in `lib/secure_boot.h`. Do not write a local version of something a helper does.
  If no pattern answers the fault, stop and raise it: the catalogue changes first, in its
  own change, with the reason.
- **One layer for one fault.** Before adding a confirmation to a decision, find what already
  protects it in the table of decisions. Two layers that answer the same fault count once. A
  further layer has to raise the number of faults the decision takes, and the change states
  its cost in code size, device reads and boot time.
- **Tests first, and both ways.** Add the C unit test that holds the outcome, and the entry
  in `tests/test_oca_c_validator_skipped_refusals.py`: `REFUSALS` for a refusal whose return
  may be skipped, `DECISIONS` for a branch the library decides on. Run them against the
  library before the change, and record that they fail. That test also builds a library without
  the new protection and requires the unit test to fail there.
- **Read the listing before claiming anything about a fault.** The pytest models a fault in
  the source. Compile the changed file for the reference build `HARDENING.md` names, read
  the function, and say in the change which properties hold by construction and which hold
  only as compiled. When no cross compiler is at hand, say that the listing was not read.
- **Update `HARDENING.md` in the same change:** the row of the decision, the layers beyond
  the minimum if one was added or removed, the table of compiled properties, and the cost.
- **Do not remove or weaken a layer as a cleanup.** Each layer under "Hardening Layers
  Beyond the Minimum" is kept for the reason given there. Removing one needs the same tests as adding
  one, and the count of faults for the decision before and after.
- **Report a weakness privately.** A decision that turns out to take one fault is not
  written into `HARDENING.md` or any other shipped file. Tell the maintainers, as
  `SECURITY.md` says.

## Documentation gates for the C library

The validator's doc comments are checked by four layers, each catching what the others cannot.
Understand which one is complaining before trying to fix a failure.

| Layer | Runs | Catches |
|---|---|---|
| `-Wdocumentation` | Every clang build, via a Makefile probe | Markup against the declaration it sits on: a `@param` naming no such argument, a `@return` on a `void` function, a mistyped `@parm`. Clang-only; a gcc build simply does not get it |
| doxygen (`tests/test_oca_c_doxygen.py`) | pytest | Entity discovery — a bare struct, a forward typedef, a macro, a file-scope variable carrying no documentation, and contracts restated in a second header |
| `check_doc_comments.py` (`tests/test_oca_c_doc_comments.py`) | pytest | House style, which no tool can know |
| `check_retval_docs.py` (`tests/test_oca_c_retval_docs.py`) | pytest | Whether documented result codes match what the function actually returns — the only check here that asks if a comment is *true* rather than well-formed |

`check_object_equivalence.py` is the separate gate proving a comment-only change altered no
object code. Each checker has its own unit tests driving synthetic inputs, because a checker
that silently stopped recognising a rule would report a clean library forever.

## The test bench

Run all of it before claiming a change works. A bare clone is green with no setup beyond the
Python install and the C toolchain.

```bash
# 1. The Python suite: producer, validator integration, and every drift and doc gate.
pytest -m "not aws"

# 2. The C validator: its own unit tests plus a fixture round-trip through the real packer.
make -C validators/oca check

# 3. The variant gates still compile three ways, and the least configuration with them.
for t in both classic-only pqc-only hash-only; do make -C validators/oca "$t"; done
```

AWS KMS tests are **deselected**, not skipped: they need live credentials, and `-m "not aws"`
makes their absence an explicit exclusion rather than a handful of skips that read like a
partial failure. Expect zero skips from a healthy run. Run them with `pytest -m aws`, with the
`aws` extra installed, before any release that exercises KMS signing; refresh credentials with
the `aws-sso` console script.

`pytest --cov=tt_boot_manifest --cov-report=html` produces a coverage report.

### Judging the result

- **`make check` prints two `N/N passed` summaries** — the C unit-test driver, then the
  fixture sweep. Fewer than two means something declined to build and succeeded anyway; CI
  fails the run for exactly this, and so should you.
- **`make check` exits 0 down several "nothing to build" paths**: an empty `lib/`, a missing
  `test/unit_test.c`, zero fixtures. Each prints a notice and succeeds. `skipping archive`,
  `skipping link` and `no fixtures yet` in the output are failures wearing a green exit code.
- **A skip is a signal, not a pass.** The validator integration tests skip without `make` or
  `pkg-config`, or with an OpenSSL older than 3.5; the build-snippet tests skip without `cmake`
  or `ninja`; the doxygen gate skips without doxygen or
  against 1.9.8. A broken toolchain therefore reads as a green run with a quietly smaller suite.
  Confirm the gates actually ran, or set `TT_BOOT_MANIFEST_REQUIRE_VALIDATOR=1` so the
  validator skips fail instead.
- **Judge a suite by diffing against your last known-good run**, not against an absolute pass
  count — counts drift as tests are added.

## Debugging failures

1. **Mass failures are environmental.** If tests your change never touched are failing,
   suspect the toolchain and the state of your tree before the code.
2. **A stale-object failure looks like a logic bug.** After changing `EXTRA_CFLAGS`, the
   compiler or the configuration, confirm the flag stamp at `validators/oca/build/lib/.cflags`
   and the generated `validators/oca/build/gen/oca_config.h` hold what you expect. When in
   doubt, `make -C validators/oca clean`.
3. **Read the gate's own message.** The drift, completeness, doc-comment and retval checkers
   all report the exact symbol or line at fault, and `sync_layout.py` emits a fixup suggestion.
   Fix what it names rather than re-deriving the problem.
4. **Fix findings; do not silence them.** Adding a symbol to a `NOT_REQUIRED_*` allowlist is
   legitimate only when the field genuinely does not concern the validator, and it takes a
   one-line rationale. Widening an allowlist to make a gate quiet discards the signal the gate
   exists to produce.
5. **Reproduce the fixture by hand.** Every entry in `test/fixtures/configs/` is a YAML config
   plus a `.flags` file; packing one and running `oca-validate` on it directly, without
   `--quiet`, gives a far better error than the sweep's one-line summary.

## Coding Guidance

These rules hold for every language in the tree. Where the file being edited already has a
convention — a comment style, a case for constants — follow it rather than one carried in from
elsewhere.

### Structure

- **Helper functions are defined at module or class scope, never nested inside another
  function.** A helper that needs a caller's data takes it as a parameter. Nested `def`s hurt
  readability and testability. This applies to sources and tests alike.
- **Import aliases are descriptive and greppable.** No single-letter aliases (`import x as C`)
  and no needlessly underscore-prefixed ones (`as _entry`). A reader should be able to grep the
  alias and find the module.
- **Share one path between positive and negative verification tests.** Wrap a signature or
  hash check in a small bool-returning try/except helper, then assert `True` for the valid
  case and `False` for the tampered one. Two divergent code paths for the same check drift,
  and the negative one is the half that silently stops testing anything.

### Comments

Write a comment only to tell the reader something the code cannot: a constraint, an ordering
that matters, a hardware behavior a maintainer would otherwise have to rediscover. State it
in the present tense, as something true of the code, not as an account of what changed.

Three kinds of comment are not worth their space.

- **Narration.** Restating the line below it costs reading time and returns nothing.
- **Breadcrumbs.** Why a change was made, what it replaced, or which review asked for it
  belongs in the commit message, which stays accurate; a comment recording it is wrong after
  the next edit.
- **Justification.** Arguing that a change is correct addresses a reviewer who is gone once the
  pull request merges.

Where a test can carry the constraint instead, prefer the test: it fails when the constraint is
broken, and a comment does not.

The C library is the exception to comment brevity in one direction only: every public entity
carries a full Doxygen block, and the gates above will tell you when one is missing or wrong.

### Names

A name is held to the same rule as a comment. An identifier that describes what changed — a
field named for the size a region used to have, a constant named after a mode that was
replaced — dates as quickly as a breadcrumb, and it forces a comment to explain a concept the
code no longer has. Name what exists.

## Commits and pull requests

Follow the existing history: a title-case imperative summary, optionally prefixed with a
bracketed area tag when the change is confined to one — `[validator]`, `[CI]`. This
is not Conventional Commits: no `feat`, `fix`, `chore`, or `feat(scope):`.

```
Add a ROOT-key authorization check before revocation
[validator] Secure Boot Handling Logic Improvements
[CI] Add First Pass CI Test Runner
Optimize Payload Hash Checking
```

**Explain why in the body, not just what changed.** The best commits in this history spend
several paragraphs on the reasoning — what the old behavior permitted, what the new check
establishes, why the ordering is what it is — and that is the standard to meet, especially for
anything touching validation order or the binary contract.

Keep pull requests focused; unrelated changes belong in separate ones. Branch names follow
`<user>/<topic>`. Commit or push only when the user asks.

## Things that are easy to get wrong

| Symptom | Cause |
|---|---|
| `pytest -m aws` skips every test | The `aws` extra is not installed, or the `AWS_KMS_TEST_*` key-id variables are unset. `-rs` prints which |
| A green run with far fewer tests than expected | A missing toolchain turned gates into skips. Confirm `make`, `pkg-config`, `cmake`, `ninja` and a non-1.9.8 doxygen are present |
| `make check` succeeds but validated nothing | A "nothing to build" path. Look for `skipping archive`, `skipping link`, `no fixtures yet`, and for two `N/N passed` summaries |
| A setting change has no effect on the built binary | Objects were reused across the change. Check `build/lib/.cflags` and `build/gen/oca_config.h`, or clean. GNU Make 3.81 compares timestamps to the whole second, so a script that switches configurations within one second can hit this; use GNU Make 4 |
| The library fails to compile with `oca_config.h not found`, or an `#error` naming a configuration key | The build configuration header was not generated, or a setting was passed with `-D`. Build through the Makefile, or run `lib/scripts/gen_config.py` and put its output directory on the include path; set the key in the configuration file instead of the `-D` |
| A link fails with an undefined reference to `oca_build_guard_...` | A file was compiled against a different `oca_config.h` from the library's — stale or another board's. The name spells that file's settings; compare it with the guard the library defines (`nm`) and build both from one header. A program that includes the header but never links the library defines `OCA_BUILD_GUARD_OMIT` before including it |
| The compile stops with `oca_config.h states settings its portfolio digest was not computed from` or `...a portfolio ID that is not the first 32 bits of its digest` | The generated header was edited by hand, so its settings, digest and ID no longer agree with the seal the generator wrote. Change the configuration file and regenerate instead. Every build failing it after a setting was added means the setting is in `SETTINGS` but not yet in `OCA_BUILD_GUARD_NAME()` |
| `gen_config.py needs Python 3.11 or later` | The generator uses `tomllib`. The Makefile runs `$PYTHON` when set, else `python3`; point `CONFIG_PYTHON` at a 3.11+ interpreter |
| `make check` cannot import the packer | The Makefile's interpreter search found a Python without the editable install. Pass `PYTHON=<path>` explicitly |
| A new manifest field passes Python tests but the validator ignores it | The completeness gate was satisfied with an allowlist entry instead of a decoder, or the check was composed into `oca_validate()` where the staged flow skips it |
| A `pqc-only` build verifies a classically signed manifest, or `[variants] oca_classic = false` sits beside `[signature_classic]` algorithms that are on | Expected. `[variants]` picks manifest layouts and `[signature_classic]` picks signature algorithms, which an OCA-PQC manifest carries too. For a build that verifies PQC signatures alone, also turn off every `[signature_classic]` algorithm and both `[der]` encodings |
| `oca-combined` treated as a third manifest variant | It is a packaging mode that places already-built bundles; only `oca-classic` and `oca-pqc` are formats |
| Two builds of the same PQC-signed config differ | Expected. ML-DSA signing is hedged, so the PQC signature value — `signature_size_pqc` bytes from OCA-PQC offset 6495, 4627 for ML-DSA-87 — varies between builds. Compare with `oca_fixtures.manifest_reader.mask_pqc_signature` and verify the signature instead — see "Deterministic and reproducible output" |
| Two builds of the same config signed with ECDSA through `aws` differ | Expected. AWS KMS has no option for RFC 6979, so the classical signature value — the first `signature_size_classic` bytes of `signature_classic` — may vary between builds. Compare every other byte and verify the signature instead — see "Deterministic and reproducible output". ECDSA through `local`, and RSA-3072 through either authority, do not vary |
| A config is rejected naming `manifest_hash_type` or `payload_hash_type` | The packer writes one hash for a bundle: the one its classical signature is over, SHA2-384 for ECDSA P-384 and SHA2-256 for RSA-3072 and ECDSA P-256, and the payload's hashes follow the manifest's. Remove the field, or state the value the message names. `README.md`, "Manifest and payload hashes", has the table |
| `verify_signature` is handed `message->digest == NULL` for a classical signature, or a boot fails `SIGNATURE_DIGEST_REQUIRED` | A condition `oca_check_signature()` states in `lib/oca_validator.h` did not hold. For a manifest from other tooling it is usually a `manifest_hash_type` that is not the hash the signature is over, which the packer never writes; for a sequence composed by hand, read the list there. Hash `message->region` in the callback, or return `OCA_FAIL_SIGNATURE_DIGEST_REQUIRED` on a part that cannot |
| `tests/test_oca_digest_handover_mutations.py` fails saying the text of a rule has changed | Each case there replaces the library's text for one rule of the digest hand-over and requires a unit test to fail without it. The text it replaces was edited. Rewrite the case for the new text and see its unit test fail again; do not delete the case |
| A build refuses every ECDSA P-384 bundle with `ALGORITHM_NOT_ENABLED` although `ecdsa_p384_sha384` is on | The packer hashes a P-384 bundle with SHA2-384, and the build's configuration leaves `[hash] sha2_384` out. A switch left out is off. `gen_config.py` prints a note for a signature algorithm enabled without its hash when it writes the header |
| A config is rejected over a signing field after setting `secure_boot: 0` or `secure_boot_classic: 0` | A signing field of a class that is off describes a signature the manifest will not carry, so the packer rejects it by name — a `0` or empty value included, since that still names the field; with secure boot off, both classes are. Remove it, or turn the class on. The two ROOT-key revocation bitmaps are not signing fields and may ride on any secure manifest |
| Loading the ML-DSA-87 key fails with "this cryptography build cannot sign with ML-DSA-87" | The installed `cryptography` has no ML-DSA. Install 48.0.0 or later from its wheels, which bundle a new enough OpenSSL |
| `oca-validate` refuses a hybrid or PQC-signed bundle with `ROOT_KEY_UNAUTHORIZED` despite `--root-key-digest` | Each signature class is authorized by its own anchor only, and an anchor only for the slot it is held at. Pass `--root-key-digest-pqc` for the PQC key as well, with a `<slot>:` prefix when the manifest selects a slot other than 0; a digest never authorizes the other family's key |
| The validator integration tests skip, or fail under `TT_BOOT_MANIFEST_REQUIRE_VALIDATOR`, with "needs OpenSSL 3.5 or later" | The OpenSSL `pkg-config` found is older than 3.5 — Ubuntu 24.04's `libssl-dev` is 3.0. The CLI verifies ML-DSA-87, which needs 3.5; install a newer OpenSSL and point `pkg-config` at it |
| A hybrid manifest passes with one signature corrupted, or the verifier is called once for it | Expected on a device whose class revocation holds a group code, `0xCA` or `0xAC`. A signature in a disabled group is skipped, the other one decides, and the skipped signature's key is still authorized and checked for revocation. Without a group code a hybrid manifest needs both signatures, and a class disabled by its own bit refuses it |
| The signature check fails `SECURE_BOOT_STATE_CHANGED` on a part that has disabled a signature group | `oca_check_signature()` reads `get_signature_class_revoke` again before it leaves a skipped signature unverified, and the reader's two answers differ. The reader must report the same register to the posture check and to the signature check |
| Every secure boot fails `CALLBACK_UNAVAILABLE`, or a hand-composed sequence fails `SIGNATURE_COHORT_REQUIRED` at the signature check | The device's signature posture is applied at every secure boot by `oca_check_signature_posture()`, which needs both `get_signature_cohort_enforce` and `get_signature_class_revoke` — report zeros on a part with no posture store — and `oca_check_signature()` refuses a context that check did not vouch for |
| `tests/test_oca_c_validator_skipped_refusals.py` fails with `update REFUSALS`, `update DECISIONS` or `update the Protection` | The test edits the library's source to take out a refusal's return, to take a branch whatever the manifest and the device say, or to take out what protects against either, and that code changed, so it cannot find it. Update the entry to match the source; do not delete it. If it reports a unit test as `FAIL` instead, a word vouches for a check whose refusal did not return or whose own branch went the wrong way, or a stage passed a manifest that was not authenticated: work the word out from the check's result with `lib/oca_verdict.h`, work a decision the library makes itself out a second time from its values, and require the word in `oca_authentication_missing()` |
| A callback, a stub or a test returns a literal `0` for success, or code tests a result for truth | `OCA_OK` and `OCA_HW_OK` are bit patterns, not zero, so that a result a fault has zeroed is a refusal. Return and compare them by name. In the library, take a result's bits from `oca_refusal_bits()` and never use a result as bits. `tests/test_oca_c_validator_skipped_refusals.py` gives each code a second value and fails code that assumes one |
| A change adds a second confirmation, a new kind of record, or a local helper for a hardened decision | `validators/oca/HARDENING.md` asks for one pattern per fault, through the shared code for that pattern. Find the decision in its table first. A layer that answers a fault another layer already answers does not raise the number of faults the decision takes, and a local helper is a second copy to keep right |
| `oca_check_payload_at()` or `oca_check_payload()` fails `SECURE_BOOT_UNDETERMINED` or `AUTHENTICATION_INCOMPLETE` | The payload stage runs `oca_check_authentication_complete()` before it reads a payload byte, so it needs the context `oca_validate_manifest()` filled in for the same body: NULL or a fresh one is undetermined on every part, and under secure boot one whose manifest stage refused is incomplete. In a unit test of payload mechanics, pass `nonsecure_ctx()` with callbacks that report secure boot off, as `cleartext_cb()` does, or `authenticated_ctx()` with a body that names the classical class. Each returns a fresh copy, because the payload stage writes `payload_verified` in the context it is given |
| `oca_validation_verdict()` is not `OCA_SECURE_TRUE` after a validation that returned `OCA_OK` | The verdict requires the record of each stage in the same context. Only `oca_validate_manifest()` leaves the manifest stage's, `manifest_verified`, so a sequence of checks composed by hand has no verdict. `oca_validate()` given `NULL` leaves no context to read, and a staged flow that skips `oca_check_payload_at()` for a manifest with no payload leaves no record: run the payload stage for every manifest, with a NULL payload and a length of zero when none is declared. `oca_check_payload_at()` returning `PAYLOAD_NOT_VERIFIED` means the same record was wrong where the stage tests it, before the decryption callback and at the stage's end, after a refusal that did not stop the stage or a manifest whose payload fields changed while it ran |
