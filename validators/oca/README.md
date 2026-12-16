<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc. -->
# OCA Validator (C library + host CLI)

A small, freestanding C library that parses an OCA boot manifest and decides
PASS or FAIL against caller-supplied hardware-identity and cryptographic
callbacks. The same library and binary handle every OCA format variant —
the magic bytes at offset 0 select the parser path. Both the Classic (`OCAC`)
and PQC (`OCAP`) variants are parsed and verified, including PQC-only and
hybrid signatures; the cryptography itself stays in the integrator's callbacks.
Future variants land here without a fork in the build system, the CLI surface,
or the symbol set.

A companion host CLI (`oca-validate`) wires the library against OpenSSL and
command-line-driven hardware values, so the same library code that runs on
silicon can be exercised end-to-end on a developer laptop.

## Layout

```
validators/oca/
├── Makefile           # build orchestration (format-agnostic)
├── INTEGRATION.md     # how to build a consumer on lib/ (cited from the header)
├── HARDENING.md       # the fault model, the hardening patterns and where each applies
├── lib/               # the freestanding library (vendor this directory
│                      #   into a target firmware project)
│   ├── oca_validator.h     # SOLE public header (format-agnostic API)
│   ├── oca_validator.c     # entry point — dispatches on magic
│   ├── oca_layout.h        # field offsets (mirrors the packer constants)
│   ├── oca_config.toml     # the default build configuration
│   ├── oca_config_check.h  # refuses a missing, malformed or wrong-version oca_config.h
│   ├── ...                 # per-format decoders
│   └── scripts/
│       ├── gen_config.py   # generates oca_config.h from a build configuration
│       └── sync_layout.py  # drift check against src/oca/constants.py
└── test/              # host harness (NEVER ship to silicon)
    ├── main.c           # the CLI driver
    ├── unit_test.c      # in-tree C unit tests
    ├── build_configs/   # build configurations for the variant-gated and hash-only targets
    └── fixtures/
        ├── configs/     # YAML configs that drive `make check`
        └── *.bin        # generated binaries (gitignored)
```

## Build

```
make             # builds test/oca-validate (default target)
make lib         # builds the host static archive only
make unit_test   # builds and runs the in-tree C unit tests
make check       # unit tests + packer-fixture round-trip sweep
make clean
```

The library compiles `-std=c99 -Wall -Wextra -Werror -pedantic -Wundef
-ffreestanding -nostdlib`. The host CLI links OpenSSL 3.5 or later (`-lcrypto`).

`make lib` can also build the library for a target. Name the cross compiler with
`CC`, its archiver with `AR`, and the target's flags with `EXTRA_CFLAGS`. CI
builds every configuration this way for rv32, with enums as small as their
values allow:

```
make lib CC=riscv64-unknown-elf-gcc AR=riscv64-unknown-elf-ar \
    EXTRA_CFLAGS="-march=rv32imac -mabi=ilp32 -fshort-enums"
```

Only `lib` builds for a target. The CLI and the unit tests run on the host, so
they need a host compiler.

### Build configuration

Every compile-time setting of the library lives in one TOML file. The build
generates `build/gen/oca_config.h` from it before compiling anything, and the
library does not compile without that header. `lib/oca_config.toml` is the
default; name another with `CONFIG`. A relative path is resolved from
`validators/oca`, the Makefile's directory, not from where you ran `make`:

```sh
make CONFIG=path/to/board.toml test
```

A configuration **replaces** the default rather than adjusting it. An unknown or
misspelled key is an error, and the generator reports every problem in one pass.
The settings in `[variants]`, `[limits]` and `[hardening]` are required: when a
library upgrade adds one, your build stops until you choose its value, instead
of inheriting one nobody reviewed. Every other setting is a switch, off unless
the file turns it on, so a new algorithm stays off until you name it. The
settings' former `-D` forms (`-DOCA_TOC_MAX_IMAGES=32` and the
rest) are refused at compile time, naming the key that replaced each.
`EXTRA_CFLAGS` remains for compiler flags only: sanitizers, warnings,
optimization.

The generator, `lib/scripts/gen_config.py`, needs Python 3.11 or later and
nothing beyond its standard library. The Makefile runs it with `PYTHON` when you
set one, `python3` otherwise, and `CONFIG_PYTHON` overrides both. It rewrites
the header only when the content changes, so an unchanged build stays
incremental while editing the file, or switching `CONFIG`, rebuilds what
depends on it. `INTEGRATION.md`, "Configuring the build", covers generating the
header from another build system.

The header also names the build's portfolio: `OCA_CFG_PORTFOLIO_DIGEST` is a
SHA-256 over the settings that are not zero, so it depends on the settings alone
and not on the file's name, comments or order, and `OCA_CFG_PORTFOLIO_ID` is its
first 32 bits. The library returns the digest from
`oca_build_portfolio_digest()` and the shorter label from
`oca_build_portfolio_id()`, and `build/test/oca-validate --build-info` prints
both with the settings behind them and the library version. The header is
sealed: it defines a macro named for the digest and every setting's value,
which `lib/oca_config_check.h` rebuilds from what it finds, and it requires the
label to be the digest's first 32 bits. A header whose settings, digest or
label were edited apart from each other therefore fails the compile, so the
library never reports a portfolio it does not build. The digest leaves out the
library version, which `oca_validator_version()` returns and
`OCA_VALIDATOR_VERSION_MAJOR`, `_MINOR` and `_PATCH` state; they are the
package version, and `tests/test_oca_validator_version.py` fails when the two
differ. `gen_config.py --print NAME`
and `--print-all` give a build system a setting's value without parsing TOML:

```sh
python3 -I lib/scripts/gen_config.py --config lib/oca_config.toml --print signature_pqc.ml_dsa_87
```

Code compiled against another header does not link with the library. The
library defines a guard symbol named for every setting of the header it was
compiled against, `oca_build_guard_variant_classic_1_variant_pqc_1_...`, and
every file that includes `oca_validator.h` refers to the guard its own header
names. A file compiled against a stale header or another board's therefore
fails the link with an undefined reference to its guard, whose
name spells the settings that file was compiled with. The reference costs one
4-byte pointer in the image, shared by every file. It needs gcc 11 or later or
clang 13 or later, which can keep it through a link that collects unused
sections; another compiler builds without the guard. A program that includes
the header but never links the library defines `OCA_BUILD_GUARD_OMIT` before
including it. A missing header stops the compile with a message naming the
generator.

Changing `EXTRA_CFLAGS` or the compiler forces a rebuild too. `make` decides
what to recompile from file timestamps and never from the command line it last
used, so the build records the compiler and the flags in a stamp file
(`build/*/.cflags`) that every object depends on. The compiler is recorded as
its command, the target it reports with `-dumpmachine`, and the first line of
its `--version`, so `CC=cc` still rebuilds when `cc` has come to name a
different compiler. Without the stamp, rebuilding into the same directory
silently reused objects built by the previous compiler or with the previous
flags — a binary that did not match what you asked for. That has produced wrong
test verdicts, and a host object in a cross-compiled archive. The stamp is
rewritten only when its contents actually differ, so an unchanged rebuild stays
incremental. This is independent of your make version: **no** make tracks the
command line it last used, so the stamp is required regardless.

The `classic-only`, `pqc-only` and `hash-only` targets build from
`test/build_configs/` into separate `BUILD` directories, so they never contend
with the default build. Do the same for ad-hoc experiments if you want to keep
both around:

```sh
make BUILD=build/cap32 CONFIG=path/to/cap32.toml all
```

**If you script builds, use GNU Make 4.x.** Older versions of make, such as the
3.81 macOS ships, compare timestamps at whole-second granularity. A script that
rewrites a source file and rebuilds within the same second gets `Nothing to be
done` and a stale binary.

Interactive editing never hits this, since seconds always pass between saving and
building. Scripted A/B harnesses that swap files in and out do. `brew install make`
provides 4.x as `gmake`, which resolves it:

```sh
gmake -C validators/oca check
```

Verified as a drop-in — 4.4.1 produces the same results as 3.81 for every target,
with no warnings. On the bundled 3.81, `make clean` between variants is the
workaround.

Expected `make check` output (tail): the unit tests' summary, one `PASS:` line
for each fixture under `test/fixtures/configs/`, then the sweep's summary. `N`
stands for a count, which grows as tests and fixtures are added:

```
N/N passed
PASS: all_constraints
PASS: basic
...
PASS: secure_rsa_e3_der
N/N passed
check: complete
```

Every unit test and every fixture round-trip passes, so the two numbers of each
summary are equal.

`make check` runs the unit tests under the build configuration it is given.
pytest runs them again under configurations that, between them, turn off each
variant, each hash, each signature algorithm, each DER encoding, each cipher and
payload encryption as a whole (`tests/test_oca_build_config_matrix.py`). A test whose
fixtures need something a configuration can turn off registers with
`RUN_TEST_IF(needs, test)`, `needs` being an expression over the settings. In a
build without it, the driver prints `NOT RUN: <test> (needs ...)` and counts it
apart from the `N/N passed` summary. Tests of each setting's off branch run in
every build and check what it refuses instead. Under the default configuration
every test runs.

[HARDENING.md](HARDENING.md) describes the library's fault hardening as a whole:
the faults it is built against, the criteria for where hardening applies, the
patterns it uses and where each is applied. The paragraphs below say how that
hardening is tested.

pytest also builds the unit tests against copies of the library with the return
taken out of one refusal at a time
(`tests/test_oca_c_validator_skipped_refusals.py`): the two signature
verifications, the two key authorizations and the five checks of the device's
signature posture. With its return gone a refusing check reports success, and
the context word that vouches for the check must still not hold
`OCA_SECURE_TRUE`. The library works those words out from each check's result
with the helpers in `lib/oca_verdict.h`.

The same test takes out the return where the manifest stage stops at a failed
signature check, and where `oca_validate()` stops at a manifest stage that
refused. It also takes out the return where the manifest stage stops at an
encrypted payload on a part without secure boot. The payload stage applies
that rule again for itself, so the decryption callback is still not called.
Neither stage may then pass the manifest:
`oca_check_authentication_complete()` ends the manifest stage and opens the
payload stage, and requires every one of those words. Its own two refusals,
and the commit's two, are taken out one at a time as well.

So are the refusals of the manifest stage's other checks, one at a time: both
tests of the body's length, the format version, the manifest length, the
trailer, the manifest hash, the group codes, the payload's algorithms, the
three identities, the three lifecycle levels, the three version ranges, ROOT
key revocation and both anti-rollback checks. The stage records each result
before it tests it, and works its own result and the `manifest_verified` word
out from that record, so the stage must still refuse and the word must not
hold `OCA_SECURE_TRUE`. One more case also takes out the whole-bundle
validation's stop at a manifest stage that refused: the verdict must still not
be `OCA_SECURE_TRUE`, because it requires that word.

So are six refusals of the payload stage: its encryption rule, its check for a
complete authentication, the payload hash, the hash chain, an entry hash, and
the stage's own test of those checks. The stage must still refuse, and the
`payload_verified` word it writes must not hold `OCA_SECURE_TRUE`: the stage
works both out from a record of each result. One more case takes the stage's
"no payload declared" branch for a manifest that declares one.

Five more are the refusals that stand before the decryption of an encrypted
payload: the encryption rule, the complete authentication, the hash of the
ciphertext, the input key and the key derivation. With one return gone the
decryption callback must still not be called, because the stage tests its
record again just before it calls it.

A check the library decides for itself decides on a branch, and a fault at
that branch gives a result that says the check passed. The test therefore also
takes one such branch at a time, whatever its values are: an algorithm class
taken as not disabled, a cohort demand taken as met, a class taken as left to
verify, a group taken as disabled, and a digest taken as matching. The posture
word must still not hold `OCA_SECURE_TRUE`, the payload stage must still
refuse, and the decryption callback must still not be called. The posture
check and the digest comparison each work their decision out a second time,
from the values themselves and with no branch, and record that as well.

The payload stage takes its result from its record twice: it refuses on a
branch, and then works the result out with no branch. Two cases take out one
of the two along with a refusal's return, and the stage must still refuse on
what remains.

`OCA_OK` and `OCA_HW_OK` are bit patterns, so that a result a fault has
zeroed is a refusal. The same test gives each a second value in a copy of the
library and requires every unit test to pass, so code that assumes either
value fails there.

For each of these the test also builds a library without the protection and
requires the unit test to fail, so a unit test that stopped exercising a
refusal is caught. The test edits the source, so it models a branch that is
skipped and says nothing about what a compiler makes of the code.

#### Settings

The default is the value `lib/oca_config.toml` states. A switch the file leaves
out — every row from `[secure_boot]` down — is off.

| Key | Default | Effect |
|---|---|---|
| `[variants] oca_classic` | `true` | Accept the `OCAC` variant, OCA-Classic. This is the manifest layout, not the classical signature class: `[signature_classic]` applies to both variants. |
| `[variants] oca_pqc` | `true` | Accept the `OCAP` variant, OCA-PQC, which can be signed classically, with PQC, or with both. |
| `[limits] toc_max_images` | `256` | Cap on payload TOC entries this build will process (exposed to code as `OCA_TOC_MAX_IMAGES`). |
| `[hardening] recheck_security_version` | `true` | Re-evaluate anti-rollback after the signature verifies (`OCA_RECHECK_SECURITY_VERSION`). |
| `[secure_boot] disabled` | `false` | Declare a build that verifies no signature, and compile out the code that would. Required when no signature algorithm is on; refused alongside one, or alongside payload encryption. |
| `[hash] sha2_256` | `true` | Compute SHA2-256 for `manifest_hash_type` and `payload_hash_type`. At least one hash must be on. Turning it off does not remove SHA-256 from a part that decrypts payloads: the key derivation is HMAC-SHA-256. |
| `[hash] sha2_384` | `true` | Compute SHA2-384 for `manifest_hash_type` and `payload_hash_type`. The packer hashes every bundle it signs with ECDSA P-384 this way, so a build that verifies P-384 needs this to accept them; the generator prints a note for a signature algorithm enabled without its hash. |
| `[signature_classic] rsa_3072_pkcs1v15_sha256` | `true` | Verify RSA-3072, RSASSA-PKCS1-v1_5, SHA-256. |
| `[signature_classic] ecdsa_p256_sha256` | `true` | Verify ECDSA P-256, SHA-256. |
| `[signature_classic] ecdsa_p384_sha384` | `true` | Verify ECDSA P-384, SHA-384. |
| `[signature_pqc] ml_dsa_87` | `true` | Verify FIPS 204 ML-DSA-87. Needs `[variants] oca_pqc`. |
| `[der] rsa_public_key` | `true` | Accept DER (PKCS#1) RSA public keys. Needs an RSA algorithm. |
| `[der] ecdsa_signature` | `true` | Accept DER ECDSA signatures. Needs an ECDSA algorithm. |
| `[encryption_cipher] aes_128_cbc` | `true` | Decrypt AES-128-CBC payloads. |
| `[encryption_cipher] aes_256_cbc` | `true` | Decrypt AES-256-CBC payloads. |
| `[encryption_kdf] sp800_108_hmac_sha256` | `true` | Derive the payload key with SP 800-108r1 counter mode, HMAC-SHA-256. |
| `[encryption_key_source] preshared` | `true` | Take the input key from a provisioned secret. |

A cipher, a KDF and a key source are enabled together or not at all. A build
that enables none of them refuses every encrypted payload.

At least one variant must be on. A variant turned off is refused with
`OCA_FAIL_UNSUPPORTED_VARIANT` instead of validated.

The algorithm sections are the build's portfolio, and they work differently
from the settings above: an algorithm or encoding the file does not name is
off, so the file lists what the build accepts and nothing is accepted by
default. Every algorithm the format defines may be named — `lib/oca_config.toml`
lists them — but only those with a row in `lib/algorithms.c` may be turned on;
turning on any other stops the generator, naming it as not implemented. A
manifest that names an algorithm or DER encoding the build leaves off is refused
with `OCA_FAIL_ALGORITHM_NOT_ENABLED`, before any signature is checked.

The least a build can be is one variant and one hash: it checks each manifest's
and payload's integrity and verifies no signature, for a part that does not use
secure boot. Leaving every signature algorithm out is refused unless the file
also declares it, with `[secure_boot] disabled = true`, so giving up
authentication is a decision rather than an omission. That declaration is
refused alongside a signature algorithm, and alongside payload encryption, since
a payload is decrypted only once its manifest's signature verifies. The
declaration compiles out every check that needs secure boot, about a third of
the library; each of their entry points remains, refusing a manifest that
needs one. Such a build refuses every manifest that asserts secure boot with
`OCA_FAIL_ALGORITHM_NOT_ENABLED` and every encrypted payload, boots nothing on a
part that enforces secure boot, and never commits device state.
`INTEGRATION.md`, "A part that does not use secure boot", says what remains.
`test/build_configs/hash_only.toml` is that build, and `make hash-only` builds
it. `tests/test_oca_c_validator_integration.py` runs every fixture through that
build's CLI: those without secure boot must pass, and the rest must be refused.

`recheck_security_version` is worth understanding before turning it off. The
anti-rollback comparison runs *before* signature verification, so a replayed
manifest is rejected without paying for a public-key operation. That early
evaluation is sound in the rejection direction: the compared value is inside the
signed region, so a manifest altered to change the outcome fails verification
anyway.

The second evaluation, which this setting controls, is therefore defence in depth
rather than correctness — it catches a fault that skipped or glitched past the
first. Setting it to `0` saves one device-state read and one 16-byte compare on
the accept path, against a signature verification that dominates both. Disable it
only on a target that genuinely cannot afford that, and knowing what is given up.

#### Implementing an algorithm

The format defines more algorithms than the library implements.
`gen_config.py` lists each one as a switch without a macro, so naming it stops
the generator. Implementing one takes every step below; the tests named in each
fail until it is done.

1. **A signature algorithm starts in the packer.** The validator's signature
   rows must be exactly the types the packer writes, and the default
   configuration must enable every algorithm the packer writes
   (`tests/test_oca_primitive_enum_sync.py`,
   `tests/test_oca_build_config_generator.py`).
   The packer and the validator therefore gain it in one change, on by default.
   `AGENTS.md` lists the algorithms this tooling supports, so this also needs
   the amendment to the cryptographic rules that it describes. A classical
   algorithm also names the hash it signs a digest of in three places that
   tests hold together: its scheme in `SIGNATURE_SCHEMES` in
   `src/manifest_signing.py`, which the packer's
   `CLASSIC_SIGNATURE_HASH_TYPES` is read from, `SIGNATURE_HASHES` in
   `gen_config.py`, and its row in step 3. The scheme's `kms_algorithm` also
   decides whether the type signs through `aws`. A hash starts in the packer
   too: `OcaClassicHashType` and `HASH_CONSTRUCTORS` in `src/oca/constants.py`.
2. **Name it in the public header.** A signature algorithm needs an
   enumerator equal to its code in `enum oca_primitive_type`, which lists the
   `oca_primitive_type_t` values, because the library hands the manifest's byte
   to `verify_signature` untranslated. If the enumerator is already there,
   remove it from `_SPEC_ONLY` in `tests/test_oca_primitive_enum_sync.py`. A
   hash, cipher, KDF or key source needs its enumerator in `enum oca_hash_type`,
   `oca_encryption_type`, `oca_kdf` or `oca_key_source`, the values of the
   type its callback receives.
3. **Add its row to `lib/algorithms.c`**, under `#if` of its macro and in the
   shape of the rows already there, with the sizes the format's encoded-length
   tables fix. A signature row also names the hash the algorithm signs a
   digest of, after its type, or `SIGNS_THE_MESSAGE` when it signs the message
   itself. The library hands the verifier the manifest's digest when the
   manifest names that hash, and `tests/test_oca_build_config_code_points.py`
   holds each row to the packer's `CLASSIC_SIGNATURE_HASH_TYPES`. A KDF or key
   source has no table; add its value to `oca_kdf_status()` or
   `oca_key_source_status()` the same way.
4. **A hash wider than 48 bytes** raises `OCA_HASH_MAX_DIGEST_SIZE` in
   `lib/algorithms.h`, the width of the library's own digest buffers. It cannot
   pass the 64-byte hash fields, and a row wider than it stops the build. The
   validation context's buffer is already as wide as a hash field
   (`OCA_MANIFEST_DIGEST_BUFFER_SIZE`), so the context does not change size.
5. **An algorithm with a DER form** shares its `[der]` switch: add its setting
   to that switch's `requires` in `gen_config.py`, and give its row the
   switch's DER macro from `lib/algorithms.c`.
6. **Give its `Setting` a macro** in `gen_config.py`. The generator's rules
   that span settings read its lists and need nothing more.
7. **Add the macro to `lib/oca_config_check.h`**: a missing-setting guard, a
   line in the 0-or-1 check, and every guard that names the macros of its kind.
   Those are the signature guards (no algorithm, and `[secure_boot] disabled`),
   the guard of its `[der]` switch, the PQC-variant guard, the no-hash guard
   and the payload-encryption guards.
   The guard that pairs the cipher, KDF and key source compares one of each, so
   a second KDF or key source means rewriting it to compare any of each. Add it
   to the build guard's name too, in `OCA_BUILD_GUARD_NAME()` and
   `OCA_BUILD_GUARD_PASTE()`, in the generator's order;
   `tests/test_oca_build_guard.py` fails until the name spells every setting.
8. **Turn it on** in `lib/oca_config.toml`, add it to the settings table above,
   and decide its value in each file in `test/build_configs/`.
9. **Test it.** Implement it in the CLI's `test/openssl_crypto.c`, add a fixture
   under `test/fixtures/configs/`, register any unit test that needs it with
   `RUN_TEST_IF`, and add a configuration that turns it off to
   `UNIT_TEST_CONFIGURATIONS` in `tests/oca_fixtures/generator.py`. The
   code-point probe in `tests/test_oca_build_config_code_points.py` then holds
   its row to the generator's list, and its revocation bit to its definition.
   A hash or a classical signature algorithm also joins `IMPLEMENTED_HASHES` or
   `CLASSICAL_SIGNERS` in `test/unit_test.c`, the lists the unit tests walk; a
   unit test fails until it does. A fixture that asserts secure boot joins
   `_SIGNED_FIXTURES` in `tests/test_oca_c_validator_integration.py` the same
   way.

### Prerequisites

- A host C toolchain (gcc 12+ or clang 16+) with `-std=c99` support.
- GNU Make. 3.81 (what macOS bundles) works for ordinary use; **4.x is preferred
  if you script builds** — see "Build configuration" for why.
- OpenSSL 3.5 or later development headers, discovered via `pkg-config` (macOS:
  `brew install openssl@3`; Debian 13+ or Ubuntu 26.04+: `apt install libssl-dev`).
  The CLI verifies ML-DSA-87, which OpenSSL provides from 3.5. When `pkg-config`
  finds OpenSSL, `make` checks its version before linking the CLI
  (`OPENSSL_MIN_VERSION`); with `OPENSSL_CFLAGS` supplied by hand, the same
  minimum is enforced at compile time. The library and the unit tests do not use
  OpenSSL.
- For `make check` only: a Python environment with the project's
  `tt_boot_manifest` packer installed. The Makefile invokes
  `python -m tt_boot_manifest.pack_images` to (re-)generate fixture
  binaries; without the package on the import path the target fails
  early with an actionable error.

If your project venv is not on `PATH`, either activate it before
running `make check`:

```sh
source /path/to/your/venv/bin/activate
make check
```

or point `make` at the venv's interpreter directly:

```sh
make PYTHON=/path/to/your/venv/bin/python check
```

The Makefile also auto-discovers a venv at `<repo>/.venv` or
`<repo>/venv` if one exists; nothing to configure when that's the case.

## Run

```
./build/test/oca-validate --manifest <path-to-bundle>.bin
```

`--help` prints the full flag set. Output is a single line:

- `PASS: <manifest_identifier> v<M.m.p>` on stdout, exit 0.
- `FAIL: <CATEGORY>: <reason>` on stderr, exit 1 (exit 2 for usage errors).

## Supported algorithm portfolio

The
[OCA boot manifest specification](https://www.openchipletatlas.org/specifications/oca/latest)
asks every consumer implementor to document the "security portfolio" — the
algorithms and manifest capabilities it supports. This library can accept the
following, and the default build configuration enables all of it. A build's
configuration chooses which of these it accepts ([Settings](#settings)); a
manifest naming an algorithm the build does not enable is refused with
`OCA_FAIL_ALGORITHM_NOT_ENABLED`, and one naming a value the format reserves
with `OCA_FAIL_ALGORITHM_RESERVED`. Everything else the library is asked to act
upon on the current boot path is rejected too.

| Manifest field | Supported value(s) | Notes |
|----------------|--------------------|-------|
| manifest format (magic) | `OCAC` (classic), `OCAP` (PQC) | one library parses both; magic selects the path |
| `manifest_hash_type` | SHA2-256 (`0x01`), SHA2-384 (`0x02`) | computed by the host `hash` callback, and compared over the whole digest of the type named: 32 or 48 bytes. Each can be turned off in `[hash]`; one that is, and any other digest the format defines, is refused with `OCA_FAIL_ALGORITHM_NOT_ENABLED` before anything is hashed, a reserved value with `OCA_FAIL_ALGORITHM_RESERVED` |
| `payload_hash_type` | SHA2-256 (`0x01`), SHA2-384 (`0x02`) | covers `payload_hash`, the chain and every TOC entry hash. It is judged by its own value: the library does not require it to be the manifest's hash type, though the packer writes one hash for both. Refused like `manifest_hash_type` when a payload is declared, by `oca_validate_manifest()` before the signature and again at the payload stage. `payload_hash` and `payload_hash_chain` must be zero past the digest, as `manifest_hash` must, or the payload is refused with `OCA_FAIL_PAYLOAD_HASH` or `OCA_FAIL_PAYLOAD_HASH_CHAIN` |
| `signature_type_classic` | RSA-3072-PKCS#1v1.5-SHA256 (`0x01`), ECDSA-P256-SHA256 (`0x05`), ECDSA-P384-SHA384 (`0x06`) | the primitive is passed to the host `verify_signature` callback; the callback owns the math. It is handed the digest the `hash` callback computed for `manifest_hash`, when `manifest_hash_type` is the hash the algorithm signs a digest of, and the signed region alone otherwise. Under secure boot, any other algorithm the format defines is refused with `OCA_FAIL_ALGORITHM_NOT_ENABLED`, a reserved value with `OCA_FAIL_ALGORITHM_RESERVED` |
| `signature_encoding_classic` / `public_key_encoding_classic` | raw (`0x02`); ASN.1 DER (`0x01`) for RSA public keys and ECDSA signatures | each DER encoding can be turned off in `[der]`, after which it is refused with `OCA_FAIL_ALGORITHM_NOT_ENABLED`; DER for any other value is `OCA_FAIL_CRYPTO_FIELD_SIZE`. An integrator encoding (`0xF0`–`0xFF`) is refused with `OCA_FAIL_ALGORITHM_NOT_ENABLED`, any other value with `OCA_FAIL_ALGORITHM_RESERVED`. Under secure boot, every key and signature field of an enforced class must be zero past its declared size, or the manifest is refused with `OCA_FAIL_CRYPTO_FIELD_SIZE` |
| `secure_boot_control` signature classes | classical, PQC, or both (hybrid) | under secure boot at least one class must be set, and the PQC class only on an `OCAP` manifest (else `OCA_FAIL_SIGNATURE_CLASS_CONTROL`); each enforced class's key is authorized against its own anchor family, and a hybrid manifest needs both signatures to verify, unless the device has disabled one signature group, whose signature is then skipped |
| `signature_type_pqc` | ML-DSA-87 (`0x33`) | pure FIPS 204 over the signed region, empty context; the host `verify_signature` callback owns the math. ML-DSA-44 / -65 and SLH-DSA are refused with `OCA_FAIL_ALGORITHM_NOT_ENABLED`, a reserved value (including `0x41` / `0x42`, held for FN-DSA) with `OCA_FAIL_ALGORITHM_RESERVED` |
| `signature_encoding_pqc` / `public_key_encoding_pqc` | raw (`0x02`) only, with exact sizes: 4627-byte signature, 2592-byte key | an integrator encoding (`0xF0`–`0xFF`) is refused with `OCA_FAIL_ALGORITHM_NOT_ENABLED`, any other encoding, DER included, with `OCA_FAIL_ALGORITHM_RESERVED`, and any other size with `OCA_FAIL_CRYPTO_FIELD_SIZE` |
| device signature posture (`signature_class_revoke`, `signature_cohort_enforce` as committed) | per-algorithm class bits and the `0xCA` / `0xAC` group codes; the ROOT key's cohort nibble | applied at every secure boot by `oca_check_signature_posture()`: an enforced class whose algorithm the device has disabled by its class bit is refused with `OCA_FAIL_SIGNATURE_ALGORITHM_REVOKED`; a signature whose whole group the device has disabled by its group code is skipped, so the manifest is verified by its other signature, or refused with `OCA_FAIL_SIGNATURE_NO_ALGORITHMS_AVAILABLE` when none is left; and a manifest that does not enforce a cohort the device demands of the ROOT key is refused with `OCA_FAIL_SIGNATURE_COHORT_REQUIRED` |
| `encryption_type` | AES-128-CBC (`0x01`) or AES-256-CBC (`0x02`) + PKCS#7 | payload decryption is delegated to the host `decrypt_payload` callback; the key length follows the type. Any other cipher, KDF or key source is refused by `oca_validate_manifest()` before the signature, and again before the ciphertext is hashed: `OCA_FAIL_ALGORITHM_NOT_ENABLED` for one the format defines, `OCA_FAIL_ALGORITHM_RESERVED` otherwise |
| `encryption_key_derivation_function` | NIST SP 800-108r1 CTR-HMAC-SHA256 (`0x0001`) | key material is provisioned host-side; the KDF consumes a 192-byte structured input block (see below). Any other value on an encrypted payload is refused with `OCA_FAIL_ALGORITHM_NOT_ENABLED`, or `OCA_FAIL_ALGORITHM_RESERVED` for one the format reserves |
| `input_key_source` | pre-shared secret (b001) | the KEM-unwrapped DEK (b010) is refused with `OCA_FAIL_ALGORITHM_NOT_ENABLED`; every other pattern, including none and two sources at once, with `OCA_FAIL_ALGORITHM_RESERVED` |
| `encryption_shared_secret_select` | slots 1 to 8 | the host `decrypt_payload` callback resolves the slot, and reports one the part holds no secret for with `OCA_FAIL_NO_PROVISIONED_SECRET`; every other value is reserved and refused with `OCA_FAIL_ALGORITHM_RESERVED` before the callback is invoked |
| payload `image_count` | 1 .. `toc_max_images` (default **256**) | a consumer resource limit, not a format limit — see below |

**Payload TOC size limit.** The format sets no upper bound on `image_count`, so
the only structural constraint is that the TOC fit inside the payload — a bound
that grows with the input, while the TOC's pairwise overlap check is
O(`image_count`²). An 8 MiB payload admits 30393 entries and 4.6×10⁸ comparisons,
and that work is reachable *before* any signature check when secure boot is
disabled, since `manifest_hash` and `payload_hash` are unkeyed digests that
anyone able to write flash can recompute.

This build therefore caps `image_count` at `OCA_TOC_MAX_IMAGES` (256 by default,
far above any real boot payload) and reports
`OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES` — deliberately distinct from
`OCA_FAIL_PAYLOAD_TOC` so a field failure distinguishes "this consumer refuses a
manifest this large" from "this TOC is malformed". Tighten it for a smaller
budget with `toc_max_images` in the `[limits]` section of your build
configuration.

Note this is a documented *deviation*: a manifest above the cap may be entirely
spec-legal. The spec states the principle that a Consumer may refuse what its own
portfolio cannot support, and a resource ceiling is the same kind of declaration —
which is why it is recorded here rather than left implicit in a buffer size.

Cryptography itself is never performed inside the library — hashing, signature
verification, and payload decryption are all host-supplied callbacks (see
`oca_validator.h`). This table describes which manifest-declared algorithm
*values* the library is prepared to route to those callbacks.

**Payload-key derivation (interoperability contract).** When
`encryption_key_derivation_function` is `0x0001`, the AES key is derived with
NIST SP 800-108r1 counter mode (HMAC-SHA-256) over a fixed **192-byte input
block**, not over the manifest's KDF-input field alone. The block is
`header(32) ‖ label(32) ‖ context(64) ‖ entropy(64)`, where the header carries
fixed key-purpose/domain metadata (with the derived-key length in its `out_bits`
field), the label is the ASCII string `KM_CLASS_BL` (null-padded), the context
is the manifest's `encryption_kdf_input` field, and the entropy region is zero.
The PRF stream is `HMAC-SHA-256(key, be16(i) ‖ block ‖ be16(L))` truncated to
`L/8` bytes, with the 16-bit counter `i` starting at 1 and `L` the derived-key
length in bits (128 for AES-128-CBC, 256 for AES-256-CBC). A producer and
consumer that do not build these bytes identically cannot exchange an encrypted
payload. The pre-shared secret is the HMAC key; the derivation binds no device
state, so it is reproducible in every lifecycle state.

**Not supported (rejected or not yet verified).** These are documented so an
integrator knows the current boundary:

- **Digests other than SHA2-256 and SHA2-384** — the format's SHA2-512, SHA3
  and SHAKE256 digests are listed in `[hash]` but not implemented, so a manifest
  naming one is refused with `OCA_FAIL_ALGORITHM_NOT_ENABLED`.
- **Signature algorithms other than RSA-3072-PKCS#1v1.5, ECDSA-P256,
  ECDSA-P384 and ML-DSA-87** — the library has no rules for the format's other
  RSA, ECDSA, EdDSA, ML-DSA and SLH-DSA algorithms, so no build configuration
  can turn one on (the generator stops the build). Manifests naming them are
  refused with `OCA_FAIL_ALGORITHM_NOT_ENABLED`. "Implementing an algorithm"
  above lists every step of adding one.
- **Composite CBC-HMAC and AEAD (e.g. GCM-SIV) encryption modes, SM4, KDFs
  other than SP 800-108r1 with HMAC-SHA-256, and the KEM-unwrapped DEK**
  (`input_key_source` b010) — only plain AES-128-CBC and AES-256-CBC, derived
  from a pre-shared secret, can be enabled. The others are listed in the build
  configuration and refused there as not implemented.
- **Verifier key entry and co-signer entry verification** — the appended-entry
  trust chain is not walked.
- **Cohort enforcement for the verifier key and co-signers** — the device's
  signature posture is applied at boot to the ROOT key's signatures only. The
  verifier-key and co-signer nibbles of `signature_cohort_enforce` are
  committed to device state but not consulted, because those entries are not
  verified.

## Integrating into a target firmware project

See **[INTEGRATION.md](INTEGRATION.md)** — vendoring, the callback table an
implementor must provide, choosing an entry point, the staged flow for booting
from external storage, reaching the plaintext payload (including in-place
decryption), walking the TOC, and the secure-boot device-state contract.

## Producer/consumer lock-step (enforced automatically)

The Python packer (`src/oca/`) and this C validator have to agree
byte-for-byte on the manifest layout. We enforce that with tests, not
PR-review checklists — drift fails CI loudly before any manual review.

Two automated gates:

### 1. Drift gate

`tests/test_oca_c_validator_layout_sync.py` runs `scripts/sync_layout.py`
on every `pytest` invocation. The script compares every mapped offset,
length and mask in the layout headers — the shared `lib/oca_layout.h`
and the variant headers `lib/oca_layout_classic.h` and
`lib/oca_layout_pqc.h` — against its `tt_boot_manifest.oca.constants`
counterpart. Any mismatch fails the test with a unified diff and a `sed`
fixup suggestion.

### 2. Completeness gate

The same script also enumerates every `OFF_*` / `LEN_*` constant in
`tt_boot_manifest.oca.constants` and verifies each one is either
mapped to a C-side mirror in `MAPPING` or explicitly listed in the
`NOT_REQUIRED_PREFIXES` / `NOT_REQUIRED_EXACT` allowlist with a
one-line rationale. The result: you cannot add a new manifest field on
the Python side and silently leave the C validator behind.

### What this looks like when you add a field

1. Add the new `OFF_FOO` / `LEN_FOO` to `src/oca/constants.py`.
2. Run `pytest tests/test_oca_c_validator_layout_sync.py`. It fails:
   `OFF_FOO ... not mapped to the C side`.
3. Either:
   - Validator-relevant: add the mirror — `OCA_OFF_FOO` in
     `lib/oca_layout.h` for a field shared by every variant, or an
     `OCA_CLASSIC_` / `OCA_PQC_` name in that variant's header — and an
     entry to `MAPPING` in `sync_layout.py`.
     If the new field is constraint-bearing, write the per-field
     decoder under `lib/` (new `oca_check_foo()`, composed into
     `oca_validate_manifest()` for a manifest-level check or
     `oca_check_payload()` for a payload one — **not** into
     `oca_validate()`, which would leave the staged flow skipping it),
     add a fixture under `test/fixtures/configs/`, and add a
     corresponding integration test. Compose cheap checks before the
     signature: a manifest that cannot boot should cost as little as
     possible to reject. If the new check applies only under secure
     boot, take an `oca_validation_context_t *` and open with
     `oca_secure_boot_confirm()` rather than deriving the answer
     yourself: see `lib/secure_boot.h`. If the check records a context
     word that vouches for it, three things follow. Work that word out
     from the check's result with the helpers in `lib/oca_verdict.h`,
     never by storing `OCA_SECURE_TRUE`. Require the word in
     `oca_authentication_missing()` (`lib/secure_boot.c`), so that no
     stage passes without it. Add each of the check's refusals to
     `REFUSALS` in `tests/test_oca_c_validator_skipped_refusals.py`.
     Where the check decides its result on a branch of its own, and
     not from a callback's result, work that decision out a second
     time from its values with no branch, OR it into the same word,
     and add the branch to `DECISIONS` there.
     A payload check takes the stage's record, and ORs its result into
     the record's refusals before the result is tested: see
     `payload_record_t` in `lib/payload.c`.
   - Not validator-relevant: add the symbol to `NOT_REQUIRED_PREFIXES`
     in `sync_layout.py` with a one-line "why this is OK" comment.
4. `make -C validators/oca check` and `pytest -m "not aws"` both
   pass → land the change.

The pattern is: when you change the Python side without thinking about
the C side, the test tells you exactly what's missing and what to do
about it.
