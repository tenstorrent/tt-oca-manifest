<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc. -->
# Fault Hardening in the Validator Library

This document describes how the library under `lib/` resists fault injection.
It has two readers: an integrator deciding whether the library suits a device,
and a developer changing the library.

It covers, in this order:

1. the faults the library is built to resist;
2. how to decide whether a decision needs hardening, and how much;
3. the hardening patterns the library uses, and the shared code for each;
4. the decisions that are hardened today;
5. the layers kept beyond the minimum, and why;
6. what holds once the code is compiled, with 32-bit RISC-V as the one target
   examined so far;
7. what the integrator has to do;
8. how the hardening is tested;
9. how to add or change hardening.

`INTEGRATION.md` describes what each check does. This document describes what
happens when a check is disturbed.

Only `lib/` is covered. The host harness under `test/` never runs on a device,
and the packer runs on a build host.

## Terminology

| Term | Definition |
|---|---|
| Bundle | A manifest and the payload it describes |
| Check | One library function that accepts or refuses a manifest or a payload, such as `oca_check_signature()` |
| Stage | A sequence of checks. The manifest stage is `oca_validate_manifest()`. The payload stage is `oca_check_payload_at()` |
| Refusal | A result other than `OCA_OK`, or the `return` that gives it |
| Decision | A point where the library chooses between accepting and refusing |
| Context | The `oca_validation_context_t` that carries what one validation has established from stage to stage |
| Word | A 32-bit value |
| Fault | One disturbance of the processor, as "Fault Model" defines it |
| Hardened | Able to survive one fault: flipping a hardened decision takes two |

## Fault Model

An attacker can disturb a processor while it validates a bundle. The usual
means are a glitch on the supply or the clock, a laser pulse, or an
electromagnetic pulse. The library assumes an attacker who can do this at a
moment of their choosing.

A fault is one of these two events:

- **One instruction is not executed.** It can be any instruction: a branch, a
  call, a load, a store, or the loading of a constant.
- **One word is changed** in a register or in RAM. It becomes zero, becomes all
  ones, or has a few of its bits flipped.

The attacker also controls everything in storage. They can present any bundle
and replay any bundle that was ever signed. They cannot sign a bundle.

### Outcomes the Library Must Prevent

Take a bundle that the library refuses when no fault occurs. While secure boot
is in force, the library must not do any of these for that bundle:

1. Report it as valid, by returning `OCA_OK` and a verdict of
   `OCA_SECURE_TRUE`.
2. Write device state for it.
3. Call the decryption callback on its ciphertext.

### Required Hardening Strength

- **The minimum is that no single fault causes one of those outcomes.** Every
  decision listed in this document meets the minimum.
- **The target is that no two faults cause one**, wherever the further layer
  does not cost too much. The cost of a layer is its code size, the device
  reads it adds, the boot time it adds, and any change it forces on the API.

### Faults Outside the Model

- **A fault inside a callback.** Signature verification, hashing, the trust
  anchor, decryption and every device read are the integrator's code.
- **A fault that makes the program jump to an arbitrary address**, or that
  changes the code itself.
- **A device where secure boot is not in force.** Nothing is authenticated on
  such a device, so there is no forged bundle to keep out. Most of the
  hardening still runs there, because the code is shared.
- **Side channels**, apart from the timing of comparisons.
- **The caller's code after the library returns.** The library gives the
  caller a second value to test. It cannot make the caller test it.

## Criteria for Applying Hardening

Hardening costs code, device reads and review time, and every layer is one
more place for a mistake. Harden a decision only when the four questions below
call for it. Ask them in order.

### Question 1: Can a Fault Make the Decision Accept?

If a fault can only make the decision refuse, the worst outcome is a failed
boot. That decision needs no hardening.

### Question 2: What Is the Consequence of a Wrong Acceptance?

A wrong acceptance has one of four consequences. Each example below names
what the library wrongly accepts or wrongly does.

| Fault Consequence | Definition | Examples |
|---|---|---|
| **Authentication Bypass** | The library accepts code or data that nobody authenticated, or uses a secret on it | Acceptance of a manifest whose signature does not verify. Acceptance of a payload that does not match the digest in its manifest. Decryption of a payload whose manifest was not authenticated |
| **Device Policy Bypass** | The library accepts an authentic manifest on a device whose state forbids it | Acceptance of a manifest signed with a revoked ROOT key. Acceptance of a manifest that the device's security version has retired. Acceptance of a manifest built for another hardware identity or lifecycle state |
| **Unauthorized Device-State Write** | The library writes device state that cannot be unwritten, for a manifest that has not earned it | Commitment of key revocation fuses for a manifest that was not authenticated. Commitment of a new security version for such a manifest, which retires older images for good |
| **No Security Impact** | The library lets a malformed manifest past the check of its form, and the manifest gets no further | Acceptance, by the framing check alone, of a manifest with a damaged trailer. The trailer lies in the signed region, so the signature check refuses that manifest |

The first three consequences call for hardening. The last does not.

### Question 3: Does a Later Hardened Decision Catch the Same Wrong Acceptance?

If it does, leave this decision alone and record which decision covers it.
The manifest hash is the example. It guards against accidental damage, and the
signature covers the same bytes.

### Question 4: How Many Faults Does It Take to Flip the Decision?

List every instruction whose loss flips the decision, and every word whose
change flips it. Then count the faults an attacker needs.

- **One fault:** the decision is below the minimum. Add the pattern from the
  next section that addresses the fault you found.
- **Two faults:** the decision meets the minimum. Add a further layer only if
  it raises the count to three and its cost is acceptable. State the cost.
- **A layer that does not raise the count:** do not add it. Two layers that
  address the same fault count as one. Such a layer stays in the library only
  for a reason written down under "Hardening Layers Beyond the Minimum".

## Software Hardening Patterns

Each pattern addresses one kind of fault. A decision that needs hardening uses
one or more of these patterns, through the shared code named with each. Code
that does the same job in its own way is a defect, even when it is correct.

Each pattern below states the fault it addresses, the implementation rule, the
shared code, and its limitations.

### Hardened Boolean

A decision is stored in a word that a fault cannot easily turn into "yes".

- **Fault Addressed:** A change to one word that carries a decision.
- **Implementation Rule:** Store the decision in an `oca_secure_bool_t`. Its
  two values are bitwise complements, and zero is neither of them. Compare for
  equality against the value that selects the *less defensive* path, so that a
  damaged word never selects it. That is usually `== OCA_SECURE_TRUE`. Where
  "false" is the value that turns a check off, it is `== OCA_SECURE_FALSE`.
- **Shared Code:** `lib/oca_secure_bool.h` defines the type.
  `lib/oca_verdict.h` provides branch-free arithmetic on it:
  `oca_ones_if_true()`, `oca_ones_if_false()`, `oca_ones_unless_false()`,
  `oca_bits_differ()` and `oca_true_if_ones()`.
- **Limitations:** It protects the word only. It does not protect the branch
  that tests the word.

### Hardened Result Code

A success code is a bit pattern that a fault is unlikely to produce.

- **Fault Addressed:** A change to one word that carries a result, and a
  callback that returns without setting its result. Zero is the value a fault
  most often leaves in a register.
- **Implementation Rule:** Compare a result with `OCA_OK` or `OCA_HW_OK` by
  name. Never test a result for truth. Never return a literal `0` for success.
  Never use a result as bits: take its bits from `oca_refusal_bits()`.
- **Shared Code:** `OCA_OK` and `OCA_HW_OK` in `lib/oca_validator.h`, and
  `oca_refusal_bits()` in `lib/oca_verdict.h`. `OCA_OK` is sixteen bits away
  from zero, from all ones, from both values of `oca_secure_bool_t` and from
  both verdict patterns. `OCA_HW_OK` is 16 bits wide, and eight bits away from
  zero and from `0xFFFF`.
- **Limitations:** It does not protect the branch that tests the result. It
  does not cover a callback that decides wrongly and then returns `OCA_OK`.

### Fail-Closed Start Value

A word or a buffer starts out holding the value that refuses.

- **Fault Addressed:** A store that is skipped, and a callback that reports
  success without writing its output.
- **Implementation Rule:** Give each word and each buffer the refusing value
  before the code that may change it runs. Prefill each device buffer: every
  key revoked, every class disabled, every cohort demanded, every version flag
  set. Clear each context word on entry. Start a word that can turn a check
  off at "run the check".
- **Shared Code:** None. The rule applies at each site.

### Result Record

Every result is saved before it is tested, so a skipped `return` cannot lose
it.

- **Fault Addressed:** A refusal whose `return` is skipped. A check returns as
  soon as it refuses, and that return is a single branch.
- **Implementation Rule:** OR each result into a record *before* testing the
  result. At the end of a check or a stage that relies on its record, do two
  things. Work the vouching word out from the record. Take the function's own
  result from `oca_result_from_record()`, which refuses on a branch and then
  again by arithmetic. The arithmetic covers a skipped branch, and the branch
  covers an instruction lost from the arithmetic.
- **Shared Code:** `lib/oca_verdict.h`.
  - `oca_record_t` is the type of a record. It is `volatile` by definition.
  - `oca_refusal_bits()` is the only code that turns a result into bits for a
    record.
  - `oca_vouching_from_results()`, `oca_result_from_record()` and
    `oca_refusal_unless_zero()` read a record.
  - The three rules at the top of the file explain why each is written as it
    is.
- **Limitations:** The record holds only what a check answered. It does not
  detect a check that never ran, or a check that gave the wrong answer.

A check may still end with a plain `return OCA_OK` when a later check requires
its vouching word. The word is then what protects the decision, not the
return value.

### Vouching Word

A check that passes leaves evidence in the context that it ran and passed.

- **Fault Addressed:** A check that did not run. The call was skipped, or the
  check wrongly left through a "nothing to do" exit.
- **Implementation Rule:** Write a word in the context on the passing path
  only. Work the word out from the check's result. Never store a constant
  `OCA_SECURE_TRUE`. Require the word in later code.
- **Shared Code:** `oca_vouching_from_results()` and
  `oca_verdict_from_result()` in `lib/oca_verdict.h`. The vouching words are
  `secure_boot_posture_met`, `secure_boot_key_authorized_classic`,
  `secure_boot_key_authorized_pqc`, `secure_boot_authenticated`,
  `manifest_verified` and `payload_verified`.
- **Limitations:** The word is only as good as the result it is worked out
  from. A callback that decides wrongly and returns `OCA_OK` gives a word that
  vouches.

### Completeness Check

A stage requires every vouching word before it passes or acts.

- **Fault Addressed:** A stage, or a caller, that carries on after a refusal.
- **Implementation Rule:** Before a stage passes a manifest or acts on it,
  require every vouching word. Read the words twice, and make the outcome
  depend on both readings.
- **Shared Code:** `oca_authentication_missing()` in `lib/secure_boot.c`
  reports which words are missing. Three functions use it:
  `oca_check_authentication_complete()`, which ends the manifest stage and
  opens the payload stage; `oca_commit_security_state()`; and
  `oca_validation_verdict()`.

### Second Computation

A decision the library makes for itself is made twice, in two different ways.

- **Fault Addressed:** A fault at the branch where the library itself decides,
  for example whether two digests match or whether a bit is set. A result
  record does not help there, because it records the wrong answer the branch
  gave.
- **Implementation Rule:** Work the decision out a second time. Read its
  values again through `volatile` pointers, and use no branch. OR the second
  answer into the same record. Let the first computation choose the result
  code.
- **Shared Code:** `oca_mask_if_nonzero()` in `lib/oca_verdict.h`.
- **Limitations:** It cannot cover a callback's result. Only the callback
  computes that result, so the library has nothing to compute a second time.

### Confirmation at Use

A recorded decision is derived again wherever it is used.

- **Fault Addressed:** A recorded decision that turns checks off and is
  changed after it was recorded, or misread where it is used. There are three
  such decisions: secure boot is not in force, a signature class is not
  declared, and a signature is left unverified because the device has disabled
  its group.
- **Implementation Rule:** Record the decision once. At each use, derive it
  again from its sources and refuse unless the two agree.
- **Shared Code:** `oca_secure_boot_confirm()`,
  `oca_secure_boot_confirm_classes()` and `oca_secure_boot_confirm_skips()`,
  declared in `lib/secure_boot.h`.

### Re-Check Before an Irreversible Action

The record is tested once more, immediately before an action that cannot be
undone.

- **Fault Addressed:** A single skipped refusal between a failed check and an
  irreversible action.
- **Implementation Rule:** Test the record again immediately before the
  action.
- **Shared Code:** None. The library does this in two places: before it calls
  the decryption callback, and before the commit writes device state.

### Fixed-Time Comparison

A comparison takes the same time whatever it compares.

- **Fault Addressed:** A comparison whose duration reveals how many bytes
  matched, which tells an attacker when to inject a fault.
- **Implementation Rule:** Compare buffers only with the functions in
  `lib/oca_compare.h`. Each reads every byte.
- **Shared Code:** `lib/oca_compare.h`.
- **Limitations:** It does not protect against a skipped instruction. A
  comparison still produces a single answer, and a fault can change that
  answer.

### Verdict

The caller gets a second value to test, separate from the result.

- **Fault Addressed:** A fault at the caller's own test of a result, which is
  a single branch.
- **Implementation Rule:** Test `oca_validation_verdict()` as well as the
  result. The verdict is read from what the stages recorded in the context. It
  does not depend on any result.
- **Shared Code:** `oca_validation_verdict()` in `lib/secure_boot.c`.

## Hardened Decisions

Each decision in this table is hardened while secure boot is in force. No
single skipped instruction makes it accept, and the words that record it
survive a change to one word. Each pattern's limitations are stated with the
pattern above. A decision that is not in this table is not claimed to be
hardened.

Every check returns a Hardened Result Code, so a result that a fault changes
to zero is a refusal. The table does not repeat that pattern in each row.

| Decision | Fault Consequence | Protecting Patterns |
|---|---|---|
| Whether secure boot is in force | Authentication Bypass | Hardened Boolean. Fail-Closed Start Value: a missing or unclear device report means "in force". Confirmation at Use, in every check that depends on it |
| Which signature classes the manifest declares | Authentication Bypass | Hardened Boolean. Confirmation at Use |
| Whether a signature verifies | Authentication Bypass | Vouching Word, from the verifier's result. Completeness Check |
| Which digest a classical verifier is handed | Authentication Bypass | Fail-Closed Start Value: the record of the manifest digest is cleared, and its buffer filled with a non-zero byte, before the hash callback is asked and when the context is reset. The hand-over refuses four times, each on its own branch: the algorithm signs no digest, the recorded digest is of another hash, it was computed from another body, the digest is all zero. A digest is handed over once |
| Whether a key is authorized | Authentication Bypass | Vouching Word, from the trust anchor's result, which the signature check requires. Completeness Check |
| Whether a signature may be left unverified because the device has disabled its group | Authentication Bypass | Hardened Boolean. Confirmation at Use, from a second device read. Second Computation: the record, the second read and the device's group code must all agree |
| Whether the device's signature posture is met | Device Policy Bypass | Hardened Boolean. Result Record. Vouching Word, which the signature check requires. Second Computation |
| Whether the manifest is a rollback | Device Policy Bypass | Fail-Closed Start Value. Second Computation: the whole check runs again after the signature while `[hardening] recheck_security_version` is on, which is the default |
| Whether an encrypted payload may be decrypted | Authentication Bypass | A check in the manifest stage. Result Record in the payload stage. Completeness Check. Re-Check Before an Irreversible Action |
| Whether a payload digest matches | Authentication Bypass | Result Record. Second Computation: each digest is compared twice. Vouching Word |
| Whether the manifest declares a payload | Authentication Bypass | Second Computation: the fields are read again. Vouching Word |
| Whether the manifest stage passes a manifest that one of its checks refused | Authentication Bypass, Device Policy Bypass | Result Record, for every check the stage runs, from which the stage works out both its result and its vouching word. Completeness Check, for the four words that vouch for a manifest's authentication |
| Whether the payload stage passes | Authentication Bypass | Result Record, from which the stage works out both its result and its vouching word. Completeness Check on entry |
| Whether the caller acts on a bundle | Authentication Bypass, Device Policy Bypass | Verdict, when the caller tests both the result and the verdict. It requires the vouching word of each stage |
| Whether device state is committed: key revocation, the security version and the signature posture | Unauthorized Device-State Write | Confirmation at Use. Completeness Check, with two readings and a refusal after each |

The device's signature posture is the set of signature algorithms the device
has disabled and the signature classes it demands. `INTEGRATION.md` describes
it under "Secure-boot device state".

### Decisions Covered by a Later Hardened Decision

A later hardened decision covers each of these, as Question 3 allows.

| Decision | Covering Decision |
|---|---|
| Whether the signing description fits the build | Key authorization and the signature check each run the same check before they pass a field to a callback |
| Whether the manifest hash matches | The signature covers the same bytes, and is verified against the digest this check computed, not against the field it compared |
| Whether the manifest's framing is sound: its magic, format version, length and trailer | The signature covers all four fields. A manifest that fails one does not verify unless its producer signed it that way |
| Whether the manifest's group codes are well formed | The commit runs the same check again before it writes them |
| Whether the build enables the payload's algorithms, as the manifest stage checks them | The payload stage runs the same check again and records its result. The encrypted path resolves the cipher, the key source and the key derivation again before it calls the decryption callback |
| Which path a payload takes, cleartext or encrypted | Whether a payload digest matches. Both paths end at the same check of the hash chain, and only that check records a payload as verified. Each path works the chain out over the bytes it has: the stored bytes, or the decrypted ones. A payload sent down the wrong path does not match the hash chain in its manifest |
| Where the payload is: the manifest's `payload_offset`, and whether the payload overlaps the manifest | Whether a payload digest matches. `payload_offset` is outside the signed region. The digests are checked over the bytes the caller read, wherever it read them from |

## Hardening Layers Beyond the Minimum

Some decisions have more than one layer for the same fault. Each such layer is
listed here with the reason it stays. A repeated layer that has no reason here
does not belong in the library.

- **The class description check runs three times.**
  `oca_check_class_description()` runs in the signing description check, at
  key authorization and at signature verification. It stays because each
  caller checks a field immediately before passing that field to a callback.
  This is a rule about callbacks, not a way to count faults.
- **The test for a body without PQC fields is repeated.** The class confirm
  refuses such a body, and each place that reads a PQC offset tests for it
  again. It stays because it keeps every read inside the body, at the cost of
  one comparison.
- **A callback pointer is tested twice.** It is tested when a function is
  entered and again where the callback is called. It stays because an earlier
  callback can change the callback table.
- **The encryption rule is checked twice in the payload stage.** It is checked
  on entry and again just before the decryption callback. It stays because
  decryption cannot be undone.
- **The payload stage repeats the completeness check.** The manifest stage has
  just run it. It stays because the stages are separate calls, and the
  caller's test between them is a single branch.
- **The completeness check refuses on a branch and also by arithmetic.**
  `oca_check_authentication_complete()` refuses after each of its two
  readings, and then works its result out from both. It stays because one
  instruction lost from the arithmetic can turn a refusal into `OCA_OK`. Each
  branch returns before the arithmetic runs, so flipping this check takes
  three faults.
- **The posture check records results that its second computation finds
  again.** It stays because every hardened check keeps a result record, so
  this check is built like the others. The cost is five stores.
- **The secure-boot decision is confirmed many times.** Six checks confirm it,
  one of them twice, and then the completeness check confirms it. It stays
  because each check is public and must be safe when a caller composes the
  sequence by hand. The cost is that each confirm may read the device's two
  reporters again.
- **Every payload digest is compared twice.** The format already covers most
  bytes twice: the table of contents is under the payload hash and the hash
  chain, and each image is under the chain and its entry hash. It stays
  because one comparison function serves every digest. The digest that needs
  the second comparison is the hash of an encrypted payload, which is the only
  check before the decryption callback.

## Hardening on Compiled Targets

C defines what a program computes. It does not define which instructions
compute it. A pattern therefore holds in one of two ways.

- **By construction.** The C standard requires every access to a `volatile`
  object to happen, in order. A word read again through a `volatile` pointer
  is read again by any conforming compiler, and a result stored to a
  `volatile` object is stored. The result record, the second computation and
  the two readings of the completeness check depend on this.
- **As compiled.** The compiler chooses whether a comparison becomes a branch
  or arithmetic, which register a store takes its value from, and what it
  inlines. A property that depends on one of these choices must be read from
  the listing again whenever the compiler, its version or its flags change.

### 32-bit RISC-V

The properties below were read from listings. The listings were built with
GCC 15.2.0 for `rv32imac` and `ilp32`, at `-Os` with `-fshort-enums`, with each
file compiled on its own. The posture check and the payload stage were also
read at `-O2`, and as Clang 22.1 compiles them at `-Os`. No fault was injected
into a running binary.

| Property | Function Examined | Basis |
|---|---|---|
| A vouching word is stored as the result, read again and XOR-ed with the pattern. No instruction loads the finished pattern for that store | `oca_check_root_key_authorized()` | By construction |
| The completeness check calls its reading function twice. Each reading has its own store, load and branch. After both branches the result is the OR of both readings, turned into a result code by arithmetic | `oca_check_authentication_complete()` | By construction |
| The record is loaded again and tested immediately before the indirect call of the decryption callback | `oca_check_payload_at()` | By construction |
| A digest is compared by two calls. The second answer goes into the record with no branch between the call and the store | `oca_check_payload_at()` | By construction |
| The payload stage reads its record twice at its end, and refuses after each read | `oca_check_payload_at()` | By construction for the two reads. As compiled, the second refusal is a branch and not arithmetic, because the caller tests the result at once |
| The second computation of the posture has one branch, on the manifest variant, and loads every value again | `oca_check_signature_posture()` | As compiled. It selects a bit with a multiply, so a core without the M extension gets different code |
| The manifest stage loads its record, ORs in the bits of each check's result and stores it, before the branch that tests that result. At its end it loads the record again for its vouching word, again for a branch to the refusal, and again for the arithmetic that gives its result | `oca_validate_manifest()` | By construction |
| The manifest stage builds `OCA_OK` once, in a register that calls preserve, and compares each check's result with it. A result of zero, or of any value but the pattern, takes the branch to the refusal | `oca_validate_manifest()` | By construction for the comparison. As compiled for the register: if one of the two instructions that build the pattern is skipped, every later comparison refuses |
| The verdict word of a signature is the verifier's stored result XOR-ed with one constant, which is neither the verdict pattern nor `OCA_OK`. A result of zero gives a word that is not the verified pattern | `oca_check_signature()` | By construction |
| Where a confirm finds secure boot not in force, it stores the register it has just compared and not a constant. One skipped branch there therefore stores "in force" | `oca_secure_boot_confirm()` | As compiled. The source assigns a constant, and a compiler is free to store one |

Four properties of the instruction set matter to the fault model:

- **A compare and its branch are one instruction.** RISC-V has no condition
  flags, so "one skipped branch" in the model is the whole decision.
- **A 32-bit pattern takes two instructions to build**, `lui` and `addi`. If
  either is skipped, the register holds neither pattern, and a test for
  equality with the pattern that permits then refuses.
- **Register `a0` carries both the first argument and the result.** A skipped
  call therefore leaves the first argument where the result is expected. No
  argument of a check is the `OCA_OK` pattern, so the caller reads it as a
  refusal.
- **A compressed instruction is two bytes.** The model counts instructions. A
  fault that removes four bytes of compressed code removes two instructions,
  which the model counts as two faults. Pairs of adjacent instructions have
  not been examined.

The measured cost in this build:

| Item | Code Size |
|---|---|
| The whole library | about 17.1 KB |
| Success codes that are patterns | 1,563 bytes |
| Vouching words worked out from results | 212 bytes |
| The completeness check | 306 bytes |
| The payload stage's record, the verdict and the re-check before decryption | 497 bytes |
| The manifest stage's record | 502 bytes |
| The second computation of the posture and of the digests | 362 bytes |

Those six items total about 3.4 KB, or 20% of the library. The success
codes cost the most because every test of a result compares against a 32-bit
pattern, where a test against zero is a single short instruction. The hardened
booleans and the confirms have no separate figure, because the library has
never been built without them. A manifest stage works out whether secure boot
is in force nine times: once to record it, and eight times to confirm it. Each
time may read the device's reporters. `INTEGRATION.md` gives the counts under
"Secure-boot device state".

### Other Targets

No listing has been read for another instruction set, another compiler or a
link-time-optimized build. Do the following before relying on the hardening
on such a target:

1. Compile each library file on its own. Link-time optimization can merge
   repeated reads and second computations that are not `volatile`.
2. Read the listing of each function in the table above. Confirm each
   property marked "as compiled", or note that it does not hold.
3. Find the store of each vouching word. Confirm that the stored value comes
   from a load and an XOR, and not from a constant.
4. For each row of the table of hardened decisions, find the two instructions
   that both have to be lost.

## Integrator Responsibilities

The library hardens only its own code. The integrator has to do the following
for that hardening to be worth anything:

- **Test both the result and the verdict.** Give `oca_validate()` a context,
  so that there is a verdict to test. See `INTEGRATION.md`, "Test the verdict
  as well as the result".
- **Commit device state after the payload stage and the verdict**, not before.
- **Harden the callbacks.** The verifier, the trust anchor, the digest and the
  device readers make decisions on the library's behalf. The library cannot
  detect a fault inside a callback, or a fault that changes what a callback
  returns.
- **Treat the hash callback as part of authentication.** The digest it
  computes for the manifest hash is the one a classical signature is verified
  against. A callback that returns the result of an earlier operation, because
  a fault skipped the start of this one, hands the verifier the digest of the
  earlier manifest. Clear the engine's result after reading it, and tie its
  "done" to the operation in hand.
- **Do not change the body between the manifest hash check and the signature
  check.** The digest is handed over only for the body pointer the hash check
  was given. The pointer names where the bytes were, not what they were.
- **Return the exact patterns.** Return `OCA_OK` and `OCA_HW_OK` by name, and
  `OCA_SECURE_TRUE` or `OCA_SECURE_FALSE` from the two callbacks that answer
  in `oca_secure_bool_t`. A literal `0` is a failure.
- **Keep each device reader's answer stable** for the whole of a validation.
- **Run the payload stage for every manifest.** Pass a length of zero when the
  manifest declares no payload.

## Hardening Verification

- **Unit tests.** The tests in `test/unit_test.c` check each outcome: a
  refused check leaves a vouching word that is not `OCA_SECURE_TRUE`, a stage
  does not pass, and the decryption callback is not called.
- **The fault-model test.** `tests/test_oca_c_validator_skipped_refusals.py`
  edits a copy of the library and builds the unit tests against the copy.
  - For each refusal it lists, it removes the `return`.
  - For each decision it lists, it forces the branch to be taken whatever the
    values are.
  - The unit test that checks the outcome must still pass.
  - It then builds a second copy with the protection removed as well. The
    same unit test must fail on that copy. This catches a unit test that has
    stopped testing the outcome.
  - It gives each success code a second value. Every unit test must still
    pass, which catches code that assumes a value for either code.
- **Listings.** The listings are read by hand, as "Hardening on Compiled
  Targets" describes.

These tests have two limits:

- **The fault-model test edits the source.** It shows nothing about what a
  compiler makes of the source. Only the listing shows that.
- **No instruction has been skipped in a running binary.**

## Procedure for Adding or Changing Hardening

1. **Name the decision and the fault.** State which lost instruction, or
   which changed word, makes the library accept.
2. **Answer the four questions** under "Criteria for Applying Hardening".
   Stop if the consequence is "No Security Impact", or if a later decision
   covers this one. If the decision already takes two faults, state the cost
   of any further layer.
3. **Choose the pattern** that addresses the fault, from "Software Hardening
   Patterns", and use its shared code. If no pattern fits, change the list of
   patterns first, in a separate change that gives the reason.
4. **Write the tests first.** Add a unit test that checks the outcome. Add an
   entry to the fault-model test: in `REFUSALS` for a refusal whose return
   may be skipped, or in `DECISIONS` for a branch the library decides on.
   Both tests must fail before the library changes.
5. **Make the change**, and run the whole test bench.
6. **Read the listing** for the reference build named above. State in the
   change which properties hold by construction and which hold only as
   compiled. Take particular care with `volatile`: no test fails when one is
   removed from hardened code, so the listing is the only check.
7. **Update this file in the same change.** Update the table of hardened
   decisions, the layers beyond the minimum, the table of compiled
   properties, and the cost.

Removing a layer is a change to security-critical code like any other. It
needs the same tests as adding one, and it needs the number of faults the
decision takes before and after.

Do not record a decision that is below the minimum in this file. Report it as
`SECURITY.md` describes.
