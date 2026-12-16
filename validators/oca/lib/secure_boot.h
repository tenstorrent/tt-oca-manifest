// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
/**
 * @file
 * @brief Internal helper for confirming a recorded secure-boot determination.
 *
 * The public determination and precedence functions are declared in
 * oca_validator.h. Only the confirm lives here, because only the library's own
 * checks use it.
 */

#ifndef OCA_SECURE_BOOT_H
#define OCA_SECURE_BOOT_H

#include <stdint.h>

#include "oca_layout.h"
#include "oca_validator.h"

/**
 * @brief Re-derive the secure-boot determination and require it to match @p ctx.
 *
 * The single prologue every check that gates on secure boot runs before acting.
 * It answers two questions at once: is this context entitled to gate anything,
 * and does the device still say what it said when the determination was made.
 *
 * Re-deriving is the point. Reading the record alone would let one faulted
 * determination disarm every gated check at once; deriving independently at each
 * check, as this library once did, let one faulted read at a single check skip
 * that check alone with nothing to notice. Doing both means a fault has to be
 * consistent across the determination and every confirm to go undetected.
 *
 * The whole precedence is re-walked, not just the device reporters: a glitched
 * manifest byte or a glitched branch inside the precedence produces a wrong
 * answer exactly as readily as a glitched fuse read.
 *
 * @param[in]  body         Whole variant body.
 * @param[in]  cb           Callback table. May be NULL; both reporters are
 *                          optional and the precedence has a fail-safe default.
 * @param[in]  ctx          The determination to confirm against.
 * @param[out] out_engaged  Whether the caller's check applies. Set to
 *                          OCA_SECURE_TRUE before anything else, so a fault that
 *                          skips the logic below leaves the caller running its
 *                          check rather than waving the manifest through. Only
 *                          an intact recorded OCA_SECURE_FALSE clears it.
 *
 *                          Hardened rather than a plain `bool` because it is the
 *                          value that survives this call and decides whether a
 *                          signature gets verified. In a `bool` that decision is
 *                          one byte, and zero — the value a cleared byte holds —
 *                          is the answer that skips the check. Here zero is
 *                          neither TRUE nor FALSE, and the callers test for the
 *                          exact pattern that selects their own less defensive
 *                          path, so a corrupted word engages instead of skipping.
 * @retval OCA_OK                             @p out_engaged is meaningful.
 * @retval OCA_FAIL_INVALID_ARG               @p body or @p out_engaged was NULL.
 * @retval OCA_FAIL_SECURE_BOOT_UNDETERMINED  @p ctx was NULL or holds no
 *                                            determination.
 * @retval OCA_FAIL_SECURE_BOOT_STATE_CHANGED The live determination disagrees
 *                                            with the recorded one — the
 *                                            secure-boot verdict, or the
 *                                            manifest variant pair, which must
 *                                            still describe this body and
 *                                            still be exact complements.
 * @return Otherwise the magic or variant failure from resolving @p body.
 */
oca_result_t oca_secure_boot_confirm(const uint8_t *body,
                                     const oca_callbacks_t *cb,
                                     const oca_validation_context_t *ctx,
                                     oca_secure_bool_t *out_engaged);

#if !OCA_CFG_SECURE_BOOT_DISABLED
/**
 * @brief Confirm the context's signature-class record against the manifest.
 *
 * Three checks, in order: the record matches the classic and PQC class bits of
 * the manifest's secure_boot_control byte; at least one class is enforced; and
 * the PQC class is enforced only on a PQC manifest.
 *
 * ROOT-key authorization, revocation, and signature verification each act once
 * per enforced class, reading which classes from the context, so the record is
 * confirmed at time of use exactly as the secure-boot determination is: one
 * glitched context word must not downgrade a hybrid manifest to single-class
 * verification. The device-state commit runs it too, because a record that the
 * signed class bits contradict means the body is not the one that validated.
 *
 * Call it only after oca_secure_boot_confirm() has reported secure boot engaged.
 * It does not itself check that @p ctx holds a determination, nor re-check the
 * variant record it reads for the PQC test; the confirm has done both.
 *
 * @param[in] body  Whole variant body.
 * @param[in] ctx   The determination being acted on.
 * @retval OCA_OK                             The record matches the manifest's
 *                                            class bits, enforces at least one
 *                                            class, and enforces the PQC class
 *                                            only on a PQC manifest.
 * @retval OCA_FAIL_INVALID_ARG               @p body was NULL.
 * @retval OCA_FAIL_SECURE_BOOT_STATE_CHANGED @p ctx was NULL, or its recorded
 *                                            enforcement disagrees with the
 *                                            manifest's class bits.
 * @retval OCA_FAIL_SIGNATURE_CLASS_CONTROL   No class is enforced, or the PQC
 *                                            class is enforced on a body with
 *                                            no PQC fields. The determination
 *                                            never settles either state, so a
 *                                            context holding one was composed
 *                                            by hand around its rejection.
 */
oca_result_t oca_secure_boot_confirm_classes(const uint8_t *body,
                                             const oca_validation_context_t *ctx);

/**
 * @brief Confirm the context's record of skipped signatures against the device.
 *
 * The posture check records a class as skipped when the manifest enforces it
 * and the device has disabled its whole group. A skipped signature is not
 * verified, so the record is confirmed before it is acted on, as the
 * determination and the class enforcement are: the device's signature class
 * revocation is read again, and the record must be what the posture check
 * would write from that read. One corrupted context word, or one faulted
 * read, then cannot turn a hybrid manifest into a single-signature one.
 *
 * A context that records no class as skipped is confirmed without the read.
 * Every declared class is then verified, which no device answer could make
 * less safe.
 *
 * The two outputs are derived from the second read, not copied from the
 * record, so the caller holds two copies of each decision, each from its own
 * read of the device. oca_check_signature() leaves a signature unverified only
 * when both copies say so, and holds them to each other and to the register
 * this hands back with oca_skip_evidence_mismatch().
 *
 * Call it only after oca_secure_boot_confirm_classes() has confirmed the
 * enforcement words it reads. Defined in signature_posture.c, beside the
 * posture check that writes the record.
 *
 * @param[in]  cb                Callback table; cb->get_signature_class_revoke
 *                               is required when a class is recorded as
 *                               skipped.
 * @param[in]  ctx               The record being acted on.
 * @param[out] out_skip_classic  OCA_SECURE_TRUE when the device confirms the
 *                               classical class is skipped. OCA_SECURE_FALSE
 *                               otherwise, and on every refusal.
 * @param[out] out_skip_pqc      The same, for the PQC class.
 * @param[out] out_revoke        The device's signature class revocation as
 *                               read here. All ones, which holds no intact
 *                               group code, when the device is not read.
 * @retval OCA_OK                             Nothing is recorded as skipped, or
 *                                            the device confirms the record.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE      A class is recorded as skipped and
 *                                            the class revocation reader is
 *                                            missing, or failed.
 * @retval OCA_FAIL_SECURE_BOOT_STATE_CHANGED @p ctx was NULL, or the record is
 *                                            not what the device's state gives
 *                                            now: the device no longer reports
 *                                            the group disabled, reports
 *                                            another one disabled, or a record
 *                                            holds neither pattern.
 */
oca_result_t oca_secure_boot_confirm_skips(
    const oca_callbacks_t *cb,
    const oca_validation_context_t *ctx,
    oca_secure_bool_t *out_skip_classic,
    oca_secure_bool_t *out_skip_pqc,
    uint8_t out_revoke[OCA_LEN_SIGNATURE_CLASS_REVOKE]);

/**
 * @brief Hold together the evidence that one class's signature may go
 *        unverified.
 *
 * Three things say a class is skipped. The context's record, which the posture
 * check wrote from its read of the device. The word
 * oca_secure_boot_confirm_skips() derived from a second read. And the group
 * code byte of that second read, compared here and not by the comparison the
 * two words came from. A signature goes unverified only when all three agree,
 * so no one of them is enough, corrupted or faulted.
 *
 * Worked out without a branch and returned as a word for the caller to fold
 * into its verdict, so no single comparison decides it.
 *
 * @param[in] declared     Whether the manifest declares the class.
 * @param[in] recorded     The context's skip record for the class.
 * @param[in] confirmed    The confirm's word for the class.
 * @param[in] device_code  The byte of the device's signature class revocation
 *                         where the class's group code sits, from the
 *                         confirm's read.
 * @param[in] group_code   The intact group code of the class's group.
 * @return Zero when the evidence agrees: both words are OCA_SECURE_FALSE, or
 *         both are OCA_SECURE_TRUE, the class is declared and the device's
 *         byte is the intact code. Not zero otherwise, a word that holds
 *         neither pattern included.
 */
uint32_t oca_skip_evidence_mismatch(oca_secure_bool_t declared,
                                    oca_secure_bool_t recorded,
                                    oca_secure_bool_t confirmed,
                                    uint8_t device_code,
                                    uint8_t group_code);

/**
 * @brief The words a context lacks, of those that vouch for a manifest.
 *
 * Four words vouch for a manifest under secure boot. The signature check
 * writes `secure_boot_authenticated`, the posture check writes
 * `secure_boot_posture_met`, and key authorization writes one word for each
 * class the manifest declares. The key of a skipped signature is still
 * authorized, so its word is required too. A class needs no key word only
 * when its enforcement word holds an exact OCA_SECURE_FALSE. Any other value
 * of the enforcement word requires the key word.
 *
 * Worked out without a branch and returned as a word, so no one comparison
 * decides whether a manifest counts as authenticated. Each call reads the
 * context again.
 *
 * It takes the enforcement words as it finds them. A caller that refuses on
 * the answer first confirms those words with
 * oca_secure_boot_confirm_classes(), then calls this twice and refuses on
 * either answer. oca_check_authentication_complete() and
 * oca_commit_security_state() do so.
 *
 * oca_validation_verdict() calls it once and confirms nothing. It reports
 * what the stages recorded, and it also requires the payload stage's word.
 * That stage runs oca_check_authentication_complete(), and its word is worked
 * out from that check's result among others.
 *
 * @param[in] ctx  The context a validation filled in.
 * @return Zero when every required word holds OCA_SECURE_TRUE. Not zero
 *         otherwise, and for a NULL @p ctx.
 */
uint32_t oca_authentication_missing(const oca_validation_context_t *ctx);
#endif /* !OCA_CFG_SECURE_BOOT_DISABLED */

#if OCA_CFG_SECURE_BOOT_DISABLED
/**
 * @brief The whole of a secure-boot check in a build that declares
 *        `[secure_boot] disabled`.
 *
 * Such a build compiles out signature verification, ROOT-key authorization and
 * revocation, the signing-description and posture checks, anti-rollback and
 * the device-state commit. Each of their public entry points runs this
 * instead: the determination is confirmed as the full check confirms it, and
 * a check with nothing to do while secure boot is not in force still has
 * nothing to do. While secure boot is in force the build cannot do the check,
 * so the manifest is refused.
 *
 * @param[in] body  Whole variant body.
 * @param[in] cb    Callback table, for the device reporters the confirm reads.
 * @param[in] ctx   The determination being acted on.
 * @retval OCA_OK                          Secure boot is not in force.
 * @retval OCA_FAIL_ALGORITHM_NOT_ENABLED  Secure boot is in force, which this
 *                                         build cannot verify.
 * @return Otherwise oca_secure_boot_confirm()'s refusal of the determination.
 */
oca_result_t oca_secure_boot_not_built(const uint8_t *body,
                                       const oca_callbacks_t *cb,
                                       const oca_validation_context_t *ctx);
#endif /* OCA_CFG_SECURE_BOOT_DISABLED */

#endif /* OCA_SECURE_BOOT_H */
