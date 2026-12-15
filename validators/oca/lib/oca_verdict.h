// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
/**
 * @file
 * @brief Words that record what a check found, worked out from its result,
 *        and a result worked out from such words.
 *
 * A check that refuses returns at once, and the word that vouches for the
 * check is written further down. A fault that skips the one branch of the
 * refusal lets the code run on to that write. The word is therefore not a
 * stored OCA_SECURE_TRUE: it is worked out from the result the check gave, and
 * holds its vouching pattern for OCA_OK and for no other result.
 *
 * The check that requires those words has the same weakness in its own
 * refusals. Its OCA_OK is therefore not a constant either:
 * oca_refusal_unless_zero() works the result out from the words.
 *
 * Three rules for a caller that works a word out from a result:
 *
 *   1. Give these functions a result that is read again after the refusal,
 *      from a `volatile` object. A compiler knows the result is OCA_OK on the
 *      path past the refusal, and otherwise works the word out at build time
 *      and stores the constant after all.
 *   2. Where several checks share one vouching word, OR each result into a
 *      `volatile` word before its refusal, and work the vouching out from that
 *      word at the end.
 *   3. A result the library decides for itself is decided on a branch: two
 *      digests match or not, a bit is set or not. A fault at that branch gives
 *      OCA_OK for a check that refuses, and a word worked out from the result
 *      is then wrong with it. Work such a decision out a second time, from its
 *      values and with no branch, and OR that into the same word.
 *
 * A result with no second working is not covered when it is itself corrupted
 * into OCA_OK. A callback's result is one: the callback's own code decides it.
 */

#ifndef OCA_VERDICT_H
#define OCA_VERDICT_H

#include <stdint.h>

#include "oca_validator.h"

/**
 * @brief The verdict word of a signature class whose signature verified.
 *
 * The signature check holds one verdict word for each class. The verdict words
 * have their own two patterns: complements of each other, and sixteen bits
 * away from each secure-bool pattern, from zero and from all ones. A compiler
 * may store the register it has just compared in place of a constant equal to
 * it. A verdict pattern equals no value the code compares, so each one stored
 * is the constant.
 */
#define OCA_VERDICT_VERIFIED  ((uint32_t)0xC33C3CC3u)
/**
 * @brief The verdict word of a signature class with no signature due.
 *
 * The manifest does not declare the class, or the device skips it. Either way
 * the class's signature is not verified, and the final verdict requires that
 * none was due.
 */
#define OCA_VERDICT_NOT_DUE   ((uint32_t)0x3CC3C33Cu)

/**
 * @brief The verdict word for one signature, from the verifier's result.
 *
 * A result that is not OCA_OK leaves its bits in the word, whether or not the
 * refusal that tested it returned.
 *
 * @param[in] result  What verifying the signature returned, read again after
 *                    the refusal.
 * @return OCA_VERDICT_VERIFIED for OCA_OK. Any other result gives a word that
 *         is not OCA_VERDICT_VERIFIED.
 */
static inline uint32_t oca_verdict_from_result(oca_result_t result)
{
    return OCA_VERDICT_VERIFIED ^ (uint32_t)result;
}

/**
 * @brief The verdict word a signature class must hold, from whether its
 *        signature is due.
 *
 * Worked out without a branch. Each verdict pattern is the same XOR away from
 * its secure-bool pattern, so one XOR turns a due word into the verdict it
 * calls for. The caller folds the difference between that and the class's own
 * verdict word into its final result.
 *
 * @param[in] due  OCA_SECURE_TRUE when the class's signature is due,
 *                 OCA_SECURE_FALSE when it is not.
 * @return OCA_VERDICT_VERIFIED when @p due is OCA_SECURE_TRUE, and
 *         OCA_VERDICT_NOT_DUE when it is OCA_SECURE_FALSE. A @p due that holds
 *         neither pattern gives a word that is neither verdict pattern.
 */
static inline uint32_t oca_verdict_expected(oca_secure_bool_t due)
{
    return due ^ (OCA_SECURE_TRUE ^ OCA_VERDICT_VERIFIED);
}

/**
 * @brief A vouching word, from the results of the checks it vouches for.
 *
 * OCA_OK is zero, so results OR-ed together are OCA_OK only when each of them
 * is. Any other result leaves its bits in the word.
 *
 * @param[in] results  One check's result, or the results of several OR-ed
 *                     together.
 * @return OCA_SECURE_TRUE when @p results is OCA_OK, so every check passed.
 *         Otherwise a word that is not OCA_SECURE_TRUE.
 */
static inline oca_secure_bool_t oca_vouching_from_results(uint32_t results)
{
    return (oca_secure_bool_t)(OCA_SECURE_TRUE ^ results);
}

/**
 * @brief All ones for a word that is not zero, and zero for zero.
 *
 * Worked out without a branch: a word or its negation has its top bit set,
 * unless the word is zero. A caller masks with it in place of a comparison
 * and a branch. One instruction lost from it can still change the answer, so
 * a caller that must not rest on one instruction works its result out twice.
 *
 * @param[in] word  Any word.
 * @return 0xFFFFFFFF when @p word is not zero, and 0 when it is.
 */
static inline uint32_t oca_mask_if_nonzero(uint32_t word)
{
    return (uint32_t)0u - ((word | ((uint32_t)0u - word)) >> 31);
}

/**
 * @brief A check's result, from a word that is zero only when the check
 *        passes.
 *
 * Worked out without a branch. A check that ends with this does not pass
 * just by reaching its end: it returns the refusal unless the word is zero.
 * When earlier refusals have tested the same word, give it the word read
 * again from a `volatile` object, as rule 1 above says of a result.
 *
 * @param[in] word     Zero when the check passes. Any other value fails it.
 * @param[in] refusal  The result to give when it fails.
 * @return OCA_OK when @p word is zero, and @p refusal otherwise.
 */
static inline oca_result_t oca_refusal_unless_zero(uint32_t word,
                                                   oca_result_t refusal)
{
    return (oca_result_t)((uint32_t)refusal & oca_mask_if_nonzero(word));
}

#endif /* OCA_VERDICT_H */
