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
 *      record, an oca_record_t, before its refusal, and work the vouching out
 *      from the record at the end. A record is `volatile`.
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
 * @brief A record of results: the word that each result is OR-ed into.
 *
 * It holds zero while nothing has refused. The type is `volatile`, so every
 * record is: each OR into one is a store, and each use of one is a read.
 * Rules 1 and 2 above depend on that, and a record declared with this type
 * cannot be declared without it.
 */
typedef volatile uint32_t oca_record_t;

/**
 * @brief The bits one result adds to a record: zero for OCA_OK, and for no
 *        other result.
 *
 * Every place that ORs a result into a record, or works a word out from one
 * result, takes the result's bits from here. No other code depends on which
 * value OCA_OK has.
 *
 * @param[in] result  What a check returned.
 * @return Zero for OCA_OK. Not zero for any other result.
 */
static inline uint32_t oca_refusal_bits(oca_result_t result)
{
    return (uint32_t)result ^ (uint32_t)OCA_OK;
}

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
 * @brief The verdict word for the checks in a record.
 *
 * Any bit in the record leaves a bit in the word, so the word says "verified"
 * only for a record in which no check refused.
 *
 * @param[in] refusals  The bits of a record, read again after the last
 *                      refusal.
 * @return OCA_VERDICT_VERIFIED for a record that holds zero. Any other record
 *         gives a word that is not OCA_VERDICT_VERIFIED.
 */
static inline uint32_t oca_verdict_from_record(uint32_t refusals)
{
    return OCA_VERDICT_VERIFIED ^ refusals;
}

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
    return oca_verdict_from_record(oca_refusal_bits(result));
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
 * @brief A vouching word, from the record of the checks it vouches for.
 *
 * A record holds zero only when every result OR-ed into it was OCA_OK. Any
 * other result leaves its bits in the word.
 *
 * @param[in] results  The bits of a record: those of one result, from
 *                     oca_refusal_bits(), or of several OR-ed together.
 * @return OCA_SECURE_TRUE when @p results is zero, so every check passed.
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
 * @brief All ones for OCA_SECURE_TRUE, and zero for OCA_SECURE_FALSE.
 *
 * The two patterns are complements, so one XOR turns a secure bool into a
 * mask for arithmetic that has no branch. A word that holds neither pattern
 * gives a mask that is neither all ones nor zero, which oca_bits_differ()
 * finds.
 *
 * @param[in] word  A secure bool.
 * @return 0xFFFFFFFF for OCA_SECURE_TRUE and 0 for OCA_SECURE_FALSE. Any
 *         other word gives a mask with some bits set and some clear.
 */
static inline uint32_t oca_ones_if_true(oca_secure_bool_t word)
{
    return word ^ OCA_SECURE_FALSE;
}

/**
 * @brief All ones for OCA_SECURE_FALSE, and zero for OCA_SECURE_TRUE.
 *
 * The counterpart of oca_ones_if_true(), on the same terms.
 *
 * @param[in] word  A secure bool.
 * @return 0xFFFFFFFF for OCA_SECURE_FALSE and 0 for OCA_SECURE_TRUE. Any
 *         other word gives a mask with some bits set and some clear.
 */
static inline uint32_t oca_ones_if_false(oca_secure_bool_t word)
{
    return word ^ OCA_SECURE_TRUE;
}

/**
 * @brief All ones for every word but an exact OCA_SECURE_FALSE.
 *
 * For a requirement that only an intact "false" lifts. A damaged word keeps
 * the requirement, where oca_ones_if_true() would keep part of it.
 *
 * @param[in] word  A secure bool.
 * @return 0 for OCA_SECURE_FALSE, and 0xFFFFFFFF for any other word.
 */
static inline uint32_t oca_ones_unless_false(oca_secure_bool_t word)
{
    return oca_mask_if_nonzero(word ^ OCA_SECURE_FALSE);
}

/**
 * @brief Not zero for a word whose bits are not all alike.
 *
 * Rotating a word by one bit leaves it unchanged only when it is zero or all
 * ones. A mask that oca_ones_if_true() made from a damaged secure bool is
 * neither, so this gives a caller a term that is zero only for an intact
 * pattern.
 *
 * @param[in] word  A mask that should be all ones or zero.
 * @return 0 when @p word is 0 or 0xFFFFFFFF, and not zero otherwise.
 */
static inline uint32_t oca_bits_differ(uint32_t word)
{
    return word ^ ((word << 1) | (word >> 31));
}

/**
 * @brief A secure bool from a mask: true for all ones, false for zero.
 *
 * The way back from the arithmetic the masks above allow.
 *
 * @param[in] mask  All ones or zero.
 * @return OCA_SECURE_TRUE for 0xFFFFFFFF and OCA_SECURE_FALSE for 0. Any
 *         other mask gives a word that holds neither pattern.
 */
static inline oca_secure_bool_t oca_true_if_ones(uint32_t mask)
{
    return (oca_secure_bool_t)(OCA_SECURE_FALSE ^ mask);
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
    return (oca_result_t)((uint32_t)OCA_OK
        ^ (oca_refusal_bits(refusal) & oca_mask_if_nonzero(word)));
}

/**
 * @brief The result of a check or a stage that ends on its record.
 *
 * It refuses twice, each time on its own read of the record. The first
 * refusal is a branch, and returns before the second is worked out. The
 * second is arithmetic on the record, read again. A fault that skips the
 * branch leaves the worked-out result, and an instruction lost from the
 * arithmetic matters only past the branch. A compiler may turn the arithmetic
 * into a second branch where the caller tests the result at once. The two
 * reads and the two refusals remain.
 *
 * @param[in] record   The record of the results. It is read once for each
 *                     refusal.
 * @param[in] refusal  The result to give when the record does not hold zero.
 * @return OCA_OK when @p record holds zero, and @p refusal otherwise.
 */
static inline oca_result_t oca_result_from_record(const oca_record_t *record,
                                                  oca_result_t refusal)
{
    if (*record != 0u) {
        return refusal;
    }
    return oca_refusal_unless_zero(*record, refusal);
}

#endif /* OCA_VERDICT_H */
