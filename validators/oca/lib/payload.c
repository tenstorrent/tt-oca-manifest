// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
/**
 * @file
 * @brief Payload validation stage.
 *
 * Runs for every manifest that declares a payload, encrypted or not.
 *
 * Encrypted payloads enforce authenticate-then-decrypt: verify payload_hash
 * over the stored ciphertext BEFORE any decryption, derive + decrypt through
 * the host callback, then validate the recovered plaintext. Cleartext payloads
 * verify payload_hash over the TOC region and validate the payload in place.
 * The library holds no cipher or KDF code — decryption is the caller's
 * decrypt_payload callback.
 *
 * Both paths converge on check_plaintext_payload() which performs:
 *     - TOC structural validation
 *     - a pass over all images that recomputes and checks each TOC
 *       entry's stored `hash` against the image bytes it describes, hashing
 *       every image exactly once and iteratively computing the chain of
 *       payload hashes
 *     - final confirmation of the payload_hash_chain integrity once
 *       all images have been hashed and verified
 *
 * The stage does not pass by reaching its last line. It records each result
 * it tests, and works its own result and the context's `payload_verified`
 * word out from that record: see payload_record_t.
 */

#include "oca_validator.h"

#include "algorithms.h"
#include "oca_compare.h"
#include "oca_layout.h"
#include "oca_variant.h"
#include "oca_verdict.h"
#include "parser.h"
#include "secure_boot.h"

/**
 * @brief What the payload stage records as it runs.
 *
 * The stage works its result, and the word it writes in the context, out
 * from this record at its end. Neither comes from reaching the last line.
 *
 * Both members are volatile. On the path where every test passed, the
 * compiler knows each tested result is OCA_OK, and would otherwise use that
 * in place of what the checks stored here.
 */
typedef struct payload_record {
    /** Every result the stage tested, OR-ed in before its test. OCA_OK is
     *  zero, so this is zero only while each of them was OCA_OK. */
    oca_record_t refusals;
    /** Zero until the stage settles it. OCA_VERDICT_NOT_DUE once the stage
     *  finds that no payload is declared. After the last payload check has
     *  run, OCA_VERDICT_VERIFIED when `refusals` was zero at that point. */
    volatile uint32_t verdict;
} payload_record_t;

/**
 * @brief Record where the validated plaintext is, if the caller asked.
 *
 * Each payload path calls it once, immediately after its last plaintext check
 * returned OCA_OK, to note the location for the stage. The stage calls it
 * once more, to hand that location to the caller, and only when the result it
 * returns is OCA_OK. A caller is therefore never handed a location the
 * library had not finished checking. For a manifest that declares no payload
 * the stage hands over an empty region: NULL and zero.
 *
 * @param[out] out  Destination, or NULL when the caller declined the report.
 *                  NULL is a supported configuration and changes no verdict.
 * @param[in]  pt   First byte of the validated plaintext payload region, or
 *                  NULL when the manifest declares no payload.
 * @param[in]  len  Bytes readable at @p pt.
 */
static void report_plaintext(oca_payload_plaintext_t *out,
                             const uint8_t *pt, size_t len)
{
    if (out == 0) {
        return;
    }
    out->bytes = pt;
    out->len   = len;
}

/**
 * @brief Read image_count and bound the TOC span it implies.
 *
 * Enforces image_count > 0 and that TOC_Header_Size + image_count *
 * TOC_Entry_Size neither overflows nor exceeds @p pt_len. The bound is written
 * as a division precisely so the multiplication can never overflow while
 * checking it.
 *
 * Every read of image_count in this file goes through here. That is the point:
 * an unauthenticated TOC header must never yield an unchecked span, and a
 * single choke point is the only way to be sure none was missed.
 *
 * @param[in]  pt               Plaintext payload region.
 * @param[in]  pt_len           Length of @p pt.
 * @param[out] out_image_count  Receives the validated entry count.
 * @param[out] out_toc_bytes    Receives the TOC span in bytes.
 * @retval OCA_OK                             Count and span are safe to use.
 * @retval OCA_FAIL_PAYLOAD_TOC               Header does not fit, count is
 *                                            zero, or the span overflows or
 *                                            exceeds the payload.
 * @retval OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES   Count exceeds OCA_TOC_MAX_IMAGES.
 */
static oca_result_t read_toc_span(const uint8_t *pt, size_t pt_len,
                                  uint64_t *out_image_count, size_t *out_toc_bytes)
{
    if (pt_len < OCA_TOC_HEADER_SIZE) {
        return OCA_FAIL_PAYLOAD_TOC;
    }
    uint64_t image_count = oca_le_u64(pt + OCA_TOC_OFF_IMAGE_COUNT);
    if (image_count == 0u
        || image_count > (pt_len - OCA_TOC_HEADER_SIZE) / OCA_TOC_ENTRY_SIZE) {
        return OCA_FAIL_PAYLOAD_TOC;
    }
    /* Cap the count before anything iterates over it. The structural bound above
     * only requires the TOC to fit the payload, which grows with the input, while
     * validate_toc_structure()'s overlap check is O(image_count^2) — so an 8 MiB
     * payload buys 4.6e8 pair comparisons, reachable pre-authentication when
     * secure boot is off. Enforced here because this is the one chokepoint every
     * TOC reader shares: check_cleartext_payload, oca_toc_info, and
     * oca_toc_image_at all arrive through it. */
    if (image_count > OCA_TOC_MAX_IMAGES) {
        return OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES;
    }
    *out_image_count = image_count;
    *out_toc_bytes = OCA_TOC_HEADER_SIZE + (size_t)image_count * OCA_TOC_ENTRY_SIZE;
    return OCA_OK;
}

/**
 * @brief Structurally validate the plaintext TOC before anything trusts it.
 *
 * Enforces the payload structural-validation requirements the library can check
 * on the payload it holds:
 *   - image_count > 0, and TOC_Header_Size + image_count * TOC_Entry_Size
 *     neither overflows nor exceeds the plaintext payload length;
 *   - toc_version_major is not above OCA_LIB_TOC_MAJOR;
 *   - every entry's offset is a multiple of 8 and lies past the TOC;
 *   - every entry's length is non-zero;
 *   - every entry's [offset, offset+length) is in-bounds and does not overflow;
 *   - no two entries' image ranges overlap.
 *
 * Overlap is checked pairwise against every earlier entry so the result does
 * not depend on entry order — the format does not permit assuming entries are
 * sorted by offset. The library is freestanding with no heap, so this is an
 * O(image_count^2) scan over the in-buffer entries rather than a sort, which is
 * fine for the small image counts a boot payload carries and is why
 * read_toc_span() caps the count before anything iterates.
 *
 * @param[in]  pt               Plaintext payload region.
 * @param[in]  pt_len           Length of @p pt.
 * @param[out] out_image_count  Receives the validated entry count.
 * @param[out] out_toc_bytes    Receives the TOC span in bytes.
 * @retval OCA_OK                             TOC is structurally sound.
 * @retval OCA_FAIL_PAYLOAD_TOC               Any structural violation above.
 *                                            Distinct from
 *                                            OCA_FAIL_PAYLOAD_HASH_CHAIN, which
 *                                            is a cryptographic mismatch over a
 *                                            structurally-valid TOC.
 * @retval OCA_FAIL_PAYLOAD_TOO_MANY_IMAGES   Count exceeds OCA_TOC_MAX_IMAGES.
 * @return Otherwise the result of bounding the TOC span.
 */
static oca_result_t validate_toc_structure(
    const uint8_t *pt, size_t pt_len,
    uint64_t *out_image_count, size_t *out_toc_bytes)
{
    uint64_t image_count = 0u;
    size_t toc_bytes = 0u;
    oca_result_t sr = read_toc_span(pt, pt_len, &image_count, &toc_bytes);
    if (sr != OCA_OK) {
        return sr;
    }
    if (oca_le_u16(pt + OCA_TOC_OFF_VERSION_MAJOR) > OCA_LIB_TOC_MAJOR) {
        return OCA_FAIL_PAYLOAD_TOC;
    }

    for (uint64_t i = 0u; i < image_count; ++i) {
        const uint8_t *entry_i = pt + OCA_TOC_HEADER_SIZE + (size_t)i * OCA_TOC_ENTRY_SIZE;
        uint64_t off_i = oca_le_u64(entry_i + OCA_TOC_ENTRY_OFF_OFFSET);
        uint64_t len_i = oca_le_u64(entry_i + OCA_TOC_ENTRY_OFF_LENGTH);

        if ((off_i % 8u) != 0u) {                       /* offset multiple of 8 */
            return OCA_FAIL_PAYLOAD_TOC;
        }
        /* The payload is the TOC followed by its images, so no image may
         * alias TOC bytes. */
        if (off_i < toc_bytes) {
            return OCA_FAIL_PAYLOAD_TOC;
        }
        /* Nothing else rejects an empty entry: it is in bounds and overlaps
         * nothing, yet authenticates nothing and can never be launched. */
        if (len_i == 0u) {
            return OCA_FAIL_PAYLOAD_TOC;
        }
        if (off_i > pt_len || len_i > pt_len - off_i) { /* in-bounds, no overflow */
            return OCA_FAIL_PAYLOAD_TOC;
        }
        /* Disjoint from every earlier entry. Both sums are <= pt_len (each entry
         * passed the bound above), so neither addition overflows. */
        for (uint64_t j = 0u; j < i; ++j) {
            const uint8_t *entry_j = pt + OCA_TOC_HEADER_SIZE + (size_t)j * OCA_TOC_ENTRY_SIZE;
            uint64_t off_j = oca_le_u64(entry_j + OCA_TOC_ENTRY_OFF_OFFSET);
            uint64_t len_j = oca_le_u64(entry_j + OCA_TOC_ENTRY_OFF_LENGTH);
            if (off_i < off_j + len_j && off_j < off_i + len_i) {
                return OCA_FAIL_PAYLOAD_TOC;
            }
        }
    }

    *out_image_count = image_count;
    *out_toc_bytes = toc_bytes;
    return OCA_OK;
}

/**
 * @brief Compare a recomputed digest against a stored hash field.
 *
 * Runs in time independent of the contents, via the primitives in
 * oca_compare.h. Only the leading digest bytes are compared. A TOC entry's
 * hash field is compared this way alone, its remainder not interpreted; the
 * manifest's payload fields go through compare_padded_digest(), which holds
 * the remainder to zero.
 *
 * @param[in] field        The stored hash field, OCA_LEN_HASH_FIELD bytes.
 * @param[in] digest       The recomputed digest.
 * @param[in] digest_size  Its length, the leading part of @p field compared,
 *                         from oca_hash_digest_size(). A size of zero, or one
 *                         wider than the digest buffers, compares as a
 *                         mismatch rather than as nothing.
 * @param[in] on_mismatch  Result code to return when they differ, so one
 *                         comparison serves the manifest, payload, chain, and
 *                         per-entry checks while each still reports its own
 *                         failure.
 * @param[in,out] record   The stage's record. The result is OR-ed into its
 *                         refusals here, so a mismatch is recorded whatever
 *                         the caller does with the result. So is the
 *                         difference a second comparison finds, so the
 *                         record does not rest on the branch that decides
 *                         the result.
 * @retval OCA_OK  Digest matches.
 * @return @p on_mismatch when it does not.
 */
static oca_result_t compare_digest(const uint8_t *field, const uint8_t *digest,
                                   size_t digest_size, oca_result_t on_mismatch,
                                   payload_record_t *record)
{
    oca_result_t compared = on_mismatch;
    if (digest_size != 0u && digest_size <= OCA_HASH_MAX_DIGEST_SIZE
        && oca_ct_diff(field, digest, digest_size) == 0) {
        compared = OCA_OK;
    }
    record->refusals |= oca_refusal_bits(compared);

    /* `compared` is decided on the one branch above. The digests are compared
     * a second time here, and the record takes that difference as it is, with
     * no branch. A size that cannot be compared counts as a difference. */
    uint32_t differs = 1u;
    if (digest_size != 0u && digest_size <= OCA_HASH_MAX_DIGEST_SIZE) {
        differs = (uint32_t)oca_ct_diff(field, digest, digest_size);
    }
    record->refusals |= differs;
    return compared;
}

/**
 * @brief Compare a digest against a manifest field that is zero past it.
 *
 * payload_hash and payload_hash_chain hold their digest at the start of the
 * field and zeros after it (spec: payload_hash, "The unused bits in this field
 * are 0x0"; payload_hash_chain, "all remaining bytes populated as 0x00"), as
 * manifest_hash does. Holding the rest of the field to zero means a digest
 * size read short fails here, on the digest bytes it left out, rather than
 * comparing only part of the digest.
 *
 * @param[in] field        The stored hash field, OCA_LEN_HASH_FIELD bytes.
 * @param[in] digest       The recomputed digest.
 * @param[in] digest_size  Its length, from oca_hash_digest_size().
 * @param[in] on_mismatch  Result code to return when they differ.
 * @param[in,out] record   The stage's record. The comparison is recorded in
 *                         its refusals. Whether the rest of the field is
 *                         zero is recorded there too, before the result is
 *                         worked out from it.
 * @retval OCA_OK  The digest matches and the rest of the field is zero.
 * @return @p on_mismatch otherwise.
 */
static oca_result_t compare_padded_digest(const uint8_t *field, const uint8_t *digest,
                                          size_t digest_size, oca_result_t on_mismatch,
                                          payload_record_t *record)
{
    oca_result_t r = compare_digest(field, digest, digest_size, on_mismatch, record);
    if (r != OCA_OK) {
        return r;
    }
    const uint32_t nonzero = (uint32_t)oca_ct_any_nonzero(
        field + digest_size, OCA_LEN_HASH_FIELD - digest_size);
    record->refusals |= nonzero;
    return oca_refusal_unless_zero(nonzero, on_mismatch);
}

/**
 * @brief Digest a message with the payload's hash algorithm.
 *
 * Every payload digest — payload_hash, the chain and each entry hash — uses
 * payload_hash_type, so one helper keeps the type and the digest size from
 * ever disagreeing between them.
 *
 * @param[in]  cb      Callback table. cb->hash is checked before every
 *                     digest, not only by the callers: the table can change
 *                     between digests, and an unwired callback then fails
 *                     closed instead of being called through NULL.
 * @param[in]  hash    The payload's resolved hash algorithm.
 * @param[in]  size    Its digest size, from oca_hash_digest_size(): read once
 *                     by the caller, so the size written is the size the
 *                     caller compares.
 * @param[in]  msg     Bytes to digest.
 * @param[in]  len     Length of @p msg.
 * @param[out] digest  Receives @p size bytes. Marked unwritten first, so a
 *                     callback that reports success without writing leaves
 *                     that mark to be compared, and not the digest computed
 *                     into the buffer before.
 * @retval OCA_OK                         Digest written.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE  The callback is unwired or could not
 *                                        compute the digest, or @p size does
 *                                        not fit @p digest.
 * @return One of the two codes above; any failure the callback reports is
 *         collapsed to OCA_FAIL_CALLBACK_UNAVAILABLE.
 */
static oca_result_t payload_digest(const oca_callbacks_t *cb,
                                   const oca_hash_algorithm_t *hash, size_t size,
                                   const uint8_t *msg, size_t len,
                                   uint8_t digest[OCA_HASH_MAX_DIGEST_SIZE])
{
    oca_digest_mark_unwritten(digest, OCA_HASH_MAX_DIGEST_SIZE);
    if (size == 0u || size > OCA_HASH_MAX_DIGEST_SIZE) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    if (cb == 0 || cb->hash == 0) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    return cb->hash(hash->type, msg, len, digest, size) == OCA_OK
        ? OCA_OK : OCA_FAIL_CALLBACK_UNAVAILABLE;
}

/**
 * @brief Recompute payload_hash_chain and verify every TOC entry's stored
 *        hash, hashing each image exactly once.
 *
 * Mirrors the producer exactly:
 *
 *     chain = H(TOC header + all entries)
 *     for each TOC entry (stored order): chain = H(chain || H(image bytes))
 *
 * Entries are chained in the order they are STORED, not in offset order. The
 * format permits unsorted entries and the producer chains in emission order, so
 * sorting here would compute a different chain for a legal manifest.
 *
 * The H(image bytes) the chain folds in is byte-identical to the digest each
 * entry's stored hash must match — the per-image check a Consumer owes before
 * loading, executing, or handing off an image — so one digest serves both
 * checks. The checks themselves are not redundant with each other: the chain
 * proves the payload is the one the manifest signed but hashes the stored
 * hash field as ordinary TOC data, so an entry whose hash simply does not
 * describe its image passes the chain and fails the per-entry comparison.
 *
 * Verdict order is load-bearing. Entry comparisons run inside the loop, but
 * the first failure is withheld until the chain verdict is in: a chain
 * mismatch is reported over any entry-hash mismatch, so an entry-hash
 * failure is only ever reported against payload bytes already tied to the
 * signed manifest.
 *
 * The digest occupies the leading bytes of the 64-byte entry hash field, as
 * many as payload_hash_type's digest size; the remainder is padding the
 * library does not interpret. The TOC is structurally validated before this
 * runs, so the offset and length reads are already known to be in bounds.
 *
 * @param[in] pt           Plaintext payload region.
 * @param[in] image_count  Validated entry count.
 * @param[in] toc_bytes    Validated TOC span in bytes.
 * @param[in] body         Manifest body holding the expected chain value.
 * @param[in] cb           Callback table. cb->hash is checked here as well
 *                         as at the public entry point, so a path that skipped
 *                         that check fails closed instead of calling through
 *                         NULL — on a part with code mapped at address zero, a
 *                         jump into it.
 * @param[in,out] record   The stage's record. Each digest comparison is
 *                         recorded in it. This is the last payload check, so
 *                         it settles the record's verdict before it returns.
 * @retval OCA_OK                          Chain and every entry hash match.
 * @retval OCA_FAIL_PAYLOAD_HASH_CHAIN     Chain mismatch.
 * @retval OCA_FAIL_PAYLOAD_ENTRY_HASH     The chain matches, but an entry's
 *                                         hash does not describe its image
 *                                         bytes.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   cb->hash failed or is unavailable.
 * @retval OCA_FAIL_ALGORITHM_NOT_ENABLED  payload_hash_type names a digest this
 *                                         build does not enable.
 * @retval OCA_FAIL_ALGORITHM_RESERVED     payload_hash_type is reserved.
 * @return Otherwise the digest-comparison result for the chain or the first
 *         failing entry.
 */
static oca_result_t check_payload_hash_chain_and_entries(
    const uint8_t *pt, uint64_t image_count, size_t toc_bytes,
    const uint8_t *body, const oca_callbacks_t *cb, payload_record_t *record)
{
    if (cb == 0 || cb->hash == 0) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    oca_result_t status;
    const oca_hash_algorithm_t *hash =
        oca_hash_algorithm(body[OCA_OFF_PAYLOAD_HASH_TYPE], &status);
    if (hash == 0) {
        return status;
    }
    const size_t size = oca_hash_digest_size(hash);
    if (size == 0u) {
        return OCA_FAIL_PAYLOAD_HASH_CHAIN;
    }
    uint8_t chain[OCA_HASH_MAX_DIGEST_SIZE];
    if (payload_digest(cb, hash, size, pt, toc_bytes, chain) != OCA_OK) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    oca_result_t entry_verdict = OCA_OK;
    for (uint64_t i = 0u; i < image_count; ++i) {
        const uint8_t *entry = pt + OCA_TOC_HEADER_SIZE + (size_t)i * OCA_TOC_ENTRY_SIZE;
        uint64_t off = oca_le_u64(entry + OCA_TOC_ENTRY_OFF_OFFSET);
        uint64_t len = oca_le_u64(entry + OCA_TOC_ENTRY_OFF_LENGTH);
        uint8_t img_hash[OCA_HASH_MAX_DIGEST_SIZE];
        if (payload_digest(cb, hash, size, pt + off, (size_t)len, img_hash)
            != OCA_OK) {
            return OCA_FAIL_CALLBACK_UNAVAILABLE;
        }
        if (entry_verdict == OCA_OK) {
            entry_verdict = compare_digest(entry + OCA_TOC_ENTRY_OFF_HASH,
                                           img_hash, size,
                                           OCA_FAIL_PAYLOAD_ENTRY_HASH, record);
        }
        uint8_t buf[2 * OCA_HASH_MAX_DIGEST_SIZE];
        for (size_t k = 0u; k < size; ++k) {
            buf[k] = chain[k];
            buf[size + k] = img_hash[k];
        }
        if (payload_digest(cb, hash, size, buf, 2u * size, chain) != OCA_OK) {
            return OCA_FAIL_CALLBACK_UNAVAILABLE;
        }
    }

    oca_result_t r = compare_padded_digest(body + OCA_OFF_PAYLOAD_HASH_CHAIN, chain, size,
                                           OCA_FAIL_PAYLOAD_HASH_CHAIN, record);

    /* The last payload check has run. The verdict is settled here, from every
     * result recorded up to now, and nowhere else. A stage that never reaches
     * this line leaves the verdict at zero, which is neither verdict
     * pattern. */
    record->verdict = oca_verdict_from_record(record->refusals);
    return r != OCA_OK ? r : entry_verdict;
}

/**
 * @brief The plaintext checks the cleartext and encrypted paths both run.
 *
 * Structural validation, then the chain and the per-entry image hashes in a
 * single pass over the payload.
 *
 * The order is load-bearing. Structural validation runs FIRST so every
 * subsequent offset read is in bounds, and the hash pass reports an
 * entry-hash failure only once the chain has tied the payload bytes to the
 * signed manifest.
 *
 * @param[in] pt          Plaintext payload region.
 * @param[in] pt_len      Length of @p pt.
 * @param[in] cipher_len  Ciphertext length the plaintext was decrypted from,
 *                        bounding the TOC's payload_length; 0 for cleartext,
 *                        whose caller checks that field itself.
 * @param[in] block_size  The cipher's block size, which bounds its padding;
 *                        unread for cleartext.
 * @param[in] body        Manifest body holding the expected digests.
 * @param[in] cb          Callback table; cb->hash is required.
 * @param[in,out] record  The stage's record, which the checks composed here
 *                        write.
 * @retval OCA_OK                Every plaintext check passed.
 * @retval OCA_FAIL_PAYLOAD_TOC  @p cipher_len does not exceed the TOC's
 *                               payload_length by 1..@p block_size.
 * @return Otherwise the first failing check's result — the structural,
 *         chain, and per-entry codes documented on the two functions it
 *         composes.
 */
static oca_result_t check_plaintext_payload(
    const uint8_t *pt, size_t pt_len, uint64_t cipher_len, size_t block_size,
    const uint8_t *body, const oca_callbacks_t *cb, payload_record_t *record)
{
    uint64_t image_count = 0u;
    size_t toc_bytes = 0u;
    oca_result_t r = validate_toc_structure(pt, pt_len, &image_count, &toc_bytes);
    record->refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) {
        return r;
    }
    /* The TOC records the plaintext length; PKCS#7 adds 1..block_size bytes,
     * so the ciphertext must exceed it by at most one block. */
    if (cipher_len != 0u) {
        uint64_t toc_payload_len = oca_le_u64(pt + OCA_TOC_OFF_PAYLOAD_LENGTH);
        if (toc_payload_len >= cipher_len
            || cipher_len - toc_payload_len > block_size) {
            return OCA_FAIL_PAYLOAD_TOC;
        }
    }
    return check_payload_hash_chain_and_entries(pt, image_count, toc_bytes,
                                                body, cb, record);
}

/**
 * @brief Validate a cleartext payload, where the stored bytes are the plaintext.
 *
 * payload_hash covers the TOC region only, and payload_hashed_length records
 * that region's length — the format requires it to equal TOC_Header_Size +
 * image_count * TOC_Entry_Size, which is confirmed once the TOC has been
 * structurally validated.
 *
 * @param[in] payload      Stored payload region, which is already plaintext.
 * @param[in] payload_len  Length of @p payload.
 * @param[in] body         Manifest body holding the expected digests.
 * @param[in] cb           Callback table. cb->hash is checked here as well
 *                         as at the public entry point, so a path that skipped
 *                         that check fails closed instead of calling through
 *                         NULL.
 * @param[out] found       Receives the plaintext location and length, only
 *                         when every plaintext check passed.
 * @param[in,out] record   The stage's record, which the checks composed here
 *                         write.
 * @retval OCA_OK                          Payload validated.
 * @retval OCA_FAIL_PAYLOAD_TOC            payload_hashed_length is zero,
 *                                         exceeds the payload, or does not
 *                                         describe exactly the TOC region.
 * @retval OCA_FAIL_PAYLOAD_HASH           payload_hash mismatch over the TOC region.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   cb->hash failed or is unavailable.
 * @retval OCA_FAIL_ALGORITHM_NOT_ENABLED  payload_hash_type names a digest this
 *                                         build does not enable.
 * @retval OCA_FAIL_ALGORITHM_RESERVED     payload_hash_type is reserved.
 * @return Otherwise the result of the shared plaintext checks.
 */
static oca_result_t check_cleartext_payload(const uint8_t *payload, size_t payload_len,
                                            const uint8_t *body, const oca_callbacks_t *cb,
                                            oca_payload_plaintext_t *found,
                                            payload_record_t *record)
{
    if (cb == 0 || cb->hash == 0) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    uint64_t hashed_len = oca_le_u64(body + OCA_OFF_PAYLOAD_HASHED_LENGTH);
    if (hashed_len == 0u || hashed_len > payload_len) {
        return OCA_FAIL_PAYLOAD_TOC;
    }

    oca_result_t r;
    const oca_hash_algorithm_t *hash =
        oca_hash_algorithm(body[OCA_OFF_PAYLOAD_HASH_TYPE], &r);
    if (hash == 0) {
        return r;
    }
    const size_t size = oca_hash_digest_size(hash);
    if (size == 0u) {
        return OCA_FAIL_PAYLOAD_HASH;
    }
    uint8_t digest[OCA_HASH_MAX_DIGEST_SIZE];
    if (payload_digest(cb, hash, size, payload, (size_t)hashed_len, digest)
        != OCA_OK) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    r = compare_padded_digest(body + OCA_OFF_PAYLOAD_HASH, digest, size,
                              OCA_FAIL_PAYLOAD_HASH, record);
    if (r != OCA_OK) {
        return r;
    }

    /* payload_hashed_length must describe exactly the TOC region. The full
     * structural pass inside check_plaintext_payload re-derives the span and
     * additionally validates every entry. */
    uint64_t image_count = 0u;
    size_t toc_bytes = 0u;
    r = read_toc_span(payload, payload_len, &image_count, &toc_bytes);
    record->refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) {
        return r;
    }
    if (hashed_len != toc_bytes) {
        return OCA_FAIL_PAYLOAD_TOC;
    }

    /* The TOC's own payload_length must agree with the manifest's. */
    if (oca_le_u64(payload + OCA_TOC_OFF_PAYLOAD_LENGTH) != (uint64_t)payload_len) {
        return OCA_FAIL_PAYLOAD_TOC;
    }

    oca_result_t final = check_plaintext_payload(payload, payload_len, 0u, 0u, body, cb,
                                                 record);
    if (final == OCA_OK) {
        report_plaintext(found, payload, payload_len);
    }
    return final;
}

/**
 * @brief Resolve where the payload's input key comes from.
 *
 * The source must be one this build enables. For the pre-shared source,
 * encryption_shared_secret_select must also name a slot the format defines.
 * Other sources do not read that field.
 *
 * Each field is read once, and the two outputs are the values that passed the
 * checks. A caller that builds a decryption input fills it from them and does
 * not read the manifest again, where a fault or another bus master may have
 * changed a field since its check. Both outputs are set to zero first, a value
 * the format reserves for each, and are filled only on OCA_OK. A caller that
 * goes on after a refusal then hands its callback nothing the callback has a
 * case for.
 *
 * @param[in]  body               Manifest body.
 * @param[out] out_source         Receives the checked input_key_source.
 * @param[out] out_secret_select  Receives the checked slot of a pre-shared
 *                                source, and zero for a source that selects
 *                                no slot.
 * @retval OCA_OK                          The source is enabled, and any slot
 *                                         it selects is defined.
 * @retval OCA_FAIL_ALGORITHM_NOT_ENABLED  The format defines the source; this
 *                                         build does not enable it.
 * @retval OCA_FAIL_ALGORITHM_RESERVED     The source or the slot holds a value
 *                                         the format reserves.
 * @return One of the codes above.
 */
static oca_result_t input_key_status(const uint8_t *body,
                                     oca_key_source_t *out_source,
                                     uint16_t *out_secret_select)
{
    *out_source        = 0u;
    *out_secret_select = 0u;

    const uint16_t control = oca_le_u16(body + OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL);
    const oca_key_source_t source = (oca_key_source_t)(
        (control & OCA_ENCRYPTION_INPUT_KEY_SOURCE_MASK)
        >> OCA_ENCRYPTION_INPUT_KEY_SOURCE_SHIFT);
    oca_result_t status = oca_key_source_status(source);
    if (status != OCA_OK) {
        return status;
    }
    uint16_t secret_select = 0u;
    if (source == OCA_KEY_SOURCE_PRESHARED) {
        secret_select = oca_le_u16(body + OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT);
        status = oca_secret_select_status(secret_select);
        if (status != OCA_OK) {
            return status;
        }
    }
    *out_source        = source;
    *out_secret_select = secret_select;
    return OCA_OK;
}

#if !OCA_CFG_SECURE_BOOT_DISABLED
/**
 * @brief Validate an encrypted payload: authenticate, decrypt, then validate.
 *
 * Enforces authenticate-then-decrypt. payload_hash is verified over the STORED
 * CIPHERTEXT before cb->decrypt_payload is ever called, so the decryption
 * routine is never handed unauthenticated bytes. payload_hashed_length is the
 * full ciphertext length here, unlike the cleartext path where it covers only
 * the TOC region.
 *
 * That order does not rest on the one branch of the hash's refusal. The
 * stage's record is tested again immediately before the callback is called.
 *
 * The recovered plaintext then runs the same checks a cleartext payload does.
 *
 * @param[in] ciphertext  Stored ciphertext region.
 * @param[in] available   Bytes readable at @p ciphertext.
 * @param[in] body        Manifest body holding the digests, IV, and KDF input.
 * @param[in] cb          Callback table. cb->hash and cb->decrypt_payload are
 *                        both checked here, so a path that skipped the public
 *                        entry point's check fails closed instead of calling
 *                        through NULL.
 * @param[out] found       Receives the RECOVERED plaintext location and
 *                         length — the address the callback chose, which is
 *                         not recomputable afterwards, so this is the only
 *                         place it can be captured. Written only when every
 *                         plaintext check passed.
 * @param[in,out] record   The stage's record, which the checks composed here
 *                         write. It must hold no refusal when the callback
 *                         is about to be called.
 * @retval OCA_OK                          Payload decrypted and validated.
 * @retval OCA_FAIL_PAYLOAD_NOT_VERIFIED   @p record holds a refusal where the
 *                                         decryption callback is about to be
 *                                         called. Nothing is decrypted.
 * @retval OCA_FAIL_TRUNCATED              Declared ciphertext exceeds @p available.
 * @retval OCA_FAIL_PAYLOAD_TOC            payload_hashed_length is unusable.
 * @retval OCA_FAIL_PAYLOAD_HASH           Ciphertext hash mismatch, detected
 *                                         BEFORE any decryption.
 * @retval OCA_FAIL_ALGORITHM_NOT_ENABLED  payload_hash_type, the cipher, the
 *                                         input key source or the KDF names an
 *                                         algorithm this build does not
 *                                         enable.
 * @retval OCA_FAIL_ALGORITHM_RESERVED     One of them, or the pre-shared
 *                                         secret slot, holds a reserved value.
 * @retval OCA_FAIL_DECRYPT                Derivation, cipher, or padding failure.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   A required callback is unavailable.
 * @return Otherwise the result of the shared plaintext checks.
 */
static oca_result_t check_encrypted_payload(const uint8_t *ciphertext, size_t available,
                                            const uint8_t *body, const oca_callbacks_t *cb,
                                            oca_payload_plaintext_t *found,
                                            payload_record_t *record)
{
    if (cb == 0 || cb->hash == 0) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    uint64_t cipher_len = oca_le_u64(body + OCA_OFF_PAYLOAD_HASHED_LENGTH);
    if (cipher_len == 0u || cipher_len > available) {
        return OCA_FAIL_TRUNCATED;
    }

    /* For an encrypted payload the two manifest lengths describe the same
     * stored ciphertext, so they must agree exactly — payload_length includes
     * the encryption overhead. Without this, payload_length is never read at all
     * on the encrypted path, and a manifest could describe a payload footprint
     * unrelated to the bytes actually authenticated and decrypted. The floor
     * keeps a declared payload too small to hold even a single-image TOC from
     * reaching the cipher. */
    if (cipher_len != oca_le_u64(body + OCA_OFF_PAYLOAD_LENGTH)
        || cipher_len < (uint64_t)(OCA_TOC_HEADER_SIZE + OCA_TOC_ENTRY_SIZE)) {
        return OCA_FAIL_PAYLOAD_TOC;
    }

    /* 1. Verify payload_hash over the ciphertext BEFORE any decryption. */
    oca_result_t r;
    const oca_hash_algorithm_t *hash =
        oca_hash_algorithm(body[OCA_OFF_PAYLOAD_HASH_TYPE], &r);
    if (hash == 0) {
        return r;
    }
    const size_t size = oca_hash_digest_size(hash);
    if (size == 0u) {
        return OCA_FAIL_PAYLOAD_HASH;
    }
    uint8_t digest[OCA_HASH_MAX_DIGEST_SIZE];
    if (payload_digest(cb, hash, size, ciphertext, (size_t)cipher_len, digest)
        != OCA_OK) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    r = compare_padded_digest(body + OCA_OFF_PAYLOAD_HASH, digest, size,
                              OCA_FAIL_PAYLOAD_HASH, record);
    if (r != OCA_OK) {
        return r;
    }

    /* The payload's algorithms were resolved before anything was hashed; each
     * is resolved again at the point of use, from the value the decryption
     * input will carry, so the callback cannot be handed one this build does
     * not enable. */
    const oca_encryption_type_t enc_type = body[OCA_OFF_ENCRYPTION_TYPE];
    const oca_cipher_algorithm_t *cipher = oca_cipher_algorithm(enc_type, &r);
    if (cipher == 0) {
        return r;
    }
    oca_key_source_t key_source = 0u;
    uint16_t secret_select = 0u;
    r = input_key_status(body, &key_source, &secret_select);
    record->refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) {
        return r;
    }
    const oca_kdf_t kdf = oca_le_u16(body + OCA_OFF_ENCRYPTION_KDF);
    r = oca_kdf_status(kdf);
    record->refusals |= oca_refusal_bits(r);
    if (r != OCA_OK) {
        return r;
    }

    /* 2. Derive + decrypt via the host callback — only now, on authenticated
     * ciphertext. A block mode needs the ciphertext to be a whole number of
     * blocks; that shared invariant is enforced here, from the cipher's row,
     * rather than in any one crypto backend. */
    if ((cipher_len % cipher->block_size) != 0u) {
        return OCA_FAIL_DECRYPT;
    }
    if (cb->decrypt_payload == 0) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    const uint8_t *plaintext = 0;
    size_t plaintext_len = 0u;
    /* The cipher, the KDF, the key source and the slot are the values resolved
     * above. None is read from the manifest again. */
    oca_decrypt_input_t in;
    in.ciphertext     = ciphertext;
    in.ciphertext_len = (size_t)cipher_len;
    in.iv             = body + OCA_OFF_ENCRYPTION_IV;
    in.kdf_input      = body + OCA_OFF_ENCRYPTION_KDF_INPUT;
    in.cipher         = enc_type;
    in.kdf            = kdf;
    in.key_source     = key_source;
    in.secret_select  = secret_select;
    /* The record holds the results of the encryption rule, the check for a
     * complete authentication, the payload's algorithms and the hash of the
     * ciphertext. Each of those checks returns when it refuses, and each
     * return is one branch. The record is tested again here, so the callback
     * is not called when one of those returns is skipped. */
    if (record->refusals != 0u) {
        return OCA_FAIL_PAYLOAD_NOT_VERIFIED;
    }
    r = cb->decrypt_payload(&in, &plaintext, &plaintext_len);
    record->refusals |= oca_refusal_bits(r);
    /* Codes that name a specific cause pass through by name; everything else
     * collapses to OCA_FAIL_DECRYPT. Anything a caller must be able to tell
     * apart therefore has to be listed here — a code added to the enum but not
     * to this list reads correctly in the header and is swallowed in the field,
     * which is the failure this list exists to prevent. */
    if (r == OCA_FAIL_CALLBACK_UNAVAILABLE ||
        r == OCA_FAIL_NO_PROVISIONED_SECRET) {
        return r;
    }
    if (r != OCA_OK || plaintext == 0) {
        return OCA_FAIL_DECRYPT;
    }

    /* 3. Validate the recovered plaintext, and report where it is only if every
     * check over it passed. The plaintext address is the callback's choice and is
     * not re-computable afterwards, so this is the one place it can be captured. */
    r = check_plaintext_payload(plaintext, plaintext_len, cipher_len,
                                cipher->block_size, body, cb, record);
    if (r == OCA_OK) {
        report_plaintext(found, plaintext, plaintext_len);
    }
    return r;
}
#endif /* !OCA_CFG_SECURE_BOOT_DISABLED */

/**
 * @brief Read whether the payload is encrypted, and how long the stored bytes are.
 *
 * Shared by every entry point so they cannot disagree about how a payload is
 * sized — the encrypted and cleartext paths take the span from different
 * manifest fields, and one function reading both is what keeps them consistent.
 *
 * @param[in]  body           Manifest body.
 * @param[out] out_encrypted  Receives the payload_encryption_control bit.
 * @param[out] out_span       Receives the stored span: payload_hashed_length
 *                            when encrypted (the ciphertext length),
 *                            payload_length otherwise.
 */
static void read_payload_shape(const uint8_t *body, bool *out_encrypted,
                               uint64_t *out_span)
{
    uint16_t enc_control = oca_le_u16(body + OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL);
    bool encrypted = (enc_control & OCA_ENCRYPTION_ENCRYPTED_PAYLOAD_BIT) != 0u;
    *out_encrypted = encrypted;
    *out_span = encrypted
        ? oca_le_u64(body + OCA_OFF_PAYLOAD_HASHED_LENGTH)
        : oca_le_u64(body + OCA_OFF_PAYLOAD_LENGTH);
}

/**
 * @brief Refuse a payload whose declared algorithms this build does not enable.
 *
 * payload_hash_type selects the digest of payload_hash, of the chain and of
 * every entry hash. An encrypted payload also names its cipher, where its input key comes from and
 * how the payload key is derived from it; each is resolved against the build
 * configuration, and a pre-shared secret slot against the eight the format
 * names. Refused before any digest or decryption, so a payload that is sound
 * for another Consumer is not reported as corrupt.
 *
 * @param[in] body       Manifest body.
 * @param[in] encrypted  Whether the payload is encrypted.
 * @retval OCA_OK                          Every declared algorithm is enabled.
 * @retval OCA_FAIL_ALGORITHM_NOT_ENABLED  One is defined but not enabled.
 * @retval OCA_FAIL_ALGORITHM_RESERVED     One, or the secret slot, holds a
 *                                         value the format reserves.
 * @return The first refusal among the payload hash type, the cipher, the key
 *         source and its slot, and the KDF, always one of the codes above.
 */
static oca_result_t check_payload_algorithms(const uint8_t *body, bool encrypted)
{
    oca_result_t status;
    if (oca_hash_algorithm(body[OCA_OFF_PAYLOAD_HASH_TYPE], &status) == 0) {
        return status;
    }
    if (!encrypted) {
        return OCA_OK;
    }
    if (oca_cipher_algorithm(body[OCA_OFF_ENCRYPTION_TYPE], &status) == 0) {
        return status;
    }
    oca_key_source_t key_source;
    uint16_t secret_select;
    status = input_key_status(body, &key_source, &secret_select);
    if (status != OCA_OK) {
        return status;
    }
    return oca_kdf_status(oca_le_u16(body + OCA_OFF_ENCRYPTION_KDF));
}

oca_result_t oca_check_payload_algorithms(const uint8_t *body)
{
    if (body == 0) {
        return OCA_FAIL_INVALID_ARG;
    }
    oca_result_t status;
    if (oca_variant_for_body(body, &status) == 0) {
        return status;
    }
    bool encrypted;
    uint64_t declared_span;
    read_payload_shape(body, &encrypted, &declared_span);
    if (!encrypted && declared_span == 0u) {
        return OCA_OK;
    }
    return check_payload_algorithms(body, encrypted);
}

/**
 * @brief Whether the manifest declares a payload, from its own reading of the
 *        manifest.
 *
 * A manifest declares no payload when its payload is not encrypted and
 * payload_length is zero, as read_payload_shape() has it. This reads the same
 * fields again, through a volatile pointer, so its answer is not the one the
 * stage branched on. The answer is worked out without a branch.
 *
 * @param[in] body  Manifest body.
 * @return OCA_SECURE_TRUE when the manifest declares a payload, and
 *         OCA_SECURE_FALSE when it declares none.
 */
static oca_secure_bool_t payload_declared(const uint8_t *body)
{
    const volatile uint8_t *fields = body;
    uint32_t control = fields[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL];
    control |= (uint32_t)fields[OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL + 1u] << 8;
    uint32_t declared = control & OCA_ENCRYPTION_ENCRYPTED_PAYLOAD_BIT;
    for (size_t i = 0u; i < sizeof(uint64_t); ++i) {
        declared |= fields[OCA_OFF_PAYLOAD_LENGTH + i];
    }
    return oca_true_if_ones(oca_mask_if_nonzero(declared));
}

/**
 * @brief Check the payload a manifest declares.
 *
 * The part of the payload stage that runs only when there is a payload:
 * its algorithms, the caller's arguments, then the cleartext or the encrypted
 * path.
 *
 * @param[in] body           Manifest body.
 * @param[in] payload        The staged payload bytes.
 * @param[in] payload_len    Length of @p payload.
 * @param[in] encrypted      Whether the payload is encrypted.
 * @param[in] declared_span  The stored span the manifest declares.
 * @param[in] cb             Callback table; cb->hash always, and
 *                           cb->decrypt_payload for an encrypted payload.
 * @param[out] found         Receives the plaintext location and length, only
 *                           when every payload check passed.
 * @param[in,out] record     The stage's record, which the checks composed here
 *                           write.
 * @retval OCA_OK                          Every payload check passed.
 * @retval OCA_FAIL_INVALID_ARG            @p payload was NULL.
 * @retval OCA_FAIL_CALLBACK_UNAVAILABLE   cb->hash is unavailable.
 * @retval OCA_FAIL_TRUNCATED              @p payload_len is short of
 *                                         @p declared_span.
 * @retval OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT
 *                                         The payload is encrypted, in a build
 *                                         that declares `[secure_boot]
 *                                         disabled` and compiles out
 *                                         decryption.
 * @return Otherwise the result of the algorithm check, or of the cleartext or
 *         encrypted path.
 */
static oca_result_t check_declared_payload(
    const uint8_t *body, const uint8_t *payload, size_t payload_len,
    bool encrypted, uint64_t declared_span, const oca_callbacks_t *cb,
    oca_payload_plaintext_t *found, payload_record_t *record)
{
    oca_result_t status = check_payload_algorithms(body, encrypted);
    record->refusals |= oca_refusal_bits(status);
    if (status != OCA_OK) {
        return status;
    }

    if (payload == 0) {
        return OCA_FAIL_INVALID_ARG;
    }
    if (cb == 0 || cb->hash == 0) {
        return OCA_FAIL_CALLBACK_UNAVAILABLE;
    }
    if (declared_span > payload_len) {
        return OCA_FAIL_TRUNCATED;
    }

    if (encrypted) {
#if OCA_CFG_SECURE_BOOT_DISABLED
        return OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT;
#else
        return check_encrypted_payload(payload, payload_len, body, cb, found, record);
#endif
    }
    return check_cleartext_payload(payload, (size_t)declared_span, body, cb, found,
                                   record);
}

oca_result_t oca_check_payload_at(const uint8_t *body,
                                  const uint8_t *payload, size_t payload_len,
                                  const oca_callbacks_t *cb,
                                  oca_validation_context_t *ctx,
                                  oca_payload_plaintext_t *out_plaintext)
{
    /* Cleared before the argument guard, so every exit but the last line
     * leaves the word clear. A word carried in from an earlier run is never
     * this run's. */
    if (ctx != 0) {
        ctx->payload_verified = OCA_SECURE_FALSE;
    }
    if (body == 0) {
        return OCA_FAIL_INVALID_ARG;
    }
    oca_result_t status;
    const oca_variant_t *v = oca_variant_for_body(body, &status);
    if (v == 0) {
        return status;
    }

    bool encrypted;
    uint64_t declared_span;
    read_payload_shape(body, &encrypted, &declared_span);

    /* Each result tested below is OR-ed into the record before its test. A
     * refusal whose return is skipped still leaves its result there. */
    payload_record_t record;
    record.refusals = 0u;
    record.verdict  = 0u;
    oca_payload_plaintext_t found = { 0, 0u };

    /* Both checks below are deliberately redundant with the ones composed
     * into oca_validate_manifest(). A consumer may call this function having
     * composed no manifest checks at all, or having carried on past the
     * manifest stage's refusal. A rule checked only in the manifest stage
     * would not stop that consumer here.
     *
     * The encryption rule comes first, and applies to an encrypted payload
     * only. An encrypted payload whose context records no authentication is
     * therefore refused with that rule's own code. */
    status = oca_check_payload_encryption_policy(body, cb, ctx);
    record.refusals |= oca_refusal_bits(status);
    if (status != OCA_OK) {
        return status;
    }

    /* Under secure boot this stage acts only on a manifest whose
     * authentication is complete, whatever its payload. The check runs before
     * the first payload byte is read, and before a manifest with no payload
     * is passed. */
    status = oca_check_authentication_complete(body, cb, ctx);
    record.refusals |= oca_refusal_bits(status);
    if (status != OCA_OK) {
        return status;
    }

    if (!encrypted && declared_span == 0u) {
        /* A cleartext manifest that declares no payload has nothing to
         * check. */
        record.verdict = OCA_VERDICT_NOT_DUE;
    } else {
        status = check_declared_payload(body, payload, payload_len, encrypted,
                                        declared_span, cb, &found, &record);
        record.refusals |= oca_refusal_bits(status);
        if (status != OCA_OK) {
            return status;
        }
    }

    /* Reaching this line does not mean the payload passed. Each refusal
     * above is one branch, and so is the choice between checking a payload
     * and finding none declared.
     *
     * Whether a payload is due is read from the manifest again here. The
     * record's verdict must be the one that answer calls for: "verified" for
     * a declared payload, which only the last payload check writes, and "not
     * due" for none. The record must also hold no refusal. `mismatch` is zero
     * only when both hold.
     *
     * The word in the context and the result are each worked out from
     * `mismatch`, read again for each. A record is volatile, so the compiler
     * cannot return the constant it knows on the path where every test
     * passed. The result is refused on a branch first, and then worked out:
     * oca_result_from_record() says why it takes both. */
    const oca_secure_bool_t due = payload_declared(body);
    oca_record_t mismatch =
        (record.verdict ^ oca_verdict_expected(due)) | record.refusals;
    if (ctx != 0) {
        ctx->payload_verified = oca_vouching_from_results(mismatch);
    }
    const oca_result_t result =
        oca_result_from_record(&mismatch, OCA_FAIL_PAYLOAD_NOT_VERIFIED);
    if (result == OCA_OK) {
        /* `found` is still empty for a manifest that declares no payload. The
         * caller is handed that as well, so a location an earlier validation
         * left in its struct does not outlive this one. */
        report_plaintext(out_plaintext, found.bytes, found.len);
    }
    return result;
}

oca_result_t oca_check_payload(const uint8_t *body, size_t body_length,
                               const oca_callbacks_t *cb,
                               oca_validation_context_t *ctx,
                               oca_payload_plaintext_t *out_plaintext)
{
    /* Cleared here as well as in oca_check_payload_at(), because this
     * function can refuse before it gets there. */
    if (ctx != 0) {
        ctx->payload_verified = OCA_SECURE_FALSE;
    }
    if (body == 0) {
        return OCA_FAIL_INVALID_ARG;
    }

    /* Bound the buffer BEFORE reading any field, and before the magic read
     * inside oca_variant_for_body(). The manifest fields consulted below live as
     * far out as offset 2940, so a caller that passes a shorter buffer must be
     * turned away here rather than after the reads.
     *
     * oca_validate() already runs both of these checks before it gets here, so
     * this costs the composed path nothing. It matters because this function is
     * part of the documented composable API (see oca_validator.h) and takes a
     * length, which invites being called on its own — and a short buffer read
     * out of bounds rather than returning TRUNCATED. */
    oca_result_t r = oca_check_length(body_length);
    if (r != OCA_OK) {
        return r;
    }
    oca_result_t status;
    const oca_variant_t *v = oca_variant_for_body(body, &status);
    if (v == 0) {
        return status;
    }
    if (body_length < v->body_size) {
        return OCA_FAIL_TRUNCATED;
    }

    /* The manifest states where its payload lives, and if that is not directly after
     * the body then this entry point cannot be correct for this manifest.
     *
     * A caller whose payload genuinely lives elsewhere resolves it with
     * oca_locate_payload() (which needs storage bounds this entry point does not
     * have) and verifies it with oca_check_payload_at().
     *
     * Skipped when no payload is declared: the question is then moot, and
     * oca_check_payload_at() returns OCA_OK for that case anyway. */
    bool encrypted;
    uint64_t declared_span;
    read_payload_shape(body, &encrypted, &declared_span);
    if (encrypted || declared_span != 0u) {
        int64_t declared_offset =
            (int64_t)oca_le_u64(body + v->off_payload_offset);
        if (declared_offset != (int64_t)v->body_size) {
            return OCA_FAIL_PAYLOAD_LOCATION;
        }
    }

    /* The subtraction cannot underflow — body_length >= body_size, checked above. */
    return oca_check_payload_at(body, body + v->body_size,
                                body_length - v->body_size, cb, ctx,
                                out_plaintext);
}

/* ------------------------------------------------------------------ */
/* Resolving payload_offset in storage                                */
/* ------------------------------------------------------------------ */

oca_result_t oca_manifest_region_len(const uint8_t *body, size_t *out_len)
{
    if (body == 0 || out_len == 0) {
        return OCA_FAIL_INVALID_ARG;
    }
    oca_result_t status;
    const oca_variant_t *v = oca_variant_for_body(body, &status);
    if (v == 0) {
        return status;
    }

    size_t len = v->body_size;
    if ((body[OCA_OFF_VERIFIER_KEY_CONTROL]
         & OCA_VERIFIER_KEY_CONTROL_USE_BIT) != 0u) {
        len += v->verifier_entry_size;
    }
    /* One appended entry per set co_signer_enable bit, capped by the field's
     * width. Counted rather than assumed so the bound stays right when
     * co-signer verification lands. */
    uint16_t co_signer = oca_le_u16(body + OCA_OFF_CO_SIGNER_CONTROL);
    unsigned enabled = 0u;
    for (unsigned bit = 0u; bit < OCA_CO_SIGNER_MAX; ++bit) {
        if ((co_signer & (uint16_t)(1u << bit)) != 0u) {
            enabled++;
        }
    }
    len += (size_t)enabled * v->co_signer_entry_size;
    *out_len = len;
    return OCA_OK;
}

/**
 * @brief Test whether two half-open address ranges share any byte.
 *
 * Half-open, so ranges that merely touch — one ending exactly where the next
 * begins — do not count as overlapping. That is what lets a payload sit
 * immediately after the manifest region without being rejected as colliding
 * with it.
 *
 * @param[in] a_start  First range's inclusive start.
 * @param[in] a_end    First range's exclusive end.
 * @param[in] b_start  Second range's inclusive start.
 * @param[in] b_end    Second range's exclusive end.
 * @return true when the ranges share at least one byte.
 */
static bool ranges_intersect(int64_t a_start, int64_t a_end,
                             int64_t b_start, int64_t b_end)
{
    return a_start < b_end && b_start < a_end;
}

oca_result_t oca_locate_payload(const uint8_t *body,
                                const oca_storage_bounds_t *bounds,
                                int64_t *out_addr,
                                size_t  *out_span)
{
    if (body == 0 || bounds == 0 || out_addr == 0 || out_span == 0) {
        return OCA_FAIL_INVALID_ARG;
    }
    oca_result_t status;
    const oca_variant_t *v = oca_variant_for_body(body, &status);
    if (v == 0) {
        return status;
    }
    /* An inverted or empty permitted region is a caller error, not a bad
     * manifest — say so rather than blaming the payload. */
    if (bounds->region_limit <= bounds->region_base) {
        return OCA_FAIL_INVALID_ARG;
    }
    if (bounds->manifest_addr < bounds->region_base
        || bounds->manifest_addr >= bounds->region_limit) {
        return OCA_FAIL_INVALID_ARG;
    }

    bool encrypted;
    uint64_t declared_span;
    read_payload_shape(body, &encrypted, &declared_span);
    if (!encrypted && declared_span == 0u) {
        /* No payload declared: nothing to locate. */
        *out_addr = 0;
        *out_span = 0u;
        return OCA_OK;
    }
    if (declared_span == 0u) {
        return OCA_FAIL_PAYLOAD_LOCATION;   /* encrypted but zero-length */
    }
    /* The span must survive as a signed quantity for the range arithmetic
     * below, and as a size_t for the caller's copy. */
    if (declared_span > (uint64_t)INT64_MAX) {
        return OCA_FAIL_PAYLOAD_LOCATION;
    }
    int64_t span = (int64_t)declared_span;

    /* payload_offset is a SIGNED i64 read from the unsigned tail — untrusted.
     * Every arithmetic step below is overflow-checked before it is performed;
     * signed overflow is undefined behaviour, so it cannot be detected after
     * the fact. */
    int64_t offset = (int64_t)oca_le_u64(body + v->off_payload_offset);
    int64_t base = bounds->manifest_addr;

    if (offset > 0 && base > INT64_MAX - offset) {
        return OCA_FAIL_PAYLOAD_LOCATION;   /* addr would overflow */
    }
    if (offset < 0 && base < INT64_MIN - offset) {
        return OCA_FAIL_PAYLOAD_LOCATION;   /* addr would underflow */
    }
    int64_t addr = base + offset;

    if (addr > INT64_MAX - span) {
        return OCA_FAIL_PAYLOAD_LOCATION;   /* addr + span would overflow */
    }
    int64_t addr_end = addr + span;

    /* Inside the caller's permitted region, in full. */
    if (addr < bounds->region_base || addr_end > bounds->region_limit) {
        return OCA_FAIL_PAYLOAD_LOCATION;
    }

    /* Disjoint from the manifest and its appended entries. A negative offset
     * can land legally inside the region and still run forward into the
     * manifest, which a bounds-only test would accept. */
    size_t region_len = 0u;
    oca_result_t region_status = oca_manifest_region_len(body, &region_len);
    if (region_status != OCA_OK) {
        return region_status;
    }
    if (region_len > (size_t)INT64_MAX) {
        return OCA_FAIL_PAYLOAD_LOCATION;
    }
    if (base > INT64_MAX - (int64_t)region_len) {
        return OCA_FAIL_PAYLOAD_LOCATION;
    }
    if (ranges_intersect(addr, addr_end, base, base + (int64_t)region_len)) {
        return OCA_FAIL_PAYLOAD_LOCATION;
    }

    *out_addr = addr;
    *out_span = (size_t)span;
    return OCA_OK;
}

/* Manifest-only, so it works in the staged flow where no payload is resident
 * and oca_payload_region() cannot be used. Reads the same encryption_control
 * bit as read_payload_shape() above, plus the two fields a Consumer needs to
 * wire decrypt_payload before validation runs. */
oca_result_t oca_payload_encryption_info(const uint8_t *body,
                                         oca_payload_encryption_t *out)
{
    if (body == 0 || out == 0) {
        return OCA_FAIL_INVALID_ARG;
    }
    oca_result_t status;
    if (oca_variant_for_body(body, &status) == 0) {
        return status;
    }

    uint16_t control = oca_le_u16(body + OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL);
    out->encrypted = (control & OCA_ENCRYPTION_ENCRYPTED_PAYLOAD_BIT) != 0u;
    if (!out->encrypted) {
        /* A cleartext manifest leaves these zero; report that rather than
         * whatever the fields happen to hold, so a caller can branch on
         * `encrypted` alone. */
        out->type          = OCA_ENCRYPTION_TYPE_NONE;
        out->secret_select = 0u;
        return OCA_OK;
    }
    out->type          = body[OCA_OFF_ENCRYPTION_TYPE];
    out->secret_select =
        oca_le_u16(body + OCA_OFF_ENCRYPTION_SHARED_SECRET_SELECT);
    return OCA_OK;
}

/**
 * @brief Whether the manifest declares an encrypted payload.
 *
 * The encryption CONTROL BIT is the sole trigger. Not payload_length — a
 * manifest declaring encryption over an empty payload still declares
 * encryption. Not encryption_type — a cleartext manifest may carry stray values
 * there without becoming an encrypted one.
 *
 * Hardened rather than a plain `bool` because OCA_SECURE_FALSE here is what
 * makes both encryption rules return OCA_OK without examining anything further.
 *
 * @param[in] body  Whole variant body.
 * @return OCA_SECURE_TRUE when the manifest declares its payload encrypted.
 */
static oca_secure_bool_t declares_encryption(const uint8_t *body)
{
    uint16_t control = oca_le_u16(body + OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL);
    return (control & OCA_ENCRYPTION_ENCRYPTED_PAYLOAD_BIT) != 0u
         ? OCA_SECURE_TRUE : OCA_SECURE_FALSE;
}

oca_result_t oca_check_payload_encryption_precondition(
    const uint8_t *body,
    const oca_callbacks_t *cb,
    const oca_validation_context_t *ctx)
{
    if (body == 0) {
        return OCA_FAIL_INVALID_ARG;
    }
    oca_result_t status;
    if (oca_variant_for_body(body, &status) == 0) {
        return status;
    }
    /* Tested before the confirm, so a cleartext manifest — the common case —
     * costs nothing here. There is no determination to consult when the rule
     * does not apply. */
    if (declares_encryption(body) == OCA_SECURE_FALSE) {
        return OCA_OK;
    }

    oca_secure_bool_t engaged;
    oca_result_t confirmed = oca_secure_boot_confirm(body, cb, ctx, &engaged);
    if (confirmed != OCA_OK) {
        return confirmed;
    }
    /* Note the INVERSION relative to every other consumer of the confirm, and
     * that the comparison below states it rather than hiding it. For them,
     * secure boot not being in force means "this check does not apply, pass", so
     * FALSE is the permissive answer and FALSE is what they match exactly. Here
     * it means the opposite: the manifest asked for something only a secure part
     * may have, so TRUE is the permissive answer and TRUE is what must match.
     * `engaged` is the same fact either way; the rule differs, so the pattern
     * guarded against a corrupted word differs with it. Written `!engaged` in a
     * plain bool, both sites read identically and this distinction is invisible. */
    if (engaged != OCA_SECURE_TRUE) {
        return OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT;
    }
    return OCA_OK;
}

oca_result_t oca_check_payload_encryption_policy(
    const uint8_t *body,
    const oca_callbacks_t *cb,
    const oca_validation_context_t *ctx)
{
    (void)cb;
    if (body == 0) {
        return OCA_FAIL_INVALID_ARG;
    }
    oca_result_t status;
    if (oca_variant_for_body(body, &status) == 0) {
        return status;
    }

    if (declares_encryption(body) == OCA_SECURE_FALSE) {
        return OCA_OK;
    }

    /* Confirmed, not merely enabled. A NULL context, a zero-initialised one, or
     * one holding any value other than OCA_SECURE_TRUE all mean the same thing:
     * no signature check ran and passed for this manifest. Compared for equality
     * with TRUE — never inequality with FALSE, which would read every corrupted
     * value as confirmed. */
    if (ctx == 0 || ctx->secure_boot_authenticated != OCA_SECURE_TRUE) {
        return OCA_FAIL_ENCRYPTION_REQUIRES_SECURE_BOOT;
    }
    return OCA_OK;
}

/* ------------------------------------------------------------------ */
/* Post-validation TOC access                                         */
/*                                                                    */
/* These live beside the validation stage on purpose: their safety     */
/* rests on exactly the same bounds arithmetic as                      */
/* validate_toc_structure() above (read_toc_span for the index bound,  */
/* the 8-byte alignment and in-range rules per entry). Keeping them    */
/* adjacent means a change to one rule is visibly next to the other.   */
/*                                                                    */
/* They do no cryptography. See the contract in oca_validator.h: the   */
/* caller must have validated the bundle first.                        */
/* ------------------------------------------------------------------ */

oca_result_t oca_payload_region(const uint8_t *body, size_t body_length,
                                const uint8_t **out_payload,
                                size_t *out_payload_length,
                                bool *out_encrypted)
{
    if (body == 0 || out_payload == 0 || out_payload_length == 0
        || out_encrypted == 0) {
        return OCA_FAIL_INVALID_ARG;
    }

    /* Bound the buffer BEFORE reading any field, so a short buffer cannot
     * provoke an out-of-range read (the same ordering oca_validate relies on). */
    oca_result_t r = oca_check_length(body_length);
    if (r != OCA_OK) {
        return r;
    }
    oca_result_t status;
    const oca_variant_t *v = oca_variant_for_body(body, &status);
    if (v == 0) {
        return status;
    }
    if (body_length < v->body_size) {
        return OCA_FAIL_TRUNCATED;
    }

    uint16_t enc_control = oca_le_u16(body + OCA_OFF_PAYLOAD_ENCRYPTION_CONTROL);
    bool encrypted = (enc_control & OCA_ENCRYPTION_ENCRYPTED_PAYLOAD_BIT) != 0u;
    size_t available = body_length - v->body_size;

    /* An encrypted payload is sized by payload_hashed_length (the full
     * ciphertext); a cleartext one by payload_length. Mirrors the sizing
     * oca_check_payload uses. */
    uint64_t stored_length = encrypted
        ? oca_le_u64(body + OCA_OFF_PAYLOAD_HASHED_LENGTH)
        : oca_le_u64(body + OCA_OFF_PAYLOAD_LENGTH);
    if (stored_length > available) {
        return OCA_FAIL_TRUNCATED;
    }

    *out_payload        = body + v->body_size;
    *out_payload_length = (size_t)stored_length;
    *out_encrypted      = encrypted;
    return OCA_OK;
}

oca_result_t oca_toc_info(const uint8_t *payload, size_t payload_length,
                          oca_toc_info_t *out)
{
    if (payload == 0 || out == 0) {
        return OCA_FAIL_INVALID_ARG;
    }

    uint64_t image_count = 0u;
    size_t toc_bytes = 0u;
    oca_result_t r = read_toc_span(payload, payload_length,
                                   &image_count, &toc_bytes);
    if (r != OCA_OK) {
        return r;
    }

    /* Confirm the PTOC magic. The validation stage does not gate on it — it
     * relies on payload_hash_chain to tie the whole region to the signed
     * manifest — but a caller reaching in here to READ the TOC deserves a
     * direct answer about whether these bytes are a TOC at all. */
    static const uint8_t ptoc_magic[4] = { 'P', 'T', 'O', 'C' };
    for (unsigned i = 0u; i < 4u; ++i) {
        if (payload[OCA_TOC_OFF_MAGIC + i] != ptoc_magic[i]) {
            return OCA_FAIL_PAYLOAD_TOC;
        }
    }

    out->version_major  = oca_le_u16(payload + OCA_TOC_OFF_VERSION_MAJOR);
    out->version_minor  = oca_le_u16(payload + OCA_TOC_OFF_VERSION_MINOR);
    out->payload_length = oca_le_u64(payload + OCA_TOC_OFF_PAYLOAD_LENGTH);
    out->image_count    = image_count;
    return OCA_OK;
}

oca_result_t oca_toc_image_at(const uint8_t *payload, size_t payload_length,
                              uint64_t index, oca_image_info_t *out)
{
    if (payload == 0 || out == 0) {
        return OCA_FAIL_INVALID_ARG;
    }

    uint64_t image_count = 0u;
    size_t toc_bytes = 0u;
    oca_result_t r = read_toc_span(payload, payload_length,
                                   &image_count, &toc_bytes);
    if (r != OCA_OK) {
        return r;
    }
    if (index >= image_count) {
        return OCA_FAIL_INVALID_ARG;
    }

    const uint8_t *entry =
        payload + OCA_TOC_HEADER_SIZE + (size_t)index * OCA_TOC_ENTRY_SIZE;
    uint64_t off = oca_le_u64(entry + OCA_TOC_ENTRY_OFF_OFFSET);
    uint64_t len = oca_le_u64(entry + OCA_TOC_ENTRY_OFF_LENGTH);

    /* Same per-entry rules as validate_toc_structure: 8-byte aligned offset
     * past the TOC, non-zero length, and [off, off+len) inside the payload
     * without overflowing. Re-checked here so this function is safe on any
     * buffer, not only one that already went through oca_check_payload. */
    if ((off % 8u) != 0u || off < toc_bytes) {
        return OCA_FAIL_PAYLOAD_TOC;
    }
    if (len == 0u) {
        return OCA_FAIL_PAYLOAD_TOC;
    }
    if (off > payload_length || len > payload_length - off) {
        return OCA_FAIL_PAYLOAD_TOC;
    }

    /* Both casts are safe: the bound above puts off and len inside
     * payload_length, which is itself a size_t. */
    out->bytes       = payload + (size_t)off;
    out->length      = (size_t)len;
    out->hash        = entry + OCA_TOC_ENTRY_OFF_HASH;
    out->description = entry + OCA_TOC_ENTRY_OFF_DESCRIPTION;
    out->offset      = off;

    out->group             = oca_le_u32(entry + OCA_TOC_ENTRY_OFF_GROUP);
    out->security_version  = oca_le_u64(entry + OCA_TOC_ENTRY_OFF_SECURITY_VERSION);
    out->load_addr         = oca_le_u64(entry + OCA_TOC_ENTRY_OFF_LOAD_ADDR);
    out->entry_point       = oca_le_u64(entry + OCA_TOC_ENTRY_OFF_ENTRY_POINT);
    out->target_chiplet_id = oca_le_u64(entry + OCA_TOC_ENTRY_OFF_TARGET_CHIPLET_ID);

    /* version packs major:16 | minor:24 | patch:24 into a little-endian u64. */
    uint64_t packed_version = oca_le_u64(entry + OCA_TOC_ENTRY_OFF_VERSION);
    out->version_patch = (uint32_t)(packed_version & 0xFFFFFFu);
    out->version_minor = (uint32_t)((packed_version >> 24) & 0xFFFFFFu);
    out->version_major = (uint16_t)((packed_version >> 48) & 0xFFFFu);

    /* type: 16 ASCII bytes, space-padded by the producer. Copy by hand — the
     * library is freestanding and calls no libc — then trim trailing spaces
     * and NULs so the result is a usable C string. */
    unsigned type_len = OCA_TOC_ENTRY_LEN_TYPE;
    for (unsigned i = 0u; i < OCA_TOC_ENTRY_LEN_TYPE; ++i) {
        out->type[i] = (char)entry[OCA_TOC_ENTRY_OFF_TYPE + i];
    }
    while (type_len > 0u
           && (out->type[type_len - 1u] == ' ' || out->type[type_len - 1u] == '\0')) {
        type_len--;
    }
    out->type[type_len] = '\0';
    /* Zero the slack so the struct has no indeterminate bytes. */
    for (unsigned i = type_len + 1u; i <= OCA_TOC_ENTRY_LEN_TYPE; ++i) {
        out->type[i] = '\0';
    }
    return OCA_OK;
}
