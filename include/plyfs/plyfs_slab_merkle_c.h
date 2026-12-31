/**
 * @file plyfs_slab_merkle_c.h
 *
 * MIT-licensed zero-coupling C11 ABI for:
 *   1. 64 KiB-aligned immutable read-only CAS slab snapshots
 *      (`plyfs_snapshot_open_aligned_64k`), guaranteeing 4 KiB / 64 KiB
 *      alignment for zero-copy O_DIRECT and DMA transfers.
 *   2. Deterministic O(k log N) Merkle ReadSet conflict verification
 *      (`plyfs_verify_readset_merkle`) with 0% false-negative escape and
 *      cross-platform (Linux/macOS/Windows) identical SHA-256 Merkle roots.
 */

#ifndef PLYFS_SLAB_MERKLE_C_H
#define PLYFS_SLAB_MERKLE_C_H

#include <stddef.h>
#include <stdint.h>

#ifndef PLYFS_CAS_API
#  ifdef _WIN32
#    ifdef PLYFS_CAS_BUILD_SHARED
#      define PLYFS_CAS_API __declspec(dllexport)
#    else
#      define PLYFS_CAS_API
#    endif
#  else
#    define PLYFS_CAS_API
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define PLYFS_SLAB_CHUNK_BYTES 65536u
#define PLYFS_SLAB_ALIGN_BYTES 65536u
#define PLYFS_SLAB_MAX_MERKLE_DEPTH 64u

typedef struct plyfs_slab_view plyfs_slab_view_t;

typedef struct plyfs_merkle_proof {
    uint64_t chunk_index;
    uint64_t total_chunks;
    uint32_t depth;
    uint32_t reserved;
    uint8_t siblings[PLYFS_SLAB_MAX_MERKLE_DEPTH][32];
} plyfs_merkle_proof_t;

typedef struct plyfs_readset_entry {
    uint64_t chunk_index;
    uint8_t expected_cid[32];
    const plyfs_merkle_proof_t *base_proof; /* optional: if non-NULL, verified against base_root */
} plyfs_readset_entry_t;

typedef struct plyfs_conflict_mask {
    uint64_t *bits;        /* caller-allocated bitset: bit i = 1 iff entry i conflicted */
    size_t word_count;     /* number of uint64_t words in `bits` (>= (entry_count + 63) / 64) */
    size_t entry_count;    /* populated by verifier */
    size_t conflict_count; /* total conflicted entries */
    uint32_t merkle_steps; /* total Merkle hash steps executed (O(k log N)) */
    uint32_t reserved;
} plyfs_conflict_mask_t;

typedef struct plyfs_slab_stats {
    uint64_t logical_bytes;
    uint64_t aligned_bytes;
    uint64_t logical_chunks;
    uint64_t unique_chunks;
    uint64_t merkle_depth;
    uint8_t root_cid[32];
} plyfs_slab_stats_t;

/**
 * Create an immutable 64 KiB content-addressed slab snapshot in `store_root`
 * from raw bytes, deduplicating identical 64 KiB chunks in CAS and writing
 * the slab manifest under `cas/manifests/slab64k/<root_hex>.json`.
 *
 * @return 0 on success, negative errno-like code on failure.
 */
PLYFS_CAS_API int plyfs_snapshot_create_from_bytes(const char *store_root,
                                     const uint8_t *data,
                                     size_t len,
                                     uint8_t out_root_cid[32]);

/**
 * Create an immutable slab snapshot directly from an array of pre-existing
 * 64 KiB chunk CIDs already stored in `store_root`'s CAS (zero data copy).
 *
 * @return 0 on success, negative errno-like code on failure.
 */
PLYFS_CAS_API int plyfs_snapshot_create_from_cids(const char *store_root,
                                    const uint8_t (*chunk_cids)[32],
                                    uint64_t chunk_count,
                                    uint64_t logical_bytes,
                                    uint8_t out_root_cid[32]);

/**
 * Open a 64 KiB-aligned immutable read-only slab snapshot by `root_cid`.
 * Verifies the slab manifest Merkle root and every chunk's SHA-256 digest
 * (fail-closed -EBADMSG on corruption). The returned view's data pointer is
 * strictly 64 KiB aligned (`((uintptr_t)ptr % 65536) == 0`).
 *
 * @return 0 on success, negative errno-like code on failure.
 */
PLYFS_CAS_API int plyfs_snapshot_open_aligned_64k(const char *store_root,
                                    const uint8_t root_cid[32],
                                    plyfs_slab_view_t **out_view);

/**
 * Open a lightweight metadata + Merkle tree view of a snapshot without
 * hydrating the full 64 KiB-aligned byte buffer (for fast O(k log N)
 * ReadSet conflict verification over very large snapshots).
 *
 * @return 0 on success, negative errno-like code on failure.
 */
PLYFS_CAS_API int plyfs_snapshot_open_merkle_index(const char *store_root,
                                     const uint8_t root_cid[32],
                                     plyfs_slab_view_t **out_view);

/** Close and free a slab snapshot view. Safe to call with NULL. */
PLYFS_CAS_API void plyfs_snapshot_close(plyfs_slab_view_t *view);

/** Return 64 KiB-aligned read-only slab buffer, or NULL for index-only/empty views. */
PLYFS_CAS_API const uint8_t *plyfs_slab_data(const plyfs_slab_view_t *view);

/** Query snapshot statistics and root CID. */
PLYFS_CAS_API int plyfs_slab_get_stats(const plyfs_slab_view_t *view, plyfs_slab_stats_t *out_stats);

/** Retrieve the 32-byte SHA-256 CID of `chunk_index` in O(1). */
PLYFS_CAS_API int plyfs_slab_get_chunk_cid(const plyfs_slab_view_t *view,
                             uint64_t chunk_index,
                             uint8_t out_cid[32]);

/** Generate a deterministic O(log N) Merkle inclusion proof for `chunk_index`. */
PLYFS_CAS_API int plyfs_slab_generate_proof(const plyfs_slab_view_t *view,
                              uint64_t chunk_index,
                              plyfs_merkle_proof_t *out_proof);

/**
 * Verify a Merkle inclusion proof for `(chunk_index, chunk_cid)` against `root_cid`.
 * @return 0 if valid, -74 (-EBADMSG) if invalid, -22 (-EINVAL) on bad arguments.
 */
PLYFS_CAS_API int plyfs_slab_verify_proof(const uint8_t root_cid[32],
                            uint64_t chunk_index,
                            const uint8_t chunk_cid[32],
                            const plyfs_merkle_proof_t *proof);

/**
 * Deterministic O(k log N) Merkle ReadSet conflict verifier.
 *
 * Checks each of the `entry_count` read-set entries against `current_view`
 * and `current_root`. Sets bit `i` in `out_mask->bits` to 1 whenever:
 *   - an optional `base_proof` fails to authenticate against `base_root`,
 *   - `chunk_index` is out of range in `current_view` (deleted/truncated),
 *   - `current_view`'s chunk CID at `chunk_index` differs from `expected_cid`, or
 *   - the O(log N) Merkle path in `current_view` fails to authenticate `current_root`.
 *
 * @return 0 on successful verification (check `out_mask->conflict_count`),
 *         negative errno-like code on invalid arguments or insufficient mask capacity.
 */
PLYFS_CAS_API int plyfs_verify_readset_merkle(const uint8_t base_root[32],
                                const plyfs_readset_entry_t *entries,
                                size_t entry_count,
                                const plyfs_slab_view_t *current_view,
                                const uint8_t current_root[32],
                                plyfs_conflict_mask_t *out_mask);

#ifdef __cplusplus
}
#endif

#endif /* PLYFS_SLAB_MERKLE_C_H */
