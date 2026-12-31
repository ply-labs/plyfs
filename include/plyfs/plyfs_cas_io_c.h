/**
 * @file plyfs_cas_io_c.h
 *
 * MIT-licensed zero-coupling C11 ABI for asynchronous O_DIRECT io_uring
 * cold-chunk batch prefetching from a content-addressed store (CAS).
 *
 * Hard guardrail:
 *   - Hot RAM page-cache (buffered) reads MUST NEVER be routed through io_uring;
 *     use PLYFS_IO_MODE_HOT_BUFFERED_PREAD (or PLYFS_IO_MODE_AUTO for small/unaligned
 *     reads) which dispatches directly to synchronous pread.
 *   - Cold-disk CAS streaming uses O_DIRECT + raw Linux io_uring (QD=32 default)
 *     with zero external library dependency (no liburing required) and graceful
 *     fallback on non-Linux hosts or restricted sandboxes.
 */

#ifndef PLYFS_CAS_IO_C_H
#define PLYFS_CAS_IO_C_H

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

/** I/O execution mode for CAS prefetch requests. */
typedef enum plyfs_io_mode {
    /** Auto-select: O_DIRECT io_uring for 4K-aligned cold batches; buffered pread otherwise. */
    PLYFS_IO_MODE_AUTO = 0,
    /** Explicit cold-disk O_DIRECT + io_uring (falls back to O_DIRECT pread / pread). */
    PLYFS_IO_MODE_COLD_DIRECT_URING = 1,
    /** Hot page-cache fast path: synchronous buffered pread (NEVER uses io_uring). */
    PLYFS_IO_MODE_HOT_BUFFERED_PREAD = 2,
    /** Synchronous O_DIRECT pread baseline (falls back to buffered pread if unaligned). */
    PLYFS_IO_MODE_DIRECT_PREAD = 3
} plyfs_io_mode_t;

/** Effective execution path reported in plyfs_cas_prefetch_receipt_t. */
typedef enum plyfs_io_effective_path {
    PLYFS_IO_PATH_NONE = 0,
    PLYFS_IO_PATH_URING_DIRECT = 1,
    PLYFS_IO_PATH_PREAD_DIRECT = 2,
    PLYFS_IO_PATH_PREAD_BUFFERED = 3
} plyfs_io_effective_path_t;

/** Single chunk descriptor in a batch prefetch request. */
typedef struct plyfs_cas_prefetch_item {
    uint8_t cid[32];     /**< Raw 32-byte SHA-256 content identifier. */
    uint64_t offset;     /**< Byte offset within blob (4096-byte aligned for O_DIRECT). */
    uint64_t length;     /**< Bytes to read (0 = read entire blob from offset). */
    uint64_t dst_offset; /**< Byte offset inside dst_aligned_4k (4096-byte aligned for O_DIRECT). */
} plyfs_cas_prefetch_item_t;

/** Execution telemetry and verification receipt for a completed batch. */
typedef struct plyfs_cas_prefetch_receipt {
    uint32_t submitted;           /**< Number of items accepted for reading. */
    uint32_t completed;           /**< Number of items read successfully. */
    uint32_t failed;              /**< Number of items that failed I/O or validation. */
    uint32_t verify_failures;     /**< Number of SHA-256 mismatches (when verify_sha256 != 0). */
    uint32_t effective_path;      /**< plyfs_io_effective_path_t actually executed. */
    uint32_t page_cache_bypassed; /**< 1 if O_DIRECT bypassed OS page cache, 0 otherwise. */
    uint64_t bytes_read;          /**< Total payload bytes read into destination buffer. */
    uint64_t elapsed_ns;          /**< Monotonic wall time from submit to completion. */
} plyfs_cas_prefetch_receipt_t;

/** Opaque handle for double-buffered async submit/reap CAS prefetching. */
typedef struct plyfs_cas_prefetch_ring plyfs_cas_prefetch_ring_t;

/**
 * Probe whether raw Linux io_uring syscalls are available on this host.
 * @return 1 if io_uring is available, 0 otherwise.
 */
PLYFS_CAS_API int plyfs_cas_prefetch_probe_uring(void);

/**
 * Open a reusable async prefetch ring bound to `store_root` (CAS root parent).
 *
 * @param store_root  Path to plyfs-env store root (blobs under `<store_root>/cas/blobs/sha256/<hex>`).
 * @param qd          Desired queue depth (0 defaults to 32; clamped to [1, 1024]).
 * @param mode        plyfs_io_mode_t.
 * @param out_ring    Receives allocated ring handle on success.
 * @return 0 on success, negative errno-like code on failure.
 */
PLYFS_CAS_API int plyfs_cas_prefetch_ring_open(const char *store_root,
                                 uint32_t qd,
                                 uint32_t mode,
                                 plyfs_cas_prefetch_ring_t **out_ring);

/**
 * Submit a batch of CAS chunk reads asynchronously into `dst_aligned_4k`.
 *
 * When backed by Linux O_DIRECT io_uring, SQEs up to `qd` are submitted via
 * io_uring_enter without waiting for completions so the caller can overlap
 * compute with disk I/O (double-buffering) before calling wait_batch.
 *
 * @param ring           Handle opened by plyfs_cas_prefetch_ring_open.
 * @param items          Array of `count` prefetch items (copied internally).
 * @param count          Number of items.
 * @param dst_aligned_4k Destination buffer (must stay valid until wait_batch returns;
 *                       4096-byte aligned for O_DIRECT).
 * @param dst_capacity   Total byte capacity of `dst_aligned_4k`.
 * @param out_batch_id   Receives batch identifier to pass to wait_batch.
 * @return 0 on success, negative errno-like code on failure.
 */
PLYFS_CAS_API int plyfs_cas_prefetch_submit_batch(plyfs_cas_prefetch_ring_t *ring,
                                    const plyfs_cas_prefetch_item_t *items,
                                    size_t count,
                                    uint8_t *dst_aligned_4k,
                                    size_t dst_capacity,
                                    uint64_t *out_batch_id);

/**
 * Wait for a previously submitted batch to complete and optionally verify SHA-256.
 *
 * @param ring          Handle opened by plyfs_cas_prefetch_ring_open.
 * @param batch_id      Batch identifier returned by submit_batch.
 * @param verify_sha256 Non-zero to verify full-blob SHA-256 against each item's `cid`.
 * @param out_receipt   Optional receipt struct populated on completion.
 * @return 0 if all items succeeded (and passed verification), negative errno otherwise.
 */
PLYFS_CAS_API int plyfs_cas_prefetch_wait_batch(plyfs_cas_prefetch_ring_t *ring,
                                  uint64_t batch_id,
                                  int verify_sha256,
                                  plyfs_cas_prefetch_receipt_t *out_receipt);

/** Close and release a prefetch ring handle. Safe to call with NULL. */
PLYFS_CAS_API void plyfs_cas_prefetch_ring_close(plyfs_cas_prefetch_ring_t *ring);

/**
 * One-shot convenience wrapper: open (or reuse), submit, wait, and return receipt.
 *
 * @return 0 if all items completed without error/mismatch, negative errno otherwise.
 */
PLYFS_CAS_API int plyfs_cas_prefetch_batch(const char *store_root,
                             const plyfs_cas_prefetch_item_t *items,
                             size_t count,
                             uint8_t *dst_aligned_4k,
                             size_t dst_capacity,
                             uint32_t qd,
                             uint32_t mode,
                             int verify_sha256,
                             plyfs_cas_prefetch_receipt_t *out_receipt);

#ifdef __cplusplus
}
#endif

#endif /* PLYFS_CAS_IO_C_H */
