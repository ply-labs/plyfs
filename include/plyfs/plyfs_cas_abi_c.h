/**
 * @file plyfs_cas_abi_c.h
 *
 * Pure-MIT C11 ABI handshake umbrella for `c_abi = "plyfs_cas_v1"` (`libplyfs_cas`).
 * Bundles three zero-dep data-plane engines in one shared library:
 *   - 64 KiB aligned CAS slab snapshots + O(k log N) Merkle ReadSet (`plyfs_slab_merkle_c.h`)
 *   - Async O_DIRECT io_uring cold-chunk CAS prefetcher (`plyfs_cas_io_c.h`)
 *   - Zero-copy PLYIDX02 read-only directory index reader (`plyidx02_c.h`)
 */

#ifndef PLYFS_CAS_ABI_C_H
#define PLYFS_CAS_ABI_C_H

#include "plyfs_slab_merkle_c.h"
#include "plyfs_cas_io_c.h"
#include "plyidx02_c.h"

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

#define PLYFS_CAS_ABI_VERSION 1u

#define PLYFS_CAS_CAP_SLAB_MERKLE (UINT64_C(1) << 0)
#define PLYFS_CAS_CAP_CAS_IO      (UINT64_C(1) << 1)
#define PLYFS_CAS_CAP_PLYIDX02    (UINT64_C(1) << 2)
#define PLYFS_CAS_CAP_ALL \
    (PLYFS_CAS_CAP_SLAB_MERKLE | PLYFS_CAS_CAP_CAS_IO | PLYFS_CAS_CAP_PLYIDX02)

typedef struct plyfs_cas_abi_layout {
    uint32_t abi_version;           /* PLYFS_CAS_ABI_VERSION (1) */
    uint32_t struct_size;           /* sizeof(plyfs_cas_abi_layout_t) == 48 */
    uint32_t slab_stats_size;       /* sizeof(plyfs_slab_stats_t) */
    uint32_t merkle_proof_size;     /* sizeof(plyfs_merkle_proof_t) */
    uint32_t readset_entry_size;    /* sizeof(plyfs_readset_entry_t) */
    uint32_t conflict_mask_size;    /* sizeof(plyfs_conflict_mask_t) */
    uint32_t prefetch_item_size;    /* sizeof(plyfs_cas_prefetch_item_t) */
    uint32_t prefetch_receipt_size; /* sizeof(plyfs_cas_prefetch_receipt_t) */
    uint32_t idx02_stat_size;       /* sizeof(plyidx02_stat_t) */
    uint32_t pointer_size;          /* sizeof(void *) */
    uint64_t capabilities;          /* PLYFS_CAS_CAP_ALL (0x07) */
} plyfs_cas_abi_layout_t;

/**
 * Populate compile-time ABI layout & capability bitmask for fail-closed dlopen handshake.
 * @return 0 on success, -22 (-EINVAL) if `out` is NULL.
 */
PLYFS_CAS_API int plyfs_cas_query_abi_layout(plyfs_cas_abi_layout_t *out);

#ifdef __cplusplus
}
#endif

#endif /* PLYFS_CAS_ABI_C_H */
