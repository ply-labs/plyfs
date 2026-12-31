#include "plyfs/plyfs_cas_abi_c.h"

#include <cerrno>

extern "C" {

PLYFS_CAS_API int plyfs_cas_query_abi_layout(plyfs_cas_abi_layout_t *out) {
    static_assert(sizeof(plyfs_cas_abi_layout_t) == 48, "plyfs_cas_abi_layout_t size drift");
    if (!out) {
        return -EINVAL;
    }
    out->abi_version = PLYFS_CAS_ABI_VERSION;
    out->struct_size = static_cast<uint32_t>(sizeof(plyfs_cas_abi_layout_t));
    out->slab_stats_size = static_cast<uint32_t>(sizeof(plyfs_slab_stats_t));
    out->merkle_proof_size = static_cast<uint32_t>(sizeof(plyfs_merkle_proof_t));
    out->readset_entry_size = static_cast<uint32_t>(sizeof(plyfs_readset_entry_t));
    out->conflict_mask_size = static_cast<uint32_t>(sizeof(plyfs_conflict_mask_t));
    out->prefetch_item_size = static_cast<uint32_t>(sizeof(plyfs_cas_prefetch_item_t));
    out->prefetch_receipt_size = static_cast<uint32_t>(sizeof(plyfs_cas_prefetch_receipt_t));
    out->idx02_stat_size = static_cast<uint32_t>(sizeof(plyidx02_stat_t));
    out->pointer_size = static_cast<uint32_t>(sizeof(void *));
    out->capabilities = PLYFS_CAS_CAP_ALL;
    return 0;
}

}  // extern "C"
