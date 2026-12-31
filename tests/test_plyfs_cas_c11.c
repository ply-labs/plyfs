#include "plyfs/plyfs_cas_abi_c.h"

#include <stdio.h>
#include <string.h>

int main(void) {
    plyfs_cas_abi_layout_t layout;
    memset(&layout, 0, sizeof(layout));

    if (plyfs_cas_query_abi_layout(NULL) == 0) {
        fprintf(stderr, "FAIL: NULL layout should fail closed\n");
        return 1;
    }
    if (plyfs_cas_query_abi_layout(&layout) != 0) {
        fprintf(stderr, "FAIL: plyfs_cas_query_abi_layout failed\n");
        return 1;
    }
    if (layout.abi_version != PLYFS_CAS_ABI_VERSION ||
        layout.struct_size != sizeof(plyfs_cas_abi_layout_t) ||
        layout.slab_stats_size != sizeof(plyfs_slab_stats_t) ||
        layout.merkle_proof_size != sizeof(plyfs_merkle_proof_t) ||
        layout.readset_entry_size != sizeof(plyfs_readset_entry_t) ||
        layout.conflict_mask_size != sizeof(plyfs_conflict_mask_t) ||
        layout.prefetch_item_size != sizeof(plyfs_cas_prefetch_item_t) ||
        layout.prefetch_receipt_size != sizeof(plyfs_cas_prefetch_receipt_t) ||
        layout.idx02_stat_size != sizeof(plyidx02_stat_t) ||
        layout.pointer_size != sizeof(void *) ||
        layout.capabilities != PLYFS_CAS_CAP_ALL) {
        fprintf(stderr, "FAIL: layout mismatch\n");
        return 1;
    }

    int has_uring = plyfs_cas_prefetch_probe_uring();
    if (has_uring != 0 && has_uring != 1) {
        fprintf(stderr, "FAIL: unexpected probe_uring rc=%d\n", has_uring);
        return 1;
    }

    if (plyidx02_entry_count(NULL) != 0 || plyidx02_generation(NULL) != 0) {
        fprintf(stderr, "FAIL: NULL plyidx02 handle should return 0\n");
        return 1;
    }

    printf("plyfs_cas_c11 OK: abi=v%u layout=%uB caps=0x%llx uring=%d\n",
           (unsigned)layout.abi_version,
           (unsigned)layout.struct_size,
           (unsigned long long)layout.capabilities,
           has_uring);
    return 0;
}
