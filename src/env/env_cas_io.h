#pragma once

#include "env_cas.h"
#include "plyfs/plyfs_cas_io_c.h"

#include <cstdint>
#include <vector>

namespace plyfs_env {

/// C++ convenience wrapper over plyfs_cas_prefetch_batch.
int cas_prefetch_batch_cpp(const fs::path &store_root,
                           const std::vector<plyfs_cas_prefetch_item_t> &items,
                           uint8_t *dst_aligned_4k,
                           size_t dst_capacity,
                           uint32_t qd,
                           plyfs_io_mode_t mode,
                           bool verify_sha256,
                           plyfs_cas_prefetch_receipt_t *out_receipt);

/// Convert 64-char lowercase hex string to 32-byte raw CID. Returns false on invalid input.
bool hex_to_cid32(const std::string &hex, uint8_t out_cid[32]);

}  // namespace plyfs_env
