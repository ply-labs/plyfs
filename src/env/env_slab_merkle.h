#pragma once

#include "plyfs/plyfs_slab_merkle_c.h"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace plyfs_env {

using Digest32 = std::array<uint8_t, 32>;

/// Compute deterministic SHA-256 digest of raw bytes (cross-platform identical).
Digest32 slab_sha256(const uint8_t *data, size_t len);

/// Convert 32-byte digest <-> lowercase 64-char hex.
std::string digest32_to_hex(const Digest32 &d);
bool hex_to_digest32(const std::string &hex, Digest32 *out);

/// Compute domain-separated Merkle leaf hash: SHA256(0x00 || le64(index) || cid[32]).
Digest32 merkle_leaf_hash(uint64_t chunk_index, const Digest32 &chunk_cid);

/// Compute domain-separated Merkle internal node hash: SHA256(0x01 || left || right).
Digest32 merkle_node_hash(const Digest32 &left, const Digest32 &right);

/// Constant empty-node sentinel hash: SHA256(0x02).
Digest32 merkle_empty_hash();

/// Build full binary Merkle tree levels from chunk CIDs.
/// levels[0] = leaf hashes, levels.back()[0] = root_cid.
std::vector<std::vector<Digest32>> build_merkle_tree(const std::vector<Digest32> &chunk_cids);

}  // namespace plyfs_env
