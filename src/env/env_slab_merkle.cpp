#include "env_slab_merkle.h"
#include "env_cas.h"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <set>

#ifdef _WIN32
#include <malloc.h>
#endif

struct plyfs_slab_view {
    uint8_t *aligned_buf = nullptr;
    uint64_t logical_bytes = 0;
    uint64_t aligned_bytes = 0;
    uint64_t unique_chunks = 0;
    plyfs_env::Digest32 root_cid{};
    std::vector<plyfs_env::Digest32> chunk_cids;
    std::vector<std::vector<plyfs_env::Digest32>> merkle_levels;
};

namespace plyfs_env {

namespace {

constexpr uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

struct Sha256Ctx {
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    uint64_t total_len = 0;
    uint8_t buf[64]{};
    size_t buf_len = 0;

    void compress(const uint8_t block[64]) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + kSha256K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

    void update(const uint8_t *data, size_t len) {
        total_len += len;
        size_t off = 0;
        if (buf_len > 0) {
            size_t take = std::min(64 - buf_len, len);
            std::memcpy(buf + buf_len, data, take);
            buf_len += take;
            off += take;
            if (buf_len == 64) {
                compress(buf);
                buf_len = 0;
            }
        }
        while (off + 64 <= len) {
            compress(data + off);
            off += 64;
        }
        if (off < len) {
            buf_len = len - off;
            std::memcpy(buf, data + off, buf_len);
        }
    }

    Digest32 finalize() {
        uint64_t bit_len = total_len * 8ULL;
        uint8_t pad = 0x80u;
        update(&pad, 1);
        uint8_t zero = 0;
        while (buf_len != 56) update(&zero, 1);
        uint8_t len_be[8];
        for (int i = 0; i < 8; ++i) {
            len_be[i] = static_cast<uint8_t>((bit_len >> (56 - i * 8)) & 0xFFu);
        }
        update(len_be, 8);
        Digest32 out{};
        for (int i = 0; i < 8; ++i) {
            out[i * 4 + 0] = static_cast<uint8_t>((state[i] >> 24) & 0xFFu);
            out[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xFFu);
            out[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xFFu);
            out[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xFFu);
        }
        return out;
    }
};

uint8_t *alloc_aligned_64k(size_t bytes) {
    if (bytes == 0) return nullptr;
    size_t aligned = ((bytes + PLYFS_SLAB_ALIGN_BYTES - 1u) / PLYFS_SLAB_ALIGN_BYTES) *
                     PLYFS_SLAB_ALIGN_BYTES;
#ifdef _WIN32
    void *p = _aligned_malloc(aligned, PLYFS_SLAB_ALIGN_BYTES);
    if (!p) return nullptr;
#else
    void *p = nullptr;
    if (posix_memalign(&p, PLYFS_SLAB_ALIGN_BYTES, aligned) != 0 || !p) {
        return nullptr;
    }
#endif
    std::memset(p, 0, aligned);
    return static_cast<uint8_t *>(p);
}

void free_aligned_64k(uint8_t *p) {
    if (!p) return;
#ifdef _WIN32
    _aligned_free(p);
#else
    std::free(p);
#endif
}

int open_slab_internal(const char *store_root,
                       const uint8_t root_cid[32],
                       bool hydrate_bytes,
                       plyfs_slab_view_t **out_view) {
    if (!store_root || !root_cid || !out_view) return -EINVAL;
    *out_view = nullptr;

    Digest32 expected_root{};
    std::memcpy(expected_root.data(), root_cid, 32);
    std::string root_hex = digest32_to_hex(expected_root);

    std::optional<Json> manifest_opt;
    try {
        manifest_opt = cas_get_manifest(fs::path(store_root), "slab64k", root_hex);
    } catch (...) {
        return -EIO;
    }
    if (!manifest_opt.has_value() || !manifest_opt->is_object()) {
        return -ENOENT;
    }
    const Json &m = *manifest_opt;
    const Json *ver = m.get("version");
    const Json *cbytes = m.get("chunk_bytes");
    const Json *cids_ptr = m.get("chunk_cids");
    if (!ver || !cbytes || !cids_ptr ||
        ver->as_int(0) != 1 ||
        cbytes->as_int(0) != static_cast<int64_t>(PLYFS_SLAB_CHUNK_BYTES) ||
        !cids_ptr->is_array()) {
        return -EBADMSG;
    }

    const auto &arr = cids_ptr->as_array();
    std::vector<Digest32> chunk_cids;
    chunk_cids.reserve(arr.size());
    std::set<Digest32> uniq;
    for (const auto &item : arr) {
        if (!item.is_string()) return -EBADMSG;
        Digest32 d{};
        if (!hex_to_digest32(item.as_string(), &d)) return -EBADMSG;
        chunk_cids.push_back(d);
        uniq.insert(d);
    }

    auto levels = build_merkle_tree(chunk_cids);
    const Digest32 computed_root = levels.empty() ? merkle_empty_hash() : levels.back()[0];
    if (computed_root != expected_root) {
        return -EBADMSG;
    }

    const Json *lptr = m.get("logical_bytes");
    int64_t logical_i64 = lptr ? lptr->as_int(-1) : -1;
    if (logical_i64 < 0) return -EBADMSG;
    uint64_t logical_bytes = static_cast<uint64_t>(logical_i64);
    uint64_t max_logical = static_cast<uint64_t>(chunk_cids.size()) * PLYFS_SLAB_CHUNK_BYTES;
    if (logical_bytes > max_logical) return -EBADMSG;

    auto *view = new (std::nothrow) plyfs_slab_view();
    if (!view) return -ENOMEM;

    view->logical_bytes = logical_bytes;
    view->aligned_bytes =
        ((logical_bytes + PLYFS_SLAB_ALIGN_BYTES - 1u) / PLYFS_SLAB_ALIGN_BYTES) *
        PLYFS_SLAB_ALIGN_BYTES;
    view->unique_chunks = static_cast<uint64_t>(uniq.size());
    view->root_cid = expected_root;
    view->chunk_cids = std::move(chunk_cids);
    view->merkle_levels = std::move(levels);

    if (hydrate_bytes && logical_bytes > 0) {
        view->aligned_buf = alloc_aligned_64k(static_cast<size_t>(view->aligned_bytes));
        if (!view->aligned_buf) {
            delete view;
            return -ENOMEM;
        }
        const fs::path root_path(store_root);
        for (size_t i = 0; i < view->chunk_cids.size(); ++i) {
            std::string hex = digest32_to_hex(view->chunk_cids[i]);
            std::string blob;
            try {
                blob = cas_get_bytes(root_path, hex, /*verify_sha256=*/true);
            } catch (...) {
                plyfs_snapshot_close(view);
                return -EBADMSG;
            }
            uint64_t chunk_off = static_cast<uint64_t>(i) * PLYFS_SLAB_CHUNK_BYTES;
            uint64_t expected_len = std::min<uint64_t>(PLYFS_SLAB_CHUNK_BYTES, logical_bytes - chunk_off);
            if (blob.size() != static_cast<size_t>(expected_len)) {
                plyfs_snapshot_close(view);
                return -EBADMSG;
            }
            std::memcpy(view->aligned_buf + chunk_off, blob.data(), blob.size());
        }
    }

    *out_view = view;
    return 0;
}

int verify_proof_steps(const uint8_t root_cid[32],
                       uint64_t chunk_index,
                       const uint8_t chunk_cid[32],
                       const plyfs_merkle_proof_t *proof,
                       uint32_t *out_steps) {
    if (!root_cid || !chunk_cid || !proof) return -EINVAL;
    if (proof->depth > PLYFS_SLAB_MAX_MERKLE_DEPTH) return -EINVAL;
    if (proof->total_chunks == 0 || chunk_index >= proof->total_chunks) return -EBADMSG;
    if (proof->chunk_index != chunk_index) return -EBADMSG;

    Digest32 cid{};
    std::memcpy(cid.data(), chunk_cid, 32);
    Digest32 cur = merkle_leaf_hash(chunk_index, cid);
    uint64_t idx = chunk_index;
    uint32_t steps = 0;

    for (uint32_t lvl = 0; lvl < proof->depth; ++lvl) {
        Digest32 sib{};
        std::memcpy(sib.data(), proof->siblings[lvl], 32);
        if ((idx & 1ULL) == 0ULL) {
            cur = merkle_node_hash(cur, sib);
        } else {
            cur = merkle_node_hash(sib, cur);
        }
        idx >>= 1ULL;
        ++steps;
    }
    if (out_steps) *out_steps += steps;

    if (std::memcmp(cur.data(), root_cid, 32) != 0) {
        return -EBADMSG;
    }
    return 0;
}

}  // namespace

Digest32 slab_sha256(const uint8_t *data, size_t len) {
    Sha256Ctx ctx;
    if (data && len > 0) ctx.update(data, len);
    return ctx.finalize();
}

std::string digest32_to_hex(const Digest32 &d) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(64, '0');
    for (size_t i = 0; i < 32; ++i) {
        out[i * 2 + 0] = kHex[(d[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = kHex[d[i] & 0x0Fu];
    }
    return out;
}

bool hex_to_digest32(const std::string &hex, Digest32 *out) {
    if (!out || hex.size() != 64) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < 32; ++i) {
        int hi = nibble(hex[i * 2]);
        int lo = nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        (*out)[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

Digest32 merkle_leaf_hash(uint64_t chunk_index, const Digest32 &chunk_cid) {
    uint8_t buf[1 + 8 + 32];
    buf[0] = 0x00u;
    for (int i = 0; i < 8; ++i) {
        buf[1 + i] = static_cast<uint8_t>((chunk_index >> (i * 8)) & 0xFFu);
    }
    std::memcpy(buf + 9, chunk_cid.data(), 32);
    return slab_sha256(buf, sizeof(buf));
}

Digest32 merkle_node_hash(const Digest32 &left, const Digest32 &right) {
    uint8_t buf[1 + 32 + 32];
    buf[0] = 0x01u;
    std::memcpy(buf + 1, left.data(), 32);
    std::memcpy(buf + 33, right.data(), 32);
    return slab_sha256(buf, sizeof(buf));
}

Digest32 merkle_empty_hash() {
    static const Digest32 kEmpty = []() {
        const uint8_t tag = 0x02u;
        return slab_sha256(&tag, 1);
    }();
    return kEmpty;
}

std::vector<std::vector<Digest32>> build_merkle_tree(const std::vector<Digest32> &chunk_cids) {
    std::vector<std::vector<Digest32>> levels;
    if (chunk_cids.empty()) {
        return levels;
    }

    std::vector<Digest32> leaves;
    leaves.reserve(chunk_cids.size());
    for (size_t i = 0; i < chunk_cids.size(); ++i) {
        leaves.push_back(merkle_leaf_hash(static_cast<uint64_t>(i), chunk_cids[i]));
    }
    levels.push_back(std::move(leaves));

    const Digest32 empty = merkle_empty_hash();
    while (levels.back().size() > 1) {
        const auto &prev = levels.back();
        std::vector<Digest32> next;
        next.reserve((prev.size() + 1u) / 2u);
        for (size_t i = 0; i < prev.size(); i += 2) {
            const Digest32 &left = prev[i];
            const Digest32 &right = (i + 1 < prev.size()) ? prev[i + 1] : empty;
            next.push_back(merkle_node_hash(left, right));
        }
        levels.push_back(std::move(next));
    }
    return levels;
}

}  // namespace plyfs_env

extern "C" {

int plyfs_snapshot_create_from_bytes(const char *store_root,
                                     const uint8_t *data,
                                     size_t len,
                                     uint8_t out_root_cid[32]) {
    if (!store_root || !out_root_cid) return -EINVAL;
    if (len > 0 && !data) return -EINVAL;

    const plyfs_env::fs::path root_path(store_root);
    std::vector<plyfs_env::Digest32> chunk_cids;
    std::set<plyfs_env::Digest32> seen;

    size_t off = 0;
    while (off < len) {
        size_t take = std::min<size_t>(PLYFS_SLAB_CHUNK_BYTES, len - off);
        plyfs_env::Digest32 cid = plyfs_env::slab_sha256(data + off, take);
        if (seen.insert(cid).second) {
            try {
                (void)plyfs_env::cas_put_bytes(root_path, data + off, take);
            } catch (...) {
                return -EIO;
            }
        }
        chunk_cids.push_back(cid);
        off += take;
    }

    auto levels = plyfs_env::build_merkle_tree(chunk_cids);
    const plyfs_env::Digest32 root = levels.empty() ? plyfs_env::merkle_empty_hash() : levels.back()[0];
    std::string root_hex = plyfs_env::digest32_to_hex(root);

    plyfs_env::Json::Array cids_json;
    cids_json.reserve(chunk_cids.size());
    for (const auto &c : chunk_cids) {
        cids_json.push_back(plyfs_env::Json(plyfs_env::digest32_to_hex(c)));
    }
    plyfs_env::Json manifest = plyfs_env::Json::object();
    manifest.set("version", plyfs_env::Json(static_cast<int64_t>(1)));
    manifest.set("chunk_bytes", plyfs_env::Json(static_cast<int64_t>(PLYFS_SLAB_CHUNK_BYTES)));
    manifest.set("logical_bytes", plyfs_env::Json(static_cast<int64_t>(len)));
    manifest.set("unique_chunks", plyfs_env::Json(static_cast<int64_t>(seen.size())));
    manifest.set("root_cid", plyfs_env::Json(root_hex));
    manifest.set("chunk_cids", plyfs_env::Json(std::move(cids_json)));
    try {
        plyfs_env::cas_put_manifest(root_path, "slab64k", root_hex, manifest);
    } catch (...) {
        return -EIO;
    }
    std::memcpy(out_root_cid, root.data(), 32);
    return 0;
}

int plyfs_snapshot_create_from_cids(const char *store_root,
                                    const uint8_t (*chunk_cids)[32],
                                    uint64_t chunk_count,
                                    uint64_t logical_bytes,
                                    uint8_t out_root_cid[32]) {
    if (!store_root || !out_root_cid) return -EINVAL;
    if (chunk_count > 0 && !chunk_cids) return -EINVAL;
    if (logical_bytes > chunk_count * PLYFS_SLAB_CHUNK_BYTES) return -EINVAL;

    std::vector<plyfs_env::Digest32> cids;
    cids.reserve(static_cast<size_t>(chunk_count));
    std::set<plyfs_env::Digest32> uniq;
    for (uint64_t i = 0; i < chunk_count; ++i) {
        plyfs_env::Digest32 d{};
        std::memcpy(d.data(), chunk_cids[i], 32);
        cids.push_back(d);
        uniq.insert(d);
    }

    auto levels = plyfs_env::build_merkle_tree(cids);
    const plyfs_env::Digest32 root = levels.empty() ? plyfs_env::merkle_empty_hash() : levels.back()[0];
    std::string root_hex = plyfs_env::digest32_to_hex(root);

    plyfs_env::Json::Array cids_json;
    cids_json.reserve(cids.size());
    for (const auto &c : cids) {
        cids_json.push_back(plyfs_env::Json(plyfs_env::digest32_to_hex(c)));
    }
    plyfs_env::Json manifest = plyfs_env::Json::object();
    manifest.set("version", plyfs_env::Json(static_cast<int64_t>(1)));
    manifest.set("chunk_bytes", plyfs_env::Json(static_cast<int64_t>(PLYFS_SLAB_CHUNK_BYTES)));
    manifest.set("logical_bytes", plyfs_env::Json(static_cast<int64_t>(logical_bytes)));
    manifest.set("unique_chunks", plyfs_env::Json(static_cast<int64_t>(uniq.size())));
    manifest.set("root_cid", plyfs_env::Json(root_hex));
    manifest.set("chunk_cids", plyfs_env::Json(std::move(cids_json)));
    try {
        plyfs_env::cas_put_manifest(plyfs_env::fs::path(store_root), "slab64k", root_hex, manifest);
    } catch (...) {
        return -EIO;
    }
    std::memcpy(out_root_cid, root.data(), 32);
    return 0;
}

int plyfs_snapshot_open_aligned_64k(const char *store_root,
                                    const uint8_t root_cid[32],
                                    plyfs_slab_view_t **out_view) {
    return plyfs_env::open_slab_internal(store_root, root_cid, /*hydrate_bytes=*/true, out_view);
}

int plyfs_snapshot_open_merkle_index(const char *store_root,
                                     const uint8_t root_cid[32],
                                     plyfs_slab_view_t **out_view) {
    return plyfs_env::open_slab_internal(store_root, root_cid, /*hydrate_bytes=*/false, out_view);
}

void plyfs_snapshot_close(plyfs_slab_view_t *view) {
    if (!view) return;
    plyfs_env::free_aligned_64k(view->aligned_buf);
    view->aligned_buf = nullptr;
    delete view;
}

const uint8_t *plyfs_slab_data(const plyfs_slab_view_t *view) {
    return view ? view->aligned_buf : nullptr;
}

int plyfs_slab_get_stats(const plyfs_slab_view_t *view, plyfs_slab_stats_t *out_stats) {
    if (!view || !out_stats) return -EINVAL;
    out_stats->logical_bytes = view->logical_bytes;
    out_stats->aligned_bytes = view->aligned_bytes;
    out_stats->logical_chunks = static_cast<uint64_t>(view->chunk_cids.size());
    out_stats->unique_chunks = view->unique_chunks;
    out_stats->merkle_depth =
        view->merkle_levels.empty() ? 0ULL : static_cast<uint64_t>(view->merkle_levels.size() - 1u);
    std::memcpy(out_stats->root_cid, view->root_cid.data(), 32);
    return 0;
}

int plyfs_slab_get_chunk_cid(const plyfs_slab_view_t *view,
                             uint64_t chunk_index,
                             uint8_t out_cid[32]) {
    if (!view || !out_cid) return -EINVAL;
    if (chunk_index >= view->chunk_cids.size()) return -ENOENT;
    std::memcpy(out_cid, view->chunk_cids[static_cast<size_t>(chunk_index)].data(), 32);
    return 0;
}

int plyfs_slab_generate_proof(const plyfs_slab_view_t *view,
                              uint64_t chunk_index,
                              plyfs_merkle_proof_t *out_proof) {
    if (!view || !out_proof) return -EINVAL;
    if (chunk_index >= view->chunk_cids.size() || view->merkle_levels.empty()) return -ENOENT;
    size_t depth = view->merkle_levels.size() - 1u;
    if (depth > PLYFS_SLAB_MAX_MERKLE_DEPTH) return -ERANGE;

    std::memset(out_proof, 0, sizeof(*out_proof));
    out_proof->chunk_index = chunk_index;
    out_proof->total_chunks = static_cast<uint64_t>(view->chunk_cids.size());
    out_proof->depth = static_cast<uint32_t>(depth);

    const plyfs_env::Digest32 empty = plyfs_env::merkle_empty_hash();
    uint64_t idx = chunk_index;
    for (size_t lvl = 0; lvl < depth; ++lvl) {
        const auto &nodes = view->merkle_levels[lvl];
        uint64_t sib_idx = idx ^ 1ULL;
        const plyfs_env::Digest32 &sib =
            (sib_idx < nodes.size()) ? nodes[static_cast<size_t>(sib_idx)] : empty;
        std::memcpy(out_proof->siblings[lvl], sib.data(), 32);
        idx >>= 1ULL;
    }
    return 0;
}

int plyfs_slab_verify_proof(const uint8_t root_cid[32],
                            uint64_t chunk_index,
                            const uint8_t chunk_cid[32],
                            const plyfs_merkle_proof_t *proof) {
    return plyfs_env::verify_proof_steps(root_cid, chunk_index, chunk_cid, proof, nullptr);
}

int plyfs_verify_readset_merkle(const uint8_t base_root[32],
                                const plyfs_readset_entry_t *entries,
                                size_t entry_count,
                                const plyfs_slab_view_t *current_view,
                                const uint8_t current_root[32],
                                plyfs_conflict_mask_t *out_mask) {
    if (!base_root || !current_view || !current_root || !out_mask) return -EINVAL;
    if (entry_count > 0 && (!entries || !out_mask->bits)) return -EINVAL;
    size_t needed_words = (entry_count + 63u) / 64u;
    if (out_mask->word_count < needed_words) return -ERANGE;

    if (needed_words > 0) {
        std::memset(out_mask->bits, 0, needed_words * sizeof(uint64_t));
    }
    out_mask->entry_count = entry_count;
    out_mask->conflict_count = 0;
    out_mask->merkle_steps = 0;
    out_mask->reserved = 0;

    for (size_t i = 0; i < entry_count; ++i) {
        const plyfs_readset_entry_t &e = entries[i];
        bool conflict = false;

        // 1. Optional base_proof validation against base_root (prevents forged read-sets).
        if (e.base_proof != nullptr) {
            if (plyfs_env::verify_proof_steps(
                    base_root, e.chunk_index, e.expected_cid, e.base_proof, &out_mask->merkle_steps) != 0) {
                conflict = true;
            }
        }

        // 2. O(log N) lookup and Merkle proof check against current_root.
        if (!conflict) {
            if (e.chunk_index >= current_view->chunk_cids.size()) {
                conflict = true;  // chunk deleted or snapshot truncated
            } else {
                const plyfs_env::Digest32 &cur_cid =
                    current_view->chunk_cids[static_cast<size_t>(e.chunk_index)];
                plyfs_merkle_proof_t cur_proof{};
                if (plyfs_slab_generate_proof(current_view, e.chunk_index, &cur_proof) != 0 ||
                    plyfs_env::verify_proof_steps(
                        current_root, e.chunk_index, cur_cid.data(), &cur_proof, &out_mask->merkle_steps) != 0) {
                    conflict = true;  // fail-closed if current_view doesn't authenticate current_root
                } else if (std::memcmp(cur_cid.data(), e.expected_cid, 32) != 0) {
                    conflict = true;  // dirty write / RAW conflict
                }
            }
        }

        if (conflict) {
            out_mask->bits[i / 64u] |= (1ULL << (i % 64u));
            ++out_mask->conflict_count;
        }
    }

    return 0;
}

}  // extern "C"
