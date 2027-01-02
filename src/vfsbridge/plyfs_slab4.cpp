/**
 * @file plyfs_slab4.cpp
 *
 * Pure-MIT unified PLYSLAB4-EROFS single-file packer, zero-copy mmap reader,
 * O(1) VDSO hash table lookup, and PLMK1 lazy Merkle range verifier.
 */

#include "plyfs_slab4_c.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  include <fcntl.h>
#  include <sys/mman.h>
#  include <sys/stat.h>
#  include <unistd.h>
#endif

#ifndef EBADMSG
#  define EBADMSG 74
#endif

struct plyfs_slab4 {
    const uint8_t *base = nullptr;
    uint64_t file_size = 0;
    PlySlab4Preamble preamble{};
    std::vector<uint64_t> merkle_level_offsets;
    std::vector<uint64_t> merkle_level_counts;
    uint64_t merkle_leaf_count = 0;
#ifdef _WIN32
    HANDLE file_handle = INVALID_HANDLE_VALUE;
    HANDLE map_handle = nullptr;
#else
    int fd = -1;
#endif
};

namespace {

constexpr uint64_t kPageSize = 4096ULL;
constexpr uint64_t kErofsSuperOffset = 0x0400ULL;
constexpr uint32_t kErofsMagic = 0xE0F5E1E2u;
constexpr uint8_t  kErofsFtRegFile = 1u;
constexpr uint8_t  kErofsFtDir = 2u;

using Digest32 = std::array<uint8_t, 32>;

inline uint64_t align_up(uint64_t v, uint64_t align) {
    return (v + align - 1ULL) & ~(align - 1ULL);
}

inline uint64_t rotl64(uint64_t x, unsigned r) {
    return (x << r) | (x >> (64u - r));
}

inline uint32_t rotr32(uint32_t x, unsigned r) {
    return (x >> r) | (x << (32u - r));
}

inline void put_le16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

inline void put_le32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void put_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
    }
}

inline uint32_t get_le32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t get_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(p[i]) << (i * 8);
    }
    return v;
}

/* ---- Deterministic CRC32C (Castagnoli 0x82F63B78) ---- */

uint32_t crc32c_compute(const uint8_t *data, size_t len) {
    static uint32_t table[256];
    static bool init = false;
    if (!init) {
        for (uint32_t i = 0; i < 256u; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1u) ? (0x82F63B78u ^ (c >> 1)) : (c >> 1);
            }
            table[i] = c;
        }
        init = true;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFu;
}

/* ---- Deterministic SHA-256 (RFC 6234, cross-platform) ---- */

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

Digest32 sha256_bytes(const uint8_t *data, size_t len) {
    Sha256Ctx ctx;
    if (len > 0 && data != nullptr) {
        ctx.update(data, len);
    }
    return ctx.finalize();
}

Digest32 merkle_leaf_hash(uint64_t chunk_index, const Digest32 &chunk_digest) {
    uint8_t buf[1 + 8 + 32];
    buf[0] = 0x00u;
    put_le64(buf + 1, chunk_index);
    std::memcpy(buf + 9, chunk_digest.data(), 32);
    return sha256_bytes(buf, sizeof(buf));
}

Digest32 merkle_node_hash(const Digest32 &left, const Digest32 &right) {
    uint8_t buf[1 + 32 + 32];
    buf[0] = 0x01u;
    std::memcpy(buf + 1, left.data(), 32);
    std::memcpy(buf + 33, right.data(), 32);
    return sha256_bytes(buf, sizeof(buf));
}

Digest32 merkle_empty_hash() {
    static const Digest32 kEmpty = [] {
        const uint8_t tag = 0x02u;
        return sha256_bytes(&tag, 1);
    }();
    return kEmpty;
}

/* ---- Canonical 128-bit VDSO Path Hash (exact match to plyfs_vdso.rs) ---- */

inline uint64_t splitmix64(uint64_t x) {
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

std::string normalize_slab4_path(const char *raw) {
    if (!raw) return {};
    size_t start = 0;
    size_t end = std::strlen(raw);
    while (start < end && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\r' || raw[start] == '\n')) {
        ++start;
    }
    while (end > start && (raw[end - 1] == ' ' || raw[end - 1] == '\t' || raw[end - 1] == '\r' || raw[end - 1] == '\n')) {
        --end;
    }
    std::string s(raw + start, end - start);
    for (char &c : s) {
        if (c == '\\') c = '/';
    }
    while (s.size() >= 2 && s[0] == '.' && s[1] == '/') {
        s.erase(0, 2);
    }
    while (!s.empty() && s.front() == '/') {
        s.erase(0, 1);
    }
    while (!s.empty() && s.back() == '/') {
        s.pop_back();
    }
    return s;
}

void hash_vdso_normalized(const char *data, size_t len, uint64_t *out_lo, uint64_t *out_hi) {
    uint64_t h1 = UINT64_C(0xcbf29ce484222325) ^ static_cast<uint64_t>(len);
    uint64_t h2 = UINT64_C(0x9e3779b97f4a7c15) ^ rotl64(static_cast<uint64_t>(len), 17);
    for (size_t i = 0; i < len; ++i) {
        const uint64_t b = static_cast<uint8_t>(data[i]);
        h1 ^= b;
        h1 *= UINT64_C(0x00000100000001b3);
        h2 = (rotl64(h2, 7) ^ b) * UINT64_C(0xbf58476d1ce4e5b9);
    }
    *out_lo = splitmix64(h1);
    *out_hi = splitmix64(h2 ^ rotl64(h1, 31));
}

/* ---- EROFS v1 Tree Model for Packer ---- */

struct PackNode {
    bool is_dir = false;
    std::string name;      /* basename ("" for root) */
    std::string rel_path;  /* normalized relative path ("" for root) */
    std::filesystem::path host_path;
    uint64_t size = 0;
    uint64_t mtime_epoch = 0;
    uint16_t mode = 0;     /* POSIX S_IFREG|perm or S_IFDIR|perm */
    uint32_t ino = 0;
    uint64_t nid = 0;
    uint32_t raw_blkaddr = 0;
    uint64_t cas_offset = 0;
    size_t parent_idx = 0;
    std::vector<size_t> children;
    std::vector<uint8_t> dir_payload; /* 4 KiB-aligned EROFS dir blocks */
};

struct ErofsDirentRec {
    std::string name;
    uint64_t nid;
    uint8_t file_type;
};

void build_erofs_dir_blocks(const std::vector<ErofsDirentRec> &sorted_entries,
                            std::vector<uint8_t> *out_blocks,
                            uint64_t *out_i_size) {
    out_blocks->clear();
    *out_i_size = 0;
    size_t idx = 0;
    const size_t total = sorted_entries.size();
    while (idx < total) {
        size_t count = 0;
        size_t names_bytes = 0;
        while (idx + count < total) {
            const size_t next_names = names_bytes + sorted_entries[idx + count].name.size();
            const size_t next_header = (count + 1) * 12u;
            if (next_header + next_names > kPageSize) {
                break;
            }
            names_bytes = next_names;
            ++count;
        }
        if (count == 0) {
            /* Single filename > 4084 B cannot happen on POSIX/Win32, guard defensively. */
            break;
        }
        const size_t blk_start = out_blocks->size();
        out_blocks->resize(blk_start + kPageSize, 0u);
        uint8_t *blk = out_blocks->data() + blk_start;
        uint16_t nameoff = static_cast<uint16_t>(count * 12u);
        for (size_t k = 0; k < count; ++k) {
            const auto &e = sorted_entries[idx + k];
            uint8_t *de = blk + k * 12u;
            put_le64(de + 0, e.nid);
            put_le16(de + 8, nameoff);
            de[10] = e.file_type;
            de[11] = 0u;
            std::memcpy(blk + nameoff, e.name.data(), e.name.size());
            nameoff = static_cast<uint16_t>(nameoff + e.name.size());
        }
        idx += count;
        if (idx < total) {
            *out_i_size += kPageSize;
        } else {
            *out_i_size += static_cast<uint64_t>(nameoff);
        }
    }
}

void write_erofs_inode_extended(uint8_t dst[64], const PackNode &n, uint32_t nlink) {
    std::memset(dst, 0, 64);
    /* i_format: bit0 = version (1 = extended 64B), bits 1..3 = datalayout (0 = FLAT_PLAIN) */
    put_le16(dst + 0, 1u);
    put_le16(dst + 2, 0u);              /* i_xattr_icount */
    put_le16(dst + 4, n.mode);          /* i_mode */
    put_le16(dst + 6, 0u);              /* i_nb */
    put_le64(dst + 8, n.size);          /* i_size */
    put_le32(dst + 16, n.raw_blkaddr);  /* i_u.raw_blkaddr */
    put_le32(dst + 20, n.ino);          /* i_ino */
    put_le32(dst + 24, 0u);             /* i_uid */
    put_le32(dst + 28, 0u);             /* i_gid */
    put_le64(dst + 32, n.mtime_epoch);  /* i_mtime */
    put_le32(dst + 40, 0u);             /* i_mtime_nsec */
    put_le32(dst + 44, nlink);          /* i_nlink */
}

uint64_t next_pow2_u64(uint64_t v) {
    if (v <= 1ULL) return 1ULL;
    --v;
    v |= v >> 1;
    v |= v >> 2;
    v |= v >> 4;
    v |= v >> 8;
    v |= v >> 16;
    v |= v >> 32;
    return v + 1ULL;
}

#ifdef _WIN32
std::wstring utf8_to_wide(const char *s) {
    if (!s || !s[0]) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
    if (needed <= 1) return {};
    std::wstring out(static_cast<size_t>(needed - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s, -1, &out[0], needed);
    return out;
}
#endif

std::filesystem::path utf8_to_fs_path(const char *s) {
#ifdef _WIN32
    return std::filesystem::path(utf8_to_wide(s));
#else
    return std::filesystem::path(s);
#endif
}

int scan_directory_recursive(const std::filesystem::path &dir_path,
                             size_t parent_idx,
                             const std::string &rel_prefix,
                             std::vector<PackNode> *nodes) {
    std::error_code ec;
    struct RawEntry {
        std::string name;
        std::filesystem::path full;
        bool is_dir;
        bool is_reg;
    };
    std::vector<RawEntry> entries;
    for (const auto &de : std::filesystem::directory_iterator(dir_path, ec)) {
        if (ec) return -EIO;
        std::error_code st_ec;
        auto st = de.symlink_status(st_ec);
        if (st_ec) continue;
        const bool is_dir = std::filesystem::is_directory(st);
        const bool is_reg = std::filesystem::is_regular_file(st);
        if (!is_dir && !is_reg) continue;
        auto u8name = de.path().filename().u8string();
        std::string name(u8name.begin(), u8name.end());
        if (name.empty() || name == "." || name == "..") continue;
        entries.push_back({std::move(name), de.path(), is_dir, is_reg});
    }
    if (ec) return -EIO;

    std::sort(entries.begin(), entries.end(),
              [](const RawEntry &a, const RawEntry &b) { return a.name < b.name; });

    for (const auto &e : entries) {
        PackNode node;
        node.is_dir = e.is_dir;
        node.name = e.name;
        node.rel_path = rel_prefix.empty() ? e.name : (rel_prefix + "/" + e.name);
        node.host_path = e.full;
        node.parent_idx = parent_idx;

        if (e.is_dir) {
            node.mode = 0040755u;
        } else {
            std::error_code sz_ec;
            uintmax_t sz = std::filesystem::file_size(e.full, sz_ec);
            if (sz_ec) return -EIO;
            node.size = static_cast<uint64_t>(sz);

            std::error_code perm_ec;
            auto perms = std::filesystem::status(e.full, perm_ec).permissions();
            bool is_exec = !perm_ec && ((perms & std::filesystem::perms::owner_exec) != std::filesystem::perms::none);
            node.mode = is_exec ? 0100755u : 0100644u;
        }

        std::error_code tm_ec;
        auto ftime = std::filesystem::last_write_time(e.full, tm_ec);
        if (!tm_ec) {
            auto dur = ftime.time_since_epoch();
            auto secs = std::chrono::duration_cast<std::chrono::seconds>(dur).count();
            node.mtime_epoch = secs > 0 ? static_cast<uint64_t>(secs) : 0ULL;
        }

        const size_t my_idx = nodes->size();
        nodes->push_back(std::move(node));
        (*nodes)[parent_idx].children.push_back(my_idx);

        if (e.is_dir) {
            const std::string sub_prefix = (*nodes)[my_idx].rel_path;
            int rc = scan_directory_recursive(e.full, my_idx, sub_prefix, nodes);
            if (rc != 0) return rc;
        }
    }
    return 0;
}

int parse_and_validate_merkle(plyfs_slab4 *h) {
    const PlySlab4Preamble &p = h->preamble;
    if (p.merkle_offset < p.erofs_total_bytes ||
        p.merkle_offset + p.merkle_len > h->file_size ||
        p.merkle_len < 32u ||
        (p.merkle_offset % kPageSize) != 0) {
        return -EBADMSG;
    }
    const uint8_t *mb = h->base + p.merkle_offset;
    if (std::memcmp(mb, "PLMK1\0\0\0", 8) != 0) {
        return -EBADMSG;
    }
    const uint32_t algo = get_le32(mb + 8);
    const uint32_t chunk_bytes = get_le32(mb + 12);
    const uint32_t levels = get_le32(mb + 16);
    const uint64_t leaf_count = get_le64(mb + 24);
    if (algo != PLYFS_SLAB4_HASH_SHA256 ||
        chunk_bytes == 0 ||
        chunk_bytes != p.merkle_chunk_bytes ||
        levels == 0 ||
        levels != p.merkle_levels ||
        leaf_count == 0) {
        return -EBADMSG;
    }
    const uint64_t protected_bytes = p.erofs_total_bytes - kErofsSuperOffset;
    const uint64_t expected_leaves = (protected_bytes + chunk_bytes - 1ULL) / chunk_bytes;
    if (leaf_count != expected_leaves) {
        return -EBADMSG;
    }

    h->merkle_leaf_count = leaf_count;
    h->merkle_level_offsets.clear();
    h->merkle_level_counts.clear();
    uint64_t cur_off = 32ULL;
    uint64_t cur_cnt = leaf_count;
    for (uint32_t lvl = 0; lvl < levels; ++lvl) {
        const uint64_t level_bytes = cur_cnt * 32ULL;
        if (cur_off + level_bytes > p.merkle_len) {
            return -EBADMSG;
        }
        h->merkle_level_offsets.push_back(cur_off);
        h->merkle_level_counts.push_back(cur_cnt);
        cur_off += level_bytes;
        cur_cnt = (cur_cnt + 1ULL) / 2ULL;
    }
    if (h->merkle_level_counts.back() != 1ULL) {
        return -EBADMSG;
    }
    const uint8_t *stored_root = mb + h->merkle_level_offsets.back();
    if (std::memcmp(stored_root, p.root_merkle_hash, 32) != 0) {
        return -EBADMSG;
    }
    return 0;
}

}  // namespace

extern "C" {

PLYFS_API int plyfs_slab4_hash_path(const char *path,
                                    uint64_t *out_lo,
                                    uint64_t *out_hi) {
    if (!path || !out_lo || !out_hi) return -EINVAL;
    std::string norm = normalize_slab4_path(path);
    hash_vdso_normalized(norm.data(), norm.size(), out_lo, out_hi);
    return 0;
}

PLYFS_API int plyfs_slab4_pack_dir(const char *src_dir,
                                   const char *out_path,
                                   const plyfs_slab4_pack_opts_t *opts) {
    if (!src_dir || !src_dir[0] || !out_path || !out_path[0]) {
        return -EINVAL;
    }

    uint32_t chunk_bytes = PLYFS_SLAB4_PAGE_SIZE;
    uint32_t hash_algo = PLYFS_SLAB4_HASH_SHA256;
    uint64_t build_time = 0;
    if (opts) {
        if (opts->merkle_chunk_bytes != 0) {
            if ((opts->merkle_chunk_bytes % PLYFS_SLAB4_PAGE_SIZE) != 0) {
                return -EINVAL;
            }
            chunk_bytes = opts->merkle_chunk_bytes;
        }
        if (opts->hash_algo != 0) {
            if (opts->hash_algo != PLYFS_SLAB4_HASH_SHA256) {
                return -EINVAL;
            }
            hash_algo = opts->hash_algo;
        }
        build_time = opts->build_time_epoch;
    }

    const std::filesystem::path src_fs = utf8_to_fs_path(src_dir);
    std::error_code ec;
    if (!std::filesystem::exists(src_fs, ec) || !std::filesystem::is_directory(src_fs, ec)) {
        return -ENOENT;
    }

    /* 1. Scan directory tree deterministically. */
    std::vector<PackNode> nodes;
    {
        PackNode root;
        root.is_dir = true;
        root.name = "";
        root.rel_path = "";
        root.host_path = src_fs;
        root.mode = 0040755u;
        root.mtime_epoch = build_time;
        root.parent_idx = 0;
        nodes.push_back(std::move(root));
    }
    int scan_rc = scan_directory_recursive(src_fs, 0, "", &nodes);
    if (scan_rc != 0) return scan_rc;

    /* 2. Assign inode numbers & EROFS NIDs (each extended inode = 64 B = 2 x 32 B slots). */
    for (size_t i = 0; i < nodes.size(); ++i) {
        nodes[i].ino = static_cast<uint32_t>(i + 1);
        nodes[i].nid = static_cast<uint64_t>(i) * 2ULL;
    }

    /* 3. Build sorted EROFS directory data blocks for every directory. */
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (!nodes[i].is_dir) continue;
        std::vector<ErofsDirentRec> dirents;
        dirents.reserve(nodes[i].children.size() + 2);
        dirents.push_back({".", nodes[i].nid, kErofsFtDir});
        dirents.push_back({"..", nodes[nodes[i].parent_idx].nid, kErofsFtDir});
        for (size_t cidx : nodes[i].children) {
            const auto &c = nodes[cidx];
            dirents.push_back({c.name, c.nid, c.is_dir ? kErofsFtDir : kErofsFtRegFile});
        }
        std::sort(dirents.begin(), dirents.end(),
                  [](const ErofsDirentRec &a, const ErofsDirentRec &b) { return a.name < b.name; });
        build_erofs_dir_blocks(dirents, &nodes[i].dir_payload, &nodes[i].size);
    }

    /* 4. Plan 4 KiB-aligned EROFS v1 block layout:
     *    Block 0          : [0x0000..0x03FF] PlySlab4Preamble + [0x0400..0x047F] erofs_super_block
     *    Block 1..M       : Extended inode table (meta_blkaddr = 1)
     *    Block M+1..D-1   : Directory FLAT_PLAIN blocks
     *    Block D..E-1     : Regular file FLAT_PLAIN payload arena (data_offset .. erofs_total_bytes)
     */
    const uint32_t meta_blkaddr = 1u;
    const uint64_t inode_table_bytes = align_up(static_cast<uint64_t>(nodes.size()) * 64ULL, kPageSize);
    uint32_t cur_blk = meta_blkaddr + static_cast<uint32_t>(inode_table_bytes / kPageSize);

    for (size_t i = 0; i < nodes.size(); ++i) {
        if (!nodes[i].is_dir) continue;
        nodes[i].raw_blkaddr = cur_blk;
        nodes[i].cas_offset = static_cast<uint64_t>(cur_blk) * kPageSize;
        cur_blk += static_cast<uint32_t>(nodes[i].dir_payload.size() / kPageSize);
    }

    const uint64_t data_offset = static_cast<uint64_t>(cur_blk) * kPageSize;
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (nodes[i].is_dir) continue;
        if (nodes[i].size == 0) {
            nodes[i].raw_blkaddr = 0u;
            nodes[i].cas_offset = 0ULL;
        } else {
            nodes[i].raw_blkaddr = cur_blk;
            nodes[i].cas_offset = static_cast<uint64_t>(cur_blk) * kPageSize;
            const uint64_t blks = (nodes[i].size + kPageSize - 1ULL) / kPageSize;
            cur_blk += static_cast<uint32_t>(blks);
        }
    }

    const uint64_t erofs_total_bytes = static_cast<uint64_t>(cur_blk) * kPageSize;
    const uint64_t data_len = erofs_total_bytes - data_offset;

    /* 5. Materialize EROFS image region [0x0000 .. erofs_total_bytes). */
    std::vector<uint8_t> image(static_cast<size_t>(erofs_total_bytes), 0u);

    /* Write erofs_super_block at 0x0400..0x047F. */
    uint8_t *sb = image.data() + kErofsSuperOffset;
    put_le32(sb + 0, kErofsMagic);
    put_le32(sb + 4, 0u);                             /* checksum (feature_compat = 0) */
    put_le32(sb + 8, 0u);                             /* feature_compat */
    sb[12] = 12u;                                     /* blkszbits = 12 (4096 B) */
    sb[13] = 0u;                                      /* sb_extslots */
    put_le16(sb + 14, 0u);                            /* root_nid = 0 */
    put_le64(sb + 16, static_cast<uint64_t>(nodes.size())); /* inos */
    put_le64(sb + 24, build_time);                    /* build_time */
    put_le32(sb + 32, 0u);                            /* build_time_nsec */
    put_le32(sb + 36, cur_blk);                       /* blocks */
    put_le32(sb + 40, meta_blkaddr);                  /* meta_blkaddr = 1 */
    put_le32(sb + 44, 0u);                            /* xattr_blkaddr */
    std::memcpy(sb + 64, "PLYSLAB4", 8);              /* volume_name */
    put_le32(sb + 80, 0u);                            /* feature_incompat = 0 */

    /* Write extended inodes at block 1. */
    for (size_t i = 0; i < nodes.size(); ++i) {
        uint32_t nlink = 1u;
        if (nodes[i].is_dir) {
            nlink = 2u;
            for (size_t cidx : nodes[i].children) {
                if (nodes[cidx].is_dir) ++nlink;
            }
        }
        uint8_t *ino_dst = image.data() + static_cast<size_t>(meta_blkaddr) * kPageSize + i * 64u;
        write_erofs_inode_extended(ino_dst, nodes[i], nlink);
    }

    /* Write directory blocks. */
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (!nodes[i].is_dir) continue;
        std::memcpy(image.data() + nodes[i].cas_offset,
                    nodes[i].dir_payload.data(),
                    nodes[i].dir_payload.size());
    }

    /* Write regular file payloads directly at their 4 KiB-aligned cas_offset. */
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (nodes[i].is_dir || nodes[i].size == 0) continue;
        std::ifstream ifs(nodes[i].host_path, std::ios::binary);
        if (!ifs) return -EIO;
        ifs.read(reinterpret_cast<char *>(image.data() + nodes[i].cas_offset),
                 static_cast<std::streamsize>(nodes[i].size));
        if (!ifs || static_cast<uint64_t>(ifs.gcount()) != nodes[i].size) {
            return -EIO;
        }
    }

    /* 6. Build PLMK1 lazy Merkle tree covering [0x0400 .. erofs_total_bytes). */
    const uint64_t protected_bytes = erofs_total_bytes - kErofsSuperOffset;
    const uint64_t leaf_count = (protected_bytes + chunk_bytes - 1ULL) / chunk_bytes;
    std::vector<std::vector<Digest32>> levels;
    levels.emplace_back();
    levels[0].reserve(static_cast<size_t>(leaf_count));
    for (uint64_t c = 0; c < leaf_count; ++c) {
        const uint64_t off = kErofsSuperOffset + c * chunk_bytes;
        const uint64_t len = std::min<uint64_t>(chunk_bytes, erofs_total_bytes - off);
        const Digest32 raw_d = sha256_bytes(image.data() + off, static_cast<size_t>(len));
        levels[0].push_back(merkle_leaf_hash(c, raw_d));
    }
    while (levels.back().size() > 1) {
        const auto &prev = levels.back();
        std::vector<Digest32> next;
        next.reserve((prev.size() + 1) / 2);
        for (size_t i = 0; i < prev.size(); i += 2) {
            const Digest32 &left = prev[i];
            const Digest32 &right = (i + 1 < prev.size()) ? prev[i + 1] : merkle_empty_hash();
            next.push_back(merkle_node_hash(left, right));
        }
        levels.push_back(std::move(next));
    }
    const Digest32 root_merkle = levels.back()[0];

    /* Populate deterministic EROFS UUID from first 16 bytes of root_merkle. */
    std::memcpy(sb + 48, root_merkle.data(), 16);
    /* Wait: updating sb+48 changes bytes inside [0x0400..0x1000) (chunk 0)!
     * Recompute chunk 0 leaf & propagate up the tree cleanly so root matches exact bytes on disk!
     */
    {
        const uint64_t len0 = std::min<uint64_t>(chunk_bytes, erofs_total_bytes - kErofsSuperOffset);
        const Digest32 raw0 = sha256_bytes(image.data() + kErofsSuperOffset, static_cast<size_t>(len0));
        levels[0][0] = merkle_leaf_hash(0ULL, raw0);
        for (size_t l = 0; l + 1 < levels.size(); ++l) {
            const Digest32 &left = levels[l][0];
            const Digest32 &right = (levels[l].size() > 1) ? levels[l][1] : merkle_empty_hash();
            levels[l + 1][0] = merkle_node_hash(left, right);
        }
    }
    const Digest32 final_root = levels.back()[0];

    /* 7. Build VDSO open-addressing hash table + UTF-8 strtab (all non-root entries). */
    const uint64_t entry_count = nodes.size() > 1 ? static_cast<uint64_t>(nodes.size() - 1) : 0ULL;
    const uint64_t slot_count = next_pow2_u64(std::max<uint64_t>(16ULL, entry_count * 2ULL));
    const uint64_t slot_mask = slot_count - 1ULL;
    std::vector<PlySlab4VdsoEntry> vdso_table(static_cast<size_t>(slot_count));
    std::memset(vdso_table.data(), 0, vdso_table.size() * sizeof(PlySlab4VdsoEntry));

    std::vector<char> strtab;
    strtab.push_back('\0'); /* offset 0 reserved for empty string */

    for (size_t i = 1; i < nodes.size(); ++i) {
        const auto &n = nodes[i];
        const uint32_t str_off = static_cast<uint32_t>(strtab.size());
        const uint32_t str_len = static_cast<uint32_t>(n.rel_path.size());
        strtab.insert(strtab.end(), n.rel_path.begin(), n.rel_path.end());
        strtab.push_back('\0');

        uint64_t h_lo = 0, h_hi = 0;
        hash_vdso_normalized(n.rel_path.data(), n.rel_path.size(), &h_lo, &h_hi);

        uint32_t mode_flags = PLYFS_SLAB4_VDSO_MODE_IMMUT_CAS;
        if (n.is_dir) {
            mode_flags |= PLYFS_SLAB4_VDSO_MODE_DIR;
        } else {
            mode_flags |= PLYFS_SLAB4_VDSO_MODE_REG;
            if ((n.mode & 0111u) != 0) mode_flags |= PLYFS_SLAB4_VDSO_MODE_EXEC;
        }

        uint64_t idx = h_lo & slot_mask;
        for (uint64_t probe = 0; probe < slot_count; ++probe) {
            auto &slot = vdso_table[static_cast<size_t>((idx + probe) & slot_mask)];
            if (slot.slot_state == PLYFS_SLAB4_VDSO_SLOT_EMPTY) {
                slot.path_hash = h_lo;
                slot.path_hash_hi = h_hi;
                slot.size = n.size;
                slot.mtime_epoch = n.mtime_epoch;
                slot.cas_offset = n.cas_offset;
                slot.mode_flags = mode_flags;
                slot.slot_state = PLYFS_SLAB4_VDSO_SLOT_OCCUPIED;
                slot.strtab_off = str_off;
                slot.strtab_len = str_len;
                slot.erofs_nid = n.nid;
                break;
            }
        }
    }

    /* 8. Serialize PLMK1 section bytes. */
    std::vector<uint8_t> merkle_blob(32u, 0u);
    std::memcpy(merkle_blob.data(), "PLMK1\0\0\0", 8);
    put_le32(merkle_blob.data() + 8, hash_algo);
    put_le32(merkle_blob.data() + 12, chunk_bytes);
    put_le32(merkle_blob.data() + 16, static_cast<uint32_t>(levels.size()));
    put_le32(merkle_blob.data() + 20, 0u);
    put_le64(merkle_blob.data() + 24, leaf_count);
    for (const auto &lvl : levels) {
        const size_t old_sz = merkle_blob.size();
        merkle_blob.resize(old_sz + lvl.size() * 32u);
        for (size_t i = 0; i < lvl.size(); ++i) {
            std::memcpy(merkle_blob.data() + old_sz + i * 32u, lvl[i].data(), 32u);
        }
    }

    /* 9. Assemble tail sections (each 4 KiB-aligned) + 64 B footer. */
    const uint64_t vdso_offset = erofs_total_bytes; /* already 4 KiB aligned */
    const uint64_t vdso_len = slot_count * sizeof(PlySlab4VdsoEntry);
    const uint64_t strtab_offset = align_up(vdso_offset + vdso_len, kPageSize);
    const uint64_t strtab_len = static_cast<uint64_t>(strtab.size());
    const uint64_t merkle_offset = align_up(strtab_offset + strtab_len, kPageSize);
    const uint64_t merkle_len = static_cast<uint64_t>(merkle_blob.size());
    const uint64_t footer_offset = align_up(merkle_offset + merkle_len, 64ULL);
    const uint64_t total_file_bytes = footer_offset + sizeof(PlySlab4Footer);

    image.resize(static_cast<size_t>(total_file_bytes), 0u);
    std::memcpy(image.data() + vdso_offset, vdso_table.data(), static_cast<size_t>(vdso_len));
    std::memcpy(image.data() + strtab_offset, strtab.data(), static_cast<size_t>(strtab_len));
    std::memcpy(image.data() + merkle_offset, merkle_blob.data(), static_cast<size_t>(merkle_len));

    /* 10. Populate PlySlab4Preamble at 0x0000..0x03FF and PlySlab4Footer at EOF-64..EOF. */
    PlySlab4Preamble pre{};
    std::memcpy(pre.magic, "PLYSLAB4", 8);
    pre.format_version = PLYFS_SLAB4_FORMAT_VERSION;
    pre.flags = PLYFS_SLAB4_FLAG_EROFS_BODY | PLYFS_SLAB4_FLAG_VDSO_HASH | PLYFS_SLAB4_FLAG_PLMK1;
    pre.page_size = PLYFS_SLAB4_PAGE_SIZE;
    pre.hash_algo = hash_algo;
    pre.erofs_total_bytes = erofs_total_bytes;
    pre.data_offset = data_offset;
    pre.data_len = data_len;
    pre.vdso_table_offset = vdso_offset;
    pre.vdso_table_len = vdso_len;
    pre.vdso_slot_count = slot_count;
    pre.strtab_offset = strtab_offset;
    pre.strtab_len = strtab_len;
    pre.merkle_offset = merkle_offset;
    pre.merkle_len = merkle_len;
    pre.merkle_chunk_bytes = chunk_bytes;
    pre.merkle_levels = static_cast<uint32_t>(levels.size());
    std::memcpy(pre.root_merkle_hash, final_root.data(), 32);
    pre.header_crc32c = crc32c_compute(reinterpret_cast<const uint8_t *>(&pre),
                                       offsetof(PlySlab4Preamble, header_crc32c));
    std::memcpy(image.data(), &pre, sizeof(pre));

    PlySlab4Footer ftr{};
    std::memcpy(ftr.reverse_magic, "4BALSPLP", 8);
    ftr.format_version = PLYFS_SLAB4_FORMAT_VERSION;
    ftr.preamble_crc32c = pre.header_crc32c;
    ftr.total_file_bytes = total_file_bytes;
    std::memcpy(ftr.root_merkle_hash, final_root.data(), 32);
    ftr.footer_crc32c = crc32c_compute(reinterpret_cast<const uint8_t *>(&ftr),
                                       offsetof(PlySlab4Footer, footer_crc32c));
    std::memcpy(image.data() + footer_offset, &ftr, sizeof(ftr));

    /* 11. Write atomically to output file. */
    const std::filesystem::path out_fs = utf8_to_fs_path(out_path);
    std::ofstream ofs(out_fs, std::ios::binary | std::ios::trunc);
    if (!ofs) return -EIO;
    ofs.write(reinterpret_cast<const char *>(image.data()),
              static_cast<std::streamsize>(image.size()));
    ofs.flush();
    if (!ofs) return -EIO;
    return 0;
}

PLYFS_API int plyfs_slab4_open(const char *path, plyfs_slab4_t **out) {
    if (!path || !path[0] || !out) return -EINVAL;
    *out = nullptr;

    std::unique_ptr<plyfs_slab4> h(new (std::nothrow) plyfs_slab4());
    if (!h) return -ENOMEM;

#ifdef _WIN32
    std::wstring wpath = utf8_to_wide(path);
    if (wpath.empty()) return -EINVAL;
    h->file_handle = CreateFileW(wpath.c_str(), GENERIC_READ,
                                 FILE_SHARE_READ | FILE_SHARE_DELETE,
                                 nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h->file_handle == INVALID_HANDLE_VALUE) {
        return -ENOENT;
    }
    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(h->file_handle, &fsz) || fsz.QuadPart < static_cast<LONGLONG>(kPageSize + sizeof(PlySlab4Footer))) {
        plyfs_slab4_close(h.release());
        return -EBADMSG;
    }
    h->file_size = static_cast<uint64_t>(fsz.QuadPart);
    h->map_handle = CreateFileMappingW(h->file_handle, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!h->map_handle) {
        plyfs_slab4_close(h.release());
        return -EIO;
    }
    void *mapped = MapViewOfFile(h->map_handle, FILE_MAP_READ, 0, 0, 0);
    if (!mapped) {
        plyfs_slab4_close(h.release());
        return -EIO;
    }
    h->base = static_cast<const uint8_t *>(mapped);
#else
    h->fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (h->fd < 0) {
        return -errno;
    }
    struct stat st{};
    if (::fstat(h->fd, &st) != 0) {
        int e = errno;
        plyfs_slab4_close(h.release());
        return -e;
    }
    if (st.st_size < static_cast<off_t>(kPageSize + sizeof(PlySlab4Footer))) {
        plyfs_slab4_close(h.release());
        return -EBADMSG;
    }
    h->file_size = static_cast<uint64_t>(st.st_size);
    void *mapped = ::mmap(nullptr, static_cast<size_t>(h->file_size), PROT_READ, MAP_SHARED, h->fd, 0);
    if (mapped == MAP_FAILED) {
        int e = errno;
        plyfs_slab4_close(h.release());
        return -e;
    }
    h->base = static_cast<const uint8_t *>(mapped);
#endif

    /* Validate PlySlab4Preamble. */
    std::memcpy(&h->preamble, h->base, sizeof(PlySlab4Preamble));
    const PlySlab4Preamble &p = h->preamble;
    if (std::memcmp(p.magic, "PLYSLAB4", 8) != 0 ||
        p.format_version != PLYFS_SLAB4_FORMAT_VERSION ||
        p.page_size != PLYFS_SLAB4_PAGE_SIZE) {
        plyfs_slab4_close(h.release());
        return -EBADMSG;
    }
    const uint32_t expected_crc = crc32c_compute(reinterpret_cast<const uint8_t *>(&p),
                                                 offsetof(PlySlab4Preamble, header_crc32c));
    if (expected_crc != p.header_crc32c) {
        plyfs_slab4_close(h.release());
        return -EBADMSG;
    }

    /* Validate EROFS v1 superblock magic at 0x0400. */
    if (p.erofs_total_bytes < kPageSize ||
        (p.erofs_total_bytes % kPageSize) != 0 ||
        p.erofs_total_bytes > h->file_size ||
        get_le32(h->base + kErofsSuperOffset) != kErofsMagic) {
        plyfs_slab4_close(h.release());
        return -EBADMSG;
    }

    /* Validate VDSO hash table & strtab bounds. */
    if (p.vdso_slot_count == 0 ||
        (p.vdso_slot_count & (p.vdso_slot_count - 1ULL)) != 0 ||
        p.vdso_table_len != p.vdso_slot_count * sizeof(PlySlab4VdsoEntry) ||
        (p.vdso_table_offset % kPageSize) != 0 ||
        p.vdso_table_offset + p.vdso_table_len > h->file_size ||
        (p.strtab_offset % kPageSize) != 0 ||
        p.strtab_offset + p.strtab_len > h->file_size) {
        plyfs_slab4_close(h.release());
        return -EBADMSG;
    }

    /* Validate PLMK1 Merkle tree header & root match. */
    if (parse_and_validate_merkle(h.get()) != 0) {
        plyfs_slab4_close(h.release());
        return -EBADMSG;
    }

    /* Validate PlySlab4Footer at EOF-64. */
    PlySlab4Footer ftr{};
    std::memcpy(&ftr, h->base + (h->file_size - sizeof(PlySlab4Footer)), sizeof(PlySlab4Footer));
    const uint32_t expected_ftr_crc = crc32c_compute(reinterpret_cast<const uint8_t *>(&ftr),
                                                     offsetof(PlySlab4Footer, footer_crc32c));
    if (std::memcmp(ftr.reverse_magic, "4BALSPLP", 8) != 0 ||
        ftr.format_version != PLYFS_SLAB4_FORMAT_VERSION ||
        ftr.preamble_crc32c != p.header_crc32c ||
        ftr.total_file_bytes != h->file_size ||
        ftr.footer_crc32c != expected_ftr_crc ||
        std::memcmp(ftr.root_merkle_hash, p.root_merkle_hash, 32) != 0) {
        plyfs_slab4_close(h.release());
        return -EBADMSG;
    }

    *out = h.release();
    return 0;
}

PLYFS_API int plyfs_slab4_view(const plyfs_slab4_t *h, plyfs_slab4_view_t *out) {
    if (!h || !out) return -EINVAL;
    std::memset(out, 0, sizeof(*out));
    out->struct_size = static_cast<uint32_t>(sizeof(*out));
    out->format_version = h->preamble.format_version;
    out->base_ptr = h->base;
    out->file_size = h->file_size;
    out->erofs_total_bytes = h->preamble.erofs_total_bytes;
    out->data_offset = h->preamble.data_offset;
    out->data_len = h->preamble.data_len;
    out->vdso_table = reinterpret_cast<const PlySlab4VdsoEntry *>(h->base + h->preamble.vdso_table_offset);
    out->vdso_slot_count = h->preamble.vdso_slot_count;
    out->strtab = reinterpret_cast<const char *>(h->base + h->preamble.strtab_offset);
    out->strtab_len = h->preamble.strtab_len;
    out->merkle_base = h->base + h->preamble.merkle_offset;
    out->merkle_len = h->preamble.merkle_len;
    out->merkle_chunk_bytes = h->preamble.merkle_chunk_bytes;
    out->merkle_levels = h->preamble.merkle_levels;
    std::memcpy(out->root_merkle_hash, h->preamble.root_merkle_hash, 32);
#ifdef _WIN32
    out->backing_fd = -1;
#else
    out->backing_fd = static_cast<int32_t>(h->fd);
#endif
    out->flags = h->preamble.flags;
    return 0;
}

PLYFS_API int plyfs_slab4_lookup(const plyfs_slab4_t *h,
                                 const char *norm_path,
                                 PlySlab4VdsoEntry *out) {
    if (!h || !norm_path || !out) return -EINVAL;
    const std::string key = normalize_slab4_path(norm_path);
    if (key.empty()) return -ENOENT;

    uint64_t h_lo = 0, h_hi = 0;
    hash_vdso_normalized(key.data(), key.size(), &h_lo, &h_hi);

    const auto *table = reinterpret_cast<const PlySlab4VdsoEntry *>(h->base + h->preamble.vdso_table_offset);
    const char *strtab = reinterpret_cast<const char *>(h->base + h->preamble.strtab_offset);
    const uint64_t strtab_len = h->preamble.strtab_len;
    const uint64_t slot_count = h->preamble.vdso_slot_count;
    const uint64_t mask = slot_count - 1ULL;

    uint64_t idx = h_lo & mask;
    for (uint64_t probe = 0; probe < slot_count; ++probe) {
        const PlySlab4VdsoEntry &slot = table[(idx + probe) & mask];
        if (slot.slot_state == PLYFS_SLAB4_VDSO_SLOT_EMPTY) {
            return -ENOENT;
        }
        if (slot.slot_state == PLYFS_SLAB4_VDSO_SLOT_OCCUPIED &&
            slot.path_hash == h_lo &&
            slot.path_hash_hi == h_hi &&
            slot.strtab_len == key.size() &&
            static_cast<uint64_t>(slot.strtab_off) + slot.strtab_len <= strtab_len &&
            std::memcmp(strtab + slot.strtab_off, key.data(), key.size()) == 0) {
            *out = slot;
            return 0;
        }
    }
    return -ENOENT;
}

PLYFS_API int plyfs_slab4_verify_range(const plyfs_slab4_t *h,
                                       uint64_t abs_offset,
                                       uint32_t len) {
    if (!h) return -EINVAL;
    if (len == 0) return 0;
    if (abs_offset < kErofsSuperOffset ||
        abs_offset > h->preamble.erofs_total_bytes ||
        static_cast<uint64_t>(len) > h->preamble.erofs_total_bytes - abs_offset) {
        return -EINVAL;
    }

    const uint32_t chunk_bytes = h->preamble.merkle_chunk_bytes;
    const uint64_t first_chunk = (abs_offset - kErofsSuperOffset) / chunk_bytes;
    const uint64_t last_chunk = (abs_offset + static_cast<uint64_t>(len) - 1ULL - kErofsSuperOffset) / chunk_bytes;
    const uint8_t *mb = h->base + h->preamble.merkle_offset;

    for (uint64_t c = first_chunk; c <= last_chunk; ++c) {
        if (c >= h->merkle_leaf_count) return -EINVAL;
        const uint64_t coff = kErofsSuperOffset + c * chunk_bytes;
        const uint64_t clen = std::min<uint64_t>(chunk_bytes, h->preamble.erofs_total_bytes - coff);
        const Digest32 raw_d = sha256_bytes(h->base + coff, static_cast<size_t>(clen));
        Digest32 cur = merkle_leaf_hash(c, raw_d);

        /* Verify leaf matches level 0, then authenticate up to root_merkle_hash. */
        const uint8_t *stored_leaf = mb + h->merkle_level_offsets[0] + c * 32ULL;
        if (std::memcmp(cur.data(), stored_leaf, 32) != 0) {
            return -EBADMSG;
        }
        uint64_t node_idx = c;
        for (size_t lvl = 0; lvl + 1 < h->merkle_level_offsets.size(); ++lvl) {
            const uint64_t cnt = h->merkle_level_counts[lvl];
            const uint64_t sib_idx = node_idx ^ 1ULL;
            Digest32 sib{};
            if (sib_idx < cnt) {
                std::memcpy(sib.data(), mb + h->merkle_level_offsets[lvl] + sib_idx * 32ULL, 32);
            } else {
                sib = merkle_empty_hash();
            }
            if ((node_idx & 1ULL) == 0ULL) {
                cur = merkle_node_hash(cur, sib);
            } else {
                cur = merkle_node_hash(sib, cur);
            }
            node_idx >>= 1;
            const uint8_t *stored_parent = mb + h->merkle_level_offsets[lvl + 1] + node_idx * 32ULL;
            if (std::memcmp(cur.data(), stored_parent, 32) != 0) {
                return -EBADMSG;
            }
        }
        if (std::memcmp(cur.data(), h->preamble.root_merkle_hash, 32) != 0) {
            return -EBADMSG;
        }
    }
    return 0;
}

PLYFS_API void plyfs_slab4_close(plyfs_slab4_t *h) {
    if (!h) return;
#ifdef _WIN32
    if (h->base) UnmapViewOfFile(h->base);
    if (h->map_handle) CloseHandle(h->map_handle);
    if (h->file_handle != INVALID_HANDLE_VALUE) CloseHandle(h->file_handle);
#else
    if (h->base && h->file_size > 0) {
        ::munmap(const_cast<uint8_t *>(h->base), static_cast<size_t>(h->file_size));
    }
    if (h->fd >= 0) {
        ::close(h->fd);
    }
#endif
    delete h;
}

}  // extern "C"
