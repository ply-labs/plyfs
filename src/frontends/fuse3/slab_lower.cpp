/**
 * @file slab_lower.cpp
 *
 * Pure-MIT read-only PLYSLAB3 LowerSource for Linux FUSE3 Overlay,
 * plus zero-dependency 64 KiB domain-separated SHA-256 Merkle Root
 * verification (`eager` full-file and `lazy` PLMK1 sidecar modes)
 * and directory-to-PLYSLAB3 packing.
 */

#include "slab_lower.h"

#include <plyfs/plyfs_path.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace plyfs_fuse {

namespace {

using Digest32 = std::array<uint8_t, 32>;

constexpr char kPlmkMagic[8] = {'P', 'L', 'M', 'K', '1', '\0', '\0', '\0'};
constexpr size_t kPlmkHeaderBytes = 8 + 8 + 8 + 8 + 32; // 64 bytes

constexpr uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

inline uint32_t rotr32(uint32_t x, unsigned n) noexcept {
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

    void compress(const uint8_t block[64]) noexcept {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   (static_cast<uint32_t>(block[i * 4 + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t t1 = h + S1 + ch + kSha256K[i] + w[i];
            const uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

    void update(const uint8_t *data, size_t len) noexcept {
        total_len += len;
        size_t off = 0;
        if (buf_len > 0) {
            const size_t take = std::min(64 - buf_len, len);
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

    Digest32 finalize() noexcept {
        const uint64_t bit_len = total_len * 8ULL;
        const uint8_t pad = 0x80u;
        update(&pad, 1);
        const uint8_t zero = 0;
        while (buf_len != 56) update(&zero, 1);
        uint8_t len_be[8];
        for (int i = 0; i < 8; ++i) {
            len_be[i] = static_cast<uint8_t>((bit_len >> (56 - i * 8)) & 0xFFu);
        }
        update(len_be, 8);
        Digest32 out{};
        for (int i = 0; i < 8; ++i) {
            out[static_cast<size_t>(i * 4 + 0)] = static_cast<uint8_t>((state[i] >> 24) & 0xFFu);
            out[static_cast<size_t>(i * 4 + 1)] = static_cast<uint8_t>((state[i] >> 16) & 0xFFu);
            out[static_cast<size_t>(i * 4 + 2)] = static_cast<uint8_t>((state[i] >> 8) & 0xFFu);
            out[static_cast<size_t>(i * 4 + 3)] = static_cast<uint8_t>(state[i] & 0xFFu);
        }
        return out;
    }
};

Digest32 sha256_bytes(const uint8_t *data, size_t len) noexcept {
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
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < 32; ++i) {
        const int hi = nib(hex[i * 2]);
        const int lo = nib(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        (*out)[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

Digest32 merkle_leaf_hash(uint64_t chunk_index, const Digest32 &chunk_cid) noexcept {
    uint8_t buf[1 + 8 + 32];
    buf[0] = 0x00u;
    for (int i = 0; i < 8; ++i) {
        buf[1 + i] = static_cast<uint8_t>((chunk_index >> (i * 8)) & 0xFFu);
    }
    std::memcpy(buf + 9, chunk_cid.data(), 32);
    return sha256_bytes(buf, sizeof(buf));
}

Digest32 merkle_node_hash(const Digest32 &left, const Digest32 &right) noexcept {
    uint8_t buf[1 + 32 + 32];
    buf[0] = 0x01u;
    std::memcpy(buf + 1, left.data(), 32);
    std::memcpy(buf + 33, right.data(), 32);
    return sha256_bytes(buf, sizeof(buf));
}

Digest32 merkle_empty_hash() noexcept {
    static const Digest32 kEmpty = []() {
        const uint8_t tag = 0x02u;
        return sha256_bytes(&tag, 1);
    }();
    return kEmpty;
}

Digest32 compute_merkle_root_from_cids(const std::vector<Digest32> &chunk_cids) {
    const Digest32 empty = merkle_empty_hash();
    if (chunk_cids.empty()) return empty;

    std::vector<Digest32> level;
    level.reserve(chunk_cids.size());
    for (size_t i = 0; i < chunk_cids.size(); ++i) {
        level.push_back(merkle_leaf_hash(static_cast<uint64_t>(i), chunk_cids[i]));
    }
    while (level.size() > 1) {
        std::vector<Digest32> next;
        next.reserve((level.size() + 1u) / 2u);
        for (size_t i = 0; i < level.size(); i += 2) {
            const Digest32 &left = level[i];
            const Digest32 &right = (i + 1 < level.size()) ? level[i + 1] : empty;
            next.push_back(merkle_node_hash(left, right));
        }
        level = std::move(next);
    }
    return level[0];
}

void put_le64(uint8_t *dst, uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
    }
}

uint64_t get_le64(const uint8_t *src) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(src[i]) << (i * 8);
    }
    return v;
}

bool read_exact_fd(int fd, void *buf, size_t len) {
    uint8_t *p = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::read(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool write_exact_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = static_cast<const uint8_t *>(buf);
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::write(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}

bool load_and_verify_merkle_sidecar(const std::string &sidecar_path,
                                    uint64_t expected_slab_bytes,
                                    const std::string &expected_root_hex,
                                    std::vector<Digest32> *chunk_cids_out,
                                    std::string *err_out) {
    const int fd = ::open(sidecar_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err_out) *err_out = "open merkle sidecar failed (" + sidecar_path + "): " + std::strerror(errno);
        return false;
    }

    uint8_t hdr[kPlmkHeaderBytes];
    if (!read_exact_fd(fd, hdr, sizeof(hdr))) {
        ::close(fd);
        if (err_out) *err_out = "truncated PLMK1 sidecar header: " + sidecar_path;
        return false;
    }
    if (std::memcmp(hdr, kPlmkMagic, 8) != 0) {
        ::close(fd);
        if (err_out) *err_out = "invalid PLMK1 sidecar magic: " + sidecar_path;
        return false;
    }
    const uint64_t file_size = get_le64(hdr + 8);
    const uint64_t chunk_size = get_le64(hdr + 16);
    const uint64_t num_chunks = get_le64(hdr + 24);
    Digest32 stored_root{};
    std::memcpy(stored_root.data(), hdr + 32, 32);

    if (chunk_size != kSlabMerkleChunkBytes) {
        ::close(fd);
        if (err_out) *err_out = "unexpected PLMK1 chunk_size in " + sidecar_path;
        return false;
    }
    if (file_size != expected_slab_bytes) {
        ::close(fd);
        if (err_out) *err_out = "PLMK1 sidecar file_size mismatch against .slab file";
        return false;
    }
    const uint64_t expected_chunks =
        (expected_slab_bytes == 0)
            ? 0ULL
            : ((expected_slab_bytes + kSlabMerkleChunkBytes - 1ULL) / kSlabMerkleChunkBytes);
    if (num_chunks != expected_chunks) {
        ::close(fd);
        if (err_out) *err_out = "PLMK1 sidecar chunk count mismatch";
        return false;
    }

    std::vector<Digest32> cids(static_cast<size_t>(num_chunks));
    if (num_chunks > 0) {
        if (!read_exact_fd(fd, cids.data(), static_cast<size_t>(num_chunks) * 32u)) {
            ::close(fd);
            if (err_out) *err_out = "truncated PLMK1 chunk CID table: " + sidecar_path;
            return false;
        }
    }
    ::close(fd);

    const Digest32 rebuilt_root = compute_merkle_root_from_cids(cids);
    const std::string rebuilt_hex = digest32_to_hex(rebuilt_root);
    const std::string stored_hex = digest32_to_hex(stored_root);

    if (rebuilt_hex != stored_hex) {
        if (err_out) *err_out = "PLMK1 sidecar internal Merkle tree mismatch (tampered sidecar)";
        return false;
    }
    if (rebuilt_hex != expected_root_hex) {
        if (err_out) {
            *err_out = "PLYSLAB3 Merkle root mismatch (PLMK1): expected " +
                       expected_root_hex + ", got " + rebuilt_hex;
        }
        return false;
    }

    *chunk_cids_out = std::move(cids);
    return true;
}

std::wstring utf8_to_wstring(const std::string &s) {
    std::wstring ws;
    ws.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char b0 = static_cast<unsigned char>(s[i]);
        uint32_t cp = b0;
        size_t adv = 1;
        if (b0 < 0x80u) {
            cp = b0;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            cp = ((b0 & 0x1Fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu);
            adv = 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            cp = ((b0 & 0x0Fu) << 12) |
                 ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(s[i + 2]) & 0x3Fu);
            adv = 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            cp = ((b0 & 0x07u) << 18) |
                 ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<unsigned char>(s[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(s[i + 3]) & 0x3Fu);
            adv = 4;
        }
        ws.push_back(static_cast<wchar_t>(cp));
        i += adv;
    }
    return ws;
}

std::string wstring_to_utf8(const std::wstring &ws) {
    std::string s;
    s.reserve(ws.size());
    for (wchar_t wc : ws) {
        const uint32_t cp = static_cast<uint32_t>(wc);
        if (cp < 0x80u) {
            s.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            s.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            s.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            s.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            s.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            s.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            s.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            s.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            s.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            s.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return s;
}

constexpr uint64_t kFiletimeEpochDiff100ns = 116444736000000000ULL;

struct timespec filetime_to_timespec(uint64_t ft) noexcept {
    struct timespec ts{};
    if (ft >= kFiletimeEpochDiff100ns) {
        const uint64_t u = ft - kFiletimeEpochDiff100ns;
        ts.tv_sec = static_cast<time_t>(u / 10000000ULL);
        ts.tv_nsec = static_cast<long>((u % 10000000ULL) * 100ULL);
    }
    return ts;
}

int64_t filetime_to_unix_ns(uint64_t ft) noexcept {
    if (ft < kFiletimeEpochDiff100ns) return 0;
    return static_cast<int64_t>((ft - kFiletimeEpochDiff100ns) * 100ULL);
}

uint64_t timespec_to_filetime(const struct timespec &ts) noexcept {
    if (ts.tv_sec < 0) return kFiletimeEpochDiff100ns;
    return kFiletimeEpochDiff100ns +
           static_cast<uint64_t>(ts.tv_sec) * 10000000ULL +
           static_cast<uint64_t>(ts.tv_nsec) / 100ULL;
}

uint64_t stable_ino(const std::string &path) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : path) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

int parse_fuse_segments(const char *fuse_path,
                        std::vector<std::string> *segs_out,
                        std::wstring *wpath_out) {
    if (!fuse_path || fuse_path[0] != '/') return -EINVAL;
    segs_out->clear();
    if (wpath_out) wpath_out->clear();

    const char *p = fuse_path;
    while (*p == '/') ++p;
    while (*p != '\0') {
        const char *start = p;
        while (*p != '\0' && *p != '/') {
            if (*p == '\\') return -EINVAL;
            ++p;
        }
        const size_t len = static_cast<size_t>(p - start);
        if (len > 0) {
            std::string seg(start, len);
            if (seg == "." || seg == "..") return -EACCES;
            segs_out->push_back(std::move(seg));
        }
        while (*p == '/') ++p;
    }

    if (wpath_out && !segs_out->empty()) {
        std::string joined;
        for (size_t i = 0; i < segs_out->size(); ++i) {
            if (i > 0) joined.push_back('\\');
            joined += (*segs_out)[i];
        }
        *wpath_out = utf8_to_wstring(joined);
    }
    return 0;
}

int neg_errno(int rc) noexcept {
    if (rc == 0) return 0;
    return rc > 0 ? -rc : rc;
}

bool pack_dir_recursive(::Backend *backend,
                        const std::string &host_dir,
                        const std::string &rel_prefix,
                        std::vector<uint8_t> *io_buf,
                        SlabPackSummary *summary,
                        std::string *err_out) {
    DIR *dp = ::opendir(host_dir.c_str());
    if (!dp) {
        if (err_out) *err_out = "opendir failed (" + host_dir + "): " + std::strerror(errno);
        return false;
    }

    std::vector<std::string> names;
    while (true) {
        errno = 0;
        struct dirent *de = ::readdir(dp);
        if (!de) {
            if (errno != 0) {
                const int e = errno;
                ::closedir(dp);
                if (err_out) *err_out = "readdir failed (" + host_dir + "): " + std::strerror(e);
                return false;
            }
            break;
        }
        const std::string name = de->d_name;
        if (name == "." || name == "..") continue;
        if (name.find('\\') != std::string::npos) continue;
        names.push_back(name);
    }
    ::closedir(dp);

    std::sort(names.begin(), names.end());

    for (const auto &name : names) {
        const std::string host_child = host_dir + "/" + name;
        const std::string rel_child = rel_prefix.empty() ? name : (rel_prefix + "\\" + name);
        const std::wstring wrel = utf8_to_wstring(rel_child);

        struct stat st{};
        if (::lstat(host_child.c_str(), &st) != 0) {
            if (err_out) *err_out = "lstat failed (" + host_child + "): " + std::strerror(errno);
            return false;
        }

        const uint64_t mtime_ft = timespec_to_filetime(st.st_mtim);
        const uint64_t atime_ft = timespec_to_filetime(st.st_atim);

        if (S_ISDIR(st.st_mode)) {
            const int mrc = backend->mkdir(wrel);
            if (mrc != 0 && mrc != EEXIST) {
                if (err_out) *err_out = "slab mkdir failed (" + rel_child + "): " + std::strerror(mrc);
                return false;
            }
            const uint32_t attrs = plyfs::slab_encode_posix_attrs(
                plyfs::kSlabAttrDirectory, static_cast<uint32_t>(st.st_mode & 07777u));
            (void)plyfs::slab_backend_set_attrs(
                backend, wrel, true, attrs, true, mtime_ft, true, atime_ft);
            summary->dir_count++;

            if (!pack_dir_recursive(backend, host_child, rel_child, io_buf, summary, err_out)) {
                return false;
            }
        } else if (S_ISLNK(st.st_mode)) {
            char lbuf[4096];
            const ssize_t ln = ::readlink(host_child.c_str(), lbuf, sizeof(lbuf) - 1);
            if (ln < 0) {
                if (err_out) *err_out = "readlink failed (" + host_child + "): " + std::strerror(errno);
                return false;
            }
            const std::string target(lbuf, static_cast<size_t>(ln));
            const int lrc = plyfs::slab_backend_create_symlink(backend, wrel, target);
            if (lrc != 0) {
                if (err_out) *err_out = "slab create_symlink failed (" + rel_child + "): " + std::strerror(lrc);
                return false;
            }
            summary->symlink_count++;
        } else if (S_ISREG(st.st_mode)) {
            const uint32_t attrs = plyfs::slab_encode_posix_attrs(
                plyfs::kSlabAttrArchive, static_cast<uint32_t>(st.st_mode & 07777u));
            FileHandle fh = nullptr;
            const int crc = backend->create(wrel, attrs, &fh);
            if (crc != 0 || !fh) {
                if (err_out) *err_out = "slab create failed (" + rel_child + "): " + std::strerror(crc ? crc : EIO);
                return false;
            }

            const int fd = ::open(host_child.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0) {
                const int e = errno;
                backend->close(fh);
                if (err_out) *err_out = "open failed (" + host_child + "): " + std::strerror(e);
                return false;
            }

            uint64_t offset = 0;
            while (true) {
                const ssize_t n = ::read(fd, io_buf->data(), io_buf->size());
                if (n < 0) {
                    if (errno == EINTR) continue;
                    const int e = errno;
                    ::close(fd);
                    backend->close(fh);
                    if (err_out) *err_out = "read failed (" + host_child + "): " + std::strerror(e);
                    return false;
                }
                if (n == 0) break;
                size_t written = 0;
                const int wrc = backend->write(fh, io_buf->data(), static_cast<size_t>(n), offset, &written);
                if (wrc != 0 || written != static_cast<size_t>(n)) {
                    ::close(fd);
                    backend->close(fh);
                    if (err_out) *err_out = "slab write failed (" + rel_child + "): " + std::strerror(wrc ? wrc : EIO);
                    return false;
                }
                offset += written;
            }
            ::close(fd);
            backend->close(fh);

            (void)plyfs::slab_backend_set_attrs(
                backend, wrel, true, attrs, true, mtime_ft, true, atime_ft);
            summary->file_count++;
            summary->raw_bytes += offset;
        }
    }
    return true;
}

} // namespace

bool normalize_hex64(const std::string &in, std::string *out_lower) {
    if (in.size() != 64) return false;
    std::string res;
    res.reserve(64);
    for (unsigned char c : in) {
        if (c >= '0' && c <= '9') {
            res.push_back(static_cast<char>(c));
        } else if (c >= 'a' && c <= 'f') {
            res.push_back(static_cast<char>(c));
        } else if (c >= 'A' && c <= 'F') {
            res.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            return false;
        }
    }
    if (out_lower) *out_lower = std::move(res);
    return true;
}

bool compute_file_merkle_root(const std::string &file_path,
                              std::string *merkle_root_hex_out,
                              uint64_t *file_bytes_out,
                              std::string *err_out,
                              std::vector<std::array<uint8_t, 32>> *chunk_cids_out) {
    if (!merkle_root_hex_out) {
        if (err_out) *err_out = "merkle_root_hex_out is null";
        return false;
    }
    const int fd = ::open(file_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err_out) *err_out = "open failed (" + file_path + "): " + std::strerror(errno);
        return false;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        const int e = errno;
        ::close(fd);
        if (err_out) *err_out = "not a regular file: " + file_path + (e ? (std::string(" (") + std::strerror(e) + ")") : "");
        return false;
    }

    const uint64_t total_size = static_cast<uint64_t>(st.st_size);
    if (file_bytes_out) *file_bytes_out = total_size;
    if (chunk_cids_out) chunk_cids_out->clear();

    if (total_size == 0) {
        ::close(fd);
        *merkle_root_hex_out = digest32_to_hex(merkle_empty_hash());
        return true;
    }

    const size_t num_chunks = static_cast<size_t>((total_size + kSlabMerkleChunkBytes - 1ULL) / kSlabMerkleChunkBytes);
    std::vector<Digest32> chunk_cids;
    chunk_cids.reserve(num_chunks);

    std::vector<uint8_t> buf(16u * static_cast<size_t>(kSlabMerkleChunkBytes));
    size_t carry = 0;

    while (true) {
        const ssize_t n = ::read(fd, buf.data() + carry, buf.size() - carry);
        if (n < 0) {
            if (errno == EINTR) continue;
            const int e = errno;
            ::close(fd);
            if (err_out) *err_out = "read failed (" + file_path + "): " + std::strerror(e);
            return false;
        }
        if (n == 0) {
            if (carry > 0) {
                chunk_cids.push_back(sha256_bytes(buf.data(), carry));
            }
            break;
        }
        const size_t avail = carry + static_cast<size_t>(n);
        size_t off = 0;
        while (off + kSlabMerkleChunkBytes <= avail) {
            chunk_cids.push_back(sha256_bytes(buf.data() + off, static_cast<size_t>(kSlabMerkleChunkBytes)));
            off += static_cast<size_t>(kSlabMerkleChunkBytes);
        }
        carry = avail - off;
        if (carry > 0 && off > 0) {
            std::memmove(buf.data(), buf.data() + off, carry);
        }
    }
    ::close(fd);

    const Digest32 root = compute_merkle_root_from_cids(chunk_cids);
    *merkle_root_hex_out = digest32_to_hex(root);
    if (chunk_cids_out) *chunk_cids_out = std::move(chunk_cids);
    return true;
}

bool write_merkle_sidecar(const std::string &sidecar_path,
                          uint64_t slab_file_bytes,
                          const std::vector<std::array<uint8_t, 32>> &chunk_cids,
                          const std::string &merkle_root_hex,
                          std::string *err_out) {
    Digest32 root{};
    if (!hex_to_digest32(merkle_root_hex, &root)) {
        if (err_out) *err_out = "invalid merkle_root_hex for sidecar";
        return false;
    }

    uint8_t hdr[kPlmkHeaderBytes];
    std::memcpy(hdr, kPlmkMagic, 8);
    put_le64(hdr + 8, slab_file_bytes);
    put_le64(hdr + 16, kSlabMerkleChunkBytes);
    put_le64(hdr + 24, static_cast<uint64_t>(chunk_cids.size()));
    std::memcpy(hdr + 32, root.data(), 32);

    const int fd = ::open(sidecar_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        if (err_out) *err_out = "open sidecar for write failed (" + sidecar_path + "): " + std::strerror(errno);
        return false;
    }
    bool ok = write_exact_fd(fd, hdr, sizeof(hdr));
    if (ok && !chunk_cids.empty()) {
        ok = write_exact_fd(fd, chunk_cids.data(), chunk_cids.size() * 32u);
    }
    if (::close(fd) != 0) ok = false;
    if (!ok) {
        ::unlink(sidecar_path.c_str());
        if (err_out) *err_out = "write PLMK1 sidecar failed: " + sidecar_path;
        return false;
    }
    return true;
}

bool pack_directory_to_slab(const std::string &src_dir,
                            const std::string &out_slab_path,
                            SlabPackSummary *summary_out,
                            std::string *err_out) {
    struct stat st{};
    if (::stat(src_dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        if (err_out) *err_out = "source is not a directory: " + src_dir;
        return false;
    }

    ::unlink(out_slab_path.c_str());

    std::unique_ptr<::Backend> backend =
        plyfs::make_slab_backend(utf8_to_wstring(out_slab_path));
    if (!backend) {
        if (err_out) *err_out = "failed to create slab backend at: " + out_slab_path;
        return false;
    }

    SlabPackSummary summary;
    std::vector<uint8_t> io_buf(1024u * 1024u);
    if (!pack_dir_recursive(backend.get(), src_dir, "", &io_buf, &summary, err_out)) {
        backend.reset();
        ::unlink(out_slab_path.c_str());
        return false;
    }

    if (!plyfs::slab_backend_write_footer(backend.get())) {
        backend.reset();
        if (err_out) *err_out = "failed to write PLYSLAB3 Tail Index Footer";
        return false;
    }
    (void)plyfs::slab_backend_sync(backend.get());

    plyfs::SlabStats stats{};
    if (plyfs::slab_backend_stats(backend.get(), &stats)) {
        summary.compressed_chunks = stats.compressed_chunks;
        summary.compressed_raw_bytes = stats.compressed_raw_bytes;
        summary.compressed_stored_bytes = stats.compressed_stored_bytes;
    }

    backend.reset();

    std::vector<Digest32> chunk_cids;
    if (!compute_file_merkle_root(out_slab_path, &summary.merkle_root_hex,
                                  &summary.slab_bytes, err_out, &chunk_cids)) {
        return false;
    }

    summary.merkle_sidecar_path = out_slab_path + ".merkle";
    if (!write_merkle_sidecar(summary.merkle_sidecar_path, summary.slab_bytes,
                              chunk_cids, summary.merkle_root_hex, err_out)) {
        return false;
    }

    if (summary_out) *summary_out = std::move(summary);
    return true;
}

SlabLowerSource::~SlabLowerSource() {
    close();
}

void SlabLowerSource::close() noexcept {
    {
        std::lock_guard<std::mutex> lk(handles_mu_);
        handles_.clear();
    }
    backend_.reset();
    if (merkle_slab_fd_ >= 0) {
        ::close(merkle_slab_fd_);
        merkle_slab_fd_ = -1;
    }
    merkle_lazy_active_ = false;
    merkle_chunk_cids_.clear();
    {
        std::lock_guard<std::mutex> lk(merkle_mu_);
        merkle_verified_chunks_.clear();
    }
    slab_path_.clear();
    verified_merkle_root_.clear();
    slab_file_size_ = 0;
    cached_stats_ = {};
}

bool SlabLowerSource::verify_slab_chunk(uint64_t chunk_index, std::string *err_out) const {
    if (!merkle_lazy_active_ || merkle_slab_fd_ < 0) {
        if (err_out) *err_out = "lazy Merkle verifier is not active";
        return false;
    }
    if (chunk_index >= merkle_chunk_cids_.size()) {
        if (err_out) *err_out = "chunk_index out of range";
        return false;
    }
    {
        std::lock_guard<std::mutex> lk(merkle_mu_);
        if (merkle_verified_chunks_[static_cast<size_t>(chunk_index)] != 0) {
            return true;
        }
    }

    const uint64_t offset = chunk_index * kSlabMerkleChunkBytes;
    const size_t expected_len = static_cast<size_t>(
        std::min<uint64_t>(kSlabMerkleChunkBytes, slab_file_size_ - offset));
    std::vector<uint8_t> buf(expected_len);
    size_t done = 0;
    while (done < expected_len) {
        const ssize_t n = ::pread(merkle_slab_fd_, buf.data() + done,
                                  expected_len - done,
                                  static_cast<off_t>(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            if (err_out) *err_out = std::string("pread chunk failed: ") + std::strerror(errno);
            return false;
        }
        if (n == 0) {
            if (err_out) *err_out = "unexpected EOF verifying slab chunk";
            return false;
        }
        done += static_cast<size_t>(n);
    }

    const Digest32 actual = sha256_bytes(buf.data(), expected_len);
    if (actual != merkle_chunk_cids_[static_cast<size_t>(chunk_index)]) {
        if (err_out) {
            *err_out = "PLYSLAB3 chunk " + std::to_string(chunk_index) +
                       " Merkle verification failed (data corrupted or tampered)";
        }
        return false;
    }

    {
        std::lock_guard<std::mutex> lk(merkle_mu_);
        merkle_verified_chunks_[static_cast<size_t>(chunk_index)] = 1;
    }
    return true;
}

bool SlabLowerSource::open(const std::string &slab_path,
                           const std::string &expected_merkle_root_hex,
                           std::string *err_out,
                           SlabMerkleMode merkle_mode) {
    close();

    struct stat st{};
    if (::stat(slab_path.c_str(), &st) != 0) {
        if (err_out) *err_out = "stat slab failed (" + slab_path + "): " + std::strerror(errno);
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        if (err_out) *err_out = "slab lower must be a regular .slab file: " + slab_path;
        return false;
    }
    slab_file_size_ = static_cast<uint64_t>(st.st_size);

    if (!expected_merkle_root_hex.empty()) {
        std::string norm_expected;
        if (!normalize_hex64(expected_merkle_root_hex, &norm_expected)) {
            if (err_out) *err_out = "invalid --merkle-root (expected 64 hex chars): " + expected_merkle_root_hex;
            return false;
        }

        const std::string sidecar_path = slab_path + ".merkle";
        struct stat sc_st{};
        const bool has_sidecar = (::stat(sidecar_path.c_str(), &sc_st) == 0 && S_ISREG(sc_st.st_mode));
        const bool use_lazy = (merkle_mode == SlabMerkleMode::Lazy) ||
                              (merkle_mode == SlabMerkleMode::Auto && has_sidecar);

        if (use_lazy) {
            if (!has_sidecar) {
                if (err_out) *err_out = "lazy Merkle mode requires sidecar file: " + sidecar_path;
                return false;
            }
            if (!load_and_verify_merkle_sidecar(sidecar_path, slab_file_size_,
                                                norm_expected, &merkle_chunk_cids_, err_out)) {
                return false;
            }
            merkle_slab_fd_ = ::open(slab_path.c_str(), O_RDONLY | O_CLOEXEC);
            if (merkle_slab_fd_ < 0) {
                if (err_out) *err_out = std::string("open slab fd for lazy Merkle failed: ") + std::strerror(errno);
                return false;
            }
            merkle_verified_chunks_.assign(merkle_chunk_cids_.size(), 0);
            merkle_lazy_active_ = true;

            // Immediately verify chunk 0 (Superblock) and last 2 chunks (Tail Index Footer)
            // so any header/index tampering is caught pre-mount in < 2 ms.
            if (!merkle_chunk_cids_.empty()) {
                if (!verify_slab_chunk(0, err_out)) {
                    close();
                    return false;
                }
                const uint64_t n = merkle_chunk_cids_.size();
                if (n >= 2 && !verify_slab_chunk(n - 2, err_out)) {
                    close();
                    return false;
                }
                if (n >= 1 && !verify_slab_chunk(n - 1, err_out)) {
                    close();
                    return false;
                }
            }
            verified_merkle_root_ = std::move(norm_expected);
        } else {
            std::string actual_root;
            if (!compute_file_merkle_root(slab_path, &actual_root, nullptr, err_out)) {
                return false;
            }
            if (actual_root != norm_expected) {
                if (err_out) {
                    *err_out = "PLYSLAB3 Merkle root mismatch for " + slab_path +
                               ": expected " + norm_expected + ", got " + actual_root;
                }
                return false;
            }
            verified_merkle_root_ = std::move(actual_root);
        }
    }

    backend_ = plyfs::make_slab_backend_readonly(utf8_to_wstring(slab_path));
    if (!backend_) {
        close();
        if (err_out) *err_out = "make_slab_backend_readonly failed: " + slab_path;
        return false;
    }
    (void)plyfs::slab_backend_stats(backend_.get(), &cached_stats_);
    slab_path_ = slab_path;
    owner_uid_ = ::getuid();
    owner_gid_ = ::getgid();
    return true;
}

int SlabLowerSource::check_symlink_escape(const std::vector<std::string> &segs,
                                          const std::string &target) const {
    if (symlink_policy_ != SymlinkPolicy::RejectEscape) return 0;
    if (target.empty() || target[0] == '/' ||
        target.find('\\') != std::string::npos) {
        return -EACCES;
    }
    std::string combined;
    for (size_t i = 0; i + 1 < segs.size(); ++i) {
        if (!combined.empty()) combined.push_back('/');
        combined += segs[i];
    }
    if (!combined.empty()) combined.push_back('/');
    combined += target;

    const plyfs::PathResult pr = plyfs::Path::parse(
        combined, plyfs::PathFlavor::Filesystem,
        plyfs::CasePolicy::Sensitive, plyfs::HostPlatform::Posix);
    if (!pr.ok()) return -EACCES;
    const plyfs::PathResult nr = pr.value.normalized();
    if (!nr.ok()) return -EACCES;
    return 0;
}

int SlabLowerSource::stat_path(const char *fuse_path, struct stat *st_out) const {
    if (!backend_ || !st_out) return -EBADF;
    std::vector<std::string> segs;
    std::wstring wpath;
    const int pr = parse_fuse_segments(fuse_path, &segs, &wpath);
    if (pr != 0) return pr;

    std::memset(st_out, 0, sizeof(*st_out));
    st_out->st_uid = owner_uid_;
    st_out->st_gid = owner_gid_;
    st_out->st_blksize = 4096;

    if (segs.empty()) {
        st_out->st_ino = 1;
        st_out->st_mode = S_IFDIR | 0555;
        st_out->st_nlink = 2;
        return 0;
    }

    FileStat fst{};
    const int rc = backend_->stat(wpath, &fst);
    if (rc != 0) return neg_errno(rc);

    st_out->st_ino = fst.index_number ? fst.index_number : stable_ino(fuse_path);
    st_out->st_atim = filetime_to_timespec(fst.last_access_time);
    st_out->st_mtim = filetime_to_timespec(fst.last_write_time);
    st_out->st_ctim = st_out->st_mtim;

    if (plyfs::slab_is_symlink_attrs(fst.attributes)) {
        st_out->st_mode = S_IFLNK | 0777;
        st_out->st_nlink = 1;
        st_out->st_size = static_cast<off_t>(fst.file_size);
        return 0;
    }
    if (fst.is_directory || (fst.attributes & plyfs::kSlabAttrDirectory)) {
        const uint32_t mode = plyfs::slab_decode_posix_mode(fst.attributes, true) & ~0222u;
        st_out->st_mode = S_IFDIR | mode;
        st_out->st_nlink = 2;
        return 0;
    }

    const uint32_t mode = plyfs::slab_decode_posix_mode(fst.attributes, false) & ~0222u;
    st_out->st_mode = S_IFREG | mode;
    st_out->st_nlink = 1;
    st_out->st_size = static_cast<off_t>(fst.file_size);
    st_out->st_blocks = static_cast<blkcnt_t>((fst.file_size + 511ULL) / 512ULL);
    return 0;
}

int SlabLowerSource::list_dir(const char *fuse_path,
                              std::vector<plyfs::ViewEntry> *entries_out) const {
    if (!backend_ || !entries_out) return -EBADF;
    entries_out->clear();
    std::vector<std::string> segs;
    std::wstring wpath;
    const int pr = parse_fuse_segments(fuse_path, &segs, &wpath);
    if (pr != 0) return pr;

    if (!segs.empty()) {
        FileStat fst{};
        const int src = backend_->stat(wpath, &fst);
        if (src != 0) return neg_errno(src);
        if (!fst.is_directory && !(fst.attributes & plyfs::kSlabAttrDirectory)) {
            return -ENOTDIR;
        }
    }

    std::vector<DirEntry> raw_entries;
    const int rc = backend_->readdir(wpath, &raw_entries);
    if (rc != 0) return neg_errno(rc);

    plyfs::ViewLayerSnapshot snap;
    snap.layer_name = "slab";
    snap.entries.reserve(raw_entries.size());
    for (const auto &de : raw_entries) {
        plyfs::ViewEntry ve;
        ve.name = wstring_to_utf8(de.name);
        if (ve.name.empty() || ve.name == "." || ve.name == "..") continue;
        ve.mtime_ns = filetime_to_unix_ns(de.last_write_time);
        if (plyfs::slab_is_symlink_attrs(de.attributes)) {
            ve.kind = plyfs::ViewEntryKind::Symlink;
            ve.size = de.file_size;
            ve.has_data = true;
        } else if (de.attributes & plyfs::kSlabAttrDirectory) {
            ve.kind = plyfs::ViewEntryKind::Directory;
            ve.size = 0;
        } else {
            ve.kind = plyfs::ViewEntryKind::File;
            ve.size = de.file_size;
            ve.has_data = true;
        }
        snap.entries.push_back(std::move(ve));
    }

    plyfs::OverlayMergeOptions opts;
    opts.case_policy = plyfs::CasePolicy::Sensitive;
    opts.host_platform = plyfs::HostPlatform::Posix;
    opts.filter_other_kinds = true;
    plyfs::MergeDirectoryResult merged;
    if (plyfs::merge_directory_layers({snap}, opts, &merged) != plyfs::Error::Ok) {
        return -EIO;
    }
    *entries_out = std::move(merged.entries);
    return 0;
}

int SlabLowerSource::read_symlink(const char *fuse_path,
                                  std::string *target_out) const {
    if (!backend_ || !target_out) return -EBADF;
    target_out->clear();
    std::vector<std::string> segs;
    std::wstring wpath;
    const int pr = parse_fuse_segments(fuse_path, &segs, &wpath);
    if (pr != 0) return pr;
    if (segs.empty()) return -EINVAL;

    std::string target;
    const int rc = plyfs::slab_backend_read_symlink(backend_.get(), wpath, &target);
    if (rc != 0) return neg_errno(rc);

    const int chk = check_symlink_escape(segs, target);
    if (chk != 0) return chk;
    *target_out = std::move(target);
    return 0;
}

int SlabLowerSource::open_readonly_file(const char *fuse_path,
                                        uint64_t *handle_out,
                                        uint64_t *size_out) const {
    if (!backend_ || !handle_out) return -EBADF;
    std::vector<std::string> segs;
    std::wstring wpath;
    const int pr = parse_fuse_segments(fuse_path, &segs, &wpath);
    if (pr != 0) return pr;
    if (segs.empty()) return -EISDIR;

    FileStat fst{};
    const int src = backend_->stat(wpath, &fst);
    if (src != 0) return neg_errno(src);
    if (fst.is_directory || (fst.attributes & plyfs::kSlabAttrDirectory)) {
        return -EISDIR;
    }
    if (plyfs::slab_is_symlink_attrs(fst.attributes)) {
        return -ELOOP;
    }

    FileHandle fh = nullptr;
    const int orc = backend_->open(wpath, &fh, /*writeable=*/false);
    if (orc != 0 || !fh) return orc ? neg_errno(orc) : -EIO;

    auto oh = std::make_shared<OpenHandle>();
    oh->backend = backend_.get();
    oh->fh = fh;

    uint64_t id = 0;
    {
        std::lock_guard<std::mutex> lk(handles_mu_);
        id = next_handle_id_++;
        if (id == 0) id = next_handle_id_++;
        handles_[id] = std::move(oh);
    }
    *handle_out = id;
    if (size_out) *size_out = fst.file_size;
    return 0;
}

ssize_t SlabLowerSource::pread_handle(uint64_t handle,
                                      void *buf,
                                      size_t size,
                                      uint64_t offset) const {
    if (!backend_ || handle == 0) return -EBADF;
    if (size == 0) return 0;
    if (!buf) return -EINVAL;

    std::shared_ptr<OpenHandle> oh;
    {
        std::lock_guard<std::mutex> lk(handles_mu_);
        auto it = handles_.find(handle);
        if (it == handles_.end()) return -EBADF;
        oh = it->second;
    }

    size_t bytes_read = 0;
    const int rc = backend_->read(oh->fh, buf, size, offset, &bytes_read);
    if (rc != 0) return neg_errno(rc);
    return static_cast<ssize_t>(bytes_read);
}

void SlabLowerSource::close_handle(uint64_t handle) const {
    if (handle == 0) return;
    std::shared_ptr<OpenHandle> oh;
    {
        std::lock_guard<std::mutex> lk(handles_mu_);
        auto it = handles_.find(handle);
        if (it != handles_.end()) {
            oh = std::move(it->second);
            handles_.erase(it);
        }
    }
}

int SlabLowerSource::stat_fs(struct statvfs *st_out) const {
    if (!backend_ || !st_out) return -EBADF;
    std::memset(st_out, 0, sizeof(*st_out));
    st_out->f_bsize = 4096;
    st_out->f_frsize = 4096;
    st_out->f_blocks = (slab_file_size_ + 4095ULL) / 4096ULL;
    st_out->f_bfree = 0;
    st_out->f_bavail = 0;
    st_out->f_files = cached_stats_.file_count + cached_stats_.dir_count + 1ULL;
    st_out->f_ffree = 0;
    st_out->f_favail = 0;
    st_out->f_flag = ST_RDONLY;
    st_out->f_namemax = 255;
    return 0;
}

} // namespace plyfs_fuse
