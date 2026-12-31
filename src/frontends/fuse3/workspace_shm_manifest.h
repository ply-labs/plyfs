/**
 * @file workspace_shm_manifest.h
 *
 * Tier 0 `PLYSHM_WS_V1` binary workspace manifest (`.plyfs-ws.bin`) and `PWSD`
 * delta-batch encoder, wire-compatible with `plyrun-abi-fs::workspace_shm`.
 *
 * Wire format invariants (bit-exact with plyrun-abi-fs):
 *   - Manifest header (64 bytes, little-endian):
 *       [0..8)   magic        = "PLYWS001"
 *       [8..12)  version      = 1u
 *       [12..16) flags        = capability bitmask
 *       [16..24) generation   = monotonic epoch
 *       [24..28) payload_len  = byte length of payload
 *       [28..32) payload_crc  = IEEE 802.3 CRC32(payload)
 *       [32..64) root_digest  = 32-byte workspace root digest
 *   - Manifest payload:
 *       len_str(workspace_id) + len_str(source_root) + len_str(mount_dir) +
 *       len_str(shm_ring_path) + len_str(upper_slab_path) +
 *       u32(scratch_dirs.size()) + [len_str(s) for s in scratch_dirs]
 *   - Delta batch (`PWSD`):
 *       "PWSD" (4B) + u32(payload_len) + u32(crc32_ieee(payload)) + payload
 *     payload:
 *       u32(count) + count * (u8 kind + u64 size + u64 mtime_secs + u32 mtime_nanos + len_str(rel_path))
 */

#pragma once

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <unistd.h>
#include <vector>

namespace plyfs_ws {

static constexpr char kWsManifestMagic[8] = {'P', 'L', 'Y', 'W', 'S', '0', '0', '1'};
static constexpr uint32_t kWsManifestVersion = 1u;
static constexpr size_t kWsManifestHeaderBytes = 64u;
static constexpr char kWsDeltaMagic[4] = {'P', 'W', 'S', 'D'};

static constexpr uint32_t kWsFlagCowInstantFork = (1u << 0);
static constexpr uint32_t kWsFlagShmL1Stat = (1u << 1);
static constexpr uint32_t kWsFlagSlabJournalDiff = (1u << 2);
static constexpr uint32_t kWsFlagScratchExcluded = (1u << 3);

static constexpr uint8_t kWsDeltaAdded = 1u;
static constexpr uint8_t kWsDeltaModified = 2u;
static constexpr uint8_t kWsDeltaDeleted = 3u;

struct WorkspaceShmManifestData {
    uint32_t version = kWsManifestVersion;
    uint32_t flags = kWsFlagCowInstantFork | kWsFlagShmL1Stat;
    uint64_t generation = 0;
    uint8_t root_digest[32]{};
    std::string workspace_id;
    std::string source_root;
    std::string mount_dir;
    std::string shm_ring_path;
    std::string upper_slab_path;
    std::vector<std::string> scratch_dirs;
};

struct WorkspaceDeltaEntryData {
    uint8_t kind = kWsDeltaModified;
    std::string rel_path;
    uint64_t size = 0;
    uint64_t mtime_secs = 0;
    uint32_t mtime_nanos = 0;
};

inline uint32_t crc32_ieee(const uint8_t *data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]);
        for (int b = 0; b < 8; ++b) {
            const uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

inline void push_u32_le(std::vector<uint8_t> &out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

inline void push_u64_le(std::vector<uint8_t> &out, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
    }
}

inline bool has_nul(const std::string &s) noexcept {
    return s.find('\0') != std::string::npos;
}

inline bool is_safe_rel_path(const std::string &rel) noexcept {
    if (rel.empty() || has_nul(rel) || rel[0] == '/' || rel[0] == '\\') {
        return false;
    }
    size_t start = 0;
    while (start <= rel.size()) {
        size_t pos = rel.find_first_of("/\\", start);
        const size_t end = (pos == std::string::npos) ? rel.size() : pos;
        const size_t len = end - start;
        if (len == 2 && rel[start] == '.' && rel[start + 1] == '.') {
            return false;
        }
        if (pos == std::string::npos) break;
        start = pos + 1;
    }
    return true;
}

inline bool normalize_fuse_rel_path(const std::string &fuse_path, std::string *rel_out) {
    size_t i = 0;
    while (i < fuse_path.size() && fuse_path[i] == '/') {
        ++i;
    }
    std::string rel = fuse_path.substr(i);
    if (!is_safe_rel_path(rel)) {
        return false;
    }
    if (rel_out) *rel_out = std::move(rel);
    return true;
}

inline bool push_len_str(std::vector<uint8_t> &out, const std::string &s) {
    if (s.size() > 0xFFFFFFFFULL || has_nul(s)) {
        return false;
    }
    push_u32_le(out, static_cast<uint32_t>(s.size()));
    out.insert(out.end(),
               reinterpret_cast<const uint8_t *>(s.data()),
               reinterpret_cast<const uint8_t *>(s.data()) + s.size());
    return true;
}

inline bool encode_workspace_shm_manifest(const WorkspaceShmManifestData &m,
                                          std::vector<uint8_t> *out,
                                          std::string *err_out = nullptr) {
    if (!out) return false;
    if (m.version != kWsManifestVersion) {
        if (err_out) *err_out = "unsupported PLYSHM_WS_V1 version";
        return false;
    }
    if (has_nul(m.workspace_id) || has_nul(m.source_root) || has_nul(m.mount_dir) ||
        has_nul(m.shm_ring_path) || has_nul(m.upper_slab_path)) {
        if (err_out) *err_out = "manifest string contains NUL byte";
        return false;
    }
    if (m.scratch_dirs.size() > 1024u) {
        if (err_out) *err_out = "too many scratch_dirs";
        return false;
    }
    for (const auto &s : m.scratch_dirs) {
        if (!is_safe_rel_path(s)) {
            if (err_out) *err_out = "unsafe scratch_dir path: " + s;
            return false;
        }
    }

    std::vector<uint8_t> payload;
    payload.reserve(256);
    if (!push_len_str(payload, m.workspace_id) ||
        !push_len_str(payload, m.source_root) ||
        !push_len_str(payload, m.mount_dir) ||
        !push_len_str(payload, m.shm_ring_path) ||
        !push_len_str(payload, m.upper_slab_path)) {
        if (err_out) *err_out = "manifest string exceeds u32";
        return false;
    }
    push_u32_le(payload, static_cast<uint32_t>(m.scratch_dirs.size()));
    for (const auto &s : m.scratch_dirs) {
        if (!push_len_str(payload, s)) {
            if (err_out) *err_out = "scratch_dir exceeds u32";
            return false;
        }
    }
    if (payload.size() > 0xFFFFFFFFULL) {
        if (err_out) *err_out = "manifest payload exceeds u32";
        return false;
    }

    const uint32_t payload_crc = crc32_ieee(payload.data(), payload.size());
    out->clear();
    out->reserve(kWsManifestHeaderBytes + payload.size());
    out->insert(out->end(),
                reinterpret_cast<const uint8_t *>(kWsManifestMagic),
                reinterpret_cast<const uint8_t *>(kWsManifestMagic) + sizeof(kWsManifestMagic));
    push_u32_le(*out, m.version);
    push_u32_le(*out, m.flags);
    push_u64_le(*out, m.generation);
    push_u32_le(*out, static_cast<uint32_t>(payload.size()));
    push_u32_le(*out, payload_crc);
    out->insert(out->end(), m.root_digest, m.root_digest + 32);
    out->insert(out->end(), payload.begin(), payload.end());
    return true;
}

inline bool write_workspace_shm_manifest_atomic(const std::string &path,
                                                const WorkspaceShmManifestData &m,
                                                std::string *err_out = nullptr) {
    std::vector<uint8_t> bytes;
    if (!encode_workspace_shm_manifest(m, &bytes, err_out)) {
        return false;
    }
    const std::string tmp = path + ".tmp." + std::to_string(static_cast<long long>(::getpid()));
    const int fd = ::open(tmp.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (err_out) *err_out = std::string("open manifest tmp failed: ") + std::strerror(errno);
        return false;
    }
    size_t off = 0;
    while (off < bytes.size()) {
        const ssize_t n = ::write(fd, bytes.data() + off, bytes.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (err_out) *err_out = std::string("write manifest failed: ") + std::strerror(errno);
            ::close(fd);
            ::unlink(tmp.c_str());
            return false;
        }
        off += static_cast<size_t>(n);
    }
    ::close(fd);
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        if (err_out) *err_out = std::string("rename manifest failed: ") + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

inline bool encode_pwsd_delta_batch(const std::vector<WorkspaceDeltaEntryData> &entries,
                                    std::vector<uint8_t> *out,
                                    std::string *err_out = nullptr) {
    if (!out) return false;
    if (entries.size() > 0xFFFFFFFFULL) {
        if (err_out) *err_out = "delta batch exceeds u32";
        return false;
    }
    std::vector<uint8_t> payload;
    payload.reserve(entries.size() * 48u + 8u);
    push_u32_le(payload, static_cast<uint32_t>(entries.size()));
    for (const auto &e : entries) {
        if (e.kind < kWsDeltaAdded || e.kind > kWsDeltaDeleted) {
            if (err_out) *err_out = "invalid delta kind";
            return false;
        }
        if (!is_safe_rel_path(e.rel_path)) {
            if (err_out) *err_out = "unsafe delta rel_path: " + e.rel_path;
            return false;
        }
        payload.push_back(e.kind);
        push_u64_le(payload, e.size);
        push_u64_le(payload, e.mtime_secs);
        push_u32_le(payload, e.mtime_nanos);
        if (!push_len_str(payload, e.rel_path)) {
            if (err_out) *err_out = "delta rel_path exceeds u32";
            return false;
        }
    }
    if (payload.size() > 0xFFFFFFFFULL) {
        if (err_out) *err_out = "delta batch payload exceeds u32";
        return false;
    }
    const uint32_t crc = crc32_ieee(payload.data(), payload.size());
    out->clear();
    out->reserve(12u + payload.size());
    out->insert(out->end(),
                reinterpret_cast<const uint8_t *>(kWsDeltaMagic),
                reinterpret_cast<const uint8_t *>(kWsDeltaMagic) + 4);
    push_u32_le(*out, static_cast<uint32_t>(payload.size()));
    push_u32_le(*out, crc);
    out->insert(out->end(), payload.begin(), payload.end());
    return true;
}

} // namespace plyfs_ws
