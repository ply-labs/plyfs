/**
 * @file slab_lower.h
 *
 * Pure-MIT read-only PLYSLAB3 LowerSource for Linux FUSE3 Overlay,
 * plus zero-dependency 64 KiB domain-separated SHA-256 Merkle Root
 * verification (`eager` full-file and `lazy` PLMK1 sidecar modes)
 * and directory-to-PLYSLAB3 packing.
 */

#pragma once

#include "lower_source.h"
#include "unionfs/slab_backend.h"

#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace plyfs_fuse {

/// Chunk size (64 KiB) matching `env_slab_merkle` domain-separated Merkle tree.
constexpr uint64_t kSlabMerkleChunkBytes = 65536ULL;

enum class SlabMerkleMode {
    Auto = 0,   // Use lazy PLMK1 sidecar if `<slab>.merkle` exists, else eager full scan
    Eager = 1,  // Full synchronous 64 KiB Merkle Root scan of the entire `.slab` before mount
    Lazy = 2,   // Load `<slab>.merkle`, rebuild tree in RAM, verify superblock + footer chunks at mount
};

/// Validate and normalize a 64-character hex SHA-256 digest to lowercase.
bool normalize_hex64(const std::string &in, std::string *out_lower);

/// Compute the 64 KiB chunk domain-separated SHA-256 Merkle Root of a file:
///   leaf(i) = SHA256(0x00 || le64(i) || SHA256(chunk_i))
///   node(l,r) = SHA256(0x01 || l || r)
///   empty = SHA256(0x02)
/// Optionally outputs the per-chunk SHA-256 digests (`chunk_cids_out`).
bool compute_file_merkle_root(const std::string &file_path,
                              std::string *merkle_root_hex_out,
                              uint64_t *file_bytes_out = nullptr,
                              std::string *err_out = nullptr,
                              std::vector<std::array<uint8_t, 32>> *chunk_cids_out = nullptr);

/// Write a compact `PLMK1` sidecar file (`<slab>.merkle`) storing chunk CIDs and Merkle Root.
bool write_merkle_sidecar(const std::string &sidecar_path,
                          uint64_t slab_file_bytes,
                          const std::vector<std::array<uint8_t, 32>> &chunk_cids,
                          const std::string &merkle_root_hex,
                          std::string *err_out = nullptr);

struct SlabPackSummary {
    uint64_t file_count = 0;
    uint64_t dir_count = 0;
    uint64_t symlink_count = 0;
    uint64_t raw_bytes = 0;
    uint64_t slab_bytes = 0;
    uint64_t compressed_chunks = 0;
    uint64_t compressed_raw_bytes = 0;
    uint64_t compressed_stored_bytes = 0;
    std::string merkle_root_hex;
    std::string merkle_sidecar_path;
};

/// Pack a local directory tree into a single-file PLYSLAB3 snapshot with
/// POSIX modes, symlinks, timestamps, Tail Index Footer, computed Merkle Root,
/// and companion `<out_slab_path>.merkle` (`PLMK1`) sidecar.
bool pack_directory_to_slab(const std::string &src_dir,
                            const std::string &out_slab_path,
                            SlabPackSummary *summary_out = nullptr,
                            std::string *err_out = nullptr);

class SlabLowerSource final : public LowerSource {
public:
    SlabLowerSource() = default;
    ~SlabLowerSource() override;

    SlabLowerSource(const SlabLowerSource &) = delete;
    SlabLowerSource &operator=(const SlabLowerSource &) = delete;

    /// Open a `.slab` snapshot read-only. If `expected_merkle_root_hex` is non-empty,
    /// verifies the Merkle Root according to `merkle_mode` before opening.
    bool open(const std::string &slab_path,
              const std::string &expected_merkle_root_hex = {},
              std::string *err_out = nullptr,
              SlabMerkleMode merkle_mode = SlabMerkleMode::Auto);

    void close() noexcept;

    /// On-demand 64 KiB chunk verification against the verified `PLMK1` Merkle sidecar.
    /// Returns true if verified (or already cached as verified); false on tamper/error.
    bool verify_slab_chunk(uint64_t chunk_index, std::string *err_out = nullptr) const;

    uint64_t merkle_chunk_count() const noexcept { return merkle_chunk_cids_.size(); }
    bool merkle_lazy_active() const noexcept { return merkle_lazy_active_; }

    const std::string &slab_path() const noexcept { return slab_path_; }
    const std::string &verified_merkle_root() const noexcept {
        return verified_merkle_root_;
    }
    const plyfs::SlabStats &stats() const noexcept { return cached_stats_; }

    const char *kind_name() const noexcept override { return "slab"; }

    void set_symlink_policy(SymlinkPolicy policy) noexcept override {
        symlink_policy_ = policy;
    }
    SymlinkPolicy symlink_policy() const noexcept override {
        return symlink_policy_;
    }

    int stat_path(const char *fuse_path, struct stat *st_out) const override;
    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out) const override;
    int read_symlink(const char *fuse_path,
                     std::string *target_out) const override;

    int open_readonly_file(const char *fuse_path,
                           uint64_t *handle_out,
                           uint64_t *size_out = nullptr) const override;
    ssize_t pread_handle(uint64_t handle,
                         void *buf,
                         size_t size,
                         uint64_t offset) const override;
    void close_handle(uint64_t handle) const override;

    int stat_fs(struct statvfs *st_out) const override;

private:
    struct OpenHandle {
        ::Backend *backend = nullptr;
        FileHandle fh = nullptr;
        ~OpenHandle() {
            if (backend && fh) {
                backend->close(fh);
            }
        }
    };

    int check_symlink_escape(const std::vector<std::string> &segs,
                             const std::string &target) const;

    std::unique_ptr<::Backend> backend_;
    std::string slab_path_;
    std::string verified_merkle_root_;
    uint64_t slab_file_size_ = 0;
    plyfs::SlabStats cached_stats_{};
    SymlinkPolicy symlink_policy_ = SymlinkPolicy::RejectEscape;
    uid_t owner_uid_ = 0;
    gid_t owner_gid_ = 0;

    // Lazy PLMK1 per-chunk Merkle state
    bool merkle_lazy_active_ = false;
    int merkle_slab_fd_ = -1;
    std::vector<std::array<uint8_t, 32>> merkle_chunk_cids_;
    mutable std::mutex merkle_mu_;
    mutable std::vector<uint8_t> merkle_verified_chunks_;

    mutable std::mutex handles_mu_;
    mutable std::unordered_map<uint64_t, std::shared_ptr<OpenHandle>> handles_;
    mutable uint64_t next_handle_id_ = 1;
};

} // namespace plyfs_fuse
