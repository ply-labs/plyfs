#pragma once

#include "vfsbridge/backend.h"
#include "vstream/stream_scanners.h"
#include "vstream/vstream_recipe.h"
#include "vstream/vstream_view.h"
#include "vstream/zip_scanner.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <list>
#include <map>
#include <unordered_map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace plyfs {
namespace vstream {

inline constexpr size_t kDefaultContainerStripeBytes = 4u * 1024u * 1024u; // 4 MiB (keeps PLYSLAB3 strictly single-file)
inline constexpr size_t kArchiveMaxContainerStripeBytes = 16u * 1024u * 1024u; // 16 MiB for PackProfile::ArchiveMax
inline constexpr uint64_t kMaxRecipeFileBytes = 64u * 1024u * 1024u;

struct ContainerPackOptions {
    size_t stripe_bytes = 0; // 0 => profile-selected (4 MiB MountFast/MountBalanced, 16 MiB ArchiveMax)
    uint64_t min_virtualize_bytes = 512u;
    bool enable_blob_dedup = true; // cross-file & intra-file content-addressed blob deduplication
    ZipRoutingContext zip_ctx{};
    PreflateDecodeFn preflate_decode = nullptr;
};

/** Resolve effective solid-pack stripe size from explicit stripe_bytes or zip_ctx.profile. */
size_t resolve_container_stripe_bytes(const ContainerPackOptions &opts);

struct ContainerPackStats {
    uint64_t dirs_created = 0;
    uint64_t files_total = 0;
    uint64_t files_virtualized = 0;
    uint64_t files_passthrough = 0;
    uint64_t blobs_written = 0;
    uint64_t blobs_deduped = 0;
    uint64_t stripes_written = 0;
    uint64_t original_bytes = 0;
    uint64_t recipe_bytes = 0;
    uint64_t blob_payload_bytes = 0;
    uint64_t dedup_saved_bytes = 0;
    uint64_t passthrough_bytes = 0;
};

/**
 * Pack a single local file into any writable plyfs::Backend (e.g. PLYSLAB3 SlabBackend)
 * using VirtualStream secondary recompression when beneficial, or verbatim passthrough otherwise.
 * Extracted payload blobs are stored in 4 MiB stripes under `.plyvstr/blobs/`.
 */
bool pack_file_to_backend(const std::filesystem::path &src_file,
                          const std::wstring &rel_path,
                          Backend *dst_backend,
                          uint64_t *next_blob_id,
                          const ContainerPackOptions &opts,
                          ContainerPackStats *stats = nullptr,
                          std::string *err_out = nullptr);

/**
 * Recursively pack a local directory tree into any writable plyfs::Backend
 * (e.g. PLYSLAB3 SlabBackend), concatenating extracted blobs into solid 4 MiB
 * pack stripes (`.plyvstr/pack_XXXX.bin` + `.plyvstr/blobs.idx`) for cross-file
 * secondary compression and minimal inode overhead.
 */
bool pack_directory_to_backend(const std::filesystem::path &src_dir,
                               Backend *dst_backend,
                               const ContainerPackOptions &opts,
                               ContainerPackStats *stats_out = nullptr,
                               std::string *err_out = nullptr);

/**
 * Read-only Backend decorator that transparently mounts any plyfs::Backend
 * containing VirtualStream (`PLYVSTR1`) recipes and `.plyvstr/` solid pack stripes
 * or per-blob stripes (such as a PLYSLAB3 `.slab` container), hiding `.plyvstr/`
 * and synthesizing bit-exact virtual files on demand via O(log N) pread().
 */
class VirtualStreamContainerBackend : public Backend {
public:
    static constexpr size_t kDefaultTotalCacheBudgetBytes = 64u * 1024u * 1024u;

    VirtualStreamContainerBackend(std::shared_ptr<Backend> backing_store,
                                  size_t per_file_cache_bytes = 16u * 1024u * 1024u,
                                  ExternalCodecFn external_codec = nullptr,
                                  size_t total_cache_budget_bytes = kDefaultTotalCacheBudgetBytes);

    ~VirtualStreamContainerBackend() override = default;

    size_t stripe_bytes() const { return stripe_bytes_; }
    size_t total_cache_budget_bytes() const;
    size_t total_cached_bytes() const;
    uint64_t global_cache_evictions() const;
    void set_total_cache_budget_bytes(size_t budget_bytes);

    int stat(const std::wstring &path, FileStat *out) override;
    int open(const std::wstring &path, FileHandle *out, bool writeable = false) override;
    int create(const std::wstring &path, uint32_t file_attributes, FileHandle *out) override;
    int read(FileHandle fh, void *buf, size_t size, uint64_t offset,
             size_t *bytes_read) override;
    int write(FileHandle fh, const void *buf, size_t size, uint64_t offset,
              size_t *bytes_written) override;
    int close(FileHandle fh) override;
    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override;
    int mkdir(const std::wstring &path) override;
    int unlink(const std::wstring &path) override;
    int rmdir(const std::wstring &path) override;
    int rename(const std::wstring &from, const std::wstring &to) override;
    bool is_readonly() const override { return true; }
    std::wstring base_path() const override;

    int create_sparse(const std::wstring &path, uint64_t size,
                      uint32_t attributes, FileHandle *out) override;
    int query_block(const std::wstring &path, uint64_t block_index,
                    bool *written) override;
    int mark_block(const std::wstring &path, uint64_t block_index) override;
    int snapshot(const std::wstring &path, const std::wstring &snapshot_name) override;
    int rollback(const std::wstring &path, const std::wstring &snapshot_name) override;

    void configure_cache(const BackendCacheHints &hints) override;
    void trim_idle_caches(uint64_t idle_sec) override;
    std::string format_cache_stats() const override;

private:
    struct PackBlobEntry {
        uint64_t pack_offset = 0;
        uint64_t length = 0;
    };

    struct EntryInfo {
        bool is_virtual = false;
        uint64_t virtual_size = 0;
        std::shared_ptr<VirtualStreamView> view;
    };

    struct OpenHandle {
        bool is_virtual = false;
        std::wstring norm_path;
        std::shared_ptr<VirtualStreamView> view;
        FileHandle backing_fh = nullptr;
    };

    static std::wstring normalize_rel_path(const std::wstring &path);
    static bool is_internal_meta_path(const std::wstring &norm_path);
    static std::wstring format_blob_stripe_path(uint64_t blob_id, uint32_t stripe_idx);
    static std::wstring format_pack_stripe_path(uint32_t stripe_idx);

    void load_manifest_if_present();
    int read_pack_range(uint64_t abs_offset,
                        void *buf,
                        size_t size,
                        size_t *bytes_read) const;
    int read_blob_striped(uint64_t blob_id,
                          void *buf,
                          size_t size,
                          uint64_t offset,
                          size_t *bytes_read) const;
    int resolve_file_entry(const std::wstring &norm_path,
                           const FileStat &backing_st,
                           EntryInfo *out);

    std::shared_ptr<Backend> backing_store_;
    ExternalCodecFn external_codec_;
    void touch_file_lru_and_enforce_budget(const std::wstring &norm_path);
    void enforce_global_cache_budget_locked(const std::wstring *keep_path);

    size_t per_file_cache_bytes_ = 16u * 1024u * 1024u;
    size_t total_cache_budget_bytes_ = kDefaultTotalCacheBudgetBytes;
    size_t stripe_bytes_ = kDefaultContainerStripeBytes;
    std::vector<PackBlobEntry> pack_index_;

    mutable std::mutex mu_;
    std::map<std::wstring, EntryInfo> resolved_files_;
    std::list<std::wstring> file_lru_;
    std::unordered_map<std::wstring, std::list<std::wstring>::iterator> file_lru_index_;
    uint64_t global_cache_evictions_ = 0;
};

} // namespace vstream
} // namespace plyfs
