#pragma once

#include "vfsbridge/backend.h"
#include "vstream/vstream_recipe.h"
#include "vstream/vstream_view.h"

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace plyfs {
namespace vstream {

/**
 * Read-only Backend implementation serving VirtualStreamRecipe files through
 * plyfs's standard Backend interface (FUSE3 / WinFsp / ProjFS / NFS3 / SMB3).
 */
class VirtualStreamBackend : public Backend {
public:
    VirtualStreamBackend(std::wstring base_path,
                         BlobReaderFn blob_reader,
                         size_t per_file_cache_bytes = 16u * 1024u * 1024u,
                         ExternalCodecFn external_codec = nullptr);

    ~VirtualStreamBackend() override = default;

    bool register_virtual_file(const std::wstring &rel_path,
                               const VirtualStreamRecipe &recipe,
                               std::string *err_out = nullptr);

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
    std::wstring base_path() const override { return base_path_; }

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
    static std::wstring normalize_rel_path(const std::wstring &path);

    struct OpenHandle {
        std::shared_ptr<VirtualStreamView> view;
    };

    std::wstring base_path_;
    BlobReaderFn blob_reader_;
    ExternalCodecFn external_codec_;
    size_t per_file_cache_bytes_ = 16u * 1024u * 1024u;

    mutable std::mutex mu_;
    std::map<std::wstring, std::shared_ptr<VirtualStreamView>> files_;
    std::map<std::wstring, std::vector<std::wstring>> dirs_;
};

} // namespace vstream
} // namespace plyfs
