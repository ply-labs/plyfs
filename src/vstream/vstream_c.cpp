#include "plyfs/plyfs_vstream_c.h"

#include "vfsbridge/backend.h"
#include "vstream/vstream_container.h"
#include "vstream/vstream_recipe.h"
#include "vstream/vstream_view.h"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <new>
#include <string>
#include <vector>

#ifndef EBADMSG
#define EBADMSG 74
#endif
#ifndef ENOTSUP
#define ENOTSUP 95
#endif

namespace fs = std::filesystem;

namespace {

int normalize_neg_errno(int rc) noexcept {
    if (rc == 0) {
        return 0;
    }
    return rc < 0 ? rc : -rc;
}

std::wstring utf8_to_wstring(const char *utf8) {
    if (!utf8 || !*utf8) {
        return std::wstring();
    }
    const auto *s = reinterpret_cast<const unsigned char *>(utf8);
    std::wstring out;
    out.reserve(std::strlen(utf8));
    while (*s) {
        uint32_t cp = 0;
        if (*s < 0x80u) {
            cp = *s++;
        } else if ((*s & 0xE0u) == 0xC0u && s[1]) {
            cp = (static_cast<uint32_t>(s[0] & 0x1Fu) << 6) |
                 static_cast<uint32_t>(s[1] & 0x3Fu);
            s += 2;
        } else if ((*s & 0xF0u) == 0xE0u && s[1] && s[2]) {
            cp = (static_cast<uint32_t>(s[0] & 0x0Fu) << 12) |
                 (static_cast<uint32_t>(s[1] & 0x3Fu) << 6) |
                 static_cast<uint32_t>(s[2] & 0x3Fu);
            s += 3;
        } else if ((*s & 0xF8u) == 0xF0u && s[1] && s[2] && s[3]) {
            cp = (static_cast<uint32_t>(s[0] & 0x07u) << 18) |
                 (static_cast<uint32_t>(s[1] & 0x3Fu) << 12) |
                 (static_cast<uint32_t>(s[2] & 0x3Fu) << 6) |
                 static_cast<uint32_t>(s[3] & 0x3Fu);
            s += 4;
        } else {
            cp = 0xFFFDu;
            ++s;
        }
#if defined(_WIN32)
        if (cp <= 0xFFFFu) {
            out.push_back(static_cast<wchar_t>(cp));
        } else {
            cp -= 0x10000u;
            out.push_back(static_cast<wchar_t>(0xD800u + (cp >> 10)));
            out.push_back(static_cast<wchar_t>(0xDC00u + (cp & 0x3FFu)));
        }
#else
        out.push_back(static_cast<wchar_t>(cp));
#endif
    }
    return out;
}

fs::path path_from_utf8(const char *utf8) {
    if (!utf8 || !*utf8) {
        return fs::path();
    }
#if defined(_WIN32)
    return fs::path(utf8_to_wstring(utf8));
#else
    return fs::path(std::string(utf8));
#endif
}

uint16_t read_u16_le(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                                 (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t read_u32_le(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t read_u64_le(const uint8_t *p) noexcept {
    return static_cast<uint64_t>(read_u32_le(p)) |
           (static_cast<uint64_t>(read_u32_le(p + 4)) << 32);
}

/**
 * Lightweight, pure-MIT local directory Backend adapter (no src/unionfs dependency)
 * used by `plyfs_vstream_pack_dir` and `plyfs_vstream_open_dir`.
 */
class LocalDirBackend final : public Backend {
public:
    LocalDirBackend(fs::path root, bool readonly)
        : root_(std::move(root)), readonly_(readonly) {}

    ~LocalDirBackend() override = default;

    int stat(const std::wstring &path, FileStat *out) override {
        if (!out) {
            return -EINVAL;
        }
        fs::path full = resolve(path);
        std::error_code ec;
        if (!fs::exists(full, ec)) {
            return -ENOENT;
        }
        FileStat st{};
        st.is_directory = fs::is_directory(full, ec);
        if (ec) {
            return -EIO;
        }
        if (st.is_directory) {
            st.attributes = 0x10u; /* FILE_ATTRIBUTE_DIRECTORY */
        } else {
            st.attributes = 0x80u; /* FILE_ATTRIBUTE_NORMAL */
            st.file_size = static_cast<uint64_t>(fs::file_size(full, ec));
            if (ec) {
                return -EIO;
            }
            st.alloc_size = st.file_size;
        }
        *out = st;
        return 0;
    }

    int open(const std::wstring &path, FileHandle *out, bool writeable) override {
        if (!out) {
            return -EINVAL;
        }
        if (writeable && readonly_) {
            return -EROFS;
        }
        fs::path full = resolve(path);
        std::error_code ec;
        if (!fs::is_regular_file(full, ec)) {
            return -ENOENT;
        }
        auto h = std::make_unique<LocalHandle>();
        std::ios::openmode mode = std::ios::binary | std::ios::in;
        if (writeable) {
            mode |= std::ios::out;
        }
        h->stream.open(full, mode);
        if (!h->stream) {
            return -EIO;
        }
        *out = h.release();
        return 0;
    }

    int create(const std::wstring &path, uint32_t /*file_attributes*/, FileHandle *out) override {
        if (!out) {
            return -EINVAL;
        }
        if (readonly_) {
            return -EROFS;
        }
        fs::path full = resolve(path);
        std::error_code ec;
        if (full.has_parent_path()) {
            fs::create_directories(full.parent_path(), ec);
        }
        auto h = std::make_unique<LocalHandle>();
        h->stream.open(full, std::ios::binary | std::ios::in | std::ios::out | std::ios::trunc);
        if (!h->stream) {
            return -EIO;
        }
        *out = h.release();
        return 0;
    }

    int read(FileHandle fh, void *buf, size_t size, uint64_t offset,
             size_t *bytes_read) override {
        if (!fh || !bytes_read || (size > 0 && !buf)) {
            return -EINVAL;
        }
        auto *h = static_cast<LocalHandle *>(fh);
        h->stream.clear();
        h->stream.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
        if (!h->stream) {
            *bytes_read = 0;
            return 0;
        }
        h->stream.read(static_cast<char *>(buf), static_cast<std::streamsize>(size));
        std::streamsize got = h->stream.gcount();
        *bytes_read = got > 0 ? static_cast<size_t>(got) : 0u;
        return 0;
    }

    int write(FileHandle fh, const void *buf, size_t size, uint64_t offset,
              size_t *bytes_written) override {
        if (readonly_) {
            return -EROFS;
        }
        if (!fh || !bytes_written || (size > 0 && !buf)) {
            return -EINVAL;
        }
        auto *h = static_cast<LocalHandle *>(fh);
        h->stream.clear();
        h->stream.seekp(static_cast<std::streamoff>(offset), std::ios::beg);
        h->stream.write(static_cast<const char *>(buf), static_cast<std::streamsize>(size));
        if (!h->stream) {
            return -EIO;
        }
        *bytes_written = size;
        return 0;
    }

    int close(FileHandle fh) override {
        if (!fh) {
            return 0;
        }
        auto *h = static_cast<LocalHandle *>(fh);
        h->stream.flush();
        h->stream.close();
        delete h;
        return 0;
    }

    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override {
        if (!out) {
            return -EINVAL;
        }
        fs::path full = resolve(path);
        std::error_code ec;
        if (!fs::is_directory(full, ec)) {
            return -ENOENT;
        }
        out->clear();
        for (const auto &ent : fs::directory_iterator(full, ec)) {
            if (ec) {
                return -EIO;
            }
            DirEntry de{};
            de.name = ent.path().filename().wstring();
            if (ent.is_directory(ec)) {
                de.attributes = 0x10u;
            } else {
                de.attributes = 0x80u;
                de.file_size = static_cast<uint64_t>(ent.file_size(ec));
            }
            out->push_back(std::move(de));
        }
        return 0;
    }

    int mkdir(const std::wstring &path) override {
        if (readonly_) {
            return -EROFS;
        }
        fs::path full = resolve(path);
        std::error_code ec;
        fs::create_directories(full, ec);
        return ec ? -EIO : 0;
    }

    int unlink(const std::wstring &path) override {
        if (readonly_) {
            return -EROFS;
        }
        std::error_code ec;
        fs::remove(resolve(path), ec);
        return ec ? -EIO : 0;
    }

    int rmdir(const std::wstring &path) override {
        if (readonly_) {
            return -EROFS;
        }
        std::error_code ec;
        fs::remove(resolve(path), ec);
        return ec ? -EIO : 0;
    }

    int rename(const std::wstring &from, const std::wstring &to) override {
        if (readonly_) {
            return -EROFS;
        }
        std::error_code ec;
        fs::rename(resolve(from), resolve(to), ec);
        return ec ? -EIO : 0;
    }

    bool is_readonly() const override { return readonly_; }
    std::wstring base_path() const override { return root_.wstring(); }

    int create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) override {
        return -ENOTSUP;
    }
    int query_block(const std::wstring &, uint64_t, bool *) override {
        return -ENOTSUP;
    }
    int mark_block(const std::wstring &, uint64_t) override {
        return -ENOTSUP;
    }
    int snapshot(const std::wstring &, const std::wstring &) override {
        return -ENOTSUP;
    }
    int rollback(const std::wstring &, const std::wstring &) override {
        return -ENOTSUP;
    }

private:
    struct LocalHandle {
        std::fstream stream;
    };

    fs::path resolve(const std::wstring &rel) const {
        if (rel.empty() || rel == L"/" || rel == L"\\") {
            return root_;
        }
        std::wstring cleaned = rel;
        for (auto &ch : cleaned) {
            if (ch == L'\\') {
                ch = L'/';
            }
        }
        while (!cleaned.empty() && cleaned.front() == L'/') {
            cleaned.erase(cleaned.begin());
        }
        if (cleaned.empty()) {
            return root_;
        }
        return root_ / fs::path(cleaned);
    }

    fs::path root_;
    bool readonly_ = true;
};

} // namespace

struct plyfs_vstream_mount {
    std::unique_ptr<plyfs::vstream::VirtualStreamContainerBackend> backend;
};

struct plyfs_vstream_file {
    FileHandle handle = nullptr;
};

struct plyfs_vstream_view {
    std::unique_ptr<plyfs::vstream::VirtualStreamView> view;
};

extern "C" {

int plyfs_vstream_query_abi_layout(plyfs_vstream_abi_layout_t *out_layout) {
    if (!out_layout) {
        return -EINVAL;
    }
    out_layout->abi_version = PLYFS_VSTREAM_C_ABI_VERSION;
    out_layout->struct_size = static_cast<uint32_t>(sizeof(plyfs_vstream_abi_layout_t));
    out_layout->recipe_info_size = static_cast<uint32_t>(sizeof(plyfs_vstream_recipe_info_t));
    out_layout->stat_size = static_cast<uint32_t>(sizeof(plyfs_vstream_stat_t));
    out_layout->pack_opts_size = static_cast<uint32_t>(sizeof(plyfs_vstream_pack_opts_t));
    out_layout->pack_stats_size = static_cast<uint32_t>(sizeof(plyfs_vstream_pack_stats_t));
    out_layout->stat_size_offset = static_cast<uint32_t>(offsetof(plyfs_vstream_stat_t, size));
    out_layout->recipe_vsize_offset =
        static_cast<uint32_t>(offsetof(plyfs_vstream_recipe_info_t, virtual_size));
    return 0;
}

void plyfs_vstream_pack_opts_init(plyfs_vstream_pack_opts_t *opts) {
    if (!opts) {
        return;
    }
    std::memset(opts, 0, sizeof(*opts));
    opts->struct_size = static_cast<uint32_t>(sizeof(*opts));
    opts->stripe_bytes = static_cast<uint64_t>(plyfs::vstream::kDefaultContainerStripeBytes);
    opts->min_virtualize_bytes = 512u;
}

int plyfs_vstream_probe_recipe_bytes(const uint8_t *data,
                                     size_t len,
                                     plyfs_vstream_recipe_info_t *out_info) {
    if (!data || !out_info) {
        return -EINVAL;
    }
    if (len < PLYFS_VSTREAM_RECIPE_HEADER_BYTES) {
        return -EBADMSG;
    }
    if (std::memcmp(data, "PLYVSTR1", 8) != 0) {
        return -EBADMSG;
    }
    const uint16_t version = read_u16_le(data + 8);
    if (version != 1u) {
        return -ENOTSUP;
    }
    const uint16_t flags = read_u16_le(data + 10);
    const uint32_t codec_abi_ver = read_u32_le(data + 12);
    const uint64_t virtual_size = read_u64_le(data + 16);
    const uint32_t skeleton_len = read_u32_le(data + 24);
    const uint32_t patch_pool_len = read_u32_le(data + 28);
    const uint32_t stream_count = read_u32_le(data + 32);
    const uint32_t segment_count = read_u32_le(data + 36);

    const uint64_t streams_bytes = static_cast<uint64_t>(stream_count) * 36u;
    const uint64_t segments_bytes = static_cast<uint64_t>(segment_count) * 52u;
    const uint64_t expected_wire =
        static_cast<uint64_t>(PLYFS_VSTREAM_RECIPE_HEADER_BYTES) +
        static_cast<uint64_t>(skeleton_len) +
        static_cast<uint64_t>(patch_pool_len) +
        streams_bytes +
        segments_bytes;

    if (static_cast<uint64_t>(len) != expected_wire) {
        return -EBADMSG;
    }

    out_info->version = version;
    out_info->flags = flags;
    out_info->codec_abi_ver = codec_abi_ver;
    out_info->virtual_size = virtual_size;
    out_info->skeleton_len = skeleton_len;
    out_info->patch_pool_len = patch_pool_len;
    out_info->stream_count = stream_count;
    out_info->segment_count = segment_count;
    out_info->expected_wire_bytes = expected_wire;
    return 0;
}

int plyfs_vstream_pack_dir(const char *src_dir_utf8,
                           const char *dst_dir_utf8,
                           const plyfs_vstream_pack_opts_t *opts,
                           plyfs_vstream_pack_stats_t *out_stats) {
    if (!src_dir_utf8 || !*src_dir_utf8 || !dst_dir_utf8 || !*dst_dir_utf8) {
        return -EINVAL;
    }
    if (opts && opts->struct_size != sizeof(plyfs_vstream_pack_opts_t)) {
        return -EINVAL;
    }
    try {
        const fs::path src = path_from_utf8(src_dir_utf8);
        const fs::path dst = path_from_utf8(dst_dir_utf8);
        std::error_code ec;
        if (!fs::is_directory(src, ec)) {
            return -ENOENT;
        }
        fs::create_directories(dst, ec);
        if (ec) {
            return -EIO;
        }

        LocalDirBackend dst_backend(dst, /*readonly=*/false);
        plyfs::vstream::ContainerPackOptions cpp_opts{};
        if (opts) {
            if (opts->stripe_bytes > 0) {
                cpp_opts.stripe_bytes = static_cast<size_t>(opts->stripe_bytes);
            }
            if (opts->min_virtualize_bytes > 0) {
                cpp_opts.min_virtualize_bytes = opts->min_virtualize_bytes;
            }
        }
        plyfs::vstream::ContainerPackStats cpp_stats{};
        std::string err;
        if (!plyfs::vstream::pack_directory_to_backend(src, &dst_backend, cpp_opts, &cpp_stats, &err)) {
            return -EIO;
        }
        if (out_stats) {
            out_stats->dirs_created = cpp_stats.dirs_created;
            out_stats->files_total = cpp_stats.files_total;
            out_stats->files_virtualized = cpp_stats.files_virtualized;
            out_stats->files_passthrough = cpp_stats.files_passthrough;
            out_stats->blobs_written = cpp_stats.blobs_written;
            out_stats->stripes_written = cpp_stats.stripes_written;
            out_stats->original_bytes = cpp_stats.original_bytes;
            out_stats->recipe_bytes = cpp_stats.recipe_bytes;
            out_stats->blob_payload_bytes = cpp_stats.blob_payload_bytes;
            out_stats->passthrough_bytes = cpp_stats.passthrough_bytes;
        }
        return 0;
    } catch (const std::bad_alloc &) {
        return -ENOMEM;
    } catch (...) {
        return -EIO;
    }
}

int plyfs_vstream_open_dir(const char *root_dir_utf8,
                           size_t per_file_cache_bytes,
                           plyfs_vstream_mount_t **out_mount) {
    if (!root_dir_utf8 || !*root_dir_utf8 || !out_mount) {
        return -EINVAL;
    }
    *out_mount = nullptr;
    try {
        const fs::path root = path_from_utf8(root_dir_utf8);
        std::error_code ec;
        if (!fs::is_directory(root, ec)) {
            return -ENOENT;
        }
        auto backing = std::make_shared<LocalDirBackend>(root, /*readonly=*/true);
        const size_t budget =
            per_file_cache_bytes > 0 ? per_file_cache_bytes : (16u * 1024u * 1024u);
        auto m = std::make_unique<plyfs_vstream_mount>();
        m->backend = std::make_unique<plyfs::vstream::VirtualStreamContainerBackend>(
            std::move(backing), budget);
        *out_mount = m.release();
        return 0;
    } catch (const std::bad_alloc &) {
        return -ENOMEM;
    } catch (...) {
        return -EIO;
    }
}

void plyfs_vstream_close_mount(plyfs_vstream_mount_t *mount) {
    delete mount;
}

int plyfs_vstream_stat(plyfs_vstream_mount_t *mount,
                       const char *rel_path_utf8,
                       plyfs_vstream_stat_t *out_stat) {
    if (!mount || !mount->backend || !rel_path_utf8 || !out_stat) {
        return -EINVAL;
    }
    try {
        FileStat st{};
        const int rc = mount->backend->stat(utf8_to_wstring(rel_path_utf8), &st);
        if (rc != 0) {
            return normalize_neg_errno(rc);
        }
        std::memset(out_stat, 0, sizeof(*out_stat));
        out_stat->size = st.file_size;
        out_stat->mtime_ns = st.last_write_time;
        out_stat->flags = PLYFS_VSTREAM_STAT_IS_READONLY |
                          (st.is_directory ? PLYFS_VSTREAM_STAT_IS_DIR : 0u);
        return 0;
    } catch (const std::bad_alloc &) {
        return -ENOMEM;
    } catch (...) {
        return -EIO;
    }
}

int plyfs_vstream_open_file(plyfs_vstream_mount_t *mount,
                            const char *rel_path_utf8,
                            plyfs_vstream_file_t **out_file) {
    if (!mount || !mount->backend || !rel_path_utf8 || !out_file) {
        return -EINVAL;
    }
    *out_file = nullptr;
    try {
        FileHandle fh = nullptr;
        const int rc = mount->backend->open(utf8_to_wstring(rel_path_utf8), &fh, false);
        if (rc != 0) {
            return normalize_neg_errno(rc);
        }
        auto f = std::make_unique<plyfs_vstream_file>();
        f->handle = fh;
        *out_file = f.release();
        return 0;
    } catch (const std::bad_alloc &) {
        return -ENOMEM;
    } catch (...) {
        return -EIO;
    }
}

int plyfs_vstream_pread(plyfs_vstream_mount_t *mount,
                        plyfs_vstream_file_t *file,
                        void *buf,
                        size_t size,
                        uint64_t offset,
                        size_t *out_bytes_read) {
    if (!mount || !mount->backend || !file || !out_bytes_read || (size > 0 && !buf)) {
        return -EINVAL;
    }
    try {
        *out_bytes_read = 0;
        const int rc = mount->backend->read(file->handle, buf, size, offset, out_bytes_read);
        return normalize_neg_errno(rc);
    } catch (const std::bad_alloc &) {
        return -ENOMEM;
    } catch (...) {
        return -EIO;
    }
}

void plyfs_vstream_close_file(plyfs_vstream_mount_t *mount,
                              plyfs_vstream_file_t *file) {
    if (!file) {
        return;
    }
    if (mount && mount->backend && file->handle) {
        try {
            (void)mount->backend->close(file->handle);
        } catch (...) {
        }
    }
    delete file;
}

int plyfs_vstream_open_recipe_view(const uint8_t *recipe_bytes,
                                   size_t recipe_len,
                                   plyfs_vstream_blob_read_fn blob_reader,
                                   void *user_ctx,
                                   size_t cache_budget_bytes,
                                   plyfs_vstream_view_t **out_view) {
    if (!recipe_bytes || !blob_reader || !out_view) {
        return -EINVAL;
    }
    *out_view = nullptr;
    try {
        plyfs::vstream::VirtualStreamRecipe recipe;
        std::string err;
        if (!plyfs::vstream::deserialize_recipe(recipe_bytes, recipe_len, recipe, &err)) {
            return -EBADMSG;
        }
        const size_t budget =
            cache_budget_bytes > 0 ? cache_budget_bytes : (16u * 1024u * 1024u);
        plyfs::vstream::BlobReaderFn reader_fn =
            [blob_reader, user_ctx](uint64_t blob_id,
                                    void *buf,
                                    size_t size,
                                    uint64_t offset,
                                    size_t *bytes_read) -> int {
            return blob_reader(user_ctx, blob_id, buf, size, offset, bytes_read);
        };
        auto v = std::make_unique<plyfs_vstream_view>();
        v->view = std::make_unique<plyfs::vstream::VirtualStreamView>(
            std::move(recipe), std::move(reader_fn), budget);
        *out_view = v.release();
        return 0;
    } catch (const std::bad_alloc &) {
        return -ENOMEM;
    } catch (...) {
        return -EIO;
    }
}

int plyfs_vstream_view_size(const plyfs_vstream_view_t *view,
                            uint64_t *out_virtual_size) {
    if (!view || !view->view || !out_virtual_size) {
        return -EINVAL;
    }
    *out_virtual_size = view->view->virtual_size();
    return 0;
}

int plyfs_vstream_view_pread(plyfs_vstream_view_t *view,
                             void *buf,
                             size_t size,
                             uint64_t offset,
                             size_t *out_bytes_read) {
    if (!view || !view->view || !out_bytes_read || (size > 0 && !buf)) {
        return -EINVAL;
    }
    try {
        *out_bytes_read = 0;
        const int rc = view->view->pread(buf, size, offset, out_bytes_read);
        return normalize_neg_errno(rc);
    } catch (const std::bad_alloc &) {
        return -ENOMEM;
    } catch (...) {
        return -EIO;
    }
}

void plyfs_vstream_view_close(plyfs_vstream_view_t *view) {
    delete view;
}

} /* extern "C" */
