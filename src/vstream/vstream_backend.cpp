#include "vstream/vstream_backend.h"

#include <algorithm>
#include <cerrno>
#include <sstream>

namespace plyfs {
namespace vstream {

namespace {

constexpr uint32_t kAttrDirectory = 0x10u;
constexpr uint32_t kAttrReadonly = 0x01u;

} // namespace

VirtualStreamBackend::VirtualStreamBackend(std::wstring base_path,
                                           BlobReaderFn blob_reader,
                                           size_t per_file_cache_bytes,
                                           ExternalCodecFn external_codec)
    : base_path_(std::move(base_path)),
      blob_reader_(std::move(blob_reader)),
      external_codec_(std::move(external_codec)),
      per_file_cache_bytes_(per_file_cache_bytes) {
    dirs_[L""] = {};
}

std::wstring VirtualStreamBackend::normalize_rel_path(const std::wstring &path) {
    std::wstring out;
    out.reserve(path.size());
    for (wchar_t c : path) {
        if (c == L'/') c = L'\\';
        if (c == L'\\' && (out.empty() || out.back() == L'\\')) continue;
        out.push_back(c);
    }
    while (!out.empty() && out.back() == L'\\') out.pop_back();
    return out;
}

bool VirtualStreamBackend::register_virtual_file(const std::wstring &rel_path,
                                                 const VirtualStreamRecipe &recipe,
                                                 std::string *err_out) {
    if (!validate_recipe(recipe, err_out)) return false;
    const std::wstring norm = normalize_rel_path(rel_path);
    if (norm.empty()) {
        if (err_out) *err_out = "virtual file path cannot be empty";
        return false;
    }

    auto view = std::make_shared<VirtualStreamView>(
        recipe, blob_reader_, per_file_cache_bytes_, external_codec_);

    std::lock_guard<std::mutex> lk(mu_);
    files_[norm] = std::move(view);

    // Ensure all parent directory entries exist
    std::wstring cur_parent;
    size_t start = 0;
    while (true) {
        const size_t sep = norm.find(L'\\', start);
        const std::wstring comp =
            (sep == std::wstring::npos) ? norm.substr(start) : norm.substr(start, sep - start);
        auto &children = dirs_[cur_parent];
        if (std::find(children.begin(), children.end(), comp) == children.end()) {
            children.push_back(comp);
        }
        if (sep == std::wstring::npos) break;
        cur_parent = cur_parent.empty() ? comp : (cur_parent + L"\\" + comp);
        dirs_[cur_parent]; // ensure dir entry exists
        start = sep + 1;
    }
    return true;
}

int VirtualStreamBackend::stat(const std::wstring &path, FileStat *out) {
    if (!out) return EINVAL;
    *out = FileStat{};
    const std::wstring norm = normalize_rel_path(path);

    std::lock_guard<std::mutex> lk(mu_);
    auto fit = files_.find(norm);
    if (fit != files_.end()) {
        out->is_directory = false;
        out->file_size = fit->second->virtual_size();
        out->alloc_size = out->file_size;
        out->attributes = kAttrReadonly;
        return 0;
    }
    if (dirs_.find(norm) != dirs_.end()) {
        out->is_directory = true;
        out->attributes = kAttrDirectory | kAttrReadonly;
        return 0;
    }
    return ENOENT;
}

int VirtualStreamBackend::open(const std::wstring &path, FileHandle *out, bool writeable) {
    if (!out) return EINVAL;
    *out = nullptr;
    if (writeable) return EROFS;
    const std::wstring norm = normalize_rel_path(path);

    std::lock_guard<std::mutex> lk(mu_);
    auto fit = files_.find(norm);
    if (fit == files_.end()) {
        return (dirs_.find(norm) != dirs_.end()) ? EISDIR : ENOENT;
    }
    auto *h = new OpenHandle{fit->second};
    *out = static_cast<FileHandle>(h);
    return 0;
}

int VirtualStreamBackend::read(FileHandle fh, void *buf, size_t size, uint64_t offset,
                               size_t *bytes_read) {
    if (!fh || !bytes_read) return EINVAL;
    auto *h = static_cast<OpenHandle *>(fh);
    if (!h->view) return EBADF;
    return h->view->pread(buf, size, offset, bytes_read);
}

int VirtualStreamBackend::close(FileHandle fh) {
    if (!fh) return EINVAL;
    auto *h = static_cast<OpenHandle *>(fh);
    delete h;
    return 0;
}

int VirtualStreamBackend::readdir(const std::wstring &path, std::vector<DirEntry> *out) {
    if (!out) return EINVAL;
    out->clear();
    const std::wstring norm = normalize_rel_path(path);

    std::lock_guard<std::mutex> lk(mu_);
    auto dit = dirs_.find(norm);
    if (dit == dirs_.end()) {
        return (files_.find(norm) != files_.end()) ? ENOTDIR : ENOENT;
    }
    for (const auto &child : dit->second) {
        const std::wstring full = norm.empty() ? child : (norm + L"\\" + child);
        DirEntry de;
        de.name = child;
        auto fit = files_.find(full);
        if (fit != files_.end()) {
            de.attributes = kAttrReadonly;
            de.file_size = fit->second->virtual_size();
        } else {
            de.attributes = kAttrDirectory | kAttrReadonly;
            de.file_size = 0;
        }
        out->push_back(std::move(de));
    }
    return 0;
}

int VirtualStreamBackend::create(const std::wstring &, uint32_t, FileHandle *) { return EROFS; }
int VirtualStreamBackend::write(FileHandle, const void *, size_t, uint64_t, size_t *) {
    return EROFS;
}
int VirtualStreamBackend::mkdir(const std::wstring &) { return EROFS; }
int VirtualStreamBackend::unlink(const std::wstring &) { return EROFS; }
int VirtualStreamBackend::rmdir(const std::wstring &) { return EROFS; }
int VirtualStreamBackend::rename(const std::wstring &, const std::wstring &) { return EROFS; }
int VirtualStreamBackend::create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) {
    return EROFS;
}
int VirtualStreamBackend::query_block(const std::wstring &, uint64_t, bool *) { return ENOTSUP; }
int VirtualStreamBackend::mark_block(const std::wstring &, uint64_t) { return EROFS; }
int VirtualStreamBackend::snapshot(const std::wstring &, const std::wstring &) { return EROFS; }
int VirtualStreamBackend::rollback(const std::wstring &, const std::wstring &) { return EROFS; }

void VirtualStreamBackend::configure_cache(const BackendCacheHints &hints) {
    std::lock_guard<std::mutex> lk(mu_);
    if (hints.prefer_zero_data_cache) {
        per_file_cache_bytes_ = 0;
    } else if (hints.has_data_cache_mb) {
        per_file_cache_bytes_ = hints.data_cache_mb * 1024u * 1024u;
    }
}

void VirtualStreamBackend::trim_idle_caches(uint64_t idle_sec) {
    if (idle_sec != 0) return;
    std::lock_guard<std::mutex> lk(mu_);
    for (auto &kv : files_) {
        kv.second->clear_cache();
    }
}

std::string VirtualStreamBackend::format_cache_stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    size_t streams = 0, bytes = 0;
    uint64_t hits = 0, misses = 0, evictions = 0;
    for (const auto &kv : files_) {
        const auto s = kv.second->cache_stats();
        streams += s.cached_streams;
        bytes += s.cached_bytes;
        hits += s.hits;
        misses += s.misses;
        evictions += s.evictions;
    }
    std::ostringstream oss;
    oss << "vstream_files=" << files_.size()
        << " cached_streams=" << streams
        << " cached_bytes=" << bytes
        << " hits=" << hits
        << " misses=" << misses
        << " evictions=" << evictions;
    return oss.str();
}

} // namespace vstream
} // namespace plyfs
