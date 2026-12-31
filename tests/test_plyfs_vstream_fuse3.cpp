#define FUSE_USE_VERSION 31
#include <fuse3/fuse.h>

#include "vstream/stream_scanners.h"
#include "vstream/vstream_backend.h"
#include "vstream/vstream_recipe.h"
#include "vstream/zip_scanner.h"

#include <cerrno>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <vector>

using namespace plyfs::vstream;

namespace {

struct InMemoryBlobStore {
    std::map<std::string, uint64_t> by_content;
    std::map<uint64_t, std::vector<uint8_t>> by_id;
    uint64_t next_id = 1;
    uint64_t unique_bytes = 0;

    BlobWriterFn writer() {
        return [this](const uint8_t *data, size_t len) -> uint64_t {
            std::string key(reinterpret_cast<const char *>(data), len);
            auto it = by_content.find(key);
            if (it != by_content.end()) return it->second;
            const uint64_t id = next_id++;
            by_content.emplace(std::move(key), id);
            by_id.emplace(id, std::vector<uint8_t>(data, data + len));
            unique_bytes += len;
            return id;
        };
    }

    BlobReaderFn reader() const {
        return [this](uint64_t blob_id, void *buf, size_t size, uint64_t offset,
                      size_t *bytes_read) -> int {
            auto it = by_id.find(blob_id);
            if (it == by_id.end()) return ENOENT;
            const auto &vec = it->second;
            if (offset >= vec.size()) {
                *bytes_read = 0;
                return 0;
            }
            const size_t avail = vec.size() - static_cast<size_t>(offset);
            const size_t take = (size < avail) ? size : avail;
            std::memcpy(buf, vec.data() + static_cast<size_t>(offset), take);
            *bytes_read = take;
            return 0;
        };
    }
};

std::wstring utf8_to_wide_rel(const char *path) {
    std::wstring out;
    if (!path) return out;
    for (const char *p = path; *p; ++p) {
        if (*p == '/' && out.empty()) continue;
        out.push_back(*p == '/' ? L'\\' : static_cast<wchar_t>(static_cast<unsigned char>(*p)));
    }
    return out;
}

std::string wide_to_utf8(const std::wstring &w) {
    std::string out;
    out.reserve(w.size());
    for (wchar_t c : w) out.push_back(static_cast<char>(c & 0x7F));
    return out;
}

std::unique_ptr<VirtualStreamBackend> g_backend;

int vs_getattr(const char *path, struct stat *stbuf, struct fuse_file_info *) {
    std::memset(stbuf, 0, sizeof(*stbuf));
    const std::wstring rel = utf8_to_wide_rel(path);
    FileStat fs{};
    const int rc = g_backend->stat(rel, &fs);
    if (rc != 0) return -rc;
    if (fs.is_directory) {
        stbuf->st_mode = S_IFDIR | 0555;
        stbuf->st_nlink = 2;
    } else {
        stbuf->st_mode = S_IFREG | 0444;
        stbuf->st_nlink = 1;
        stbuf->st_size = static_cast<off_t>(fs.file_size);
    }
    return 0;
}

int vs_readdir(const char *path, void *buf, fuse_fill_dir_t filler, off_t,
               struct fuse_file_info *, enum fuse_readdir_flags) {
    const std::wstring rel = utf8_to_wide_rel(path);
    std::vector<DirEntry> entries;
    const int rc = g_backend->readdir(rel, &entries);
    if (rc != 0) return -rc;
    filler(buf, ".", nullptr, 0, static_cast<fuse_fill_dir_flags>(0));
    filler(buf, "..", nullptr, 0, static_cast<fuse_fill_dir_flags>(0));
    for (const auto &e : entries) {
        const std::string name = wide_to_utf8(e.name);
        filler(buf, name.c_str(), nullptr, 0, static_cast<fuse_fill_dir_flags>(0));
    }
    return 0;
}

int vs_open(const char *path, struct fuse_file_info *fi) {
    if ((fi->flags & O_ACCMODE) != O_RDONLY) return -EROFS;
    const std::wstring rel = utf8_to_wide_rel(path);
    FileHandle fh = nullptr;
    const int rc = g_backend->open(rel, &fh, false);
    if (rc != 0) return -rc;
    fi->fh = reinterpret_cast<uint64_t>(fh);
    return 0;
}

int vs_read(const char *, char *buf, size_t size, off_t offset, struct fuse_file_info *fi) {
    if (offset < 0) return -EINVAL;
    auto fh = reinterpret_cast<FileHandle>(fi->fh);
    size_t nread = 0;
    const int rc = g_backend->read(fh, buf, size, static_cast<uint64_t>(offset), &nread);
    if (rc != 0) return -rc;
    return static_cast<int>(nread);
}

int vs_release(const char *, struct fuse_file_info *fi) {
    auto fh = reinterpret_cast<FileHandle>(fi->fh);
    if (fh) g_backend->close(fh);
    return 0;
}

const char *fmt_name(DetectedFormat f) {
    switch (f) {
        case DetectedFormat::Zip: return "ZIP";
        case DetectedFormat::Png: return "PNG";
        case DetectedFormat::Gzip: return "GZIP";
        case DetectedFormat::Bzip2: return "BZIP2";
        case DetectedFormat::EmbeddedZlib: return "ZLIB";
        default: return "RAW";
    }
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 4 || std::string(argv[1]) != "--mount") {
        std::cerr << "Usage: " << argv[0] << " --mount <mountpoint> <file1> [file2 ...]\n";
        return 2;
    }

    const std::string mountpoint = argv[2];
    InMemoryBlobStore store;
    g_backend = std::make_unique<VirtualStreamBackend>(L"vstream://fuse3", store.reader());

    for (int i = 3; i < argc; ++i) {
        const std::string src_path = argv[i];
        std::ifstream ifs(src_path, std::ios::binary);
        if (!ifs) {
            std::cerr << "ERROR: cannot open " << src_path << "\n";
            return 1;
        }
        std::vector<uint8_t> raw((std::istreambuf_iterator<char>(ifs)),
                                 std::istreambuf_iterator<char>());

        const auto slash = src_path.rfind('/');
        const std::string base = (slash == std::string::npos) ? src_path : src_path.substr(slash + 1);

        ZipRoutingContext ctx;
        ctx.filename = base;
        ctx.profile = PackProfile::ArchiveMax; // Enforce EXACT bit-exact synthesis for sha256sum
        VirtualStreamRecipe recipe;
        StreamScanStats stats;
        std::string err;
        if (!scan_file_auto_to_recipe(raw.data(), raw.size(), ctx, store.writer(),
                                      recipe, &stats, &err)) {
            std::cerr << "ERROR: scan failed for " << base << ": " << err << "\n";
            return 1;
        }
        const std::wstring wname = utf8_to_wide_rel(base.c_str());
        if (!g_backend->register_virtual_file(wname, recipe, &err)) {
            std::cerr << "ERROR: register failed for " << base << ": " << err << "\n";
            return 1;
        }
        std::cout << "[MOUNT_REG] " << base << " fmt=" << fmt_name(stats.format)
                  << " size=" << raw.size()
                  << " streams=" << stats.streams_found
                  << " l1_hits=" << stats.l1_hits
                  << " skel=" << recipe.skeleton.size() << "\n"
                  << std::flush;
    }

    struct fuse_operations ops{};
    ops.getattr = vs_getattr;
    ops.readdir = vs_readdir;
    ops.open = vs_open;
    ops.read = vs_read;
    ops.release = vs_release;

    std::vector<std::string> fuse_args = {argv[0], "-f", "-s", mountpoint};
    std::vector<char *> fuse_argv;
    for (auto &s : fuse_args) fuse_argv.push_back(const_cast<char *>(s.c_str()));

    return fuse_main(static_cast<int>(fuse_argv.size()), fuse_argv.data(), &ops, nullptr);
}
