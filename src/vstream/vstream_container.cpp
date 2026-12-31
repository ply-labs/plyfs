#include "vstream/vstream_container.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>

namespace plyfs {
namespace vstream {

namespace {

constexpr uint32_t kAttrArchive = 0x20u;
constexpr uint32_t kAttrReadonly = 0x01u;
constexpr size_t kMinStripeBytes = 64u * 1024u;
constexpr size_t kWriteChunkBytes = 1024u * 1024u;

void append_u64_le(std::vector<uint8_t> &out, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
    }
}

uint64_t read_u64_le(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= (static_cast<uint64_t>(p[i]) << (i * 8));
    }
    return v;
}

std::wstring normalize_path_impl(const std::wstring &path) {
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

bool is_internal_path_impl(const std::wstring &norm) {
    if (norm == L".plyvstr") return true;
    static const std::wstring kPrefix = L".plyvstr\\";
    return norm.size() >= kPrefix.size() &&
           norm.compare(0, kPrefix.size(), kPrefix) == 0;
}

std::wstring ascii_to_wide(const char *s) {
    std::wstring out;
    out.reserve(std::strlen(s));
    for (const char *p = s; *p != '\0'; ++p) {
        out.push_back(static_cast<wchar_t>(*p));
    }
    return out;
}

std::wstring format_stripe_path_impl(uint64_t blob_id, uint32_t stripe_idx) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), ".plyvstr\\blobs\\%016llx_%04u.bin",
                  static_cast<unsigned long long>(blob_id),
                  static_cast<unsigned>(stripe_idx));
    return ascii_to_wide(buf);
}

std::wstring format_pack_path_impl(uint32_t stripe_idx) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), ".plyvstr\\pack_%04u.bin",
                  static_cast<unsigned>(stripe_idx));
    return ascii_to_wide(buf);
}

bool ensure_dir_chain(Backend *dst,
                      const std::wstring &dir_norm,
                      std::set<std::wstring> *created_cache,
                      uint64_t *dirs_created_counter,
                      std::string *err_out) {
    if (dir_norm.empty()) return true;
    size_t pos = 0;
    while (pos <= dir_norm.size()) {
        const size_t sep = dir_norm.find(L'\\', pos);
        const std::wstring prefix =
            (sep == std::wstring::npos) ? dir_norm : dir_norm.substr(0, sep);
        if (!prefix.empty()) {
            const bool already = created_cache && created_cache->count(prefix) != 0;
            if (!already) {
                const int rc = dst->mkdir(prefix);
                if (rc != 0 && rc != EEXIST) {
                    if (err_out) *err_out = "dst_backend->mkdir failed with errno " + std::to_string(rc);
                    return false;
                }
                if (created_cache) created_cache->insert(prefix);
                if (rc == 0 && dirs_created_counter) (*dirs_created_counter)++;
            }
        }
        if (sep == std::wstring::npos) break;
        pos = sep + 1;
    }
    return true;
}

bool ensure_parent_dirs(Backend *dst,
                        const std::wstring &file_norm,
                        std::set<std::wstring> *created_cache,
                        uint64_t *dirs_created_counter,
                        std::string *err_out) {
    const size_t sep = file_norm.rfind(L'\\');
    if (sep == std::wstring::npos) return true;
    return ensure_dir_chain(dst, file_norm.substr(0, sep), created_cache, dirs_created_counter, err_out);
}

bool write_file_to_backend(Backend *dst,
                           const std::wstring &norm_path,
                           const uint8_t *data,
                           size_t len,
                           std::set<std::wstring> *created_cache,
                           std::string *err_out) {
    if (!ensure_parent_dirs(dst, norm_path, created_cache, nullptr, err_out)) {
        return false;
    }
    FileHandle fh = nullptr;
    int rc = dst->create(norm_path, kAttrArchive, &fh);
    if (rc != 0 || !fh) {
        if (err_out) *err_out = "dst_backend->create failed with errno " + std::to_string(rc);
        return false;
    }

    uint64_t offset = 0;
    while (offset < len) {
        const size_t chunk = std::min<size_t>(kWriteChunkBytes, len - static_cast<size_t>(offset));
        size_t written = 0;
        rc = dst->write(fh, data + offset, chunk, offset, &written);
        if (rc != 0 || written == 0) {
            dst->close(fh);
            if (err_out) *err_out = "dst_backend->write failed with errno " + std::to_string(rc);
            return false;
        }
        offset += written;
    }

    rc = dst->close(fh);
    if (rc != 0) {
        if (err_out) *err_out = "dst_backend->close failed with errno " + std::to_string(rc);
        return false;
    }
    return true;
}

bool write_blob_striped(Backend *dst,
                        uint64_t blob_id,
                        const uint8_t *data,
                        size_t len,
                        size_t stripe_bytes,
                        std::set<std::wstring> *created_cache,
                        uint64_t *stripes_written_out,
                        std::string *err_out) {
    const size_t eff_stripe = std::max(stripe_bytes, kMinStripeBytes);
    if (!ensure_dir_chain(dst, L".plyvstr\\blobs", created_cache, nullptr, err_out)) {
        return false;
    }

    if (len == 0) {
        const std::wstring spath = format_stripe_path_impl(blob_id, 0);
        if (!write_file_to_backend(dst, spath, nullptr, 0, created_cache, err_out)) {
            return false;
        }
        if (stripes_written_out) (*stripes_written_out)++;
        return true;
    }

    uint32_t stripe_idx = 0;
    size_t offset = 0;
    while (offset < len) {
        const size_t chunk = std::min(eff_stripe, len - offset);
        const std::wstring spath = format_stripe_path_impl(blob_id, stripe_idx);
        if (!write_file_to_backend(dst, spath, data + offset, chunk, created_cache, err_out)) {
            return false;
        }
        offset += chunk;
        ++stripe_idx;
        if (stripes_written_out) (*stripes_written_out)++;
    }
    return true;
}

struct SolidPackWriter {
    Backend *dst = nullptr;
    size_t stripe_bytes = kDefaultContainerStripeBytes;
    std::set<std::wstring> *created_cache = nullptr;
    uint32_t next_stripe_idx = 0;
    uint64_t total_pack_bytes = 0;
    std::vector<uint8_t> cur_stripe;
    std::vector<uint8_t> index_bytes; // 16 bytes per blob: {pack_offset_u64, length_u64}

    bool append_blob(const uint8_t *data,
                     size_t len,
                     uint64_t *stripes_flushed_out,
                     std::string *err_out) {
        const uint64_t blob_off = total_pack_bytes;
        append_u64_le(index_bytes, blob_off);
        append_u64_le(index_bytes, static_cast<uint64_t>(len));

        size_t pos = 0;
        while (pos < len) {
            const size_t space = stripe_bytes - cur_stripe.size();
            const size_t take = std::min(space, len - pos);
            cur_stripe.insert(cur_stripe.end(), data + pos, data + pos + take);
            pos += take;
            total_pack_bytes += take;
            if (cur_stripe.size() == stripe_bytes) {
                if (!flush_stripe(stripes_flushed_out, err_out)) return false;
            }
        }
        return true;
    }

    bool flush_stripe(uint64_t *stripes_flushed_out, std::string *err_out) {
        if (cur_stripe.empty()) return true;
        if (!ensure_dir_chain(dst, L".plyvstr", created_cache, nullptr, err_out)) {
            return false;
        }
        const std::wstring p = format_pack_path_impl(next_stripe_idx++);
        if (!write_file_to_backend(dst, p, cur_stripe.data(), cur_stripe.size(),
                                   created_cache, err_out)) {
            return false;
        }
        cur_stripe.clear();
        if (stripes_flushed_out) (*stripes_flushed_out)++;
        return true;
    }

    bool finalize(uint64_t *stripes_flushed_out, std::string *err_out) {
        if (!flush_stripe(stripes_flushed_out, err_out)) return false;
        if (!index_bytes.empty()) {
            if (!write_file_to_backend(dst, L".plyvstr\\blobs.idx",
                                       index_bytes.data(), index_bytes.size(),
                                       created_cache, err_out)) {
                return false;
            }
        }
        return true;
    }
};

bool read_local_file(const std::filesystem::path &path,
                     std::vector<uint8_t> &out,
                     std::string *err_out) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) {
        if (err_out) *err_out = "failed to open source file: " + path.string();
        return false;
    }
    const std::streamoff sz = ifs.tellg();
    if (sz < 0) {
        if (err_out) *err_out = "failed to tell size of source file: " + path.string();
        return false;
    }
    out.resize(static_cast<size_t>(sz));
    ifs.seekg(0, std::ios::beg);
    if (sz > 0 && !ifs.read(reinterpret_cast<char *>(out.data()), sz)) {
        if (err_out) *err_out = "failed to read source file: " + path.string();
        return false;
    }
    return true;
}

bool read_entire_backend_file(Backend *src,
                              const std::wstring &norm_path,
                              uint64_t expected_size,
                              std::vector<uint8_t> &out) {
    FileHandle fh = nullptr;
    if (src->open(norm_path, &fh, false) != 0 || !fh) {
        return false;
    }
    out.resize(static_cast<size_t>(expected_size));
    uint64_t off = 0;
    while (off < expected_size) {
        const size_t want = static_cast<size_t>(expected_size - off);
        size_t got = 0;
        const int rc = src->read(fh, out.data() + off, want, off, &got);
        if (rc != 0 || got == 0) {
            src->close(fh);
            return false;
        }
        off += got;
    }
    src->close(fh);
    return true;
}

bool pack_file_impl(const std::filesystem::path &src_file,
                    const std::wstring &rel_path,
                    Backend *dst_backend,
                    uint64_t *next_blob_id,
                    const ContainerPackOptions &opts,
                    std::set<std::wstring> *created_cache,
                    SolidPackWriter *solid_pack,
                    ContainerPackStats *stats,
                    std::string *err_out) {
    if (!dst_backend || !next_blob_id) {
        if (err_out) *err_out = "invalid null dst_backend or next_blob_id";
        return false;
    }
    const std::wstring norm = normalize_path_impl(rel_path);
    if (norm.empty() || is_internal_path_impl(norm)) {
        if (err_out) *err_out = "invalid or reserved relative path";
        return false;
    }

    std::vector<uint8_t> raw;
    if (!read_local_file(src_file, raw, err_out)) {
        return false;
    }

    if (stats) {
        stats->files_total++;
        stats->original_bytes += raw.size();
    }

    const bool starts_with_magic =
        raw.size() >= sizeof(kRecipeMagic) &&
        std::memcmp(raw.data(), kRecipeMagic, sizeof(kRecipeMagic)) == 0;

    bool use_recipe = false;
    VirtualStreamRecipe recipe;
    std::vector<std::vector<uint8_t>> staged_blobs;

    if (raw.size() >= opts.min_virtualize_bytes && !starts_with_magic) {
        ZipRoutingContext zctx = opts.zip_ctx;
        if (zctx.filename.empty()) {
            zctx.filename = src_file.filename().string();
        }
        auto staging_writer = [&staged_blobs](const uint8_t *d, size_t n) -> uint64_t {
            const uint64_t id = static_cast<uint64_t>(staged_blobs.size()) + 1u;
            staged_blobs.emplace_back(d, d + n);
            return id;
        };
        StreamScanStats scan_st{};
        std::string scan_err;
        if (scan_file_auto_to_recipe(raw.data(), raw.size(), zctx, staging_writer,
                                     recipe, &scan_st, &scan_err, opts.preflate_decode)) {
            if (!recipe.streams.empty() && !staged_blobs.empty()) {
                use_recipe = true;
            }
        }
    }

    if (!use_recipe && starts_with_magic) {
        staged_blobs.clear();
        staged_blobs.push_back(raw);
        recipe = VirtualStreamRecipe{};
        recipe.header.version = kRecipeVersion;
        recipe.header.codec_abi_ver = kCodecAbiZlibOnly;
        recipe.header.virtual_size = raw.size();
        SegmentDescriptor seg{};
        seg.virtual_offset = 0;
        seg.virtual_length = raw.size();
        seg.kind = SegKind::RawBlob;
        seg.blob_id = 1u;
        seg.source_offset = 0;
        recipe.segments.push_back(seg);
        use_recipe = true;
    }

    if (use_recipe) {
        std::vector<uint64_t> global_ids(staged_blobs.size() + 1u, 0);
        for (size_t i = 0; i < staged_blobs.size(); ++i) {
            const uint64_t gid = (*next_blob_id)++;
            global_ids[i + 1u] = gid;
            uint64_t stripes = 0;
            if (solid_pack) {
                if (!solid_pack->append_blob(staged_blobs[i].data(), staged_blobs[i].size(),
                                             &stripes, err_out)) {
                    return false;
                }
            } else {
                if (!write_blob_striped(dst_backend, gid,
                                        staged_blobs[i].data(), staged_blobs[i].size(),
                                        opts.stripe_bytes, created_cache, &stripes, err_out)) {
                    return false;
                }
            }
            if (stats) {
                stats->blobs_written++;
                stats->stripes_written += stripes;
                stats->blob_payload_bytes += staged_blobs[i].size();
            }
        }
        for (auto &sd : recipe.streams) {
            if (sd.blob_id > 0 && sd.blob_id < global_ids.size()) {
                sd.blob_id = global_ids[static_cast<size_t>(sd.blob_id)];
            }
        }
        for (auto &seg : recipe.segments) {
            if (seg.kind == SegKind::RawBlob &&
                seg.blob_id > 0 && seg.blob_id < global_ids.size()) {
                seg.blob_id = global_ids[static_cast<size_t>(seg.blob_id)];
            }
        }

        std::vector<uint8_t> wire;
        if (!serialize_recipe(recipe, wire, err_out)) {
            return false;
        }
        if (!write_file_to_backend(dst_backend, norm, wire.data(), wire.size(),
                                   created_cache, err_out)) {
            return false;
        }
        if (stats) {
            if (!recipe.streams.empty()) {
                stats->files_virtualized++;
            } else {
                stats->files_passthrough++;
            }
            stats->recipe_bytes += wire.size();
        }
        return true;
    }

    if (!write_file_to_backend(dst_backend, norm, raw.data(), raw.size(),
                               created_cache, err_out)) {
        return false;
    }
    if (stats) {
        stats->files_passthrough++;
        stats->passthrough_bytes += raw.size();
    }
    return true;
}

} // namespace

bool pack_file_to_backend(const std::filesystem::path &src_file,
                          const std::wstring &rel_path,
                          Backend *dst_backend,
                          uint64_t *next_blob_id,
                          const ContainerPackOptions &opts,
                          ContainerPackStats *stats,
                          std::string *err_out) {
    std::set<std::wstring> created_cache;
    return pack_file_impl(src_file, rel_path, dst_backend, next_blob_id,
                          opts, &created_cache, nullptr, stats, err_out);
}

bool pack_directory_to_backend(const std::filesystem::path &src_dir,
                               Backend *dst_backend,
                               const ContainerPackOptions &opts,
                               ContainerPackStats *stats_out,
                               std::string *err_out) {
    if (!dst_backend) {
        if (err_out) *err_out = "dst_backend is null";
        return false;
    }
    std::error_code ec;
    if (!std::filesystem::exists(src_dir, ec) || !std::filesystem::is_directory(src_dir, ec)) {
        if (err_out) *err_out = "source directory does not exist: " + src_dir.string();
        return false;
    }

    std::vector<std::wstring> dirs;
    std::vector<std::pair<std::wstring, std::filesystem::path>> files;

    for (auto it = std::filesystem::recursive_directory_iterator(src_dir, ec);
         !ec && it != std::filesystem::recursive_directory_iterator();
         it.increment(ec)) {
        const std::filesystem::path rel = std::filesystem::relative(it->path(), src_dir, ec);
        if (ec) continue;
        const std::wstring norm = normalize_path_impl(rel.wstring());
        if (norm.empty() || is_internal_path_impl(norm)) continue;

        if (it->is_directory(ec)) {
            dirs.push_back(norm);
        } else if (it->is_regular_file(ec)) {
            files.emplace_back(norm, it->path());
        }
    }
    if (ec) {
        if (err_out) *err_out = "failed iterating source directory: " + ec.message();
        return false;
    }

    std::sort(dirs.begin(), dirs.end());
    std::sort(files.begin(), files.end(),
              [](const auto &a, const auto &b) { return a.first < b.first; });

    const size_t eff_stripe = std::max(opts.stripe_bytes, kMinStripeBytes);
    ContainerPackStats local_stats{};
    std::set<std::wstring> created_cache;
    for (const auto &d : dirs) {
        if (!ensure_dir_chain(dst_backend, d, &created_cache, &local_stats.dirs_created, err_out)) {
            return false;
        }
    }

    SolidPackWriter solid_pack;
    solid_pack.dst = dst_backend;
    solid_pack.stripe_bytes = eff_stripe;
    solid_pack.created_cache = &created_cache;

    uint64_t next_blob_id = 1u;
    for (const auto &kv : files) {
        if (!pack_file_impl(kv.second, kv.first, dst_backend, &next_blob_id,
                            opts, &created_cache, &solid_pack, &local_stats, err_out)) {
            return false;
        }
    }

    uint64_t final_stripes = 0;
    if (!solid_pack.finalize(&final_stripes, err_out)) {
        return false;
    }
    local_stats.stripes_written += final_stripes;

    std::ostringstream oss;
    oss << "format=plyvstr-container-v1\n"
        << "blob_layout=solid-pack\n"
        << "stripe_bytes=" << eff_stripe << "\n"
        << "files_total=" << local_stats.files_total << "\n"
        << "files_virtualized=" << local_stats.files_virtualized << "\n"
        << "files_passthrough=" << local_stats.files_passthrough << "\n"
        << "blobs_written=" << local_stats.blobs_written << "\n"
        << "stripes_written=" << local_stats.stripes_written << "\n"
        << "original_bytes=" << local_stats.original_bytes << "\n"
        << "recipe_bytes=" << local_stats.recipe_bytes << "\n"
        << "blob_payload_bytes=" << local_stats.blob_payload_bytes << "\n"
        << "passthrough_bytes=" << local_stats.passthrough_bytes << "\n";
    const std::string manifest = oss.str();
    if (!write_file_to_backend(dst_backend, L".plyvstr\\manifest.v1",
                               reinterpret_cast<const uint8_t *>(manifest.data()),
                               manifest.size(), &created_cache, err_out)) {
        return false;
    }

    if (stats_out) *stats_out = local_stats;
    return true;
}

// ============================================================================
// VirtualStreamContainerBackend
// ============================================================================

VirtualStreamContainerBackend::VirtualStreamContainerBackend(
    std::shared_ptr<Backend> backing_store,
    size_t per_file_cache_bytes,
    ExternalCodecFn external_codec)
    : backing_store_(std::move(backing_store)),
      external_codec_(std::move(external_codec)),
      per_file_cache_bytes_(per_file_cache_bytes) {
    load_manifest_if_present();
}

std::wstring VirtualStreamContainerBackend::normalize_rel_path(const std::wstring &path) {
    return normalize_path_impl(path);
}

bool VirtualStreamContainerBackend::is_internal_meta_path(const std::wstring &norm_path) {
    return is_internal_path_impl(norm_path);
}

std::wstring VirtualStreamContainerBackend::format_blob_stripe_path(uint64_t blob_id,
                                                                    uint32_t stripe_idx) {
    return format_stripe_path_impl(blob_id, stripe_idx);
}

std::wstring VirtualStreamContainerBackend::format_pack_stripe_path(uint32_t stripe_idx) {
    return format_pack_path_impl(stripe_idx);
}

void VirtualStreamContainerBackend::load_manifest_if_present() {
    if (!backing_store_) return;
    FileStat st{};
    if (backing_store_->stat(L".plyvstr\\manifest.v1", &st) == 0 &&
        !st.is_directory && st.file_size > 0 && st.file_size <= 1024u * 1024u) {
        std::vector<uint8_t> buf;
        if (read_entire_backend_file(backing_store_.get(), L".plyvstr\\manifest.v1",
                                     st.file_size, buf)) {
            std::istringstream iss(std::string(reinterpret_cast<const char *>(buf.data()), buf.size()));
            std::string line;
            while (std::getline(iss, line)) {
                const size_t eq = line.find('=');
                if (eq == std::string::npos) continue;
                const std::string k = line.substr(0, eq);
                const std::string v = line.substr(eq + 1);
                if (k == "stripe_bytes") {
                    try {
                        const uint64_t parsed = std::stoull(v);
                        if (parsed >= kMinStripeBytes && parsed <= 256ull * 1024ull * 1024ull) {
                            stripe_bytes_ = static_cast<size_t>(parsed);
                        }
                    } catch (...) {
                    }
                }
            }
        }
    }

    FileStat idx_st{};
    if (backing_store_->stat(L".plyvstr\\blobs.idx", &idx_st) == 0 &&
        !idx_st.is_directory && idx_st.file_size >= 16u &&
        (idx_st.file_size % 16u) == 0u && idx_st.file_size <= 64u * 1024u * 1024u) {
        std::vector<uint8_t> raw_idx;
        if (read_entire_backend_file(backing_store_.get(), L".plyvstr\\blobs.idx",
                                     idx_st.file_size, raw_idx)) {
            const size_t count = raw_idx.size() / 16u;
            pack_index_.resize(count);
            for (size_t i = 0; i < count; ++i) {
                pack_index_[i].pack_offset = read_u64_le(raw_idx.data() + i * 16u);
                pack_index_[i].length = read_u64_le(raw_idx.data() + i * 16u + 8u);
            }
        }
    }
}

int VirtualStreamContainerBackend::read_pack_range(uint64_t abs_offset,
                                                   void *buf,
                                                   size_t size,
                                                   size_t *bytes_read) const {
    if (!backing_store_ || !bytes_read) return EINVAL;
    *bytes_read = 0;
    if (size == 0) return 0;

    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t remaining = size;
    uint64_t cur_off = abs_offset;

    while (remaining > 0) {
        const uint32_t stripe_idx = static_cast<uint32_t>(cur_off / stripe_bytes_);
        const uint64_t in_stripe = cur_off % stripe_bytes_;
        const size_t want = static_cast<size_t>(
            std::min<uint64_t>(remaining, stripe_bytes_ - in_stripe));

        const std::wstring spath = format_pack_stripe_path(stripe_idx);
        FileHandle fh = nullptr;
        int rc = backing_store_->open(spath, &fh, false);
        if (rc != 0 || !fh) {
            if (*bytes_read > 0 && rc == ENOENT) break;
            return (rc != 0) ? rc : EIO;
        }
        size_t got = 0;
        rc = backing_store_->read(fh, dst, want, in_stripe, &got);
        backing_store_->close(fh);
        if (rc != 0) return rc;
        if (got == 0) break;

        dst += got;
        *bytes_read += got;
        cur_off += got;
        remaining -= got;
        if (got < want) break;
    }
    return 0;
}

int VirtualStreamContainerBackend::read_blob_striped(uint64_t blob_id,
                                                     void *buf,
                                                     size_t size,
                                                     uint64_t offset,
                                                     size_t *bytes_read) const {
    if (!backing_store_ || !bytes_read) return EINVAL;
    *bytes_read = 0;
    if (size == 0) return 0;

    if (!pack_index_.empty()) {
        if (blob_id == 0 || blob_id > pack_index_.size()) return ENOENT;
        const PackBlobEntry &e = pack_index_[static_cast<size_t>(blob_id - 1u)];
        if (offset >= e.length) return 0;
        const size_t clamped = static_cast<size_t>(
            std::min<uint64_t>(size, e.length - offset));
        return read_pack_range(e.pack_offset + offset, buf, clamped, bytes_read);
    }

    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t remaining = size;
    uint64_t cur_off = offset;

    while (remaining > 0) {
        const uint32_t stripe_idx = static_cast<uint32_t>(cur_off / stripe_bytes_);
        const uint64_t in_stripe = cur_off % stripe_bytes_;
        const size_t want = static_cast<size_t>(
            std::min<uint64_t>(remaining, stripe_bytes_ - in_stripe));

        const std::wstring spath = format_blob_stripe_path(blob_id, stripe_idx);
        FileHandle fh = nullptr;
        int rc = backing_store_->open(spath, &fh, false);
        if (rc != 0 || !fh) {
            if (*bytes_read > 0 && rc == ENOENT) break;
            return (rc != 0) ? rc : EIO;
        }
        size_t got = 0;
        rc = backing_store_->read(fh, dst, want, in_stripe, &got);
        backing_store_->close(fh);
        if (rc != 0) return rc;
        if (got == 0) break;

        dst += got;
        *bytes_read += got;
        cur_off += got;
        remaining -= got;
        if (got < want) break;
    }
    return 0;
}

int VirtualStreamContainerBackend::resolve_file_entry(const std::wstring &norm_path,
                                                      const FileStat &backing_st,
                                                      EntryInfo *out) {
    if (!backing_store_ || !out) return EINVAL;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resolved_files_.find(norm_path);
        if (it != resolved_files_.end()) {
            *out = it->second;
            return 0;
        }
    }

    EntryInfo info{};
    info.is_virtual = false;
    info.virtual_size = backing_st.file_size;

    if (backing_st.file_size >= sizeof(kRecipeMagic) &&
        backing_st.file_size <= kMaxRecipeFileBytes) {
        FileHandle fh = nullptr;
        if (backing_store_->open(norm_path, &fh, false) == 0 && fh) {
            uint8_t magic[sizeof(kRecipeMagic)]{};
            size_t got = 0;
            const int rrc = backing_store_->read(fh, magic, sizeof(magic), 0, &got);
            backing_store_->close(fh);
            if (rrc == 0 && got == sizeof(magic) &&
                std::memcmp(magic, kRecipeMagic, sizeof(kRecipeMagic)) == 0) {
                std::vector<uint8_t> wire;
                if (read_entire_backend_file(backing_store_.get(), norm_path,
                                             backing_st.file_size, wire)) {
                    VirtualStreamRecipe recipe;
                    std::string derr;
                    if (deserialize_recipe(wire.data(), wire.size(), recipe, &derr)) {
                        BlobReaderFn reader = [this](uint64_t bid, void *b, size_t sz,
                                                     uint64_t off, size_t *br) -> int {
                            return this->read_blob_striped(bid, b, sz, off, br);
                        };
                        info.is_virtual = true;
                        info.virtual_size = recipe.header.virtual_size;
                        info.view = std::make_shared<VirtualStreamView>(
                            std::move(recipe), std::move(reader),
                            per_file_cache_bytes_, external_codec_);
                    }
                }
            }
        }
    }

    {
        std::lock_guard<std::mutex> lk(mu_);
        auto [it, inserted] = resolved_files_.emplace(norm_path, info);
        *out = it->second;
    }
    return 0;
}

int VirtualStreamContainerBackend::stat(const std::wstring &path, FileStat *out) {
    if (!backing_store_ || !out) return EINVAL;
    const std::wstring norm = normalize_rel_path(path);
    if (is_internal_meta_path(norm)) return ENOENT;

    FileStat st{};
    const int rc = backing_store_->stat(norm, &st);
    if (rc != 0) return rc;

    st.attributes |= kAttrReadonly;
    if (!st.is_directory) {
        EntryInfo info{};
        const int rrc = resolve_file_entry(norm, st, &info);
        if (rrc != 0) return rrc;
        if (info.is_virtual) {
            st.file_size = info.virtual_size;
            st.alloc_size = info.virtual_size;
        }
    }
    *out = st;
    return 0;
}

int VirtualStreamContainerBackend::open(const std::wstring &path,
                                        FileHandle *out,
                                        bool writeable) {
    if (!backing_store_ || !out) return EINVAL;
    *out = nullptr;
    if (writeable) return EROFS;

    const std::wstring norm = normalize_rel_path(path);
    if (is_internal_meta_path(norm)) return ENOENT;

    FileStat st{};
    int rc = backing_store_->stat(norm, &st);
    if (rc != 0) return rc;
    if (st.is_directory) return EISDIR;

    EntryInfo info{};
    rc = resolve_file_entry(norm, st, &info);
    if (rc != 0) return rc;

    if (info.is_virtual) {
        auto *h = new OpenHandle{true, info.view, nullptr};
        *out = static_cast<FileHandle>(h);
        return 0;
    }

    FileHandle bfh = nullptr;
    rc = backing_store_->open(norm, &bfh, false);
    if (rc != 0) return rc;
    auto *h = new OpenHandle{false, nullptr, bfh};
    *out = static_cast<FileHandle>(h);
    return 0;
}

int VirtualStreamContainerBackend::read(FileHandle fh,
                                        void *buf,
                                        size_t size,
                                        uint64_t offset,
                                        size_t *bytes_read) {
    if (!backing_store_ || !fh || !bytes_read) return EINVAL;
    auto *h = static_cast<OpenHandle *>(fh);
    if (h->is_virtual) {
        if (!h->view) return EBADF;
        return h->view->pread(buf, size, offset, bytes_read);
    }
    return backing_store_->read(h->backing_fh, buf, size, offset, bytes_read);
}

int VirtualStreamContainerBackend::close(FileHandle fh) {
    if (!fh) return EINVAL;
    auto *h = static_cast<OpenHandle *>(fh);
    int rc = 0;
    if (!h->is_virtual && h->backing_fh && backing_store_) {
        rc = backing_store_->close(h->backing_fh);
    }
    delete h;
    return rc;
}

int VirtualStreamContainerBackend::readdir(const std::wstring &path,
                                           std::vector<DirEntry> *out) {
    if (!backing_store_ || !out) return EINVAL;
    out->clear();
    const std::wstring norm = normalize_rel_path(path);
    if (is_internal_meta_path(norm)) return ENOENT;

    std::vector<DirEntry> raw_entries;
    const int rc = backing_store_->readdir(norm, &raw_entries);
    if (rc != 0) return rc;

    out->reserve(raw_entries.size());
    for (auto &de : raw_entries) {
        if (norm.empty() && de.name == L".plyvstr") {
            continue;
        }
        const std::wstring child_norm = norm.empty() ? de.name : (norm + L"\\" + de.name);
        de.attributes |= kAttrReadonly;
        if ((de.attributes & 0x10u) == 0) {
            FileStat st{};
            st.is_directory = false;
            st.file_size = de.file_size;
            st.alloc_size = de.file_size;
            st.attributes = de.attributes;
            EntryInfo info{};
            if (resolve_file_entry(child_norm, st, &info) == 0 && info.is_virtual) {
                de.file_size = info.virtual_size;
            }
        }
        out->push_back(std::move(de));
    }
    return 0;
}

std::wstring VirtualStreamContainerBackend::base_path() const {
    return backing_store_ ? backing_store_->base_path() : L"";
}

int VirtualStreamContainerBackend::create(const std::wstring &, uint32_t, FileHandle *) { return EROFS; }
int VirtualStreamContainerBackend::write(FileHandle, const void *, size_t, uint64_t, size_t *) { return EROFS; }
int VirtualStreamContainerBackend::mkdir(const std::wstring &) { return EROFS; }
int VirtualStreamContainerBackend::unlink(const std::wstring &) { return EROFS; }
int VirtualStreamContainerBackend::rmdir(const std::wstring &) { return EROFS; }
int VirtualStreamContainerBackend::rename(const std::wstring &, const std::wstring &) { return EROFS; }
int VirtualStreamContainerBackend::create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) { return EROFS; }
int VirtualStreamContainerBackend::query_block(const std::wstring &, uint64_t, bool *) { return ENOTSUP; }
int VirtualStreamContainerBackend::mark_block(const std::wstring &, uint64_t) { return EROFS; }
int VirtualStreamContainerBackend::snapshot(const std::wstring &, const std::wstring &) { return EROFS; }
int VirtualStreamContainerBackend::rollback(const std::wstring &, const std::wstring &) { return EROFS; }

void VirtualStreamContainerBackend::configure_cache(const BackendCacheHints &hints) {
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (hints.prefer_zero_data_cache) {
            per_file_cache_bytes_ = 0;
        } else if (hints.has_data_cache_mb) {
            per_file_cache_bytes_ = hints.data_cache_mb * 1024u * 1024u;
        }
    }
    if (backing_store_) backing_store_->configure_cache(hints);
}

void VirtualStreamContainerBackend::trim_idle_caches(uint64_t idle_sec) {
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto &kv : resolved_files_) {
            if (kv.second.view) kv.second.view->clear_cache();
        }
    }
    if (backing_store_) backing_store_->trim_idle_caches(idle_sec);
}

std::string VirtualStreamContainerBackend::format_cache_stats() const {
    size_t vfiles = 0;
    size_t cached_streams = 0;
    size_t cached_bytes = 0;
    uint64_t hits = 0;
    uint64_t misses = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto &kv : resolved_files_) {
            if (!kv.second.view) continue;
            ++vfiles;
            const auto st = kv.second.view->cache_stats();
            cached_streams += st.cached_streams;
            cached_bytes += st.cached_bytes;
            hits += st.hits;
            misses += st.misses;
        }
    }
    std::ostringstream oss;
    oss << "vstream_container_backend: vfiles=" << vfiles
        << " pack_blobs=" << pack_index_.size()
        << " cached_streams=" << cached_streams
        << " cached_bytes=" << cached_bytes
        << " hits=" << hits
        << " misses=" << misses
        << " stripe_bytes=" << stripe_bytes_;
    if (backing_store_) {
        oss << " | backing={" << backing_store_->format_cache_stats() << "}";
    }
    return oss.str();
}

} // namespace vstream
} // namespace plyfs
