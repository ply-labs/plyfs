#include "vstream/vstream_view.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#ifdef PLYFS_VSTREAM_HAS_ZLIB
#include <zlib.h>
#endif

#ifdef PLYFS_VSTREAM_HAS_BZIP2
#include <bzlib.h>
#elif !defined(_WIN32)
#include <dlfcn.h>
#endif

#ifdef PLYFS_VSTREAM_HAS_PREFLATE
#include "vstream/preflate_abi.h"
#endif

namespace plyfs {
namespace vstream {

namespace {

#ifdef PLYFS_VSTREAM_HAS_ZLIB
int reencode_zlib_l1(const StreamDescriptor &desc,
                     const uint8_t *plain,
                     size_t plain_len,
                     std::vector<uint8_t> &out) {
    const int wbits = (desc.codec_kind == CodecKind::ZlibDeflateRawL1)
                          ? -static_cast<int>(desc.zlib_wbits ? desc.zlib_wbits : 15)
                          : static_cast<int>(desc.zlib_wbits ? desc.zlib_wbits : 15);
    const int level = desc.zlib_level ? static_cast<int>(desc.zlib_level) : Z_DEFAULT_COMPRESSION;
    const int mem = desc.zlib_mem_level ? static_cast<int>(desc.zlib_mem_level) : 8;
    const int strat = static_cast<int>(desc.zlib_strategy);

    z_stream zs{};
    if (deflateInit2(&zs, level, Z_DEFLATED, wbits, mem, strat) != Z_OK) {
        return EIO;
    }

    size_t bound = static_cast<size_t>(deflateBound(&zs, static_cast<uLong>(plain_len))) + 64u;
    if (desc.compressed_size > bound) bound = desc.compressed_size + 64u;
    out.resize(bound);

    zs.next_in = const_cast<Bytef *>(plain);
    zs.avail_in = static_cast<uInt>(plain_len);
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(out.size());

    const int rc = deflate(&zs, Z_FINISH);
    const size_t produced = static_cast<size_t>(zs.total_out);
    deflateEnd(&zs);

    if (rc != Z_STREAM_END) return EIO;
    out.resize(produced);
    return 0;
}
#endif

#if !defined(PLYFS_VSTREAM_HAS_BZIP2) && !defined(_WIN32)
using BzBuffToBuffCompressFn = int (*)(char *dest,
                                       unsigned int *destLen,
                                       char *source,
                                       unsigned int sourceLen,
                                       int blockSize100k,
                                       int verbosity,
                                       int workFactor);

BzBuffToBuffCompressFn resolve_bz2_compress() {
    static BzBuffToBuffCompressFn fn = []() -> BzBuffToBuffCompressFn {
        const char *candidates[] = {"libbz2.so.1.0", "libbz2.so.1", "libbz2.so", "libbz2.dylib"};
        for (const char *lib : candidates) {
            void *h = ::dlopen(lib, RTLD_LAZY | RTLD_LOCAL);
            if (!h) continue;
            void *sym = ::dlsym(h, "BZ2_bzBuffToBuffCompress");
            if (sym) {
                BzBuffToBuffCompressFn out = nullptr;
                std::memcpy(&out, &sym, sizeof(out));
                return out;
            }
        }
        return nullptr;
    }();
    return fn;
}
#endif

int reencode_bzip2_l1(const StreamDescriptor &desc,
                      const uint8_t *plain,
                      size_t plain_len,
                      std::vector<uint8_t> &out) {
    const int bs = (desc.zlib_level >= 1 && desc.zlib_level <= 9)
                       ? static_cast<int>(desc.zlib_level)
                       : 9;
    const size_t cap = std::max<size_t>(
        static_cast<size_t>(desc.compressed_size) + 1024u,
        plain_len + plain_len / 50u + 1024u);
    if (cap > 0x7FFFFFFFu || plain_len > 0x7FFFFFFFu) return EFBIG;
    out.resize(cap);
    unsigned int dst_len = static_cast<unsigned int>(cap);

#ifdef PLYFS_VSTREAM_HAS_BZIP2
    const int rc = BZ2_bzBuffToBuffCompress(
        reinterpret_cast<char *>(out.data()), &dst_len,
        const_cast<char *>(reinterpret_cast<const char *>(plain)),
        static_cast<unsigned int>(plain_len), bs, 0, 30);
    if (rc != BZ_OK) return EIO;
    out.resize(dst_len);
    return 0;
#elif !defined(_WIN32)
    auto fn = resolve_bz2_compress();
    if (!fn) return ENOTSUP;
    const int rc = fn(reinterpret_cast<char *>(out.data()), &dst_len,
                      const_cast<char *>(reinterpret_cast<const char *>(plain)),
                      static_cast<unsigned int>(plain_len), bs, 0, 30);
    if (rc != 0) return EIO;
    out.resize(dst_len);
    return 0;
#else
    (void)bs;
    (void)plain;
    (void)plain_len;
    return ENOTSUP;
#endif
}


struct Lz4fViewFrameInfo {
    unsigned int blockSizeID;
    unsigned int blockMode;
    unsigned int contentChecksumFlag;
    unsigned int frameType;
    unsigned long long contentSize;
    unsigned int dictID;
    unsigned int blockChecksumFlag;
};

struct Lz4fViewPreferences {
    Lz4fViewFrameInfo frameInfo;
    int compressionLevel;
    unsigned int autoFlush;
    unsigned int favorDecSpeed;
    unsigned int reserved[3];
};

struct Lz4fViewApi {
    unsigned (*is_error)(size_t code) = nullptr;
    size_t (*compress_frame_bound)(size_t src_size, const Lz4fViewPreferences *prefs) = nullptr;
    size_t (*compress_frame)(void *dst, size_t dst_cap, const void *src, size_t src_size,
                             const Lz4fViewPreferences *prefs) = nullptr;
    bool loaded() const { return is_error && compress_frame_bound && compress_frame; }
};

const Lz4fViewApi &resolve_lz4f_view_api() {
    static Lz4fViewApi api = []() {
        Lz4fViewApi out{};
#ifdef _WIN32
        const char *candidates[] = {"liblz4.dll", "lz4.dll"};
        for (const char *lib : candidates) {
            HMODULE h = ::LoadLibraryA(lib);
            if (!h) continue;
            auto load_sym = [h](const char *name, auto &fn_out) -> bool {
                FARPROC p = ::GetProcAddress(h, name);
                if (!p) return false;
                std::memcpy(&fn_out, &p, sizeof(fn_out));
                return true;
            };
            if (load_sym("LZ4F_isError", out.is_error) &&
                load_sym("LZ4F_compressFrameBound", out.compress_frame_bound) &&
                load_sym("LZ4F_compressFrame", out.compress_frame)) {
                return out;
            }
            out = Lz4fViewApi{};
        }
#else
        const char *candidates[] = {"liblz4.so.1", "liblz4.so", "liblz4.1.dylib", "liblz4.dylib"};
        for (const char *lib : candidates) {
            void *h = ::dlopen(lib, RTLD_LAZY | RTLD_LOCAL);
            if (!h) continue;
            auto load_sym = [h](const char *name, auto &fn_out) -> bool {
                void *p = ::dlsym(h, name);
                if (!p) return false;
                std::memcpy(&fn_out, &p, sizeof(fn_out));
                return true;
            };
            if (load_sym("LZ4F_isError", out.is_error) &&
                load_sym("LZ4F_compressFrameBound", out.compress_frame_bound) &&
                load_sym("LZ4F_compressFrame", out.compress_frame)) {
                return out;
            }
            out = Lz4fViewApi{};
        }
#endif
        return out;
    }();
    return api;
}

int reencode_lz4_l1(const StreamDescriptor &desc,
                    const uint8_t *plain,
                    size_t plain_len,
                    std::vector<uint8_t> &out) {
    const auto &api = resolve_lz4f_view_api();
    if (!api.loaded()) return ENOTSUP;

    const uint8_t block_size_id = (desc.zlib_mem_level >= 4u && desc.zlib_mem_level <= 7u)
                                      ? desc.zlib_mem_level
                                      : 4u;
    const uint8_t flags_mask = desc.zlib_strategy;

    Lz4fViewPreferences prefs{};
    prefs.frameInfo.blockSizeID = block_size_id;
    prefs.frameInfo.blockMode = (flags_mask & 1u) ? 1u : 0u;
    prefs.frameInfo.contentChecksumFlag = (flags_mask & 2u) ? 1u : 0u;
    prefs.frameInfo.blockChecksumFlag = (flags_mask & 4u) ? 1u : 0u;
    prefs.frameInfo.contentSize = (flags_mask & 8u) ? static_cast<unsigned long long>(plain_len) : 0ull;
    prefs.compressionLevel = static_cast<int>(desc.zlib_level);

    const size_t bound = api.compress_frame_bound(plain_len, &prefs);
    if (bound == 0 || bound > 256u * 1024u * 1024u) return EFBIG;
    out.resize(bound);
    const size_t written = api.compress_frame(out.data(), out.size(), plain, plain_len, &prefs);
    if (api.is_error(written)) return EIO;
    out.resize(written);
    return 0;
}

} // namespace

bool VirtualStreamView::is_bzip2_runtime_available() {
#ifdef PLYFS_VSTREAM_HAS_BZIP2
    return true;
#elif !defined(_WIN32)
    return resolve_bz2_compress() != nullptr;
#else
    return false;
#endif
}

bool VirtualStreamView::is_lz4_runtime_available() {
    return resolve_lz4f_view_api().loaded();
}

VirtualStreamView::VirtualStreamView(VirtualStreamRecipe recipe,
                                     BlobReaderFn blob_reader,
                                     size_t cache_budget_bytes,
                                     ExternalCodecFn external_codec)
    : recipe_(std::move(recipe)),
      blob_reader_(std::move(blob_reader)),
      external_codec_(std::move(external_codec)),
      cache_budget_bytes_(cache_budget_bytes) {}

void VirtualStreamView::clear_cache() {
    std::lock_guard<std::mutex> lk(mu_);
    lru_.clear();
    index_.clear();
    cached_bytes_ = 0;
}

StreamCacheStats VirtualStreamView::cache_stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    StreamCacheStats s;
    s.cached_streams = lru_.size();
    s.cached_bytes = cached_bytes_;
    s.max_bytes = cache_budget_bytes_;
    s.hits = hits_;
    s.misses = misses_;
    s.evictions = evictions_;
    return s;
}

void VirtualStreamView::evict_if_needed_locked() {
    while (cached_bytes_ > cache_budget_bytes_ && !lru_.empty()) {
        const auto &tail = lru_.back();
        cached_bytes_ -= tail.data.size();
        index_.erase(tail.stream_id);
        lru_.pop_back();
        ++evictions_;
    }
}

int VirtualStreamView::materialize_stream(uint32_t stream_id, std::vector<uint8_t> &out) {
    if (stream_id >= recipe_.streams.size()) return EINVAL;
    if (!blob_reader_) return EIO;

    const auto &desc = recipe_.streams[stream_id];
    std::vector<uint8_t> plain(static_cast<size_t>(desc.uncompressed_size));
    uint64_t got = 0;
    while (got < desc.uncompressed_size) {
        size_t chunk = 0;
        const int rc = blob_reader_(desc.blob_id,
                                    plain.data() + static_cast<size_t>(got),
                                    static_cast<size_t>(desc.uncompressed_size - got),
                                    got,
                                    &chunk);
        if (rc != 0) return rc;
        if (chunk == 0) return EIO;
        got += chunk;
    }

    const uint8_t *patch_ptr =
        desc.patch_length ? (recipe_.patch_pool.data() + desc.patch_offset) : nullptr;

    switch (desc.codec_kind) {
        case CodecKind::ZlibDeflateRawL1:
        case CodecKind::ZlibStreamL1: {
#ifdef PLYFS_VSTREAM_HAS_ZLIB
            const int rc = reencode_zlib_l1(desc, plain.data(), plain.size(), out);
            if (rc != 0) return rc;
            if (out.size() != desc.compressed_size) return EIO;
            return 0;
#else
            if (external_codec_) {
                const int rc = external_codec_(desc, plain.data(), plain.size(),
                                               patch_ptr, desc.patch_length, out);
                if (rc != 0) return rc;
                if (out.size() != desc.compressed_size) return EIO;
                return 0;
            }
            return ENOTSUP;
#endif
        }
        case CodecKind::Bzip2L1: {
            const int rc = reencode_bzip2_l1(desc, plain.data(), plain.size(), out);
            if (rc == 0) {
                if (out.size() != desc.compressed_size) return EIO;
                return 0;
            }
            if (external_codec_) {
                const int erc = external_codec_(desc, plain.data(), plain.size(),
                                                patch_ptr, desc.patch_length, out);
                if (erc != 0) return erc;
                if (out.size() != desc.compressed_size) return EIO;
                return 0;
            }
            return rc;
        }
        case CodecKind::Lz4L1: {
            if (external_codec_) {
                const int erc = external_codec_(desc, plain.data(), plain.size(),
                                                patch_ptr, desc.patch_length, out);
                if (erc != 0) return erc;
                if (out.size() != desc.compressed_size) return EIO;
                return 0;
            }
            const int rc = reencode_lz4_l1(desc, plain.data(), plain.size(), out);
            if (rc != 0) return rc;
            if (out.size() != desc.compressed_size) return EIO;
            return 0;
        }
        case CodecKind::PreflateRawL2:
        case CodecKind::PreflateZlibL2: {
            if (external_codec_) {
                const int rc = external_codec_(desc, plain.data(), plain.size(),
                                               patch_ptr, desc.patch_length, out);
                if (rc != 0) return rc;
                if (out.size() != desc.compressed_size) return EIO;
                return 0;
            }
#ifdef PLYFS_VSTREAM_HAS_PREFLATE
            uint8_t *comp_ptr = nullptr;
            size_t comp_len = 0;
            const int rc = plyfs_preflate_reencode(
                plain.data(), plain.size(), patch_ptr, desc.patch_length, &comp_ptr, &comp_len);
            if (rc != 0) return rc;
            out.assign(comp_ptr, comp_ptr + comp_len);
            plyfs_preflate_free(comp_ptr, comp_len);
            if (out.size() != desc.compressed_size) return EIO;
            return 0;
#else
            return ENOTSUP;
#endif
        }
        default: {
            if (external_codec_) {
                const int rc = external_codec_(desc, plain.data(), plain.size(),
                                               patch_ptr, desc.patch_length, out);
                if (rc != 0) return rc;
                if (out.size() != desc.compressed_size) return EIO;
                return 0;
            }
            return ENOTSUP;
        }
    }
}

int VirtualStreamView::get_or_materialize_stream(uint32_t stream_id, std::vector<uint8_t> &out) {
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = index_.find(stream_id);
        if (it != index_.end()) {
            lru_.splice(lru_.begin(), lru_, it->second);
            out = it->second->data;
            ++hits_;
            return 0;
        }
        ++misses_;
    }

    std::vector<uint8_t> fresh;
    const int rc = materialize_stream(stream_id, fresh);
    if (rc != 0) return rc;

    if (cache_budget_bytes_ > 0 && fresh.size() <= cache_budget_bytes_) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = index_.find(stream_id);
        if (it == index_.end()) {
            lru_.push_front(CacheNode{stream_id, fresh});
            index_[stream_id] = lru_.begin();
            cached_bytes_ += fresh.size();
            evict_if_needed_locked();
        }
    }
    out = std::move(fresh);
    return 0;
}

int VirtualStreamView::pread(void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (!bytes_read) return EINVAL;
    *bytes_read = 0;
    if (size == 0 || offset >= recipe_.header.virtual_size) return 0;
    if (!buf) return EINVAL;

    const uint64_t avail_total = recipe_.header.virtual_size - offset;
    const size_t to_read =
        static_cast<size_t>((static_cast<uint64_t>(size) < avail_total) ? size : avail_total);

    auto *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    uint64_t cur = offset;

    // O(log N) binary search for first segment containing `cur`
    auto it = std::upper_bound(
        recipe_.segments.begin(), recipe_.segments.end(), cur,
        [](uint64_t pos, const SegmentDescriptor &seg) { return pos < seg.virtual_offset; });
    if (it != recipe_.segments.begin()) --it;

    while (done < to_read && it != recipe_.segments.end()) {
        if (cur >= it->virtual_offset + it->virtual_length) {
            ++it;
            continue;
        }
        const uint64_t seg_in = cur - it->virtual_offset;
        const uint64_t seg_rem = it->virtual_length - seg_in;
        const size_t want = static_cast<size_t>(
            (static_cast<uint64_t>(to_read - done) < seg_rem) ? (to_read - done) : seg_rem);

        if (it->kind == SegKind::InlineSkeleton) {
            const uint64_t skel_off = it->source_offset + seg_in;
            if (skel_off + want > recipe_.skeleton.size()) return EIO;
            std::memcpy(dst + done, recipe_.skeleton.data() + static_cast<size_t>(skel_off), want);
        } else if (it->kind == SegKind::RawBlob) {
            if (!blob_reader_) return EIO;
            size_t got = 0;
            while (got < want) {
                size_t n = 0;
                const int rc = blob_reader_(it->blob_id,
                                            dst + done + got,
                                            want - got,
                                            it->source_offset + seg_in + got,
                                            &n);
                if (rc != 0) return rc;
                if (n == 0) return EIO;
                got += n;
            }
        } else if (it->kind == SegKind::CodecReencode) {
            std::vector<uint8_t> mat;
            const int rc = get_or_materialize_stream(it->stream_id, mat);
            if (rc != 0) return rc;
            const uint64_t mat_off = it->stream_slice_offset + seg_in;
            if (mat_off + want > mat.size()) return EIO;
            std::memcpy(dst + done, mat.data() + static_cast<size_t>(mat_off), want);
        } else {
            return EIO;
        }

        done += want;
        cur += want;
        if (cur >= it->virtual_offset + it->virtual_length) ++it;
    }

    *bytes_read = done;
    return 0;
}

} // namespace vstream
} // namespace plyfs
