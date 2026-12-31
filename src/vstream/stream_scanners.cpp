#include "vstream/stream_scanners.h"

#include <algorithm>
#include <cstring>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif
#include <vector>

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

uint32_t rd_be32(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

void append_skel(VirtualStreamRecipe &recipe, const uint8_t *p, size_t n) {
    if (n == 0) return;
    const uint64_t off = recipe.skeleton.size();
    recipe.skeleton.insert(recipe.skeleton.end(), p, p + n);
    SegmentDescriptor seg;
    seg.virtual_offset = recipe.header.virtual_size;
    seg.virtual_length = n;
    seg.kind = SegKind::InlineSkeleton;
    seg.codec_kind = CodecKind::None;
    seg.source_offset = off;
    recipe.segments.push_back(seg);
    recipe.header.virtual_size += n;
}

void append_raw(VirtualStreamRecipe &recipe, uint64_t bid, size_t n) {
    if (n == 0) return;
    SegmentDescriptor seg;
    seg.virtual_offset = recipe.header.virtual_size;
    seg.virtual_length = n;
    seg.kind = SegKind::RawBlob;
    seg.codec_kind = CodecKind::None;
    seg.blob_id = bid;
    recipe.segments.push_back(seg);
    recipe.header.virtual_size += n;
}


struct Lz4fFrameInfo {
    unsigned int blockSizeID;
    unsigned int blockMode;
    unsigned int contentChecksumFlag;
    unsigned int frameType;
    unsigned long long contentSize;
    unsigned int dictID;
    unsigned int blockChecksumFlag;
};

struct Lz4fPreferences {
    Lz4fFrameInfo frameInfo;
    int compressionLevel;
    unsigned int autoFlush;
    unsigned int favorDecSpeed;
    unsigned int reserved[3];
};

struct Lz4fApi {
    unsigned (*is_error)(size_t code) = nullptr;
    size_t (*compress_frame_bound)(size_t src_size, const Lz4fPreferences *prefs) = nullptr;
    size_t (*compress_frame)(void *dst, size_t dst_cap, const void *src, size_t src_size,
                             const Lz4fPreferences *prefs) = nullptr;
    size_t (*create_dctx)(void **dctx_ptr, unsigned version) = nullptr;
    size_t (*free_dctx)(void *dctx) = nullptr;
    size_t (*decompress)(void *dctx, void *dst, size_t *dst_size,
                         const void *src, size_t *src_size, const void *opts) = nullptr;
    bool loaded() const {
        return is_error && compress_frame_bound && compress_frame &&
               create_dctx && free_dctx && decompress;
    }
};

const Lz4fApi &resolve_lz4f_api() {
    static Lz4fApi api = []() {
        Lz4fApi out{};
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
                load_sym("LZ4F_compressFrame", out.compress_frame) &&
                load_sym("LZ4F_createDecompressionContext", out.create_dctx) &&
                load_sym("LZ4F_freeDecompressionContext", out.free_dctx) &&
                load_sym("LZ4F_decompress", out.decompress)) {
                return out;
            }
            out = Lz4fApi{};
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
                load_sym("LZ4F_compressFrame", out.compress_frame) &&
                load_sym("LZ4F_createDecompressionContext", out.create_dctx) &&
                load_sym("LZ4F_freeDecompressionContext", out.free_dctx) &&
                load_sym("LZ4F_decompress", out.decompress)) {
                return out;
            }
            out = Lz4fApi{};
        }
#endif
        return out;
    }();
    return api;
}

bool lz4_decompress_single_frame(const uint8_t *src, size_t src_len, std::vector<uint8_t> &plain) {
    const auto &api = resolve_lz4f_api();
    if (!api.loaded() || !src || src_len < 11) return false;

    void *dctx = nullptr;
    if (api.is_error(api.create_dctx(&dctx, 100u)) || !dctx) return false;

    plain.clear();
    std::vector<uint8_t> chunk(64u * 1024u);
    size_t src_pos = 0;
    size_t hint = 1;
    static constexpr size_t kMaxPlainBytes = 128u * 1024u * 1024u;

    while (hint != 0 && src_pos < src_len) {
        size_t dst_sz = chunk.size();
        size_t in_sz = src_len - src_pos;
        hint = api.decompress(dctx, chunk.data(), &dst_sz, src + src_pos, &in_sz, nullptr);
        if (api.is_error(hint)) {
            api.free_dctx(dctx);
            return false;
        }
        if (dst_sz > 0) {
            if (plain.size() + dst_sz > kMaxPlainBytes) {
                api.free_dctx(dctx);
                return false;
            }
            plain.insert(plain.end(), chunk.data(), chunk.data() + dst_sz);
        }
        if (in_sz == 0 && dst_sz == 0 && hint != 0) {
            api.free_dctx(dctx);
            return false;
        }
        src_pos += in_sz;
    }

    api.free_dctx(dctx);
    // Require exact single-frame termination consuming all bytes
    return hint == 0 && src_pos == src_len;
}

bool lz4_recompress_exact(const uint8_t *plain,
                          size_t plain_len,
                          uint8_t block_size_id,
                          uint8_t flags_mask,
                          const uint8_t *expected,
                          size_t expected_len,
                          int *matched_level_out) {
    const auto &api = resolve_lz4f_api();
    if (!api.loaded()) return false;

    static constexpr int kCandidateLevels[] = {0, 1, 3, 6, 9, 12};
    for (int level : kCandidateLevels) {
        Lz4fPreferences prefs{};
        prefs.frameInfo.blockSizeID = block_size_id;
        prefs.frameInfo.blockMode = (flags_mask & 1u) ? 1u : 0u;
        prefs.frameInfo.contentChecksumFlag = (flags_mask & 2u) ? 1u : 0u;
        prefs.frameInfo.blockChecksumFlag = (flags_mask & 4u) ? 1u : 0u;
        prefs.frameInfo.contentSize = (flags_mask & 8u) ? static_cast<unsigned long long>(plain_len) : 0ull;
        prefs.compressionLevel = level;

        const size_t bound = api.compress_frame_bound(plain_len, &prefs);
        if (bound == 0 || bound > 256u * 1024u * 1024u) continue;
        std::vector<uint8_t> out(bound);
        const size_t written = api.compress_frame(out.data(), out.size(), plain, plain_len, &prefs);
        if (api.is_error(written)) continue;
        if (written == expected_len && std::memcmp(out.data(), expected, expected_len) == 0) {
            if (matched_level_out) *matched_level_out = level;
            return true;
        }
    }
    return false;
}

bool make_passthrough(const uint8_t *data,
                      size_t size,
                      const BlobWriterFn &blob_writer,
                      VirtualStreamRecipe &out_recipe,
                      StreamScanStats *stats_out,
                      DetectedFormat fmt) {
    out_recipe = VirtualStreamRecipe{};
    const uint64_t bid = blob_writer(data, size);
    append_raw(out_recipe, bid, size);
    if (stats_out) {
        *stats_out = StreamScanStats{};
        stats_out->format = fmt;
        stats_out->virtual_size = size;
    }
    return true;
}

bool try_preflate_decode(const uint8_t *comp,
                         size_t comp_len,
                         const PreflateDecodeFn &preflate_decode,
                         std::vector<uint8_t> &plain,
                         std::vector<uint8_t> &patch) {
    if (preflate_decode) {
        return preflate_decode(comp, comp_len, plain, patch) == 0;
    }
#ifdef PLYFS_VSTREAM_HAS_PREFLATE
    uint8_t *p_ptr = nullptr;
    size_t p_len = 0;
    uint8_t *m_ptr = nullptr;
    size_t m_len = 0;
    if (plyfs_preflate_decode(comp, comp_len, &p_ptr, &p_len, &m_ptr, &m_len) == 0) {
        plain.assign(p_ptr, p_ptr + p_len);
        patch.assign(m_ptr, m_ptr + m_len);
        plyfs_preflate_free(p_ptr, p_len);
        plyfs_preflate_free(m_ptr, m_len);
        return true;
    }
#else
    (void)comp;
    (void)comp_len;
    (void)plain;
    (void)patch;
#endif
    return false;
}

#ifdef PLYFS_VSTREAM_HAS_ZLIB
bool inflate_stream(const uint8_t *src,
                    size_t src_len,
                    int wbits,
                    std::vector<uint8_t> &plain,
                    size_t &consumed_out,
                    size_t max_plain_bytes = 128u * 1024u * 1024u) {
    z_stream zs{};
    if (inflateInit2(&zs, wbits) != Z_OK) return false;
    zs.next_in = const_cast<Bytef *>(src);
    zs.avail_in = static_cast<uInt>(src_len);

    plain.clear();
    uint8_t chunk[16384];
    int rc = Z_OK;
    while (rc == Z_OK) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = inflate(&zs, Z_NO_FLUSH);
        const size_t got = sizeof(chunk) - zs.avail_out;
        if (got > 0) {
            if (plain.size() + got > max_plain_bytes) {
                inflateEnd(&zs);
                return false;
            }
            plain.insert(plain.end(), chunk, chunk + got);
        }
    }
    consumed_out = static_cast<size_t>(zs.total_in);
    inflateEnd(&zs);
    return rc == Z_STREAM_END;
}

bool deflate_match_fast(const uint8_t *plain,
                        size_t plain_len,
                        const uint8_t *target,
                        size_t target_len,
                        int wbits,
                        int level,
                        int mem_level,
                        int strategy) {
    z_stream zs{};
    if (deflateInit2(&zs, level, Z_DEFLATED, wbits, mem_level, strategy) != Z_OK) return false;
    zs.next_in = const_cast<Bytef *>(plain);
    zs.avail_in = static_cast<uInt>(plain_len);

    uint8_t chunk[4096];
    size_t matched = 0;
    int rc = Z_OK;
    while (rc == Z_OK) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = deflate(&zs, Z_FINISH);
        const size_t got = sizeof(chunk) - zs.avail_out;
        if (got > 0) {
            if (matched + got > target_len || std::memcmp(chunk, target + matched, got) != 0) {
                deflateEnd(&zs);
                return false;
            }
            matched += got;
        }
    }
    deflateEnd(&zs);
    return rc == Z_STREAM_END && matched == target_len;
}

bool probe_zlib_l1_guided(const uint8_t *plain,
                          size_t plain_len,
                          const uint8_t *target,
                          size_t target_len,
                          bool is_raw,
                          uint8_t &out_level,
                          uint8_t &out_mem,
                          uint8_t &out_strat,
                          uint8_t &out_wbits) {
    int wbits_list[3] = {15, 0, 0};
    int wbits_cnt = 1;
    int flevel = -1;
    if (!is_raw && target_len >= 2) {
        const int cinfo = (target[0] >> 4) & 0x0F;
        if (cinfo >= 1 && cinfo <= 7) {
            wbits_list[0] = cinfo + 8;
        }
        flevel = (target[1] >> 6) & 0x03;
    }

    std::vector<int> levels;
    if (flevel == 0) {
        levels = {1};
    } else if (flevel == 1) {
        levels = {5, 4, 3, 2};
    } else if (flevel == 2) {
        levels = {6};
    } else if (flevel == 3) {
        levels = {9, 8, 7};
    } else {
        levels = {6, 9, 1, 8, 7, 5, 4, 3, 2};
    }

    static constexpr int kMems[] = {8, 9, 7};
    static constexpr int kStrats[] = {Z_DEFAULT_STRATEGY, Z_FILTERED, Z_HUFFMAN_ONLY, Z_RLE};

    for (int wi = 0; wi < wbits_cnt; ++wi) {
        const int wb = is_raw ? -wbits_list[wi] : wbits_list[wi];
        for (int mem : kMems) {
            for (int strat : kStrats) {
                if (mem != 8 && strat != Z_DEFAULT_STRATEGY) continue;
                for (int lvl : levels) {
                    if (deflate_match_fast(plain, plain_len, target, target_len, wb, lvl, mem,
                                           strat)) {
                        out_level = static_cast<uint8_t>(lvl);
                        out_mem = static_cast<uint8_t>(mem);
                        out_strat = static_cast<uint8_t>(strat);
                        out_wbits = static_cast<uint8_t>(wbits_list[wi]);
                        return true;
                    }
                }
            }
        }
    }
    return false;
}
#endif

#if !defined(PLYFS_VSTREAM_HAS_BZIP2) && !defined(_WIN32)
using BzBuffToBuffDecompressFn = int (*)(char *dest,
                                         unsigned int *destLen,
                                         char *source,
                                         unsigned int sourceLen,
                                         int small,
                                         int verbosity);
using BzBuffToBuffCompressFn = int (*)(char *dest,
                                       unsigned int *destLen,
                                       char *source,
                                       unsigned int sourceLen,
                                       int blockSize100k,
                                       int verbosity,
                                       int workFactor);

struct Bz2Dyn {
    BzBuffToBuffDecompressFn decomp = nullptr;
    BzBuffToBuffCompressFn comp = nullptr;
};

const Bz2Dyn &resolve_bz2_dyn() {
    static const Bz2Dyn api = []() -> Bz2Dyn {
        Bz2Dyn res;
        const char *candidates[] = {"libbz2.so.1.0", "libbz2.so.1", "libbz2.so", "libbz2.dylib"};
        for (const char *lib : candidates) {
            void *h = ::dlopen(lib, RTLD_LAZY | RTLD_LOCAL);
            if (!h) continue;
            void *sd = ::dlsym(h, "BZ2_bzBuffToBuffDecompress");
            void *sc = ::dlsym(h, "BZ2_bzBuffToBuffCompress");
            if (sd && sc) {
                std::memcpy(&res.decomp, &sd, sizeof(res.decomp));
                std::memcpy(&res.comp, &sc, sizeof(res.comp));
                return res;
            }
        }
        return res;
    }();
    return api;
}
#endif

bool bzip2_decompress_all(const uint8_t *src, size_t src_len, std::vector<uint8_t> &plain) {
    if (src_len > 0x7FFFFFFFu) return false;
    size_t cap = std::max<size_t>(src_len * 4u, 65536u);
    constexpr size_t kMaxCap = 128u * 1024u * 1024u;
    while (cap <= kMaxCap) {
        plain.resize(cap);
        unsigned int dlen = static_cast<unsigned int>(cap);
        int rc = -1;
#ifdef PLYFS_VSTREAM_HAS_BZIP2
        rc = BZ2_bzBuffToBuffDecompress(
            reinterpret_cast<char *>(plain.data()), &dlen,
            const_cast<char *>(reinterpret_cast<const char *>(src)),
            static_cast<unsigned int>(src_len), 0, 0);
        if (rc == BZ_OK) {
            plain.resize(dlen);
            return true;
        }
        if (rc != BZ_OUTBUFF_FULL) return false;
#elif !defined(_WIN32)
        const auto &api = resolve_bz2_dyn();
        if (!api.decomp) return false;
        rc = api.decomp(reinterpret_cast<char *>(plain.data()), &dlen,
                        const_cast<char *>(reinterpret_cast<const char *>(src)),
                        static_cast<unsigned int>(src_len), 0, 0);
        if (rc == 0) { // BZ_OK
            plain.resize(dlen);
            return true;
        }
        if (rc != -8) return false; // BZ_OUTBUFF_FULL == -8
#else
        (void)dlen;
        (void)rc;
        return false;
#endif
        if (cap == kMaxCap) break;
        cap = std::min(cap * 2u, kMaxCap);
    }
    return false;
}

bool bzip2_recompress_exact(const uint8_t *plain,
                            size_t plain_len,
                            int bs,
                            const uint8_t *target,
                            size_t target_len) {
    if (plain_len > 0x7FFFFFFFu || target_len > 0x7FFFFFFFu) return false;
    const size_t cap = std::max<size_t>(target_len + 1024u, plain_len + plain_len / 50u + 1024u);
    std::vector<uint8_t> buf(cap);
    unsigned int dlen = static_cast<unsigned int>(cap);
    int rc = -1;
#ifdef PLYFS_VSTREAM_HAS_BZIP2
    rc = BZ2_bzBuffToBuffCompress(
        reinterpret_cast<char *>(buf.data()), &dlen,
        const_cast<char *>(reinterpret_cast<const char *>(plain)),
        static_cast<unsigned int>(plain_len), bs, 0, 30);
    if (rc != BZ_OK) return false;
#elif !defined(_WIN32)
    const auto &api = resolve_bz2_dyn();
    if (!api.comp) return false;
    rc = api.comp(reinterpret_cast<char *>(buf.data()), &dlen,
                  const_cast<char *>(reinterpret_cast<const char *>(plain)),
                  static_cast<unsigned int>(plain_len), bs, 0, 30);
    if (rc != 0) return false;
#else
    (void)bs;
    (void)dlen;
    (void)rc;
    return false;
#endif
    return dlen == target_len && std::memcmp(buf.data(), target, target_len) == 0;
}

} // namespace

bool scan_png_idat_to_recipe(const uint8_t *data,
                             size_t size,
                             const BlobWriterFn &blob_writer,
                             VirtualStreamRecipe &out_recipe,
                             StreamScanStats *stats_out,
                             std::string *err_out,
                             const PreflateDecodeFn &preflate_decode) {
    static constexpr uint8_t kPngSig[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    if (!data || size < 33 || !blob_writer || std::memcmp(data, kPngSig, 8) != 0) {
        if (err_out) *err_out = "not a valid PNG file";
        return false;
    }

    struct IdatSpan {
        size_t offset = 0;
        size_t length = 0;
        size_t slice_off = 0;
    };
    std::vector<IdatSpan> idats;
    std::vector<uint8_t> combined;

    size_t pos = 8;
    while (pos + 12 <= size) {
        const uint32_t clen = rd_be32(data + pos);
        if (pos + 12u + clen > size) return false;
        const uint8_t *ctype = data + pos + 4;
        if (std::memcmp(ctype, "IDAT", 4) == 0 && clen > 0) {
            IdatSpan sp;
            sp.offset = pos + 8;
            sp.length = clen;
            sp.slice_off = combined.size();
            idats.push_back(sp);
            combined.insert(combined.end(), data + sp.offset, data + sp.offset + sp.length);
        }
        pos += 12u + clen;
        if (std::memcmp(ctype, "IEND", 4) == 0) break;
    }

    if (idats.empty() || combined.size() < 6) {
        return make_passthrough(data, size, blob_writer, out_recipe, stats_out,
                                DetectedFormat::Png);
    }

    StreamDescriptor sd;
    bool matched = false;
    std::vector<uint8_t> patch;
    std::vector<uint8_t> plain;
    StreamScanStats stats;
    stats.format = DetectedFormat::Png;
    stats.idat_chunks = idats.size();

#ifdef PLYFS_VSTREAM_HAS_ZLIB
    size_t consumed = 0;
    if (inflate_stream(combined.data(), combined.size(), 15, plain, consumed) &&
        consumed == combined.size()) {
        uint8_t lvl = 0, mem = 0, strat = 0, wb = 15;
        if (probe_zlib_l1_guided(plain.data(), plain.size(), combined.data(), combined.size(),
                                 false, lvl, mem, strat, wb)) {
            sd.blob_id = blob_writer(plain.data(), plain.size());
            sd.uncompressed_size = plain.size();
            sd.compressed_size = static_cast<uint32_t>(combined.size());
            sd.codec_kind = CodecKind::ZlibStreamL1;
            sd.zlib_level = lvl;
            sd.zlib_mem_level = mem;
            sd.zlib_strategy = strat;
            sd.zlib_wbits = wb;
            stats.streams_found = 1;
            stats.l1_hits = 1;
            matched = true;
        }
    }
#endif

    if (!matched && combined.size() > 6) {
        // Optional L2 preflate on inner raw DEFLATE (after 2-byte zlib hdr, before 4-byte adler32)
        if (try_preflate_decode(combined.data() + 2, combined.size() - 6,
                                preflate_decode, plain, patch)) {
            // Only wrap inner raw DEFLATE slice; keep 2-byte header and 4-byte adler32 if single IDAT,
            // or if L2 supports full zlib stream. Here we leave multi-IDAT L2 to passthrough unless
            // single contiguous IDAT or full-stream L2.
            if (idats.size() == 1 && idats[0].length > 6) {
                out_recipe = VirtualStreamRecipe{};
                const size_t raw_off = idats[0].offset + 2;
                const size_t raw_len = idats[0].length - 6;
                append_skel(out_recipe, data, raw_off);

                const uint32_t p_off = static_cast<uint32_t>(out_recipe.patch_pool.size());
                out_recipe.patch_pool.insert(out_recipe.patch_pool.end(),
                                             patch.begin(), patch.end());
                sd.blob_id = blob_writer(plain.data(), plain.size());
                sd.uncompressed_size = plain.size();
                sd.compressed_size = static_cast<uint32_t>(raw_len);
                sd.codec_kind = CodecKind::PreflateRawL2;
                sd.patch_offset = p_off;
                sd.patch_length = static_cast<uint32_t>(patch.size());
                out_recipe.streams.push_back(sd);

                SegmentDescriptor seg;
                seg.virtual_offset = out_recipe.header.virtual_size;
                seg.virtual_length = raw_len;
                seg.kind = SegKind::CodecReencode;
                seg.codec_kind = CodecKind::PreflateRawL2;
                seg.stream_id = 0;
                out_recipe.segments.push_back(seg);
                out_recipe.header.virtual_size += raw_len;
                out_recipe.header.codec_abi_ver = kCodecAbiPreflateRs08;

                append_skel(out_recipe, data + raw_off + raw_len, size - (raw_off + raw_len));
                stats.streams_found = 1;
                stats.l2_preflate_hits = 1;
                stats.virtual_size = out_recipe.header.virtual_size;
                if (stats_out) *stats_out = stats;
                return validate_recipe(out_recipe, err_out);
            }
        }
    }

    if (!matched) {
        return make_passthrough(data, size, blob_writer, out_recipe, stats_out,
                                DetectedFormat::Png);
    }

    out_recipe = VirtualStreamRecipe{};
    out_recipe.streams.push_back(sd);

    size_t cursor = 0;
    for (const auto &sp : idats) {
        if (sp.offset > cursor) {
            append_skel(out_recipe, data + cursor, sp.offset - cursor);
        }
        SegmentDescriptor seg;
        seg.virtual_offset = out_recipe.header.virtual_size;
        seg.virtual_length = sp.length;
        seg.kind = SegKind::CodecReencode;
        seg.codec_kind = sd.codec_kind;
        seg.stream_id = 0;
        seg.stream_slice_offset = sp.slice_off;
        out_recipe.segments.push_back(seg);
        out_recipe.header.virtual_size += sp.length;
        cursor = sp.offset + sp.length;
    }
    if (cursor < size) {
        append_skel(out_recipe, data + cursor, size - cursor);
    }

    stats.virtual_size = out_recipe.header.virtual_size;
    if (stats_out) *stats_out = stats;
    return validate_recipe(out_recipe, err_out);
}

bool scan_zlib_gzip_to_recipe(const uint8_t *data,
                              size_t size,
                              const BlobWriterFn &blob_writer,
                              VirtualStreamRecipe &out_recipe,
                              StreamScanStats *stats_out,
                              std::string *err_out,
                              const PreflateDecodeFn &preflate_decode) {
    if (!data || size == 0 || !blob_writer) {
        if (err_out) *err_out = "invalid input for zlib/gzip scanner";
        return false;
    }

    // 1) GZIP (RFC 1952): 1F 8B 08
    if (size >= 18 && data[0] == 0x1Fu && data[1] == 0x8Bu && data[2] == 0x08u) {
        const uint8_t flg = data[3];
        size_t hdr_end = 10;
        if (flg & 0x04u) { // FEXTRA
            if (hdr_end + 2 > size) return false;
            const uint16_t xlen = static_cast<uint16_t>(
                data[hdr_end] | (static_cast<uint16_t>(data[hdr_end + 1]) << 8));
            hdr_end += 2u + xlen;
        }
        if (flg & 0x08u) { // FNAME
            while (hdr_end < size && data[hdr_end] != 0) ++hdr_end;
            ++hdr_end;
        }
        if (flg & 0x10u) { // FCOMMENT
            while (hdr_end < size && data[hdr_end] != 0) ++hdr_end;
            ++hdr_end;
        }
        if (flg & 0x02u) { // FHCRC
            hdr_end += 2;
        }

        if (hdr_end + 8 <= size) {
            const size_t comp_len = size - hdr_end - 8;
            const uint8_t *comp = data + hdr_end;
            StreamScanStats stats;
            stats.format = DetectedFormat::Gzip;

            out_recipe = VirtualStreamRecipe{};
            bool matched = false;

#ifdef PLYFS_VSTREAM_HAS_ZLIB
            std::vector<uint8_t> plain;
            size_t consumed = 0;
            if (inflate_stream(comp, comp_len, -15, plain, consumed) && consumed == comp_len) {
                uint8_t lvl = 0, mem = 0, strat = 0, wb = 15;
                if (probe_zlib_l1_guided(plain.data(), plain.size(), comp, comp_len,
                                         true, lvl, mem, strat, wb)) {
                    append_skel(out_recipe, data, hdr_end);
                    StreamDescriptor sd;
                    sd.blob_id = blob_writer(plain.data(), plain.size());
                    sd.uncompressed_size = plain.size();
                    sd.compressed_size = static_cast<uint32_t>(comp_len);
                    sd.codec_kind = CodecKind::ZlibDeflateRawL1;
                    sd.zlib_level = lvl;
                    sd.zlib_mem_level = mem;
                    sd.zlib_strategy = strat;
                    sd.zlib_wbits = wb;
                    out_recipe.streams.push_back(sd);

                    SegmentDescriptor seg;
                    seg.virtual_offset = out_recipe.header.virtual_size;
                    seg.virtual_length = comp_len;
                    seg.kind = SegKind::CodecReencode;
                    seg.codec_kind = CodecKind::ZlibDeflateRawL1;
                    seg.stream_id = 0;
                    out_recipe.segments.push_back(seg);
                    out_recipe.header.virtual_size += comp_len;

                    append_skel(out_recipe, data + hdr_end + comp_len, 8);
                    stats.streams_found = 1;
                    stats.l1_hits = 1;
                    matched = true;
                }
            }
#endif
            if (!matched) {
                std::vector<uint8_t> plain2, patch2;
                if (try_preflate_decode(comp, comp_len, preflate_decode, plain2, patch2)) {
                    append_skel(out_recipe, data, hdr_end);
                    const uint32_t p_off = static_cast<uint32_t>(out_recipe.patch_pool.size());
                    out_recipe.patch_pool.insert(out_recipe.patch_pool.end(),
                                                 patch2.begin(), patch2.end());
                    StreamDescriptor sd;
                    sd.blob_id = blob_writer(plain2.data(), plain2.size());
                    sd.uncompressed_size = plain2.size();
                    sd.compressed_size = static_cast<uint32_t>(comp_len);
                    sd.codec_kind = CodecKind::PreflateRawL2;
                    sd.patch_offset = p_off;
                    sd.patch_length = static_cast<uint32_t>(patch2.size());
                    out_recipe.streams.push_back(sd);

                    SegmentDescriptor seg;
                    seg.virtual_offset = out_recipe.header.virtual_size;
                    seg.virtual_length = comp_len;
                    seg.kind = SegKind::CodecReencode;
                    seg.codec_kind = CodecKind::PreflateRawL2;
                    seg.stream_id = 0;
                    out_recipe.segments.push_back(seg);
                    out_recipe.header.virtual_size += comp_len;
                    out_recipe.header.codec_abi_ver = kCodecAbiPreflateRs08;

                    append_skel(out_recipe, data + hdr_end + comp_len, 8);
                    stats.streams_found = 1;
                    stats.l2_preflate_hits = 1;
                    matched = true;
                }
            }

            if (matched) {
                stats.virtual_size = out_recipe.header.virtual_size;
                if (stats_out) *stats_out = stats;
                return validate_recipe(out_recipe, err_out);
            }
            return make_passthrough(data, size, blob_writer, out_recipe, stats_out,
                                    DetectedFormat::Gzip);
        }
    }

    // 2) Generic embedded zlib streams (PDF FlateDecode, Git .pack, etc.)
    StreamScanStats stats;
    stats.format = DetectedFormat::EmbeddedZlib;
    out_recipe = VirtualStreamRecipe{};

#ifdef PLYFS_VSTREAM_HAS_ZLIB
    size_t cursor = 0;
    size_t pos = 0;
    constexpr size_t kMinStreamBytes = 64;

    while (pos + kMinStreamBytes <= size) {
        const uint8_t b0 = data[pos];
        const uint8_t b1 = data[pos + 1];
        const bool looks_zlib =
            (b0 == 0x78u && (b1 == 0x01u || b1 == 0x5Eu || b1 == 0x9Cu || b1 == 0xDAu)) &&
            (((static_cast<uint16_t>(b0) << 8) | b1) % 31u == 0u);
        if (!looks_zlib) {
            ++pos;
            continue;
        }

        std::vector<uint8_t> plain;
        size_t consumed = 0;
        if (!inflate_stream(data + pos, size - pos, 15, plain, consumed) ||
            consumed < kMinStreamBytes || plain.size() < kMinStreamBytes) {
            ++pos;
            continue;
        }

        uint8_t lvl = 0, mem = 0, strat = 0, wb = 15;
        if (probe_zlib_l1_guided(plain.data(), plain.size(), data + pos, consumed,
                                 false, lvl, mem, strat, wb)) {
            if (pos > cursor) {
                append_skel(out_recipe, data + cursor, pos - cursor);
            }
            StreamDescriptor sd;
            sd.blob_id = blob_writer(plain.data(), plain.size());
            sd.uncompressed_size = plain.size();
            sd.compressed_size = static_cast<uint32_t>(consumed);
            sd.codec_kind = CodecKind::ZlibStreamL1;
            sd.zlib_level = lvl;
            sd.zlib_mem_level = mem;
            sd.zlib_strategy = strat;
            sd.zlib_wbits = wb;
            const uint32_t sid = static_cast<uint32_t>(out_recipe.streams.size());
            out_recipe.streams.push_back(sd);

            SegmentDescriptor seg;
            seg.virtual_offset = out_recipe.header.virtual_size;
            seg.virtual_length = consumed;
            seg.kind = SegKind::CodecReencode;
            seg.codec_kind = CodecKind::ZlibStreamL1;
            seg.stream_id = sid;
            out_recipe.segments.push_back(seg);
            out_recipe.header.virtual_size += consumed;

            ++stats.streams_found;
            ++stats.l1_hits;
            pos += consumed;
            cursor = pos;
            continue;
        }
        ++pos;
    }

    if (stats.streams_found > 0) {
        if (cursor < size) {
            append_skel(out_recipe, data + cursor, size - cursor);
        }
        stats.virtual_size = out_recipe.header.virtual_size;
        if (stats_out) *stats_out = stats;
        return validate_recipe(out_recipe, err_out);
    }
#endif

    return make_passthrough(data, size, blob_writer, out_recipe, stats_out,
                            DetectedFormat::Unknown);
}

bool scan_bzip2_to_recipe(const uint8_t *data,
                          size_t size,
                          const BlobWriterFn &blob_writer,
                          VirtualStreamRecipe &out_recipe,
                          StreamScanStats *stats_out,
                          std::string *err_out) {
    if (!data || size < 14 || !blob_writer ||
        data[0] != 'B' || data[1] != 'Z' || data[2] != 'h' ||
        data[3] < '1' || data[3] > '9') {
        if (err_out) *err_out = "not a valid BZip2 stream";
        return false;
    }

    const int bs = static_cast<int>(data[3] - '0');
    std::vector<uint8_t> plain;
    if (bzip2_decompress_all(data, size, plain) &&
        bzip2_recompress_exact(plain.data(), plain.size(), bs, data, size)) {
        out_recipe = VirtualStreamRecipe{};
        StreamDescriptor sd;
        sd.blob_id = blob_writer(plain.data(), plain.size());
        sd.uncompressed_size = plain.size();
        sd.compressed_size = static_cast<uint32_t>(size);
        sd.codec_kind = CodecKind::Bzip2L1;
        sd.zlib_level = static_cast<uint8_t>(bs);
        out_recipe.streams.push_back(sd);

        SegmentDescriptor seg;
        seg.virtual_offset = 0;
        seg.virtual_length = size;
        seg.kind = SegKind::CodecReencode;
        seg.codec_kind = CodecKind::Bzip2L1;
        seg.stream_id = 0;
        out_recipe.segments.push_back(seg);
        out_recipe.header.virtual_size = size;

        if (stats_out) {
            *stats_out = StreamScanStats{};
            stats_out->format = DetectedFormat::Bzip2;
            stats_out->streams_found = 1;
            stats_out->l1_hits = 1;
            stats_out->virtual_size = size;
        }
        return validate_recipe(out_recipe, err_out);
    }

    return make_passthrough(data, size, blob_writer, out_recipe, stats_out,
                            DetectedFormat::Bzip2);
}

bool scan_lz4_to_recipe(const uint8_t *data,
                        size_t size,
                        const BlobWriterFn &blob_writer,
                        VirtualStreamRecipe &out_recipe,
                        StreamScanStats *stats_out,
                        std::string *err_out) {
    if (!data || size < 11 || !blob_writer ||
        data[0] != 0x04u || data[1] != 0x22u || data[2] != 0x4Du || data[3] != 0x18u) {
        if (err_out) *err_out = "not a valid LZ4 frame stream";
        return false;
    }

    const uint8_t flg = data[4];
    const uint8_t bd = data[5];
    const uint8_t version = static_cast<uint8_t>((flg >> 6) & 0x03u);
    const bool reserved_bit = ((flg >> 1) & 0x01u) != 0;
    const bool has_dict_id = (flg & 0x01u) != 0;
    const uint8_t block_size_id = static_cast<uint8_t>((bd >> 4) & 0x07u);

    if (version != 1u || reserved_bit || has_dict_id || block_size_id < 4u || block_size_id > 7u) {
        return make_passthrough(data, size, blob_writer, out_recipe, stats_out,
                                DetectedFormat::Lz4);
    }

    const uint8_t flags_mask = static_cast<uint8_t>(
        (((flg >> 5) & 0x01u) ? 1u : 0u) |
        (((flg >> 2) & 0x01u) ? 2u : 0u) |
        (((flg >> 4) & 0x01u) ? 4u : 0u) |
        (((flg >> 3) & 0x01u) ? 8u : 0u));

    std::vector<uint8_t> plain;
    int matched_level = 0;
    if (size <= std::numeric_limits<uint32_t>::max() &&
        lz4_decompress_single_frame(data, size, plain) &&
        lz4_recompress_exact(plain.data(), plain.size(), block_size_id, flags_mask,
                             data, size, &matched_level)) {
        out_recipe = VirtualStreamRecipe{};
        StreamDescriptor sd;
        sd.blob_id = blob_writer(plain.data(), plain.size());
        sd.uncompressed_size = plain.size();
        sd.compressed_size = static_cast<uint32_t>(size);
        sd.codec_kind = CodecKind::Lz4L1;
        sd.zlib_level = static_cast<uint8_t>(matched_level);
        sd.zlib_mem_level = block_size_id;
        sd.zlib_strategy = flags_mask;
        sd.zlib_wbits = 15u;
        out_recipe.streams.push_back(sd);

        SegmentDescriptor seg;
        seg.virtual_offset = 0;
        seg.virtual_length = size;
        seg.kind = SegKind::CodecReencode;
        seg.codec_kind = CodecKind::Lz4L1;
        seg.stream_id = 0;
        out_recipe.segments.push_back(seg);
        out_recipe.header.virtual_size = size;

        if (stats_out) {
            *stats_out = StreamScanStats{};
            stats_out->format = DetectedFormat::Lz4;
            stats_out->streams_found = 1;
            stats_out->l1_hits = 1;
            stats_out->virtual_size = size;
        }
        return validate_recipe(out_recipe, err_out);
    }

    return make_passthrough(data, size, blob_writer, out_recipe, stats_out,
                            DetectedFormat::Lz4);
}

bool scan_file_auto_to_recipe(const uint8_t *data,
                              size_t size,
                              const ZipRoutingContext &zip_ctx,
                              const BlobWriterFn &blob_writer,
                              VirtualStreamRecipe &out_recipe,
                              StreamScanStats *stats_out,
                              std::string *err_out,
                              const PreflateDecodeFn &preflate_decode) {
    if (!data || size == 0 || !blob_writer) {
        if (err_out) *err_out = "invalid input for auto scanner";
        return false;
    }

    // 1) ZIP/JAR/APK (PK\x03\x04)
    if (size >= 22 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03u && data[3] == 0x04u) {
        ZipScanStats zs;
        if (scan_zip_to_recipe(data, size, zip_ctx, blob_writer, out_recipe, &zs, err_out,
                               preflate_decode)) {
            if (stats_out) {
                *stats_out = StreamScanStats{};
                stats_out->format = DetectedFormat::Zip;
                stats_out->streams_found = zs.deflated_entries;
                stats_out->l1_hits = zs.l1_zlib_hits;
                stats_out->l2_preflate_hits = zs.l2_preflate_hits;
                stats_out->virtual_size = zs.virtual_size;
            }
            return true;
        }
    }

    // 2) PNG
    static constexpr uint8_t kPngSig[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    if (size >= 33 && std::memcmp(data, kPngSig, 8) == 0) {
        return scan_png_idat_to_recipe(data, size, blob_writer, out_recipe, stats_out, err_out,
                                       preflate_decode);
    }

    // 3) GZIP
    if (size >= 18 && data[0] == 0x1Fu && data[1] == 0x8Bu && data[2] == 0x08u) {
        return scan_zlib_gzip_to_recipe(data, size, blob_writer, out_recipe, stats_out, err_out,
                                        preflate_decode);
    }

    // 4) BZIP2
    if (size >= 14 && data[0] == 'B' && data[1] == 'Z' && data[2] == 'h' &&
        data[3] >= '1' && data[3] <= '9') {
        return scan_bzip2_to_recipe(data, size, blob_writer, out_recipe, stats_out, err_out);
    }

    // 5) LZ4 Frame (0x184D2204)
    if (size >= 11 && data[0] == 0x04u && data[1] == 0x22u &&
        data[2] == 0x4Du && data[3] == 0x18u) {
        return scan_lz4_to_recipe(data, size, blob_writer, out_recipe, stats_out, err_out);
    }

    // 6) Generic embedded zlib (PDF, Git .pack, etc.)
    return scan_zlib_gzip_to_recipe(data, size, blob_writer, out_recipe, stats_out, err_out,
                                    preflate_decode);
}

} // namespace vstream
} // namespace plyfs
