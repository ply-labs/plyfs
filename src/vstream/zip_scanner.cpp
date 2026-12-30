#include "vstream/zip_scanner.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>
#include <vector>

#ifdef PLYFS_VSTREAM_HAS_ZLIB
#include <zlib.h>
#endif

#ifdef PLYFS_VSTREAM_HAS_PREFLATE
#include "vstream/preflate_abi.h"
#endif

namespace plyfs {
namespace vstream {

namespace {

constexpr uint32_t kSigLfh = 0x04034b50u;
constexpr uint32_t kSigCdh = 0x02014b50u;
constexpr uint32_t kSigEocd = 0x06054b50u;
constexpr uint64_t kZip32Limit = 0xFFFFFFFFull;

uint16_t rd16(const uint8_t *p) {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                                 (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t rd32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

void wr16(std::vector<uint8_t> &out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
}

void wr32(std::vector<uint8_t> &out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

std::string lower_ext(const std::string &name) {
    const auto dot = name.rfind('.');
    if (dot == std::string::npos) return {};
    std::string ext = name.substr(dot);
    for (char &c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return ext;
}

bool find_eocd(const uint8_t *data, size_t size, size_t &eocd_off) {
    if (!data || size < 22) return false;
    const size_t min_off = (size > 65557u) ? (size - 65557u) : 0u;
    for (size_t pos = size - 22u;; --pos) {
        if (rd32(data + pos) == kSigEocd) {
            const uint16_t comment_len = rd16(data + pos + 20);
            if (pos + 22u + comment_len == size) {
                eocd_off = pos;
                return true;
            }
        }
        if (pos == min_off) break;
    }
    return false;
}

struct ZipEntryMeta {
    uint16_t ver_made = 20;
    uint16_t ver_need = 20;
    uint16_t flag = 0;
    uint16_t method = 0;
    uint16_t mtime = 0;
    uint16_t mdate = 0;
    uint32_t crc32 = 0;
    uint32_t comp_size = 0;
    uint32_t uncomp_size = 0;
    uint32_t ext_attr = 0;
    uint16_t int_attr = 0;
    uint32_t lfh_off = 0;
    size_t data_off = 0;
    std::string name;
    std::vector<uint8_t> cd_extra;
    std::vector<uint8_t> cd_comment;
    std::vector<uint8_t> lfh_extra;
};

bool parse_zip_entries(const uint8_t *data,
                       size_t size,
                       std::vector<ZipEntryMeta> &entries,
                       size_t &cd_off_out) {
    size_t eocd_off = 0;
    if (!find_eocd(data, size, eocd_off)) return false;

    const uint16_t num_entries = rd16(data + eocd_off + 10);
    const uint32_t cd_size = rd32(data + eocd_off + 12);
    const uint32_t cd_off = rd32(data + eocd_off + 16);
    if (cd_off == 0xFFFFFFFFu || cd_size == 0xFFFFFFFFu || num_entries == 0xFFFFu) {
        return false; // ZIP64 falls back to passthrough in MVP-1
    }
    if (static_cast<uint64_t>(cd_off) + static_cast<uint64_t>(cd_size) > eocd_off) {
        return false;
    }
    cd_off_out = cd_off;

    entries.clear();
    entries.reserve(num_entries);
    size_t p = cd_off;
    const size_t cd_end = cd_off + cd_size;
    for (uint16_t i = 0; i < num_entries; ++i) {
        if (p + 46 > cd_end || rd32(data + p) != kSigCdh) return false;
        ZipEntryMeta e;
        e.ver_made = rd16(data + p + 4);
        e.ver_need = rd16(data + p + 6);
        e.flag = rd16(data + p + 8);
        e.method = rd16(data + p + 10);
        e.mtime = rd16(data + p + 12);
        e.mdate = rd16(data + p + 14);
        e.crc32 = rd32(data + p + 16);
        e.comp_size = rd32(data + p + 20);
        e.uncomp_size = rd32(data + p + 24);
        const uint16_t nlen = rd16(data + p + 28);
        const uint16_t elen = rd16(data + p + 30);
        const uint16_t clen = rd16(data + p + 32);
        e.int_attr = rd16(data + p + 36);
        e.ext_attr = rd32(data + p + 38);
        e.lfh_off = rd32(data + p + 42);
        if (p + 46 + nlen + elen + clen > cd_end) return false;

        e.name.assign(reinterpret_cast<const char *>(data + p + 46), nlen);
        e.cd_extra.assign(data + p + 46 + nlen, data + p + 46 + nlen + elen);
        e.cd_comment.assign(data + p + 46 + nlen + elen, data + p + 46 + nlen + elen + clen);
        p += 46 + nlen + elen + clen;

        if (static_cast<uint64_t>(e.lfh_off) + 30 > size || rd32(data + e.lfh_off) != kSigLfh) {
            return false;
        }
        const uint16_t l_nlen = rd16(data + e.lfh_off + 26);
        const uint16_t l_elen = rd16(data + e.lfh_off + 28);
        const uint64_t doff = static_cast<uint64_t>(e.lfh_off) + 30u + l_nlen + l_elen;
        if (doff + e.comp_size > size) return false;
        e.data_off = static_cast<size_t>(doff);
        e.lfh_extra.assign(data + e.lfh_off + 30u + l_nlen,
                           data + e.lfh_off + 30u + l_nlen + l_elen);
        entries.push_back(std::move(e));
    }

    std::sort(entries.begin(), entries.end(),
              [](const ZipEntryMeta &a, const ZipEntryMeta &b) { return a.data_off < b.data_off; });
    return true;
}

#ifdef PLYFS_VSTREAM_HAS_ZLIB
bool inflate_raw(const uint8_t *comp,
                 size_t comp_len,
                 size_t expected_plain_len,
                 std::vector<uint8_t> &plain) {
    z_stream zs{};
    if (inflateInit2(&zs, -15) != Z_OK) return false;
    plain.resize(expected_plain_len);
    zs.next_in = const_cast<Bytef *>(comp);
    zs.avail_in = static_cast<uInt>(comp_len);
    zs.next_out = plain.empty() ? nullptr : plain.data();
    zs.avail_out = static_cast<uInt>(plain.size());
    const int rc = inflate(&zs, Z_FINISH);
    const size_t total_out = static_cast<size_t>(zs.total_out);
    inflateEnd(&zs);
    return rc == Z_STREAM_END && total_out == expected_plain_len;
}

bool deflate_raw_match_fast(const uint8_t *plain,
                            size_t plain_len,
                            const uint8_t *target_comp,
                            size_t target_len,
                            int level,
                            int mem_level,
                            int strategy) {
    z_stream zs{};
    if (deflateInit2(&zs, level, Z_DEFLATED, -15, mem_level, strategy) != Z_OK) return false;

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
            if (matched + got > target_len ||
                std::memcmp(chunk, target_comp + matched, got) != 0) {
                deflateEnd(&zs);
                return false;
            }
            matched += got;
        }
    }
    deflateEnd(&zs);
    return rc == Z_STREAM_END && matched == target_len;
}

bool probe_zlib_l1_raw(const uint8_t *plain,
                       size_t plain_len,
                       const uint8_t *comp,
                       size_t comp_len,
                       uint8_t &out_level,
                       uint8_t &out_mem,
                       uint8_t &out_strat) {
    static constexpr int kLevels[] = {6, 9, 1, 8, 7, 5, 4, 3, 2};
    static constexpr int kMems[] = {8, 9, 7};
    static constexpr int kStrats[] = {Z_DEFAULT_STRATEGY, Z_FILTERED, Z_HUFFMAN_ONLY, Z_RLE};

    for (int mem : kMems) {
        for (int strat : kStrats) {
            if (mem != 8 && strat != Z_DEFAULT_STRATEGY) continue;
            for (int lvl : kLevels) {
                if (deflate_raw_match_fast(plain, plain_len, comp, comp_len, lvl, mem, strat)) {
                    out_level = static_cast<uint8_t>(lvl);
                    out_mem = static_cast<uint8_t>(mem);
                    out_strat = static_cast<uint8_t>(strat);
                    return true;
                }
            }
        }
    }
    return false;
}
#endif

void append_skeleton_seg(VirtualStreamRecipe &recipe, const uint8_t *p, size_t n) {
    if (n == 0) return;
    const uint64_t skel_off = recipe.skeleton.size();
    recipe.skeleton.insert(recipe.skeleton.end(), p, p + n);
    SegmentDescriptor seg;
    seg.virtual_offset = recipe.header.virtual_size;
    seg.virtual_length = n;
    seg.kind = SegKind::InlineSkeleton;
    seg.codec_kind = CodecKind::None;
    seg.source_offset = skel_off;
    recipe.segments.push_back(seg);
    recipe.header.virtual_size += n;
}

void append_raw_blob_seg(VirtualStreamRecipe &recipe, uint64_t blob_id, size_t n) {
    if (n == 0) return;
    SegmentDescriptor seg;
    seg.virtual_offset = recipe.header.virtual_size;
    seg.virtual_length = n;
    seg.kind = SegKind::RawBlob;
    seg.codec_kind = CodecKind::None;
    seg.blob_id = blob_id;
    seg.source_offset = 0;
    recipe.segments.push_back(seg);
    recipe.header.virtual_size += n;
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

} // namespace

bool detect_apk_signing_block(const uint8_t *data, size_t size) {
    size_t eocd_off = 0;
    if (!find_eocd(data, size, eocd_off)) return false;
    const uint32_t cd_off = rd32(data + eocd_off + 16);
    if (cd_off == 0xFFFFFFFFu || cd_off < 16 || cd_off > size) return false;
    static constexpr char kApkSigMagic[16] = {'A', 'P', 'K', ' ', 'S', 'i', 'g', ' ',
                                              'B', 'l', 'o', 'c', 'k', ' ', '4', '2'};
    return std::memcmp(data + cd_off - 16, kApkSigMagic, 16) == 0;
}

RoutingMode route_zip_policy(const uint8_t *data,
                             size_t size,
                             const ZipRoutingContext &ctx) {
    if (ctx.requested_mode != RoutingMode::Auto) return ctx.requested_mode;
    if (ctx.profile == PackProfile::ArchiveMax) return RoutingMode::Exact;
    if (ctx.has_sidecar_hash) return RoutingMode::Exact;

    const std::string ext = lower_ext(ctx.filename);
    if (ext == ".apk" || ext == ".aab") {
        if (detect_apk_signing_block(data, size) || ctx.android_api >= 24) {
            return RoutingMode::Exact;
        }
        return RoutingMode::Store;
    }
    if (ext == ".jar" || ext == ".war" || ext == ".ear") {
        return RoutingMode::Store;
    }
    return RoutingMode::Store;
}

bool scan_zip_to_recipe(const uint8_t *data,
                        size_t size,
                        const ZipRoutingContext &ctx,
                        const BlobWriterFn &blob_writer,
                        VirtualStreamRecipe &out_recipe,
                        ZipScanStats *stats_out,
                        std::string *err_out,
                        const PreflateDecodeFn &preflate_decode) {
    if (!data || size == 0 || !blob_writer) {
        if (err_out) *err_out = "invalid zip input or blob writer";
        return false;
    }

    ZipScanStats stats;
    stats.has_apk_sig_block = detect_apk_signing_block(data, size);
    stats.chosen_mode = route_zip_policy(data, size, ctx);

    std::vector<ZipEntryMeta> entries;
    size_t cd_off = 0;
    if (stats.chosen_mode == RoutingMode::Passthrough ||
        !parse_zip_entries(data, size, entries, cd_off)) {
        out_recipe = VirtualStreamRecipe{};
        const uint64_t bid = blob_writer(data, size);
        append_raw_blob_seg(out_recipe, bid, size);
        stats.chosen_mode = RoutingMode::Passthrough;
        stats.virtual_size = size;
        if (stats_out) *stats_out = stats;
        return true;
    }

    stats.total_entries = entries.size();
    out_recipe = VirtualStreamRecipe{};

    if (stats.chosen_mode == RoutingMode::Store) {
        // Check OpenJDK libjli ZIP32 safety cap before emitting STORE layout
        uint64_t est_size = 22u;
        for (const auto &e : entries) {
            const bool enc = (e.flag & 0x0001u) != 0;
            const uint64_t payload_sz = enc ? e.comp_size : e.uncomp_size;
            est_size += 30u + e.name.size() + e.lfh_extra.size() + 4096u + payload_sz;
            est_size += 46u + e.name.size() + e.cd_extra.size() + e.cd_comment.size();
        }
        if (est_size >= kZip32Limit) {
            stats.chosen_mode = RoutingMode::Exact;
        }
    }

    if (stats.chosen_mode == RoutingMode::Exact) {
        size_t cursor = 0;
        for (const auto &e : entries) {
            if (e.data_off < cursor) {
                if (err_out) *err_out = "overlapping zip entry offsets";
                return false;
            }
            if (e.data_off > cursor) {
                append_skeleton_seg(out_recipe, data + cursor, e.data_off - cursor);
            }

            const bool encrypted = (e.flag & 0x0001u) != 0;
            if (encrypted) {
                ++stats.encrypted_entries;
                const uint64_t bid = blob_writer(data + e.data_off, e.comp_size);
                append_raw_blob_seg(out_recipe, bid, e.comp_size);
            } else if (e.method == 0) {
                ++stats.stored_entries;
                const uint64_t bid = blob_writer(data + e.data_off, e.comp_size);
                append_raw_blob_seg(out_recipe, bid, e.comp_size);
            } else if (e.method == 8 && e.comp_size > 0) {
                ++stats.deflated_entries;
                bool handled = false;
#ifdef PLYFS_VSTREAM_HAS_ZLIB
                std::vector<uint8_t> plain;
                if (inflate_raw(data + e.data_off, e.comp_size, e.uncomp_size, plain)) {
                    uint8_t lvl = 0, mem = 0, strat = 0;
                    if (probe_zlib_l1_raw(plain.data(), plain.size(),
                                          data + e.data_off, e.comp_size,
                                          lvl, mem, strat)) {
                        const uint64_t bid = blob_writer(plain.data(), plain.size());
                        StreamDescriptor sd;
                        sd.blob_id = bid;
                        sd.uncompressed_size = plain.size();
                        sd.compressed_size = e.comp_size;
                        sd.codec_kind = CodecKind::ZlibDeflateRawL1;
                        sd.zlib_level = lvl;
                        sd.zlib_mem_level = mem;
                        sd.zlib_strategy = strat;
                        sd.zlib_wbits = 15;
                        const uint32_t sid = static_cast<uint32_t>(out_recipe.streams.size());
                        out_recipe.streams.push_back(sd);

                        SegmentDescriptor seg;
                        seg.virtual_offset = out_recipe.header.virtual_size;
                        seg.virtual_length = e.comp_size;
                        seg.kind = SegKind::CodecReencode;
                        seg.codec_kind = CodecKind::ZlibDeflateRawL1;
                        seg.stream_id = sid;
                        out_recipe.segments.push_back(seg);
                        out_recipe.header.virtual_size += e.comp_size;
                        ++stats.l1_zlib_hits;
                        handled = true;
                    }
                }
#endif
                if (!handled) {
                    std::vector<uint8_t> p_plain, p_patch;
                    if (try_preflate_decode(data + e.data_off, e.comp_size,
                                            preflate_decode, p_plain, p_patch)) {
                        const uint64_t bid = blob_writer(p_plain.data(), p_plain.size());
                        const uint32_t patch_off =
                            static_cast<uint32_t>(out_recipe.patch_pool.size());
                        out_recipe.patch_pool.insert(out_recipe.patch_pool.end(),
                                                     p_patch.begin(), p_patch.end());

                        StreamDescriptor sd;
                        sd.blob_id = bid;
                        sd.uncompressed_size = p_plain.size();
                        sd.compressed_size = e.comp_size;
                        sd.codec_kind = CodecKind::PreflateRawL2;
                        sd.patch_offset = patch_off;
                        sd.patch_length = static_cast<uint32_t>(p_patch.size());
                        const uint32_t sid = static_cast<uint32_t>(out_recipe.streams.size());
                        out_recipe.streams.push_back(sd);

                        SegmentDescriptor seg;
                        seg.virtual_offset = out_recipe.header.virtual_size;
                        seg.virtual_length = e.comp_size;
                        seg.kind = SegKind::CodecReencode;
                        seg.codec_kind = CodecKind::PreflateRawL2;
                        seg.stream_id = sid;
                        out_recipe.segments.push_back(seg);
                        out_recipe.header.virtual_size += e.comp_size;
                        out_recipe.header.codec_abi_ver = kCodecAbiPreflateRs08;
                        ++stats.l2_preflate_hits;
                        handled = true;
                    }
                }
                if (!handled) {
                    const uint64_t bid = blob_writer(data + e.data_off, e.comp_size);
                    append_raw_blob_seg(out_recipe, bid, e.comp_size);
                    ++stats.passthrough_entries;
                }
            } else {
                const uint64_t bid = blob_writer(data + e.data_off, e.comp_size);
                append_raw_blob_seg(out_recipe, bid, e.comp_size);
                ++stats.passthrough_entries;
            }
            cursor = e.data_off + e.comp_size;
        }
        if (cursor < size) {
            append_skeleton_seg(out_recipe, data + cursor, size - cursor);
        }
    } else {
        // STORE view: zero-CPU runtime reads + optional 4 KiB zipalign (0xD935)
        out_recipe.header.flags |= kRecipeFlagStoreView;
        struct NewCd {
            const ZipEntryMeta *orig = nullptr;
            uint16_t method = 0;
            uint16_t flag = 0;
            uint32_t comp_size = 0;
            uint32_t lfh_off = 0;
        };
        std::vector<NewCd> new_cds;
        new_cds.reserve(entries.size());

        for (const auto &e : entries) {
            const bool encrypted = (e.flag & 0x0001u) != 0;
            std::vector<uint8_t> plain;
            bool can_store = false;
            if (!encrypted && e.method == 0) {
                can_store = true;
                ++stats.stored_entries;
            } else if (!encrypted && e.method == 8) {
                ++stats.deflated_entries;
#ifdef PLYFS_VSTREAM_HAS_ZLIB
                if (inflate_raw(data + e.data_off, e.comp_size, e.uncomp_size, plain)) {
                    can_store = true;
                    ++stats.l1_zlib_hits;
                }
#endif
            } else if (encrypted) {
                ++stats.encrypted_entries;
            }

            const uint16_t out_method = can_store ? 0u : e.method;
            const uint16_t out_flag = static_cast<uint16_t>(e.flag & ~0x0008u);
            const uint32_t out_csz = can_store ? e.uncomp_size : e.comp_size;
            const uint32_t lfh_off = static_cast<uint32_t>(out_recipe.header.virtual_size);

            std::vector<uint8_t> extra = e.lfh_extra;
            if (ctx.enable_zipalign_store && out_method == 0 && out_csz > 0) {
                const uint64_t base_data_off =
                    static_cast<uint64_t>(lfh_off) + 30u + e.name.size() + extra.size();
                const uint64_t rem = base_data_off % 4096u;
                if (rem != 0) {
                    uint64_t pad = 4096u - rem;
                    if (pad < 4u) pad += 4096u;
                    const uint16_t dlen = static_cast<uint16_t>(pad - 4u);
                    wr16(extra, 0xD935u);
                    wr16(extra, dlen);
                    extra.insert(extra.end(), dlen, 0u);
                }
            }

            std::vector<uint8_t> lfh;
            lfh.reserve(30u + e.name.size() + extra.size());
            wr32(lfh, kSigLfh);
            wr16(lfh, e.ver_need);
            wr16(lfh, out_flag);
            wr16(lfh, out_method);
            wr16(lfh, e.mtime);
            wr16(lfh, e.mdate);
            wr32(lfh, e.crc32);
            wr32(lfh, out_csz);
            wr32(lfh, e.uncomp_size);
            wr16(lfh, static_cast<uint16_t>(e.name.size()));
            wr16(lfh, static_cast<uint16_t>(extra.size()));
            lfh.insert(lfh.end(), e.name.begin(), e.name.end());
            lfh.insert(lfh.end(), extra.begin(), extra.end());
            append_skeleton_seg(out_recipe, lfh.data(), lfh.size());

            if (out_csz > 0) {
                uint64_t bid = 0;
                if (can_store && e.method == 8) {
                    bid = blob_writer(plain.data(), plain.size());
                } else {
                    bid = blob_writer(data + e.data_off, out_csz);
                }
                append_raw_blob_seg(out_recipe, bid, out_csz);
            }

            new_cds.push_back(NewCd{&e, out_method, out_flag, out_csz, lfh_off});
        }

        const uint32_t new_cd_off = static_cast<uint32_t>(out_recipe.header.virtual_size);
        std::vector<uint8_t> cd_buf;
        for (const auto &nc : new_cds) {
            const auto &e = *nc.orig;
            wr32(cd_buf, kSigCdh);
            wr16(cd_buf, e.ver_made);
            wr16(cd_buf, e.ver_need);
            wr16(cd_buf, nc.flag);
            wr16(cd_buf, nc.method);
            wr16(cd_buf, e.mtime);
            wr16(cd_buf, e.mdate);
            wr32(cd_buf, e.crc32);
            wr32(cd_buf, nc.comp_size);
            wr32(cd_buf, e.uncomp_size);
            wr16(cd_buf, static_cast<uint16_t>(e.name.size()));
            wr16(cd_buf, static_cast<uint16_t>(e.cd_extra.size()));
            wr16(cd_buf, static_cast<uint16_t>(e.cd_comment.size()));
            wr16(cd_buf, 0u);
            wr16(cd_buf, e.int_attr);
            wr32(cd_buf, e.ext_attr);
            wr32(cd_buf, nc.lfh_off);
            cd_buf.insert(cd_buf.end(), e.name.begin(), e.name.end());
            cd_buf.insert(cd_buf.end(), e.cd_extra.begin(), e.cd_extra.end());
            cd_buf.insert(cd_buf.end(), e.cd_comment.begin(), e.cd_comment.end());
        }
        const uint32_t new_cd_size = static_cast<uint32_t>(cd_buf.size());
        wr32(cd_buf, kSigEocd);
        wr16(cd_buf, 0u);
        wr16(cd_buf, 0u);
        wr16(cd_buf, static_cast<uint16_t>(new_cds.size()));
        wr16(cd_buf, static_cast<uint16_t>(new_cds.size()));
        wr32(cd_buf, new_cd_size);
        wr32(cd_buf, new_cd_off);
        wr16(cd_buf, 0u);
        append_skeleton_seg(out_recipe, cd_buf.data(), cd_buf.size());
    }

    stats.virtual_size = out_recipe.header.virtual_size;
    if (stats_out) *stats_out = stats;
    return validate_recipe(out_recipe, err_out);
}

} // namespace vstream
} // namespace plyfs
