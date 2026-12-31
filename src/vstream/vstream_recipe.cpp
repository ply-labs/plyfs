#include "vstream/vstream_recipe.h"

#include <cstring>
#include <limits>

namespace plyfs {
namespace vstream {

namespace {

void set_err(std::string *err, const char *msg) {
    if (err) *err = msg;
}

void put_u16(std::vector<uint8_t> &out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
}

void put_u32(std::vector<uint8_t> &out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

void put_u64(std::vector<uint8_t> &out, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
    }
}

struct Reader {
    const uint8_t *p = nullptr;
    size_t n = 0;
    size_t off = 0;

    bool need(size_t k) const { return k <= (n - off); }

    bool get_u8(uint8_t &v) {
        if (!need(1)) return false;
        v = p[off++];
        return true;
    }

    bool get_u16(uint16_t &v) {
        if (!need(2)) return false;
        v = static_cast<uint16_t>(static_cast<uint16_t>(p[off]) |
                                  (static_cast<uint16_t>(p[off + 1]) << 8));
        off += 2;
        return true;
    }

    bool get_u32(uint32_t &v) {
        if (!need(4)) return false;
        v = static_cast<uint32_t>(p[off]) |
            (static_cast<uint32_t>(p[off + 1]) << 8) |
            (static_cast<uint32_t>(p[off + 2]) << 16) |
            (static_cast<uint32_t>(p[off + 3]) << 24);
        off += 4;
        return true;
    }

    bool get_u64(uint64_t &v) {
        if (!need(8)) return false;
        v = 0;
        for (int i = 0; i < 8; ++i) {
            v |= (static_cast<uint64_t>(p[off + i]) << (i * 8));
        }
        off += 8;
        return true;
    }

    bool get_bytes(std::vector<uint8_t> &dst, size_t len) {
        if (!need(len)) return false;
        dst.assign(p + off, p + off + len);
        off += len;
        return true;
    }
};

} // namespace

bool validate_recipe(const VirtualStreamRecipe &recipe, std::string *err_out) {
    if (recipe.header.version != kRecipeVersion) {
        set_err(err_out, "unsupported recipe version");
        return false;
    }
    if (recipe.skeleton.size() > std::numeric_limits<uint32_t>::max() ||
        recipe.patch_pool.size() > std::numeric_limits<uint32_t>::max() ||
        recipe.streams.size() > std::numeric_limits<uint32_t>::max() ||
        recipe.segments.size() > std::numeric_limits<uint32_t>::max()) {
        set_err(err_out, "recipe table exceeds uint32 limits");
        return false;
    }

    for (const auto &st : recipe.streams) {
        const uint64_t patch_end =
            static_cast<uint64_t>(st.patch_offset) + static_cast<uint64_t>(st.patch_length);
        if (patch_end > recipe.patch_pool.size()) {
            set_err(err_out, "stream patch slice out of bounds");
            return false;
        }
    }

    uint64_t cursor = 0;
    for (const auto &seg : recipe.segments) {
        if (seg.virtual_offset != cursor) {
            set_err(err_out, "segments must be contiguous starting at offset 0");
            return false;
        }
        if (seg.virtual_length > std::numeric_limits<uint64_t>::max() - cursor) {
            set_err(err_out, "segment virtual offset overflow");
            return false;
        }
        cursor += seg.virtual_length;

        switch (seg.kind) {
            case SegKind::InlineSkeleton: {
                if (seg.source_offset > recipe.skeleton.size() ||
                    seg.virtual_length > recipe.skeleton.size() - seg.source_offset) {
                    set_err(err_out, "inline skeleton segment out of bounds");
                    return false;
                }
                break;
            }
            case SegKind::RawBlob: {
                if (seg.blob_id == 0 && seg.virtual_length > 0) {
                    set_err(err_out, "raw blob segment has zero blob_id");
                    return false;
                }
                break;
            }
            case SegKind::CodecReencode: {
                if (seg.stream_id >= recipe.streams.size()) {
                    set_err(err_out, "codec segment references invalid stream_id");
                    return false;
                }
                const auto &st = recipe.streams[seg.stream_id];
                if (seg.stream_slice_offset > st.compressed_size ||
                    seg.virtual_length > st.compressed_size - seg.stream_slice_offset) {
                    set_err(err_out, "codec segment slice exceeds stream compressed_size");
                    return false;
                }
                break;
            }
            default:
                set_err(err_out, "unknown segment kind");
                return false;
        }
    }

    if (cursor != recipe.header.virtual_size) {
        set_err(err_out, "segment total length does not match header.virtual_size");
        return false;
    }
    return true;
}

bool serialize_recipe(const VirtualStreamRecipe &recipe,
                      std::vector<uint8_t> &out,
                      std::string *err_out) {
    if (!validate_recipe(recipe, err_out)) return false;

    const size_t total_wire =
        40u + recipe.skeleton.size() + recipe.patch_pool.size() +
        recipe.streams.size() * 36u + recipe.segments.size() * 52u;
    out.clear();
    out.reserve(total_wire);
    for (uint8_t b : kRecipeMagic) out.push_back(b);
    put_u16(out, recipe.header.version);
    put_u16(out, recipe.header.flags);
    put_u32(out, recipe.header.codec_abi_ver);
    put_u64(out, recipe.header.virtual_size);

    put_u32(out, static_cast<uint32_t>(recipe.skeleton.size()));
    put_u32(out, static_cast<uint32_t>(recipe.patch_pool.size()));
    put_u32(out, static_cast<uint32_t>(recipe.streams.size()));
    put_u32(out, static_cast<uint32_t>(recipe.segments.size()));

    out.insert(out.end(), recipe.skeleton.begin(), recipe.skeleton.end());
    out.insert(out.end(), recipe.patch_pool.begin(), recipe.patch_pool.end());

    for (const auto &st : recipe.streams) {
        put_u64(out, st.blob_id);
        put_u64(out, st.uncompressed_size);
        put_u32(out, st.compressed_size);
        out.push_back(static_cast<uint8_t>(st.codec_kind));
        out.push_back(st.zlib_level);
        out.push_back(st.zlib_mem_level);
        out.push_back(st.zlib_strategy);
        out.push_back(st.zlib_wbits);
        out.push_back(0);
        out.push_back(0);
        out.push_back(0);
        put_u32(out, st.patch_offset);
        put_u32(out, st.patch_length);
    }

    for (const auto &seg : recipe.segments) {
        put_u64(out, seg.virtual_offset);
        put_u64(out, seg.virtual_length);
        out.push_back(static_cast<uint8_t>(seg.kind));
        out.push_back(static_cast<uint8_t>(seg.codec_kind));
        out.push_back(0);
        out.push_back(0);
        put_u32(out, seg.stream_id);
        put_u64(out, seg.source_offset);
        put_u64(out, seg.stream_slice_offset);
        put_u64(out, seg.blob_id);
        put_u32(out, seg.flags);
    }

    return true;
}

bool deserialize_recipe(const uint8_t *data,
                        size_t size,
                        VirtualStreamRecipe &out,
                        std::string *err_out) {
    if (!data || size < 40) {
        set_err(err_out, "recipe buffer too small");
        return false;
    }
    if (std::memcmp(data, kRecipeMagic, sizeof(kRecipeMagic)) != 0) {
        set_err(err_out, "invalid PLYVSTR1 magic");
        return false;
    }

    Reader rd{data, size, sizeof(kRecipeMagic)};
    VirtualStreamRecipe tmp;
    uint32_t skel_len = 0, patch_len = 0, stream_cnt = 0, seg_cnt = 0;

    if (!rd.get_u16(tmp.header.version) ||
        !rd.get_u16(tmp.header.flags) ||
        !rd.get_u32(tmp.header.codec_abi_ver) ||
        !rd.get_u64(tmp.header.virtual_size) ||
        !rd.get_u32(skel_len) ||
        !rd.get_u32(patch_len) ||
        !rd.get_u32(stream_cnt) ||
        !rd.get_u32(seg_cnt)) {
        set_err(err_out, "truncated recipe header");
        return false;
    }

    if (!rd.get_bytes(tmp.skeleton, skel_len) || !rd.get_bytes(tmp.patch_pool, patch_len)) {
        set_err(err_out, "truncated skeleton or patch pool");
        return false;
    }

    constexpr size_t kStreamWireBytes = 36;
    constexpr size_t kSegWireBytes = 52;
    if (static_cast<uint64_t>(stream_cnt) * kStreamWireBytes > rd.n - rd.off) {
        set_err(err_out, "truncated stream table");
        return false;
    }
    tmp.streams.reserve(stream_cnt);
    for (uint32_t i = 0; i < stream_cnt; ++i) {
        StreamDescriptor st;
        uint8_t ck = 0, pad0 = 0, pad1 = 0, pad2 = 0;
        if (!rd.get_u64(st.blob_id) ||
            !rd.get_u64(st.uncompressed_size) ||
            !rd.get_u32(st.compressed_size) ||
            !rd.get_u8(ck) ||
            !rd.get_u8(st.zlib_level) ||
            !rd.get_u8(st.zlib_mem_level) ||
            !rd.get_u8(st.zlib_strategy) ||
            !rd.get_u8(st.zlib_wbits) ||
            !rd.get_u8(pad0) || !rd.get_u8(pad1) || !rd.get_u8(pad2) ||
            !rd.get_u32(st.patch_offset) ||
            !rd.get_u32(st.patch_length)) {
            set_err(err_out, "truncated stream entry");
            return false;
        }
        st.codec_kind = static_cast<CodecKind>(ck);
        tmp.streams.push_back(st);
    }

    if (static_cast<uint64_t>(seg_cnt) * kSegWireBytes > rd.n - rd.off) {
        set_err(err_out, "truncated segment table");
        return false;
    }
    tmp.segments.reserve(seg_cnt);
    for (uint32_t i = 0; i < seg_cnt; ++i) {
        SegmentDescriptor seg;
        uint8_t sk = 0, ck = 0, pad0 = 0, pad1 = 0;
        if (!rd.get_u64(seg.virtual_offset) ||
            !rd.get_u64(seg.virtual_length) ||
            !rd.get_u8(sk) ||
            !rd.get_u8(ck) ||
            !rd.get_u8(pad0) || !rd.get_u8(pad1) ||
            !rd.get_u32(seg.stream_id) ||
            !rd.get_u64(seg.source_offset) ||
            !rd.get_u64(seg.stream_slice_offset) ||
            !rd.get_u64(seg.blob_id) ||
            !rd.get_u32(seg.flags)) {
            set_err(err_out, "truncated segment entry");
            return false;
        }
        seg.kind = static_cast<SegKind>(sk);
        seg.codec_kind = static_cast<CodecKind>(ck);
        tmp.segments.push_back(seg);
    }

    if (!validate_recipe(tmp, err_out)) return false;
    out = std::move(tmp);
    return true;
}

} // namespace vstream
} // namespace plyfs
