#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace plyfs {
namespace vstream {

inline constexpr uint8_t kRecipeMagic[8] = {'P', 'L', 'Y', 'V', 'S', 'T', 'R', '1'};
inline constexpr uint16_t kRecipeVersion = 1;
inline constexpr uint32_t kCodecAbiZlibOnly = 1;
inline constexpr uint32_t kCodecAbiPreflateRs08 = 0x00000800u;

inline constexpr uint16_t kRecipeFlagStoreView = 0x0001u;

enum class PackProfile : uint8_t {
    MountFast = 0,
    MountBalanced = 1,
    ArchiveMax = 2,
};

enum class RoutingMode : uint8_t {
    Auto = 0,
    Exact = 1,
    Store = 2,
    Passthrough = 3,
};

enum class SegKind : uint8_t {
    InlineSkeleton = 0,
    RawBlob = 1,
    CodecReencode = 2,
};

enum class CodecKind : uint8_t {
    None = 0,
    ZlibDeflateRawL1 = 1,
    ZlibStreamL1 = 2,
    PreflateRawL2 = 3,
    PreflateZlibL2 = 4,
    Bzip2L1 = 5,
    Lz4L1 = 6,
    JxlLosslessJpeg = 7,
};

struct RecipeHeader {
    uint16_t version = kRecipeVersion;
    uint16_t flags = 0;
    uint32_t codec_abi_ver = kCodecAbiZlibOnly;
    uint64_t virtual_size = 0;
};

struct StreamDescriptor {
    uint64_t blob_id = 0;
    uint64_t uncompressed_size = 0;
    uint32_t compressed_size = 0;
    CodecKind codec_kind = CodecKind::None;
    uint8_t zlib_level = 0;     // 1..9 for zlib, or blockSize100k (1..9) for bzip2
    uint8_t zlib_mem_level = 0; // 1..9
    uint8_t zlib_strategy = 0;  // 0=default, 1=filtered, 2=huffman, 3=rle, 4=fixed
    uint8_t zlib_wbits = 15;    // 9..15 (raw uses -wbits, zlib uses +wbits)
    uint32_t patch_offset = 0;
    uint32_t patch_length = 0;
};

struct SegmentDescriptor {
    uint64_t virtual_offset = 0;
    uint64_t virtual_length = 0;
    SegKind kind = SegKind::InlineSkeleton;
    CodecKind codec_kind = CodecKind::None;
    uint32_t stream_id = 0;
    uint64_t source_offset = 0;       // skeleton offset (InlineSkeleton) or blob offset (RawBlob)
    uint64_t stream_slice_offset = 0; // byte offset inside materialized stream (CodecReencode)
    uint64_t blob_id = 0;             // blob id (RawBlob)
    uint32_t flags = 0;
};

struct VirtualStreamRecipe {
    RecipeHeader header;
    std::vector<uint8_t> skeleton;
    std::vector<uint8_t> patch_pool;
    std::vector<StreamDescriptor> streams;
    std::vector<SegmentDescriptor> segments;
};

bool validate_recipe(const VirtualStreamRecipe &recipe, std::string *err_out = nullptr);

bool serialize_recipe(const VirtualStreamRecipe &recipe,
                      std::vector<uint8_t> &out,
                      std::string *err_out = nullptr);

bool deserialize_recipe(const uint8_t *data,
                        size_t size,
                        VirtualStreamRecipe &out,
                        std::string *err_out = nullptr);

} // namespace vstream
} // namespace plyfs
