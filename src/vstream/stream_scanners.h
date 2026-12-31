#pragma once

#include "vstream/vstream_recipe.h"
#include "vstream/vstream_view.h"
#include "vstream/zip_scanner.h"

#include <cstddef>
#include <cstdint>
#include <string>

namespace plyfs {
namespace vstream {

enum class DetectedFormat : uint8_t {
    Unknown = 0,
    Zip = 1,
    Png = 2,
    Gzip = 3,
    Bzip2 = 4,
    EmbeddedZlib = 5,
    Lz4 = 6,
};

struct StreamScanStats {
    DetectedFormat format = DetectedFormat::Unknown;
    size_t streams_found = 0;
    size_t l1_hits = 0;
    size_t l2_preflate_hits = 0;
    size_t idat_chunks = 0;
    uint64_t virtual_size = 0;
};

/**
 * Scan a multi-IDAT PNG into a bit-exact VirtualStreamRecipe.
 * Coalesces all IDAT payloads into one shared StreamDescriptor (keeping filtered
 * scanlines verbatim) and slices it across N SegmentDescriptors.
 */
bool scan_png_idat_to_recipe(const uint8_t *data,
                             size_t size,
                             const BlobWriterFn &blob_writer,
                             VirtualStreamRecipe &out_recipe,
                             StreamScanStats *stats_out = nullptr,
                             std::string *err_out = nullptr,
                             const PreflateDecodeFn &preflate_decode = nullptr);

/**
 * Scan a GZIP (RFC 1952) file or generic container with embedded zlib streams
 * (e.g. PDF FlateDecode objects, Git .pack files) into a bit-exact recipe.
 */
bool scan_zlib_gzip_to_recipe(const uint8_t *data,
                              size_t size,
                              const BlobWriterFn &blob_writer,
                              VirtualStreamRecipe &out_recipe,
                              StreamScanStats *stats_out = nullptr,
                              std::string *err_out = nullptr,
                              const PreflateDecodeFn &preflate_decode = nullptr);

/**
 * Scan a BZip2 (BZh[1-9]) file into a bit-exact recipe (0-byte patch L1).
 */
bool scan_bzip2_to_recipe(const uint8_t *data,
                          size_t size,
                          const BlobWriterFn &blob_writer,
                          VirtualStreamRecipe &out_recipe,
                          StreamScanStats *stats_out = nullptr,
                          std::string *err_out = nullptr);

/**
 * Scan an LZ4 Frame (magic 0x184D2204, .lz4) file into a bit-exact recipe (0-byte patch L1).
 */
bool scan_lz4_to_recipe(const uint8_t *data,
                        size_t size,
                        const BlobWriterFn &blob_writer,
                        VirtualStreamRecipe &out_recipe,
                        StreamScanStats *stats_out = nullptr,
                        std::string *err_out = nullptr);

/**
 * Unified auto-dispatcher: detects ZIP -> PNG -> GZIP -> BZIP2 -> LZ4 -> EmbeddedZlib
 * and falls back to RawBlob passthrough when no stream matches.
 */
bool scan_file_auto_to_recipe(const uint8_t *data,
                              size_t size,
                              const ZipRoutingContext &zip_ctx,
                              const BlobWriterFn &blob_writer,
                              VirtualStreamRecipe &out_recipe,
                              StreamScanStats *stats_out = nullptr,
                              std::string *err_out = nullptr,
                              const PreflateDecodeFn &preflate_decode = nullptr);

} // namespace vstream
} // namespace plyfs
