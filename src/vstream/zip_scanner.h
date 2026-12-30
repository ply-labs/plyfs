#pragma once

#include "vstream/vstream_recipe.h"
#include "vstream/vstream_view.h"

#include <cstddef>
#include <cstdint>
#include <string>

namespace plyfs {
namespace vstream {

struct ZipRoutingContext {
    std::string filename;
    PackProfile profile = PackProfile::MountBalanced;
    RoutingMode requested_mode = RoutingMode::Auto;
    int android_api = 0; // >= 24 enables APK Sig v2/v3 EXACT enforcement
    bool has_sidecar_hash = false;
    bool enable_zipalign_store = true;
};

struct ZipScanStats {
    RoutingMode chosen_mode = RoutingMode::Passthrough;
    bool has_apk_sig_block = false;
    size_t total_entries = 0;
    size_t deflated_entries = 0;
    size_t stored_entries = 0;
    size_t encrypted_entries = 0;
    size_t l1_zlib_hits = 0;
    size_t l2_preflate_hits = 0;
    size_t passthrough_entries = 0;
    uint64_t virtual_size = 0;
};

bool detect_apk_signing_block(const uint8_t *data, size_t size);

RoutingMode route_zip_policy(const uint8_t *data,
                             size_t size,
                             const ZipRoutingContext &ctx);

bool scan_zip_to_recipe(const uint8_t *data,
                        size_t size,
                        const ZipRoutingContext &ctx,
                        const BlobWriterFn &blob_writer,
                        VirtualStreamRecipe &out_recipe,
                        ZipScanStats *stats_out = nullptr,
                        std::string *err_out = nullptr,
                        const PreflateDecodeFn &preflate_decode = nullptr);

} // namespace vstream
} // namespace plyfs
