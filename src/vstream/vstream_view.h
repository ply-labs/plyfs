#pragma once

#include "vstream/vstream_recipe.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace plyfs {
namespace vstream {

using BlobReaderFn = std::function<int(uint64_t blob_id,
                                       void *buf,
                                       size_t size,
                                       uint64_t offset,
                                       size_t *bytes_read)>;

using BlobWriterFn = std::function<uint64_t(const uint8_t *data, size_t len)>;

using ExternalCodecFn = std::function<int(const StreamDescriptor &desc,
                                          const uint8_t *plain,
                                          size_t plain_len,
                                          const uint8_t *patch,
                                          size_t patch_len,
                                          std::vector<uint8_t> &out_compressed)>;

using PreflateDecodeFn = std::function<int(const uint8_t *comp,
                                           size_t comp_len,
                                           std::vector<uint8_t> &out_plain,
                                           std::vector<uint8_t> &out_patch)>;

struct StreamCacheStats {
    size_t cached_streams = 0;
    size_t cached_bytes = 0;
    size_t max_bytes = 0;
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t evictions = 0;
};

/**
 * Runtime virtual stream view over a validated VirtualStreamRecipe.
 * Supports O(log N) random-access pread() across InlineSkeleton, RawBlob,
 * and CodecReencode segments with a bounded LRU cache keyed by stream_id.
 */
class VirtualStreamView {
public:
    VirtualStreamView(VirtualStreamRecipe recipe,
                      BlobReaderFn blob_reader,
                      size_t cache_budget_bytes = 16u * 1024u * 1024u,
                      ExternalCodecFn external_codec = nullptr);

    uint64_t virtual_size() const { return recipe_.header.virtual_size; }
    const VirtualStreamRecipe &recipe() const { return recipe_; }

    int pread(void *buf, size_t size, uint64_t offset, size_t *bytes_read);

    void clear_cache();
    StreamCacheStats cache_stats() const;

    static bool is_bzip2_runtime_available();
    static bool is_lz4_runtime_available();

private:
    int materialize_stream(uint32_t stream_id, std::vector<uint8_t> &out);
    int get_or_materialize_stream(uint32_t stream_id, std::vector<uint8_t> &out);
    void evict_if_needed_locked();

    VirtualStreamRecipe recipe_;
    BlobReaderFn blob_reader_;
    ExternalCodecFn external_codec_;
    size_t cache_budget_bytes_ = 0;

    mutable std::mutex mu_;
    struct CacheNode {
        uint32_t stream_id = 0;
        std::vector<uint8_t> data;
    };
    std::list<CacheNode> lru_;
    std::unordered_map<uint32_t, std::list<CacheNode>::iterator> index_;
    size_t cached_bytes_ = 0;
    uint64_t hits_ = 0;
    uint64_t misses_ = 0;
    uint64_t evictions_ = 0;
};

} // namespace vstream
} // namespace plyfs
