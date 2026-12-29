/**
 * @file shm_ring_protocol.h
 *
 * Tier 3 SHM-L1/L2 Shared-Memory Acceleration Protocol (Linux).
 *
 * Strict page-aligned privilege separation:
 *   [0, l2_offset)      -> ShmHeader + L1 Seqlock Hash Table + L1 Data Arena (Client maps PROT_READ)
 *   [l2_offset, total)  -> L2RingControl + L2 MPSC Lock-Free RPC Ring (Client maps PROT_READ|PROT_WRITE)
 */

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace plyfs_shm {

static constexpr uint64_t kShmMagic = 0x504C5953484D3031ULL; // "PLYSHM01"
static constexpr uint32_t kShmVersion = 1u;

static constexpr uint32_t kL1SlotCount = 16384u;                    // power of 2
static constexpr uint32_t kL1SlotMask = kL1SlotCount - 1u;
static constexpr uint64_t kL1ArenaSize = 32ULL * 1024ULL * 1024ULL; // 32 MiB
static constexpr uint32_t kMaxInlineDataBytes = 65536u;             // 64 KiB
static constexpr uint32_t kMaxPathBytes = 1023u;

static constexpr uint32_t kL2SlotCount = 64u;
static constexpr uint32_t kL2SlotMask = kL2SlotCount - 1u;

// L1Slot::flags
static constexpr uint32_t kL1FlagPresent  = 1u << 0;
static constexpr uint32_t kL1FlagNegative = 1u << 1;
static constexpr uint32_t kL1FlagHasData  = 1u << 2;
static constexpr uint32_t kL1FlagIsDir    = 1u << 3;

// L2Slot::state
static constexpr uint32_t kL2StateFree      = 0u;
static constexpr uint32_t kL2StateClaimed   = 1u;
static constexpr uint32_t kL2StateSubmitted = 2u;
static constexpr uint32_t kL2StateDone      = 3u;

// L2Slot::op
static constexpr uint32_t kL2OpStat      = 1u;
static constexpr uint32_t kL2OpReadFile  = 2u;
static constexpr uint32_t kL2OpWriteFile = 3u;
static constexpr uint32_t kL2OpUnlink    = 4u;
static constexpr uint32_t kL2OpRename    = 5u;
static constexpr uint32_t kL2OpMkdir     = 6u;
static constexpr uint32_t kL2OpRmdir     = 7u;

inline uint64_t fnv1a_hash64(const char *s, size_t len) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint8_t>(s[i]);
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

// Read-only region header (client maps PROT_READ)
struct alignas(4096) ShmHeader {
    uint64_t magic;
    uint32_t version;
    uint32_t server_pid;
    std::atomic<uint32_t> ready;      // 1 = active, 0 = shutting down
    std::atomic<uint32_t> reserved0;
    std::atomic<uint64_t> epoch;      // bumped on every mutation or L1 reset
    uint32_t l1_slot_count;
    uint32_t l2_slot_count;
    uint64_t l1_slots_offset;
    uint64_t l1_arena_offset;
    uint64_t l1_arena_size;
    uint64_t l2_offset;               // start of PROT_READ|PROT_WRITE region
    uint64_t l2_slots_offset;
    uint64_t total_size;
    std::atomic<uint64_t> l1_arena_head;
};

struct alignas(64) L1Slot {
    std::atomic<uint32_t> seq; // seqlock: odd = writing, even = stable
    uint32_t flags;
    uint64_t hash;
    uint32_t path_off;
    uint16_t path_len;
    uint16_t pad0;
    uint32_t data_off;
    uint32_t data_len;
    uint32_t mode;
    uint32_t nlink;
    uint32_t uid;
    uint32_t gid;
    int64_t size;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    uint64_t pad1;
};

// Read-write L2 control header at l2_offset (client maps PROT_READ|PROT_WRITE)
struct alignas(4096) L2RingControl {
    std::atomic<uint32_t> doorbell;        // incremented by clients on submit
    std::atomic<uint32_t> server_sleeping; // 1 if server is in futex_wait
    std::atomic<uint32_t> alloc_cursor;    // round-robin slot claim cursor
    std::atomic<uint32_t> reserved0;
    std::atomic<uint64_t> total_requests;
};

struct alignas(64) L2Slot {
    std::atomic<uint32_t> state;
    uint32_t op;
    int32_t err;
    uint32_t arg_mode;
    uint32_t arg_flags;
    uint32_t path1_len;
    uint32_t path2_len;
    uint32_t data_len;
    int64_t st_size;
    int64_t st_mtime_sec;
    int64_t st_mtime_nsec;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    char path1[1024];
    char path2[1024];
    uint8_t data[kMaxInlineDataBytes];
};

static inline uint64_t align_up_4k(uint64_t v) noexcept {
    return (v + 4095ULL) & ~4095ULL;
}

struct ShmLayout {
    uint64_t l1_slots_offset = 0;
    uint64_t l1_arena_offset = 0;
    uint64_t l2_offset = 0;
    uint64_t l2_slots_offset = 0;
    uint64_t total_size = 0;
};

inline ShmLayout compute_layout() noexcept {
    ShmLayout lay;
    lay.l1_slots_offset = align_up_4k(sizeof(ShmHeader));
    lay.l1_arena_offset = align_up_4k(lay.l1_slots_offset + static_cast<uint64_t>(kL1SlotCount) * sizeof(L1Slot));
    lay.l2_offset = align_up_4k(lay.l1_arena_offset + kL1ArenaSize);
    lay.l2_slots_offset = align_up_4k(lay.l2_offset + sizeof(L2RingControl));
    lay.total_size = align_up_4k(lay.l2_slots_offset + static_cast<uint64_t>(kL2SlotCount) * sizeof(L2Slot));
    return lay;
}

} // namespace plyfs_shm
