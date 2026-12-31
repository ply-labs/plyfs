/**
 * @file shm_ring_protocol.h
 *
 * Tier 3 SHM-L1/L2 Shared-Memory Acceleration Protocol (Linux, C11 + C++17 dual-compatible).
 *
 * Strict page-aligned privilege separation:
 *   [0, l2_offset)      -> ShmHeader + L1 Seqlock Hash Table + L1 Data Arena (Client maps PROT_READ)
 *   [l2_offset, total)  -> L2RingControl + L2 MPSC Lock-Free RPC Ring (Client maps PROT_READ|PROT_WRITE)
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
#include <atomic>
#define PLYFS_SHM_ATOMIC(T) std::atomic<T>
#define PLYFS_SHM_ALIGNAS(N) __attribute__((aligned(N)))
namespace plyfs_shm {
#else
#include <stdatomic.h>
#define PLYFS_SHM_ATOMIC(T) _Atomic T
#define PLYFS_SHM_ALIGNAS(N) __attribute__((aligned(N)))
#endif

#define PLYFS_SHM_MAGIC               0x504C5953484D3031ULL /* "PLYSHM01" */
#define PLYFS_SHM_VERSION             1u
#define PLYFS_SHM_L1_SLOT_COUNT       16384u
#define PLYFS_SHM_L1_SLOT_MASK        (PLYFS_SHM_L1_SLOT_COUNT - 1u)
#define PLYFS_SHM_L1_ARENA_SIZE       (32ULL * 1024ULL * 1024ULL)
#define PLYFS_SHM_MAX_INLINE_BYTES    65536u
#define PLYFS_SHM_MAX_PATH_BYTES      1023u
#define PLYFS_SHM_L2_SLOT_COUNT       64u
#define PLYFS_SHM_L2_SLOT_MASK        (PLYFS_SHM_L2_SLOT_COUNT - 1u)

/* L1Slot::flags */
#define PLYFS_SHM_L1_FLAG_PRESENT     (1u << 0)
#define PLYFS_SHM_L1_FLAG_NEGATIVE    (1u << 1)
#define PLYFS_SHM_L1_FLAG_HAS_DATA    (1u << 2)
#define PLYFS_SHM_L1_FLAG_IS_DIR      (1u << 3)

/* L2Slot::state */
#define PLYFS_SHM_L2_STATE_FREE       0u
#define PLYFS_SHM_L2_STATE_CLAIMED    1u
#define PLYFS_SHM_L2_STATE_SUBMITTED  2u
#define PLYFS_SHM_L2_STATE_DONE       3u

/* L2Slot::op (file ops 1..=7) */
#define PLYFS_SHM_L2_OP_STAT          1u
#define PLYFS_SHM_L2_OP_READ_FILE     2u
#define PLYFS_SHM_L2_OP_WRITE_FILE    3u
#define PLYFS_SHM_L2_OP_UNLINK        4u
#define PLYFS_SHM_L2_OP_RENAME        5u
#define PLYFS_SHM_L2_OP_MKDIR         6u
#define PLYFS_SHM_L2_OP_RMDIR         7u

/* L2Slot::op (PLYSHM_WS_V1 workspace ops 0x10..=0x15, matching plyrun-abi-fs) */
#define PLYFS_SHM_L2_OP_WS_FORK       0x10u
#define PLYFS_SHM_L2_OP_WS_CHECKPOINT 0x11u
#define PLYFS_SHM_L2_OP_WS_ROLLBACK   0x12u
#define PLYFS_SHM_L2_OP_WS_DIFF       0x13u
#define PLYFS_SHM_L2_OP_WS_APPLY      0x14u
#define PLYFS_SHM_L2_OP_WS_DISCARD    0x15u

static inline uint64_t plyfs_shm_fnv1a64(const char *s, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint8_t)s[i];
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

typedef struct PLYFS_SHM_ALIGNAS(4096) PlyfsShmHeader {
    uint64_t magic;
    uint32_t version;
    uint32_t server_pid;
    PLYFS_SHM_ATOMIC(uint32_t) ready;
    PLYFS_SHM_ATOMIC(uint32_t) reserved0;
    PLYFS_SHM_ATOMIC(uint64_t) epoch;
    uint32_t l1_slot_count;
    uint32_t l2_slot_count;
    uint64_t l1_slots_offset;
    uint64_t l1_arena_offset;
    uint64_t l1_arena_size;
    uint64_t l2_offset;
    uint64_t l2_slots_offset;
    uint64_t total_size;
    PLYFS_SHM_ATOMIC(uint64_t) l1_arena_head;
} PlyfsShmHeader;

typedef struct PLYFS_SHM_ALIGNAS(64) PlyfsL1Slot {
    PLYFS_SHM_ATOMIC(uint32_t) seq;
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
} PlyfsL1Slot;

typedef struct PLYFS_SHM_ALIGNAS(4096) PlyfsL2RingControl {
    PLYFS_SHM_ATOMIC(uint32_t) doorbell;
    PLYFS_SHM_ATOMIC(uint32_t) server_sleeping;
    PLYFS_SHM_ATOMIC(uint32_t) alloc_cursor;
    PLYFS_SHM_ATOMIC(uint32_t) reserved0;
    PLYFS_SHM_ATOMIC(uint64_t) total_requests;
} PlyfsL2RingControl;

typedef struct PLYFS_SHM_ALIGNAS(64) PlyfsL2Slot {
    PLYFS_SHM_ATOMIC(uint32_t) state;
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
    uint8_t data[PLYFS_SHM_MAX_INLINE_BYTES];
} PlyfsL2Slot;

#ifdef __cplusplus
static constexpr uint64_t kShmMagic = PLYFS_SHM_MAGIC;
static constexpr uint32_t kShmVersion = PLYFS_SHM_VERSION;
static constexpr uint32_t kL1SlotCount = PLYFS_SHM_L1_SLOT_COUNT;
static constexpr uint32_t kL1SlotMask = PLYFS_SHM_L1_SLOT_MASK;
static constexpr uint64_t kL1ArenaSize = PLYFS_SHM_L1_ARENA_SIZE;
static constexpr uint32_t kMaxInlineDataBytes = PLYFS_SHM_MAX_INLINE_BYTES;
static constexpr uint32_t kMaxPathBytes = PLYFS_SHM_MAX_PATH_BYTES;
static constexpr uint32_t kL2SlotCount = PLYFS_SHM_L2_SLOT_COUNT;
static constexpr uint32_t kL2SlotMask = PLYFS_SHM_L2_SLOT_MASK;

static constexpr uint32_t kL1FlagPresent  = PLYFS_SHM_L1_FLAG_PRESENT;
static constexpr uint32_t kL1FlagNegative = PLYFS_SHM_L1_FLAG_NEGATIVE;
static constexpr uint32_t kL1FlagHasData  = PLYFS_SHM_L1_FLAG_HAS_DATA;
static constexpr uint32_t kL1FlagIsDir    = PLYFS_SHM_L1_FLAG_IS_DIR;

static constexpr uint32_t kL2StateFree      = PLYFS_SHM_L2_STATE_FREE;
static constexpr uint32_t kL2StateClaimed   = PLYFS_SHM_L2_STATE_CLAIMED;
static constexpr uint32_t kL2StateSubmitted = PLYFS_SHM_L2_STATE_SUBMITTED;
static constexpr uint32_t kL2StateDone      = PLYFS_SHM_L2_STATE_DONE;

static constexpr uint32_t kL2OpStat         = PLYFS_SHM_L2_OP_STAT;
static constexpr uint32_t kL2OpReadFile     = PLYFS_SHM_L2_OP_READ_FILE;
static constexpr uint32_t kL2OpWriteFile    = PLYFS_SHM_L2_OP_WRITE_FILE;
static constexpr uint32_t kL2OpUnlink       = PLYFS_SHM_L2_OP_UNLINK;
static constexpr uint32_t kL2OpRename       = PLYFS_SHM_L2_OP_RENAME;
static constexpr uint32_t kL2OpMkdir        = PLYFS_SHM_L2_OP_MKDIR;
static constexpr uint32_t kL2OpRmdir        = PLYFS_SHM_L2_OP_RMDIR;

static constexpr uint32_t kL2OpWsFork       = PLYFS_SHM_L2_OP_WS_FORK;
static constexpr uint32_t kL2OpWsCheckpoint = PLYFS_SHM_L2_OP_WS_CHECKPOINT;
static constexpr uint32_t kL2OpWsRollback   = PLYFS_SHM_L2_OP_WS_ROLLBACK;
static constexpr uint32_t kL2OpWsDiff       = PLYFS_SHM_L2_OP_WS_DIFF;
static constexpr uint32_t kL2OpWsApply      = PLYFS_SHM_L2_OP_WS_APPLY;
static constexpr uint32_t kL2OpWsDiscard    = PLYFS_SHM_L2_OP_WS_DISCARD;

using ShmHeader = PlyfsShmHeader;
using L1Slot = PlyfsL1Slot;
using L2RingControl = PlyfsL2RingControl;
using L2Slot = PlyfsL2Slot;

inline uint64_t fnv1a_hash64(const char *s, size_t len) noexcept {
    return plyfs_shm_fnv1a64(s, len);
}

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
#endif
