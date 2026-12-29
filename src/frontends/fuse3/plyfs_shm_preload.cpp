/**
 * @file plyfs_shm_preload.cpp
 *
 * Tier 3 SHM-L1/L2 LD_PRELOAD Client Library (libplyfs_shm_preload.so).
 *
 * Environment variables:
 *   PLYFS_SHM_MOUNT : Mountpoint prefix to accelerate (e.g. /mnt/workspace)
 *   PLYFS_SHM_PATH  : Path to daemon's plyfs.shm file (0600, same-UID)
 *
 * Fast paths:
 *   - stat / lstat / fstatat / access: SHM-L1 seqlock (0 syscalls, ~100ns) -> SHM-L2 RPC (~2us)
 *   - open(O_RDONLY) + read + fstat + close (<=64 KiB): SHM-L1 virtual FD (0 syscalls!) -> SHM-L2 RPC
 *   - open(O_WRONLY|O_CREAT|O_TRUNC) + write + close (<=64 KiB): buffered virtual FD -> 1 SHM-L2 OP_WRITE_FILE RPC
 *   - unlink / rename / mkdir / rmdir: 1 SHM-L2 RPC
 *
 * All other paths, flags, >64 KiB files, or failure cases transparently fall back to kernel FUSE.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "shm_ring_protocol.h"

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <mutex>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

namespace {

// ---- Real libc function pointers ----
using fn_open_t     = int (*)(const char *, int, ...);
using fn_openat_t   = int (*)(int, const char *, int, ...);
using fn_read_t     = ssize_t (*)(int, void *, size_t);
using fn_pread_t    = ssize_t (*)(int, void *, size_t, off_t);
using fn_pread64_t  = ssize_t (*)(int, void *, size_t, off64_t);
using fn_write_t    = ssize_t (*)(int, const void *, size_t);
using fn_lseek_t    = off_t (*)(int, off_t, int);
using fn_lseek64_t  = off64_t (*)(int, off64_t, int);
using fn_close_t    = int (*)(int);
using fn_fstat_t    = int (*)(int, struct stat *);
using fn_fstat64_t  = int (*)(int, struct stat64 *);
using fn_stat_t     = int (*)(const char *, struct stat *);
using fn_stat64_t   = int (*)(const char *, struct stat64 *);
using fn_lstat_t    = int (*)(const char *, struct stat *);
using fn_lstat64_t  = int (*)(const char *, struct stat64 *);
using fn_fstatat_t  = int (*)(int, const char *, struct stat *, int);
using fn_fstatat64_t = int (*)(int, const char *, struct stat64 *, int);
using fn_statx_t    = int (*)(int, const char *, int, unsigned int, struct statx *);
using fn_access_t   = int (*)(const char *, int);
using fn_unlink_t   = int (*)(const char *);
using fn_unlinkat_t = int (*)(int, const char *, int);
using fn_rename_t   = int (*)(const char *, const char *);
using fn_renameat_t = int (*)(int, const char *, int, const char *);
using fn_mkdir_t    = int (*)(const char *, mode_t);
using fn_rmdir_t    = int (*)(const char *);
using fn_fcntl_t    = int (*)(int, int, ...);

fn_open_t      real_open      = nullptr;
fn_open_t      real_open64    = nullptr;
fn_openat_t    real_openat    = nullptr;
fn_openat_t    real_openat64  = nullptr;
fn_read_t      real_read      = nullptr;
fn_pread_t     real_pread     = nullptr;
fn_pread64_t   real_pread64   = nullptr;
fn_write_t     real_write     = nullptr;
fn_lseek_t     real_lseek     = nullptr;
fn_lseek64_t   real_lseek64   = nullptr;
fn_close_t     real_close     = nullptr;
fn_fstat_t     real_fstat     = nullptr;
fn_fstat64_t   real_fstat64   = nullptr;
fn_stat_t      real_stat      = nullptr;
fn_stat64_t    real_stat64    = nullptr;
fn_lstat_t     real_lstat     = nullptr;
fn_lstat64_t   real_lstat64   = nullptr;
fn_fstatat_t   real_fstatat   = nullptr;
fn_fstatat64_t real_fstatat64 = nullptr;
fn_statx_t     real_statx     = nullptr;
fn_access_t    real_access    = nullptr;
fn_unlink_t    real_unlink    = nullptr;
fn_unlinkat_t  real_unlinkat  = nullptr;
fn_rename_t    real_rename    = nullptr;
fn_renameat_t  real_renameat  = nullptr;
fn_mkdir_t     real_mkdir     = nullptr;
fn_rmdir_t     real_rmdir     = nullptr;
fn_fcntl_t     real_fcntl     = nullptr;

thread_local int t_in_hook = 0;

struct HookGuard {
    HookGuard() noexcept { ++t_in_hook; }
    ~HookGuard() noexcept { --t_in_hook; }
};

inline void cpu_pause() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__)
    asm volatile("yield" ::: "memory");
#endif
}

inline void futex_wait_u32(std::atomic<uint32_t> *addr, uint32_t expected) noexcept {
    ::syscall(SYS_futex, reinterpret_cast<uint32_t *>(addr), FUTEX_WAIT, expected, nullptr, nullptr, 0);
}

inline void futex_wake_u32(std::atomic<uint32_t> *addr, int count) noexcept {
    ::syscall(SYS_futex, reinterpret_cast<uint32_t *>(addr), FUTEX_WAKE, count, nullptr, nullptr, 0);
}

// ---- Virtual FD table ----
static constexpr int kVfdBase = 500000;
static constexpr int kMaxVfds = 2048;

struct VirtualFd {
    std::mutex mu;
    bool in_use = false;
    bool is_write = false;
    int real_fallback_fd = -1; // >=0 if spilled over >64 KiB to real FUSE
    mode_t create_mode = 0644;
    int open_flags = 0;
    size_t pos = 0;
    struct stat st{};
    std::string rel_path;
    std::string full_path;
    std::vector<uint8_t> buf;
};

struct ShmClientState {
    std::atomic<int> init_state{0}; // 0=uninit, 1=initing, 2=ready, -1=disabled
    std::string mount_prefix;
    size_t mount_prefix_len = 0;
    dev_t real_st_dev = 0x504C59u;

    int shm_fd = -1;
    void *ro_base = nullptr;
    size_t ro_size = 0;
    void *rw_base = nullptr;
    size_t rw_size = 0;

    const plyfs_shm::ShmHeader *hdr = nullptr;
    const plyfs_shm::L1Slot *l1_slots = nullptr;
    const uint8_t *l1_arena = nullptr;
    plyfs_shm::L2RingControl *l2_ctl = nullptr;
    plyfs_shm::L2Slot *l2_slots = nullptr;

    std::mutex vfd_alloc_mu;
    VirtualFd vfds[kMaxVfds];
};

ShmClientState g_shm;

void resolve_real_syms() noexcept {
    if (real_open) return;
    real_open      = reinterpret_cast<fn_open_t>(dlsym(RTLD_NEXT, "open"));
    real_open64    = reinterpret_cast<fn_open_t>(dlsym(RTLD_NEXT, "open64"));
    real_openat    = reinterpret_cast<fn_openat_t>(dlsym(RTLD_NEXT, "openat"));
    real_openat64  = reinterpret_cast<fn_openat_t>(dlsym(RTLD_NEXT, "openat64"));
    real_read      = reinterpret_cast<fn_read_t>(dlsym(RTLD_NEXT, "read"));
    real_pread     = reinterpret_cast<fn_pread_t>(dlsym(RTLD_NEXT, "pread"));
    real_pread64   = reinterpret_cast<fn_pread64_t>(dlsym(RTLD_NEXT, "pread64"));
    real_write     = reinterpret_cast<fn_write_t>(dlsym(RTLD_NEXT, "write"));
    real_lseek     = reinterpret_cast<fn_lseek_t>(dlsym(RTLD_NEXT, "lseek"));
    real_lseek64   = reinterpret_cast<fn_lseek64_t>(dlsym(RTLD_NEXT, "lseek64"));
    real_close     = reinterpret_cast<fn_close_t>(dlsym(RTLD_NEXT, "close"));
    real_fstat     = reinterpret_cast<fn_fstat_t>(dlsym(RTLD_NEXT, "fstat"));
    real_fstat64   = reinterpret_cast<fn_fstat64_t>(dlsym(RTLD_NEXT, "fstat64"));
    real_stat      = reinterpret_cast<fn_stat_t>(dlsym(RTLD_NEXT, "stat"));
    real_stat64    = reinterpret_cast<fn_stat64_t>(dlsym(RTLD_NEXT, "stat64"));
    real_lstat     = reinterpret_cast<fn_lstat_t>(dlsym(RTLD_NEXT, "lstat"));
    real_lstat64   = reinterpret_cast<fn_lstat64_t>(dlsym(RTLD_NEXT, "lstat64"));
    real_fstatat   = reinterpret_cast<fn_fstatat_t>(dlsym(RTLD_NEXT, "fstatat"));
    real_fstatat64 = reinterpret_cast<fn_fstatat64_t>(dlsym(RTLD_NEXT, "fstatat64"));
    real_statx     = reinterpret_cast<fn_statx_t>(dlsym(RTLD_NEXT, "statx"));
    real_access    = reinterpret_cast<fn_access_t>(dlsym(RTLD_NEXT, "access"));
    real_unlink    = reinterpret_cast<fn_unlink_t>(dlsym(RTLD_NEXT, "unlink"));
    real_unlinkat  = reinterpret_cast<fn_unlinkat_t>(dlsym(RTLD_NEXT, "unlinkat"));
    real_rename    = reinterpret_cast<fn_rename_t>(dlsym(RTLD_NEXT, "rename"));
    real_renameat  = reinterpret_cast<fn_renameat_t>(dlsym(RTLD_NEXT, "renameat"));
    real_mkdir     = reinterpret_cast<fn_mkdir_t>(dlsym(RTLD_NEXT, "mkdir"));
    real_rmdir     = reinterpret_cast<fn_rmdir_t>(dlsym(RTLD_NEXT, "rmdir"));
    real_fcntl     = reinterpret_cast<fn_fcntl_t>(dlsym(RTLD_NEXT, "fcntl"));
}

void atfork_child_reset() noexcept {
    // Clear inherited virtual FDs in child process so it doesn't double-flush parent's buffers.
    for (int i = 0; i < kMaxVfds; ++i) {
        g_shm.vfds[i].in_use = false;
        g_shm.vfds[i].real_fallback_fd = -1;
    }
}

bool ensure_shm_ready() noexcept {
    const int st = g_shm.init_state.load(std::memory_order_acquire);
    if (st == 2) {
        return g_shm.hdr && g_shm.hdr->ready.load(std::memory_order_acquire) == 1;
    }
    if (st == -1) return false;

    int expected = 0;
    if (!g_shm.init_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
        while (g_shm.init_state.load(std::memory_order_acquire) == 1) {
            cpu_pause();
        }
        return g_shm.init_state.load(std::memory_order_acquire) == 2 &&
               g_shm.hdr && g_shm.hdr->ready.load(std::memory_order_acquire) == 1;
    }

    HookGuard guard;
    resolve_real_syms();

    const char *mnt = std::getenv("PLYFS_SHM_MOUNT");
    const char *shm_path = std::getenv("PLYFS_SHM_PATH");
    if (!mnt || !mnt[0] || !shm_path || !shm_path[0]) {
        g_shm.init_state.store(-1, std::memory_order_release);
        return false;
    }

    std::string mp(mnt);
    while (mp.size() > 1 && mp.back() == '/') mp.pop_back();
    g_shm.mount_prefix = mp;
    g_shm.mount_prefix_len = mp.size();
    struct stat mnt_st{};
    if (real_stat && real_stat(mp.c_str(), &mnt_st) == 0) {
        g_shm.real_st_dev = mnt_st.st_dev;
    }

    const int fd = real_open ? real_open(shm_path, O_RDWR | O_CLOEXEC) : -1;
    if (fd < 0) {
        g_shm.init_state.store(-1, std::memory_order_release);
        return false;
    }
    struct stat sst{};
    if ((real_fstat ? real_fstat(fd, &sst) : -1) != 0 ||
        static_cast<uint64_t>(sst.st_size) < sizeof(plyfs_shm::ShmHeader)) {
        if (real_close) real_close(fd);
        g_shm.init_state.store(-1, std::memory_order_release);
        return false;
    }

    // First map Header read-only to inspect layout offsets
    void *hdr_map = ::mmap(nullptr, sizeof(plyfs_shm::ShmHeader), PROT_READ, MAP_SHARED, fd, 0);
    if (hdr_map == MAP_FAILED) {
        if (real_close) real_close(fd);
        g_shm.init_state.store(-1, std::memory_order_release);
        return false;
    }
    const auto *tmp_hdr = reinterpret_cast<const plyfs_shm::ShmHeader *>(hdr_map);
    const uint64_t magic = tmp_hdr->magic;
    const uint32_t ver = tmp_hdr->version;
    const uint64_t l2_off = tmp_hdr->l2_offset;
    const uint64_t total_sz = tmp_hdr->total_size;
    ::munmap(hdr_map, sizeof(plyfs_shm::ShmHeader));

    if (magic != plyfs_shm::kShmMagic || ver != plyfs_shm::kShmVersion ||
        l2_off == 0 || total_sz <= l2_off ||
        static_cast<uint64_t>(sst.st_size) < total_sz) {
        if (real_close) real_close(fd);
        g_shm.init_state.store(-1, std::memory_order_release);
        return false;
    }

    // Strict privilege separation: [0, l2_off) = PROT_READ; [l2_off, total_sz) = PROT_READ|PROT_WRITE
    void *ro = ::mmap(nullptr, static_cast<size_t>(l2_off), PROT_READ, MAP_SHARED, fd, 0);
    void *rw = ::mmap(nullptr, static_cast<size_t>(total_sz - l2_off),
                      PROT_READ | PROT_WRITE, MAP_SHARED, fd, static_cast<off_t>(l2_off));
    if (ro == MAP_FAILED || rw == MAP_FAILED) {
        if (ro != MAP_FAILED) ::munmap(ro, static_cast<size_t>(l2_off));
        if (rw != MAP_FAILED) ::munmap(rw, static_cast<size_t>(total_sz - l2_off));
        if (real_close) real_close(fd);
        g_shm.init_state.store(-1, std::memory_order_release);
        return false;
    }

    g_shm.shm_fd = fd;
    g_shm.ro_base = ro;
    g_shm.ro_size = static_cast<size_t>(l2_off);
    g_shm.rw_base = rw;
    g_shm.rw_size = static_cast<size_t>(total_sz - l2_off);

    auto *ro_u8 = static_cast<const uint8_t *>(ro);
    auto *rw_u8 = static_cast<uint8_t *>(rw);
    g_shm.hdr = reinterpret_cast<const plyfs_shm::ShmHeader *>(ro_u8);
    g_shm.l1_slots = reinterpret_cast<const plyfs_shm::L1Slot *>(ro_u8 + g_shm.hdr->l1_slots_offset);
    g_shm.l1_arena = ro_u8 + g_shm.hdr->l1_arena_offset;
    g_shm.l2_ctl = reinterpret_cast<plyfs_shm::L2RingControl *>(rw_u8);
    g_shm.l2_slots = reinterpret_cast<plyfs_shm::L2Slot *>(rw_u8 + (g_shm.hdr->l2_slots_offset - l2_off));

    pthread_atfork(nullptr, nullptr, atfork_child_reset);
    g_shm.init_state.store(2, std::memory_order_release);
    return g_shm.hdr->ready.load(std::memory_order_acquire) == 1;
}

// Fast prefix match: returns true and writes normalized "/..." relative path if inside mount.
struct MountPrefixCache {
    std::atomic<int> state{0}; // 0=uninit, 1=initing, 2=valid, -1=none
    char prefix[1024]{};
    size_t len = 0;
};
MountPrefixCache g_mp_cache;

inline bool quick_prefix_match(const char *path) noexcept {
    if (!path || path[0] != '/') return false;
    int st = g_mp_cache.state.load(std::memory_order_acquire);
    if (st == -1) return false;
    if (st != 2) {
        int exp = 0;
        if (g_mp_cache.state.compare_exchange_strong(exp, 1, std::memory_order_acq_rel)) {
            const char *mnt = std::getenv("PLYFS_SHM_MOUNT");
            const char *sp = std::getenv("PLYFS_SHM_PATH");
            if (mnt && mnt[0] == '/' && sp && sp[0]) {
                size_t l = std::strlen(mnt);
                while (l > 1 && mnt[l - 1] == '/') --l;
                if (l < sizeof(g_mp_cache.prefix)) {
                    std::memcpy(g_mp_cache.prefix, mnt, l);
                    g_mp_cache.prefix[l] = '\0';
                    g_mp_cache.len = l;
                    g_mp_cache.state.store(2, std::memory_order_release);
                    st = 2;
                } else {
                    g_mp_cache.state.store(-1, std::memory_order_release);
                    return false;
                }
            } else {
                g_mp_cache.state.store(-1, std::memory_order_release);
                return false;
            }
        } else {
            while ((st = g_mp_cache.state.load(std::memory_order_acquire)) == 1) cpu_pause();
            if (st != 2) return false;
        }
    }
    if (std::strncmp(path, g_mp_cache.prefix, g_mp_cache.len) != 0) return false;
    const char nxt = path[g_mp_cache.len];
    return nxt == '/' || nxt == '\0';
}

bool match_mount_path(const char *path, char *rel_out, size_t *rel_len_out) noexcept {
    if (!path || path[0] != '/') return false;
    const size_t plen = g_shm.mount_prefix_len;
    if (std::strncmp(path, g_shm.mount_prefix.data(), plen) != 0) return false;
    const char next = path[plen];
    if (next != '/' && next != '\0') return false;

    const char *sub = (next == '\0') ? "/" : (path + plen);
    size_t slen = std::strlen(sub);
    while (slen > 1 && sub[slen - 1] == '/') --slen;
    if (slen == 0 || slen > plyfs_shm::kMaxPathBytes) return false;

    // Reject ".." or "//" segments to let kernel FUSE handle exotic normalization.
    for (size_t i = 0; i < slen; ++i) {
        if (sub[i] == '/' && i + 1 < slen && sub[i + 1] == '/') return false;
        if (sub[i] == '.' && i + 1 < slen && sub[i + 1] == '.' &&
            (i == 0 || sub[i - 1] == '/') &&
            (i + 2 == slen || sub[i + 2] == '/')) {
            return false;
        }
    }
    std::memcpy(rel_out, sub, slen);
    rel_out[slen] = '\0';
    *rel_len_out = slen;
    return true;
}

void fill_stat_from_fields(struct stat *st,
                           uint32_t mode,
                           uint32_t nlink,
                           uint32_t uid,
                           uint32_t gid,
                           int64_t size,
                           int64_t mtime_sec,
                           int64_t mtime_nsec,
                           uint64_t ino_hash) noexcept {
    std::memset(st, 0, sizeof(*st));
    st->st_dev = g_shm.real_st_dev;
    st->st_ino = static_cast<ino_t>(ino_hash ? ino_hash : 1u);
    st->st_mode = mode;
    st->st_nlink = nlink ? nlink : 1u;
    st->st_uid = uid;
    st->st_gid = gid;
    st->st_size = size;
    st->st_blksize = 4096;
    st->st_blocks = (size + 511) / 512;
    st->st_mtim.tv_sec = mtime_sec;
    st->st_mtim.tv_nsec = mtime_nsec;
    st->st_atim = st->st_mtim;
    st->st_ctim = st->st_mtim;
}

// ---- SHM-L1 Lock-Free Seqlock Lookup ----
// Returns: 1 = positive hit, -1 = negative (ENOENT) hit, 0 = miss
int l1_lookup(const char *rel,
              size_t rel_len,
              struct stat *st_out,
              std::vector<uint8_t> *data_out) noexcept {
    const uint64_t h = plyfs_shm::fnv1a_hash64(rel, rel_len);
    const uint32_t idx = static_cast<uint32_t>(h) & plyfs_shm::kL1SlotMask;
    const uint64_t ep0 = g_shm.hdr->epoch.load(std::memory_order_acquire);

    for (uint32_t probe = 0; probe < 8; ++probe) {
        const auto &s = g_shm.l1_slots[(idx + probe) & plyfs_shm::kL1SlotMask];
        for (int retry = 0; retry < 3; ++retry) {
            const uint32_t seq1 = s.seq.load(std::memory_order_acquire);
            if (seq1 & 1u) {
                cpu_pause();
                continue;
            }
            const uint32_t flags = s.flags;
            if (flags == 0) {
                return 0; // empty slot terminates probe chain
            }
            const uint64_t sh = s.hash;
            const uint16_t plen = s.path_len;
            const uint32_t poff = s.path_off;
            if (sh != h || plen != rel_len || poff + plen > plyfs_shm::kL1ArenaSize) {
                break; // hash mismatch, try next probe
            }
            if (std::memcmp(g_shm.l1_arena + poff, rel, rel_len) != 0) {
                break;
            }
            if (flags & plyfs_shm::kL1FlagNegative) {
                const uint32_t seq2 = s.seq.load(std::memory_order_acquire);
                const uint64_t ep1 = g_shm.hdr->epoch.load(std::memory_order_acquire);
                if (seq1 == seq2 && ep0 == ep1) {
                    return -1;
                }
                continue;
            }
            if (flags & plyfs_shm::kL1FlagPresent) {
                if (data_out) {
                    if (!(flags & plyfs_shm::kL1FlagHasData)) {
                        return 0; // stat-only entry, need L2 OP_READ_FILE
                    }
                    const uint32_t doff = s.data_off;
                    const uint32_t dlen = s.data_len;
                    if (doff + dlen > plyfs_shm::kL1ArenaSize) return 0;
                    data_out->resize(dlen);
                    if (dlen > 0) {
                        std::memcpy(data_out->data(), g_shm.l1_arena + doff, dlen);
                    }
                }
                struct stat tmp{};
                fill_stat_from_fields(&tmp, s.mode, s.nlink, s.uid, s.gid,
                                      s.size, s.mtime_sec, s.mtime_nsec, h);
                const uint32_t seq2 = s.seq.load(std::memory_order_acquire);
                const uint64_t ep1 = g_shm.hdr->epoch.load(std::memory_order_acquire);
                if (seq1 == seq2 && ep0 == ep1) {
                    if (st_out) *st_out = tmp;
                    return 1;
                }
                continue;
            }
            break;
        }
    }
    return 0;
}

// ---- SHM-L2 MPSC RPC Submission ----
plyfs_shm::L2Slot *l2_claim_slot() noexcept {
    const uint32_t start = g_shm.l2_ctl->alloc_cursor.fetch_add(1, std::memory_order_relaxed);
    for (uint32_t attempt = 0; attempt < plyfs_shm::kL2SlotCount * 2; ++attempt) {
        auto &slot = g_shm.l2_slots[(start + attempt) & plyfs_shm::kL2SlotMask];
        uint32_t expected = plyfs_shm::kL2StateFree;
        if (slot.state.compare_exchange_strong(expected, plyfs_shm::kL2StateClaimed,
                                               std::memory_order_acq_rel)) {
            return &slot;
        }
    }
    return nullptr;
}

bool l2_execute(plyfs_shm::L2Slot *slot) noexcept {
    slot->state.store(plyfs_shm::kL2StateSubmitted, std::memory_order_release);
    g_shm.l2_ctl->doorbell.fetch_add(1, std::memory_order_release);
    if (g_shm.l2_ctl->server_sleeping.load(std::memory_order_acquire) != 0) {
        futex_wake_u32(&g_shm.l2_ctl->doorbell, 1);
    }

    // Spin briefly (~50us), then futex_wait
    for (uint32_t spin = 0; spin < 2000u; ++spin) {
        if (slot->state.load(std::memory_order_acquire) == plyfs_shm::kL2StateDone) {
            return true;
        }
        cpu_pause();
    }
    while (slot->state.load(std::memory_order_acquire) != plyfs_shm::kL2StateDone) {
        if (g_shm.hdr->ready.load(std::memory_order_acquire) == 0) {
            return false;
        }
        futex_wait_u32(&slot->state, plyfs_shm::kL2StateSubmitted);
    }
    return true;
}

inline void l2_release_slot(plyfs_shm::L2Slot *slot) noexcept {
    slot->state.store(plyfs_shm::kL2StateFree, std::memory_order_release);
}

int alloc_vfd(VirtualFd **out) noexcept {
    std::lock_guard<std::mutex> lk(g_shm.vfd_alloc_mu);
    for (int i = 0; i < kMaxVfds; ++i) {
        if (!g_shm.vfds[i].in_use) {
            g_shm.vfds[i].in_use = true;
            g_shm.vfds[i].is_write = false;
            g_shm.vfds[i].real_fallback_fd = -1;
            g_shm.vfds[i].pos = 0;
            g_shm.vfds[i].buf.clear();
            *out = &g_shm.vfds[i];
            return kVfdBase + i;
        }
    }
    return -1;
}

inline VirtualFd *get_vfd(int fd) noexcept {
    if (fd < kVfdBase || fd >= kVfdBase + kMaxVfds) return nullptr;
    auto &v = g_shm.vfds[fd - kVfdBase];
    return v.in_use ? &v : nullptr;
}

int shm_stat_impl(const char *path, struct stat *st_out) noexcept {
    char rel[1024];
    size_t rel_len = 0;
    if (!match_mount_path(path, rel, &rel_len)) {
        return -2; // not ours
    }

    // 1. Try SHM-L1 zero-syscall cache!
    const int l1 = l1_lookup(rel, rel_len, st_out, nullptr);
    if (l1 == 1) {
        if (S_ISDIR(st_out->st_mode) || S_ISLNK(st_out->st_mode)) return -2;
        return 0;
    }
    if (l1 == -1) {
        errno = ENOENT;
        return -1;
    }

    // 2. Miss -> SHM-L2 RPC (also populates L1!)
    auto *slot = l2_claim_slot();
    if (!slot) return -2;
    slot->op = plyfs_shm::kL2OpStat;
    slot->path1_len = static_cast<uint32_t>(rel_len);
    slot->path2_len = 0;
    slot->data_len = 0;
    std::memcpy(slot->path1, rel, rel_len);
    if (!l2_execute(slot)) {
        l2_release_slot(slot);
        return -2;
    }
    const int err = slot->err;
    const uint32_t smode = slot->st_mode;
    if (err == 0) {
        const uint64_t h = plyfs_shm::fnv1a_hash64(rel, rel_len);
        fill_stat_from_fields(st_out, slot->st_mode, slot->st_nlink,
                              slot->st_uid, slot->st_gid, slot->st_size,
                              slot->st_mtime_sec, slot->st_mtime_nsec, h);
    }
    l2_release_slot(slot);
    if (err != 0) {
        errno = err;
        return -1;
    }
    if (S_ISDIR(smode) || S_ISLNK(smode)) {
        return -2; // let kernel FUSE supply real st_ino for directories/symlinks
    }
    return 0;
}

int shm_open_impl(const char *path, int flags, mode_t mode) noexcept {
    char rel[1024];
    size_t rel_len = 0;
    if (!match_mount_path(path, rel, &rel_len)) {
        return -2;
    }

    const int acc = flags & O_ACCMODE;
    const int allowed_ro = O_RDONLY | O_CLOEXEC | O_NOATIME | O_LARGEFILE;
    const int allowed_wo = O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_LARGEFILE;

    // Fast Path A: Pure O_RDONLY small file (SHM-L1 -> SHM-L2)
    if (acc == O_RDONLY && (flags & ~allowed_ro) == 0) {
        VirtualFd *vfd = nullptr;
        const int fd = alloc_vfd(&vfd);
        if (fd < 0) return -2;

        const int l1 = l1_lookup(rel, rel_len, &vfd->st, &vfd->buf);
        if (l1 == 1 && S_ISREG(vfd->st.st_mode)) {
            vfd->is_write = false;
            vfd->open_flags = flags;
            vfd->rel_path.assign(rel, rel_len);
            vfd->full_path = path;
            return fd;
        }
        if (l1 == -1) {
            vfd->in_use = false;
            errno = ENOENT;
            return -1;
        }

        // L1 miss -> L2 OP_READ_FILE
        auto *slot = l2_claim_slot();
        if (!slot) {
            vfd->in_use = false;
            return -2;
        }
        slot->op = plyfs_shm::kL2OpReadFile;
        slot->path1_len = static_cast<uint32_t>(rel_len);
        slot->path2_len = 0;
        slot->data_len = 0;
        std::memcpy(slot->path1, rel, rel_len);
        if (!l2_execute(slot)) {
            l2_release_slot(slot);
            vfd->in_use = false;
            return -2;
        }
        const int err = slot->err;
        if (err == 0) {
            const uint64_t h = plyfs_shm::fnv1a_hash64(rel, rel_len);
            fill_stat_from_fields(&vfd->st, slot->st_mode, slot->st_nlink,
                                  slot->st_uid, slot->st_gid, slot->st_size,
                                  slot->st_mtime_sec, slot->st_mtime_nsec, h);
            vfd->buf.assign(slot->data, slot->data + slot->data_len);
            vfd->is_write = false;
            vfd->open_flags = flags;
            vfd->rel_path.assign(rel, rel_len);
            vfd->full_path = path;
            l2_release_slot(slot);
            return fd;
        }
        l2_release_slot(slot);
        vfd->in_use = false;
        if (err == EFBIG || err == EISDIR) {
            return -2; // >64 KiB or dir -> fall back to real FUSE
        }
        errno = err;
        return -1;
    }

    // Fast Path B: O_WRONLY | O_CREAT | O_TRUNC (small file buffered write -> 1 SHM-L2 RPC on close!)
    if (acc == O_WRONLY && (flags & O_CREAT) && (flags & O_TRUNC) && (flags & ~allowed_wo) == 0) {
        VirtualFd *vfd = nullptr;
        const int fd = alloc_vfd(&vfd);
        if (fd < 0) return -2;
        vfd->is_write = true;
        vfd->create_mode = mode ? (mode & 07777u) : 0644u;
        vfd->open_flags = flags;
        vfd->rel_path.assign(rel, rel_len);
        vfd->full_path = path;
        vfd->buf.reserve(4096);
        return fd;
    }

    return -2;
}

} // namespace

// ============================================================================
// Exported POSIX Interposition Symbols
// ============================================================================
extern "C" {

int stat(const char *path, struct stat *buf) {
    resolve_real_syms();
    if (!t_in_hook && quick_prefix_match(path) && ensure_shm_ready()) {
        HookGuard g;
        const int rc = shm_stat_impl(path, buf);
        if (rc != -2) return rc;
    }
    return real_stat(path, buf);
}

int stat64(const char *path, struct stat64 *buf) {
    resolve_real_syms();
    if (!t_in_hook && quick_prefix_match(path) && ensure_shm_ready()) {
        HookGuard g;
        struct stat st{};
        const int rc = shm_stat_impl(path, &st);
        if (rc != -2) {
            if (rc == 0) std::memcpy(buf, &st, sizeof(struct stat));
            return rc;
        }
    }
    return real_stat64(path, buf);
}

int lstat(const char *path, struct stat *buf) {
    resolve_real_syms();
    if (!t_in_hook && quick_prefix_match(path) && ensure_shm_ready()) {
        HookGuard g;
        const int rc = shm_stat_impl(path, buf);
        if (rc != -2) {
            // If symlink, let kernel FUSE handle lstat precisely
            if (rc == 0 && S_ISLNK(buf->st_mode)) {
                return real_lstat(path, buf);
            }
            return rc;
        }
    }
    return real_lstat(path, buf);
}

int lstat64(const char *path, struct stat64 *buf) {
    resolve_real_syms();
    if (!t_in_hook && quick_prefix_match(path) && ensure_shm_ready()) {
        HookGuard g;
        struct stat st{};
        const int rc = shm_stat_impl(path, &st);
        if (rc != -2) {
            if (rc == 0 && S_ISLNK(st.st_mode)) {
                return real_lstat64(path, buf);
            }
            if (rc == 0) std::memcpy(buf, &st, sizeof(struct stat));
            return rc;
        }
    }
    return real_lstat64(path, buf);
}

int fstatat(int dirfd, const char *path, struct stat *buf, int flags) {
    resolve_real_syms();
    if (!t_in_hook && dirfd == AT_FDCWD && quick_prefix_match(path) &&
        (flags == 0 || flags == AT_SYMLINK_NOFOLLOW) && ensure_shm_ready()) {
        HookGuard g;
        const int rc = shm_stat_impl(path, buf);
        if (rc != -2) {
            if (rc == 0 && S_ISLNK(buf->st_mode)) {
                return real_fstatat(dirfd, path, buf, flags);
            }
            return rc;
        }
    }
    return real_fstatat(dirfd, path, buf, flags);
}

int fstatat64(int dirfd, const char *path, struct stat64 *buf, int flags) {
    resolve_real_syms();
    if (!t_in_hook && dirfd == AT_FDCWD && quick_prefix_match(path) &&
        (flags == 0 || flags == AT_SYMLINK_NOFOLLOW) && ensure_shm_ready()) {
        HookGuard g;
        struct stat st{};
        const int rc = shm_stat_impl(path, &st);
        if (rc != -2) {
            if (rc == 0 && S_ISLNK(st.st_mode)) {
                return real_fstatat64(dirfd, path, buf, flags);
            }
            if (rc == 0) std::memcpy(buf, &st, sizeof(struct stat));
            return rc;
        }
    }
    return real_fstatat64(dirfd, path, buf, flags);
}

int access(const char *path, int mode) {
    resolve_real_syms();
    if (!t_in_hook && mode == F_OK && quick_prefix_match(path) && ensure_shm_ready()) {
        HookGuard g;
        struct stat st{};
        const int rc = shm_stat_impl(path, &st);
        if (rc != -2) return rc;
    }
    return real_access(path, mode);
}

int open(const char *path, int flags, ...) {
    resolve_real_syms();
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    if (!t_in_hook && quick_prefix_match(path) && ensure_shm_ready()) {
        HookGuard g;
        const int rc = shm_open_impl(path, flags, mode);
        if (rc != -2) return rc;
    }
    return (flags & (O_CREAT | O_TMPFILE)) ? real_open(path, flags, mode) : real_open(path, flags);
}

int open64(const char *path, int flags, ...) {
    resolve_real_syms();
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    if (!t_in_hook && quick_prefix_match(path) && ensure_shm_ready()) {
        HookGuard g;
        const int rc = shm_open_impl(path, flags, mode);
        if (rc != -2) return rc;
    }
    return (flags & (O_CREAT | O_TMPFILE)) ? real_open64(path, flags, mode) : real_open64(path, flags);
}

int openat(int dirfd, const char *path, int flags, ...) {
    resolve_real_syms();
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    if (!t_in_hook && dirfd == AT_FDCWD && quick_prefix_match(path) && ensure_shm_ready()) {
        HookGuard g;
        const int rc = shm_open_impl(path, flags, mode);
        if (rc != -2) return rc;
    }
    return (flags & (O_CREAT | O_TMPFILE))
        ? real_openat(dirfd, path, flags, mode)
        : real_openat(dirfd, path, flags);
}

int openat64(int dirfd, const char *path, int flags, ...) {
    resolve_real_syms();
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    if (!t_in_hook && dirfd == AT_FDCWD && quick_prefix_match(path) && ensure_shm_ready()) {
        HookGuard g;
        const int rc = shm_open_impl(path, flags, mode);
        if (rc != -2) return rc;
    }
    return (flags & (O_CREAT | O_TMPFILE))
        ? real_openat64(dirfd, path, flags, mode)
        : real_openat64(dirfd, path, flags);
}

ssize_t read(int fd, void *buf, size_t count) {
    resolve_real_syms();
    if (VirtualFd *v = get_vfd(fd)) {
        std::lock_guard<std::mutex> lk(v->mu);
        if (v->real_fallback_fd >= 0) {
            return real_read(v->real_fallback_fd, buf, count);
        }
        if (v->is_write) {
            errno = EBADF;
            return -1;
        }
        if (v->pos >= v->buf.size()) return 0;
        const size_t avail = v->buf.size() - v->pos;
        const size_t n = (count < avail) ? count : avail;
        if (n > 0) {
            std::memcpy(buf, v->buf.data() + v->pos, n);
            v->pos += n;
        }
        return static_cast<ssize_t>(n);
    }
    return real_read(fd, buf, count);
}

ssize_t pread(int fd, void *buf, size_t count, off_t offset) {
    resolve_real_syms();
    if (VirtualFd *v = get_vfd(fd)) {
        std::lock_guard<std::mutex> lk(v->mu);
        if (v->real_fallback_fd >= 0) {
            return real_pread(v->real_fallback_fd, buf, count, offset);
        }
        if (v->is_write || offset < 0) {
            errno = (offset < 0) ? EINVAL : EBADF;
            return -1;
        }
        const size_t off = static_cast<size_t>(offset);
        if (off >= v->buf.size()) return 0;
        const size_t avail = v->buf.size() - off;
        const size_t n = (count < avail) ? count : avail;
        if (n > 0) std::memcpy(buf, v->buf.data() + off, n);
        return static_cast<ssize_t>(n);
    }
    return real_pread(fd, buf, count, offset);
}

ssize_t pread64(int fd, void *buf, size_t count, off64_t offset) {
    return pread(fd, buf, count, static_cast<off_t>(offset));
}

ssize_t write(int fd, const void *buf, size_t count) {
    resolve_real_syms();
    if (VirtualFd *v = get_vfd(fd)) {
        std::lock_guard<std::mutex> lk(v->mu);
        if (v->real_fallback_fd >= 0) {
            return real_write(v->real_fallback_fd, buf, count);
        }
        if (!v->is_write) {
            errno = EBADF;
            return -1;
        }
        if (v->pos + count <= plyfs_shm::kMaxInlineDataBytes) {
            if (v->pos + count > v->buf.size()) {
                v->buf.resize(v->pos + count);
            }
            if (count > 0) {
                std::memcpy(v->buf.data() + v->pos, buf, count);
                v->pos += count;
            }
            return static_cast<ssize_t>(count);
        }
        // Spillover > 64 KiB -> transparently materialize real FUSE fd
        HookGuard g;
        const int rfd = real_open(v->full_path.c_str(), v->open_flags, v->create_mode);
        if (rfd < 0) return -1;
        if (!v->buf.empty()) {
            const ssize_t w0 = real_write(rfd, v->buf.data(), v->buf.size());
            if (w0 < 0) {
                const int e = errno;
                real_close(rfd);
                errno = e;
                return -1;
            }
        }
        v->real_fallback_fd = rfd;
        v->buf.clear();
        return real_write(rfd, buf, count);
    }
    return real_write(fd, buf, count);
}

off_t lseek(int fd, off_t offset, int whence) {
    resolve_real_syms();
    if (VirtualFd *v = get_vfd(fd)) {
        std::lock_guard<std::mutex> lk(v->mu);
        if (v->real_fallback_fd >= 0) {
            return real_lseek(v->real_fallback_fd, offset, whence);
        }
        int64_t base = 0;
        if (whence == SEEK_SET) base = 0;
        else if (whence == SEEK_CUR) base = static_cast<int64_t>(v->pos);
        else if (whence == SEEK_END) base = static_cast<int64_t>(v->buf.size());
        else {
            errno = EINVAL;
            return -1;
        }
        const int64_t next = base + offset;
        if (next < 0) {
            errno = EINVAL;
            return -1;
        }
        v->pos = static_cast<size_t>(next);
        return static_cast<off_t>(next);
    }
    return real_lseek(fd, offset, whence);
}

off64_t lseek64(int fd, off64_t offset, int whence) {
    return static_cast<off64_t>(lseek(fd, static_cast<off_t>(offset), whence));
}

int fstat(int fd, struct stat *buf) {
    resolve_real_syms();
    if (VirtualFd *v = get_vfd(fd)) {
        std::lock_guard<std::mutex> lk(v->mu);
        if (v->real_fallback_fd >= 0) {
            return real_fstat(v->real_fallback_fd, buf);
        }
        if (v->is_write) {
            fill_stat_from_fields(buf, S_IFREG | v->create_mode, 1, ::geteuid(), ::getegid(),
                                  static_cast<int64_t>(v->buf.size()), 0, 0, 1);
        } else {
            *buf = v->st;
        }
        return 0;
    }
    return real_fstat(fd, buf);
}

int fstat64(int fd, struct stat64 *buf) {
    resolve_real_syms();
    if (get_vfd(fd) != nullptr) {
        struct stat st{};
        const int rc = fstat(fd, &st);
        if (rc == 0) std::memcpy(buf, &st, sizeof(struct stat));
        return rc;
    }
    return real_fstat64(fd, buf);
}

int fcntl(int fd, int cmd, ...) {
    resolve_real_syms();
    va_list ap;
    va_start(ap, cmd);
    unsigned long arg = va_arg(ap, unsigned long);
    va_end(ap);

    if (VirtualFd *v = get_vfd(fd)) {
        std::lock_guard<std::mutex> lk(v->mu);
        if (v->real_fallback_fd >= 0) {
            return real_fcntl(v->real_fallback_fd, cmd, arg);
        }
        if (cmd == F_GETFD) return FD_CLOEXEC;
        if (cmd == F_SETFD) return 0;
        if (cmd == F_GETFL) return v->open_flags;
        return 0;
    }
    return real_fcntl(fd, cmd, arg);
}

int close(int fd) {
    resolve_real_syms();
    if (VirtualFd *v = get_vfd(fd)) {
        int rc = 0;
        int saved_errno = 0;
        {
            std::lock_guard<std::mutex> lk(v->mu);
            if (v->real_fallback_fd >= 0) {
                rc = real_close(v->real_fallback_fd);
                saved_errno = errno;
                v->real_fallback_fd = -1;
            } else if (v->is_write) {
                HookGuard g;
                bool sent = false;
                if (ensure_shm_ready()) {
                    auto *slot = l2_claim_slot();
                    if (slot) {
                        slot->op = plyfs_shm::kL2OpWriteFile;
                        slot->arg_mode = v->create_mode;
                        slot->arg_flags = 0;
                        slot->path1_len = static_cast<uint32_t>(v->rel_path.size());
                        slot->path2_len = 0;
                        slot->data_len = static_cast<uint32_t>(v->buf.size());
                        std::memcpy(slot->path1, v->rel_path.data(), v->rel_path.size());
                        if (!v->buf.empty()) {
                            std::memcpy(slot->data, v->buf.data(), v->buf.size());
                        }
                        if (l2_execute(slot)) {
                            sent = true;
                            if (slot->err != 0) {
                                rc = -1;
                                saved_errno = slot->err;
                            }
                        }
                        l2_release_slot(slot);
                    }
                }
                if (!sent) {
                    // Fail-open fallback to real FUSE
                    const int rfd = real_open(v->full_path.c_str(), v->open_flags, v->create_mode);
                    if (rfd < 0) {
                        rc = -1;
                        saved_errno = errno;
                    } else {
                        if (!v->buf.empty()) {
                            (void)real_write(rfd, v->buf.data(), v->buf.size());
                        }
                        rc = real_close(rfd);
                        saved_errno = errno;
                    }
                }
            }
            v->buf.clear();
            v->rel_path.clear();
            v->full_path.clear();
            v->in_use = false;
        }
        if (rc != 0) errno = saved_errno;
        return rc;
    }
    return real_close(fd);
}

int unlink(const char *path) {
    resolve_real_syms();
    if (!t_in_hook && quick_prefix_match(path) && ensure_shm_ready()) {
        HookGuard g;
        char rel[1024];
        size_t rel_len = 0;
        if (match_mount_path(path, rel, &rel_len)) {
            auto *slot = l2_claim_slot();
            if (slot) {
                slot->op = plyfs_shm::kL2OpUnlink;
                slot->path1_len = static_cast<uint32_t>(rel_len);
                slot->path2_len = 0;
                slot->data_len = 0;
                std::memcpy(slot->path1, rel, rel_len);
                if (l2_execute(slot)) {
                    const int err = slot->err;
                    l2_release_slot(slot);
                    if (err != 0) {
                        errno = err;
                        return -1;
                    }
                    return 0;
                }
                l2_release_slot(slot);
            }
        }
    }
    return real_unlink(path);
}

int unlinkat(int dirfd, const char *path, int flags) {
    resolve_real_syms();
    if (!t_in_hook && dirfd == AT_FDCWD && flags == 0 && quick_prefix_match(path) && ensure_shm_ready()) {
        return unlink(path);
    }
    return real_unlinkat(dirfd, path, flags);
}

int rename(const char *oldpath, const char *newpath) {
    resolve_real_syms();
    if (!t_in_hook && quick_prefix_match(oldpath) && quick_prefix_match(newpath) && ensure_shm_ready()) {
        HookGuard g;
        char rel1[1024], rel2[1024];
        size_t len1 = 0, len2 = 0;
        if (match_mount_path(oldpath, rel1, &len1) && match_mount_path(newpath, rel2, &len2)) {
            auto *slot = l2_claim_slot();
            if (slot) {
                slot->op = plyfs_shm::kL2OpRename;
                slot->arg_flags = 0;
                slot->path1_len = static_cast<uint32_t>(len1);
                slot->path2_len = static_cast<uint32_t>(len2);
                slot->data_len = 0;
                std::memcpy(slot->path1, rel1, len1);
                std::memcpy(slot->path2, rel2, len2);
                if (l2_execute(slot)) {
                    const int err = slot->err;
                    l2_release_slot(slot);
                    if (err != 0) {
                        errno = err;
                        return -1;
                    }
                    return 0;
                }
                l2_release_slot(slot);
            }
        }
    }
    return real_rename(oldpath, newpath);
}

int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    resolve_real_syms();
    if (!t_in_hook && olddirfd == AT_FDCWD && newdirfd == AT_FDCWD &&
        quick_prefix_match(oldpath) && quick_prefix_match(newpath) && ensure_shm_ready()) {
        return rename(oldpath, newpath);
    }
    return real_renameat(olddirfd, oldpath, newdirfd, newpath);
}

int mkdir(const char *path, mode_t mode) {
    resolve_real_syms();
    if (!t_in_hook && quick_prefix_match(path) && ensure_shm_ready()) {
        HookGuard g;
        char rel[1024];
        size_t rel_len = 0;
        if (match_mount_path(path, rel, &rel_len)) {
            auto *slot = l2_claim_slot();
            if (slot) {
                slot->op = plyfs_shm::kL2OpMkdir;
                slot->arg_mode = mode & 07777u;
                slot->path1_len = static_cast<uint32_t>(rel_len);
                slot->path2_len = 0;
                slot->data_len = 0;
                std::memcpy(slot->path1, rel, rel_len);
                if (l2_execute(slot)) {
                    const int err = slot->err;
                    l2_release_slot(slot);
                    if (err != 0) {
                        errno = err;
                        return -1;
                    }
                    return 0;
                }
                l2_release_slot(slot);
            }
        }
    }
    return real_mkdir(path, mode);
}

int rmdir(const char *path) {
    resolve_real_syms();
    if (!t_in_hook && quick_prefix_match(path) && ensure_shm_ready()) {
        HookGuard g;
        char rel[1024];
        size_t rel_len = 0;
        if (match_mount_path(path, rel, &rel_len)) {
            auto *slot = l2_claim_slot();
            if (slot) {
                slot->op = plyfs_shm::kL2OpRmdir;
                slot->path1_len = static_cast<uint32_t>(rel_len);
                slot->path2_len = 0;
                slot->data_len = 0;
                std::memcpy(slot->path1, rel, rel_len);
                if (l2_execute(slot)) {
                    const int err = slot->err;
                    l2_release_slot(slot);
                    if (err != 0) {
                        errno = err;
                        return -1;
                    }
                    return 0;
                }
                l2_release_slot(slot);
            }
        }
    }
    return real_rmdir(path);
}

} // extern "C"
