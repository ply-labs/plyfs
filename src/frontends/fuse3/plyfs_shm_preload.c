/**
 * @file plyfs_shm_preload.c
 *
 * Tier 3 SHM-L1/L2 LD_PRELOAD Client Library (Pure C11, ZERO libstdc++ dependency).
 *
 * Environment variables:
 *   PLYFS_SHM_MOUNT : Mountpoint prefix to accelerate (e.g. /mnt/workspace)
 *   PLYFS_SHM_PATH  : Path to daemon's plyfs.shm file (0600, same-UID)
 *
 * Features:
 *   - Zero libstdc++ linkage -> near-zero execve startup overhead for short-lived CLI tools (git, gcc).
 *   - Strict privilege separation: [0, l2_offset) mapped PROT_READ; [l2_offset, total) PROT_READ|PROT_WRITE.
 *   - Absolute AND relative path acceleration (tracks chdir/fchdir with cached cwd).
 *   - SHM-L1 zero-syscall stat/access/open+read+fstat+close for hot small files <= 64 KiB.
 *   - SHM-L2 single-RPC write/unlink/rename/mkdir/rmdir with transparent >64 KiB FUSE spillover.
 *   - samestat-safe: directories & symlinks pass through to kernel FUSE.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "shm_ring_protocol.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef PLYFS_HAVE_LFS64
#if defined(__GLIBC__)
#define PLYFS_HAVE_LFS64 1
#else
#define PLYFS_HAVE_LFS64 0
#endif
#endif

/* ---- Real libc function pointers ---- */
typedef int     (*fn_open_t)(const char *, int, ...);
typedef int     (*fn_openat_t)(int, const char *, int, ...);
typedef ssize_t (*fn_read_t)(int, void *, size_t);
typedef ssize_t (*fn_pread_t)(int, void *, size_t, off_t);
typedef ssize_t (*fn_write_t)(int, const void *, size_t);
typedef off_t   (*fn_lseek_t)(int, off_t, int);
typedef int     (*fn_close_t)(int);
typedef int     (*fn_fstat_t)(int, struct stat *);
typedef int     (*fn_stat_t)(const char *, struct stat *);
typedef int     (*fn_lstat_t)(const char *, struct stat *);
typedef int     (*fn_fstatat_t)(int, const char *, struct stat *, int);
#if PLYFS_HAVE_LFS64
typedef ssize_t (*fn_pread64_t)(int, void *, size_t, off64_t);
typedef off64_t (*fn_lseek64_t)(int, off64_t, int);
typedef int     (*fn_fstat64_t)(int, struct stat64 *);
typedef int     (*fn_stat64_t)(const char *, struct stat64 *);
typedef int     (*fn_lstat64_t)(const char *, struct stat64 *);
typedef int     (*fn_fstatat64_t)(int, const char *, struct stat64 *, int);
typedef int     (*fn_xstat_t)(int, const char *, struct stat *);
typedef int     (*fn_xstat64_t)(int, const char *, struct stat64 *);
typedef int     (*fn_fxstat_t)(int, int, struct stat *);
typedef int     (*fn_fxstat64_t)(int, int, struct stat64 *);
typedef int     (*fn_fxstatat_t)(int, int, const char *, struct stat *, int);
typedef int     (*fn_fxstatat64_t)(int, int, const char *, struct stat64 *, int);
#endif
typedef int     (*fn_access_t)(const char *, int);
typedef int     (*fn_unlink_t)(const char *);
typedef int     (*fn_unlinkat_t)(int, const char *, int);
typedef int     (*fn_rename_t)(const char *, const char *);
typedef int     (*fn_renameat_t)(int, const char *, int, const char *);
typedef int     (*fn_mkdir_t)(const char *, mode_t);
typedef int     (*fn_rmdir_t)(const char *);
typedef int     (*fn_fcntl_t)(int, int, ...);
typedef int     (*fn_chdir_t)(const char *);
typedef int     (*fn_fchdir_t)(int);
typedef void   *(*fn_mmap_t)(void *, size_t, int, int, int, off_t);
#if PLYFS_HAVE_LFS64
typedef void   *(*fn_mmap64_t)(void *, size_t, int, int, int, off64_t);
#endif

static fn_open_t      real_open      = NULL;
static fn_openat_t    real_openat    = NULL;
static fn_read_t      real_read      = NULL;
static fn_pread_t     real_pread     = NULL;
static fn_write_t     real_write     = NULL;
static fn_lseek_t     real_lseek     = NULL;
static fn_close_t     real_close     = NULL;
static fn_fstat_t     real_fstat     = NULL;
static fn_stat_t      real_stat      = NULL;
static fn_lstat_t     real_lstat     = NULL;
static fn_fstatat_t   real_fstatat   = NULL;
static fn_access_t    real_access    = NULL;
static fn_unlink_t    real_unlink    = NULL;
static fn_unlinkat_t  real_unlinkat  = NULL;
static fn_rename_t    real_rename    = NULL;
static fn_renameat_t  real_renameat  = NULL;
static fn_mkdir_t     real_mkdir     = NULL;
static fn_rmdir_t     real_rmdir     = NULL;
static fn_fcntl_t     real_fcntl     = NULL;
static fn_chdir_t     real_chdir     = NULL;
static fn_fchdir_t    real_fchdir    = NULL;
static fn_mmap_t      real_mmap      = NULL;
#if PLYFS_HAVE_LFS64
static fn_open_t      real_open64    = NULL;
static fn_openat_t    real_openat64  = NULL;
static fn_pread64_t   real_pread64   = NULL;
static fn_lseek64_t   real_lseek64   = NULL;
static fn_fstat64_t   real_fstat64   = NULL;
static fn_stat64_t    real_stat64    = NULL;
static fn_lstat64_t   real_lstat64   = NULL;
static fn_fstatat64_t real_fstatat64 = NULL;
static fn_mmap64_t    real_mmap64    = NULL;
static fn_xstat_t     real___xstat     = NULL;
static fn_xstat_t     real___lxstat    = NULL;
static fn_fxstat_t    real___fxstat    = NULL;
static fn_fxstatat_t  real___fxstatat  = NULL;
static fn_xstat64_t   real___xstat64   = NULL;
static fn_xstat64_t   real___lxstat64  = NULL;
static fn_fxstat64_t  real___fxstat64  = NULL;
static fn_fxstatat64_t real___fxstatat64 = NULL;
#endif

static _Atomic int g_syms_ready = 0;
static __thread int t_in_hook = 0;

static inline void cpu_pause(void) {
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__)
    __asm__ __volatile__("yield" ::: "memory");
#endif
}

static inline void futex_wait_u32(_Atomic uint32_t *addr, uint32_t expected) {
    syscall(SYS_futex, (uint32_t *)addr, FUTEX_WAIT, expected, NULL, NULL, 0);
}

static inline void futex_wake_u32(_Atomic uint32_t *addr, int count) {
    syscall(SYS_futex, (uint32_t *)addr, FUTEX_WAKE, count, NULL, NULL, 0);
}

static void resolve_real_syms(void) {
    if (atomic_load_explicit(&g_syms_ready, memory_order_acquire) == 2) return;
    int exp = 0;
    if (atomic_compare_exchange_strong_explicit(&g_syms_ready, &exp, 1,
                                                memory_order_acq_rel, memory_order_acquire)) {
        real_open      = (fn_open_t)dlsym(RTLD_NEXT, "open");
        real_openat    = (fn_openat_t)dlsym(RTLD_NEXT, "openat");
        real_read      = (fn_read_t)dlsym(RTLD_NEXT, "read");
        real_pread     = (fn_pread_t)dlsym(RTLD_NEXT, "pread");
        real_write     = (fn_write_t)dlsym(RTLD_NEXT, "write");
        real_lseek     = (fn_lseek_t)dlsym(RTLD_NEXT, "lseek");
        real_close     = (fn_close_t)dlsym(RTLD_NEXT, "close");
        real_fstat     = (fn_fstat_t)dlsym(RTLD_NEXT, "fstat");
        real_stat      = (fn_stat_t)dlsym(RTLD_NEXT, "stat");
        real_lstat     = (fn_lstat_t)dlsym(RTLD_NEXT, "lstat");
        real_fstatat   = (fn_fstatat_t)dlsym(RTLD_NEXT, "fstatat");
        real_access    = (fn_access_t)dlsym(RTLD_NEXT, "access");
        real_unlink    = (fn_unlink_t)dlsym(RTLD_NEXT, "unlink");
        real_unlinkat  = (fn_unlinkat_t)dlsym(RTLD_NEXT, "unlinkat");
        real_rename    = (fn_rename_t)dlsym(RTLD_NEXT, "rename");
        real_renameat  = (fn_renameat_t)dlsym(RTLD_NEXT, "renameat");
        real_mkdir     = (fn_mkdir_t)dlsym(RTLD_NEXT, "mkdir");
        real_rmdir     = (fn_rmdir_t)dlsym(RTLD_NEXT, "rmdir");
        real_fcntl     = (fn_fcntl_t)dlsym(RTLD_NEXT, "fcntl");
        real_chdir     = (fn_chdir_t)dlsym(RTLD_NEXT, "chdir");
        real_fchdir    = (fn_fchdir_t)dlsym(RTLD_NEXT, "fchdir");
        real_mmap      = (fn_mmap_t)dlsym(RTLD_NEXT, "mmap");
#if PLYFS_HAVE_LFS64
        real_open64    = (fn_open_t)dlsym(RTLD_NEXT, "open64");
        real_openat64  = (fn_openat_t)dlsym(RTLD_NEXT, "openat64");
        real_pread64   = (fn_pread64_t)dlsym(RTLD_NEXT, "pread64");
        real_lseek64   = (fn_lseek64_t)dlsym(RTLD_NEXT, "lseek64");
        real_fstat64   = (fn_fstat64_t)dlsym(RTLD_NEXT, "fstat64");
        real_stat64    = (fn_stat64_t)dlsym(RTLD_NEXT, "stat64");
        real_lstat64   = (fn_lstat64_t)dlsym(RTLD_NEXT, "lstat64");
        real_fstatat64 = (fn_fstatat64_t)dlsym(RTLD_NEXT, "fstatat64");
        real_mmap64      = (fn_mmap64_t)dlsym(RTLD_NEXT, "mmap64");
        real___xstat     = (fn_xstat_t)dlsym(RTLD_NEXT, "__xstat");
        real___lxstat    = (fn_xstat_t)dlsym(RTLD_NEXT, "__lxstat");
        real___fxstat    = (fn_fxstat_t)dlsym(RTLD_NEXT, "__fxstat");
        real___fxstatat  = (fn_fxstatat_t)dlsym(RTLD_NEXT, "__fxstatat");
        real___xstat64   = (fn_xstat64_t)dlsym(RTLD_NEXT, "__xstat64");
        real___lxstat64  = (fn_xstat64_t)dlsym(RTLD_NEXT, "__lxstat64");
        real___fxstat64  = (fn_fxstat64_t)dlsym(RTLD_NEXT, "__fxstat64");
        real___fxstatat64 = (fn_fxstatat64_t)dlsym(RTLD_NEXT, "__fxstatat64");
#endif
        atomic_store_explicit(&g_syms_ready, 2, memory_order_release);
    } else {
        while (atomic_load_explicit(&g_syms_ready, memory_order_acquire) != 2) {
            cpu_pause();
        }
    }
}

/* ---- Mount Prefix & CWD Cache ---- */
static _Atomic int g_cfg_state = 0; /* 0=uninit, 1=initing, 2=enabled, -1=disabled */
static char g_mount_prefix[1024];
static size_t g_mount_prefix_len = 0;
static char g_shm_path[1024];

static pthread_mutex_t g_cwd_mu = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int g_cwd_valid = 0;
static bool g_cwd_in_mount = false;
static char g_cwd_rel[1024];
static size_t g_cwd_rel_len = 0;

extern char *program_invocation_short_name;

static bool csv_contains_name(const char *csv, const char *name) {
    if (!csv || !csv[0] || !name || !name[0]) return false;
    size_t nlen = strlen(name);
    const char *p = csv;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') ++p;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != ',') ++p;
        const char *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) --end;
        if ((size_t)(end - start) == nlen && memcmp(start, name, nlen) == 0) {
            return true;
        }
    }
    return false;
}

static bool process_is_shm_allowed(void) {
    const char *proc = program_invocation_short_name;
    if (!proc || !proc[0]) return true;
    const char *slash = strrchr(proc, '/');
    if (slash) proc = slash + 1;
    const char *allow = getenv("PLYFS_SHM_ALLOW");
    if (allow && allow[0]) {
        return csv_contains_name(allow, proc);
    }
    const char *deny = getenv("PLYFS_SHM_DENY");
    if (deny && deny[0]) {
        return !csv_contains_name(deny, proc);
    }
    return true;
}

static bool ensure_cfg_loaded(void) {
    int st = atomic_load_explicit(&g_cfg_state, memory_order_acquire);
    if (st == 2) return true;
    if (st == -1) return false;
    int exp = 0;
    if (atomic_compare_exchange_strong_explicit(&g_cfg_state, &exp, 1,
                                                memory_order_acq_rel, memory_order_acquire)) {
        if (!process_is_shm_allowed()) {
            atomic_store_explicit(&g_cfg_state, -1, memory_order_release);
            return false;
        }
        const char *mnt = getenv("PLYFS_SHM_MOUNT");
        const char *sp = getenv("PLYFS_SHM_PATH");
        if (mnt && mnt[0] == '/' && sp && sp[0]) {
            size_t ml = strlen(mnt);
            while (ml > 1 && mnt[ml - 1] == '/') --ml;
            size_t sl = strlen(sp);
            if (ml < sizeof(g_mount_prefix) && sl < sizeof(g_shm_path)) {
                memcpy(g_mount_prefix, mnt, ml);
                g_mount_prefix[ml] = '\0';
                g_mount_prefix_len = ml;
                memcpy(g_shm_path, sp, sl + 1);
                atomic_store_explicit(&g_cfg_state, 2, memory_order_release);
                return true;
            }
        }
        atomic_store_explicit(&g_cfg_state, -1, memory_order_release);
        return false;
    }
    while ((st = atomic_load_explicit(&g_cfg_state, memory_order_acquire)) == 1) {
        cpu_pause();
    }
    return st == 2;
}

static bool has_dotdot_or_dblslash(const char *s, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (s[i] == '/' && i + 1 < len && s[i + 1] == '/') return true;
        if (s[i] == '.' && (i == 0 || s[i - 1] == '/')) {
            if (i + 1 == len || s[i + 1] == '/') return true; /* "." segment */
            if (s[i + 1] == '.' && (i + 2 == len || s[i + 2] == '/')) return true; /* ".." segment */
        }
    }
    return false;
}

static bool resolve_mount_rel(const char *path,
                              char *rel_out,
                              size_t *rel_len_out,
                              char *full_out,
                              size_t full_cap) {
    if (!path || !path[0] || !ensure_cfg_loaded()) return false;

    if (path[0] == '/') {
        if (strncmp(path, g_mount_prefix, g_mount_prefix_len) != 0) return false;
        const char nxt = path[g_mount_prefix_len];
        if (nxt != '/' && nxt != '\0') return false;
        const char *sub = (nxt == '\0') ? "/" : (path + g_mount_prefix_len);
        size_t slen = strlen(sub);
        while (slen > 1 && sub[slen - 1] == '/') --slen;
        if (slen == 0 || slen > PLYFS_SHM_MAX_PATH_BYTES) return false;
        if (has_dotdot_or_dblslash(sub, slen)) return false;
        memcpy(rel_out, sub, slen);
        rel_out[slen] = '\0';
        *rel_len_out = slen;
        if (full_out) {
            size_t fl = strlen(path);
            if (fl >= full_cap) return false;
            memcpy(full_out, path, fl + 1);
        }
        return true;
    }

    /* Relative path: check cached cwd */
    if (atomic_load_explicit(&g_cwd_valid, memory_order_acquire) == 0) {
        pthread_mutex_lock(&g_cwd_mu);
        if (atomic_load_explicit(&g_cwd_valid, memory_order_relaxed) == 0) {
            char cwd[1024];
            if (getcwd(cwd, sizeof(cwd)) != NULL &&
                strncmp(cwd, g_mount_prefix, g_mount_prefix_len) == 0 &&
                (cwd[g_mount_prefix_len] == '/' || cwd[g_mount_prefix_len] == '\0')) {
                const char *sub = (cwd[g_mount_prefix_len] == '\0') ? "/" : (cwd + g_mount_prefix_len);
                size_t cl = strlen(sub);
                while (cl > 1 && sub[cl - 1] == '/') --cl;
                memcpy(g_cwd_rel, sub, cl);
                g_cwd_rel[cl] = '\0';
                g_cwd_rel_len = cl;
                g_cwd_in_mount = true;
            } else {
                g_cwd_in_mount = false;
                g_cwd_rel_len = 0;
            }
            atomic_store_explicit(&g_cwd_valid, 1, memory_order_release);
        }
        pthread_mutex_unlock(&g_cwd_mu);
    }

    if (!g_cwd_in_mount) return false;

    /* Strip leading "./" if any */
    while (path[0] == '.' && path[1] == '/') path += 2;
    size_t plen = strlen(path);
    while (plen > 0 && path[plen - 1] == '/') --plen;
    if (plen == 0 || has_dotdot_or_dblslash(path, plen)) return false;

    size_t out_len = 0;
    if (g_cwd_rel_len == 1 && g_cwd_rel[0] == '/') {
        if (1 + plen > PLYFS_SHM_MAX_PATH_BYTES) return false;
        rel_out[0] = '/';
        memcpy(rel_out + 1, path, plen);
        out_len = 1 + plen;
    } else {
        if (g_cwd_rel_len + 1 + plen > PLYFS_SHM_MAX_PATH_BYTES) return false;
        memcpy(rel_out, g_cwd_rel, g_cwd_rel_len);
        rel_out[g_cwd_rel_len] = '/';
        memcpy(rel_out + g_cwd_rel_len + 1, path, plen);
        out_len = g_cwd_rel_len + 1 + plen;
    }
    rel_out[out_len] = '\0';
    *rel_len_out = out_len;

    if (full_out) {
        if (g_mount_prefix_len + out_len >= full_cap) return false;
        memcpy(full_out, g_mount_prefix, g_mount_prefix_len);
        memcpy(full_out + g_mount_prefix_len, rel_out, out_len + 1);
    }
    return true;
}

/* ---- Virtual FD Table ---- */
#define PLYFS_VFD_BASE 500000
#define PLYFS_MAX_VFDS 512

typedef struct VirtualFd {
    pthread_mutex_t mu;
    bool in_use;
    bool is_write;
    int real_fallback_fd;
    int sealed_memfd;
    mode_t create_mode;
    int open_flags;
    size_t pos;
    size_t len;
    size_t cap;
    uint8_t *buf;
    struct stat st;
    char rel_path[1024];
    size_t rel_len;
    char full_path[1536];
} VirtualFd;

static _Atomic int g_shm_state = 0; /* 0=uninit, 1=initing, 2=ready, -1=disabled */
static dev_t g_real_st_dev = 0x504C59u;
static int g_shm_fd = -1;
static void *g_ro_base = NULL;
static void *g_rw_base = NULL;
static const PlyfsShmHeader *g_hdr = NULL;
static const PlyfsL1Slot *g_l1_slots = NULL;
static const uint8_t *g_l1_arena = NULL;
static PlyfsL2RingControl *g_l2_ctl = NULL;
static PlyfsL2Slot *g_l2_slots = NULL;

static pthread_mutex_t g_vfd_alloc_mu = PTHREAD_MUTEX_INITIALIZER;
static VirtualFd g_vfds[PLYFS_MAX_VFDS];

static void atfork_prepare(void) {
    pthread_mutex_lock(&g_cwd_mu);
    pthread_mutex_lock(&g_vfd_alloc_mu);
    for (int i = 0; i < PLYFS_MAX_VFDS; ++i) {
        pthread_mutex_lock(&g_vfds[i].mu);
    }
}

static void atfork_parent(void) {
    for (int i = PLYFS_MAX_VFDS - 1; i >= 0; --i) {
        pthread_mutex_unlock(&g_vfds[i].mu);
    }
    pthread_mutex_unlock(&g_vfd_alloc_mu);
    pthread_mutex_unlock(&g_cwd_mu);
}

static void atfork_child_reset(void) {
    /* RFC §3 Red-Line 1: preserve inherited read-only virtual FDs across fork()
     * so child processes never encounter EBADF on inherited descriptors.
     * Re-initialize mutexes cleanly in the single-threaded post-fork child. */
    pthread_mutex_init(&g_cwd_mu, NULL);
    pthread_mutex_init(&g_vfd_alloc_mu, NULL);
    for (int i = 0; i < PLYFS_MAX_VFDS; ++i) {
        pthread_mutex_init(&g_vfds[i].mu, NULL);
        if (g_vfds[i].in_use && g_vfds[i].is_write && g_vfds[i].real_fallback_fd < 0) {
            /* Buffered write-only virtual FDs cannot safely double-commit from both
             * parent and child; detach buffered write state in child unless backed by a real fd. */
            g_vfds[i].in_use = false;
            g_vfds[i].buf = NULL;
            g_vfds[i].len = 0;
            g_vfds[i].cap = 0;
            g_vfds[i].sealed_memfd = -1;
        }
    }
}

static bool ensure_shm_ready(void) {
    int st = atomic_load_explicit(&g_shm_state, memory_order_acquire);
    if (st == 2) {
        return g_hdr && atomic_load_explicit(&g_hdr->ready, memory_order_acquire) == 1;
    }
    if (st == -1) return false;
    if (!ensure_cfg_loaded()) {
        atomic_store_explicit(&g_shm_state, -1, memory_order_release);
        return false;
    }

    int exp = 0;
    if (!atomic_compare_exchange_strong_explicit(&g_shm_state, &exp, 1,
                                                 memory_order_acq_rel, memory_order_acquire)) {
        while (atomic_load_explicit(&g_shm_state, memory_order_acquire) == 1) {
            cpu_pause();
        }
        return atomic_load_explicit(&g_shm_state, memory_order_acquire) == 2 &&
               g_hdr && atomic_load_explicit(&g_hdr->ready, memory_order_acquire) == 1;
    }

    ++t_in_hook;
    resolve_real_syms();

    for (int i = 0; i < PLYFS_MAX_VFDS; ++i) {
        pthread_mutex_init(&g_vfds[i].mu, NULL);
        g_vfds[i].in_use = false;
        g_vfds[i].real_fallback_fd = -1;
        g_vfds[i].sealed_memfd = -1;
    }

    struct stat mnt_st;
    if (real_stat && real_stat(g_mount_prefix, &mnt_st) == 0) {
        g_real_st_dev = mnt_st.st_dev;
    }

    int fd = real_open ? real_open(g_shm_path, O_RDWR | O_CLOEXEC) : -1;
    if (fd < 0) {
        --t_in_hook;
        atomic_store_explicit(&g_shm_state, -1, memory_order_release);
        return false;
    }
    struct stat sst;
    if ((real_fstat ? real_fstat(fd, &sst) : -1) != 0 ||
        (uint64_t)sst.st_size < sizeof(PlyfsShmHeader)) {
        if (real_close) real_close(fd);
        --t_in_hook;
        atomic_store_explicit(&g_shm_state, -1, memory_order_release);
        return false;
    }

    void *hdr_map = real_mmap(NULL, sizeof(PlyfsShmHeader), PROT_READ, MAP_SHARED, fd, 0);
    if (hdr_map == MAP_FAILED) {
        if (real_close) real_close(fd);
        --t_in_hook;
        atomic_store_explicit(&g_shm_state, -1, memory_order_release);
        return false;
    }
    const PlyfsShmHeader *tmp = (const PlyfsShmHeader *)hdr_map;
    uint64_t magic = tmp->magic;
    uint32_t ver = tmp->version;
    uint64_t l2_off = tmp->l2_offset;
    uint64_t total_sz = tmp->total_size;
    munmap(hdr_map, sizeof(PlyfsShmHeader));

    if (magic != PLYFS_SHM_MAGIC || ver != PLYFS_SHM_VERSION ||
        l2_off == 0 || total_sz <= l2_off || (uint64_t)sst.st_size < total_sz) {
        if (real_close) real_close(fd);
        --t_in_hook;
        atomic_store_explicit(&g_shm_state, -1, memory_order_release);
        return false;
    }

    void *ro = real_mmap(NULL, (size_t)l2_off, PROT_READ, MAP_SHARED, fd, 0);
    void *rw = real_mmap(NULL, (size_t)(total_sz - l2_off), PROT_READ | PROT_WRITE,
                    MAP_SHARED, fd, (off_t)l2_off);
    if (ro == MAP_FAILED || rw == MAP_FAILED) {
        if (ro != MAP_FAILED) munmap(ro, (size_t)l2_off);
        if (rw != MAP_FAILED) munmap(rw, (size_t)(total_sz - l2_off));
        if (real_close) real_close(fd);
        --t_in_hook;
        atomic_store_explicit(&g_shm_state, -1, memory_order_release);
        return false;
    }

    g_shm_fd = fd;
    g_ro_base = ro;
    g_rw_base = rw;
    const uint8_t *ro_u8 = (const uint8_t *)ro;
    uint8_t *rw_u8 = (uint8_t *)rw;
    g_hdr = (const PlyfsShmHeader *)ro_u8;
    g_l1_slots = (const PlyfsL1Slot *)(ro_u8 + g_hdr->l1_slots_offset);
    g_l1_arena = ro_u8 + g_hdr->l1_arena_offset;
    g_l2_ctl = (PlyfsL2RingControl *)rw_u8;
    g_l2_slots = (PlyfsL2Slot *)(rw_u8 + (g_hdr->l2_slots_offset - l2_off));

    pthread_atfork(atfork_prepare, atfork_parent, atfork_child_reset);
    --t_in_hook;
    atomic_store_explicit(&g_shm_state, 2, memory_order_release);
    return atomic_load_explicit(&g_hdr->ready, memory_order_acquire) == 1;
}

static void fill_stat_fields(struct stat *st,
                             uint32_t mode,
                             uint32_t nlink,
                             uint32_t uid,
                             uint32_t gid,
                             int64_t size,
                             int64_t mtime_sec,
                             int64_t mtime_nsec,
                             uint64_t ino_hash) {
    memset(st, 0, sizeof(*st));
    st->st_dev = g_real_st_dev;
    st->st_ino = (ino_t)(ino_hash ? ino_hash : 1u);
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

static bool vfd_reserve(VirtualFd *v, size_t need) {
    if (need <= v->cap) return true;
    size_t ncap = v->cap ? v->cap * 2 : 4096;
    while (ncap < need) ncap *= 2;
    uint8_t *nb = (uint8_t *)realloc(v->buf, ncap);
    if (!nb) return false;
    v->buf = nb;
    v->cap = ncap;
    return true;
}

/* Returns: 1=hit, -1=negative ENOENT, 0=miss */
static int l1_lookup(const char *rel,
                     size_t rel_len,
                     struct stat *st_out,
                     VirtualFd *vfd_data_dst) {
    uint64_t h = plyfs_shm_fnv1a64(rel, rel_len);
    uint32_t idx = (uint32_t)h & PLYFS_SHM_L1_SLOT_MASK;
    uint64_t ep0 = atomic_load_explicit(&g_hdr->epoch, memory_order_acquire);

    for (uint32_t probe = 0; probe < 8; ++probe) {
        const PlyfsL1Slot *s = &g_l1_slots[(idx + probe) & PLYFS_SHM_L1_SLOT_MASK];
        for (int retry = 0; retry < 3; ++retry) {
            uint32_t seq1 = atomic_load_explicit(&s->seq, memory_order_acquire);
            if (seq1 & 1u) {
                cpu_pause();
                continue;
            }
            uint32_t flags = s->flags;
            if (flags == 0) return 0;
            uint64_t sh = s->hash;
            uint16_t plen = s->path_len;
            uint32_t poff = s->path_off;
            if (sh != h || plen != rel_len || poff + plen > PLYFS_SHM_L1_ARENA_SIZE) break;
            if (memcmp(g_l1_arena + poff, rel, rel_len) != 0) break;

            if (flags & PLYFS_SHM_L1_FLAG_NEGATIVE) {
                uint32_t seq2 = atomic_load_explicit(&s->seq, memory_order_acquire);
                uint64_t ep1 = atomic_load_explicit(&g_hdr->epoch, memory_order_acquire);
                if (seq1 == seq2 && ep0 == ep1) return -1;
                continue;
            }
            if (flags & PLYFS_SHM_L1_FLAG_PRESENT) {
                if (vfd_data_dst) {
                    if (!(flags & PLYFS_SHM_L1_FLAG_HAS_DATA)) return 0;
                    uint32_t doff = s->data_off;
                    uint32_t dlen = s->data_len;
                    if (doff + dlen > PLYFS_SHM_L1_ARENA_SIZE) return 0;
                    if (dlen > 0) {
                        if (!vfd_reserve(vfd_data_dst, dlen)) return 0;
                        memcpy(vfd_data_dst->buf, g_l1_arena + doff, dlen);
                    }
                    vfd_data_dst->len = dlen;
                }
                struct stat tmp;
                fill_stat_fields(&tmp, s->mode, s->nlink, s->uid, s->gid,
                                 s->size, s->mtime_sec, s->mtime_nsec, h);
                uint32_t seq2 = atomic_load_explicit(&s->seq, memory_order_acquire);
                uint64_t ep1 = atomic_load_explicit(&g_hdr->epoch, memory_order_acquire);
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

static PlyfsL2Slot *l2_claim_slot(void) {
    uint32_t start = atomic_fetch_add_explicit(&g_l2_ctl->alloc_cursor, 1, memory_order_relaxed);
    for (uint32_t a = 0; a < PLYFS_SHM_L2_SLOT_COUNT * 2; ++a) {
        PlyfsL2Slot *slot = &g_l2_slots[(start + a) & PLYFS_SHM_L2_SLOT_MASK];
        uint32_t exp = PLYFS_SHM_L2_STATE_FREE;
        if (atomic_compare_exchange_strong_explicit(&slot->state, &exp, PLYFS_SHM_L2_STATE_CLAIMED,
                                                    memory_order_acq_rel, memory_order_acquire)) {
            return slot;
        }
    }
    return NULL;
}

static bool l2_execute(PlyfsL2Slot *slot) {
    atomic_store_explicit(&slot->state, PLYFS_SHM_L2_STATE_SUBMITTED, memory_order_release);
    atomic_fetch_add_explicit(&g_l2_ctl->doorbell, 1, memory_order_release);
    if (atomic_load_explicit(&g_l2_ctl->server_sleeping, memory_order_acquire) != 0) {
        futex_wake_u32(&g_l2_ctl->doorbell, 1);
    }
    for (uint32_t spin = 0; spin < 2000u; ++spin) {
        if (atomic_load_explicit(&slot->state, memory_order_acquire) == PLYFS_SHM_L2_STATE_DONE) {
            return true;
        }
        cpu_pause();
    }
    while (atomic_load_explicit(&slot->state, memory_order_acquire) != PLYFS_SHM_L2_STATE_DONE) {
        if (atomic_load_explicit(&g_hdr->ready, memory_order_acquire) == 0) return false;
        futex_wait_u32(&slot->state, PLYFS_SHM_L2_STATE_SUBMITTED);
    }
    return true;
}

static inline void l2_release_slot(PlyfsL2Slot *slot) {
    atomic_store_explicit(&slot->state, PLYFS_SHM_L2_STATE_FREE, memory_order_release);
}

static int alloc_vfd(VirtualFd **out) {
    pthread_mutex_lock(&g_vfd_alloc_mu);
    for (int i = 0; i < PLYFS_MAX_VFDS; ++i) {
        if (!g_vfds[i].in_use) {
            g_vfds[i].in_use = true;
            g_vfds[i].is_write = false;
            g_vfds[i].real_fallback_fd = -1;
            g_vfds[i].sealed_memfd = -1;
            g_vfds[i].pos = 0;
            g_vfds[i].len = 0;
            *out = &g_vfds[i];
            pthread_mutex_unlock(&g_vfd_alloc_mu);
            return PLYFS_VFD_BASE + i;
        }
    }
    pthread_mutex_unlock(&g_vfd_alloc_mu);
    return -1;
}

static inline VirtualFd *get_vfd(int fd) {
    if (fd < PLYFS_VFD_BASE || fd >= PLYFS_VFD_BASE + PLYFS_MAX_VFDS) return NULL;
    VirtualFd *v = &g_vfds[fd - PLYFS_VFD_BASE];
    return v->in_use ? v : NULL;
}

static int shm_stat_impl(const char *path, struct stat *st_out) {
    char rel[1024];
    size_t rel_len = 0;
    if (!resolve_mount_rel(path, rel, &rel_len, NULL, 0)) return -2;
    if (!ensure_shm_ready()) return -2;

    int l1 = l1_lookup(rel, rel_len, st_out, NULL);
    if (l1 == 1) {
        if (S_ISDIR(st_out->st_mode) || S_ISLNK(st_out->st_mode)) return -2;
        return 0;
    }
    if (l1 == -1) {
        errno = ENOENT;
        return -1;
    }

    PlyfsL2Slot *slot = l2_claim_slot();
    if (!slot) return -2;
    slot->op = PLYFS_SHM_L2_OP_STAT;
    slot->path1_len = (uint32_t)rel_len;
    slot->path2_len = 0;
    slot->data_len = 0;
    memcpy(slot->path1, rel, rel_len);
    if (!l2_execute(slot)) {
        l2_release_slot(slot);
        return -2;
    }
    int err = slot->err;
    uint32_t smode = slot->st_mode;
    if (err == 0) {
        uint64_t h = plyfs_shm_fnv1a64(rel, rel_len);
        fill_stat_fields(st_out, slot->st_mode, slot->st_nlink,
                         slot->st_uid, slot->st_gid, slot->st_size,
                         slot->st_mtime_sec, slot->st_mtime_nsec, h);
    }
    l2_release_slot(slot);
    if (err != 0) {
        errno = err;
        return -1;
    }
    if (S_ISDIR(smode) || S_ISLNK(smode)) return -2;
    return 0;
}

static int shm_open_impl(const char *path, int flags, mode_t mode) {
    char rel[1024];
    char full[1536];
    size_t rel_len = 0;
    if (!resolve_mount_rel(path, rel, &rel_len, full, sizeof(full))) return -2;
    if (!ensure_shm_ready()) return -2;

    int acc = flags & O_ACCMODE;
    int allowed_ro = O_RDONLY | O_CLOEXEC | O_NOATIME | O_LARGEFILE;
    int allowed_wo = O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_LARGEFILE;

    if (acc == O_RDONLY && (flags & ~allowed_ro) == 0) {
        VirtualFd *vfd = NULL;
        int fd = alloc_vfd(&vfd);
        if (fd < 0) return -2;

        int l1 = l1_lookup(rel, rel_len, &vfd->st, vfd);
        if (l1 == 1 && S_ISREG(vfd->st.st_mode)) {
            vfd->is_write = false;
            vfd->open_flags = flags;
            memcpy(vfd->rel_path, rel, rel_len + 1);
            vfd->rel_len = rel_len;
            memcpy(vfd->full_path, full, strlen(full) + 1);
            return fd;
        }
        if (l1 == -1) {
            vfd->in_use = false;
            errno = ENOENT;
            return -1;
        }

        PlyfsL2Slot *slot = l2_claim_slot();
        if (!slot) {
            vfd->in_use = false;
            return -2;
        }
        slot->op = PLYFS_SHM_L2_OP_READ_FILE;
        slot->path1_len = (uint32_t)rel_len;
        slot->path2_len = 0;
        slot->data_len = 0;
        memcpy(slot->path1, rel, rel_len);
        if (!l2_execute(slot)) {
            l2_release_slot(slot);
            vfd->in_use = false;
            return -2;
        }
        int err = slot->err;
        if (err == 0) {
            uint64_t h = plyfs_shm_fnv1a64(rel, rel_len);
            fill_stat_fields(&vfd->st, slot->st_mode, slot->st_nlink,
                             slot->st_uid, slot->st_gid, slot->st_size,
                             slot->st_mtime_sec, slot->st_mtime_nsec, h);
            if (slot->data_len > 0) {
                if (!vfd_reserve(vfd, slot->data_len)) {
                    l2_release_slot(slot);
                    vfd->in_use = false;
                    return -2;
                }
                memcpy(vfd->buf, slot->data, slot->data_len);
            }
            vfd->len = slot->data_len;
            vfd->is_write = false;
            vfd->open_flags = flags;
            memcpy(vfd->rel_path, rel, rel_len + 1);
            vfd->rel_len = rel_len;
            memcpy(vfd->full_path, full, strlen(full) + 1);
            l2_release_slot(slot);
            return fd;
        }
        l2_release_slot(slot);
        vfd->in_use = false;
        if (err == EFBIG || err == EISDIR) return -2;
        errno = err;
        return -1;
    }

    if (acc == O_WRONLY && (flags & O_CREAT) && (flags & O_TRUNC) && (flags & ~allowed_wo) == 0) {
        VirtualFd *vfd = NULL;
        int fd = alloc_vfd(&vfd);
        if (fd < 0) return -2;
        vfd->is_write = true;
        vfd->create_mode = mode ? (mode & 07777u) : 0644u;
        vfd->open_flags = flags;
        memcpy(vfd->rel_path, rel, rel_len + 1);
        vfd->rel_len = rel_len;
        memcpy(vfd->full_path, full, strlen(full) + 1);
        return fd;
    }

    return -2;
}

/* ============================================================================
 * Exported POSIX Interposition Symbols
 * ============================================================================ */

int chdir(const char *path) {
    resolve_real_syms();
    int rc = real_chdir(path);
    if (rc == 0) atomic_store_explicit(&g_cwd_valid, 0, memory_order_release);
    return rc;
}

int fchdir(int fd) {
    resolve_real_syms();
    int rc = real_fchdir(fd);
    if (rc == 0) atomic_store_explicit(&g_cwd_valid, 0, memory_order_release);
    return rc;
}

int stat(const char *path, struct stat *buf) {
    resolve_real_syms();
    if (!t_in_hook) {
        ++t_in_hook;
        int rc = shm_stat_impl(path, buf);
        --t_in_hook;
        if (rc != -2) return rc;
    }
    return real_stat(path, buf);
}

#if PLYFS_HAVE_LFS64
int stat64(const char *path, struct stat64 *buf) {
    resolve_real_syms();
    if (!t_in_hook) {
        ++t_in_hook;
        struct stat st;
        int rc = shm_stat_impl(path, &st);
        --t_in_hook;
        if (rc != -2) {
            if (rc == 0) memcpy(buf, &st, sizeof(struct stat));
            return rc;
        }
    }
    return real_stat64(path, buf);
}
#endif

int lstat(const char *path, struct stat *buf) {
    resolve_real_syms();
    if (!t_in_hook) {
        ++t_in_hook;
        int rc = shm_stat_impl(path, buf);
        --t_in_hook;
        if (rc != -2) return rc;
    }
    return real_lstat(path, buf);
}

#if PLYFS_HAVE_LFS64
int lstat64(const char *path, struct stat64 *buf) {
    resolve_real_syms();
    if (!t_in_hook) {
        ++t_in_hook;
        struct stat st;
        int rc = shm_stat_impl(path, &st);
        --t_in_hook;
        if (rc != -2) {
            if (rc == 0) memcpy(buf, &st, sizeof(struct stat));
            return rc;
        }
    }
    return real_lstat64(path, buf);
}
#endif

int fstatat(int dirfd, const char *path, struct stat *buf, int flags) {
    resolve_real_syms();
#ifdef AT_EMPTY_PATH
    if ((flags & AT_EMPTY_PATH) && path[0] == '\0' && get_vfd(dirfd) != NULL) {
        return fstat(dirfd, buf);
    }
#endif
    if (!t_in_hook && dirfd == AT_FDCWD && (flags == 0 || flags == AT_SYMLINK_NOFOLLOW)) {
        ++t_in_hook;
        int rc = shm_stat_impl(path, buf);
        --t_in_hook;
        if (rc != -2) return rc;
    }
    return real_fstatat(dirfd, path, buf, flags);
}

#if PLYFS_HAVE_LFS64
int fstatat64(int dirfd, const char *path, struct stat64 *buf, int flags) {
    resolve_real_syms();
#ifdef AT_EMPTY_PATH
    if ((flags & AT_EMPTY_PATH) && path[0] == '\0' && get_vfd(dirfd) != NULL) {
        return fstat64(dirfd, buf);
    }
#endif
    if (!t_in_hook && dirfd == AT_FDCWD && (flags == 0 || flags == AT_SYMLINK_NOFOLLOW)) {
        ++t_in_hook;
        struct stat st;
        int rc = shm_stat_impl(path, &st);
        --t_in_hook;
        if (rc != -2) {
            if (rc == 0) memcpy(buf, &st, sizeof(struct stat));
            return rc;
        }
    }
    return real_fstatat64(dirfd, path, buf, flags);
}
#endif

int access(const char *path, int mode) {
    resolve_real_syms();
    if (!t_in_hook && mode == F_OK) {
        ++t_in_hook;
        struct stat st;
        int rc = shm_stat_impl(path, &st);
        --t_in_hook;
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
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (!t_in_hook) {
        ++t_in_hook;
        int rc = shm_open_impl(path, flags, mode);
        --t_in_hook;
        if (rc != -2) return rc;
    }
    return (flags & (O_CREAT | O_TMPFILE)) ? real_open(path, flags, mode) : real_open(path, flags);
}

#if PLYFS_HAVE_LFS64
int open64(const char *path, int flags, ...) {
    resolve_real_syms();
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (!t_in_hook) {
        ++t_in_hook;
        int rc = shm_open_impl(path, flags, mode);
        --t_in_hook;
        if (rc != -2) return rc;
    }
    return (flags & (O_CREAT | O_TMPFILE)) ? real_open64(path, flags, mode) : real_open64(path, flags);
}
#endif

int openat(int dirfd, const char *path, int flags, ...) {
    resolve_real_syms();
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (!t_in_hook && dirfd == AT_FDCWD) {
        ++t_in_hook;
        int rc = shm_open_impl(path, flags, mode);
        --t_in_hook;
        if (rc != -2) return rc;
    }
    return (flags & (O_CREAT | O_TMPFILE))
        ? real_openat(dirfd, path, flags, mode)
        : real_openat(dirfd, path, flags);
}

#if PLYFS_HAVE_LFS64
int openat64(int dirfd, const char *path, int flags, ...) {
    resolve_real_syms();
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (!t_in_hook && dirfd == AT_FDCWD) {
        ++t_in_hook;
        int rc = shm_open_impl(path, flags, mode);
        --t_in_hook;
        if (rc != -2) return rc;
    }
    return (flags & (O_CREAT | O_TMPFILE))
        ? real_openat64(dirfd, path, flags, mode)
        : real_openat64(dirfd, path, flags);
}
#endif

ssize_t read(int fd, void *buf, size_t count) {
    resolve_real_syms();
    VirtualFd *v = get_vfd(fd);
    if (v) {
        pthread_mutex_lock(&v->mu);
        if (v->real_fallback_fd >= 0) {
            int rfd = v->real_fallback_fd;
            pthread_mutex_unlock(&v->mu);
            return real_read(rfd, buf, count);
        }
        if (v->is_write) {
            pthread_mutex_unlock(&v->mu);
            errno = EBADF;
            return -1;
        }
        if (v->pos >= v->len) {
            pthread_mutex_unlock(&v->mu);
            return 0;
        }
        size_t avail = v->len - v->pos;
        size_t n = (count < avail) ? count : avail;
        if (n > 0) {
            memcpy(buf, v->buf + v->pos, n);
            v->pos += n;
        }
        pthread_mutex_unlock(&v->mu);
        return (ssize_t)n;
    }
    return real_read(fd, buf, count);
}

ssize_t pread(int fd, void *buf, size_t count, off_t offset) {
    resolve_real_syms();
    VirtualFd *v = get_vfd(fd);
    if (v) {
        pthread_mutex_lock(&v->mu);
        if (v->real_fallback_fd >= 0) {
            int rfd = v->real_fallback_fd;
            pthread_mutex_unlock(&v->mu);
            return real_pread(rfd, buf, count, offset);
        }
        if (v->is_write || offset < 0) {
            pthread_mutex_unlock(&v->mu);
            errno = (offset < 0) ? EINVAL : EBADF;
            return -1;
        }
        size_t off = (size_t)offset;
        if (off >= v->len) {
            pthread_mutex_unlock(&v->mu);
            return 0;
        }
        size_t avail = v->len - off;
        size_t n = (count < avail) ? count : avail;
        if (n > 0) memcpy(buf, v->buf + off, n);
        pthread_mutex_unlock(&v->mu);
        return (ssize_t)n;
    }
    return real_pread(fd, buf, count, offset);
}

#if PLYFS_HAVE_LFS64
ssize_t pread64(int fd, void *buf, size_t count, off64_t offset) {
    return pread(fd, buf, count, (off_t)offset);
}
#endif

ssize_t write(int fd, const void *buf, size_t count) {
    resolve_real_syms();
    VirtualFd *v = get_vfd(fd);
    if (v) {
        pthread_mutex_lock(&v->mu);
        if (v->real_fallback_fd >= 0) {
            int rfd = v->real_fallback_fd;
            pthread_mutex_unlock(&v->mu);
            return real_write(rfd, buf, count);
        }
        if (!v->is_write) {
            pthread_mutex_unlock(&v->mu);
            errno = EBADF;
            return -1;
        }
        if (v->pos + count <= PLYFS_SHM_MAX_INLINE_BYTES) {
            if (v->pos + count > v->len) {
                if (!vfd_reserve(v, v->pos + count)) {
                    pthread_mutex_unlock(&v->mu);
                    errno = ENOMEM;
                    return -1;
                }
                v->len = v->pos + count;
            }
            if (count > 0) {
                memcpy(v->buf + v->pos, buf, count);
                v->pos += count;
            }
            pthread_mutex_unlock(&v->mu);
            return (ssize_t)count;
        }
        /* Spillover > 64 KiB -> materialize real FUSE fd */
        ++t_in_hook;
        int rfd = real_open(v->full_path, v->open_flags, v->create_mode);
        --t_in_hook;
        if (rfd < 0) {
            int e = errno;
            pthread_mutex_unlock(&v->mu);
            errno = e;
            return -1;
        }
        if (v->len > 0) {
            ssize_t w0 = real_write(rfd, v->buf, v->len);
            if (w0 < 0) {
                int e = errno;
                real_close(rfd);
                pthread_mutex_unlock(&v->mu);
                errno = e;
                return -1;
            }
        }
        v->real_fallback_fd = rfd;
        v->len = 0;
        pthread_mutex_unlock(&v->mu);
        return real_write(rfd, buf, count);
    }
    return real_write(fd, buf, count);
}

off_t lseek(int fd, off_t offset, int whence) {
    resolve_real_syms();
    VirtualFd *v = get_vfd(fd);
    if (v) {
        pthread_mutex_lock(&v->mu);
        if (v->real_fallback_fd >= 0) {
            int rfd = v->real_fallback_fd;
            pthread_mutex_unlock(&v->mu);
            return real_lseek(rfd, offset, whence);
        }
        int64_t base = 0;
        if (whence == SEEK_SET) base = 0;
        else if (whence == SEEK_CUR) base = (int64_t)v->pos;
        else if (whence == SEEK_END) base = (int64_t)v->len;
        else {
            pthread_mutex_unlock(&v->mu);
            errno = EINVAL;
            return -1;
        }
        int64_t next = base + offset;
        if (next < 0) {
            pthread_mutex_unlock(&v->mu);
            errno = EINVAL;
            return -1;
        }
        v->pos = (size_t)next;
        pthread_mutex_unlock(&v->mu);
        return (off_t)next;
    }
    return real_lseek(fd, offset, whence);
}

#if PLYFS_HAVE_LFS64
off64_t lseek64(int fd, off64_t offset, int whence) {
    return (off64_t)lseek(fd, (off_t)offset, whence);
}
#endif

int fstat(int fd, struct stat *buf) {
    resolve_real_syms();
    VirtualFd *v = get_vfd(fd);
    if (v) {
        pthread_mutex_lock(&v->mu);
        if (v->real_fallback_fd >= 0) {
            int rfd = v->real_fallback_fd;
            pthread_mutex_unlock(&v->mu);
            return real_fstat(rfd, buf);
        }
        if (v->is_write) {
            fill_stat_fields(buf, S_IFREG | v->create_mode, 1, geteuid(), getegid(),
                             (int64_t)v->len, 0, 0, 1);
        } else {
            *buf = v->st;
        }
        pthread_mutex_unlock(&v->mu);
        return 0;
    }
    return real_fstat(fd, buf);
}

#if PLYFS_HAVE_LFS64
int fstat64(int fd, struct stat64 *buf) {
    resolve_real_syms();
    if (get_vfd(fd) != NULL) {
        struct stat st;
        int rc = fstat(fd, &st);
        if (rc == 0) memcpy(buf, &st, sizeof(struct stat));
        return rc;
    }
    return real_fstat64(fd, buf);
}

int __fxstat(int ver, int fd, struct stat *buf);
int __fxstat(int ver, int fd, struct stat *buf) {
    resolve_real_syms();
    if (get_vfd(fd) != NULL) {
        return fstat(fd, buf);
    }
    return real___fxstat ? real___fxstat(ver, fd, buf) : real_fstat(fd, buf);
}

int __fxstat64(int ver, int fd, struct stat64 *buf);
int __fxstat64(int ver, int fd, struct stat64 *buf) {
    resolve_real_syms();
    if (get_vfd(fd) != NULL) {
        return fstat64(fd, buf);
    }
    return real___fxstat64 ? real___fxstat64(ver, fd, buf) : real_fstat64(fd, buf);
}

int __xstat(int ver, const char *path, struct stat *buf);
int __xstat(int ver, const char *path, struct stat *buf) {
    resolve_real_syms();
    if (!t_in_hook) {
        ++t_in_hook;
        int rc = shm_stat_impl(path, buf);
        --t_in_hook;
        if (rc != -2) return rc;
    }
    return real___xstat ? real___xstat(ver, path, buf) : real_stat(path, buf);
}

int __xstat64(int ver, const char *path, struct stat64 *buf);
int __xstat64(int ver, const char *path, struct stat64 *buf) {
    resolve_real_syms();
    if (!t_in_hook) {
        ++t_in_hook;
        struct stat st;
        int rc = shm_stat_impl(path, &st);
        --t_in_hook;
        if (rc != -2) {
            if (rc == 0) memcpy(buf, &st, sizeof(struct stat));
            return rc;
        }
    }
    return real___xstat64 ? real___xstat64(ver, path, buf) : real_stat64(path, buf);
}

int __lxstat(int ver, const char *path, struct stat *buf);
int __lxstat(int ver, const char *path, struct stat *buf) {
    resolve_real_syms();
    if (!t_in_hook) {
        ++t_in_hook;
        int rc = shm_stat_impl(path, buf);
        --t_in_hook;
        if (rc != -2) return rc;
    }
    return real___lxstat ? real___lxstat(ver, path, buf) : real_lstat(path, buf);
}

int __lxstat64(int ver, const char *path, struct stat64 *buf);
int __lxstat64(int ver, const char *path, struct stat64 *buf) {
    resolve_real_syms();
    if (!t_in_hook) {
        ++t_in_hook;
        struct stat st;
        int rc = shm_stat_impl(path, &st);
        --t_in_hook;
        if (rc != -2) {
            if (rc == 0) memcpy(buf, &st, sizeof(struct stat));
            return rc;
        }
    }
    return real___lxstat64 ? real___lxstat64(ver, path, buf) : real_lstat64(path, buf);
}

int __fxstatat(int ver, int dirfd, const char *path, struct stat *buf, int flags);
int __fxstatat(int ver, int dirfd, const char *path, struct stat *buf, int flags) {
    resolve_real_syms();
#ifdef AT_EMPTY_PATH
    if ((flags & AT_EMPTY_PATH) && path[0] == '\0' && get_vfd(dirfd) != NULL) {
        return fstat(dirfd, buf);
    }
#endif
    if (!t_in_hook && dirfd == AT_FDCWD && (flags == 0 || flags == AT_SYMLINK_NOFOLLOW)) {
        ++t_in_hook;
        int rc = shm_stat_impl(path, buf);
        --t_in_hook;
        if (rc != -2) return rc;
    }
    return real___fxstatat ? real___fxstatat(ver, dirfd, path, buf, flags)
                           : real_fstatat(dirfd, path, buf, flags);
}

int __fxstatat64(int ver, int dirfd, const char *path, struct stat64 *buf, int flags);
int __fxstatat64(int ver, int dirfd, const char *path, struct stat64 *buf, int flags) {
    resolve_real_syms();
#ifdef AT_EMPTY_PATH
    if ((flags & AT_EMPTY_PATH) && path[0] == '\0' && get_vfd(dirfd) != NULL) {
        return fstat64(dirfd, buf);
    }
#endif
    if (!t_in_hook && dirfd == AT_FDCWD && (flags == 0 || flags == AT_SYMLINK_NOFOLLOW)) {
        ++t_in_hook;
        struct stat st;
        int rc = shm_stat_impl(path, &st);
        --t_in_hook;
        if (rc != -2) {
            if (rc == 0) memcpy(buf, &st, sizeof(struct stat));
            return rc;
        }
    }
    return real___fxstatat64 ? real___fxstatat64(ver, dirfd, path, buf, flags)
                             : real_fstatat64(dirfd, path, buf, flags);
}
#endif

int fcntl(int fd, int cmd, ...) {
    resolve_real_syms();
    va_list ap;
    va_start(ap, cmd);
    unsigned long arg = va_arg(ap, unsigned long);
    va_end(ap);

    VirtualFd *v = get_vfd(fd);
    if (v) {
        pthread_mutex_lock(&v->mu);
        if (v->real_fallback_fd >= 0) {
            int rfd = v->real_fallback_fd;
            pthread_mutex_unlock(&v->mu);
            return real_fcntl(rfd, cmd, arg);
        }
        int res = 0;
        if (cmd == F_GETFD) res = FD_CLOEXEC;
        else if (cmd == F_SETFD) res = 0;
        else if (cmd == F_GETFL) res = v->open_flags;
        pthread_mutex_unlock(&v->mu);
        return res;
    }
    return real_fcntl(fd, cmd, arg);
}

int close(int fd) {
    resolve_real_syms();
    VirtualFd *v = get_vfd(fd);
    if (v) {
        int rc = 0;
        int saved_errno = 0;
        pthread_mutex_lock(&v->mu);
        if (v->real_fallback_fd >= 0) {
            rc = real_close(v->real_fallback_fd);
            saved_errno = errno;
            v->real_fallback_fd = -1;
        } else if (v->is_write) {
            ++t_in_hook;
            bool sent = false;
            if (ensure_shm_ready()) {
                PlyfsL2Slot *slot = l2_claim_slot();
                if (slot) {
                    slot->op = PLYFS_SHM_L2_OP_WRITE_FILE;
                    slot->arg_mode = v->create_mode;
                    slot->arg_flags = 0;
                    slot->path1_len = (uint32_t)v->rel_len;
                    slot->path2_len = 0;
                    slot->data_len = (uint32_t)v->len;
                    memcpy(slot->path1, v->rel_path, v->rel_len);
                    if (v->len > 0) memcpy(slot->data, v->buf, v->len);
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
                int rfd = real_open(v->full_path, v->open_flags, v->create_mode);
                if (rfd < 0) {
                    rc = -1;
                    saved_errno = errno;
                } else {
                    if (v->len > 0) (void)real_write(rfd, v->buf, v->len);
                    rc = real_close(rfd);
                    saved_errno = errno;
                }
            }
            --t_in_hook;
        }
        if (v->sealed_memfd >= 0) {
            real_close(v->sealed_memfd);
            v->sealed_memfd = -1;
        }
        v->len = 0;
        v->pos = 0;
        v->in_use = false;
        pthread_mutex_unlock(&v->mu);
        if (rc != 0) errno = saved_errno;
        return rc;
    }
    return real_close(fd);
}

int unlink(const char *path) {
    resolve_real_syms();
    if (!t_in_hook) {
        ++t_in_hook;
        char rel[1024];
        size_t rel_len = 0;
        if (resolve_mount_rel(path, rel, &rel_len, NULL, 0) && ensure_shm_ready()) {
            PlyfsL2Slot *slot = l2_claim_slot();
            if (slot) {
                slot->op = PLYFS_SHM_L2_OP_UNLINK;
                slot->path1_len = (uint32_t)rel_len;
                slot->path2_len = 0;
                slot->data_len = 0;
                memcpy(slot->path1, rel, rel_len);
                if (l2_execute(slot)) {
                    int err = slot->err;
                    l2_release_slot(slot);
                    --t_in_hook;
                    if (err != 0) {
                        errno = err;
                        return -1;
                    }
                    return 0;
                }
                l2_release_slot(slot);
            }
        }
        --t_in_hook;
    }
    return real_unlink(path);
}

int unlinkat(int dirfd, const char *path, int flags) {
    resolve_real_syms();
    if (!t_in_hook && dirfd == AT_FDCWD && flags == 0) {
        return unlink(path);
    }
    return real_unlinkat(dirfd, path, flags);
}

int rename(const char *oldpath, const char *newpath) {
    resolve_real_syms();
    if (!t_in_hook) {
        ++t_in_hook;
        char rel1[1024], rel2[1024];
        size_t len1 = 0, len2 = 0;
        if (resolve_mount_rel(oldpath, rel1, &len1, NULL, 0) &&
            resolve_mount_rel(newpath, rel2, &len2, NULL, 0) &&
            ensure_shm_ready()) {
            PlyfsL2Slot *slot = l2_claim_slot();
            if (slot) {
                slot->op = PLYFS_SHM_L2_OP_RENAME;
                slot->arg_flags = 0;
                slot->path1_len = (uint32_t)len1;
                slot->path2_len = (uint32_t)len2;
                slot->data_len = 0;
                memcpy(slot->path1, rel1, len1);
                memcpy(slot->path2, rel2, len2);
                if (l2_execute(slot)) {
                    int err = slot->err;
                    l2_release_slot(slot);
                    --t_in_hook;
                    if (err != 0) {
                        errno = err;
                        return -1;
                    }
                    return 0;
                }
                l2_release_slot(slot);
            }
        }
        --t_in_hook;
    }
    return real_rename(oldpath, newpath);
}

int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    resolve_real_syms();
    if (!t_in_hook && olddirfd == AT_FDCWD && newdirfd == AT_FDCWD) {
        return rename(oldpath, newpath);
    }
    return real_renameat(olddirfd, oldpath, newdirfd, newpath);
}

int mkdir(const char *path, mode_t mode) {
    resolve_real_syms();
    if (!t_in_hook) {
        ++t_in_hook;
        char rel[1024];
        size_t rel_len = 0;
        if (resolve_mount_rel(path, rel, &rel_len, NULL, 0) && ensure_shm_ready()) {
            PlyfsL2Slot *slot = l2_claim_slot();
            if (slot) {
                slot->op = PLYFS_SHM_L2_OP_MKDIR;
                slot->arg_mode = mode & 07777u;
                slot->path1_len = (uint32_t)rel_len;
                slot->path2_len = 0;
                slot->data_len = 0;
                memcpy(slot->path1, rel, rel_len);
                if (l2_execute(slot)) {
                    int err = slot->err;
                    l2_release_slot(slot);
                    --t_in_hook;
                    if (err != 0) {
                        errno = err;
                        return -1;
                    }
                    return 0;
                }
                l2_release_slot(slot);
            }
        }
        --t_in_hook;
    }
    return real_mkdir(path, mode);
}

int rmdir(const char *path) {
    resolve_real_syms();
    if (!t_in_hook) {
        ++t_in_hook;
        char rel[1024];
        size_t rel_len = 0;
        if (resolve_mount_rel(path, rel, &rel_len, NULL, 0) && ensure_shm_ready()) {
            PlyfsL2Slot *slot = l2_claim_slot();
            if (slot) {
                slot->op = PLYFS_SHM_L2_OP_RMDIR;
                slot->path1_len = (uint32_t)rel_len;
                slot->path2_len = 0;
                slot->data_len = 0;
                memcpy(slot->path1, rel, rel_len);
                if (l2_execute(slot)) {
                    int err = slot->err;
                    l2_release_slot(slot);
                    --t_in_hook;
                    if (err != 0) {
                        errno = err;
                        return -1;
                    }
                    return 0;
                }
                l2_release_slot(slot);
            }
        }
        --t_in_hook;
    }
    return real_rmdir(path);
}

static inline void *call_real_mmap(void *addr, size_t length, int prot, int flags,
                                   int fd, int64_t offset, bool is64) {
#if PLYFS_HAVE_LFS64
    return is64 ? real_mmap64(addr, length, prot, flags, fd, (off64_t)offset)
                : real_mmap(addr, length, prot, flags, fd, (off_t)offset);
#else
    (void)is64;
    return real_mmap(addr, length, prot, flags, fd, (off_t)offset);
#endif
}

static void *do_mmap_impl(void *addr, size_t length, int prot, int flags, int fd, int64_t offset, bool is64) {
    resolve_real_syms();
    if (!t_in_hook && fd >= PLYFS_VFD_BASE && fd < PLYFS_VFD_BASE + PLYFS_MAX_VFDS) {
        VirtualFd *v = &g_vfds[fd - PLYFS_VFD_BASE];
        pthread_mutex_lock(&v->mu);
        if (v->in_use) {
            if (v->real_fallback_fd >= 0) {
                int rfd = v->real_fallback_fd;
                pthread_mutex_unlock(&v->mu);
                return call_real_mmap(addr, length, prot, flags, rfd, offset, is64);
            }
            /* RFC §3 Red-Line 2: NEVER copy read-only file contents into
             * MAP_PRIVATE | MAP_ANONYMOUS (which inflates RSS linearly across
             * concurrent readers). Always map the shared host/mount page-cache FD
             * first, falling back to a F_SEAL_WRITE sealed memfd if unmounted. */
            if (!v->is_write) {
                char fpath[1536];
                memcpy(fpath, v->full_path, sizeof(fpath));
                int cached_mfd = v->sealed_memfd;
                pthread_mutex_unlock(&v->mu);

                ++t_in_hook;
                int rfd = real_open(fpath, O_RDONLY | O_CLOEXEC, 0);
                if (rfd >= 0) {
                    void *res = call_real_mmap(addr, length, prot, flags, rfd, offset, is64);
                    int saved = errno;
                    real_close(rfd);
                    --t_in_hook;
                    errno = saved;
                    return res;
                }
                --t_in_hook;

                /* Unmounted/in-memory fallback: materialize a single F_SEAL_WRITE
                 * sealed memfd so forked & concurrent mappings share page cache. */
                pthread_mutex_lock(&v->mu);
                if (!v->in_use) {
                    pthread_mutex_unlock(&v->mu);
                    errno = EBADF;
                    return MAP_FAILED;
                }
                if (v->sealed_memfd < 0) {
                    int mfd = (int)syscall(SYS_memfd_create, "plyfs_shm_ro",
                                           (unsigned int)(MFD_CLOEXEC | MFD_ALLOW_SEALING));
                    if (mfd >= 0) {
                        bool ok = true;
                        size_t written = 0;
                        while (written < v->len) {
                            ssize_t w = real_write(mfd, v->buf + written, v->len - written);
                            if (w <= 0) {
                                if (w < 0 && errno == EINTR) continue;
                                ok = false;
                                break;
                            }
                            written += (size_t)w;
                        }
                        if (ok) {
                            (void)real_fcntl(mfd, F_ADD_SEALS,
                                             (unsigned long)(F_SEAL_SHRINK | F_SEAL_GROW |
                                                             F_SEAL_WRITE | F_SEAL_SEAL));
                            v->sealed_memfd = mfd;
                        } else {
                            real_close(mfd);
                        }
                    }
                }
                cached_mfd = v->sealed_memfd;
                pthread_mutex_unlock(&v->mu);
                if (cached_mfd >= 0) {
                    return call_real_mmap(addr, length, prot, flags, cached_mfd, offset, is64);
                }
                errno = ENOMEM;
                return MAP_FAILED;
            }
            char fpath[1536];
            memcpy(fpath, v->full_path, sizeof(fpath));
            pthread_mutex_unlock(&v->mu);
            ++t_in_hook;
            const int open_mode = ((flags & MAP_SHARED) && (prot & PROT_WRITE)) ? O_RDWR : O_RDONLY;
            int rfd = real_open(fpath, open_mode, 0);
            void *res = MAP_FAILED;
            if (rfd >= 0) {
                res = call_real_mmap(addr, length, prot, flags, rfd, offset, is64);
                int saved = errno;
                real_close(rfd);
                errno = saved;
            }
            --t_in_hook;
            return res;
        }
        pthread_mutex_unlock(&v->mu);
    }
    return call_real_mmap(addr, length, prot, flags, fd, offset, is64);
}

void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset) {
    return do_mmap_impl(addr, length, prot, flags, fd, (int64_t)offset, false);
}

#if PLYFS_HAVE_LFS64
void *mmap64(void *addr, size_t length, int prot, int flags, int fd, off64_t offset) {
    return do_mmap_impl(addr, length, prot, flags, fd, (int64_t)offset, true);
}
#endif
