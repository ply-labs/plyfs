/**
 * @file test_shm_preload_fork_mmap.c
 *
 * KG-P1-3 regression harness for src/frontends/fuse3/plyfs_shm_preload.c:
 *   1. Creates a live PLYSHM01 shared-memory ring populated with a 60 KiB read-only
 *      L1 file (under PLYFS_SHM_MAX_INLINE_BYTES = 64 KiB) + optional host backing file.
 *   2. Under LD_PRELOAD=libplyfs_shm_preload.so:
 *      - Verifies open() returns a virtual FD (fd >= 500000).
 *      - Forks a child process and verifies inherited virtual FD supports
 *        fstat(), pread(), lseek(), read(), and close() with 0 EBADF and 100% byte match.
 *      - Forks 100 concurrent child processes that each mmap(PROT_READ, MAP_PRIVATE) the
 *        virtual FD, fault all pages, verify byte contents, and inspect /proc/<pid>/smaps
 *        to prove shared physical page cache (zero Private_Dirty anonymous copy inflation).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "shm_ring_protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int setup_shm_image(const char *shm_path,
                           const char *rel_path,
                           const uint8_t *payload,
                           size_t payload_len) {
    uint64_t l1_slots_off = (sizeof(PlyfsShmHeader) + 4095ULL) & ~4095ULL;
    uint64_t l1_arena_off = (l1_slots_off + (uint64_t)PLYFS_SHM_L1_SLOT_COUNT * sizeof(PlyfsL1Slot) + 4095ULL) & ~4095ULL;
    uint64_t l2_off = (l1_arena_off + PLYFS_SHM_L1_ARENA_SIZE + 4095ULL) & ~4095ULL;
    uint64_t l2_slots_off = (l2_off + sizeof(PlyfsL2RingControl) + 4095ULL) & ~4095ULL;
    uint64_t total_size = (l2_slots_off + (uint64_t)PLYFS_SHM_L2_SLOT_COUNT * sizeof(PlyfsL2Slot) + 4095ULL) & ~4095ULL;

    int fd = open(shm_path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)total_size) != 0) {
        close(fd);
        return -1;
    }
    void *base = mmap(NULL, (size_t)total_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (base == MAP_FAILED) return -1;

    uint8_t *u8 = (uint8_t *)base;
    PlyfsShmHeader *hdr = (PlyfsShmHeader *)u8;
    hdr->magic = PLYFS_SHM_MAGIC;
    hdr->version = PLYFS_SHM_VERSION;
    hdr->server_pid = (uint32_t)getpid();
    hdr->l1_slot_count = PLYFS_SHM_L1_SLOT_COUNT;
    hdr->l2_slot_count = PLYFS_SHM_L2_SLOT_COUNT;
    hdr->l1_slots_offset = l1_slots_off;
    hdr->l1_arena_offset = l1_arena_off;
    hdr->l1_arena_size = PLYFS_SHM_L1_ARENA_SIZE;
    hdr->l2_offset = l2_off;
    hdr->l2_slots_offset = l2_slots_off;
    hdr->total_size = total_size;
    atomic_store(&hdr->epoch, 1ULL);

    PlyfsL1Slot *slots = (PlyfsL1Slot *)(u8 + l1_slots_off);
    uint8_t *arena = u8 + l1_arena_off;
    size_t rel_len = strlen(rel_path);
    uint64_t h = plyfs_shm_fnv1a64(rel_path, rel_len);
    uint32_t idx = (uint32_t)h & PLYFS_SHM_L1_SLOT_MASK;

    memcpy(arena, rel_path, rel_len);
    uint32_t data_off = (uint32_t)((rel_len + 63u) & ~63u);
    memcpy(arena + data_off, payload, payload_len);

    PlyfsL1Slot *s = &slots[idx];
    atomic_store(&s->seq, 2u);
    s->flags = PLYFS_SHM_L1_FLAG_PRESENT | PLYFS_SHM_L1_FLAG_HAS_DATA;
    s->hash = h;
    s->path_off = 0;
    s->path_len = (uint16_t)rel_len;
    s->data_off = data_off;
    s->data_len = (uint32_t)payload_len;
    s->mode = S_IFREG | 0644u;
    s->nlink = 1u;
    s->uid = geteuid();
    s->gid = getegid();
    s->size = (int64_t)payload_len;
    s->mtime_sec = 1735689600;
    s->mtime_nsec = 0;

    atomic_store(&hdr->ready, 1u);
    munmap(base, (size_t)total_size);
    return 0;
}

static int parse_vma_smaps_kb(void *addr, long *out_rss, long *out_shared, long *out_private_dirty, long *out_pss) {
    *out_rss = 0;
    *out_shared = 0;
    *out_private_dirty = 0;
    *out_pss = 0;
    FILE *fp = fopen("/proc/self/smaps", "r");
    if (!fp) return -1;
    uintptr_t target = (uintptr_t)addr;
    char line[512];
    bool in_vma = false;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long lo = 0, hi = 0;
        if (sscanf(line, "%lx-%lx ", &lo, &hi) == 2 && strchr(line, '-')) {
            in_vma = (target >= lo && target < hi);
            continue;
        }
        if (!in_vma) continue;
        long val = 0;
        if (sscanf(line, "Rss: %ld kB", &val) == 1) *out_rss = val;
        else if (sscanf(line, "Shared_Clean: %ld kB", &val) == 1) *out_shared += val;
        else if (sscanf(line, "Shared_Dirty: %ld kB", &val) == 1) *out_shared += val;
        else if (sscanf(line, "Private_Dirty: %ld kB", &val) == 1) *out_private_dirty = val;
        else if (sscanf(line, "Pss: %ld kB", &val) == 1) *out_pss = val;
    }
    fclose(fp);
    return 0;
}

static int run_worker(const char *full_path, const uint8_t *expected, size_t len, const char *mode_label) {
    int fd = open(full_path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "[FAIL:%s] open(%s) failed: errno=%d\n", mode_label, full_path, errno);
        return 1;
    }
    if (fd < 500000) {
        fprintf(stderr, "[FAIL:%s] expected virtual FD >= 500000, got %d\n", mode_label, fd);
        close(fd);
        return 1;
    }
    printf("[PASS:%s] opened virtual fd=%d\n", mode_label, fd);

    /* 1. Fork test: child inherits virtual FD and reads with 0 EBADF. */
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "[FAIL:%s] fork failed\n", mode_label);
        close(fd);
        return 1;
    }
    if (pid == 0) {
        struct stat st;
        if (fstat(fd, &st) != 0 || (size_t)st.st_size != len) {
            fprintf(stderr, "[FAIL:%s] child fstat failed errno=%d size=%lld\n",
                    mode_label, errno, (long long)st.st_size);
            _exit(2);
        }
        uint8_t *buf = (uint8_t *)malloc(len);
        if (!buf) _exit(3);
        ssize_t pr = pread(fd, buf, len, 0);
        if (pr != (ssize_t)len || memcmp(buf, expected, len) != 0) {
            fprintf(stderr, "[FAIL:%s] child pread failed pr=%zd errno=%d\n", mode_label, pr, errno);
            _exit(4);
        }
        if (lseek(fd, 1024, SEEK_SET) != 1024) {
            fprintf(stderr, "[FAIL:%s] child lseek failed errno=%d\n", mode_label, errno);
            _exit(5);
        }
        ssize_t rr = read(fd, buf, 4096);
        if (rr != 4096 || memcmp(buf, expected + 1024, 4096) != 0) {
            fprintf(stderr, "[FAIL:%s] child read failed rr=%zd errno=%d\n", mode_label, rr, errno);
            _exit(6);
        }
        if (close(fd) != 0) {
            fprintf(stderr, "[FAIL:%s] child close failed errno=%d\n", mode_label, errno);
            _exit(7);
        }
        free(buf);
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "[FAIL:%s] fork child exited abnormally (status=%d)\n", mode_label, status);
        close(fd);
        return 1;
    }
    printf("[PASS:%s] fork() child virtual-fd fstat/pread/lseek/read/close: 0 EBADF\n", mode_label);

    /* 2. 100 concurrent read-only mmap readers: verify shared page cache, 0 Private_Dirty. */
    const int kWorkers = 100;
    int ready_pipe[2];
    int go_pipe[2];
    if (pipe(ready_pipe) != 0 || pipe(go_pipe) != 0) {
        fprintf(stderr, "[FAIL:%s] pipe failed\n", mode_label);
        close(fd);
        return 1;
    }

    /* Prime mapping in parent so memfd/host page cache is shared across all 100 children. */
    void *parent_map = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
    if (parent_map == MAP_FAILED) {
        fprintf(stderr, "[FAIL:%s] parent mmap failed errno=%d\n", mode_label, errno);
        close(fd);
        return 1;
    }
    if (memcmp(parent_map, expected, len) != 0) {
        fprintf(stderr, "[FAIL:%s] parent mmap content mismatch\n", mode_label);
        munmap(parent_map, len);
        close(fd);
        return 1;
    }

    pid_t kids[100];
    for (int i = 0; i < kWorkers; ++i) {
        pid_t c = fork();
        if (c == 0) {
            close(ready_pipe[0]);
            close(go_pipe[1]);
            void *m = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
            if (m == MAP_FAILED) _exit(10);
            /* Fault every page. */
            volatile uint8_t acc = 0;
            const uint8_t *p = (const uint8_t *)m;
            for (size_t off = 0; off < len; off += 4096) acc ^= p[off];
            (void)acc;
            if (memcmp(m, expected, len) != 0) _exit(11);
            char b = 1;
            if (write(ready_pipe[1], &b, 1) != 1) _exit(12);
            /* Hold mapping open until parent measures smaps! */
            if (read(go_pipe[0], &b, 1) < 0) _exit(13);
            long rss = 0, sh = 0, pd = 0, pss = 0;
            parse_vma_smaps_kb(m, &rss, &sh, &pd, &pss);
            munmap(m, len);
            if (pd > 0) {
                fprintf(stderr, "[FAIL:%s] child %d Private_Dirty=%ld kB > 0 (anonymous copy detected!)\n",
                        mode_label, i, pd);
                _exit(14);
            }
            _exit(0);
        }
        kids[i] = c;
    }
    close(ready_pipe[1]);
    close(go_pipe[0]);

    for (int i = 0; i < kWorkers; ++i) {
        char b = 0;
        if (read(ready_pipe[0], &b, 1) != 1) {
            fprintf(stderr, "[FAIL:%s] worker %d failed to signal ready\n", mode_label, i);
            close(go_pipe[1]);
            munmap(parent_map, len);
            close(fd);
            return 1;
        }
    }

    long p_rss = 0, p_sh = 0, p_pd = 0, p_pss = 0;
    parse_vma_smaps_kb(parent_map, &p_rss, &p_sh, &p_pd, &p_pss);
    printf("[PASS:%s] 100 concurrent RO mmap live smaps: Rss=%ld kB, Shared=%ld kB, Private_Dirty=%ld kB, Pss=%ld kB (file=%zu kB)\n",
           mode_label, p_rss, p_sh, p_pd, p_pss, len / 1024);

    /* Release all 100 children. */
    close(go_pipe[1]);
    close(ready_pipe[0]);

    int bad_kids = 0;
    for (int i = 0; i < kWorkers; ++i) {
        int st = 0;
        if (waitpid(kids[i], &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            ++bad_kids;
        }
    }
    munmap(parent_map, len);
    close(fd);

    if (bad_kids > 0 || p_pd > 0 || p_sh < (long)(len / 1024) || p_pss > 4) {
        fprintf(stderr, "[FAIL:%s] bad_kids=%d p_rss=%ld p_sh=%ld p_pd=%ld p_pss=%ld\n", mode_label, bad_kids, p_rss, p_sh, p_pd, p_pss);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--setup") == 0) {
        if (argc < 5) return 2;
        const char *shm_path = argv[2];
        const char *mnt_dir = argv[3];
        const char *create_host = argv[4]; /* "1" = create host backing file, "0" = unmounted memfd path */
        const size_t kLen = 60u * 1024u;
        uint8_t *payload = (uint8_t *)malloc(kLen);
        if (!payload) return 2;
        for (size_t i = 0; i < kLen; ++i) payload[i] = (uint8_t)((i * 29u + 13u) & 0xFFu);
        if (setup_shm_image(shm_path, "/shared_ro.bin", payload, kLen) != 0) {
            free(payload);
            return 3;
        }
        if (strcmp(create_host, "1") == 0) {
            char fpath[1024];
            snprintf(fpath, sizeof(fpath), "%s/shared_ro.bin", mnt_dir);
            int fd = open(fpath, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            if (fd < 0 || write(fd, payload, kLen) != (ssize_t)kLen) {
                if (fd >= 0) close(fd);
                free(payload);
                return 4;
            }
            close(fd);
        }
        free(payload);
        return 0;
    }

    if (argc < 3) {
        fprintf(stderr, "usage: %s <full_path> <mode_label>\n", argv[0]);
        return 2;
    }
    const size_t kLen = 60u * 1024u;
    uint8_t *payload = (uint8_t *)malloc(kLen);
    if (!payload) return 2;
    for (size_t i = 0; i < kLen; ++i) payload[i] = (uint8_t)((i * 29u + 13u) & 0xFFu);
    int rc = run_worker(argv[1], payload, kLen, argv[2]);
    free(payload);
    return rc;
}
