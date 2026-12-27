#include "env_cas_io.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <vector>

#ifdef __linux__
#include <fcntl.h>
#include <linux/io_uring.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#elif !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace plyfs_env {

namespace {

constexpr size_t kDirectAlign = 4096;

bool is_aligned_4k_ptr(const void *p) {
    return (reinterpret_cast<uintptr_t>(p) & (kDirectAlign - 1)) == 0;
}

bool is_aligned_4k_u64(uint64_t v) {
    return (v & (kDirectAlign - 1)) == 0;
}

uint64_t round_up_4k(uint64_t v) {
    return (v + (kDirectAlign - 1)) & ~static_cast<uint64_t>(kDirectAlign - 1);
}

uint64_t monotonic_now_ns() {
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}

std::string cid32_to_hex(const uint8_t cid[32]) {
    return to_hex(cid, 32);
}

uint32_t next_pow2(uint32_t v) {
    if (v <= 8) return 8;
    if (v >= 1024) return 1024;
    --v;
    v |= v >> 1;
    v |= v >> 2;
    v |= v >> 4;
    v |= v >> 8;
    v |= v >> 16;
    return v + 1;
}

bool all_items_direct_compatible(const plyfs_cas_prefetch_item_t *items,
                                 size_t count,
                                 const uint8_t *dst,
                                 size_t dst_capacity) {
    if (!is_aligned_4k_ptr(dst)) return false;
    for (size_t i = 0; i < count; ++i) {
        if (!is_aligned_4k_u64(items[i].offset) || !is_aligned_4k_u64(items[i].dst_offset)) {
            return false;
        }
        if (items[i].dst_offset > dst_capacity) return false;
        if (items[i].length > 0) {
            uint64_t padded = round_up_4k(items[i].length);
            if (items[i].dst_offset + padded > dst_capacity) return false;
        }
    }
    return true;
}

#ifdef __linux__

int sys_io_uring_setup(unsigned entries, struct io_uring_params *p) {
    return static_cast<int>(::syscall(__NR_io_uring_setup, entries, p));
}

int sys_io_uring_enter(int fd,
                       unsigned to_submit,
                       unsigned min_complete,
                       unsigned flags) {
    return static_cast<int>(
        ::syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, nullptr, 0));
}

struct RawIoUring {
    int ring_fd = -1;
    uint32_t sq_entries = 0;
    uint32_t cq_entries = 0;

    void *sq_ptr = MAP_FAILED;
    size_t sq_map_size = 0;
    void *cq_ptr = MAP_FAILED;
    size_t cq_map_size = 0;
    bool single_mmap = false;

    struct io_uring_sqe *sqes = nullptr;
    size_t sqes_map_size = 0;

    uint32_t *sq_head = nullptr;
    uint32_t *sq_tail = nullptr;
    uint32_t *sq_mask = nullptr;
    uint32_t *sq_array = nullptr;

    uint32_t *cq_head = nullptr;
    uint32_t *cq_tail = nullptr;
    uint32_t *cq_mask = nullptr;
    struct io_uring_cqe *cqes = nullptr;

    ~RawIoUring() { close_ring(); }

    bool init(uint32_t qd) {
        close_ring();
        struct io_uring_params params{};
        uint32_t entries = next_pow2(qd);
        int fd = sys_io_uring_setup(entries, &params);
        if (fd < 0) return false;
        ring_fd = fd;
        sq_entries = params.sq_entries;
        cq_entries = params.cq_entries;

        sq_map_size = params.sq_off.array + params.sq_entries * sizeof(uint32_t);
        cq_map_size = params.cq_off.cqes + params.cq_entries * sizeof(struct io_uring_cqe);
        single_mmap = (params.features & IORING_FEAT_SINGLE_MMAP) != 0;
        if (single_mmap) {
            if (cq_map_size > sq_map_size) sq_map_size = cq_map_size;
            cq_map_size = sq_map_size;
        }

        sq_ptr = ::mmap(nullptr, sq_map_size, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_POPULATE, ring_fd, IORING_OFF_SQ_RING);
        if (sq_ptr == MAP_FAILED) {
            close_ring();
            return false;
        }
        if (single_mmap) {
            cq_ptr = sq_ptr;
        } else {
            cq_ptr = ::mmap(nullptr, cq_map_size, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_POPULATE, ring_fd, IORING_OFF_CQ_RING);
            if (cq_ptr == MAP_FAILED) {
                close_ring();
                return false;
            }
        }

        sqes_map_size = params.sq_entries * sizeof(struct io_uring_sqe);
        void *sqes_raw = ::mmap(nullptr, sqes_map_size, PROT_READ | PROT_WRITE,
                                MAP_SHARED | MAP_POPULATE, ring_fd, IORING_OFF_SQES);
        if (sqes_raw == MAP_FAILED) {
            close_ring();
            return false;
        }
        sqes = static_cast<struct io_uring_sqe *>(sqes_raw);

        auto *sq_base = static_cast<uint8_t *>(sq_ptr);
        auto *cq_base = static_cast<uint8_t *>(cq_ptr);
        sq_head = reinterpret_cast<uint32_t *>(sq_base + params.sq_off.head);
        sq_tail = reinterpret_cast<uint32_t *>(sq_base + params.sq_off.tail);
        sq_mask = reinterpret_cast<uint32_t *>(sq_base + params.sq_off.ring_mask);
        sq_array = reinterpret_cast<uint32_t *>(sq_base + params.sq_off.array);

        cq_head = reinterpret_cast<uint32_t *>(cq_base + params.cq_off.head);
        cq_tail = reinterpret_cast<uint32_t *>(cq_base + params.cq_off.tail);
        cq_mask = reinterpret_cast<uint32_t *>(cq_base + params.cq_off.ring_mask);
        cqes = reinterpret_cast<struct io_uring_cqe *>(cq_base + params.cq_off.cqes);
        return true;
    }

    void close_ring() {
        if (sqes != nullptr) {
            ::munmap(sqes, sqes_map_size);
            sqes = nullptr;
            sqes_map_size = 0;
        }
        if (cq_ptr != MAP_FAILED && !single_mmap) {
            ::munmap(cq_ptr, cq_map_size);
        }
        cq_ptr = MAP_FAILED;
        cq_map_size = 0;
        if (sq_ptr != MAP_FAILED) {
            ::munmap(sq_ptr, sq_map_size);
            sq_ptr = MAP_FAILED;
            sq_map_size = 0;
        }
        if (ring_fd >= 0) {
            ::close(ring_fd);
            ring_fd = -1;
        }
        single_mmap = false;
    }

    uint32_t sq_space_avail() const {
        uint32_t head = __atomic_load_n(sq_head, __ATOMIC_ACQUIRE);
        uint32_t tail = *sq_tail;
        return sq_entries - (tail - head);
    }

    bool enqueue_read(int fd, void *buf, uint32_t len, uint64_t offset, uint64_t user_data) {
        if (sq_space_avail() == 0) return false;
        uint32_t tail = *sq_tail;
        uint32_t idx = tail & (*sq_mask);
        struct io_uring_sqe &sqe = sqes[idx];
        std::memset(&sqe, 0, sizeof(sqe));
        sqe.opcode = IORING_OP_READ;
        sqe.fd = fd;
        sqe.off = offset;
        sqe.addr = reinterpret_cast<uint64_t>(buf);
        sqe.len = len;
        sqe.user_data = user_data;
        sq_array[idx] = idx;
        __atomic_store_n(sq_tail, tail + 1, __ATOMIC_RELEASE);
        return true;
    }

    int submit(uint32_t to_submit, uint32_t min_complete) {
        unsigned flags = min_complete > 0 ? IORING_ENTER_GETEVENTS : 0;
        int ret = 0;
        do {
            ret = sys_io_uring_enter(ring_fd, to_submit, min_complete, flags);
        } while (ret < 0 && errno == EINTR);
        return ret;
    }

    bool pop_cqe(uint64_t &user_data_out, int32_t &res_out) {
        uint32_t head = *cq_head;
        uint32_t tail = __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
        if (head == tail) return false;
        const struct io_uring_cqe &cqe = cqes[head & (*cq_mask)];
        user_data_out = cqe.user_data;
        res_out = cqe.res;
        __atomic_store_n(cq_head, head + 1, __ATOMIC_RELEASE);
        return true;
    }
};

#endif  // __linux__

struct PendingItem {
    plyfs_cas_prefetch_item_t req{};
    uint64_t file_size = 0;
    uint64_t expected_len = 0;
    uint64_t direct_read_len = 0;
    uint64_t actual_bytes = 0;
    int fd = -1;
    bool open_failed = false;
    bool completed = false;
    bool io_failed = false;
};

struct PendingBatch {
    uint64_t id = 0;
    uint64_t start_ns = 0;
    uint8_t *dst = nullptr;
    size_t dst_capacity = 0;
    plyfs_io_effective_path_t effective_path = PLYFS_IO_PATH_NONE;
    bool page_cache_bypassed = false;
    std::vector<PendingItem> items;
    std::vector<int> owned_fds;
    size_t next_to_submit = 0;
    size_t inflight = 0;
    bool pre_executed_sync = false;

    void close_owned_fds() {
#ifndef _WIN32
        for (int fd : owned_fds) {
            if (fd >= 0) ::close(fd);
        }
        owned_fds.clear();
        for (auto &it : items) it.fd = -1;
#endif
    }
};

bool verify_item_sha256(const PendingItem &it, const uint8_t *dst) {
    // Only full-blob reads (offset == 0 && actual_bytes == file_size) can match full blob CID
    if (it.req.offset != 0 || it.actual_bytes != it.file_size) {
        return true;
    }
    auto digest = sha256_raw(dst + it.req.dst_offset, static_cast<size_t>(it.actual_bytes));
    return digest.size() == 32 && std::memcmp(digest.data(), it.req.cid, 32) == 0;
}

void execute_sync_batch(PendingBatch &batch, bool use_direct) {
#ifdef _WIN32
    (void)use_direct;
    batch.effective_path = PLYFS_IO_PATH_PREAD_BUFFERED;
    batch.page_cache_bypassed = false;
    for (auto &it : batch.items) {
        if (it.open_failed) {
            it.io_failed = true;
            it.completed = true;
            continue;
        }
        // Windows path handled in submit_batch via Win32 ReadFile
        it.completed = true;
    }
#else
    batch.effective_path = use_direct ? PLYFS_IO_PATH_PREAD_DIRECT : PLYFS_IO_PATH_PREAD_BUFFERED;
    batch.page_cache_bypassed = use_direct;
    for (auto &it : batch.items) {
        if (it.open_failed || it.fd < 0) {
            it.io_failed = true;
            it.completed = true;
            continue;
        }
        uint64_t want = use_direct ? it.direct_read_len : it.expected_len;
        uint64_t done = 0;
        while (done < want) {
            ssize_t r = ::pread(it.fd,
                                batch.dst + it.req.dst_offset + done,
                                static_cast<size_t>(want - done),
                                static_cast<off_t>(it.req.offset + done));
            if (r < 0) {
                if (errno == EINTR) continue;
                it.io_failed = true;
                break;
            }
            if (r == 0) break;  // EOF
            done += static_cast<uint64_t>(r);
            if (done >= it.expected_len) break;
        }
        if (!it.io_failed) {
            it.actual_bytes = std::min(done, it.expected_len);
            if (it.actual_bytes < it.expected_len) {
                it.io_failed = true;
            }
        }
        it.completed = true;
    }
    batch.close_owned_fds();
#endif
    batch.pre_executed_sync = true;
}

}  // namespace

bool hex_to_cid32(const std::string &hex, uint8_t out_cid[32]) {
    if (hex.size() != 64 || !out_cid) return false;
    auto hex_val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0; i < 32; ++i) {
        int hi = hex_val(hex[2 * i]);
        int lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out_cid[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

}  // namespace plyfs_env

struct plyfs_cas_prefetch_ring {
    plyfs_env::fs::path store_root;
    uint32_t qd = 32;
    plyfs_io_mode_t mode = PLYFS_IO_MODE_AUTO;
    uint64_t next_batch_id = 1;
    std::map<uint64_t, std::unique_ptr<plyfs_env::PendingBatch>> pending;
#ifdef __linux__
    std::unique_ptr<plyfs_env::RawIoUring> uring;
#endif
};

extern "C" {

int plyfs_cas_prefetch_probe_uring(void) {
#ifdef __linux__
    struct io_uring_params params{};
    int fd = plyfs_env::sys_io_uring_setup(8, &params);
    if (fd >= 0) {
        ::close(fd);
        return 1;
    }
#endif
    return 0;
}

int plyfs_cas_prefetch_ring_open(const char *store_root,
                                 uint32_t qd,
                                 uint32_t mode,
                                 plyfs_cas_prefetch_ring_t **out_ring) {
    if (!store_root || store_root[0] == '\0' || !out_ring) return -EINVAL;
    if (mode > PLYFS_IO_MODE_DIRECT_PREAD) return -EINVAL;
    *out_ring = nullptr;

    auto ring = std::make_unique<plyfs_cas_prefetch_ring>();
    ring->store_root = plyfs_env::path_from_utf8(store_root);
    ring->qd = (qd == 0) ? 32U : std::min<uint32_t>(qd, 1024U);
    ring->mode = static_cast<plyfs_io_mode_t>(mode);

#ifdef __linux__
    // Hard guardrail: NEVER create io_uring for HOT_BUFFERED_PREAD or DIRECT_PREAD
    if (ring->mode == PLYFS_IO_MODE_AUTO || ring->mode == PLYFS_IO_MODE_COLD_DIRECT_URING) {
        auto u = std::make_unique<plyfs_env::RawIoUring>();
        if (u->init(ring->qd)) {
            ring->uring = std::move(u);
        }
    }
#endif

    *out_ring = ring.release();
    return 0;
}

int plyfs_cas_prefetch_submit_batch(plyfs_cas_prefetch_ring_t *ring,
                                    const plyfs_cas_prefetch_item_t *items,
                                    size_t count,
                                    uint8_t *dst_aligned_4k,
                                    size_t dst_capacity,
                                    uint64_t *out_batch_id) {
    if (!ring || !out_batch_id) return -EINVAL;
    if (count > 0 && (!items || !dst_aligned_4k)) return -EINVAL;

    auto batch = std::make_unique<plyfs_env::PendingBatch>();
    batch->id = ring->next_batch_id++;
    batch->start_ns = plyfs_env::monotonic_now_ns();
    batch->dst = dst_aligned_4k;
    batch->dst_capacity = dst_capacity;
    batch->items.resize(count);

    bool direct_compat = (count > 0) &&
                         plyfs_env::all_items_direct_compatible(items, count, dst_aligned_4k, dst_capacity);

    bool want_uring_direct = false;
    bool want_direct_pread = false;

    switch (ring->mode) {
    case PLYFS_IO_MODE_HOT_BUFFERED_PREAD:
        // Hard guardrail: NEVER route buffered hot reads through io_uring
        want_uring_direct = false;
        want_direct_pread = false;
        break;
    case PLYFS_IO_MODE_DIRECT_PREAD:
        want_direct_pread = direct_compat;
        break;
    case PLYFS_IO_MODE_COLD_DIRECT_URING:
#ifdef __linux__
        if (ring->uring && direct_compat) {
            want_uring_direct = true;
        } else {
            want_direct_pread = direct_compat;
        }
#else
        want_direct_pread = direct_compat;
#endif
        break;
    case PLYFS_IO_MODE_AUTO:
    default:
#ifdef __linux__
        // Auto-select O_DIRECT io_uring only for aligned cold batches (>= 2 chunks);
        // keep small/unaligned reads on synchronous pread.
        if (ring->uring && direct_compat && count >= 2) {
            want_uring_direct = true;
        }
#endif
        break;
    }

    bool use_direct = want_uring_direct || want_direct_pread;

    struct OpenedBlob {
        int fd = -1;
        uint64_t file_size = 0;
        bool failed = false;
    };
    std::map<std::string, OpenedBlob> cid_fd_cache;

    for (size_t i = 0; i < count; ++i) {
        auto &it = batch->items[i];
        it.req = items[i];
        std::string hex = plyfs_env::cid32_to_hex(it.req.cid);
        plyfs_env::fs::path blob_p = plyfs_env::cas_blob_path(ring->store_root, hex);

#ifdef _WIN32
        std::error_code ec;
        if (!plyfs_env::fs::is_regular_file(blob_p, ec)) {
            it.open_failed = true;
            continue;
        }
        it.file_size = plyfs_env::fs::file_size(blob_p, ec);
        if (ec || it.req.offset > it.file_size) {
            it.open_failed = true;
            continue;
        }
        uint64_t avail = it.file_size - it.req.offset;
        it.expected_len = (it.req.length == 0) ? avail : std::min(it.req.length, avail);
        if (it.req.dst_offset + it.expected_len > dst_capacity) {
            it.open_failed = true;
            continue;
        }
        std::string bytes = plyfs_env::read_file_bytes(blob_p);
        if (bytes.size() < it.req.offset + it.expected_len) {
            it.io_failed = true;
            continue;
        }
        if (it.expected_len > 0) {
            std::memcpy(dst_aligned_4k + it.req.dst_offset,
                        bytes.data() + it.req.offset,
                        static_cast<size_t>(it.expected_len));
        }
        it.actual_bytes = it.expected_len;
#else
        auto cached = cid_fd_cache.find(hex);
        OpenedBlob ob;
        if (cached != cid_fd_cache.end()) {
            ob = cached->second;
        } else {
            int flags = O_RDONLY | O_CLOEXEC;
#ifdef __linux__
            if (use_direct) flags |= O_DIRECT;
#endif
            int fd = ::open(blob_p.c_str(), flags);
#ifdef __linux__
            if (fd < 0 && use_direct && (errno == EINVAL || errno == EOPNOTSUPP)) {
                use_direct = false;
                want_uring_direct = false;
                want_direct_pread = false;
                fd = ::open(blob_p.c_str(), O_RDONLY | O_CLOEXEC);
            }
#endif
            if (fd < 0) {
                ob.failed = true;
            } else {
                struct stat st{};
                if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
                    ::close(fd);
                    ob.failed = true;
                } else {
                    ob.fd = fd;
                    ob.file_size = static_cast<uint64_t>(st.st_size);
                    batch->owned_fds.push_back(fd);
                }
            }
            cid_fd_cache.emplace(hex, ob);
        }
        if (ob.failed || ob.fd < 0 || it.req.offset > ob.file_size) {
            it.open_failed = true;
            continue;
        }
        it.file_size = ob.file_size;
        uint64_t avail = it.file_size - it.req.offset;
        it.expected_len = (it.req.length == 0) ? avail : std::min(it.req.length, avail);
        it.direct_read_len = use_direct ? plyfs_env::round_up_4k(it.expected_len) : it.expected_len;
        if (it.req.dst_offset + it.direct_read_len > dst_capacity) {
            it.open_failed = true;
            continue;
        }
        it.fd = ob.fd;
#endif
    }

#ifdef __linux__
    if (want_uring_direct && use_direct && ring->uring) {
        batch->effective_path = PLYFS_IO_PATH_URING_DIRECT;
        batch->page_cache_bypassed = true;
        uint32_t submitted_now = 0;
        while (batch->next_to_submit < batch->items.size() &&
               batch->inflight < ring->qd &&
               ring->uring->sq_space_avail() > 0) {
            size_t idx = batch->next_to_submit++;
            auto &it = batch->items[idx];
            if (it.open_failed || it.fd < 0) {
                it.io_failed = true;
                it.completed = true;
                continue;
            }
            if (it.expected_len == 0) {
                it.actual_bytes = 0;
                it.completed = true;
                continue;
            }
            uint64_t tag = (batch->id << 32) | static_cast<uint64_t>(idx);
            if (!ring->uring->enqueue_read(
                    it.fd,
                    batch->dst + it.req.dst_offset,
                    static_cast<uint32_t>(it.direct_read_len),
                    it.req.offset,
                    tag)) {
                --batch->next_to_submit;
                break;
            }
            ++batch->inflight;
            ++submitted_now;
        }
        if (submitted_now > 0) {
            int ret = ring->uring->submit(submitted_now, 0);
            if (ret < 0) {
                // Cleanup and fallback gracefully if io_uring_enter fails at runtime
                batch->close_owned_fds();
                return -errno;
            }
        }
    } else {
        plyfs_env::execute_sync_batch(*batch, use_direct);
    }
#else
    plyfs_env::execute_sync_batch(*batch, use_direct);
#endif

    uint64_t bid = batch->id;
    ring->pending[bid] = std::move(batch);
    *out_batch_id = bid;
    return 0;
}

int plyfs_cas_prefetch_wait_batch(plyfs_cas_prefetch_ring_t *ring,
                                  uint64_t batch_id,
                                  int verify_sha256,
                                  plyfs_cas_prefetch_receipt_t *out_receipt) {
    if (!ring) return -EINVAL;
    auto it_map = ring->pending.find(batch_id);
    if (it_map == ring->pending.end()) return -ENOENT;

    std::unique_ptr<plyfs_env::PendingBatch> batch = std::move(it_map->second);
    ring->pending.erase(it_map);

#ifdef __linux__
    if (!batch->pre_executed_sync && ring->uring) {
        while (batch->inflight > 0 || batch->next_to_submit < batch->items.size()) {
            uint32_t newly_submitted = 0;
            while (batch->next_to_submit < batch->items.size() &&
                   batch->inflight < ring->qd &&
                   ring->uring->sq_space_avail() > 0) {
                size_t idx = batch->next_to_submit++;
                auto &item = batch->items[idx];
                if (item.open_failed || item.fd < 0) {
                    item.io_failed = true;
                    item.completed = true;
                    continue;
                }
                if (item.expected_len == 0) {
                    item.actual_bytes = 0;
                    item.completed = true;
                    continue;
                }
                uint64_t tag = (batch->id << 32) | static_cast<uint64_t>(idx);
                if (!ring->uring->enqueue_read(
                        item.fd,
                        batch->dst + item.req.dst_offset,
                        static_cast<uint32_t>(item.direct_read_len),
                        item.req.offset,
                        tag)) {
                    --batch->next_to_submit;
                    break;
                }
                ++batch->inflight;
                ++newly_submitted;
            }

            if (batch->inflight == 0) break;

            uint32_t min_wait = (batch->inflight >= 8 && batch->next_to_submit < batch->items.size()) ? static_cast<uint32_t>(batch->inflight / 2) : static_cast<uint32_t>(batch->inflight);
            int ret = ring->uring->submit(newly_submitted, min_wait);
            if (ret < 0) {
                batch->close_owned_fds();
                return -errno;
            }

            uint64_t user_data = 0;
            int32_t res = 0;
            while (ring->uring->pop_cqe(user_data, res)) {
                uint64_t cqe_bid = user_data >> 32;
                size_t idx = static_cast<size_t>(user_data & 0xFFFFFFFFULL);
                if (cqe_bid == batch->id && idx < batch->items.size()) {
                    auto &item = batch->items[idx];
                    if (res < 0) {
                        item.io_failed = true;
                    } else {
                        item.actual_bytes = std::min<uint64_t>(static_cast<uint64_t>(res), item.expected_len);
                        if (item.actual_bytes < item.expected_len) {
                            item.io_failed = true;
                        }
                    }
                    // shared fd closed when batch finishes
                    item.completed = true;
                    if (batch->inflight > 0) --batch->inflight;
                } else {
                    // Belongs to another double-buffered batch in the same ring
                    auto other_it = ring->pending.find(cqe_bid);
                    if (other_it != ring->pending.end() && idx < other_it->second->items.size()) {
                        auto &oitem = other_it->second->items[idx];
                        if (res < 0) {
                            oitem.io_failed = true;
                        } else {
                            oitem.actual_bytes =
                                std::min<uint64_t>(static_cast<uint64_t>(res), oitem.expected_len);
                            if (oitem.actual_bytes < oitem.expected_len) {
                                oitem.io_failed = true;
                            }
                        }
                        // shared fd closed when other batch finishes
                        oitem.completed = true;
                        if (other_it->second->inflight > 0) --other_it->second->inflight;
                    }
                }
            }
        }
    }
#endif

    batch->close_owned_fds();

    plyfs_cas_prefetch_receipt_t receipt{};
    receipt.submitted = static_cast<uint32_t>(batch->items.size());
    receipt.effective_path = static_cast<uint32_t>(batch->effective_path);
    receipt.page_cache_bypassed = batch->page_cache_bypassed ? 1U : 0U;

    for (const auto &item : batch->items) {
        if (item.io_failed || item.open_failed || !item.completed) {
            ++receipt.failed;
            continue;
        }
        if (verify_sha256 && !plyfs_env::verify_item_sha256(item, batch->dst)) {
            ++receipt.verify_failures;
            ++receipt.failed;
            continue;
        }
        ++receipt.completed;
        receipt.bytes_read += item.actual_bytes;
    }

    uint64_t end_ns = plyfs_env::monotonic_now_ns();
    receipt.elapsed_ns = (end_ns >= batch->start_ns) ? (end_ns - batch->start_ns) : 0;

    if (out_receipt) *out_receipt = receipt;
    if (receipt.verify_failures > 0) return -EBADMSG;
    if (receipt.failed > 0) return -EIO;
    return 0;
}

void plyfs_cas_prefetch_ring_close(plyfs_cas_prefetch_ring_t *ring) {
    if (!ring) return;
#ifndef _WIN32
    for (auto &kv : ring->pending) {
        kv.second->close_owned_fds();
    }
#endif
    delete ring;
}

int plyfs_cas_prefetch_batch(const char *store_root,
                             const plyfs_cas_prefetch_item_t *items,
                             size_t count,
                             uint8_t *dst_aligned_4k,
                             size_t dst_capacity,
                             uint32_t qd,
                             uint32_t mode,
                             int verify_sha256,
                             plyfs_cas_prefetch_receipt_t *out_receipt) {
    plyfs_cas_prefetch_ring_t *ring = nullptr;
    int rc = plyfs_cas_prefetch_ring_open(store_root, qd, mode, &ring);
    if (rc != 0) return rc;
    uint64_t bid = 0;
    rc = plyfs_cas_prefetch_submit_batch(ring, items, count, dst_aligned_4k, dst_capacity, &bid);
    if (rc == 0) {
        rc = plyfs_cas_prefetch_wait_batch(ring, bid, verify_sha256, out_receipt);
    }
    plyfs_cas_prefetch_ring_close(ring);
    return rc;
}

}  // extern "C"

namespace plyfs_env {

int cas_prefetch_batch_cpp(const fs::path &store_root,
                           const std::vector<plyfs_cas_prefetch_item_t> &items,
                           uint8_t *dst_aligned_4k,
                           size_t dst_capacity,
                           uint32_t qd,
                           plyfs_io_mode_t mode,
                           bool verify_sha256,
                           plyfs_cas_prefetch_receipt_t *out_receipt) {
    return plyfs_cas_prefetch_batch(path_utf8(store_root).c_str(),
                                    items.empty() ? nullptr : items.data(),
                                    items.size(),
                                    dst_aligned_4k,
                                    dst_capacity,
                                    qd,
                                    static_cast<uint32_t>(mode),
                                    verify_sha256 ? 1 : 0,
                                    out_receipt);
}

}  // namespace plyfs_env
