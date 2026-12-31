/**
 * @file shm_accel_server.cpp
 *
 * Tier 3 SHM-L1/L2 Shared-Memory Acceleration Server + Tier 0 PLYSHM_WS_V1 handler.
 */

#include "shm_accel_server.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace plyfs_fuse {

namespace {

inline void futex_wait_u32(std::atomic<uint32_t> *addr, uint32_t expected) noexcept {
    ::syscall(SYS_futex, reinterpret_cast<uint32_t *>(addr), FUTEX_WAIT, expected, nullptr, nullptr, 0);
}

inline void futex_wake_u32(std::atomic<uint32_t> *addr, int count) noexcept {
    ::syscall(SYS_futex, reinterpret_cast<uint32_t *>(addr), FUTEX_WAKE, count, nullptr, nullptr, 0);
}

inline void cpu_pause() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__)
    asm volatile("yield" ::: "memory");
#endif
}

inline void fill_slot_stat(plyfs_shm::L2Slot &slot, const struct stat &st) noexcept {
    slot.st_size = st.st_size;
    slot.st_mtime_sec = st.st_mtim.tv_sec;
    slot.st_mtime_nsec = st.st_mtim.tv_nsec;
    slot.st_mode = st.st_mode;
    slot.st_nlink = static_cast<uint32_t>(st.st_nlink);
    slot.st_uid = st.st_uid;
    slot.st_gid = st.st_gid;
}

inline bool is_safe_snapshot_name(const std::string &name) noexcept {
    if (name.empty() || name.size() > 128 || name == "." || name == "..") {
        return false;
    }
    for (char c : name) {
        if (c == '/' || c == '\\' || c == '\0') {
            return false;
        }
    }
    return true;
}

} // namespace

ShmAccelServer::ShmAccelServer(OverlayStore *store,
                               std::string shm_path,
                               InvalidateFn invalidate_fn)
    : store_(store),
      shm_path_(std::move(shm_path)),
      invalidate_fn_(std::move(invalidate_fn)) {}

ShmAccelServer::~ShmAccelServer() {
    stop();
}

bool ShmAccelServer::start(std::string *err_out) {
    if (!store_ || shm_path_.empty()) {
        if (err_out) *err_out = "invalid store or shm_path";
        return false;
    }

    const plyfs_shm::ShmLayout lay = plyfs_shm::compute_layout();
    total_size_ = lay.total_size;

    ::unlink(shm_path_.c_str());
    shm_fd_ = ::open(shm_path_.c_str(), O_CREAT | O_RDWR | O_EXCL | O_CLOEXEC, 0600);
    if (shm_fd_ < 0) {
        if (err_out) *err_out = std::string("open shm failed: ") + std::strerror(errno);
        return false;
    }
    if (::fchmod(shm_fd_, 0600) != 0) {
        // best-effort; already opened with 0600
    }
    if (::ftruncate(shm_fd_, static_cast<off_t>(total_size_)) != 0) {
        if (err_out) *err_out = std::string("ftruncate shm failed: ") + std::strerror(errno);
        ::close(shm_fd_);
        shm_fd_ = -1;
        ::unlink(shm_path_.c_str());
        return false;
    }

    base_ = ::mmap(nullptr, static_cast<size_t>(total_size_), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd_, 0);
    if (base_ == MAP_FAILED) {
        base_ = nullptr;
        if (err_out) *err_out = std::string("mmap shm failed: ") + std::strerror(errno);
        ::close(shm_fd_);
        shm_fd_ = -1;
        ::unlink(shm_path_.c_str());
        return false;
    }

    auto *raw = static_cast<uint8_t *>(base_);
    hdr_ = reinterpret_cast<plyfs_shm::ShmHeader *>(raw);
    l1_slots_ = reinterpret_cast<plyfs_shm::L1Slot *>(raw + lay.l1_slots_offset);
    l1_arena_ = raw + lay.l1_arena_offset;
    auto *l2_ctl = reinterpret_cast<plyfs_shm::L2RingControl *>(raw + lay.l2_offset);
    l2_slots_ = reinterpret_cast<plyfs_shm::L2Slot *>(raw + lay.l2_slots_offset);

    std::memset(static_cast<void *>(hdr_), 0, sizeof(*hdr_));
    std::memset(static_cast<void *>(l2_ctl), 0, sizeof(*l2_ctl));

    hdr_->magic = plyfs_shm::kShmMagic;
    hdr_->version = plyfs_shm::kShmVersion;
    hdr_->server_pid = static_cast<uint32_t>(::getpid());
    hdr_->l1_slot_count = plyfs_shm::kL1SlotCount;
    hdr_->l2_slot_count = plyfs_shm::kL2SlotCount;
    hdr_->l1_slots_offset = lay.l1_slots_offset;
    hdr_->l1_arena_offset = lay.l1_arena_offset;
    hdr_->l1_arena_size = plyfs_shm::kL1ArenaSize;
    hdr_->l2_offset = lay.l2_offset;
    hdr_->l2_slots_offset = lay.l2_slots_offset;
    hdr_->total_size = lay.total_size;
    hdr_->epoch.store(1, std::memory_order_relaxed);
    hdr_->l1_arena_head.store(0, std::memory_order_relaxed);

    stop_req_.store(false, std::memory_order_relaxed);
    running_.store(true, std::memory_order_release);
    hdr_->ready.store(1, std::memory_order_release);

    if (!ws_cfg_.manifest_path.empty()) {
        ws_cfg_.manifest.version = plyfs_ws::kWsManifestVersion;
        ws_cfg_.manifest.shm_ring_path = shm_path_;
        ws_cfg_.manifest.generation = hdr_->epoch.load(std::memory_order_relaxed);
        if (store_->is_slab_upper()) {
            ws_cfg_.manifest.flags |= plyfs_ws::kWsFlagSlabJournalDiff;
        }
        if (!ws_cfg_.manifest.scratch_dirs.empty()) {
            ws_cfg_.manifest.flags |= plyfs_ws::kWsFlagScratchExcluded;
        }
        if (!plyfs_ws::write_workspace_shm_manifest_atomic(
                ws_cfg_.manifest_path, ws_cfg_.manifest, err_out)) {
            stop();
            return false;
        }
        manifest_written_ = true;
    }

    worker_ = std::thread([this]() { worker_loop(); });
    return true;
}

void ShmAccelServer::stop() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    stop_req_.store(true, std::memory_order_release);
    if (hdr_) {
        hdr_->ready.store(0, std::memory_order_release);
        auto *raw = static_cast<uint8_t *>(base_);
        auto *l2_ctl = reinterpret_cast<plyfs_shm::L2RingControl *>(raw + hdr_->l2_offset);
        l2_ctl->doorbell.fetch_add(1, std::memory_order_release);
        futex_wake_u32(&l2_ctl->doorbell, 64);
    }
    if (worker_.joinable()) {
        worker_.join();
    }
    if (manifest_written_ && !ws_cfg_.manifest_path.empty()) {
        ::unlink(ws_cfg_.manifest_path.c_str());
        manifest_written_ = false;
    }
    if (base_) {
        ::munmap(base_, static_cast<size_t>(total_size_));
        base_ = nullptr;
    }
    hdr_ = nullptr;
    l1_slots_ = nullptr;
    l1_arena_ = nullptr;
    l2_slots_ = nullptr;
    if (shm_fd_ >= 0) {
        ::close(shm_fd_);
        shm_fd_ = -1;
    }
    if (!shm_path_.empty()) {
        ::unlink(shm_path_.c_str());
    }
}

uint32_t ShmAccelServer::l1_alloc_arena_locked(size_t bytes) {
    const size_t aligned = (bytes + 7u) & ~static_cast<size_t>(7u);
    uint64_t head = hdr_->l1_arena_head.load(std::memory_order_relaxed);
    if (head + aligned > plyfs_shm::kL1ArenaSize) {
        l1_reset_locked();
        head = 0;
    }
    hdr_->l1_arena_head.store(head + aligned, std::memory_order_release);
    return static_cast<uint32_t>(head);
}

void ShmAccelServer::l1_reset_locked() {
    hdr_->epoch.fetch_add(1, std::memory_order_acq_rel);
    for (uint32_t i = 0; i < plyfs_shm::kL1SlotCount; ++i) {
        auto &s = l1_slots_[i];
        const uint32_t seq = s.seq.load(std::memory_order_relaxed);
        s.seq.store(seq + 1, std::memory_order_release);
        s.flags = 0;
        s.hash = 0;
        s.path_len = 0;
        s.data_len = 0;
        s.seq.store(seq + 2, std::memory_order_release);
    }
    hdr_->l1_arena_head.store(0, std::memory_order_release);
    hdr_->epoch.fetch_add(1, std::memory_order_acq_rel);
}

void ShmAccelServer::l1_put_stat(const std::string &path,
                                 const struct stat &st,
                                 const void *data,
                                 size_t data_len) {
    if (!hdr_ || path.empty() || path.size() > plyfs_shm::kMaxPathBytes) return;
    if (data_len > plyfs_shm::kMaxInlineDataBytes) {
        data = nullptr;
        data_len = 0;
    }
    std::lock_guard<std::mutex> lk(l1_mu_);
    const uint64_t h = plyfs_shm::fnv1a_hash64(path.data(), path.size());
    const uint32_t idx = static_cast<uint32_t>(h) & plyfs_shm::kL1SlotMask;

    // Linear probe up to 8 slots for matching path or empty slot, else overwrite primary slot
    uint32_t target = idx;
    for (uint32_t probe = 0; probe < 8; ++probe) {
        const uint32_t cur = (idx + probe) & plyfs_shm::kL1SlotMask;
        const auto &s = l1_slots_[cur];
        if (s.flags == 0) {
            target = cur;
            break;
        }
        if (s.hash == h && s.path_len == path.size() &&
            std::memcmp(l1_arena_ + s.path_off, path.data(), path.size()) == 0) {
            target = cur;
            break;
        }
    }

    const uint32_t path_off = l1_alloc_arena_locked(path.size());
    std::memcpy(l1_arena_ + path_off, path.data(), path.size());
    uint32_t data_off = 0;
    if (data && data_len > 0) {
        data_off = l1_alloc_arena_locked(data_len);
        std::memcpy(l1_arena_ + data_off, data, data_len);
    }

    auto &slot = l1_slots_[target];
    const uint32_t seq = slot.seq.load(std::memory_order_relaxed);
    slot.seq.store(seq + 1, std::memory_order_release); // odd = writing

    uint32_t flags = plyfs_shm::kL1FlagPresent;
    if (S_ISDIR(st.st_mode)) flags |= plyfs_shm::kL1FlagIsDir;
    if (data != nullptr && S_ISREG(st.st_mode) && static_cast<uint64_t>(st.st_size) == data_len) {
        flags |= plyfs_shm::kL1FlagHasData;
    }
    slot.flags = flags;
    slot.hash = h;
    slot.path_off = path_off;
    slot.path_len = static_cast<uint16_t>(path.size());
    slot.data_off = data_off;
    slot.data_len = static_cast<uint32_t>(data_len);
    slot.mode = st.st_mode;
    slot.nlink = static_cast<uint32_t>(st.st_nlink);
    slot.uid = st.st_uid;
    slot.gid = st.st_gid;
    slot.size = st.st_size;
    slot.mtime_sec = st.st_mtim.tv_sec;
    slot.mtime_nsec = st.st_mtim.tv_nsec;

    slot.seq.store(seq + 2, std::memory_order_release); // even = valid
}

void ShmAccelServer::l1_put_negative(const std::string &path) {
    if (!hdr_ || path.empty() || path.size() > plyfs_shm::kMaxPathBytes) return;
    std::lock_guard<std::mutex> lk(l1_mu_);
    const uint64_t h = plyfs_shm::fnv1a_hash64(path.data(), path.size());
    const uint32_t idx = static_cast<uint32_t>(h) & plyfs_shm::kL1SlotMask;

    uint32_t target = idx;
    for (uint32_t probe = 0; probe < 8; ++probe) {
        const uint32_t cur = (idx + probe) & plyfs_shm::kL1SlotMask;
        const auto &s = l1_slots_[cur];
        if (s.flags == 0 ||
            (s.hash == h && s.path_len == path.size() &&
             std::memcmp(l1_arena_ + s.path_off, path.data(), path.size()) == 0)) {
            target = cur;
            break;
        }
    }

    const uint32_t path_off = l1_alloc_arena_locked(path.size());
    std::memcpy(l1_arena_ + path_off, path.data(), path.size());

    auto &slot = l1_slots_[target];
    const uint32_t seq = slot.seq.load(std::memory_order_relaxed);
    slot.seq.store(seq + 1, std::memory_order_release);
    slot.flags = plyfs_shm::kL1FlagNegative;
    slot.hash = h;
    slot.path_off = path_off;
    slot.path_len = static_cast<uint16_t>(path.size());
    slot.data_off = 0;
    slot.data_len = 0;
    slot.size = 0;
    slot.seq.store(seq + 2, std::memory_order_release);
}

void ShmAccelServer::l1_invalidate_locked(const std::string &path) {
    if (!hdr_ || path.empty()) return;
    const uint64_t h = plyfs_shm::fnv1a_hash64(path.data(), path.size());
    const uint32_t idx = static_cast<uint32_t>(h) & plyfs_shm::kL1SlotMask;
    for (uint32_t probe = 0; probe < 8; ++probe) {
        const uint32_t cur = (idx + probe) & plyfs_shm::kL1SlotMask;
        auto &s = l1_slots_[cur];
        if (s.flags != 0 && s.hash == h && s.path_len == path.size() &&
            std::memcmp(l1_arena_ + s.path_off, path.data(), path.size()) == 0) {
            const uint32_t seq = s.seq.load(std::memory_order_relaxed);
            s.seq.store(seq + 1, std::memory_order_release);
            s.flags = 0;
            s.hash = 0;
            s.path_len = 0;
            s.data_len = 0;
            s.seq.store(seq + 2, std::memory_order_release);
        }
    }
}

void ShmAccelServer::invalidate_path(const std::string &fuse_path) {
    if (!hdr_) return;
    std::lock_guard<std::mutex> lk(l1_mu_);
    l1_invalidate_locked(fuse_path);
    hdr_->epoch.fetch_add(1, std::memory_order_release);
}

void ShmAccelServer::invalidate_all() {
    if (!hdr_) return;
    std::lock_guard<std::mutex> lk(l1_mu_);
    l1_reset_locked();
}

bool ShmAccelServer::handle_ws_l2_slot(plyfs_shm::L2Slot &slot, const std::string &path1) {
    const uint32_t op = slot.op;
    auto do_rollback = [&](const std::string &snap_name) -> int {
        if (ws_cfg_.before_snapshot_or_rollback) {
            ws_cfg_.before_snapshot_or_rollback();
        }
        std::vector<OverlayStore::UpperDirtyEntry> before_dirty;
        if (invalidate_fn_) {
            store_->list_upper_dirty(&before_dirty, 65536);
        }
        const int r = store_->rollback_snapshot(ws_cfg_.snapshots_dir, snap_name);
        if (r != 0) {
            return r;
        }
        invalidate_all();
        if (invalidate_fn_) {
            std::vector<OverlayStore::UpperDirtyEntry> after_dirty;
            store_->list_upper_dirty(&after_dirty, 65536);
            std::vector<std::string> inv_vec;
            inv_vec.reserve(1 + before_dirty.size() + after_dirty.size());
            inv_vec.push_back("/");
            auto append_dirty = [&](const std::vector<OverlayStore::UpperDirtyEntry> &entries) {
                for (const auto &e : entries) {
                    if (e.path.empty()) continue;
                    std::string p = (e.path[0] == '/') ? e.path : ("/" + e.path);
                    inv_vec.push_back(p);
                    if (e.kind == 'W' && p.size() > 3 &&
                        p.compare(p.size() - 3, 3, ".wh") == 0) {
                        inv_vec.push_back(p.substr(0, p.size() - 3));
                    }
                }
            };
            append_dirty(before_dirty);
            append_dirty(after_dirty);
            invalidate_fn_(inv_vec);
        }
        return 0;
    };

    if (op == plyfs_shm::kL2OpWsFork) {
        if (ws_cfg_.snapshots_dir.empty()) {
            slot.err = ENOSYS;
            return true;
        }
        const std::string name = path1.empty() ? std::string("__ws_base__") : path1;
        if (!is_safe_snapshot_name(name)) {
            slot.err = EINVAL;
            return true;
        }
        if (ws_cfg_.before_snapshot_or_rollback) {
            ws_cfg_.before_snapshot_or_rollback();
        }
        const int r = store_->create_snapshot(ws_cfg_.snapshots_dir, name);
        if (r != 0) {
            slot.err = -r;
        } else {
            const uint64_t ep = hdr_->epoch.fetch_add(1, std::memory_order_release) + 1;
            slot.st_size = static_cast<int64_t>(ep);
        }
        return true;
    }
    if (op == plyfs_shm::kL2OpWsCheckpoint) {
        if (ws_cfg_.snapshots_dir.empty()) {
            slot.err = ENOSYS;
            return true;
        }
        if (!is_safe_snapshot_name(path1)) {
            slot.err = EINVAL;
            return true;
        }
        if (ws_cfg_.before_snapshot_or_rollback) {
            ws_cfg_.before_snapshot_or_rollback();
        }
        const int r = store_->create_snapshot(ws_cfg_.snapshots_dir, path1);
        if (r != 0) {
            slot.err = -r;
        } else {
            const uint64_t ep = hdr_->epoch.fetch_add(1, std::memory_order_release) + 1;
            slot.st_size = static_cast<int64_t>(ep);
        }
        return true;
    }
    if (op == plyfs_shm::kL2OpWsRollback) {
        if (ws_cfg_.snapshots_dir.empty()) {
            slot.err = ENOSYS;
            return true;
        }
        if (!is_safe_snapshot_name(path1)) {
            slot.err = EINVAL;
            return true;
        }
        const int r = do_rollback(path1);
        if (r != 0) {
            slot.err = -r;
        } else {
            slot.st_size = static_cast<int64_t>(hdr_->epoch.load(std::memory_order_acquire));
        }
        return true;
    }
    if (op == plyfs_shm::kL2OpWsDiff) {
        std::vector<OverlayStore::UpperDirtyEntry> dirty;
        const int r = store_->list_upper_dirty(&dirty, 4096);
        if (r != 0) {
            slot.err = -r;
            return true;
        }
        auto lower = store_->current_lower();
        std::vector<plyfs_ws::WorkspaceDeltaEntryData> entries;
        entries.reserve(dirty.size());
        for (const auto &d : dirty) {
            if (d.kind == 'D' || d.kind == 'O') {
                continue;
            }
            std::string rel;
            if (!plyfs_ws::normalize_fuse_rel_path(d.path, &rel)) {
                continue;
            }
            plyfs_ws::WorkspaceDeltaEntryData e;
            e.rel_path = std::move(rel);
            if (d.kind == 'W') {
                if (e.rel_path.size() > 3 &&
                    e.rel_path.compare(e.rel_path.size() - 3, 3, ".wh") == 0) {
                    e.rel_path.resize(e.rel_path.size() - 3);
                }
                if (!plyfs_ws::is_safe_rel_path(e.rel_path)) {
                    continue;
                }
                e.kind = plyfs_ws::kWsDeltaDeleted;
                e.size = 0;
                e.mtime_secs = 0;
                e.mtime_nanos = 0;
            } else {
                const std::string fuse_p = "/" + e.rel_path;
                struct stat lower_st{};
                const bool in_lower = (lower != nullptr && lower->stat_path(fuse_p.c_str(), &lower_st) == 0);
                e.kind = in_lower ? plyfs_ws::kWsDeltaModified : plyfs_ws::kWsDeltaAdded;
                e.size = d.bytes;
                struct stat cur_st{};
                if (store_->stat_path(fuse_p.c_str(), &cur_st) == 0) {
                    e.size = static_cast<uint64_t>(cur_st.st_size);
                    e.mtime_secs = static_cast<uint64_t>(cur_st.st_mtim.tv_sec);
                    e.mtime_nanos = static_cast<uint32_t>(cur_st.st_mtim.tv_nsec);
                }
            }
            entries.push_back(std::move(e));
        }

        std::vector<uint8_t> encoded;
        if (!plyfs_ws::encode_pwsd_delta_batch(entries, &encoded)) {
            slot.err = EIO;
            return true;
        }
        if (encoded.size() > plyfs_shm::kMaxInlineDataBytes) {
            slot.err = EFBIG;
            slot.st_size = static_cast<int64_t>(entries.size());
            return true;
        }
        std::memcpy(slot.data, encoded.data(), encoded.size());
        slot.data_len = static_cast<uint32_t>(encoded.size());
        slot.st_size = static_cast<int64_t>(entries.size());
        return true;
    }
    if (op == plyfs_shm::kL2OpWsApply) {
        // Lower source is strictly read-only inside OverlayStore; host apply is
        // orchestrated by the caller after reading PWSD deltas via WS_DIFF.
        slot.err = EOPNOTSUPP;
        return true;
    }
    if (op == plyfs_shm::kL2OpWsDiscard) {
        if (ws_cfg_.snapshots_dir.empty()) {
            slot.err = ENOSYS;
            return true;
        }
        if (!path1.empty()) {
            if (!is_safe_snapshot_name(path1)) {
                slot.err = EINVAL;
                return true;
            }
            const int r = store_->delete_snapshot(ws_cfg_.snapshots_dir, path1);
            if (r != 0) slot.err = -r;
        } else {
            const int r = do_rollback("__ws_base__");
            if (r != 0) {
                slot.err = -r;
            } else {
                slot.st_size = static_cast<int64_t>(hdr_->epoch.load(std::memory_order_acquire));
            }
        }
        return true;
    }
    return false;
}

void ShmAccelServer::handle_l2_slot(plyfs_shm::L2Slot &slot) {
    const uint32_t op = slot.op;
    const size_t p1_len = (slot.path1_len <= plyfs_shm::kMaxPathBytes) ? slot.path1_len : plyfs_shm::kMaxPathBytes;
    const size_t p2_len = (slot.path2_len <= plyfs_shm::kMaxPathBytes) ? slot.path2_len : plyfs_shm::kMaxPathBytes;
    std::string path1(slot.path1, p1_len);
    std::string path2(slot.path2, p2_len);

    slot.err = 0;
    if (op == plyfs_shm::kL2OpStat) {
        struct stat st{};
        const int r = store_->stat_path(path1.c_str(), &st);
        if (r == 0) {
            fill_slot_stat(slot, st);
            l1_put_stat(path1, st, nullptr, 0);
        } else {
            slot.err = -r;
            if (slot.err == ENOENT) {
                l1_put_negative(path1);
            }
        }
    } else if (op == plyfs_shm::kL2OpReadFile) {
        struct stat st{};
        const int sr = store_->stat_path(path1.c_str(), &st);
        if (sr != 0) {
            slot.err = -sr;
            if (slot.err == ENOENT) l1_put_negative(path1);
        } else if (!S_ISREG(st.st_mode)) {
            slot.err = EISDIR;
        } else if (static_cast<uint64_t>(st.st_size) > plyfs_shm::kMaxInlineDataBytes) {
            slot.err = EFBIG; // client falls back to FUSE for >64 KiB
        } else {
            uint64_t h = 0;
            const int or_rc = store_->open_file(path1.c_str(), O_RDONLY, &h);
            if (or_rc != 0) {
                slot.err = -or_rc;
            } else {
                const size_t want = static_cast<size_t>(st.st_size);
                ssize_t n = 0;
                if (want > 0) {
                    n = store_->pread_handle(h, slot.data, want, 0);
                }
                store_->release_handle(h);
                if (n < 0) {
                    slot.err = static_cast<int>(-n);
                } else {
                    slot.data_len = static_cast<uint32_t>(n);
                    fill_slot_stat(slot, st);
                    l1_put_stat(path1, st, slot.data, static_cast<size_t>(n));
                }
            }
        }
    } else if (op == plyfs_shm::kL2OpWriteFile) {
        if (!ws_cfg_.snapshots_dir.empty()) {
            const int ck_rc = store_->maybe_auto_checkpoint_for_write_ask(
                plyfs::security::MutationOp::Create, path1.c_str(), ws_cfg_.snapshots_dir);
            if (ck_rc != 0) {
                slot.err = -ck_rc;
                slot.state.store(plyfs_shm::kL2StateDone, std::memory_order_release);
                futex_wake_u32(&slot.state, 1);
                return;
            }
        }
        const size_t wlen = (slot.data_len <= plyfs_shm::kMaxInlineDataBytes) ? slot.data_len : 0;
        const mode_t mode = (slot.arg_mode != 0) ? static_cast<mode_t>(slot.arg_mode & 07777u) : 0644;
        uint64_t h = 0;
        const int cr = store_->create_file(path1.c_str(), mode, O_CREAT | O_RDWR | O_TRUNC, &h);
        if (cr != 0) {
            slot.err = -cr;
        } else {
            ssize_t wn = 0;
            if (wlen > 0) {
                wn = store_->pwrite_handle(h, slot.data, wlen, 0);
            }
            store_->release_handle(h);
            if (wn < 0) {
                slot.err = static_cast<int>(-wn);
            } else {
                struct stat st{};
                if (store_->stat_path(path1.c_str(), &st) == 0) {
                    fill_slot_stat(slot, st);
                    l1_put_stat(path1, st, slot.data, static_cast<size_t>(wn));
                } else {
                    invalidate_path(path1);
                }
                hdr_->epoch.fetch_add(1, std::memory_order_release);
                if (invalidate_fn_) {
                    invalidate_fn_({path1});
                }
            }
        }
    } else if (op == plyfs_shm::kL2OpUnlink) {
        const int r = store_->unlink_path(path1.c_str());
        if (r != 0) {
            slot.err = -r;
        } else {
            l1_put_negative(path1);
            hdr_->epoch.fetch_add(1, std::memory_order_release);
            if (invalidate_fn_) {
                invalidate_fn_({path1});
            }
        }
    } else if (op == plyfs_shm::kL2OpRename) {
        if (!ws_cfg_.snapshots_dir.empty()) {
            const int ck_rc = store_->maybe_auto_checkpoint_for_write_ask(
                plyfs::security::MutationOp::Rename, path2.c_str(), ws_cfg_.snapshots_dir);
            if (ck_rc != 0) {
                slot.err = -ck_rc;
                slot.state.store(plyfs_shm::kL2StateDone, std::memory_order_release);
                futex_wake_u32(&slot.state, 1);
                return;
            }
        }
        const int r = store_->rename_path(path1.c_str(), path2.c_str(), slot.arg_flags);
        if (r != 0) {
            slot.err = -r;
        } else {
            {
                std::lock_guard<std::mutex> lk(l1_mu_);
                l1_invalidate_locked(path1);
                l1_invalidate_locked(path2);
                hdr_->epoch.fetch_add(1, std::memory_order_release);
            }
            if (invalidate_fn_) {
                invalidate_fn_({path1, path2});
            }
        }
    } else if (op == plyfs_shm::kL2OpMkdir) {
        const mode_t mode = (slot.arg_mode != 0) ? static_cast<mode_t>(slot.arg_mode & 07777u) : 0755;
        const int r = store_->mkdir_path(path1.c_str(), mode);
        if (r != 0) {
            slot.err = -r;
        } else {
            struct stat st{};
            if (store_->stat_path(path1.c_str(), &st) == 0) {
                fill_slot_stat(slot, st);
                l1_put_stat(path1, st, nullptr, 0);
            }
            hdr_->epoch.fetch_add(1, std::memory_order_release);
            if (invalidate_fn_) {
                invalidate_fn_({path1});
            }
        }
    } else if (op == plyfs_shm::kL2OpRmdir) {
        const int r = store_->rmdir_path(path1.c_str());
        if (r != 0) {
            slot.err = -r;
        } else {
            l1_put_negative(path1);
            hdr_->epoch.fetch_add(1, std::memory_order_release);
            if (invalidate_fn_) {
                invalidate_fn_({path1});
            }
        }
    } else if (!handle_ws_l2_slot(slot, path1)) {
        slot.err = ENOSYS;
    }

    slot.state.store(plyfs_shm::kL2StateDone, std::memory_order_release);
    futex_wake_u32(&slot.state, 1);
}

void ShmAccelServer::worker_loop() {
    auto *raw = static_cast<uint8_t *>(base_);
    auto *l2_ctl = reinterpret_cast<plyfs_shm::L2RingControl *>(raw + hdr_->l2_offset);

    uint32_t idle_spins = 0;
    while (!stop_req_.load(std::memory_order_acquire)) {
        bool did_work = false;
        for (uint32_t i = 0; i < plyfs_shm::kL2SlotCount; ++i) {
            auto &slot = l2_slots_[i];
            if (slot.state.load(std::memory_order_acquire) == plyfs_shm::kL2StateSubmitted) {
                l2_ctl->total_requests.fetch_add(1, std::memory_order_relaxed);
                handle_l2_slot(slot);
                did_work = true;
            }
        }
        if (did_work) {
            idle_spins = 0;
            continue;
        }
        // Adaptive spin (~150us) for ultra-low-latency bursts, then futex sleep (0% idle CPU).
        if (++idle_spins < 4000u) {
            cpu_pause();
            continue;
        }
        const uint32_t db = l2_ctl->doorbell.load(std::memory_order_acquire);
        l2_ctl->server_sleeping.store(1, std::memory_order_release);
        // Re-check all slots after advertising sleep to avoid lost wakeup.
        bool any_pending = false;
        for (uint32_t i = 0; i < plyfs_shm::kL2SlotCount; ++i) {
            if (l2_slots_[i].state.load(std::memory_order_acquire) == plyfs_shm::kL2StateSubmitted) {
                any_pending = true;
                break;
            }
        }
        if (!any_pending && !stop_req_.load(std::memory_order_acquire)) {
            futex_wait_u32(&l2_ctl->doorbell, db);
        }
        l2_ctl->server_sleeping.store(0, std::memory_order_release);
        idle_spins = 0;
    }
}

} // namespace plyfs_fuse
