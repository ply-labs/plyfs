/**
 * @file shm_accel_server.h
 *
 * Tier 3 SHM-L1/L2 Shared-Memory Acceleration Server inside plyfs-fuse-overlay.
 */

#pragma once

#include "overlay_store.h"
#include "shm_ring_protocol.h"

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace plyfs_fuse {

class ShmAccelServer {
public:
    using InvalidateFn = std::function<void(const std::vector<std::string> &)>;

    ShmAccelServer(OverlayStore *store, std::string shm_path, InvalidateFn invalidate_fn = {});
    ~ShmAccelServer();

    ShmAccelServer(const ShmAccelServer &) = delete;
    ShmAccelServer &operator=(const ShmAccelServer &) = delete;

    bool start(std::string *err_out = nullptr);
    void stop();

    /// Called by FUSE/control thread on external mutation or SNAP_ROLLBACK to keep L1 coherent.
    void invalidate_path(const std::string &fuse_path);
    void invalidate_all();

    const std::string &shm_path() const noexcept { return shm_path_; }
    bool is_running() const noexcept { return running_.load(std::memory_order_acquire); }

private:
    void worker_loop();
    void handle_l2_slot(plyfs_shm::L2Slot &slot);

    // L1 cache management (all guarded by l1_mu_)
    void l1_put_stat(const std::string &path, const struct stat &st, const void *data, size_t data_len);
    void l1_put_negative(const std::string &path);
    void l1_invalidate_locked(const std::string &path);
    void l1_reset_locked();
    uint32_t l1_alloc_arena_locked(size_t bytes);

    OverlayStore *store_ = nullptr;
    std::string shm_path_;
    InvalidateFn invalidate_fn_;

    int shm_fd_ = -1;
    void *base_ = nullptr;
    uint64_t total_size_ = 0;

    plyfs_shm::ShmHeader *hdr_ = nullptr;
    plyfs_shm::L1Slot *l1_slots_ = nullptr;
    uint8_t *l1_arena_ = nullptr;
    plyfs_shm::L2Slot *l2_slots_ = nullptr;

    std::mutex l1_mu_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_req_{false};
    std::thread worker_;
};

} // namespace plyfs_fuse
