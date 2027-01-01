/**
 * @file fuse3_overlay_ll.h
 *
 * Tier 1 Low-Level FUSE3 (`fuse_lowlevel_ops`)可写 Overlay 前端引擎。
 *
 * 相比 High-Level `fuse_operations` 的核心优化：
 *   1. 原生 inode 表（消除 libfuse3 高层全局路径锁与逐调用路径重建）
 *   2. `FUSE_CAP_NO_OPEN_SUPPORT` + `FUSE_CAP_NO_OPENDIR_SUPPORT`（消除只读 open/flush/release 与 opendir/releasedir 往返）
 *   3. `FUSE_CAP_WRITEBACK_CACHE`（内核页缓存吸收小文件写入，批量回写）
 *   4. 负 dentry 缓存（`ino = 0, entry_timeout = negative_timeout`，拦截重复 ENOENT 探测）
 *   5. `READDIRPLUS` 批量填充内核 dentry/attr 缓存 + `FUSE_CAP_CACHE_SYMLINKS` + `FUSE_CAP_PARALLEL_DIROPS`
 */

#pragma once

#ifndef FUSE_USE_VERSION
#define FUSE_USE_VERSION 31
#endif

#include <fuse_lowlevel.h>

#include "overlay_store.h"

#include <atomic>
#include <functional>
#include <cstdint>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <list>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace plyfs_fuse {

struct FuseOverlayLowLevelConfig {
    OverlayStore *store = nullptr;
    std::string ready_file_path;
    double kernel_cache_timeout_sec = -1.0;
    bool writeback_cache = true;
    bool no_open_support = true;
    bool remote_scanner_deflection = false;
    uint32_t remote_read_timeout_ms = 15000;
};

class FuseOverlayLowLevel {
public:
    explicit FuseOverlayLowLevel(const FuseOverlayLowLevelConfig &cfg);
    ~FuseOverlayLowLevel();

    FuseOverlayLowLevel(const FuseOverlayLowLevel &) = delete;
    FuseOverlayLowLevel &operator=(const FuseOverlayLowLevel &) = delete;

    /// 创建并挂载 low-level fuse_session；成功返回 true。
    bool mount(const std::string &mount_dir,
               const char *prog_name,
               bool allow_other,
               bool debug,
               std::string *err_out = nullptr);

    /// 运行事件循环（阻塞直到 unmount / exit）。
    int run_loop(bool single_thread, int max_threads);

    /// 请求退出事件循环并卸载挂载点。
    void exit_and_unmount();

    /// 销毁 session 并释放所有缓存句柄。
    void destroy();

    struct fuse_session *session() const noexcept { return se_; }

    /// 刷新并释放所有 inode 上缓存的 OverlayStore 句柄（用于快照/回滚/卸载前）。
    void flush_and_release_all_handles();

    /// 通知内核使指定路径集合的 dentry/inode 缓存失效（用于 SNAP_ROLLBACK）。
    void invalidate_paths(const std::vector<std::string> &paths);

    using MutationHook = std::function<void(const std::string &)>;
    void set_mutation_hook(MutationHook fn) { mutation_hook_ = std::move(fn); }
    void notify_mutation(const std::string &path) const {
        if (mutation_hook_) mutation_hook_(path);
    }

    // ---- 供静态 C 回调访问的内部状态 ----
    struct InodeNode {
        fuse_ino_t ino = 0;
        std::atomic<uint64_t> nlookup{0};
        mutable std::shared_mutex mu;
        std::string path;
        mode_t mode = 0;
        bool unlinked = false;
        bool pinned_rw = false;
        uint64_t cached_ro_handle = 0;
        uint64_t cached_ro_lower_gen = 0;
        uint64_t cached_rw_handle = 0;
    };

    OverlayStore *store() const noexcept { return store_; }
    double entry_timeout() const noexcept { return entry_timeout_; }
    double attr_timeout() const noexcept { return attr_timeout_; }
    double negative_timeout() const noexcept { return negative_timeout_; }
    bool writeback_cache() const noexcept { return writeback_cache_; }
    bool no_open_support() const noexcept { return no_open_support_; }
    bool remote_scanner_deflection() const noexcept { return remote_scanner_deflection_; }
    uint32_t remote_read_timeout_ms() const noexcept { return remote_read_timeout_ms_; }

    void mark_ready_once();

    std::shared_ptr<InodeNode> find_inode(fuse_ino_t ino) const;
    std::shared_ptr<InodeNode> get_or_create_inode(const std::string &full_path,
                                                   mode_t mode,
                                                   bool inc_lookup);
    void forget_inode(fuse_ino_t ino, uint64_t nlookup);
    void unlink_inode_by_path(const std::string &full_path);
    void rename_inode_paths(const std::string &old_path, const std::string &new_path);

    /// 获取或懒打开只读句柄并在回调中执行 pread（持 node shared_lock）。
    ssize_t pread_inode(const std::shared_ptr<InodeNode> &node,
                        void *buf,
                        size_t size,
                        uint64_t offset);

    /// 获取或懒打开可写句柄并执行 pwrite（持 node unique_lock）。
    ssize_t pwrite_inode(const std::shared_ptr<InodeNode> &node,
                         const void *buf,
                         size_t size,
                         uint64_t offset);

    /// 绑定 create_file 返回的可写句柄到 inode。
    void attach_rw_handle(const std::shared_ptr<InodeNode> &node, uint64_t handle, bool pinned = false);

    /// 刷新 inode 上缓存的可写句柄。
    int flush_inode_handle(const std::shared_ptr<InodeNode> &node, bool sync_disk = true);

    /// 释放 inode 上所有缓存句柄。
    void release_inode_handles(const std::shared_ptr<InodeNode> &node);

    static std::string join_child_path(const std::string &parent_path, const char *name);

private:
    static double resolve_cache_timeout(double explicit_sec);
    void touch_cached_handle_lru(fuse_ino_t ino);
    void remove_cached_handle_lru(fuse_ino_t ino);
    static constexpr std::size_t kMaxCachedInodeHandles = 256;

    OverlayStore *store_ = nullptr;
    std::string ready_file_path_;
    std::atomic<bool> ready_written_{false};
    double entry_timeout_ = 0.0;
    double attr_timeout_ = 0.0;
    double negative_timeout_ = 0.0;
    bool writeback_cache_ = true;
    bool no_open_support_ = true;
    bool remote_scanner_deflection_ = false;
    uint32_t remote_read_timeout_ms_ = 15000;

    struct fuse_session *se_ = nullptr;
    MutationHook mutation_hook_;
    bool mounted_ = false;

    mutable std::shared_mutex table_mu_;
    std::unordered_map<fuse_ino_t, std::shared_ptr<InodeNode>> by_ino_;
    std::unordered_map<std::string, fuse_ino_t> by_path_;
    std::atomic<fuse_ino_t> next_ino_{FUSE_ROOT_ID + 1};

    mutable std::mutex handle_lru_mu_;
    std::list<fuse_ino_t> handle_lru_;
    std::unordered_map<fuse_ino_t, std::list<fuse_ino_t>::iterator> handle_lru_pos_;
};

} // namespace plyfs_fuse
