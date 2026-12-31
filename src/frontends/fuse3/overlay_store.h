/**
 * @file overlay_store.h
 *
 * FA12 LNX-4：Linux POSIX Overlay 核心（独立 upper + LowerSource + Snapshot/Rollback）。
 *
 * 语义约定（对齐 docs/overlay-semantics.md 与 plyfs V-OVL-*）：
 *   - whiteout 标记：<name>.wh（0 字节普通文件）
 *   - opaque 目录标记：.wh..opq（0 字节普通文件）
 *   - 崩溃临时文件清理：open() 自动清扫 upper 中残留 *.copyup.tmp.*
 *   - 所有 upper 目录/文件访问严格使用 openat(..., O_NOFOLLOW) 与 fstatat(..., AT_SYMLINK_NOFOLLOW)
 *   - 默认 SymlinkPolicy::RejectEscape，拒绝绝对路径与 .. 越界符号链接（-EACCES）
 */

#pragma once

#include "lower_source.h"
#include "trust_boundary_guard.h"
#ifdef PLYFS_HAVE_SLAB_BACKEND
#include "unionfs/slab_backend.h"
#endif

#include <atomic>
#include <deque>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <shared_mutex>
#include <string>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <unordered_map>
#include <vector>

namespace plyfs_fuse {

class OverlayStore {
public:
    OverlayStore() = default;
    ~OverlayStore();

    OverlayStore(const OverlayStore &) = delete;
    OverlayStore &operator=(const OverlayStore &) = delete;

    /// 打开独立可写 upper 目录并绑定只读 lower；read_only=true 时不修改/清理 upper。
    /// upper_backend 支持 "auto"（若 upper_dir/upper.slab 已存在则自动启用 slab，否则 posix）、"posix"、"slab"。
    bool open(std::shared_ptr<LowerSource> lower,
              const std::string &upper_dir,
              SymlinkPolicy symlink_policy = SymlinkPolicy::RejectEscape,
              std::string *err_out = nullptr,
              bool read_only = false,
              const std::string &upper_backend = "auto");

    /// Register an ephemeral/scratch submount (`rel_prefix` -> native POSIX `host_dir`).
    /// Reads/writes under `rel_prefix` bypass upper/SlabUpper WAL directly to `host_dir`.
    bool add_scratch_mount(const std::string &rel_prefix,
                           const std::string &host_dir,
                           std::string *err_out = nullptr);

    /// Hot-swap the active lower source at runtime (e.g. for UDS SUBMOUNT_ATTACH/DETACH).
    /// Returns -EBUSY if any open upper write handle targets `guard_prefix` (fail-open).
    /// Flushes all open upper handles before swapping `lower_`.
    int swap_lower(std::shared_ptr<LowerSource> new_lower,
                   const std::string &guard_prefix = "");
    std::shared_ptr<LowerSource> current_lower() const;

    void close() noexcept;
    bool is_open() const noexcept { return upper_fd_ >= 0 && lower_ != nullptr; }
    bool is_slab_upper() const noexcept { return use_slab_; }
    /// Monotonic generation from dynamic lower_ (e.g. GitLowerSource HEAD hot-swap).
    uint64_t lower_generation() const noexcept {
        return lower_ ? lower_->generation() : 0;
    }
    const char *upper_backend_name() const noexcept { return use_slab_ ? "slab" : "posix"; }

    std::size_t recovered_temp_files_cleaned() const noexcept {
        return recovered_temp_cleaned_;
    }

    int stat_path(const char *fuse_path, struct stat *st_out) const;
    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out) const;
    int read_symlink(const char *fuse_path, std::string *target_out) const;

    int open_file(const char *fuse_path,
                  int flags,
                  uint64_t *handle_out,
                  bool *is_upper_out = nullptr);
    int create_file(const char *fuse_path,
                    mode_t mode,
                    int flags,
                    uint64_t *handle_out);
    ssize_t pread_handle(uint64_t handle,
                         void *buf,
                         size_t size,
                         uint64_t offset) const;
    ssize_t pwrite_handle(uint64_t handle,
                          const void *buf,
                          size_t size,
                          uint64_t offset);
    int flush_handle(uint64_t handle, bool sync_disk = true);
    int release_handle(uint64_t handle);

    int truncate_path(const char *fuse_path, off_t size);
    int chmod_path(const char *fuse_path, mode_t mode);
    int utimens_path(const char *fuse_path, const struct timespec tv[2]);
    int mkdir_path(const char *fuse_path, mode_t mode);
    int unlink_path(const char *fuse_path);
    int rmdir_path(const char *fuse_path);
    int symlink_path(const char *target, const char *linkpath);
    int rename_path(const char *from_path,
                    const char *to_path,
                    unsigned int flags);
    int access_path(const char *fuse_path, int mask) const;
    int stat_fs(struct statvfs *st_out) const;

    // ---- VFS-Native Trust-Boundary Write-Guard (Phase 1) ----
    void set_trust_boundary_guard(const plyfs::security::GuardPolicyConfig &config);
    void disable_trust_boundary_guard();
    bool trust_boundary_guard_enabled() const noexcept;
    void grant_trust_approval(plyfs::security::ApprovalToken token);
    bool revoke_trust_approval(uint64_t nonce);
    void clear_trust_approvals();
    uint64_t trust_guard_eval_count() const noexcept {
        return trust_guard_eval_count_.load(std::memory_order_relaxed);
    }
    uint64_t trust_guard_deny_count() const noexcept {
        return trust_guard_deny_count_.load(std::memory_order_relaxed);
    }
    uint64_t trust_guard_checkpoint_signals() const noexcept {
        return trust_guard_checkpoint_signals_.load(std::memory_order_relaxed);
    }
    /// Layer 3 (SHM L2): if `fuse_path` is an approved WRITE_ASK mutation that
    /// requests a pre-write checkpoint, atomically create a snapshot in
    /// `snapshots_dir` (callable outside `mu_` to avoid lock recursion).
    /// Returns 0 on success (with `*checkpoint_name_out` populated if created),
    /// or negative errno if snapshot creation fails.
    int maybe_auto_checkpoint_for_write_ask(
        plyfs::security::MutationOp op,
        const char *fuse_path,
        const std::string &snapshots_dir,
        std::string *checkpoint_name_out = nullptr);
    std::string last_trust_guard_checkpoint() const;

    // ---- Phase 2: Trust-Guard Audit Log & Status ----
    struct TrustGuardAuditEvent {
        uint64_t seq = 0;
        uint64_t unix_ms = 0;
        std::string op;
        std::string decision;
        std::string tier;
        int posix_errno = 0;
        std::string canonical_path;
        std::string matched_rule;
        std::string reason;
    };

    struct TrustGuardStatus {
        bool enabled = false;
        bool enforce_noexec_on_scratch = false;
        bool require_checkpoint_before_write_ask = false;
        uint64_t eval_count = 0;
        uint64_t deny_count = 0;
        uint64_t checkpoint_signals = 0;
        std::size_t active_approvals = 0;
        std::size_t audit_entries = 0;
        std::string last_checkpoint;
    };

    void set_trust_guard_audit_stderr(bool enabled) noexcept {
        trust_guard_audit_stderr_.store(enabled, std::memory_order_relaxed);
    }
    TrustGuardStatus trust_guard_status() const;
    std::vector<TrustGuardAuditEvent> list_trust_guard_audit(
        std::size_t max_entries = 64) const;
    void clear_trust_guard_audit();

    // ---- Snapshot / Rollback & Upper Inspection ----
    struct UpperDirtyEntry {
        std::string path;
        char kind = 'F'; // 'F'=file, 'D'=dir, 'L'=symlink, 'W'=whiteout, 'O'=opaque
        uint64_t bytes = 0;
    };

    int create_snapshot(const std::string &snapshots_dir,
                        const std::string &name);
    int list_snapshots(const std::string &snapshots_dir,
                       std::vector<std::string> *names_out) const;
    int rollback_snapshot(const std::string &snapshots_dir,
                          const std::string &name);
    int delete_snapshot(const std::string &snapshots_dir,
                        const std::string &name);
    int list_upper_dirty(std::vector<UpperDirtyEntry> *entries_out,
                         std::size_t max_entries = 4096,
                         std::size_t *total_out = nullptr,
                         uint64_t *total_bytes_out = nullptr) const;

private:
    struct LookupResult {
        bool exists = false;
        bool in_upper = false;
        bool in_lower = false;
        bool whited_out = false;
        bool lower_blocked = false;
        struct stat st{};
    };

    struct OpenHandle {
        bool is_upper = false;
        bool is_slab = false;
        bool is_writeable = false;
        int upper_fd = -1;
#ifdef PLYFS_HAVE_SLAB_BACKEND
        ::Backend *slab_backend = nullptr;
        ::FileHandle slab_handle = nullptr;
#endif
        uint64_t lower_handle = 0;
        std::shared_ptr<LowerSource> lower;
        std::string fuse_path;

        ~OpenHandle() noexcept {
#ifdef PLYFS_HAVE_SLAB_BACKEND
            if (is_upper && is_slab && slab_handle && slab_backend) {
                slab_backend->close(slab_handle);
                slab_handle = nullptr;
                slab_backend = nullptr;
            } else
#endif
            if (is_upper && upper_fd >= 0) {
                ::close(upper_fd);
                upper_fd = -1;
            } else if (!is_upper && lower_handle != 0 && lower) {
                lower->close_handle(lower_handle);
                lower_handle = 0;
            }
        }
    };

    static bool is_reserved_name(const std::string &name);
    int parse_segments(const char *fuse_path,
                       std::vector<std::string> *segs_out,
                       bool reject_reserved = true) const;
    std::string join_fuse_path(const std::vector<std::string> &segs) const;

    int lookup_locked(const std::vector<std::string> &segs,
                      LookupResult *out,
                      bool need_lower_info = true) const;
    int list_dir_locked(const std::vector<std::string> &segs,
                        std::vector<plyfs::ViewEntry> *entries_out) const;
    int read_symlink_locked(const std::vector<std::string> &segs,
                            std::string *target_out) const;

    int open_upper_dir_locked(const std::vector<std::string> &segs,
                              bool create_missing,
                              int *dir_fd_out);
#ifdef PLYFS_HAVE_SLAB_BACKEND
    int slab_ensure_dir_locked(const std::vector<std::string> &dir_segs,
                               bool create_missing);
    int slab_create_empty_marker_locked(const std::wstring &wpath);
    int slab_remove_dir_contents_locked(const std::wstring &dir_w,
                                        bool only_markers);
    int slab_copy_up_locked(const std::vector<std::string> &segs);
    void slab_stat_to_posix_locked(const ::FileStat &fst,
                                   struct stat *st_out) const;
#endif
    int copy_up_locked(const std::vector<std::string> &segs);
    int materialize_subtree_locked(const std::vector<std::string> &segs);
    struct ScratchMount {
        std::string prefix;
        std::vector<std::string> segs;
        std::string host_dir;
        int root_fd = -1;
    };

    bool match_scratch_locked(const std::vector<std::string> &segs,
                              const ScratchMount **sm_out,
                              std::vector<std::string> *rel_out) const;
    bool is_scratch_ancestor_locked(const std::vector<std::string> &segs) const;
    int open_scratch_dir_locked(int root_fd,
                                const std::vector<std::string> &rel,
                                int *dir_fd_out) const;
    int remove_upper_dir_contents_locked(int dir_fd, bool only_markers);
    int recover_upper_dir_temps(int dir_fd);

    plyfs::security::InodeIdentity resolve_inode_identity_locked(
        const std::vector<std::string> &segs) const;
    int check_trust_guard_locked(
        plyfs::security::MutationOp op,
        const std::vector<std::string> &segs,
        plyfs::security::GuardVerdict *verdict_out = nullptr) const;
    int check_trust_guard_rename_locked(
        const std::vector<std::string> &from_segs,
        const std::vector<std::string> &to_segs,
        plyfs::security::GuardVerdict *verdict_out = nullptr) const;

    mutable std::shared_mutex mu_;
    std::shared_ptr<LowerSource> lower_;
    int upper_fd_ = -1;
    struct stat upper_root_st_{};
    bool use_slab_ = false;
    bool read_only_ = false;
#ifdef PLYFS_HAVE_SLAB_BACKEND
    std::unique_ptr<::Backend> slab_;
#endif
    std::string upper_dir_;
    std::vector<ScratchMount> scratch_mounts_;
    SymlinkPolicy symlink_policy_ = SymlinkPolicy::RejectEscape;
    std::size_t recovered_temp_cleaned_ = 0;
    std::atomic<uint64_t> tmp_seq_{1};

    mutable std::mutex handles_mu_;
    std::unordered_map<uint64_t, std::shared_ptr<OpenHandle>> open_handles_;
    std::atomic<uint64_t> next_handle_{1};

    bool trust_guard_enabled_ = false;
    plyfs::security::TrustBoundaryGuard trust_guard_;
    std::unordered_map<std::string, plyfs::security::ApprovalToken> trust_approvals_;
    mutable std::atomic<uint64_t> trust_guard_eval_count_{0};
    mutable std::atomic<uint64_t> trust_guard_deny_count_{0};
    mutable std::atomic<uint64_t> trust_guard_checkpoint_signals_{0};
    std::atomic<uint64_t> trust_guard_ckpt_seq_{0};
    mutable std::mutex trust_guard_ckpt_mu_;
    std::string last_trust_guard_ckpt_;
    void record_trust_guard_audit(const char *op_name,
                                  const char *decision_name,
                                  const char *tier_name,
                                  int posix_errno,
                                  const std::string &canonical_path,
                                  const std::string &matched_rule,
                                  const std::string &reason,
                                  uint64_t unix_ms) const;
    std::atomic<bool> trust_guard_audit_stderr_{false};
    mutable std::atomic<uint64_t> trust_guard_audit_seq_{0};
    mutable std::mutex trust_guard_audit_mu_;
    mutable std::deque<TrustGuardAuditEvent> trust_guard_audit_ring_;
};

/// Read-only LowerSource adapter over an existing OverlayStore (lower + COW upper dir).
/// Used when layering a sandbox on top of a managed repo that has uncommitted COW edits/whiteouts.
class OverlayLowerSource final : public LowerSource {
public:
    OverlayLowerSource(std::shared_ptr<LowerSource> inner,
                       std::string cow_upper_dir,
                       SymlinkPolicy symlink_policy = SymlinkPolicy::RejectEscape)
        : inner_(std::move(inner)),
          cow_upper_dir_(std::move(cow_upper_dir)),
          symlink_policy_(symlink_policy) {}

    bool open(std::string *err_out = nullptr) {
        return store_.open(inner_, cow_upper_dir_, symlink_policy_, err_out, true);
    }

    const char *kind_name() const noexcept override { return "cow-overlay"; }

    void set_symlink_policy(SymlinkPolicy policy) noexcept override {
        symlink_policy_ = policy;
        if (inner_) inner_->set_symlink_policy(policy);
    }

    SymlinkPolicy symlink_policy() const noexcept override {
        return inner_ ? inner_->symlink_policy() : symlink_policy_;
    }

    bool is_protected_path(const char *fuse_path) const noexcept override {
        return inner_ ? inner_->is_protected_path(fuse_path) : false;
    }

    std::string head_commit() const override {
        return inner_ ? inner_->head_commit() : std::string{};
    }
    uint64_t generation() const noexcept override {
        return inner_ ? inner_->generation() : 0;
    }

    int stat_path(const char *fuse_path, struct stat *st_out) const override {
        if (inner_ && inner_->is_protected_path(fuse_path)) {
            return inner_->stat_path(fuse_path, st_out);
        }
        return store_.stat_path(fuse_path, st_out);
    }

    int list_dir(const char *fuse_path,
                 std::vector<plyfs::ViewEntry> *entries_out) const override {
        return store_.list_dir(fuse_path, entries_out);
    }

    int read_symlink(const char *fuse_path,
                     std::string *target_out) const override {
        if (inner_ && inner_->is_protected_path(fuse_path)) {
            return inner_->read_symlink(fuse_path, target_out);
        }
        return store_.read_symlink(fuse_path, target_out);
    }

    int open_readonly_file(const char *fuse_path,
                           uint64_t *handle_out,
                           uint64_t *size_out = nullptr) const override {
        const int rc = store_.open_file(fuse_path, O_RDONLY, handle_out, nullptr);
        if (rc == 0 && size_out) {
            struct stat st{};
            if (store_.stat_path(fuse_path, &st) == 0) {
                *size_out = static_cast<uint64_t>(st.st_size);
            } else {
                *size_out = 0;
            }
        }
        return rc;
    }

    ssize_t pread_handle(uint64_t handle,
                         void *buf,
                         size_t size,
                         uint64_t offset) const override {
        return store_.pread_handle(handle, buf, size, offset);
    }

    void close_handle(uint64_t handle) const override {
        store_.release_handle(handle);
    }

    int stat_fs(struct statvfs *st_out) const override {
        return store_.stat_fs(st_out);
    }

private:
    std::shared_ptr<LowerSource> inner_;
    std::string cow_upper_dir_;
    SymlinkPolicy symlink_policy_;
    mutable OverlayStore store_;
};

} // namespace plyfs_fuse
