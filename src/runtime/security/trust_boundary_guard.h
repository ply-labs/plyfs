#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace plyfs::security {

/// Workspace trust-pivot classification tier for mutating VFS operations.
/// Read-only paths never consult this policy table (zero read hot-path overhead).
enum class TrustTier : uint8_t {
    AllowScratch = 0,
    WriteAsk = 1,
    DenyExecPoison = 2,
};

/// Mutating VFS operations evaluated by TrustBoundaryGuard.
enum class MutationOp : uint8_t {
    OpenWrite = 0,
    Create = 1,
    Truncate = 2,
    Write = 3,
    Chmod = 4,
    Mkdir = 5,
    Unlink = 6,
    Rmdir = 7,
    Rename = 8,
    Symlink = 9,
    Link = 10,
};

enum class GuardDecision : uint8_t {
    Allow = 0,
    RequireApproval = 1,
    Deny = 2,
};

/// Inode-bound resolution snapshot gathered via O_NOFOLLOW component walk.
struct InodeIdentity {
    uint64_t parent_ino = 0;
    uint64_t target_ino = 0;  ///< 0 when target does not yet exist (e.g. Create/Mkdir).
    std::string raw_path;
    bool target_is_symlink = false;
    bool intermediate_symlink_seen = false;
};

/// Host-issued interactive approval bound to (parent_ino, canonical_path, target_ino)
/// rather than a raw path string, preventing GhostApproval symlink TOCTOU swaps.
struct ApprovalToken {
    uint64_t parent_ino = 0;
    uint64_t target_ino = 0;
    std::string canonical_path;
    uint64_t nonce = 0;
    uint64_t expires_at_unix_ms = 0;  ///< 0 means no expiry.
    bool allow_exec_bit = false;
};

struct GuardPolicyConfig {
    bool enabled = true;
    bool enforce_noexec_on_scratch = true;
    bool require_checkpoint_before_write_ask = true;
    std::vector<std::string> extra_deny_patterns;
    std::vector<std::string> extra_write_ask_patterns;
    std::vector<std::string> exec_whitelist_patterns;
};

struct GuardVerdict {
    GuardDecision decision = GuardDecision::Deny;
    TrustTier tier = TrustTier::DenyExecPoison;
    int posix_errno = 0;
    bool strip_exec_bits = false;
    bool needs_checkpoint = false;
    std::string canonical_path;
    std::string matched_rule;
    std::string reason;

    bool allowed() const noexcept { return decision == GuardDecision::Allow; }
};

/// Pure, zero-dependency VFS-native trust-boundary write guard.
/// Shared across FUSE3 (LL/HL), Tier 0 SHM L2, and Windows OverlayFs/ProjFS.
class TrustBoundaryGuard {
public:
    explicit TrustBoundaryGuard(GuardPolicyConfig config = {});

    const GuardPolicyConfig &config() const noexcept { return config_; }
    void set_config(GuardPolicyConfig config);

    /// Normalize a workspace-relative path (forward slashes, no leading slash,
    /// collapses '.' and safe '..'). Returns false if the path contains NUL or
    /// attempts to traverse above workspace root.
    static bool canonicalize_workspace_path(const std::string &raw_path,
                                            std::string *canonical_out);

    /// Classify a canonical workspace-relative path into its TrustTier.
    TrustTier classify_canonical_path(const std::string &canonical_path,
                                      std::string *matched_rule_out = nullptr) const;

    /// Evaluate a single-path mutating VFS operation.
    GuardVerdict evaluate_mutation(MutationOp op,
                                   const InodeIdentity &identity,
                                   const ApprovalToken *approval = nullptr,
                                   uint64_t now_unix_ms = 0) const;

    /// Evaluate a two-path mutation (rename / hard-link). Both source and
    /// destination are checked so harmless files cannot be renamed into
    /// protected trust-pivot paths.
    GuardVerdict evaluate_rename(const InodeIdentity &from_identity,
                                 const InodeIdentity &to_identity,
                                 const ApprovalToken *from_approval = nullptr,
                                 const ApprovalToken *to_approval = nullptr,
                                 uint64_t now_unix_ms = 0) const;

    /// Strip POSIX execute bits (0111) when NOEXEC enforcement applies.
    static uint32_t sanitize_mode_bits(uint32_t mode, bool strip_exec) noexcept;

    /// Stable string names for diagnostics and audit logs.
    static const char *tier_name(TrustTier tier) noexcept;
    static const char *decision_name(GuardDecision decision) noexcept;

private:
    bool is_exec_whitelisted(const std::string &canonical_path) const;

    GuardPolicyConfig config_;
};

}  // namespace plyfs::security
