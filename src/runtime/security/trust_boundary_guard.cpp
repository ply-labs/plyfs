#include "runtime/security/trust_boundary_guard.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <string_view>

namespace plyfs::security {

namespace {

constexpr uint32_t kPosixExecMask = 0111u;

std::string to_lower_ascii(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char ch : input) {
        out.push_back(static_cast<char>(std::tolower(ch)));
    }
    return out;
}

std::vector<std::string_view> split_segments(std::string_view path) {
    std::vector<std::string_view> segs;
    size_t pos = 0;
    while (pos < path.size()) {
        size_t slash = path.find('/', pos);
        if (slash == std::string_view::npos) {
            segs.push_back(path.substr(pos));
            break;
        }
        segs.push_back(path.substr(pos, slash - pos));
        pos = slash + 1;
    }
    return segs;
}

/// Simple glob matcher supporting '*' (matches within a segment or across slashes
/// when pattern contains '/'), '?' (single char), and '**' (zero or more chars).
bool glob_match_impl(std::string_view pat, std::string_view text) {
    size_t p = 0;
    size_t t = 0;
    size_t star_p = std::string_view::npos;
    size_t star_t = 0;

    while (t < text.size()) {
        if (p < pat.size() && (pat[p] == '?' || pat[p] == text[t])) {
            ++p;
            ++t;
        } else if (p < pat.size() && pat[p] == '*') {
            while (p + 1 < pat.size() && pat[p + 1] == '*') {
                ++p;
            }
            star_p = p++;
            star_t = t;
        } else if (star_p != std::string_view::npos) {
            p = star_p + 1;
            t = ++star_t;
        } else {
            return false;
        }
    }
    while (p < pat.size() && pat[p] == '*') {
        ++p;
    }
    return p == pat.size();
}

bool match_custom_patterns(const std::vector<std::string> &patterns,
                           const std::string &lower_canonical,
                           std::string *matched_rule_out) {
    for (const auto &raw_pat : patterns) {
        if (raw_pat.empty()) {
            continue;
        }
        std::string norm_pat;
        norm_pat.reserve(raw_pat.size());
        for (char c : raw_pat) {
            norm_pat.push_back(c == '\\' ? '/' : static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        while (!norm_pat.empty() && norm_pat.front() == '/') {
            norm_pat.erase(norm_pat.begin());
        }
        if (glob_match_impl(norm_pat, lower_canonical)) {
            if (matched_rule_out != nullptr) {
                *matched_rule_out = raw_pat;
            }
            return true;
        }
    }
    return false;
}

bool starts_with(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

bool ends_with(std::string_view s, std::string_view suffix) {
    return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}

bool match_builtin_deny(const std::string &lower_path,
                        const std::vector<std::string_view> &segs,
                        std::string *matched_rule_out) {
    auto hit = [&](const char *rule) {
        if (matched_rule_out != nullptr) {
            *matched_rule_out = rule;
        }
        return true;
    };

    if (segs.empty()) {
        return false;
    }

    // .git/hooks, .git/hooks/*, .git/config, .git/config.*
    if (segs[0] == ".git" && segs.size() >= 2) {
        if (segs[1] == "hooks") {
            return hit(".git/hooks/*");
        }
        if (segs[1] == "config" || starts_with(segs[1], "config.")) {
            return hit(".git/config");
        }
        // Nested submodule gitdir: .git/modules/<name>/config or hooks/*
        if (segs[1] == "modules" && segs.size() >= 4) {
            for (size_t i = 3; i < segs.size(); ++i) {
                if (segs[i] == "hooks") {
                    return hit(".git/modules/**/hooks/*");
                }
                if (i + 1 == segs.size() &&
                    (segs[i] == "config" || starts_with(segs[i], "config."))) {
                    return hit(".git/modules/**/config");
                }
            }
        }
    }

    // .vscode/tasks.json, .vscode/settings.json, .vscode/launch.json
    if (segs[0] == ".vscode" && segs.size() >= 2) {
        if (segs[1] == "tasks.json") {
            return hit(".vscode/tasks.json");
        }
        if (segs[1] == "settings.json") {
            return hit(".vscode/settings.json");
        }
        if (segs[1] == "launch.json") {
            return hit(".vscode/launch.json");
        }
    }

    // .idea/*
    if (segs[0] == ".idea") {
        return hit(".idea/*");
    }

    // .envrc at any depth
    if (segs.back() == ".envrc") {
        return hit(".envrc");
    }

    // *venv*/bin/* or *venv*/scripts/* at any depth
    for (size_t i = 0; i + 2 < segs.size(); ++i) {
        if (segs[i].find("venv") != std::string_view::npos &&
            (segs[i + 1] == "bin" || segs[i + 1] == "scripts")) {
            return hit("*venv*/bin/*");
        }
    }

    // node_modules/.bin/* at any depth
    for (size_t i = 0; i + 2 < segs.size(); ++i) {
        if (segs[i] == "node_modules" && segs[i + 1] == ".bin") {
            return hit("node_modules/.bin/*");
        }
    }

    (void)lower_path;
    return false;
}

bool match_builtin_write_ask(const std::string &lower_path,
                             const std::vector<std::string_view> &segs,
                             std::string *matched_rule_out) {
    auto hit = [&](const char *rule) {
        if (matched_rule_out != nullptr) {
            *matched_rule_out = rule;
        }
        return true;
    };

    if (segs.empty()) {
        return false;
    }

    const std::string_view base = segs.back();
    if (base == "makefile" || base == "gnumakefile" || ends_with(base, ".mk")) {
        return hit("Makefile");
    }
    if (base == "cargo.toml") {
        return hit("Cargo.toml");
    }
    if (base == "build.rs") {
        return hit("build.rs");
    }
    if (base == "package.json") {
        return hit("package.json");
    }
    if (base == "pyproject.toml") {
        return hit("pyproject.toml");
    }
    if (base == "setup.py") {
        return hit("setup.py");
    }
    if (base == "cmakelists.txt") {
        return hit("CMakeLists.txt");
    }
    if (base == "dockerfile" || starts_with(base, "dockerfile.") ||
        base == "containerfile" || base == "docker-compose.yml" ||
        base == "docker-compose.yaml") {
        return hit("Dockerfile");
    }
    if (segs.size() >= 3 && segs[0] == ".github" && segs[1] == "workflows") {
        return hit(".github/workflows/*");
    }

    (void)lower_path;
    return false;
}

int symlink_errno() noexcept {
#ifdef ELOOP
    return ELOOP;
#else
    return EACCES;
#endif
}

}  // namespace

TrustBoundaryGuard::TrustBoundaryGuard(GuardPolicyConfig config)
    : config_(std::move(config)) {}

void TrustBoundaryGuard::set_config(GuardPolicyConfig config) {
    config_ = std::move(config);
}

bool TrustBoundaryGuard::canonicalize_workspace_path(
    const std::string &raw_path, std::string *canonical_out) {
    if (canonical_out == nullptr) {
        return false;
    }
    canonical_out->clear();

    if (raw_path.find('\0') != std::string::npos) {
        return false;
    }

    // Reject Windows drive-letter or UNC roots (e.g. C:\..., \\server\share).
    if (raw_path.size() >= 2 &&
        std::isalpha(static_cast<unsigned char>(raw_path[0])) &&
        raw_path[1] == ':') {
        return false;
    }

    std::vector<std::string> stack;
    size_t pos = 0;
    const size_t n = raw_path.size();
    while (pos < n) {
        while (pos < n && (raw_path[pos] == '/' || raw_path[pos] == '\\')) {
            ++pos;
        }
        if (pos >= n) {
            break;
        }
        size_t end = pos;
        while (end < n && raw_path[end] != '/' && raw_path[end] != '\\') {
            ++end;
        }
        std::string_view seg(raw_path.data() + pos, end - pos);
        if (seg == ".") {
            // Skip current-dir segment.
        } else if (seg == "..") {
            if (stack.empty()) {
                return false;  // Escapes workspace root -> fail-closed.
            }
            stack.pop_back();
        } else {
            stack.emplace_back(seg);
        }
        pos = end;
    }

    for (size_t i = 0; i < stack.size(); ++i) {
        if (i > 0) {
            canonical_out->push_back('/');
        }
        canonical_out->append(stack[i]);
    }
    return true;
}

TrustTier TrustBoundaryGuard::classify_canonical_path(
    const std::string &canonical_path, std::string *matched_rule_out) const {
    if (matched_rule_out != nullptr) {
        matched_rule_out->clear();
    }
    const std::string lower = to_lower_ascii(canonical_path);
    const auto segs = split_segments(lower);

    if (match_builtin_deny(lower, segs, matched_rule_out) ||
        match_custom_patterns(config_.extra_deny_patterns, lower, matched_rule_out)) {
        return TrustTier::DenyExecPoison;
    }

    if (match_builtin_write_ask(lower, segs, matched_rule_out) ||
        match_custom_patterns(config_.extra_write_ask_patterns, lower, matched_rule_out)) {
        return TrustTier::WriteAsk;
    }

    return TrustTier::AllowScratch;
}

bool TrustBoundaryGuard::is_exec_whitelisted(
    const std::string &canonical_path) const {
    if (config_.exec_whitelist_patterns.empty()) {
        return false;
    }
    const std::string lower = to_lower_ascii(canonical_path);
    return match_custom_patterns(config_.exec_whitelist_patterns, lower, nullptr);
}

GuardVerdict TrustBoundaryGuard::evaluate_mutation(
    MutationOp op,
    const InodeIdentity &identity,
    const ApprovalToken *approval,
    uint64_t now_unix_ms) const {
    GuardVerdict v;

    if (!canonicalize_workspace_path(identity.raw_path, &v.canonical_path)) {
        v.decision = GuardDecision::Deny;
        v.tier = TrustTier::DenyExecPoison;
        v.posix_errno = EACCES;
        v.reason = "path escapes workspace root or contains invalid bytes";
        return v;
    }

    if (!config_.enabled) {
        v.decision = GuardDecision::Allow;
        v.tier = TrustTier::AllowScratch;
        v.posix_errno = 0;
        return v;
    }

    // Layer 1: O_NOFOLLOW anti-GhostApproval check.
    // Intermediate symlinks are always rejected on mutating paths; target symlinks
    // are rejected except when unlinking the symlink itself.
    if (identity.intermediate_symlink_seen) {
        v.decision = GuardDecision::Deny;
        v.tier = TrustTier::DenyExecPoison;
        v.posix_errno = symlink_errno();
        v.reason = "intermediate symlink encountered on mutating path (GhostApproval guard)";
        return v;
    }
    if (identity.target_is_symlink && op != MutationOp::Unlink) {
        v.decision = GuardDecision::Deny;
        v.tier = TrustTier::DenyExecPoison;
        v.posix_errno = symlink_errno();
        v.reason = "target path resolved to symlink on mutating op (GhostApproval guard)";
        return v;
    }

    // Layer 2: 3-tier workspace trust-pivot policy table.
    v.tier = classify_canonical_path(v.canonical_path, &v.matched_rule);

    if (v.tier == TrustTier::DenyExecPoison) {
        v.decision = GuardDecision::Deny;
        v.posix_errno = EACCES;
        v.reason = "blocked by DENY_EXEC_POISON workspace trust boundary";
        return v;
    }

    if (v.tier == TrustTier::WriteAsk) {
        if (approval == nullptr) {
            v.decision = GuardDecision::RequireApproval;
            v.posix_errno = EACCES;
            v.reason = "WRITE_ASK path requires host inode-bound approval";
            return v;
        }

        std::string approved_canon;
        if (!canonicalize_workspace_path(approval->canonical_path, &approved_canon) ||
            approved_canon != v.canonical_path) {
            v.decision = GuardDecision::Deny;
            v.posix_errno = EACCES;
            v.reason = "approval canonical_path does not match target path";
            return v;
        }

        if (approval->expires_at_unix_ms != 0 &&
            now_unix_ms > approval->expires_at_unix_ms) {
            v.decision = GuardDecision::RequireApproval;
            v.posix_errno = EACCES;
            v.reason = "approval token expired";
            return v;
        }

        // Strict (parent_ino, canonical_path, target_ino) TOCTOU binding.
        if (approval->parent_ino == 0 ||
            approval->parent_ino != identity.parent_ino ||
            approval->target_ino != identity.target_ino) {
            v.decision = GuardDecision::Deny;
            v.posix_errno = symlink_errno();
            v.reason = "inode binding mismatch between approval and commit (TOCTOU)";
            return v;
        }

        v.decision = GuardDecision::Allow;
        v.posix_errno = 0;
        v.needs_checkpoint = config_.require_checkpoint_before_write_ask;
        v.strip_exec_bits = config_.enforce_noexec_on_scratch &&
                            !approval->allow_exec_bit &&
                            !is_exec_whitelisted(v.canonical_path);
        return v;
    }

    // AllowScratch
    v.decision = GuardDecision::Allow;
    v.posix_errno = 0;
    const bool approved_exec = (approval != nullptr && approval->allow_exec_bit);
    v.strip_exec_bits = config_.enforce_noexec_on_scratch &&
                        !approved_exec &&
                        !is_exec_whitelisted(v.canonical_path);
    return v;
}

GuardVerdict TrustBoundaryGuard::evaluate_rename(
    const InodeIdentity &from_identity,
    const InodeIdentity &to_identity,
    const ApprovalToken *from_approval,
    const ApprovalToken *to_approval,
    uint64_t now_unix_ms) const {
    GuardVerdict dst = evaluate_mutation(
        MutationOp::Rename, to_identity, to_approval, now_unix_ms);
    if (!dst.allowed()) {
        return dst;
    }
    GuardVerdict src = evaluate_mutation(
        MutationOp::Rename, from_identity, from_approval, now_unix_ms);
    if (!src.allowed()) {
        return src;
    }
    dst.needs_checkpoint = dst.needs_checkpoint || src.needs_checkpoint;
    dst.strip_exec_bits = dst.strip_exec_bits || src.strip_exec_bits;
    return dst;
}

uint32_t TrustBoundaryGuard::sanitize_mode_bits(uint32_t mode,
                                                bool strip_exec) noexcept {
    if (!strip_exec) {
        return mode;
    }
    return mode & ~kPosixExecMask;
}

const char *TrustBoundaryGuard::tier_name(TrustTier tier) noexcept {
    switch (tier) {
        case TrustTier::AllowScratch:
            return "ALLOW_SCRATCH";
        case TrustTier::WriteAsk:
            return "WRITE_ASK";
        case TrustTier::DenyExecPoison:
            return "DENY_EXEC_POISON";
    }
    return "UNKNOWN";
}

const char *TrustBoundaryGuard::decision_name(GuardDecision decision) noexcept {
    switch (decision) {
        case GuardDecision::Allow:
            return "ALLOW";
        case GuardDecision::RequireApproval:
            return "REQUIRE_APPROVAL";
        case GuardDecision::Deny:
            return "DENY";
    }
    return "UNKNOWN";
}

}  // namespace plyfs::security
