#include "runtime/security/trust_boundary_guard.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <string>

using namespace plyfs::security;

namespace {

int g_checks_run = 0;

void check_impl(bool cond, const char *expr, int line) {
    ++g_checks_run;
    if (!cond) {
        std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        std::exit(1);
    }
}

#define CHECK(expr) check_impl(static_cast<bool>(expr), #expr, __LINE__)

int expected_symlink_errno() {
#ifdef ELOOP
    return ELOOP;
#else
    return EACCES;
#endif
}

void test_canonicalization_and_escape_rejection() {
    std::string out;
    CHECK(TrustBoundaryGuard::canonicalize_workspace_path("/src//./main.cpp", &out));
    CHECK(out == "src/main.cpp");

    CHECK(TrustBoundaryGuard::canonicalize_workspace_path("a\\b\\..\\c\\.git\\config", &out));
    CHECK(out == "a/c/.git/config");

    CHECK(TrustBoundaryGuard::canonicalize_workspace_path(".git/hooks/../config", &out));
    CHECK(out == ".git/config");

    // Root escape must fail closed.
    CHECK(!TrustBoundaryGuard::canonicalize_workspace_path("../outside.txt", &out));
    CHECK(!TrustBoundaryGuard::canonicalize_workspace_path("a/../../outside.txt", &out));
    CHECK(!TrustBoundaryGuard::canonicalize_workspace_path("C:\\Windows\\System32\\cmd.exe", &out));

    // Embedded NUL must fail closed.
    std::string with_nul = "src/a";
    with_nul.push_back('\0');
    with_nul.append("b.cpp");
    CHECK(!TrustBoundaryGuard::canonicalize_workspace_path(with_nul, &out));
}

void test_deny_exec_poison_tier() {
    TrustBoundaryGuard guard;
    const char *denied_paths[] = {
        ".git/config",
        ".GIT/CONFIG",
        ".git/config.worktree",
        ".git/hooks/pre-commit",
        ".git/hooks/post-checkout",
        ".git/modules/sub/config",
        ".git/modules/sub/hooks/pre-push",
        ".vscode/tasks.json",
        ".vscode/settings.json",
        ".idea/workspace.xml",
        ".envrc",
        "subdir/.envrc",
        ".venv/bin/python",
        "tools/my_venv/Scripts/pytest.exe",
        "node_modules/.bin/eslint",
        "web/node_modules/.bin/vite",
    };

    for (const char *p : denied_paths) {
        InodeIdentity id;
        id.parent_ino = 100;
        id.target_ino = 200;
        id.raw_path = p;

        // Even with a matching ApprovalToken, DENY_EXEC_POISON must fail closed.
        ApprovalToken tok;
        tok.parent_ino = 100;
        tok.target_ino = 200;
        tok.canonical_path = p;

        GuardVerdict v = guard.evaluate_mutation(MutationOp::OpenWrite, id, &tok, 1000);
        CHECK(!v.allowed());
        CHECK(v.decision == GuardDecision::Deny);
        CHECK(v.tier == TrustTier::DenyExecPoison);
        CHECK(v.posix_errno == EACCES);
    }
}

void test_write_ask_and_inode_bound_approval() {
    TrustBoundaryGuard guard;
    const char *ask_paths[] = {
        "Makefile",
        "Cargo.toml",
        "crates/core/build.rs",
        "package.json",
        "pyproject.toml",
        "Dockerfile",
        "Dockerfile.prod",
        ".github/workflows/ci.yml",
        "CMakeLists.txt",
    };

    for (const char *p : ask_paths) {
        InodeIdentity id;
        id.parent_ino = 42;
        id.target_ino = 77;
        id.raw_path = p;

        // Without approval -> RequireApproval (EACCES).
        GuardVerdict v_no_tok = guard.evaluate_mutation(MutationOp::OpenWrite, id, nullptr, 1000);
        CHECK(!v_no_tok.allowed());
        CHECK(v_no_tok.decision == GuardDecision::RequireApproval);
        CHECK(v_no_tok.tier == TrustTier::WriteAsk);
        CHECK(v_no_tok.posix_errno == EACCES);

        // With matching (parent_ino, canonical_path, target_ino) -> Allow + needs_checkpoint.
        ApprovalToken tok;
        tok.parent_ino = 42;
        tok.target_ino = 77;
        tok.canonical_path = p;
        tok.expires_at_unix_ms = 2000;

        GuardVerdict v_ok = guard.evaluate_mutation(MutationOp::OpenWrite, id, &tok, 1500);
        CHECK(v_ok.allowed());
        CHECK(v_ok.tier == TrustTier::WriteAsk);
        CHECK(v_ok.needs_checkpoint);
        CHECK(v_ok.posix_errno == 0);

        // Expired token -> RequireApproval.
        GuardVerdict v_exp = guard.evaluate_mutation(MutationOp::OpenWrite, id, &tok, 2500);
        CHECK(!v_exp.allowed());
        CHECK(v_exp.decision == GuardDecision::RequireApproval);
        CHECK(v_exp.posix_errno == EACCES);
    }
}

void test_ghost_approval_toctou_defenses() {
    TrustBoundaryGuard guard;

    // Case 1: Target inode swapped between approval and commit -> ELOOP Deny.
    InodeIdentity swapped;
    swapped.parent_ino = 10;
    swapped.target_ino = 999;
    swapped.raw_path = "Makefile";

    ApprovalToken tok;
    tok.parent_ino = 10;
    tok.target_ino = 11;
    tok.canonical_path = "Makefile";

    GuardVerdict v_swap = guard.evaluate_mutation(MutationOp::OpenWrite, swapped, &tok, 1000);
    CHECK(!v_swap.allowed());
    CHECK(v_swap.decision == GuardDecision::Deny);
    CHECK(v_swap.posix_errno == expected_symlink_errno());

    // Case 2: Intermediate symlink seen on regular scratch path -> ELOOP Deny.
    InodeIdentity inter_sym;
    inter_sym.parent_ino = 10;
    inter_sym.target_ino = 12;
    inter_sym.raw_path = "src/link_dir/file.cpp";
    inter_sym.intermediate_symlink_seen = true;

    GuardVerdict v_inter = guard.evaluate_mutation(MutationOp::Create, inter_sym, nullptr, 1000);
    CHECK(!v_inter.allowed());
    CHECK(v_inter.decision == GuardDecision::Deny);
    CHECK(v_inter.posix_errno == expected_symlink_errno());

    // Case 3: Target itself swapped into a symlink -> ELOOP Deny on write, Allow on Unlink.
    InodeIdentity target_sym;
    target_sym.parent_ino = 10;
    target_sym.target_ino = 13;
    target_sym.raw_path = "src/tmp.txt";
    target_sym.target_is_symlink = true;

    GuardVerdict v_sym_write = guard.evaluate_mutation(MutationOp::OpenWrite, target_sym, nullptr, 1000);
    CHECK(!v_sym_write.allowed());
    CHECK(v_sym_write.posix_errno == expected_symlink_errno());

    GuardVerdict v_sym_unlink = guard.evaluate_mutation(MutationOp::Unlink, target_sym, nullptr, 1000);
    CHECK(v_sym_unlink.allowed());
}

void test_rename_into_protected_path_blocked() {
    TrustBoundaryGuard guard;

    InodeIdentity from;
    from.parent_ino = 1;
    from.target_ino = 2;
    from.raw_path = "tmp/evil.sh";

    InodeIdentity to_git_hook;
    to_git_hook.parent_ino = 3;
    to_git_hook.target_ino = 0;
    to_git_hook.raw_path = ".git/hooks/pre-commit";

    GuardVerdict v = guard.evaluate_rename(from, to_git_hook);
    CHECK(!v.allowed());
    CHECK(v.decision == GuardDecision::Deny);
    CHECK(v.tier == TrustTier::DenyExecPoison);
    CHECK(v.posix_errno == EACCES);
}

void test_allow_scratch_noexec_and_whitelist() {
    GuardPolicyConfig cfg;
    cfg.enforce_noexec_on_scratch = true;
    cfg.exec_whitelist_patterns = {"scripts/allowed_*.sh"};
    cfg.extra_deny_patterns = {"secrets/*.key"};
    cfg.extra_write_ask_patterns = {"deploy/*.yaml"};
    TrustBoundaryGuard guard(cfg);

    // Regular scratch file: allowed, but +x bits stripped.
    InodeIdentity src_file{1, 2, "src/app.cpp", false, false};
    GuardVerdict v_src = guard.evaluate_mutation(MutationOp::Create, src_file);
    CHECK(v_src.allowed());
    CHECK(v_src.tier == TrustTier::AllowScratch);
    CHECK(v_src.strip_exec_bits);
    CHECK(!v_src.needs_checkpoint);
    CHECK(TrustBoundaryGuard::sanitize_mode_bits(0755u, v_src.strip_exec_bits) == 0644u);

    // Whitelisted script: allowed and keeps +x bits.
    InodeIdentity wl_file{1, 3, "scripts/allowed_tool.sh", false, false};
    GuardVerdict v_wl = guard.evaluate_mutation(MutationOp::Chmod, wl_file);
    CHECK(v_wl.allowed());
    CHECK(!v_wl.strip_exec_bits);
    CHECK(TrustBoundaryGuard::sanitize_mode_bits(0755u, v_wl.strip_exec_bits) == 0755u);

    // Extra deny & extra write_ask rules.
    InodeIdentity key_file{1, 4, "secrets/prod.key", false, false};
    CHECK(guard.evaluate_mutation(MutationOp::Create, key_file).decision == GuardDecision::Deny);

    InodeIdentity deploy_file{1, 5, "deploy/prod.yaml", false, false};
    CHECK(guard.evaluate_mutation(MutationOp::Create, deploy_file).decision == GuardDecision::RequireApproval);
}

}  // namespace

int main() {
    test_canonicalization_and_escape_rejection();
    test_deny_exec_poison_tier();
    test_write_ask_and_inode_bound_approval();
    test_ghost_approval_toctou_defenses();
    test_rename_into_protected_path_blocked();
    test_allow_scratch_noexec_and_whitelist();
    std::printf("test_trust_boundary_guard: ALL PASS (%d checks)\n", g_checks_run);
    return 0;
}
