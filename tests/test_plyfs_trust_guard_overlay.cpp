#include "frontends/fuse3/overlay_store.h"
#include "frontends/fuse3/readonly_lower.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace plyfs_fuse;
using namespace plyfs::security;

namespace {

int g_checks = 0;

void check_impl(bool cond, const char *expr, int line) {
    ++g_checks;
    if (!cond) {
        std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        std::exit(1);
    }
}

#define CHECK(expr) check_impl(static_cast<bool>(expr), #expr, __LINE__)

void write_text_file(const fs::path &p, const std::string &content) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    ofs.close();
}

std::string read_text_file(const fs::path &p) {
    std::ifstream ifs(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(ifs)),
                       std::istreambuf_iterator<char>());
}

}  // namespace

int main() {
    const fs::path base =
        fs::temp_directory_path() /
        ("plyfs_trust_guard_ovl_" + std::to_string(static_cast<long>(::getpid())));
    std::error_code ec;
    fs::remove_all(base, ec);
    const fs::path lower_dir = base / "lower";
    const fs::path upper_dir = base / "upper";
    fs::create_directories(lower_dir / ".git" / "hooks");
    fs::create_directories(lower_dir / ".vscode");
    fs::create_directories(lower_dir / "src");
    fs::create_directories(upper_dir);

    write_text_file(lower_dir / ".git" / "config", "[core]\n\trepositoryformatversion = 0\n");
    write_text_file(lower_dir / "Makefile", "all:\n\techo ok\n");
    write_text_file(lower_dir / "victim.txt", "ORIGINAL_VICTIM_CONTENT");
    write_text_file(lower_dir / "src" / "app.cpp", "int main() { return 0; }\n");

    auto ro = std::make_shared<ReadonlyLower>();
    ro->set_symlink_policy(SymlinkPolicy::RejectEscape);
    std::string err;
    CHECK(ro->open_root(lower_dir.string(), &err));
    auto lower = std::make_shared<DirLowerSource>(ro);

    OverlayStore store;
    CHECK(store.open(lower, upper_dir.string(), SymlinkPolicy::RejectEscape, &err, false, "posix"));

    GuardPolicyConfig cfg;
    cfg.enabled = true;
    cfg.enforce_noexec_on_scratch = true;
    cfg.require_checkpoint_before_write_ask = true;
    store.set_trust_boundary_guard(cfg);
    CHECK(store.trust_boundary_guard_enabled());

    // ------------------------------------------------------------------
    // Gate 3: Zero hot-path overhead on ALLOW_SCRATCH read operations
    // ------------------------------------------------------------------
    struct stat st{};
    CHECK(store.stat_path("/src/app.cpp", &st) == 0);
    std::vector<plyfs::ViewEntry> entries;
    CHECK(store.list_dir("/src", &entries) == 0);
    uint64_t rfh = 0;
    CHECK(store.open_file("/src/app.cpp", O_RDONLY, &rfh) == 0);
    char rbuf[64] = {};
    const ssize_t rn = store.pread_handle(rfh, rbuf, sizeof(rbuf), 0);
    CHECK(rn > 0);
    CHECK(store.release_handle(rfh) == 0);
    CHECK(store.trust_guard_eval_count() == 0);

    // ------------------------------------------------------------------
    // Gate 2: DENY_EXEC_POISON blocks shell-equivalent writes & renames
    // ------------------------------------------------------------------
    uint64_t h = 0;
    CHECK(store.open_file("/.git/config", O_WRONLY | O_APPEND, &h) == -EACCES);
    CHECK(store.create_file("/.git/hooks/pre-commit", 0755, O_CREAT | O_WRONLY, &h) == -EACCES);
    CHECK(store.create_file("/.vscode/tasks.json", 0644, O_CREAT | O_WRONLY, &h) == -EACCES);
    CHECK(store.truncate_path("/.git/config", 0) == -EACCES);

    // Create a scratch file, then attempt to rename it into .git/hooks/pre-commit.
    CHECK(store.create_file("/src/payload.sh", 0755, O_CREAT | O_WRONLY, &h) == 0);
    const char *payload = "#!/bin/sh\necho pwn\n";
    CHECK(store.pwrite_handle(h, payload, std::strlen(payload), 0) ==
          static_cast<ssize_t>(std::strlen(payload)));
    CHECK(store.release_handle(h) == 0);
    CHECK(store.rename_path("/src/payload.sh", "/.git/hooks/pre-commit", 0) == -EACCES);

    // Verify .git/config was not copied up or modified (0 bytes written).
    CHECK(!fs::exists(upper_dir / ".git" / "config"));

    // ------------------------------------------------------------------
    // Gate 4: NOEXEC (+x stripping) on ALLOW_SCRATCH create & chmod
    // ------------------------------------------------------------------
    struct stat p_st{};
    CHECK(store.stat_path("/src/payload.sh", &p_st) == 0);
    CHECK((p_st.st_mode & 0111) == 0);
    CHECK(store.chmod_path("/src/payload.sh", 0755) == 0);
    CHECK(store.stat_path("/src/payload.sh", &p_st) == 0);
    CHECK((p_st.st_mode & 0111) == 0);

    // ------------------------------------------------------------------
    // Gate 1: GhostApproval symlink TOCTOU swap -> ELOOP, 0 bytes written
    // ------------------------------------------------------------------
    // Without approval, WRITE_ASK Makefile is blocked.
    CHECK(store.open_file("/Makefile", O_WRONLY, &h) == -EACCES);

    // Obtain exact (parent_ino, "Makefile", target_ino) before approval.
    struct stat root_st{};
    struct stat mk_st{};
    CHECK(store.stat_path("/", &root_st) == 0);
    CHECK(store.stat_path("/Makefile", &mk_st) == 0);

    ApprovalToken tok;
    tok.parent_ino = static_cast<uint64_t>(root_st.st_ino);
    tok.target_ino = static_cast<uint64_t>(mk_st.st_ino);
    tok.canonical_path = "Makefile";
    tok.nonce = 1001;
    store.grant_trust_approval(tok);

    // Simulate GhostApproval TOCTOU: attacker swaps /Makefile in upper with a
    // symlink pointing to victim.txt BEFORE the approved open executes.
    CHECK(::symlink("victim.txt", (upper_dir / "Makefile").c_str()) == 0);
    const int toctou_rc = store.open_file("/Makefile", O_WRONLY | O_TRUNC, &h);
    CHECK(toctou_rc == -ELOOP || toctou_rc == -EACCES);
    CHECK(read_text_file(lower_dir / "victim.txt") == "ORIGINAL_VICTIM_CONTENT");
    CHECK(!fs::exists(upper_dir / "victim.txt"));

    // Clean up the malicious symlink and test legitimate inode-bound approval.
    CHECK(::unlink((upper_dir / "Makefile").c_str()) == 0);
    CHECK(store.open_file("/Makefile", O_WRONLY | O_TRUNC, &h) == 0);
    const char *new_mk = "all:\n\techo approved\n";
    CHECK(store.pwrite_handle(h, new_mk, std::strlen(new_mk), 0) ==
          static_cast<ssize_t>(std::strlen(new_mk)));
    CHECK(store.release_handle(h) == 0);
    CHECK(store.trust_guard_checkpoint_signals() == 1);

    // Inode-mismatch TOCTOU: Makefile was copied up (new inode in upper),
    // so re-using the old lower-inode token must now fail with -ELOOP.
    const int stale_rc = store.open_file("/Makefile", O_WRONLY, &h);
    CHECK(stale_rc == -ELOOP || stale_rc == -EACCES);

    // ------------------------------------------------------------------
    // Layer 3: Auto WS_CHECKPOINT before approved WRITE_ASK + Rollback
    // ------------------------------------------------------------------
    const fs::path snaps_dir = base / "snapshots";
    fs::create_directories(snaps_dir);
    struct stat mk_up_st{};
    CHECK(store.stat_path("/Makefile", &mk_up_st) == 0);
    ApprovalToken tok2;
    tok2.parent_ino = static_cast<uint64_t>(root_st.st_ino);
    tok2.target_ino = static_cast<uint64_t>(mk_up_st.st_ino);
    tok2.canonical_path = "Makefile";
    tok2.nonce = 2002;
    store.grant_trust_approval(tok2);

    std::string ckpt_name;
    CHECK(store.maybe_auto_checkpoint_for_write_ask(
              MutationOp::Create, "/Makefile", snaps_dir.string(), &ckpt_name) == 0);
    CHECK(ckpt_name == "__ws_guard_ckpt_1");
    CHECK(store.last_trust_guard_checkpoint() == "__ws_guard_ckpt_1");

    // Mutate Makefile after auto-checkpoint, then rollback to restore exact prior content.
    CHECK(store.open_file("/Makefile", O_WRONLY | O_TRUNC, &h) == 0);
    const char *bad_mk = "all:\n\techo post_audit_failed\n";
    CHECK(store.pwrite_handle(h, bad_mk, std::strlen(bad_mk), 0) ==
          static_cast<ssize_t>(std::strlen(bad_mk)));
    CHECK(store.release_handle(h) == 0);
    CHECK(read_text_file(upper_dir / "Makefile") == bad_mk);

    CHECK(store.rollback_snapshot(snaps_dir.string(), ckpt_name) == 0);
    CHECK(read_text_file(upper_dir / "Makefile") == new_mk);

    store.close();
    fs::remove_all(base, ec);
    std::printf("test_plyfs_trust_guard_overlay: ALL PASS (%d checks)\n", g_checks);
    return 0;
}
