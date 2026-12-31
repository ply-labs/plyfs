/**
 * @file test_trust_boundary_guard_win.cpp
 *
 * Windows / Core VFS OverlayFs TrustBoundaryGuard unit tests covering all 5
 * mutating entrypoints (open_ex(for_write=true), create, mkdir, delete_path,
 * rename), zero read-path evaluation overhead, WRITE_ASK approval unlock,
 * and guard disable toggle.
 */

#include "unionfs/overlayfs.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace {

int g_checks = 0;

void check_impl(bool ok, const char *expr, int line) {
    ++g_checks;
    if (!ok) {
        std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        std::exit(1);
    }
}

#define CHECK(expr) check_impl(static_cast<bool>(expr), #expr, __LINE__)

constexpr uint32_t kAttrDir = 0x10u;
constexpr uint32_t kAttrNormal = 0x80u;

class InMemoryWinBackend final : public Backend {
public:
    explicit InMemoryWinBackend(bool readonly, std::wstring root)
        : readonly_(readonly), root_(std::move(root)) {
        dirs_.insert(L"");
    }

    void seed_file(const std::wstring &rel, const std::string &content) {
        ensure_parents(rel);
        files_[rel] = content;
    }

    void seed_dir(const std::wstring &rel) {
        ensure_parents(rel);
        dirs_.insert(rel);
    }

    int stat(const std::wstring &path, FileStat *out) override {
        if (dirs_.count(path) != 0) {
            if (out) {
                *out = {};
                out->is_directory = true;
                out->attributes = kAttrDir;
            }
            return 0;
        }
        auto it = files_.find(path);
        if (it != files_.end()) {
            if (out) {
                *out = {};
                out->is_directory = false;
                out->attributes = kAttrNormal;
                out->file_size = it->second.size();
                out->alloc_size = it->second.size();
            }
            return 0;
        }
        return ENOENT;
    }

    int open(const std::wstring &path, FileHandle *out, bool writeable = false) override {
        if (writeable && readonly_) return EROFS;
        if (files_.find(path) == files_.end()) return ENOENT;
        auto *h = new Handle{path, writeable};
        if (out) *out = h;
        return 0;
    }

    int create(const std::wstring &path, uint32_t /*file_attributes*/, FileHandle *out) override {
        if (readonly_) return EROFS;
        if (files_.count(path) != 0 || dirs_.count(path) != 0) return EEXIST;
        ensure_parents(path);
        files_[path] = "";
        auto *h = new Handle{path, true};
        if (out) *out = h;
        return 0;
    }

    int read(FileHandle fh, void *buf, size_t size, uint64_t offset,
             size_t *bytes_read) override {
        if (!fh) return EBADF;
        auto *h = static_cast<Handle *>(fh);
        auto it = files_.find(h->path);
        if (it == files_.end()) return ENOENT;
        if (offset >= it->second.size()) {
            if (bytes_read) *bytes_read = 0;
            return 0;
        }
        const size_t avail = static_cast<size_t>(it->second.size() - offset);
        const size_t n = std::min(size, avail);
        std::memcpy(buf, it->second.data() + offset, n);
        if (bytes_read) *bytes_read = n;
        return 0;
    }

    int write(FileHandle fh, const void *buf, size_t size, uint64_t offset,
              size_t *bytes_written) override {
        if (readonly_) return EROFS;
        if (!fh) return EBADF;
        auto *h = static_cast<Handle *>(fh);
        auto &data = files_[h->path];
        const size_t end = static_cast<size_t>(offset) + size;
        if (data.size() < end) data.resize(end, '\0');
        std::memcpy(data.data() + offset, buf, size);
        if (bytes_written) *bytes_written = size;
        return 0;
    }

    int close(FileHandle fh) override {
        delete static_cast<Handle *>(fh);
        return 0;
    }

    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override {
        if (dirs_.count(path) == 0) return ENOENT;
        if (!out) return 0;
        out->clear();
        const std::wstring prefix = path.empty() ? L"" : (path + L"\\");
        std::set<std::wstring> seen;
        auto maybe_add = [&](const std::wstring &full, uint32_t attrs, uint64_t sz) {
            if (full.empty() || full == path) return;
            if (!prefix.empty() && full.rfind(prefix, 0) != 0) return;
            const std::wstring rem = full.substr(prefix.size());
            if (rem.empty() || rem.find(L'\\') != std::wstring::npos) return;
            if (seen.insert(rem).second) {
                DirEntry de;
                de.name = rem;
                de.attributes = attrs;
                de.file_size = sz;
                out->push_back(std::move(de));
            }
        };
        for (const auto &d : dirs_) maybe_add(d, kAttrDir, 0);
        for (const auto &kv : files_) maybe_add(kv.first, kAttrNormal, kv.second.size());
        return 0;
    }

    int mkdir(const std::wstring &path) override {
        if (readonly_) return EROFS;
        if (dirs_.count(path) != 0 || files_.count(path) != 0) return EEXIST;
        ensure_parents(path);
        dirs_.insert(path);
        return 0;
    }

    int unlink(const std::wstring &path) override {
        if (readonly_) return EROFS;
        auto it = files_.find(path);
        if (it == files_.end()) return ENOENT;
        files_.erase(it);
        return 0;
    }

    int rmdir(const std::wstring &path) override {
        if (readonly_) return EROFS;
        auto it = dirs_.find(path);
        if (it == dirs_.end()) return ENOENT;
        dirs_.erase(it);
        return 0;
    }

    int rename(const std::wstring &from, const std::wstring &to) override {
        if (readonly_) return EROFS;
        auto it = files_.find(from);
        if (it != files_.end()) {
            ensure_parents(to);
            files_[to] = std::move(it->second);
            files_.erase(it);
            return 0;
        }
        return ENOENT;
    }

    bool is_readonly() const override { return readonly_; }
    std::wstring base_path() const override { return root_; }

    int create_sparse(const std::wstring & /*path*/, uint64_t /*size*/,
                      uint32_t /*attributes*/, FileHandle * /*out*/) override {
        return ENOTSUP;
    }
    int query_block(const std::wstring & /*path*/, uint64_t /*block_index*/,
                    bool * /*written*/) override {
        return ENOENT;
    }
    int mark_block(const std::wstring & /*path*/, uint64_t /*block_index*/) override {
        return ENOTSUP;
    }
    int snapshot(const std::wstring & /*path*/, const std::wstring & /*snapshot_name*/) override {
        return ENOTSUP;
    }
    int rollback(const std::wstring & /*path*/, const std::wstring & /*snapshot_name*/) override {
        return ENOTSUP;
    }

private:
    struct Handle {
        std::wstring path;
        bool writeable = false;
    };

    void ensure_parents(const std::wstring &rel) {
        size_t pos = 0;
        while ((pos = rel.find(L'\\', pos)) != std::wstring::npos) {
            dirs_.insert(rel.substr(0, pos));
            ++pos;
        }
    }

    bool readonly_ = false;
    std::wstring root_;
    std::set<std::wstring> dirs_;
    std::map<std::wstring, std::string> files_;
};

}  // namespace

int main() {
    auto lower = std::make_unique<InMemoryWinBackend>(true, L"C:\\mock_lower");
    lower->seed_file(L"README.md", "hello-plyfs\n");
    lower->seed_file(L".git\\config", "[core]\n\trepositoryformatversion = 0\n");
    lower->seed_file(L".git\\hooks\\pre-commit", "#!/bin/sh\nexit 0\n");
    lower->seed_file(L"Makefile", "all:\n\techo ok\n");
    lower->seed_file(L"Cargo.toml", "[package]\nname = \"demo\"\n");
    lower->seed_file(L"src\\app.txt", "scratch-ok\n");

    auto upper = std::make_unique<InMemoryWinBackend>(false, L"C:\\mock_upper");
    OverlayFs ovl(std::move(upper), std::move(lower));

    plyfs::security::GuardPolicyConfig cfg;
    cfg.enabled = true;
    cfg.enforce_noexec_on_scratch = true;
    cfg.require_checkpoint_before_write_ask = true;
    ovl.set_trust_boundary_guard(cfg);
    CHECK(ovl.trust_boundary_guard_enabled());

    // 1. Read path: ZERO trust-guard evaluations
    FileHandle fh = nullptr;
    Layer layer = Layer::NotFound;
    int lower_idx = -1;
    CHECK(ovl.open_ex(L".git\\hooks\\pre-commit", false, &fh, &layer, &lower_idx) == 0);
    CHECK(layer == Layer::Lower);
    CHECK(ovl.close_at(fh, layer, lower_idx) == 0);
    CHECK(ovl.trust_guard_eval_count() == 0);

    // 2. open_ex(for_write=true): DENY_EXEC_POISON & unapproved WRITE_ASK blocked
    CHECK(ovl.open_ex(L".git\\hooks\\pre-commit", true, &fh, &layer, &lower_idx) == EACCES);
    CHECK(ovl.open_ex(L".git\\config", true, &fh, &layer, &lower_idx) == EACCES);
    CHECK(ovl.open_ex(L"Makefile", true, &fh, &layer, &lower_idx) == EACCES);
    CHECK(ovl.trust_guard_eval_count() == 3);

    // Scratch write allowed
    CHECK(ovl.open_ex(L"src\\app.txt", true, &fh, &layer, &lower_idx) == 0);
    CHECK(layer == Layer::Upper);
    CHECK(ovl.close_at(fh, layer, lower_idx) == 0);

    // 3. create(): DENY_EXEC_POISON & unapproved WRITE_ASK blocked; scratch allowed
    CHECK(ovl.create(L".vscode\\tasks.json", kAttrNormal, &fh) == EACCES);
    CHECK(ovl.create(L".git\\hooks\\post-checkout", kAttrNormal, &fh) == EACCES);
    CHECK(ovl.create(L"pyproject.toml", kAttrNormal, &fh) == EACCES);
    CHECK(ovl.create(L"src\\new_file.txt", kAttrNormal, &fh) == 0);
    CHECK(ovl.close(fh, Layer::Upper) == 0);

    // Grant approval for WRITE_ASK pyproject.toml -> create succeeds
    plyfs::security::ApprovalToken tok;
    tok.parent_ino = 1u;
    tok.target_ino = 0u;
    tok.canonical_path = "pyproject.toml";
    tok.nonce = 42u;
    ovl.grant_trust_approval(tok);
    CHECK(ovl.create(L"pyproject.toml", kAttrNormal, &fh) == 0);
    CHECK(ovl.close(fh, Layer::Upper) == 0);

    // 4. mkdir(): DENY_EXEC_POISON blocked; scratch allowed
    CHECK(ovl.mkdir(L".git\\hooks\\sub") == EACCES);
    CHECK(ovl.mkdir(L"src\\sub") == 0);

    // 5. delete_path(): DENY_EXEC_POISON & unapproved WRITE_ASK blocked; scratch allowed
    CHECK(ovl.delete_path(L".git\\config") == EACCES);
    CHECK(ovl.delete_path(L"Cargo.toml") == EACCES);
    CHECK(ovl.delete_path(L"src\\new_file.txt") == 0);

    // 6. rename(): destination & source pivot attacks blocked; scratch->scratch allowed
    CHECK(ovl.rename(L"src\\app.txt", L".git\\hooks\\post-merge") == EACCES);
    CHECK(ovl.rename(L"src\\app.txt", L"Makefile") == EACCES);
    CHECK(ovl.rename(L"Cargo.toml", L"src\\stolen_cargo.toml") == EACCES);
    CHECK(ovl.rename(L"src\\app.txt", L"src\\app_renamed.txt") == 0);

    // 7. disable_trust_boundary_guard() restores normal writes
    ovl.disable_trust_boundary_guard();
    CHECK(!ovl.trust_boundary_guard_enabled());
    CHECK(ovl.open_ex(L"Makefile", true, &fh, &layer, &lower_idx) == 0);
    CHECK(ovl.close_at(fh, layer, lower_idx) == 0);

    std::printf("test_trust_boundary_guard_win: ALL PASS (%d checks)\n", g_checks);
    return 0;
}
