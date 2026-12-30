#include "cowgit/cowgit_store.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

namespace fs = std::filesystem;

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char *msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "FAIL: %s\n", msg);
    }
}

void write_bytes(const fs::path &p, std::size_t n) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    std::string buf(n, 'x');
    ofs.write(buf.data(), static_cast<std::streamsize>(buf.size()));
}

} // namespace

int main() {
    std::error_code ec;
    const fs::path base = fs::temp_directory_path() / "plyfs_test_cowgit_disk_usage";
    fs::remove_all(base, ec);
    fs::create_directories(base, ec);

    const fs::path store_dir = base / "wt_store";
    const fs::path upper_dir = store_dir / "upper";
    const fs::path scratch_root = store_dir / "scratch";
    const fs::path scratch_target = scratch_root / "target";
    const fs::path scratch_ext = base / "ext_scratch_cache";

    write_bytes(upper_dir / "a.bin", 8192);
    write_bytes(scratch_target / "b.bin", 16384);
    write_bytes(scratch_ext / "c.bin", 32768);

    const std::uint64_t expected_upper = cowgit::dir_physical_bytes(upper_dir);
    const std::uint64_t expected_target = cowgit::dir_physical_bytes(scratch_target);
    const std::uint64_t expected_ext = cowgit::dir_physical_bytes(scratch_ext);

    check(expected_upper >= 8192, "upper file physical bytes >= 8192");
    check(expected_target >= 16384, "nested scratch target physical bytes >= 16384");
    check(expected_ext >= 32768, "external scratch physical bytes >= 32768");

    cowgit::StoreEntry e;
    e.id = "wt-test";
    e.store_dir_abs = store_dir.generic_string();
    e.cow_dir_abs = upper_dir.generic_string();
    // Nested submount inside store_dir/scratch + duplicate + external scratch dir
    e.scratch_submounts = {
        "target=" + scratch_target.generic_string(),
        "target_dup=" + scratch_target.generic_string(),
        "cache=" + scratch_ext.generic_string(),
        "cache_dup=" + scratch_ext.generic_string(),
    };

    const std::uint64_t got_upper = cowgit::entry_upper_disk_bytes(e);
    const std::uint64_t got_scratch = cowgit::entry_scratch_disk_bytes(e);

    check(got_upper == expected_upper,
          "entry_upper_disk_bytes excludes scratch_submounts (no cross-layer double count)");
    check(got_scratch == expected_target + expected_ext,
          "entry_scratch_disk_bytes deduplicates nested store/scratch and duplicate submounts");

    // Verify dry-run scratch reclaim reports exact bytes without deleting files
    const std::uint64_t dry_reclaim = cowgit::reclaim_entry_scratch(e, true);
    check(dry_reclaim == expected_target + expected_ext,
          "reclaim_entry_scratch(dry_run=true) reports exact deduplicated scratch bytes");
    check(fs::exists(scratch_target / "b.bin") && fs::exists(scratch_ext / "c.bin"),
          "reclaim_entry_scratch(dry_run=true) preserves scratch files");

    // Verify real scratch reclaim clears scratch contents while preserving upper & scratch roots
    const std::uint64_t real_reclaim = cowgit::reclaim_entry_scratch(e, false);
    check(real_reclaim == expected_target + expected_ext,
          "reclaim_entry_scratch(dry_run=false) reports exact reclaimed bytes");
    check(cowgit::entry_scratch_disk_bytes(e) == 0,
          "entry_scratch_disk_bytes is 0 after reclaim_entry_scratch");
    check(cowgit::entry_upper_disk_bytes(e) == expected_upper && fs::exists(upper_dir / "a.bin"),
          "reclaim_entry_scratch preserves COW upper layer untouched");
    check(fs::is_directory(scratch_root) && fs::is_directory(scratch_ext),
          "reclaim_entry_scratch preserves scratch root directories");

    check(cowgit::format_human_bytes(512) == "512 B", "format_human_bytes B");
    check(cowgit::format_human_bytes(2048) == "2.0 KB", "format_human_bytes KB");
    check(cowgit::format_human_bytes(5ULL * 1024 * 1024) == "5.0 MB", "format_human_bytes MB");
    check(cowgit::format_human_bytes(2ULL * 1024 * 1024 * 1024) == "2.00 GB", "format_human_bytes GB");

    fs::remove_all(base, ec);

    if (g_fail > 0) {
        std::fprintf(stderr, "test_cowgit_disk_usage: %d FAILED, %d passed\n", g_fail, g_pass);
        return 1;
    }
    std::printf("test_cowgit_disk_usage: ALL %d ASSERTIONS PASSED\n", g_pass);
    return 0;
}
