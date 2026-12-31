#include "runtime/config/mount_ux_helpers.h"

#include <cassert>
#include <iostream>
#include <string>
#include <vector>

namespace {

void test_parse_and_idempotent_adjacent() {
    const std::string tsv =
        "# header comment\n"
        "a1b2c3d4000000000000000000000001\treq1\t3\ttemporary\tD:\\Data\\archive.zip\tD:\\Data\\archive\n"
        "b2c3d4e5000000000000000000000002\treq2\t3\tpersistent\tD:\\Data\\archive.zip\tE:\\Pinned\\archive\n"
        "c3d4e5f6000000000000000000000003\treq3\t3\ttemporary\tC:\\Users\\Demo\\pack.tar.zst#slot=0\tC:\\Users\\Demo\\pack\n"
        "malformed_line_only_2_cols\tfoo\n";

    const auto entries = plyfs::ux::parse_active_mounts_tsv(tsv);
    assert(entries.size() == 3);
    assert(entries[0].mount_id == "a1b2c3d4000000000000000000000001");
    assert(entries[0].lifetime == "temporary");
    assert(entries[1].lifetime == "persistent");

    // 1. Exact sibling match (case-insensitive & slash-normalized)
    const std::string hit1 = plyfs::ux::find_existing_adjacent_mount(entries, "d:/data/ARCHIVE.ZIP");
    assert(hit1 == "D:\\Data\\archive");

    // 2. Source with #fragment still matches base source path
    const std::string hit2 = plyfs::ux::find_existing_adjacent_mount(entries, "C:\\Users\\Demo\\pack.tar.zst");
    assert(hit2 == "C:\\Users\\Demo\\pack");

    // 3. Only non-sibling mount exists -> should NOT be treated as adjacent
    const std::vector<plyfs::ux::ActiveMountEntry> only_pinned = {entries[1]};
    const std::string miss_non_sibling = plyfs::ux::find_existing_adjacent_mount(only_pinned, "D:\\Data\\archive.zip");
    assert(miss_non_sibling.empty());

    // 4. Drive root parent case (e.g. D:\foo.zip -> D:\foo)
    const std::vector<plyfs::ux::ActiveMountEntry> root_entries = {{
        "d4e5f607000000000000000000000004", "req4", 3, "temporary",
        "D:\\rootpack.zip", "D:\\rootpack"
    }};
    assert(plyfs::ux::parent_dir_utf8("D:\\rootpack.zip") == "d:\\");
    assert(plyfs::ux::parent_dir_utf8("D:\\rootpack") == "d:\\");
    assert(plyfs::ux::find_existing_adjacent_mount(root_entries, "D:\\rootpack.zip") == "D:\\rootpack");

    // 5. Unmounted source returns empty
    assert(plyfs::ux::find_existing_adjacent_mount(entries, "D:\\Data\\other.zip").empty());
}

void test_multi_mount_matching_and_formatting() {
    const std::vector<plyfs::ux::ActiveMountEntry> entries = {
        {"a1b2c3d4000000000000000000000001", "r1", 3, "temporary",
         "D:\\Data\\game.zip", "D:\\Data\\game"},
        {"e5f60718000000000000000000000002", "r2", 3, "persistent",
         "D:\\Data\\game.zip", "E:\\Pinned\\game"},
        {"a1b2c3ff000000000000000000000003", "r3", 3, "temporary",
         "D:\\Data\\other.iso", "D:\\Data\\other"},
    };

    // Match by source -> 2 mounts
    const auto by_src = plyfs::ux::find_active_mounts_for_source(entries, "D:\\Data\\game.zip");
    assert(by_src.size() == 2);
    assert(by_src[0].mount_point == "D:\\Data\\game");
    assert(by_src[1].mount_point == "E:\\Pinned\\game");

    // Match by mount point -> 1 mount
    const auto by_mp = plyfs::ux::find_matching_mounts(entries, "E:\\Pinned\\game\\");
    assert(by_mp.size() == 1);
    assert(by_mp[0].mount_id == "e5f60718000000000000000000000002");

    // Match by ambiguous 6-char short-id prefix -> 2 mounts
    const auto by_prefix = plyfs::ux::find_matching_mounts(entries, "a1b2c3");
    assert(by_prefix.size() == 2);

    // Human error formatting (zh & en)
    const std::string zh_err = plyfs::ux::format_multi_match_cli_error(
        "plyfs", "unmount", "D:\\Data\\game.zip", by_src, true);
    assert(zh_err.find("[a1b2c3d4]") != std::string::npos);
    assert(zh_err.find("D:\\Data\\game") != std::string::npos);
    assert(zh_err.find("E:\\Pinned\\game") != std::string::npos);
    assert(zh_err.find("plyfs unmount --all \"D:\\Data\\game.zip\"") != std::string::npos);

    const std::string en_err = plyfs::ux::format_multi_match_cli_error(
        "plyfs", "unmount", "D:\\Data\\game.zip", by_src, false);
    assert(en_err.find("multiple mounts (2)") != std::string::npos);
    assert(en_err.find("[e5f60718]") != std::string::npos);
    assert(en_err.find("plyfs unmount --all \"D:\\Data\\game.zip\"") != std::string::npos);

    // Dialog body formatting (zh & en)
    const std::string zh_body = plyfs::ux::format_multi_mount_dialog_body(by_src, true);
    assert(zh_body.find("1. D:\\Data\\game") != std::string::npos);
    assert(zh_body.find("2. E:\\Pinned\\game") != std::string::npos);

    const std::string en_body = plyfs::ux::format_multi_mount_dialog_body(by_src, false);
    assert(en_body.find("(temporary)") != std::string::npos);
    assert(en_body.find("(persistent)") != std::string::npos);

    // Truncation when > 12 mounts
    std::vector<plyfs::ux::ActiveMountEntry> many;
    for (int i = 0; i < 15; ++i) {
        many.push_back({
            "000000000000000000000000000000" + std::to_string(10 + i),
            "r", 3, "temporary", "D:\\big.zip", "D:\\m" + std::to_string(i)
        });
    }
    const std::string many_body = plyfs::ux::format_multi_mount_dialog_body(many, false);
    assert(many_body.find("... and 3 more mount(s)") != std::string::npos);
}

}  // namespace

int main() {
    test_parse_and_idempotent_adjacent();
    test_multi_mount_matching_and_formatting();
    std::cout << "test_win_ux_helpers: ALL PASS\n";
    return 0;
}
