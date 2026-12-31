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

    // 5. find_existing_mount_in_parent for remote URLs mounted into a folder
    const std::vector<plyfs::ux::ActiveMountEntry> url_entries = {{
        "f1e2d3c4000000000000000000000005", "req5", 3, "temporary",
        "https://example.com/dl/release-v1.tar.zst", "D:\\Work\\release-v1"
    }};
    assert(plyfs::ux::find_existing_mount_in_parent(
               url_entries, "https://example.com/dl/release-v1.tar.zst", "D:\\Work") ==
           "D:\\Work\\release-v1");
    assert(plyfs::ux::find_existing_mount_in_parent(
               url_entries, "https://example.com/dl/release-v1.tar.zst", "D:\\Other")
               .empty());

    // 6. Unmounted source returns empty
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

    const auto by_src = plyfs::ux::find_active_mounts_for_source(entries, "D:\\Data\\game.zip");
    assert(by_src.size() == 2);
    assert(by_src[0].mount_point == "D:\\Data\\game");
    assert(by_src[1].mount_point == "E:\\Pinned\\game");

    const auto by_mp = plyfs::ux::find_matching_mounts(entries, "E:\\Pinned\\game\\");
    assert(by_mp.size() == 1);
    assert(by_mp[0].mount_id == "e5f60718000000000000000000000002");

    const auto by_prefix = plyfs::ux::find_matching_mounts(entries, "a1b2c3");
    assert(by_prefix.size() == 2);

    const std::string zh_err = plyfs::ux::format_multi_match_cli_error(
        "plyfs", "unmount", "D:\\Data\\game.zip", by_src, true);
    assert(zh_err.find("[a1b2c3d4]") != std::string::npos);
    assert(zh_err.find("plyfs unmount --all \"D:\\Data\\game.zip\"") != std::string::npos);

    const std::string en_err = plyfs::ux::format_multi_match_cli_error(
        "plyfs", "unmount", "D:\\Data\\game.zip", by_src, false);
    assert(en_err.find("multiple mounts (2)") != std::string::npos);
    assert(en_err.find("[e5f60718]") != std::string::npos);

    const std::string en_body = plyfs::ux::format_multi_mount_dialog_body(by_src, false);
    assert(en_body.find("(temporary)") != std::string::npos);
    assert(en_body.find("(persistent)") != std::string::npos);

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

void test_quick_mount_url_and_path_helpers() {
    // Supported remote schemes & local paths
    assert(plyfs::ux::is_remote_url_utf8("https://example.com/a.zip"));
    assert(plyfs::ux::is_remote_url_utf8("S3://bucket/disk.qcow2"));
    assert(plyfs::ux::is_remote_url_utf8("sftp://user@devbox:/srv/app"));
    assert(plyfs::ux::is_remote_url_utf8("webdavs://dav.example.com/files"));
    assert(plyfs::ux::is_remote_url_utf8("ftp://files.example.com/pub/a.iso"));
    assert(plyfs::ux::is_remote_url_utf8("fusewire://127.0.0.1:9000"));
    assert(!plyfs::ux::is_remote_url_utf8("D:\\Data\\game.zip"));

    assert(plyfs::ux::looks_like_mountable_source_utf8("  \"https://example.com/a.zip\"  "));
    assert(plyfs::ux::looks_like_mountable_source_utf8("D:\\Data\\disk.qcow2#partition=1"));
    assert(plyfs::ux::looks_like_mountable_source_utf8("\\\\nas\\share\\archive.tar.zst"));
    assert(!plyfs::ux::looks_like_mountable_source_utf8("just some random text"));
    assert(!plyfs::ux::looks_like_mountable_source_utf8("https://a.com\nhttps://b.com"));

    // Credential redaction
    assert(plyfs::ux::redact_source_credentials_utf8("https://alice:s3cr3t@example.com/a.zip") ==
           "https://alice:***@example.com/a.zip");
    assert(plyfs::ux::redact_source_credentials_utf8("sftp://bob@devbox/srv") ==
           "sftp://bob@devbox/srv");
    assert(plyfs::ux::redact_source_credentials_utf8("D:\\Data\\a.zip") == "D:\\Data\\a.zip");

    // Folder name derivation
    assert(plyfs::ux::derive_mount_folder_name_utf8("https://example.com/dl/demo-v1.tar.zst?sig=abc") ==
           "demo-v1");
    assert(plyfs::ux::derive_mount_folder_name_utf8("https://example.com/dl/ubuntu.iso#slot=0") ==
           "ubuntu");
    assert(plyfs::ux::derive_mount_folder_name_utf8("sftp://alice@devbox:22/srv/app/") == "app");
    assert(plyfs::ux::derive_mount_folder_name_utf8("sftp://alice@devbox:22") == "devbox");
    assert(plyfs::ux::derive_mount_folder_name_utf8("D:\\Data\\pack.zip") == "pack");

    // CLI args builder
    plyfs::ux::QuickMountOptions http_opts;
    http_opts.source = "https://example.com/a.zip";
    http_opts.target_mount_point = "D:\\Work\\a";
    http_opts.fallback_download = true;
    const std::string http_args = plyfs::ux::build_quick_mount_cli_args_utf8(http_opts);
    assert(http_args ==
           "mount --open --allow-remote --http-cache sparse --fallback-download \"https://example.com/a.zip\" \"D:\\Work\\a\"");

    plyfs::ux::QuickMountOptions local_opts;
    local_opts.source = "D:\\Data\\game.iso";
    local_opts.target_mount_point = "Z:";
    local_opts.persistent = true;
    const std::string local_args = plyfs::ux::build_quick_mount_cli_args_utf8(local_opts);
    assert(local_args == "mount --open --persistent \"D:\\Data\\game.iso\" \"Z:\"");

    plyfs::ux::QuickMountOptions temp_opts;
    temp_opts.source = "s3://my-bucket/data.tar.gz";
    temp_opts.persistent = true;  // ignored when target_mount_point is empty
    const std::string temp_args = plyfs::ux::build_quick_mount_cli_args_utf8(temp_opts);
    assert(temp_args == "mount --open --allow-remote \"s3://my-bucket/data.tar.gz\"");
}

}  // namespace

int main() {
    test_parse_and_idempotent_adjacent();
    test_multi_mount_matching_and_formatting();
    test_quick_mount_url_and_path_helpers();
    std::cout << "test_win_ux_helpers: ALL PASS\n";
    return 0;
}
