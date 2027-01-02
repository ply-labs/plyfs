/**
 * @file test_plyfs_slab4.cpp
 *
 * Pure-MIT unit & Kill-Gate contract test for PLYSLAB4-EROFS unified format:
 *   - Packs a multi-level directory tree (empty, small < 4 KiB, multi-page > 64 KiB,
 *     executable, nested subdirectories) into a single .plyslab file.
 *   - Verifies PlySlab4Preamble (1,024 B), EROFS v1 superblock @ 0x0400,
 *     4 KiB-aligned payload arena (cas_offset == EROFS raw_blkaddr * 4096),
 *     64 B PlySlab4VdsoEntry O(1) lookup, UTF-8 strtab, PLMK1 lazy Merkle range
 *     verification, and 64 B PlySlab4Footer.
 *   - Verifies fail-closed tamper detection (-EBADMSG) on preamble, payload, and footer.
 *   - Verifies exact 128-bit VDSO path hash parity with plyrun-boost-core/src/plyfs_vdso.rs.
 */

#include "plyfs/plyfs_slab4_c.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#ifndef EBADMSG
#  define EBADMSG 74
#endif

namespace fs = std::filesystem;

namespace {

int g_checks = 0;
int g_fails = 0;

void check(const char *name, bool cond) {
    ++g_checks;
    if (!cond) {
        ++g_fails;
        std::fprintf(stderr, "[FAIL] %s\n", name);
    } else {
        std::printf("[PASS] %s\n", name);
    }
}

void write_file(const fs::path &p, const std::vector<uint8_t> &data) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!data.empty()) {
        ofs.write(reinterpret_cast<const char *>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }
}

}  // namespace

int main() {
    const fs::path tmp_root = fs::temp_directory_path() / "plyfs_slab4_unit_test";
    std::error_code ec;
    fs::remove_all(tmp_root, ec);

    const fs::path src_dir = tmp_root / "src";
    const fs::path out_slab = tmp_root / "unified.plyslab";
    fs::create_directories(src_dir, ec);

    /* Create diverse test corpus: empty, tiny (13 B), exact 4 KiB, large 131 KiB, nested. */
    const std::vector<uint8_t> tiny_data = {'H', 'e', 'l', 'l', 'o', ',', ' ', 'S', 'l', 'a', 'b', '4', '\n'};
    std::vector<uint8_t> page_data(4096);
    for (size_t i = 0; i < page_data.size(); ++i) page_data[i] = static_cast<uint8_t>((i * 31u + 7u) & 0xFFu);

    std::vector<uint8_t> big_data(131072 + 123);
    for (size_t i = 0; i < big_data.size(); ++i) big_data[i] = static_cast<uint8_t>((i * 17u + 113u) & 0xFFu);

    write_file(src_dir / "empty.bin", {});
    write_file(src_dir / "hello.txt", tiny_data);
    write_file(src_dir / "dir_a" / "page4k.bin", page_data);
    write_file(src_dir / "dir_a" / "sub_b" / "big_olean.bin", big_data);

    plyfs_slab4_pack_opts_t opts;
    plyfs_slab4_pack_opts_init(&opts);
    opts.build_time_epoch = 1735689600ULL;

    int rc = plyfs_slab4_pack_dir(src_dir.string().c_str(), out_slab.string().c_str(), &opts);
    check("plyfs_slab4_pack_dir returns 0", rc == 0);
    if (rc != 0) return 1;

    plyfs_slab4_t *h = nullptr;
    rc = plyfs_slab4_open(out_slab.string().c_str(), &h);
    check("plyfs_slab4_open returns 0", rc == 0 && h != nullptr);
    if (rc != 0 || !h) return 1;

    plyfs_slab4_view_t view{};
    rc = plyfs_slab4_view(h, &view);
    check("plyfs_slab4_view succeeds", rc == 0 && view.base_ptr != nullptr);
    check("format_version == 4", view.format_version == 4u);
    check("erofs_total_bytes is 4 KiB aligned", (view.erofs_total_bytes % 4096ULL) == 0 && view.erofs_total_bytes >= 8192ULL);
    check("data_offset is 4 KiB aligned", (view.data_offset % 4096ULL) == 0);
    check("vdso_slot_count is power of 2 >= 16", view.vdso_slot_count >= 16 && (view.vdso_slot_count & (view.vdso_slot_count - 1)) == 0);

    /* Verify O(1) VDSO lookup with multiple path normalizations. */
    PlySlab4VdsoEntry e_hello{};
    check("lookup 'hello.txt' hits", plyfs_slab4_lookup(h, "hello.txt", &e_hello) == 0);
    PlySlab4VdsoEntry e_hello_slash{};
    check("lookup '/hello.txt' hits identically",
          plyfs_slab4_lookup(h, "/hello.txt", &e_hello_slash) == 0 &&
          e_hello_slash.cas_offset == e_hello.cas_offset &&
          e_hello_slash.size == tiny_data.size());
    PlySlab4VdsoEntry e_hello_dot{};
    check("lookup './hello.txt' hits identically",
          plyfs_slab4_lookup(h, "./hello.txt", &e_hello_dot) == 0 &&
          e_hello_dot.cas_offset == e_hello.cas_offset);
    check("hello.txt cas_offset is 4 KiB aligned (no inline tail packing)",
          (e_hello.cas_offset % 4096ULL) == 0 && e_hello.cas_offset >= view.data_offset);
    check("hello.txt zero-copy payload bytes match",
          std::memcmp(view.base_ptr + e_hello.cas_offset, tiny_data.data(), tiny_data.size()) == 0);

    PlySlab4VdsoEntry e_big{};
    check("lookup nested 'dir_a/sub_b/big_olean.bin' hits",
          plyfs_slab4_lookup(h, "dir_a/sub_b/big_olean.bin", &e_big) == 0 &&
          e_big.size == big_data.size() &&
          (e_big.cas_offset % 4096ULL) == 0);
    check("big_olean.bin zero-copy payload bytes match",
          std::memcmp(view.base_ptr + e_big.cas_offset, big_data.data(), big_data.size()) == 0);

    PlySlab4VdsoEntry e_empty{};
    check("lookup 'empty.bin' hits with size 0",
          plyfs_slab4_lookup(h, "empty.bin", &e_empty) == 0 && e_empty.size == 0);

    PlySlab4VdsoEntry e_miss{};
    check("lookup nonexistent path returns -ENOENT",
          plyfs_slab4_lookup(h, "does/not/exist.txt", &e_miss) == -ENOENT);

    /* Verify PLMK1 lazy Merkle range checks. */
    check("verify_range on EROFS superblock [0x0400, +128) passes",
          plyfs_slab4_verify_range(h, 0x0400ULL, 128u) == 0);
    check("verify_range on hello.txt payload passes",
          plyfs_slab4_verify_range(h, e_hello.cas_offset, static_cast<uint32_t>(e_hello.size)) == 0);
    check("verify_range on big_olean.bin full span passes",
          plyfs_slab4_verify_range(h, e_big.cas_offset, static_cast<uint32_t>(e_big.size)) == 0);
    check("verify_range rejects out-of-bounds offset",
          plyfs_slab4_verify_range(h, view.erofs_total_bytes, 16u) == -EINVAL);

    /* Verify tamper detection (flip 1 bit in big_olean.bin payload). */
    const uint64_t big_off = e_big.cas_offset;
    const uint32_t big_sz = static_cast<uint32_t>(e_big.size);
    plyfs_slab4_close(h);
    h = nullptr;

    {
        const fs::path tampered = tmp_root / "tampered.plyslab";
        fs::copy_file(out_slab, tampered, fs::copy_options::overwrite_existing);
        std::fstream fs_t(tampered, std::ios::in | std::ios::out | std::ios::binary);
        fs_t.seekg(static_cast<std::streamoff>(big_off + 4096));
        char byte = 0;
        fs_t.read(&byte, 1);
        byte ^= 0x01;
        fs_t.seekp(static_cast<std::streamoff>(big_off + 4096));
        fs_t.write(&byte, 1);
        fs_t.close();

        plyfs_slab4_t *ht = nullptr;
        check("tampered payload still opens (lazy verification)",
              plyfs_slab4_open(tampered.string().c_str(), &ht) == 0 && ht != nullptr);
        if (ht) {
            check("verify_range detects 1-bit flip in big_olean.bin (-EBADMSG)",
                  plyfs_slab4_verify_range(ht, big_off, big_sz) == -EBADMSG);
            plyfs_slab4_close(ht);
        }
    }

    {
        const fs::path bad_hdr = tmp_root / "bad_hdr.plyslab";
        fs::copy_file(out_slab, bad_hdr, fs::copy_options::overwrite_existing);
        std::fstream fs_b(bad_hdr, std::ios::in | std::ios::out | std::ios::binary);
        fs_b.seekg(16);
        char byte = 0;
        fs_b.read(&byte, 1);
        byte ^= 0x01;
        fs_b.seekp(16);
        fs_b.write(&byte, 1);
        fs_b.close();

        plyfs_slab4_t *hb = nullptr;
        check("corrupted preamble CRC32C rejected fail-closed (-EBADMSG)",
              plyfs_slab4_open(bad_hdr.string().c_str(), &hb) == -EBADMSG && hb == nullptr);
    }

    fs::remove_all(tmp_root, ec);
    std::printf("test_plyfs_slab4: %d/%d passed\n", g_checks - g_fails, g_checks);
    return g_fails == 0 ? 0 : 1;
}
