#include "slab_lower.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

#define CHECK(expr)                                                               \
    do {                                                                          \
        if (!(expr)) {                                                            \
            std::cerr << "CHECK FAILED at " << __FILE__ << ":" << __LINE__        \
                      << ": " << #expr << "\n";                                   \
            std::exit(1);                                                         \
        }                                                                         \
    } while (0)

namespace {

void write_file(const fs::path &p, const std::string &content, mode_t mode) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    CHECK(ofs.is_open());
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    ofs.close();
    CHECK(::chmod(p.c_str(), mode) == 0);
}

void flip_byte_at(const fs::path &p, uint64_t offset) {
    const int fd = ::open(p.c_str(), O_RDWR | O_CLOEXEC);
    CHECK(fd >= 0);
    uint8_t b = 0;
    CHECK(::pread(fd, &b, 1, static_cast<off_t>(offset)) == 1);
    b ^= 0xFFu;
    CHECK(::pwrite(fd, &b, 1, static_cast<off_t>(offset)) == 1);
    ::close(fd);
}

} // namespace

int main() {
    const fs::path base = fs::temp_directory_path() /
                          ("plyfs_test_slab_lower_" + std::to_string(::getpid()));
    fs::remove_all(base);
    const fs::path src = base / "src";
    const fs::path slab_path = base / "snapshot.slab";

    // Create sample tree: executable binary, >192 KiB payload (3+ chunks), nested dir, symlinks.
    write_file(src / "bin" / "tool", "#!/bin/sh\necho ok\n", 0755);
    // Deterministic incompressible payload (>220 KiB -> >=4 64 KiB chunks even with LZ4 enabled).
    std::string big_payload(220 * 1024, '\0');
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    for (size_t i = 0; i < big_payload.size(); ++i) {
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        big_payload[i] = static_cast<char>((rng * 0x2545F4914F6CDD1DULL) >> 56);
    }
    write_file(src / "lib" / "Std" / "HashMap.olean", big_payload, 0644);
    write_file(src / "empty.txt", "", 0644);
    CHECK(::symlink("HashMap.olean", (src / "lib" / "Std" / "latest.olean").c_str()) == 0);
    CHECK(::symlink("/etc/passwd", (src / "escape_link").c_str()) == 0);

    // 1. Pack directory to PLYSLAB3 + compute Merkle Root + write PLMK1 sidecar.
    plyfs_fuse::SlabPackSummary summary;
    std::string err;
    const bool packed = plyfs_fuse::pack_directory_to_slab(
        src.string(), slab_path.string(), &summary, &err);
    if (!packed) {
        std::cerr << "pack_directory_to_slab failed: " << err << "\n";
        return 1;
    }
    CHECK(summary.file_count == 3);
    CHECK(summary.dir_count == 3);
    CHECK(summary.symlink_count == 2);
    CHECK(summary.raw_bytes == big_payload.size() + 18);
    CHECK(summary.merkle_root_hex.size() == 64);
    CHECK(summary.slab_bytes > 0);
    CHECK(!summary.merkle_sidecar_path.empty());
    CHECK(fs::exists(summary.merkle_sidecar_path));

    // 2. Verify Merkle Root rejects mismatch (both eager and lazy).
    {
        plyfs_fuse::SlabLowerSource bad_lower;
        std::string bad_root = summary.merkle_root_hex;
        bad_root[0] = (bad_root[0] == 'a') ? 'b' : 'a';
        std::string bad_err;
        CHECK(!bad_lower.open(slab_path.string(), bad_root, &bad_err, plyfs_fuse::SlabMerkleMode::Eager));
        CHECK(bad_err.find("Merkle root mismatch") != std::string::npos);
        bad_err.clear();
        CHECK(!bad_lower.open(slab_path.string(), bad_root, &bad_err, plyfs_fuse::SlabMerkleMode::Lazy));
        CHECK(bad_err.find("Merkle root mismatch") != std::string::npos);
    }

    // 3. Open in Auto mode (should activate Lazy PLMK1 sidecar automatically).
    std::string upper_root = summary.merkle_root_hex;
    for (char &c : upper_root) {
        if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
    }
    plyfs_fuse::SlabLowerSource lower;
    CHECK(lower.open(slab_path.string(), upper_root, &err, plyfs_fuse::SlabMerkleMode::Auto));
    CHECK(std::string(lower.kind_name()) == "slab");
    CHECK(lower.verified_merkle_root() == summary.merkle_root_hex);
    CHECK(lower.merkle_lazy_active());
    CHECK(lower.merkle_chunk_count() >= 3);
    CHECK(lower.stats().loaded_from_footer);

    // Verify every 64 KiB chunk on demand.
    for (uint64_t ci = 0; ci < lower.merkle_chunk_count(); ++ci) {
        CHECK(lower.verify_slab_chunk(ci, &err));
    }

    // 4. stat_path checks (root, dir, executable, regular, symlink, missing).
    struct stat st{};
    CHECK(lower.stat_path("/", &st) == 0);
    CHECK(S_ISDIR(st.st_mode));
    CHECK((st.st_mode & 0222) == 0);

    CHECK(lower.stat_path("/bin/tool", &st) == 0);
    CHECK(S_ISREG(st.st_mode));
    CHECK((st.st_mode & 0111) == 0111);
    CHECK((st.st_mode & 0222) == 0);
    CHECK(st.st_size == 18);

    CHECK(lower.stat_path("/lib/Std/HashMap.olean", &st) == 0);
    CHECK(S_ISREG(st.st_mode));
    CHECK((st.st_mode & 0777) == 0444);
    CHECK(static_cast<size_t>(st.st_size) == big_payload.size());

    CHECK(lower.stat_path("/lib/Std/latest.olean", &st) == 0);
    CHECK(S_ISLNK(st.st_mode));

    CHECK(lower.stat_path("/nonexistent", &st) == -ENOENT);

    // 5. list_dir checks.
    std::vector<plyfs::ViewEntry> entries;
    CHECK(lower.list_dir("/", &entries) == 0);
    CHECK(entries.size() == 4);

    CHECK(lower.list_dir("/lib/Std", &entries) == 0);
    CHECK(entries.size() == 2);

    // 6. read_symlink checks.
    std::string target;
    CHECK(lower.read_symlink("/lib/Std/latest.olean", &target) == 0);
    CHECK(target == "HashMap.olean");

    CHECK(lower.read_symlink("/escape_link", &target) == -EACCES);
    lower.set_symlink_policy(plyfs_fuse::SymlinkPolicy::Raw);
    CHECK(lower.read_symlink("/escape_link", &target) == 0);
    CHECK(target == "/etc/passwd");

    // 7. open_readonly_file + pread_handle + close_handle.
    uint64_t fh = 0;
    uint64_t fsz = 0;
    CHECK(lower.open_readonly_file("/lib/Std/HashMap.olean", &fh, &fsz) == 0);
    CHECK(fsz == big_payload.size());
    std::string read_back(fsz, '\0');
    size_t got = 0;
    while (got < fsz) {
        const ssize_t n = lower.pread_handle(fh, read_back.data() + got,
                                             std::min<size_t>(32768, fsz - got), got);
        CHECK(n > 0);
        got += static_cast<size_t>(n);
    }
    CHECK(read_back == big_payload);
    CHECK(lower.pread_handle(fh, read_back.data(), 16, fsz) == 0);
    lower.close_handle(fh);

    // 8. stat_fs read-only check.
    struct statvfs vfs{};
    CHECK(lower.stat_fs(&vfs) == 0);
    CHECK((vfs.f_flag & ST_RDONLY) != 0);
    CHECK(vfs.f_bfree == 0);
    lower.close();

    // 9. Tampered chunk 1 detected on-demand by verify_slab_chunk, and tampered chunk 0 caught at mount!
    const fs::path tampered_slab = base / "tampered.slab";
    const fs::path tampered_sc = base / "tampered.slab.merkle";
    fs::copy_file(slab_path, tampered_slab);
    fs::copy_file(summary.merkle_sidecar_path, tampered_sc);

    // Flip 1 byte in chunk 1 (middle data chunk)
    flip_byte_at(tampered_slab, plyfs_fuse::kSlabMerkleChunkBytes + 128);
    {
        plyfs_fuse::SlabLowerSource t_lower;
        CHECK(t_lower.open(tampered_slab.string(), summary.merkle_root_hex, &err, plyfs_fuse::SlabMerkleMode::Lazy));
        std::string terr;
        CHECK(!t_lower.verify_slab_chunk(1, &terr));
        CHECK(terr.find("Merkle verification failed") != std::string::npos);
        t_lower.close();
    }
    // Flip 1 byte in chunk 0 (superblock) -> rejected pre-mount in Lazy mode!
    flip_byte_at(tampered_slab, 16);
    {
        plyfs_fuse::SlabLowerSource t_lower;
        std::string terr;
        CHECK(!t_lower.open(tampered_slab.string(), summary.merkle_root_hex, &terr, plyfs_fuse::SlabMerkleMode::Lazy));
        CHECK(terr.find("chunk 0") != std::string::npos);
    }

    // 10. Tampered PLMK1 sidecar rejected pre-mount!
    flip_byte_at(tampered_sc, 64);
    {
        plyfs_fuse::SlabLowerSource t_lower;
        std::string terr;
        CHECK(!t_lower.open(tampered_slab.string(), summary.merkle_root_hex, &terr, plyfs_fuse::SlabMerkleMode::Lazy));
        CHECK(terr.find("tampered sidecar") != std::string::npos);
    }

    fs::remove_all(base);
    std::cout << "test_slab_lower: ALL CHECKS PASSED (merkle=" << summary.merkle_root_hex.substr(0, 16)
              << "..., raw=" << summary.raw_bytes << " -> slab=" << summary.slab_bytes
              << ", chunks=" << ((summary.slab_bytes + 65535) / 65536) << ")\n";
    return 0;
}
