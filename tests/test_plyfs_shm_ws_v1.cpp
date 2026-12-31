/**
 * @file test_plyfs_shm_ws_v1.cpp
 *
 * Tier 0 PLYSHM_WS_V1 live SHM L2 ring & `.plyfs-ws.bin` manifest verification.
 */

#include "lower_source.h"
#include "overlay_store.h"
#include "readonly_lower.h"
#include "shm_accel_server.h"
#include "shm_ring_protocol.h"
#include "workspace_shm_manifest.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <linux/futex.h>
#include <memory>
#include <string>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <atomic>
#include <mutex>
#include <vector>

namespace fs = std::filesystem;

#define CHECK(cond)                                                                           \
    do {                                                                                      \
        if (!(cond)) {                                                                        \
            std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            std::abort();                                                                     \
        }                                                                                     \
    } while (0)

namespace {

inline void futex_wake(std::atomic<uint32_t> *addr) noexcept {
    ::syscall(SYS_futex, reinterpret_cast<uint32_t *>(addr), FUTEX_WAKE, 1, nullptr, nullptr, 0);
}

inline void futex_wait(std::atomic<uint32_t> *addr, uint32_t val) noexcept {
    ::syscall(SYS_futex, reinterpret_cast<uint32_t *>(addr), FUTEX_WAIT, val, nullptr, nullptr, 0);
}

struct ShmClient {
    int fd = -1;
    void *base = nullptr;
    size_t total_size = 0;
    plyfs_shm::ShmHeader *hdr = nullptr;
    plyfs_shm::L2RingControl *l2_ctl = nullptr;
    plyfs_shm::L2Slot *l2_slots = nullptr;

    bool open(const std::string &path) {
        fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
        if (fd < 0) return false;
        plyfs_shm::ShmHeader tmp{};
        if (::pread(fd, &tmp, sizeof(tmp), 0) != static_cast<ssize_t>(sizeof(tmp))) {
            ::close(fd);
            fd = -1;
            return false;
        }
        if (tmp.magic != plyfs_shm::kShmMagic || tmp.version != plyfs_shm::kShmVersion) {
            ::close(fd);
            fd = -1;
            return false;
        }
        total_size = static_cast<size_t>(tmp.total_size);
        base = ::mmap(nullptr, total_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (base == MAP_FAILED) {
            base = nullptr;
            ::close(fd);
            fd = -1;
            return false;
        }
        auto *raw = static_cast<uint8_t *>(base);
        hdr = reinterpret_cast<plyfs_shm::ShmHeader *>(raw);
        l2_ctl = reinterpret_cast<plyfs_shm::L2RingControl *>(raw + hdr->l2_offset);
        l2_slots = reinterpret_cast<plyfs_shm::L2Slot *>(raw + hdr->l2_slots_offset);
        return hdr->ready.load(std::memory_order_acquire) != 0;
    }

    ~ShmClient() {
        if (base) ::munmap(base, total_size);
        if (fd >= 0) ::close(fd);
    }

    int call_l2(uint32_t op,
                const std::string &path1,
                const void *in_data,
                uint32_t in_len,
                std::vector<uint8_t> *out_data = nullptr,
                int64_t *st_size_out = nullptr) {
        auto &slot = l2_slots[0];
        uint32_t expected = plyfs_shm::kL2StateFree;
        while (!slot.state.compare_exchange_weak(
            expected, plyfs_shm::kL2StateClaimed, std::memory_order_acq_rel)) {
            expected = plyfs_shm::kL2StateFree;
        }
        slot.op = op;
        slot.err = 0;
        slot.arg_mode = 0644;
        slot.arg_flags = 0;
        slot.path1_len = static_cast<uint32_t>(path1.size());
        slot.path2_len = 0;
        slot.data_len = in_len;
        slot.st_size = 0;
        if (!path1.empty()) {
            std::memcpy(slot.path1, path1.data(), path1.size());
        }
        if (in_data && in_len > 0) {
            std::memcpy(slot.data, in_data, in_len);
        }

        slot.state.store(plyfs_shm::kL2StateSubmitted, std::memory_order_release);
        if (l2_ctl->server_sleeping.load(std::memory_order_acquire) != 0) {
            l2_ctl->doorbell.fetch_add(1, std::memory_order_release);
            futex_wake(&l2_ctl->doorbell);
        }

        for (;;) {
            const uint32_t st = slot.state.load(std::memory_order_acquire);
            if (st == plyfs_shm::kL2StateDone) break;
            futex_wait(&slot.state, st);
        }

        const int err = slot.err;
        if (st_size_out) *st_size_out = slot.st_size;
        if (out_data) {
            out_data->assign(slot.data, slot.data + slot.data_len);
        }
        slot.state.store(plyfs_shm::kL2StateFree, std::memory_order_release);
        return err;
    }
};

uint32_t read_u32_le(const std::vector<uint8_t> &b, size_t off) {
    return static_cast<uint32_t>(b[off]) |
           (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}

void write_file_bytes(const fs::path &p, const std::string &content) {
    std::ofstream f(p, std::ios::binary);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    CHECK(f.good());
}

std::vector<uint8_t> read_file_bytes(const fs::path &p) {
    std::ifstream f(p, std::ios::binary);
    CHECK(f.good());
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(f), {});
}

} // namespace

int main(int argc, char **argv) {
    std::string export_dir;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--export-dir") {
            export_dir = argv[i + 1];
        }
    }

    const fs::path tmp = fs::temp_directory_path() /
                         ("plyfs_shm_ws_v1_test_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp / "lower");
    fs::create_directories(tmp / "upper");
    fs::create_directories(tmp / "snapshots");
    fs::create_directories(tmp / "mount");

    write_file_bytes(tmp / "lower" / "keep.txt", "original-keep");
    write_file_bytes(tmp / "lower" / "edit.txt", "v0");
    write_file_bytes(tmp / "lower" / "remove.txt", "bye");

    auto ro_lower = std::make_shared<plyfs_fuse::ReadonlyLower>();
    std::string err;
    CHECK(ro_lower->open_root((tmp / "lower").string(), &err));
    ro_lower->set_symlink_policy(plyfs_fuse::SymlinkPolicy::RejectEscape);
    auto lower = std::make_shared<plyfs_fuse::DirLowerSource>(ro_lower);

    plyfs_fuse::OverlayStore store;
    CHECK(store.open(lower, (tmp / "upper").string(),
                     plyfs_fuse::SymlinkPolicy::RejectEscape, &err, false, "posix"));

    const fs::path shm_path = tmp / "plyfs.shm";
    const fs::path manifest_path = tmp / "mount" / ".plyfs-ws.bin";

    std::mutex inv_mu;
    std::vector<std::string> invalidated_paths;
    std::atomic<int> before_hook_calls{0};
    auto inv_fn = [&](const std::vector<std::string> &paths) {
        std::lock_guard<std::mutex> lk(inv_mu);
        invalidated_paths.insert(invalidated_paths.end(), paths.begin(), paths.end());
    };
    auto has_invalidated = [&](const std::string &needle) -> bool {
        std::lock_guard<std::mutex> lk(inv_mu);
        for (const auto &p : invalidated_paths) {
            if (p == needle) return true;
        }
        return false;
    };
    auto clear_invalidated = [&]() {
        std::lock_guard<std::mutex> lk(inv_mu);
        invalidated_paths.clear();
    };

    plyfs_fuse::ShmAccelServer server(&store, shm_path.string(), inv_fn);
    plyfs_fuse::ShmAccelServer::WorkspaceConfig ws_cfg;
    ws_cfg.before_snapshot_or_rollback = [&]() {
        before_hook_calls.fetch_add(1, std::memory_order_relaxed);
    };
    ws_cfg.snapshots_dir = (tmp / "snapshots").string();
    ws_cfg.manifest_path = manifest_path.string();
    ws_cfg.manifest.workspace_id = "sbx-live-e2e";
    ws_cfg.manifest.source_root = (tmp / "lower").string();
    ws_cfg.manifest.mount_dir = (tmp / "mount").string();
    ws_cfg.manifest.upper_slab_path = (tmp / "upper").string();
    ws_cfg.manifest.scratch_dirs = {"target", "node_modules/.cache"};
    std::memset(ws_cfg.manifest.root_digest, 0x42, 32);
    server.set_workspace_config(std::move(ws_cfg));

    CHECK(server.start(&err));
    CHECK(fs::exists(manifest_path));

    // Verify manifest header + CRC32
    const auto manifest_bytes = read_file_bytes(manifest_path);
    CHECK(manifest_bytes.size() > plyfs_ws::kWsManifestHeaderBytes);
    CHECK(std::memcmp(manifest_bytes.data(), "PLYWS001", 8) == 0);
    CHECK(read_u32_le(manifest_bytes, 8) == 1u);
    const uint32_t m_plen = read_u32_le(manifest_bytes, 24);
    const uint32_t m_crc = read_u32_le(manifest_bytes, 28);
    CHECK(plyfs_ws::kWsManifestHeaderBytes + m_plen == manifest_bytes.size());
    CHECK(plyfs_ws::crc32_ieee(manifest_bytes.data() + 64, m_plen) == m_crc);

    ShmClient client;
    CHECK(client.open(shm_path.string()));

    // 1. WS_FORK (creates default __ws_base__)
    int64_t ep = 0;
    CHECK(client.call_l2(plyfs_shm::kL2OpWsFork, "", nullptr, 0, nullptr, &ep) == 0);
    CHECK(ep >= 2);

    // 2. Write one file & create checkpoint "cp1"
    const std::string v1 = "version-1";
    CHECK(client.call_l2(plyfs_shm::kL2OpWriteFile, "/edit.txt", v1.data(),
                         static_cast<uint32_t>(v1.size())) == 0);
    CHECK(client.call_l2(plyfs_shm::kL2OpWsCheckpoint, "cp1", nullptr, 0, nullptr, &ep) == 0);

    // 3. Add new file + delete lower file
    const std::string added = "brand-new";
    CHECK(client.call_l2(plyfs_shm::kL2OpWriteFile, "/added.txt", added.data(),
                         static_cast<uint32_t>(added.size())) == 0);
    CHECK(client.call_l2(plyfs_shm::kL2OpUnlink, "/remove.txt", nullptr, 0) == 0);

    // 4. WS_DIFF -> verify PWSD framing + CRC32 + 3 deltas (Added, Modified, Deleted)
    std::vector<uint8_t> pwsd;
    int64_t delta_count = 0;
    CHECK(client.call_l2(plyfs_shm::kL2OpWsDiff, "", nullptr, 0, &pwsd, &delta_count) == 0);
    CHECK(delta_count == 3);
    CHECK(pwsd.size() > 12);
    CHECK(std::memcmp(pwsd.data(), "PWSD", 4) == 0);
    const uint32_t d_plen = read_u32_le(pwsd, 4);
    const uint32_t d_crc = read_u32_le(pwsd, 8);
    CHECK(12u + d_plen == pwsd.size());
    CHECK(plyfs_ws::crc32_ieee(pwsd.data() + 12, d_plen) == d_crc);
    CHECK(read_u32_le(pwsd, 12) == 3u);

    // Optional cross-language export for Rust `plyrun-abi-fs` verification
    if (!export_dir.empty()) {
        fs::create_directories(export_dir);
        {
            plyfs_ws::WorkspaceShmManifestData exp_m;
            exp_m.version = 1;
            exp_m.flags = plyfs_ws::kWsFlagCowInstantFork | plyfs_ws::kWsFlagShmL1Stat |
                          plyfs_ws::kWsFlagScratchExcluded;
            exp_m.generation = static_cast<uint64_t>(ep);
            std::memset(exp_m.root_digest, 0x42, 32);
            exp_m.workspace_id = "sbx-live-e2e";
            exp_m.source_root = (tmp / "lower").string();
            exp_m.mount_dir = (tmp / "mount").string();
            exp_m.shm_ring_path = (fs::path(export_dir) / "ring_hdr.shm").string();
            exp_m.upper_slab_path = (tmp / "upper").string();
            exp_m.scratch_dirs = {"target", "node_modules/.cache"};
            CHECK(plyfs_ws::write_workspace_shm_manifest_atomic(
                (fs::path(export_dir) / ".plyfs-ws.bin").string(), exp_m));
        }
        {
            std::ofstream f(fs::path(export_dir) / "ring_hdr.shm", std::ios::binary);
            f.write(reinterpret_cast<const char *>(client.base), 88);
            CHECK(f.good());
        }
        {
            std::ofstream f(fs::path(export_dir) / "diff.pwsd", std::ios::binary);
            f.write(reinterpret_cast<const char *>(pwsd.data()),
                    static_cast<std::streamsize>(pwsd.size()));
            CHECK(f.good());
        }
    }

    // 5. WS_APPLY is fail-closed EOPNOTSUPP
    CHECK(client.call_l2(plyfs_shm::kL2OpWsApply, "", nullptr, 0) == EOPNOTSUPP);

    // 6. WS_ROLLBACK to "cp1" -> added.txt gone, remove.txt restored, only edit.txt dirty
    //    Also verify FUSE cache invalidation callback & pre-rollback flush hook fire.
    CHECK(before_hook_calls.load() == 2); // WS_FORK + WS_CHECKPOINT
    clear_invalidated();
    CHECK(client.call_l2(plyfs_shm::kL2OpWsRollback, "cp1", nullptr, 0) == 0);
    CHECK(before_hook_calls.load() == 3);
    CHECK(has_invalidated("/"));
    CHECK(has_invalidated("/added.txt"));
    CHECK(has_invalidated("/remove.txt"));
    CHECK(has_invalidated("/edit.txt"));
    pwsd.clear();
    CHECK(client.call_l2(plyfs_shm::kL2OpWsDiff, "", nullptr, 0, &pwsd, &delta_count) == 0);
    CHECK(delta_count == 1);

    // 7. WS_DISCARD deletes snapshot "cp1" and empty path rolls back to __ws_base__
    CHECK(client.call_l2(plyfs_shm::kL2OpWsDiscard, "cp1", nullptr, 0) == 0);
    clear_invalidated();
    CHECK(client.call_l2(plyfs_shm::kL2OpWsDiscard, "", nullptr, 0) == 0);
    CHECK(before_hook_calls.load() == 4);
    CHECK(has_invalidated("/"));
    CHECK(has_invalidated("/edit.txt"));
    CHECK(client.call_l2(plyfs_shm::kL2OpWsDiff, "", nullptr, 0, &pwsd, &delta_count) == 0);
    CHECK(delta_count == 0);

    // 8. Stop cleans up .plyfs-ws.bin
    server.stop();
    CHECK(!fs::exists(manifest_path));

    store.close();
    fs::remove_all(tmp, ec);
    std::printf("test_plyfs_shm_ws_v1: ALL PASS\n");
    return 0;
}
