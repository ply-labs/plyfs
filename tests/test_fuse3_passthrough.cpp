#include "fuse3_passthrough.h"

#include <atomic>
#include <cassert>
#include <cstdio>
#include <iostream>
#include <set>
#include <thread>
#include <vector>

using namespace plyfs_fuse;

static int g_checks = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << "FAIL at line " << __LINE__ << ": " #cond << "\n";      \
            return 1;                                                            \
        }                                                                        \
        ++g_checks;                                                              \
    } while (0)

int main() {
    // 1. Kernel version parsing boundaries
    {
        int maj = 0, min = 0;
        CHECK(parse_linux_kernel_version("6.8.12-generic", &maj, &min));
        CHECK(maj == 6 && min == 8);
        CHECK(parse_linux_kernel_version("6.9.0", &maj, &min));
        CHECK(maj == 6 && min == 9);
        CHECK(parse_linux_kernel_version("6.12.105+", &maj, &min));
        CHECK(maj == 6 && min == 12);
        CHECK(parse_linux_kernel_version("7.0.1-rc2", &maj, &min));
        CHECK(maj == 7 && min == 0);
        CHECK(!parse_linux_kernel_version("", &maj, &min));
        CHECK(!parse_linux_kernel_version("not-a-version", &maj, &min));
    }

    // 2. CAP_SYS_ADMIN (bit 21 = 0x200000) CapEff parsing
    {
        CHECK(parse_cap_eff_has_sys_admin("0000000000200000"));
        CHECK(parse_cap_eff_has_sys_admin("000001ffffffffff"));
        CHECK(parse_cap_eff_has_sys_admin("  0000000000200001"));
        CHECK(!parse_cap_eff_has_sys_admin("0000000000000000"));
        CHECK(!parse_cap_eff_has_sys_admin("00000000001fffff"));
        CHECK(!parse_cap_eff_has_sys_admin(""));
    }

    // 3. Live host probe + JSON formatting
    {
        PassthroughProbeResult live = probe_fuse_passthrough();
        std::string js = format_passthrough_probe_json(live);
        CHECK(js.find("\"kernel_supported\"") != std::string::npos);
        CHECK(js.find("\"has_cap_sys_admin\"") != std::string::npos);
        CHECK(js.find("\"reason\"") != std::string::npos);
#ifdef __linux__
        CHECK(live.is_linux);
        CHECK(!live.kernel_release.empty());
#endif
        std::cout << "Live probe:\n" << js;
    }

    // 4. Mock FUSE_DEV_IOC_BACKING_OPEN / CLOSE lifecycle, concurrency & zero-leak close_all
    {
        std::mutex mock_mu;
        std::set<uint32_t> kernel_table;
        std::atomic<uint32_t> next_id{1};
        std::atomic<bool> inject_eperm{false};

        PassthroughBackingRegistry reg(
            [&](int /*dev_fd*/, unsigned long req, void *arg) -> int {
#ifdef __linux__
                if (req == kFuseDevIocBackingOpen) {
                    if (inject_eperm.load()) return -1;
                    auto *m = static_cast<FuseBackingMap *>(arg);
                    if (!m || m->fd < 0) return -1;
                    uint32_t id = next_id.fetch_add(1);
                    std::lock_guard<std::mutex> lk(mock_mu);
                    kernel_table.insert(id);
                    return static_cast<int>(id);
                }
                if (req == kFuseDevIocBackingClose) {
                    auto *id = static_cast<uint32_t *>(arg);
                    std::lock_guard<std::mutex> lk(mock_mu);
                    return kernel_table.erase(*id) == 1 ? 0 : -1;
                }
#else
                (void)req;
                (void)arg;
#endif
                return -1;
            });

#ifdef __linux__
        // Concurrent open + close stress
        std::vector<std::thread> workers;
        for (int t = 0; t < 4; ++t) {
            workers.emplace_back([&, t]() {
                for (int i = 0; i < 25; ++i) {
                    uint32_t id = reg.open_backing(10, 100 + t * 100 + i);
                    assert(id > 0);
                    bool closed = reg.close_backing(10, id);
                    assert(closed);
                }
            });
        }
        for (auto &w : workers) w.join();

        auto st1 = reg.stats();
        CHECK(st1.active_backings == 0);
        CHECK(st1.total_opens == 100);
        CHECK(st1.total_closes == 100);
        CHECK(st1.fallback_count == 0);
        CHECK(kernel_table.empty());

        // Graceful fallback on EPERM
        inject_eperm.store(true);
        CHECK(reg.open_backing(10, 42) == 0);
        CHECK(reg.stats().fallback_count == 1);

        // close_all drains leaked handles cleanly on unmount
        inject_eperm.store(false);
        uint32_t a = reg.open_backing(10, 50);
        uint32_t b = reg.open_backing(10, 51);
        CHECK(a > 0 && b > 0 && reg.stats().active_backings == 2);
        CHECK(reg.close_all(10) == 2);
        CHECK(reg.stats().active_backings == 0);
        CHECK(kernel_table.empty());
#endif
    }

    std::cout << "test_fuse3_passthrough: ALL " << g_checks << " CHECKS PASSED\n";
    return 0;
}
