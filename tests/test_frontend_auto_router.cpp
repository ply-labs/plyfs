#include "../src/frontends/frontend_auto_router.h"

#include <cstdio>
#include <cstdlib>
#include <string>

using namespace plyfs_frontend;

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char *expr, int line) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
    }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

void test_kernel_version_parser() {
    int maj = -1, min = -1;
    CHECK(parse_kernel_version("6.12.105-generic", &maj, &min));
    CHECK(maj == 6 && min == 12);

    CHECK(parse_kernel_version("6.8.0-45-generic", &maj, &min));
    CHECK(maj == 6 && min == 8);

    CHECK(parse_kernel_version("24.4.0", &maj, &min));
    CHECK(maj == 24 && min == 4);

    CHECK(!parse_kernel_version("", &maj, &min));
    CHECK(!parse_kernel_version("invalid", &maj, &min));
    CHECK(!parse_kernel_version("6", &maj, &min));
}

void test_backend_name_roundtrip() {
    MountBackend b = MountBackend::kAuto;
    CHECK(parse_backend_name("auto", &b) && b == MountBackend::kAuto);
    CHECK(parse_backend_name("fuse-passthrough", &b) && b == MountBackend::kFusePassthrough);
    CHECK(parse_backend_name("FUSE_PASSTHROUGH", &b) && b == MountBackend::kFusePassthrough);
    CHECK(parse_backend_name("fuse3", &b) && b == MountBackend::kFuse3);
    CHECK(parse_backend_name("fskit", &b) && b == MountBackend::kFskit);
    CHECK(parse_backend_name("smb-loopback", &b) && b == MountBackend::kSmbLoopback);
    CHECK(parse_backend_name("smb3", &b) && b == MountBackend::kSmbLoopback);
    CHECK(parse_backend_name("direct-shm-portal", &b) && b == MountBackend::kDirectShmPortal);
    CHECK(parse_backend_name("portal", &b) && b == MountBackend::kDirectShmPortal);
    CHECK(!parse_backend_name("unknown-backend", &b));
}

void test_linux_auto_routing() {
    // 1. Linux >= 6.9 with /dev/fuse -> FUSE Passthrough, fallback: FUSE3 -> SMB3
    HostFrontendCaps modern_linux;
    modern_linux.os = HostOs::kLinux;
    modern_linux.kernel_major = 6;
    modern_linux.kernel_minor = 12;
    modern_linux.has_dev_fuse = true;
    modern_linux.has_fuse_passthrough = true;

    auto d1 = select_mount_backend(modern_linux, AutoRouteOptions{});
    CHECK(d1.ok);
    CHECK(d1.selected == MountBackend::kFusePassthrough);
    CHECK(!d1.fell_back);
    CHECK(d1.fallback_chain.size() == 2);
    CHECK(d1.fallback_chain[0] == MountBackend::kFuse3);
    CHECK(d1.fallback_chain[1] == MountBackend::kSmbLoopback);

    // 2. Co-located client preferring Direct/SHM Portal -> DirectShmPortal first
    AutoRouteOptions portal_opts;
    portal_opts.prefer_direct_portal = true;
    auto d2 = select_mount_backend(modern_linux, portal_opts);
    CHECK(d2.ok);
    CHECK(d2.selected == MountBackend::kDirectShmPortal);
    CHECK(!d2.fell_back);
    CHECK(d2.fallback_chain.size() == 3);
    CHECK(d2.fallback_chain[0] == MountBackend::kFusePassthrough);

    // 3. Co-located client + require_kernel_vfs -> must NOT select DirectShmPortal
    portal_opts.require_kernel_vfs = true;
    auto d3 = select_mount_backend(modern_linux, portal_opts);
    CHECK(d3.ok);
    CHECK(d3.selected == MountBackend::kFusePassthrough);

    // 4. Linux < 6.9 with /dev/fuse -> FUSE3, fallback: SMB3
    HostFrontendCaps older_linux = modern_linux;
    older_linux.kernel_minor = 8;
    older_linux.has_fuse_passthrough = false;
    auto d4 = select_mount_backend(older_linux, AutoRouteOptions{});
    CHECK(d4.ok);
    CHECK(d4.selected == MountBackend::kFuse3);
    CHECK(d4.fallback_chain.size() == 1);
    CHECK(d4.fallback_chain[0] == MountBackend::kSmbLoopback);

    // 5. Linux container without /dev/fuse -> SMB3 Loopback (driverless fallback!)
    HostFrontendCaps container_linux = modern_linux;
    container_linux.has_dev_fuse = false;
    container_linux.has_fuse_passthrough = false;
    auto d5 = select_mount_backend(container_linux, AutoRouteOptions{});
    CHECK(d5.ok);
    CHECK(d5.selected == MountBackend::kSmbLoopback);
    CHECK(d5.fallback_chain.empty());
}

void test_windows_and_macos_routing() {
    // Windows default -> SMB3 Loopback
    HostFrontendCaps win;
    win.os = HostOs::kWindows;
    auto dw = select_mount_backend(win, AutoRouteOptions{});
    CHECK(dw.ok);
    CHECK(dw.selected == MountBackend::kSmbLoopback);
    CHECK(!dw.fell_back);

    // Windows requesting FUSE Passthrough with allow_fallback=true -> falls back to SMB3
    AutoRouteOptions req_fuse;
    req_fuse.requested = MountBackend::kFusePassthrough;
    req_fuse.allow_fallback = true;
    auto dw_fb = select_mount_backend(win, req_fuse);
    CHECK(dw_fb.ok);
    CHECK(dw_fb.selected == MountBackend::kSmbLoopback);
    CHECK(dw_fb.fell_back);

    // Windows requesting FUSE Passthrough with allow_fallback=false -> fails cleanly
    req_fuse.allow_fallback = false;
    auto dw_nofb = select_mount_backend(win, req_fuse);
    CHECK(!dw_nofb.ok);

    // macOS >= 15.4 -> FSKit, fallback SMB3
    HostFrontendCaps mac;
    mac.os = HostOs::kMacOs;
    mac.kernel_major = 24;
    mac.kernel_minor = 4;
    mac.has_fskit = true;
    auto dm = select_mount_backend(mac, AutoRouteOptions{});
    CHECK(dm.ok);
    CHECK(dm.selected == MountBackend::kFskit);
    CHECK(dm.fallback_chain.size() == 1);
    CHECK(dm.fallback_chain[0] == MountBackend::kSmbLoopback);
}

void test_live_host_probe_and_formatting() {
    HostFrontendCaps live = probe_host_frontend_caps();
    CHECK(live.os != HostOs::kUnknown);
    CHECK(live.has_smb_loopback);
    CHECK(live.has_direct_shm_portal);

    auto d = select_mount_backend(live, AutoRouteOptions{});
    CHECK(d.ok);

    std::string text = format_probe_summary(live, d, false);
    std::string json = format_probe_summary(live, d, true);
    CHECK(text.find("plyfs frontend probe") != std::string::npos);
    CHECK(text.find(backend_name(d.selected)) != std::string::npos);
    CHECK(json.find("\"selected\":\"") != std::string::npos);
    CHECK(json.find("\"capabilities\":{") != std::string::npos);
}

}  // namespace

int main() {
    test_kernel_version_parser();
    test_backend_name_roundtrip();
    test_linux_auto_routing();
    test_windows_and_macos_routing();
    test_live_host_probe_and_formatting();

    std::printf("test_frontend_auto_router: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
