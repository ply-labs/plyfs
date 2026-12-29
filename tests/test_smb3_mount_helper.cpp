/**
 * @file test_smb3_mount_helper.cpp
 * @brief Unit and live-IPC tests for SMB3 drive/directory mount planner
 *        and PLYMNT01 privileged mount delegation service.
 */

#include "../src/frontends/smb3/smb3_mount_helper.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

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

bool contains(const std::string &haystack, const std::string &needle) {
    return haystack.find(needle) != std::string::npos;
}

void test_classify_and_validate() {
    using namespace plyfs_smb3;
    using plyfs_frontend::HostOs;

    check(classify_mount_target("Z:", HostOs::kWindows) == MountTargetKind::kDriveLetter,
          "Win Z: is drive letter");
    check(classify_mount_target("z:\\", HostOs::kWindows) == MountTargetKind::kDriveLetter,
          "Win z:\\ is drive letter");
    check(classify_mount_target("C:\\work\\plyfs", HostOs::kWindows) == MountTargetKind::kDirectory,
          "Win C:\\work\\plyfs is directory");
    check(classify_mount_target("/mnt/plyfs", HostOs::kLinux) == MountTargetKind::kDirectory,
          "Linux /mnt/plyfs is directory");
    check(classify_mount_target("/Volumes/plyfs", HostOs::kMacOs) == MountTargetKind::kDirectory,
          "macOS /Volumes/plyfs is directory");
    check(classify_mount_target("Z:", HostOs::kLinux) == MountTargetKind::kInvalid,
          "Linux Z: is invalid");
    check(classify_mount_target("", HostOs::kWindows) == MountTargetKind::kInvalid,
          "empty target is invalid");

    MountRequest req;
    req.bind_address = "127.0.0.1";
    req.port = 44500;
    req.share_name = "plyfs";
    req.mount_target = "C:\\work\\plyfs";
    check(validate_mount_request(req, HostOs::kWindows).ok, "valid Win directory request");

    MountRequest bad_ip = req;
    bad_ip.bind_address = "192.168.1.5";
    check(!validate_mount_request(bad_ip, HostOs::kWindows).ok, "reject non-loopback IP");

    MountRequest bad_shell = req;
    bad_shell.mount_target = "C:\\work\\plyfs & calc.exe";
    check(!validate_mount_request(bad_shell, HostOs::kWindows).ok, "reject shell metacharacters");

    MountRequest bad_trav = req;
    bad_trav.mount_target = "C:\\work\\..\\Windows";
    check(!validate_mount_request(bad_trav, HostOs::kWindows).ok, "reject .. traversal");

    MountRequest bad_cdrive = req;
    bad_cdrive.mount_target = "C:";
    check(!validate_mount_request(bad_cdrive, HostOs::kWindows).ok, "reject system drive C:");

    MountRequest bad_share = req;
    bad_share.share_name = "plyfs;rm";
    check(!validate_mount_request(bad_share, HostOs::kWindows).ok, "reject unsafe share_name");

    MountRequest bad_port = req;
    bad_port.port = 0;
    check(!validate_mount_request(bad_port, HostOs::kWindows).ok, "reject port 0");
}

void test_windows_planner_matrix() {
    using namespace plyfs_smb3;
    using plyfs_frontend::HostOs;

    // 1. Win11 24H2+ non-admin drive letter -> native /TCPPORT:, zero admin!
    MountHostEnv win11_user;
    win11_user.os = HostOs::kWindows;
    win11_user.win_build = 26100;
    win11_user.is_admin = false;
    win11_user.developer_mode = false;
    win11_user.has_tcpport = true;

    MountRequest drv_req;
    drv_req.bind_address = "127.0.0.1";
    drv_req.port = 44500;
    drv_req.share_name = "plyfs";
    drv_req.mount_target = "Z:";

    auto p1 = plan_smb_mount(win11_user, drv_req);
    check(p1.ok, "Win11 non-admin drive mount ok");
    check(p1.strategy == MountStrategy::kDirectDrive, "Win11 drive strategy direct-drive");
    check(p1.uses_tcpport && !p1.uses_portproxy && !p1.uses_delegation,
          "Win11 drive uses /TCPPORT: without portproxy or delegation");
    check(p1.mount_commands.size() == 1 && contains(p1.mount_commands[0], "/TCPPORT:44500"),
          "Win11 drive command includes /TCPPORT:44500");

    // 2. Win11 24H2+ non-admin directory mount WITH Developer Mode -> direct zero-admin!
    MountHostEnv win11_dev = win11_user;
    win11_dev.developer_mode = true;
    MountRequest dir_req = drv_req;
    dir_req.mount_target = "C:\\work\\plyfs";

    auto p2 = plan_smb_mount(win11_dev, dir_req);
    check(p2.ok, "Win11 DevMode dir mount ok");
    check(p2.strategy == MountStrategy::kDirectDirectory, "Win11 DevMode dir direct-directory");
    check(p2.mount_commands.size() == 2 && contains(p2.mount_commands[1], "mklink /D"),
          "Win11 DevMode dir runs net use + mklink /D");
    check(p2.unmount_commands.size() == 2 && contains(p2.unmount_commands[0], "rmdir"),
          "Win11 DevMode dir unmount removes symlink + net use");

    // 3. Win11 24H2+ non-admin directory mount WITHOUT DevMode + delegation service -> delegated!
    MountRequest dir_del = dir_req;
    dir_del.delegation_endpoint = R"(\\.\pipe\plyfs-mount-svc)";
    auto p3 = plan_smb_mount(win11_user, dir_del);
    check(p3.ok && p3.uses_delegation && p3.strategy == MountStrategy::kDelegatedService,
          "Win11 non-DevMode dir delegates to plyfs service");

    // 4. Win10 (19045) non-admin WITHOUT delegation service -> needs-privileged-service
    MountHostEnv win10_user;
    win10_user.os = HostOs::kWindows;
    win10_user.win_build = 19045;
    win10_user.is_admin = false;
    win10_user.developer_mode = false;
    win10_user.has_tcpport = false;

    auto p4 = plan_smb_mount(win10_user, dir_req);
    check(!p4.ok && p4.strategy == MountStrategy::kNeedsPrivilegedService,
          "Win10 non-admin without service reports needs-privileged-service");
    check(p4.uses_portproxy, "Win10 plan notes portproxy requirement");

    // 5. Win10 (19045) non-admin WITH delegation service -> fully automated delegated-service!
    auto p5 = plan_smb_mount(win10_user, dir_del);
    check(p5.ok && p5.uses_delegation && p5.strategy == MountStrategy::kDelegatedService,
          "Win10 non-admin with service delegates portproxy + net use + mklink /D");
    check(p5.mount_commands.size() == 3 &&
              contains(p5.mount_commands[0], "portproxy add") &&
              contains(p5.mount_commands[2], "mklink /D"),
          "Win10 delegated dir plan has 3 commands (portproxy, net use, mklink /D)");
    check(p5.unmount_commands.size() == 3 &&
              contains(p5.unmount_commands[0], "rmdir") &&
              contains(p5.unmount_commands[2], "portproxy delete"),
          "Win10 delegated dir unmount cleans symlink, net use, and portproxy");
    check(p5.unc_path == "\\\\127.0.0.2\\plyfs", "Win10 portproxy UNC uses 127.0.0.2");

    // 6. JSON formatting smoke check
    std::string j = format_mount_plan(win10_user, p5, true);
    check(contains(j, "\"strategy\":\"delegated-service\"") &&
              contains(j, "\"win_build\":19045") &&
              contains(j, "\"transport_tier\":\"win10-portproxy-fallback\""),
          "JSON plan formatting includes strategy, win_build, and transport_tier");

    // 7. Win10 (19045) Admin WITH Wintun + port_445_busy=true -> Tier 2 Wintun Multichannel!
    MountHostEnv win10_wintun_admin;
    win10_wintun_admin.os = HostOs::kWindows;
    win10_wintun_admin.win_build = 19045;
    win10_wintun_admin.is_admin = true;
    win10_wintun_admin.has_tcpport = false;
    win10_wintun_admin.port_445_busy = true;  // LanmanServer stays Running!
    win10_wintun_admin.wintun_available = true;

    auto p6 = plan_smb_mount(win10_wintun_admin, drv_req);
    check(p6.ok, "Win10 Admin + Wintun + port_445_busy drive mount ok");
    check(p6.transport_tier == MountTransportTier::kWin10WintunMultichannel,
          "Win10 Wintun selects Tier 2 transport_tier");
    check(p6.uses_wintun && !p6.uses_portproxy && !p6.uses_tcpport,
          "Win10 Wintun uses Wintun without portproxy or /TCPPORT:");
    check(p6.multichannel_nics == 2, "Win10 Wintun defaults to 2-NIC Multichannel");
    check(p6.unc_path == "\\\\10.255.250.2\\plyfs", "Win10 Wintun UNC uses 10.255.250.2");
    check(p6.mount_commands.size() == 1 && contains(p6.mount_commands[0], "net use Z: \\\\10.255.250.2\\plyfs"),
          "Win10 Wintun drive command has zero netsh portproxy");

    // 8. Win10 (19045) non-admin WITH Wintun + delegation service -> delegated Tier 2!
    MountHostEnv win10_wintun_user = win10_wintun_admin;
    win10_wintun_user.is_admin = false;
    auto p7 = plan_smb_mount(win10_wintun_user, dir_del);
    check(p7.ok && p7.uses_wintun && p7.uses_delegation &&
              p7.strategy == MountStrategy::kDelegatedService &&
              p7.transport_tier == MountTransportTier::kWin10WintunMultichannel,
          "Win10 non-admin Wintun dir delegates cleanly to mount service");
    std::string j2 = format_mount_plan(win10_wintun_admin, p6, true);
    check(contains(j2, "\"transport_tier\":\"win10-wintun-multichannel\"") &&
              contains(j2, "\"uses_wintun\":true") &&
              contains(j2, "\"multichannel_nics\":2"),
          "JSON plan formatting includes Wintun tier and multichannel_nics");

    // 9. Win10 (19045) WITHOUT Wintun + port_445_busy=true -> Tier 3 unsupported
    MountHostEnv win10_busy_nowintun = win10_wintun_admin;
    win10_busy_nowintun.wintun_available = false;
    auto p8 = plan_smb_mount(win10_busy_nowintun, drv_req);
    check(!p8.ok && p8.strategy == MountStrategy::kUnsupported &&
              p8.transport_tier == MountTransportTier::kWin10PortProxyFallback,
          "Win10 without Wintun and port 445 busy cleanly falls back to unsupported");
}

void test_posix_planner_matrix() {
    using namespace plyfs_smb3;
    using plyfs_frontend::HostOs;

    MountHostEnv mac_env;
    mac_env.os = HostOs::kMacOs;
    mac_env.is_admin = false;
    MountRequest mac_req;
    mac_req.bind_address = "127.0.0.1";
    mac_req.port = 44500;
    mac_req.share_name = "plyfs";
    mac_req.mount_target = "/tmp/plyfs_mnt";

    auto pm = plan_smb_mount(mac_env, mac_req);
    check(pm.ok && pm.strategy == MountStrategy::kDirectDirectory &&
              contains(pm.mount_commands[0], "mount_smbfs"),
          "macOS unprivileged mount_smbfs directory mount");

    MountHostEnv lin_user;
    lin_user.os = HostOs::kLinux;
    lin_user.is_admin = false;
    auto pl_fail = plan_smb_mount(lin_user, mac_req);
    check(!pl_fail.ok && pl_fail.strategy == MountStrategy::kNeedsPrivilegedService,
          "Linux non-root without service reports needs-privileged-service");

    MountRequest lin_del = mac_req;
    lin_del.delegation_endpoint = "/tmp/plyfs-mount-svc.sock";
    auto pl_del = plan_smb_mount(lin_user, lin_del);
    check(pl_del.ok && pl_del.uses_delegation &&
              contains(pl_del.mount_commands[0], "mount -t cifs"),
          "Linux non-root with service delegates mount -t cifs");
}

void test_wire_roundtrip_and_live_ipc() {
    using namespace plyfs_smb3;

    MountRequest req;
    req.bind_address = "127.0.0.1";
    req.port = 44512;
    req.share_name = "plyfs";
#ifdef _WIN32
    req.mount_target = "C:\\work\\plyfs_test";
    std::string ep = R"(\\.\pipe\plyfs_mount_test_)" + std::to_string(GetCurrentProcessId());
#else
    req.mount_target = "/tmp/plyfs_test_mnt";
    std::string ep = "/tmp/plyfs_mount_test_" + std::to_string(::getpid()) + ".sock";
#endif
    req.delegation_endpoint = ep;
    req.proxy_bind_address = "127.0.0.2";
    req.dry_run = true;

    // 1. Wire encode/decode round-trip
    std::string wire = encode_delegation_request("MOUNT", req);
    std::string action;
    MountRequest decoded;
    std::string err;
    check(decode_delegation_request(wire, &action, &decoded, &err), "wire decode ok");
    check(action == "MOUNT" && decoded.port == 44512 && decoded.mount_target == req.mount_target &&
              decoded.dry_run,
          "wire decode preserves all fields");

    // 2. Live OS IPC round-trip (Win32 Named Pipe on Windows, Unix Domain Socket on POSIX)
    MountDelegationServer srv(ep, /*dry_run=*/true);
    check(srv.start(), "delegation server start");
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    auto ping = call_mount_delegation_service(ep, "PING", req);
    check(ping.ok && ping.message == "PONG", "live IPC PING -> PONG");

    auto mres = call_mount_delegation_service(ep, "MOUNT", req);
    check(mres.ok && mres.delegated && !mres.unc_path.empty(),
          "live IPC MOUNT (dry_run) succeeds");

    auto ures = call_mount_delegation_service(ep, "UNMOUNT", req);
    check(ures.ok && ures.delegated, "live IPC UNMOUNT (dry_run) succeeds");

    // 3. Reject malicious injection over live IPC
    MountRequest evil = req;
    evil.mount_target = "C:\\work\\x & whoami";
    auto eres = call_mount_delegation_service(ep, "MOUNT", evil);
    check(!eres.ok, "live IPC rejects shell injection payload");

    srv.stop();
    check(!srv.is_running(), "delegation server stopped cleanly");
}

}  // namespace

int main() {
    test_classify_and_validate();
    test_windows_planner_matrix();
    test_posix_planner_matrix();
    test_wire_roundtrip_and_live_ipc();
    std::printf("test_smb3_mount_helper: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
