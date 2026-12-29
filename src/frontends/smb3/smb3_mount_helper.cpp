/**
 * @file smb3_mount_helper.cpp
 * @brief Cross-platform SMB3 drive-letter and directory mount planner,
 *        executor, and privileged mount-delegation service (`PLYMNT01`).
 */

#include "smb3_mount_helper.h"
#include "smb3_wintun_transport.h"

#if defined(_WIN32) && defined(PLYFS_SMB3_USE_BROKER)
#include "../../broker/broker_pipe_win.h"
#include "../../broker/broker_protocol.h"
#endif

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
#else
#include <cerrno>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace plyfs_smb3 {

namespace {

[[maybe_unused]] constexpr uint32_t kWin11_24H2_Build = 26100;
constexpr const char *kWireMagic = "PLYMNT01";

bool is_safe_share_name(const std::string &s) {
    if (s.empty() || s.size() > 64) return false;
    for (unsigned char c : s) {
        if (!(std::isalnum(c) || c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    return s != "." && s != "..";
}

bool is_loopback_ipv4(const std::string &ip) {
    if (ip.rfind("127.", 0) != 0) return false;
    int parts = 0;
    size_t pos = 0;
    while (pos < ip.size()) {
        size_t dot = ip.find('.', pos);
        std::string seg = (dot == std::string::npos) ? ip.substr(pos) : ip.substr(pos, dot - pos);
        if (seg.empty() || seg.size() > 3) return false;
        for (unsigned char c : seg) {
            if (!std::isdigit(c)) return false;
        }
        int val = std::atoi(seg.c_str());
        if (val < 0 || val > 255) return false;
        ++parts;
        if (dot == std::string::npos) break;
        pos = dot + 1;
    }
    return parts == 4;
}

bool has_shell_metachar(const std::string &s) {
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7f) return true;
        switch (c) {
            case '&':
            case '|':
            case ';':
            case '<':
            case '>':
            case '`':
            case '$':
            case '"':
            case '\'':
            case '^':
            case '%':
            case '!':
                return true;
            default:
                break;
        }
    }
    return false;
}

bool contains_parent_traversal(const std::string &path) {
    size_t i = 0;
    while (i < path.size()) {
        while (i < path.size() && (path[i] == '/' || path[i] == '\\')) ++i;
        size_t start = i;
        while (i < path.size() && path[i] != '/' && path[i] != '\\') ++i;
        if (i - start == 2 && path[start] == '.' && path[start + 1] == '.') {
            return true;
        }
    }
    return false;
}

std::string normalize_drive_letter(const std::string &target) {
    if (target.size() >= 2 && std::isalpha(static_cast<unsigned char>(target[0])) && target[1] == ':') {
        std::string out;
        out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(target[0]))));
        out.push_back(':');
        return out;
    }
    return target;
}

std::string trim_trailing_sep(std::string s) {
    while (s.size() > 1 && (s.back() == '\\' || s.back() == '/')) {
        if (s.size() == 3 && std::isalpha(static_cast<unsigned char>(s[0])) && s[1] == ':') {
            break;
        }
        s.pop_back();
    }
    return s;
}

std::string json_escape(const std::string &in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(static_cast<char>(c)); break;
        }
    }
    return out;
}

std::string sanitize_wire_field(const std::string &s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '\r' || c == '\n' || c == '\t') continue;
        out.push_back(c);
    }
    return out;
}

#ifdef _WIN32
struct RtlOsVersionInfoExW {
    ULONG dwOSVersionInfoSize;
    ULONG dwMajorVersion;
    ULONG dwMinorVersion;
    ULONG dwBuildNumber;
    ULONG dwPlatformId;
    WCHAR szCSDVersion[128];
    USHORT wServicePackMajor;
    USHORT wServicePackMinor;
    USHORT wSuiteMask;
    BYTE wProductType;
    BYTE wReserved;
};

uint32_t probe_windows_build_number() {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return 0;
    using RtlGetVersionFn = LONG(WINAPI *)(RtlOsVersionInfoExW *);
    auto fn = reinterpret_cast<RtlGetVersionFn>(
        reinterpret_cast<void *>(GetProcAddress(ntdll, "RtlGetVersion")));
    if (!fn) return 0;
    RtlOsVersionInfoExW info{};
    info.dwOSVersionInfoSize = sizeof(info);
    if (fn(&info) != 0) return 0;
    return static_cast<uint32_t>(info.dwBuildNumber);
}

bool probe_windows_is_admin() {
    HMODULE adv = LoadLibraryA("advapi32.dll");
    if (!adv) return false;
    using AllocSidFn = BOOL(WINAPI *)(PSID_IDENTIFIER_AUTHORITY, BYTE, DWORD, DWORD,
                                      DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, PSID *);
    using CheckTokenFn = BOOL(WINAPI *)(HANDLE, PSID, PBOOL);
    using FreeSidFn = PVOID(WINAPI *)(PSID);
    auto pAlloc = reinterpret_cast<AllocSidFn>(
        reinterpret_cast<void *>(GetProcAddress(adv, "AllocateAndInitializeSid")));
    auto pCheck = reinterpret_cast<CheckTokenFn>(
        reinterpret_cast<void *>(GetProcAddress(adv, "CheckTokenMembership")));
    auto pFree = reinterpret_cast<FreeSidFn>(
        reinterpret_cast<void *>(GetProcAddress(adv, "FreeSid")));
    bool is_admin = false;
    if (pAlloc && pCheck && pFree) {
        SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
        PSID admin_group = nullptr;
        if (pAlloc(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                   DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admin_group)) {
            BOOL member = FALSE;
            if (pCheck(nullptr, admin_group, &member)) {
                is_admin = (member == TRUE);
            }
            pFree(admin_group);
        }
    }
    FreeLibrary(adv);
    return is_admin;
}

bool probe_windows_developer_mode() {
    HMODULE adv = LoadLibraryA("advapi32.dll");
    if (!adv) return false;
    using RegOpenFn = LONG(WINAPI *)(HKEY, LPCSTR, DWORD, REGSAM, PHKEY);
    using RegQueryFn = LONG(WINAPI *)(HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
    using RegCloseFn = LONG(WINAPI *)(HKEY);
    auto pOpen = reinterpret_cast<RegOpenFn>(
        reinterpret_cast<void *>(GetProcAddress(adv, "RegOpenKeyExA")));
    auto pQuery = reinterpret_cast<RegQueryFn>(
        reinterpret_cast<void *>(GetProcAddress(adv, "RegQueryValueExA")));
    auto pClose = reinterpret_cast<RegCloseFn>(
        reinterpret_cast<void *>(GetProcAddress(adv, "RegCloseKey")));
    bool enabled = false;
    if (pOpen && pQuery && pClose) {
        HKEY key = nullptr;
        if (pOpen(HKEY_LOCAL_MACHINE,
                  "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppModelUnlock",
                  0, KEY_READ, &key) == ERROR_SUCCESS) {
            DWORD val = 0;
            DWORD sz = sizeof(val);
            DWORD type = 0;
            if (pQuery(key, "AllowDevelopmentWithoutDevLicense", nullptr, &type,
                       reinterpret_cast<LPBYTE>(&val), &sz) == ERROR_SUCCESS &&
                type == REG_DWORD && val == 1) {
                enabled = true;
            }
            pClose(key);
        }
    }
    FreeLibrary(adv);
    return enabled;
}

bool probe_windows_port_445_busy() {
    WSADATA wsa{};
    const bool wsa_ok = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        if (wsa_ok) WSACleanup();
        return false;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(445);
    addr.sin_addr.s_addr = htonl(0x7F000002u); // 127.0.0.2
    const int rc = ::bind(s, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
    const int err = (rc == SOCKET_ERROR) ? WSAGetLastError() : 0;
    ::closesocket(s);
    if (wsa_ok) WSACleanup();
    return rc == SOCKET_ERROR && (err == WSAEACCES || err == WSAEADDRINUSE);
}

bool probe_delegation_endpoint(const std::string &endpoint) {
    if (endpoint.empty()) return false;
    if (WaitNamedPipeA(endpoint.c_str(), 100)) return true;
    return GetLastError() == ERROR_PIPE_BUSY;
}
#else
bool probe_delegation_endpoint(const std::string &endpoint) {
    if (endpoint.empty()) return false;
    struct stat st {};
    return ::stat(endpoint.c_str(), &st) == 0 && S_ISSOCK(st.st_mode);
}
#endif

MountExecutionResult run_plan_commands(const std::vector<std::string> &cmds,
                                       const std::string &unc_path,
                                       bool dry_run) {
    MountExecutionResult res;
    res.unc_path = unc_path;
    if (dry_run) {
        res.ok = true;
        std::ostringstream oss;
        oss << "dry-run executed " << cmds.size() << " command(s)";
        res.message = oss.str();
        return res;
    }
    for (const auto &cmd : cmds) {
        int rc = std::system(cmd.c_str());
        if (rc != 0) {
            res.ok = false;
            res.exit_code = rc;
            res.message = "command failed (" + std::to_string(rc) + "): " + cmd;
            return res;
        }
    }
    res.ok = true;
    res.message = "ok";
    return res;
}

}  // namespace

const char *mount_target_kind_name(MountTargetKind kind) noexcept {
    switch (kind) {
        case MountTargetKind::kDriveLetter: return "drive-letter";
        case MountTargetKind::kDirectory: return "directory";
        case MountTargetKind::kInvalid:
        default: return "invalid";
    }
}

const char *mount_strategy_name(MountStrategy strategy) noexcept {
    switch (strategy) {
        case MountStrategy::kDirectDrive: return "direct-drive";
        case MountStrategy::kDirectDirectory: return "direct-directory";
        case MountStrategy::kDelegatedService: return "delegated-service";
        case MountStrategy::kNeedsPrivilegedService: return "needs-privileged-service";
        case MountStrategy::kUnsupported:
        default: return "unsupported";
    }
}

const char *mount_transport_tier_name(MountTransportTier tier) noexcept {
    switch (tier) {
        case MountTransportTier::kWin11TcpPort: return "win11-tcpport";
        case MountTransportTier::kWin10WintunMultichannel: return "win10-wintun-multichannel";
        case MountTransportTier::kWin10PortProxyFallback: return "win10-portproxy-fallback";
        case MountTransportTier::kPosixNative:
        default: return "posix-native";
    }
}

std::string default_delegation_endpoint(plyfs_frontend::HostOs os) {
    if (os == plyfs_frontend::HostOs::kWindows) {
        return R"(\\.\pipe\plyfs-mount-svc)";
    }
    return "/tmp/plyfs-mount-svc.sock";
}

MountTargetKind classify_mount_target(const std::string &target,
                                      plyfs_frontend::HostOs os) noexcept {
    if (target.empty()) return MountTargetKind::kInvalid;
    if (os == plyfs_frontend::HostOs::kWindows) {
        if ((target.size() == 2 && std::isalpha(static_cast<unsigned char>(target[0])) &&
             target[1] == ':') ||
            (target.size() == 3 && std::isalpha(static_cast<unsigned char>(target[0])) &&
             target[1] == ':' && (target[2] == '\\' || target[2] == '/'))) {
            return MountTargetKind::kDriveLetter;
        }
        if (target.size() >= 4 && std::isalpha(static_cast<unsigned char>(target[0])) &&
            target[1] == ':' && (target[2] == '\\' || target[2] == '/')) {
            return MountTargetKind::kDirectory;
        }
        return MountTargetKind::kInvalid;
    }
    if (target[0] == '/' && target.size() > 1) {
        return MountTargetKind::kDirectory;
    }
    return MountTargetKind::kInvalid;
}

MountValidationResult validate_mount_request(const MountRequest &req,
                                             plyfs_frontend::HostOs os) {
    MountValidationResult out;
    if (!is_loopback_ipv4(req.bind_address)) {
        out.ok = false;
        out.error = "bind_address must be a loopback IPv4 address (127.x.x.x)";
        return out;
    }
    if (!req.proxy_bind_address.empty() && !is_loopback_ipv4(req.proxy_bind_address)) {
        out.ok = false;
        out.error = "proxy_bind_address must be a loopback IPv4 address (127.x.x.x)";
        return out;
    }
    if (req.port == 0) {
        out.ok = false;
        out.error = "port must be in 1..65535";
        return out;
    }
    if (!is_safe_share_name(req.share_name)) {
        out.ok = false;
        out.error = "share_name contains disallowed characters";
        return out;
    }
    if (req.mount_target.empty()) {
        out.ok = false;
        out.error = "mount_target is empty";
        return out;
    }
    if (has_shell_metachar(req.mount_target) || has_shell_metachar(req.bind_address) ||
        has_shell_metachar(req.share_name) || has_shell_metachar(req.proxy_bind_address)) {
        out.ok = false;
        out.error = "request contains disallowed shell metacharacters";
        return out;
    }
    if (contains_parent_traversal(req.mount_target)) {
        out.ok = false;
        out.error = "mount_target must not contain '..' path traversal";
        return out;
    }
    const auto kind = classify_mount_target(req.mount_target, os);
    if (kind == MountTargetKind::kInvalid) {
        out.ok = false;
        out.error = "mount_target is not a valid drive letter or directory path for host OS";
        return out;
    }
    if (os == plyfs_frontend::HostOs::kWindows && kind == MountTargetKind::kDriveLetter) {
        char drv = static_cast<char>(std::toupper(static_cast<unsigned char>(req.mount_target[0])));
        if (drv == 'C') {
            out.ok = false;
            out.error = "refusing to mount over system drive C:";
            return out;
        }
    }
    return out;
}

MountHostEnv probe_mount_host_env(const std::string &delegation_endpoint) {
    MountHostEnv env;
    const auto caps = plyfs_frontend::probe_host_frontend_caps();
    env.os = caps.os;
    const std::string ep = delegation_endpoint.empty()
                               ? default_delegation_endpoint(env.os)
                               : delegation_endpoint;
#ifdef _WIN32
    env.win_build = probe_windows_build_number();
    env.is_admin = probe_windows_is_admin();
    env.developer_mode = probe_windows_developer_mode();
    env.has_tcpport = (env.win_build >= kWin11_24H2_Build);
    env.wintun_available = probe_wintun_available();
    env.port_445_busy = env.has_tcpport ? false : probe_windows_port_445_busy();
#else
    env.is_admin = (::geteuid() == 0);
    env.developer_mode = false;
    env.has_tcpport = true;
#endif
    env.delegation_service_available = probe_delegation_endpoint(ep);
#ifdef _WIN32
    env.broker_service_available = probe_delegation_endpoint("\\\\.\\pipe\\plyfs-broker");
#else
    env.broker_service_available = false;
#endif
    return env;
}

MountPlan plan_smb_mount(const MountHostEnv &env, const MountRequest &req) {
    MountPlan plan;
    const auto val = validate_mount_request(req, env.os);
    if (!val.ok) {
        plan.ok = false;
        plan.strategy = MountStrategy::kUnsupported;
        plan.reason = val.error;
        return plan;
    }

    plan.target_kind = classify_mount_target(req.mount_target, env.os);

    if (env.os == plyfs_frontend::HostOs::kWindows) {
        // Tier 2: Win10 (build < 26100) with Wintun available -> 2-NIC Wintun FastLocalTcp
        // Multichannel (zero port-445 / LanmanServer conflict, zero portproxy).
        const bool use_wintun = !env.has_tcpport && env.wintun_available;
        if (use_wintun) {
            const std::string primary_ip =
                req.wintun_primary_ip.empty() ? "10.255.250.2" : req.wintun_primary_ip;
            uint32_t parsed_ip = 0;
            if (!parse_ipv4_host_order(primary_ip, &parsed_ip) || has_shell_metachar(primary_ip)) {
                plan.ok = false;
                plan.strategy = MountStrategy::kUnsupported;
                plan.reason = "wintun_primary_ip must be a valid IPv4 address";
                return plan;
            }
            plan.transport_tier = MountTransportTier::kWin10WintunMultichannel;
            plan.uses_wintun = true;
            plan.uses_tcpport = false;
            plan.uses_portproxy = false;
            plan.multichannel_nics = std::max<uint32_t>(1u, std::min<uint32_t>(req.wintun_nic_count, 4u));
            plan.unc_path = "\\\\" + primary_ip + "\\" + req.share_name;

            if (plan.target_kind == MountTargetKind::kDriveLetter) {
                const std::string drv = normalize_drive_letter(req.mount_target);
                plan.mount_commands.push_back(
                    "net use " + drv + " " + plan.unc_path + " /persistent:no");
                plan.unmount_commands.push_back("net use " + drv + " /delete /y");
            } else {
                const std::string dir = trim_trailing_sep(req.mount_target);
                plan.mount_commands.push_back(
                    "net use " + plan.unc_path + " /persistent:no");
                plan.mount_commands.push_back(
                    "cmd.exe /c mklink /D \"" + dir + "\" \"" + plan.unc_path + "\"");
                plan.unmount_commands.push_back("cmd.exe /c rmdir \"" + dir + "\"");
                plan.unmount_commands.push_back("net use " + plan.unc_path + " /delete /y");
            }

            if (!env.is_admin) {
                const bool can_delegate =
                    env.delegation_service_available || env.broker_service_available ||
                    !req.delegation_endpoint.empty();
                if (can_delegate) {
                    plan.ok = true;
                    plan.uses_delegation = true;
                    plan.strategy = MountStrategy::kDelegatedService;
                    plan.reason = "Win10 Wintun Multichannel SMB3 mount delegated to plyfs mount service";
                } else {
                    plan.ok = false;
                    plan.strategy = MountStrategy::kNeedsPrivilegedService;
                    plan.reason =
                        "Win10 Wintun adapter creation requires Administrator or plyfs-mount-svc (--mount-service)";
                }
                return plan;
            }

            plan.ok = true;
            plan.strategy = (plan.target_kind == MountTargetKind::kDriveLetter)
                                ? MountStrategy::kDirectDrive
                                : MountStrategy::kDirectDirectory;
            plan.reason = "Win10 multi-NIC Wintun FastLocalTcp SMB3 Multichannel mount (zero port-445 conflict)";
            return plan;
        }

        // Tier 1 (Win11 24H2+ /TCPPORT) or Tier 3 (Win10 portproxy fallback when Wintun unavailable)
        plan.transport_tier = env.has_tcpport
                                  ? MountTransportTier::kWin11TcpPort
                                  : MountTransportTier::kWin10PortProxyFallback;

        const bool need_portproxy = (req.port != 445) && !env.has_tcpport;
        if (need_portproxy && env.port_445_busy) {
            plan.ok = false;
            plan.strategy = MountStrategy::kUnsupported;
            plan.reason =
                "Windows TCP port 445 is owned by LanmanServer (System PID 4); "
                "loopback SMB3 portproxy cannot bind 127.0.0.2:445 on Windows 10 (build < 26100). "
                "Install wintun.dll for zero-conflict Wintun Multichannel SMB3, or upgrade to Windows 11 24H2+ (/TCPPORT).";
            return plan;
        }
        const bool need_symlink_priv =
            (plan.target_kind == MountTargetKind::kDirectory) &&
            !env.is_admin && !env.developer_mode;
        const bool need_elevation = (need_portproxy && !env.is_admin) || need_symlink_priv;

        const std::string effective_host =
            need_portproxy ? (req.proxy_bind_address.empty() ? "127.0.0.2" : req.proxy_bind_address)
                           : req.bind_address;
        plan.unc_path = "\\\\" + effective_host + "\\" + req.share_name;
        plan.uses_tcpport = (req.port != 445) && env.has_tcpport;
        plan.uses_portproxy = need_portproxy;

        const std::string tcpport_arg =
            plan.uses_tcpport ? (" /TCPPORT:" + std::to_string(req.port)) : "";

        if (need_portproxy) {
            plan.mount_commands.push_back(
                "netsh interface portproxy add v4tov4 listenaddress=" + effective_host +
                " listenport=445 connectaddress=" + req.bind_address +
                " connectport=" + std::to_string(req.port));
        }

        if (plan.target_kind == MountTargetKind::kDriveLetter) {
            const std::string drv = normalize_drive_letter(req.mount_target);
            plan.mount_commands.push_back(
                "net use " + drv + " " + plan.unc_path + tcpport_arg + " /persistent:no");
            plan.unmount_commands.push_back("net use " + drv + " /delete /y");
        } else {
            const std::string dir = trim_trailing_sep(req.mount_target);
            plan.mount_commands.push_back(
                "net use " + plan.unc_path + tcpport_arg + " /persistent:no");
            plan.mount_commands.push_back(
                "cmd.exe /c mklink /D \"" + dir + "\" \"" + plan.unc_path + "\"");
            plan.unmount_commands.push_back("cmd.exe /c rmdir \"" + dir + "\"");
            plan.unmount_commands.push_back("net use " + plan.unc_path + " /delete /y");
        }

        if (need_portproxy) {
            plan.unmount_commands.push_back(
                "netsh interface portproxy delete v4tov4 listenaddress=" + effective_host +
                " listenport=445");
        }

        if (need_elevation) {
            const bool can_delegate =
                env.delegation_service_available || env.broker_service_available ||
                !req.delegation_endpoint.empty();
            if (can_delegate) {
                plan.ok = true;
                plan.uses_delegation = true;
                plan.strategy = MountStrategy::kDelegatedService;
                plan.reason = need_portproxy
                                  ? "Win10 non-admin port 445 bridge + mount delegated to plyfs mount service"
                                  : "directory symlink privilege delegated to plyfs mount service";
            } else {
                plan.ok = false;
                plan.strategy = MountStrategy::kNeedsPrivilegedService;
                plan.reason = need_portproxy
                                  ? "Windows build < 26100 lacks /TCPPORT: and caller is non-admin; "
                                    "start plyfs-mount-svc (--mount-service) or use PLYDIR01/PLYRNG01 portal"
                                  : "directory symlink requires Developer Mode or plyfs-mount-svc (--mount-service)";
            }
            return plan;
        }

        plan.ok = true;
        plan.strategy = (plan.target_kind == MountTargetKind::kDriveLetter)
                            ? MountStrategy::kDirectDrive
                            : MountStrategy::kDirectDirectory;
        if (plan.uses_tcpport) {
            plan.reason = "Win11 24H2+ native /TCPPORT: zero-admin SMB3 mount";
        } else if (need_portproxy) {
            plan.reason = "elevated Win10 loopback portproxy + SMB3 mount";
        } else {
            plan.reason = "direct Windows SMB3 mount on port 445";
        }
        return plan;
    }

    if (env.os == plyfs_frontend::HostOs::kMacOs) {
        const std::string dir = trim_trailing_sep(req.mount_target);
        plan.transport_tier = MountTransportTier::kPosixNative;
        plan.ok = true;
        plan.uses_tcpport = true;
        plan.unc_path = "//" + req.bind_address + ":" + std::to_string(req.port) + "/" + req.share_name;
        plan.strategy = MountStrategy::kDirectDirectory;
        plan.mount_commands.push_back(
            "mount_smbfs //guest@" + req.bind_address + ":" + std::to_string(req.port) +
            "/" + req.share_name + " \"" + dir + "\"");
        plan.unmount_commands.push_back("umount \"" + dir + "\"");
        plan.reason = "macOS unprivileged mount_smbfs directory mount";
        return plan;
    }

    if (env.os == plyfs_frontend::HostOs::kLinux) {
        const std::string dir = trim_trailing_sep(req.mount_target);
        plan.transport_tier = MountTransportTier::kPosixNative;
        plan.uses_tcpport = true;
        plan.unc_path = "//" + req.bind_address + "/" + req.share_name;
        plan.mount_commands.push_back(
            "mount -t cifs //" + req.bind_address + "/" + req.share_name + " \"" + dir +
            "\" -o port=" + std::to_string(req.port) + ",vers=3.1.1,guest");
        plan.unmount_commands.push_back("umount \"" + dir + "\"");
        if (env.is_admin) {
            plan.ok = true;
            plan.strategy = MountStrategy::kDirectDirectory;
            plan.reason = "Linux cifs.ko directory mount (root)";
        } else if (env.delegation_service_available || !req.delegation_endpoint.empty()) {
            plan.ok = true;
            plan.uses_delegation = true;
            plan.strategy = MountStrategy::kDelegatedService;
            plan.reason = "Linux non-root cifs.ko mount delegated to plyfs mount service";
        } else {
            plan.ok = false;
            plan.strategy = MountStrategy::kNeedsPrivilegedService;
            plan.reason = "Linux mount -t cifs requires root or plyfs mount service (--mount-service)";
        }
        return plan;
    }

    plan.ok = false;
    plan.strategy = MountStrategy::kUnsupported;
    plan.reason = "unsupported host OS";
    return plan;
}

std::string format_mount_plan(const MountHostEnv &env,
                              const MountPlan &plan,
                              bool json) {
    std::ostringstream oss;
    if (json) {
        oss << "{"
            << "\"ok\":" << (plan.ok ? "true" : "false") << ","
            << "\"host_os\":\"" << plyfs_frontend::host_os_name(env.os) << "\","
            << "\"win_build\":" << env.win_build << ","
            << "\"is_admin\":" << (env.is_admin ? "true" : "false") << ","
            << "\"developer_mode\":" << (env.developer_mode ? "true" : "false") << ","
            << "\"has_tcpport\":" << (env.has_tcpport ? "true" : "false") << ","
            << "\"wintun_available\":" << (env.wintun_available ? "true" : "false") << ","
            << "\"delegation_service_available\":"
            << (env.delegation_service_available ? "true" : "false") << ","
            << "\"target_kind\":\"" << mount_target_kind_name(plan.target_kind) << "\","
            << "\"strategy\":\"" << mount_strategy_name(plan.strategy) << "\","
            << "\"transport_tier\":\"" << mount_transport_tier_name(plan.transport_tier) << "\","
            << "\"uses_tcpport\":" << (plan.uses_tcpport ? "true" : "false") << ","
            << "\"uses_portproxy\":" << (plan.uses_portproxy ? "true" : "false") << ","
            << "\"uses_wintun\":" << (plan.uses_wintun ? "true" : "false") << ","
            << "\"multichannel_nics\":" << plan.multichannel_nics << ","
            << "\"uses_delegation\":" << (plan.uses_delegation ? "true" : "false") << ","
            << "\"unc_path\":\"" << json_escape(plan.unc_path) << "\","
            << "\"mount_commands\":[";
        for (size_t i = 0; i < plan.mount_commands.size(); ++i) {
            if (i > 0) oss << ",";
            oss << "\"" << json_escape(plan.mount_commands[i]) << "\"";
        }
        oss << "],\"unmount_commands\":[";
        for (size_t i = 0; i < plan.unmount_commands.size(); ++i) {
            if (i > 0) oss << ",";
            oss << "\"" << json_escape(plan.unmount_commands[i]) << "\"";
        }
        oss << "],\"reason\":\"" << json_escape(plan.reason) << "\"}\n";
        return oss.str();
    }

    oss << "host_os: " << plyfs_frontend::host_os_name(env.os)
        << " (win_build=" << env.win_build
        << ", admin=" << (env.is_admin ? "yes" : "no")
        << ", dev_mode=" << (env.developer_mode ? "yes" : "no")
        << ", tcpport=" << (env.has_tcpport ? "yes" : "no")
        << ", wintun=" << (env.wintun_available ? "yes" : "no") << ")\n"
        << "target_kind: " << mount_target_kind_name(plan.target_kind) << "\n"
        << "transport_tier: " << mount_transport_tier_name(plan.transport_tier)
        << " (nics=" << plan.multichannel_nics << ")\n"
        << "strategy: " << mount_strategy_name(plan.strategy)
        << " (ok=" << (plan.ok ? "true" : "false") << ")\n"
        << "unc_path: " << plan.unc_path << "\n"
        << "reason: " << plan.reason << "\n";
    for (size_t i = 0; i < plan.mount_commands.size(); ++i) {
        oss << "mount_cmd[" << i << "]: " << plan.mount_commands[i] << "\n";
    }
    return oss.str();
}

std::string encode_delegation_request(const std::string &action,
                                      const MountRequest &req) {
    std::ostringstream oss;
    oss << kWireMagic
        << "\t" << sanitize_wire_field(action)
        << "\t" << sanitize_wire_field(req.bind_address)
        << "\t" << req.port
        << "\t" << sanitize_wire_field(req.share_name)
        << "\t" << sanitize_wire_field(req.mount_target)
        << "\t" << sanitize_wire_field(req.proxy_bind_address)
        << "\t" << (req.dry_run ? "1" : "0")
        << "\n";
    return oss.str();
}

bool decode_delegation_request(const std::string &wire,
                               std::string *action_out,
                               MountRequest *req_out,
                               std::string *error_out) {
    std::string line = wire;
    while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) {
        line.pop_back();
    }
    std::vector<std::string> fields;
    size_t pos = 0;
    while (pos <= line.size()) {
        size_t tab = line.find('\t', pos);
        if (tab == std::string::npos) {
            fields.push_back(line.substr(pos));
            break;
        }
        fields.push_back(line.substr(pos, tab - pos));
        pos = tab + 1;
    }
    if (fields.size() < 2 || fields[0] != kWireMagic) {
        if (error_out) *error_out = "invalid PLYMNT01 frame header";
        return false;
    }
    if (action_out) *action_out = fields[1];
    if (fields[1] == "PING") {
        return true;
    }
    if (fields.size() < 8) {
        if (error_out) *error_out = "truncated PLYMNT01 request";
        return false;
    }
    if (req_out) {
        req_out->bind_address = fields[2];
        int p = std::atoi(fields[3].c_str());
        req_out->port = (p > 0 && p <= 65535) ? static_cast<uint16_t>(p) : 0;
        req_out->share_name = fields[4];
        req_out->mount_target = fields[5];
        req_out->proxy_bind_address = fields[6];
        req_out->dry_run = (fields[7] == "1");
    }
    return true;
}

MountExecutionResult call_mount_delegation_service(const std::string &endpoint,
                                                   const std::string &action,
                                                   const MountRequest &req) {
    MountExecutionResult res;
    res.delegated = true;
    const std::string payload = encode_delegation_request(action, req);
    std::string reply;

#ifdef _WIN32
    char buf[2048];
    DWORD bytes_read = 0;
    BOOL ok = FALSE;
    DWORD last_err = 0;
    for (int attempt = 0; attempt < 20; ++attempt) {
        ok = CallNamedPipeA(endpoint.c_str(),
                            const_cast<char *>(payload.data()),
                            static_cast<DWORD>(payload.size()),
                            buf,
                            sizeof(buf) - 1,
                            &bytes_read,
                            5000);
        if (ok) break;
        last_err = GetLastError();
        if (last_err != ERROR_FILE_NOT_FOUND && last_err != ERROR_PIPE_BUSY) break;
        Sleep(5);
    }
    if (!ok) {
        res.ok = false;
        res.exit_code = static_cast<int>(last_err);
        res.message = "CallNamedPipeA failed (" + std::to_string(res.exit_code) + ")";
        return res;
    }
    buf[bytes_read] = '\0';
    reply.assign(buf, bytes_read);
#else
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        res.ok = false;
        res.exit_code = errno;
        res.message = "socket(AF_UNIX) failed";
        return res;
    }
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    if (endpoint.size() >= sizeof(addr.sun_path)) {
        ::close(fd);
        res.ok = false;
        res.message = "unix socket path too long";
        return res;
    }
    std::memcpy(addr.sun_path, endpoint.c_str(), endpoint.size() + 1);
    if (::connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        res.ok = false;
        res.exit_code = errno;
        res.message = "connect(" + endpoint + ") failed";
        ::close(fd);
        return res;
    }
    ssize_t sent = ::send(fd, payload.data(), payload.size(), 0);
    if (sent != static_cast<ssize_t>(payload.size())) {
        res.ok = false;
        res.exit_code = errno;
        res.message = "send failed";
        ::close(fd);
        return res;
    }
    char buf[2048];
    ssize_t n = ::recv(fd, buf, sizeof(buf) - 1, 0);
    ::close(fd);
    if (n <= 0) {
        res.ok = false;
        res.message = "empty reply from delegation service";
        return res;
    }
    buf[n] = '\0';
    reply.assign(buf, static_cast<size_t>(n));
#endif

    while (!reply.empty() && (reply.back() == '\n' || reply.back() == '\r')) {
        reply.pop_back();
    }
    if (reply.rfind("OK\t", 0) == 0) {
        res.ok = true;
        std::string rest = reply.substr(3);
        size_t tab = rest.find('\t');
        if (tab != std::string::npos) {
            res.unc_path = rest.substr(0, tab);
            res.message = rest.substr(tab + 1);
        } else {
            res.message = rest;
        }
        return res;
    }
    res.ok = false;
    res.exit_code = 1;
    res.message = (reply.rfind("ERR\t", 0) == 0) ? reply.substr(4) : reply;
    return res;
}

#if defined(_WIN32) && defined(PLYFS_SMB3_USE_BROKER)
MountExecutionResult execute_smb_mount_via_broker(const MountRequest &req,
                                                  const MountHostEnv &env,
                                                  const MountPlan &plan) {
    MountExecutionResult res;
    res.delegated = true;
    res.unc_path = plan.unc_path;

    const std::string effective_host =
        req.proxy_bind_address.empty() ? "127.0.0.2" : req.proxy_bind_address;
    const uint32_t self_pid = static_cast<uint32_t>(GetCurrentProcessId());
    bool added_proxy = false;

    if (plan.uses_portproxy) {
        plyfs::broker::BrokerRequest breq;
        breq.cap = "core.smb.portproxy_add";
        breq.req_id = "smb3-pp-add";
        breq.lease_pid = self_pid;
        breq.fields["listen_ip"] = effective_host;
        breq.fields["listen_port"] = "445";
        breq.fields["connect_ip"] = req.bind_address;
        breq.fields["connect_port"] = std::to_string(req.port);
        plyfs::broker::BrokerResponse bresp;
        std::string berr;
        if (!plyfs::broker::send_broker_request(
                plyfs::broker::kDefaultBrokerPipeName, breq, bresp, berr, 5000)) {
            res.ok = false;
            res.exit_code = 1;
            res.message = "PlyfsBrokerSvc portproxy transport failed: " + berr;
            return res;
        }
        if (!bresp.ok) {
            res.ok = false;
            res.exit_code = 1;
            res.message = "PlyfsBrokerSvc portproxy_add failed: " + bresp.code + " " + bresp.message;
            return res;
        }
        added_proxy = true;
    }

    auto rollback_proxy = [&]() {
        if (!added_proxy) return;
        plyfs::broker::BrokerRequest dreq;
        dreq.cap = "core.smb.portproxy_del";
        dreq.req_id = "smb3-pp-rollback";
        dreq.fields["listen_ip"] = effective_host;
        dreq.fields["listen_port"] = "445";
        plyfs::broker::BrokerResponse dresp;
        std::string derr;
        (void)plyfs::broker::send_broker_request(
            plyfs::broker::kDefaultBrokerPipeName, dreq, dresp, derr, 3000);
    };

    const std::string tcpport_arg =
        plan.uses_tcpport ? (" /TCPPORT:" + std::to_string(req.port)) : "";

    if (plan.target_kind == MountTargetKind::kDriveLetter) {
        const std::string drv = normalize_drive_letter(req.mount_target);
        std::vector<std::string> user_cmds = {
            "net use " + drv + " " + plan.unc_path + tcpport_arg + " /persistent:no"
        };
        auto ures = run_plan_commands(user_cmds, plan.unc_path, req.dry_run);
        if (!ures.ok) {
            rollback_proxy();
            return ures;
        }
        ures.delegated = true;
        return ures;
    }

    // Directory mount: establish user-session UNC auth first, then create directory symlink.
    const std::string dir = trim_trailing_sep(req.mount_target);
    std::vector<std::string> auth_cmds = {
        "net use " + plan.unc_path + tcpport_arg + " /persistent:no"
    };
    auto ares = run_plan_commands(auth_cmds, plan.unc_path, req.dry_run);
    if (!ares.ok) {
        rollback_proxy();
        return ares;
    }

    if (env.is_admin || env.developer_mode) {
        std::vector<std::string> link_cmds = {
            "cmd.exe /c mklink /D \"" + dir + "\" \"" + plan.unc_path + "\""
        };
        auto lres = run_plan_commands(link_cmds, plan.unc_path, req.dry_run);
        if (!lres.ok) {
            (void)run_plan_commands({"net use " + plan.unc_path + " /delete /y"}, plan.unc_path, false);
            rollback_proxy();
            return lres;
        }
        lres.delegated = true;
        return lres;
    }

    plyfs::broker::BrokerRequest sreq;
    sreq.cap = "core.smb.symlink_create";
    sreq.req_id = "smb3-sym-add";
    sreq.lease_pid = self_pid;
    sreq.fields["link_path"] = dir;
    sreq.fields["target_unc"] = plan.unc_path;
    plyfs::broker::BrokerResponse sresp;
    std::string serr;
    if (!plyfs::broker::send_broker_request(
            plyfs::broker::kDefaultBrokerPipeName, sreq, sresp, serr, 5000) || !sresp.ok) {
        (void)run_plan_commands({"net use " + plan.unc_path + " /delete /y"}, plan.unc_path, false);
        rollback_proxy();
        res.ok = false;
        res.exit_code = 1;
        res.message = serr.empty()
            ? ("PlyfsBrokerSvc symlink_create failed: " + sresp.code + " " + sresp.message)
            : ("PlyfsBrokerSvc symlink transport failed: " + serr);
        return res;
    }
    res.ok = true;
    res.message = "mounted via PlyfsBrokerSvc";
    return res;
}

MountExecutionResult execute_smb_unmount_via_broker(const MountRequest &req,
                                                    const MountHostEnv &env,
                                                    const MountPlan &plan) {
    MountExecutionResult res;
    res.delegated = true;
    res.unc_path = plan.unc_path;
    res.ok = true;

    const std::string effective_host =
        req.proxy_bind_address.empty() ? "127.0.0.2" : req.proxy_bind_address;

    if (plan.target_kind == MountTargetKind::kDriveLetter) {
        const std::string drv = normalize_drive_letter(req.mount_target);
        (void)run_plan_commands({"net use " + drv + " /delete /y"}, plan.unc_path, req.dry_run);
    } else {
        const std::string dir = trim_trailing_sep(req.mount_target);
        if (env.is_admin || env.developer_mode) {
            (void)run_plan_commands({"cmd.exe /c rmdir \"" + dir + "\""}, plan.unc_path, req.dry_run);
        } else {
            plyfs::broker::BrokerRequest sreq;
            sreq.cap = "core.smb.symlink_remove";
            sreq.req_id = "smb3-sym-del";
            sreq.fields["link_path"] = dir;
            plyfs::broker::BrokerResponse sresp;
            std::string serr;
            (void)plyfs::broker::send_broker_request(
                plyfs::broker::kDefaultBrokerPipeName, sreq, sresp, serr, 3000);
        }
        (void)run_plan_commands({"net use " + plan.unc_path + " /delete /y"}, plan.unc_path, req.dry_run);
    }

    if (plan.uses_portproxy) {
        plyfs::broker::BrokerRequest dreq;
        dreq.cap = "core.smb.portproxy_del";
        dreq.req_id = "smb3-pp-del";
        dreq.fields["listen_ip"] = effective_host;
        dreq.fields["listen_port"] = "445";
        plyfs::broker::BrokerResponse dresp;
        std::string derr;
        (void)plyfs::broker::send_broker_request(
            plyfs::broker::kDefaultBrokerPipeName, dreq, dresp, derr, 3000);
    }
    res.message = "unmounted via PlyfsBrokerSvc";
    return res;
}
#endif

MountExecutionResult execute_smb_mount(const MountRequest &req,
                                       const MountHostEnv &env) {
    const MountPlan plan = plan_smb_mount(env, req);
    if (!plan.ok) {
        MountExecutionResult res;
        res.ok = false;
        res.exit_code = 1;
        res.message = plan.reason;
        return res;
    }
    if (plan.uses_delegation) {
#if defined(_WIN32) && defined(PLYFS_SMB3_USE_BROKER)
        if (env.broker_service_available && req.delegation_endpoint.empty()) {
            return execute_smb_mount_via_broker(req, env, plan);
        }
#endif
        const std::string ep = req.delegation_endpoint.empty()
                                   ? default_delegation_endpoint(env.os)
                                   : req.delegation_endpoint;
        return call_mount_delegation_service(ep, "MOUNT", req);
    }
    auto mres = run_plan_commands(plan.mount_commands, plan.unc_path, req.dry_run);
    if (!mres.ok && !req.dry_run && plan.uses_portproxy) {
        const std::string effective_host =
            req.proxy_bind_address.empty() ? "127.0.0.2" : req.proxy_bind_address;
        (void)run_plan_commands(
            {"netsh interface portproxy delete v4tov4 listenaddress=" + effective_host + " listenport=445"},
            plan.unc_path,
            false);
    }
    return mres;
}

MountExecutionResult execute_smb_unmount(const MountRequest &req,
                                         const MountHostEnv &env) {
    const MountPlan plan = plan_smb_mount(env, req);
    if (plan.uses_delegation) {
#if defined(_WIN32) && defined(PLYFS_SMB3_USE_BROKER)
        if (env.broker_service_available && req.delegation_endpoint.empty()) {
            return execute_smb_unmount_via_broker(req, env, plan);
        }
#endif
        const std::string ep = req.delegation_endpoint.empty()
                                   ? default_delegation_endpoint(env.os)
                                   : req.delegation_endpoint;
        return call_mount_delegation_service(ep, "UNMOUNT", req);
    }
    if (plan.unmount_commands.empty()) {
        MountExecutionResult res;
        res.ok = false;
        res.message = plan.reason.empty() ? "no unmount commands planned" : plan.reason;
        return res;
    }
    return run_plan_commands(plan.unmount_commands, plan.unc_path, req.dry_run);
}

MountDelegationServer::MountDelegationServer(std::string endpoint, bool dry_run)
    : endpoint_(std::move(endpoint)), dry_run_(dry_run) {}

MountDelegationServer::~MountDelegationServer() {
    stop();
}

std::string MountDelegationServer::handle_wire_request(const std::string &wire_line) const {
    std::string action;
    MountRequest req;
    std::string err;
    if (!decode_delegation_request(wire_line, &action, &req, &err)) {
        return "ERR\t" + err + "\n";
    }
    if (action == "PING") {
        return "OK\t\tPONG\n";
    }
    if (action != "MOUNT" && action != "UNMOUNT") {
        return "ERR\tunsupported action: " + sanitize_wire_field(action) + "\n";
    }

    MountHostEnv svc_env = probe_mount_host_env();
    // Service executes with its own privileged context (or simulated admin in dry-run).
    if (dry_run_ || req.dry_run) {
        svc_env.is_admin = true;
    }
    const auto val = validate_mount_request(req, svc_env.os);
    if (!val.ok) {
        return "ERR\t" + sanitize_wire_field(val.error) + "\n";
    }
    const MountPlan plan = plan_smb_mount(svc_env, req);
    if (!plan.ok) {
        return "ERR\t" + sanitize_wire_field(plan.reason) + "\n";
    }
    const bool effective_dry_run = dry_run_ || req.dry_run;
    const auto &cmds = (action == "MOUNT") ? plan.mount_commands : plan.unmount_commands;
    MountExecutionResult res = run_plan_commands(cmds, plan.unc_path, effective_dry_run);
    if (!res.ok) {
        return "ERR\t" + sanitize_wire_field(res.message) + "\n";
    }
    return "OK\t" + sanitize_wire_field(plan.unc_path) + "\t" +
           sanitize_wire_field(res.message) + "\n";
}

bool MountDelegationServer::start() {
    if (running_.load(std::memory_order_acquire)) return true;
    stop_requested_.store(false, std::memory_order_release);

#ifndef _WIN32
    ::unlink(endpoint_.c_str());
    listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd_ < 0) {
        last_error_ = "socket(AF_UNIX) failed";
        return false;
    }
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    if (endpoint_.size() >= sizeof(addr.sun_path)) {
        last_error_ = "unix socket path too long";
        ::close(listen_fd_);
        listen_fd_ = -1;
        return false;
    }
    std::memcpy(addr.sun_path, endpoint_.c_str(), endpoint_.size() + 1);
    if (::bind(listen_fd_, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        last_error_ = "bind(" + endpoint_ + ") failed";
        ::close(listen_fd_);
        listen_fd_ = -1;
        return false;
    }
    if (::listen(listen_fd_, 8) != 0) {
        last_error_ = "listen failed";
        ::close(listen_fd_);
        listen_fd_ = -1;
        ::unlink(endpoint_.c_str());
        return false;
    }
#endif

    running_.store(true, std::memory_order_release);
    worker_ = std::thread([this]() { serve_loop(); });
    return true;
}

void MountDelegationServer::stop() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) return;
    stop_requested_.store(true, std::memory_order_release);
#ifdef _WIN32
    // Poke the blocking ConnectNamedPipe with a benign PING so worker exits cleanly.
    MountRequest dummy;
    (void)call_mount_delegation_service(endpoint_, "PING", dummy);
#else
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    ::unlink(endpoint_.c_str());
#endif
    if (worker_.joinable()) {
        worker_.join();
    }
}

void MountDelegationServer::serve_loop() {
#ifdef _WIN32
    while (!stop_requested_.load(std::memory_order_acquire)) {
        HANDLE pipe = CreateNamedPipeA(
            endpoint_.c_str(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            2048,
            2048,
            0,
            nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            last_error_ = "CreateNamedPipeA failed";
            break;
        }
        BOOL connected = ConnectNamedPipe(pipe, nullptr)
                             ? TRUE
                             : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected) {
            char buf[2048];
            DWORD n = 0;
            if (ReadFile(pipe, buf, sizeof(buf) - 1, &n, nullptr) && n > 0) {
                buf[n] = '\0';
                std::string reply = handle_wire_request(std::string(buf, n));
                DWORD written = 0;
                WriteFile(pipe, reply.data(), static_cast<DWORD>(reply.size()), &written, nullptr);
                FlushFileBuffers(pipe);
            }
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(pipe);
    }
#else
    while (!stop_requested_.load(std::memory_order_acquire)) {
        int cfd = ::accept(listen_fd_, nullptr, nullptr);
        if (cfd < 0) {
            if (stop_requested_.load(std::memory_order_acquire)) break;
            continue;
        }
        char buf[2048];
        ssize_t n = ::recv(cfd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            std::string reply = handle_wire_request(std::string(buf, static_cast<size_t>(n)));
            (void)::send(cfd, reply.data(), reply.size(), 0);
        }
        ::close(cfd);
    }
#endif
}

}  // namespace plyfs_smb3
