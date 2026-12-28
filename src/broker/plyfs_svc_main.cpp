#ifdef _WIN32

#include "broker_core.h"
#include "broker_extension_api.h"
#include "broker_extension_policy.h"
#include "broker_pipe_win.h"
#include "broker_protocol.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr const wchar_t* kDefaultServiceName = L"PlyfsBrokerSvc";
constexpr const wchar_t* kDefaultServiceDisplayName = L"PlyFS Privileged Broker Service";

struct SvcConfig {
    std::wstring service_name = kDefaultServiceName;
    std::wstring pipe_name = plyfs::broker::kDefaultBrokerPipeName;
    std::wstring ext_dir;
    std::wstring ext_config;
    std::vector<std::string> enable_exts;
    std::vector<std::string> disable_exts;
    std::vector<std::string> pin_sha256_specs;
    bool require_sha256 = false;
    std::string ready_file;
    bool allow_authenticated_users = true;
    bool console_mode = false;
    bool status_mode = false;
    bool install_mode = false;
    bool uninstall_mode = false;
    bool help_mode = false;
};

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), len);
    return out;
}

void print_usage() {
    std::printf(
        "Usage: plyfs-svc [mode] [options]\n"
        "Modes:\n"
        "  (default)        Run as Windows SCM service\n"
        "  --console        Run in foreground console mode\n"
        "  --status         Probe live broker pipe health (non-elevated)\n"
        "  --install        Install Windows Service (requires Administrator)\n"
        "  --uninstall      Remove Windows Service (requires Administrator)\n"
        "  --help           Show this help\n"
        "Options:\n"
        "  --service-name <name>         SCM service name (default: PlyfsBrokerSvc)\n"
        "  --broker-pipe <path>          Named Pipe path (default: \\\\.\\pipe\\plyfs-broker)\n"
        "  --ext-dir <abs_dir>           Load broker extension DLLs from directory\n"
        "  --ext-config <path>           Extension policy file (defaults to <ext-dir>\\extensions.conf if present)\n"
        "  --enable-ext <name>           Enable specific extension (opt-in mode; repeatable)\n"
        "  --disable-ext <name>          Disable specific extension (repeatable)\n"
        "  --pin-sha256 <name>:<hex64>   Pin expected SHA-256 digest for extension (repeatable)\n"
        "  --require-sha256              Require every loaded extension to match a SHA-256 pin\n"
        "  --admin-only                  Restrict pipe DACL to SYSTEM and Administrators\n"
        "  --ready-file <path>           Write READY once pipe server is listening\n");
}

bool parse_args(int argc, char** argv, SvcConfig& cfg) {
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto need_val = [&](const char* flag) -> std::string {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Missing value for %s\n", flag);
                return {};
            }
            return argv[++i];
        };
        if (a == "--console") cfg.console_mode = true;
        else if (a == "--status") cfg.status_mode = true;
        else if (a == "--install") cfg.install_mode = true;
        else if (a == "--uninstall") cfg.uninstall_mode = true;
        else if (a == "--help" || a == "-h") cfg.help_mode = true;
        else if (a == "--admin-only") cfg.allow_authenticated_users = false;
        else if (a == "--require-sha256") cfg.require_sha256 = true;
        else if (a == "--service-name") {
            const std::string v = need_val("--service-name");
            if (v.empty()) return false;
            cfg.service_name = utf8_to_wide(v);
        } else if (a == "--broker-pipe") {
            const std::string v = need_val("--broker-pipe");
            if (v.empty()) return false;
            cfg.pipe_name = utf8_to_wide(v);
        } else if (a == "--ext-dir") {
            const std::string v = need_val("--ext-dir");
            if (v.empty()) return false;
            cfg.ext_dir = utf8_to_wide(v);
        } else if (a == "--ext-config") {
            const std::string v = need_val("--ext-config");
            if (v.empty()) return false;
            cfg.ext_config = utf8_to_wide(v);
        } else if (a == "--enable-ext") {
            const std::string v = need_val("--enable-ext");
            if (v.empty()) return false;
            cfg.enable_exts.push_back(v);
        } else if (a == "--disable-ext") {
            const std::string v = need_val("--disable-ext");
            if (v.empty()) return false;
            cfg.disable_exts.push_back(v);
        } else if (a == "--pin-sha256") {
            const std::string v = need_val("--pin-sha256");
            if (v.empty()) return false;
            cfg.pin_sha256_specs.push_back(v);
        } else if (a == "--ready-file") {
            const std::string v = need_val("--ready-file");
            if (v.empty()) return false;
            cfg.ready_file = v;
        } else {
            std::fprintf(stderr, "Unknown option: %s\n", a.c_str());
            return false;
        }
    }
    return true;
}

bool build_effective_extension_policy(const SvcConfig& cfg,
                                      plyfs::broker::ExtensionLoadPolicy& out_policy,
                                      std::string& out_err) {
    out_policy = plyfs::broker::ExtensionLoadPolicy{};

    std::wstring config_path = cfg.ext_config;
    if (config_path.empty() && !cfg.ext_dir.empty()) {
        std::wstring candidate = cfg.ext_dir;
        if (!candidate.empty() && candidate.back() != L'\\' && candidate.back() != L'/') {
            candidate.push_back(L'\\');
        }
        candidate += L"extensions.conf";
        const DWORD attrs = GetFileAttributesW(candidate.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            config_path = candidate;
        }
    }

    if (!config_path.empty()) {
        if (!plyfs::broker::load_extension_policy_file_wide(config_path, out_policy, out_err)) {
            return false;
        }
    }

    if (!cfg.enable_exts.empty()) {
        out_policy.allow_all_when_unconfigured = false;
        for (const auto& name : cfg.enable_exts) {
            const std::string tok = plyfs::broker::normalize_extension_token(name);
            if (!plyfs::broker::is_valid_extension_token(tok)) {
                out_err = "invalid extension name in --enable-ext: " + name;
                return false;
            }
            out_policy.enabled_names.insert(tok);
        }
    }

    for (const auto& name : cfg.disable_exts) {
        const std::string tok = plyfs::broker::normalize_extension_token(name);
        if (!plyfs::broker::is_valid_extension_token(tok)) {
            out_err = "invalid extension name in --disable-ext: " + name;
            return false;
        }
        out_policy.disabled_names.insert(tok);
    }

    for (const auto& spec : cfg.pin_sha256_specs) {
        if (!plyfs::broker::add_extension_sha256_pin(out_policy, spec, out_err)) {
            return false;
        }
    }

    if (cfg.require_sha256) {
        out_policy.require_sha256 = true;
    }

    return true;
}

std::atomic<bool> g_stop_requested{false};
SERVICE_STATUS_HANDLE g_svc_status_handle = nullptr;
SERVICE_STATUS g_svc_status{};
SvcConfig g_active_cfg;

void report_svc_state(DWORD state, DWORD exit_code, DWORD wait_hint_ms) {
    if (!g_svc_status_handle) return;
    static DWORD checkpoint = 1;
    g_svc_status.dwCurrentState = state;
    g_svc_status.dwWin32ExitCode = exit_code;
    g_svc_status.dwWaitHint = wait_hint_ms;
    g_svc_status.dwControlsAccepted =
        (state == SERVICE_RUNNING) ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN) : 0;
    g_svc_status.dwCheckPoint =
        (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkpoint++;
    SetServiceStatus(g_svc_status_handle, &g_svc_status);
}

BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
        g_stop_requested.store(true, std::memory_order_release);
        return TRUE;
    }
    return FALSE;
}

void WINAPI scm_ctrl_handler(DWORD ctrl_code) {
    if (ctrl_code == SERVICE_CONTROL_STOP || ctrl_code == SERVICE_CONTROL_SHUTDOWN) {
        report_svc_state(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        g_stop_requested.store(true, std::memory_order_release);
    }
}

bool run_system_exe_hidden(const std::wstring& exe_path,
                           const std::wstring& cmd_line,
                           DWORD& exit_code_out,
                           std::string& err_out) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring mutable_cmd = cmd_line;
    BOOL ok = CreateProcessW(exe_path.c_str(),
                             mutable_cmd.data(),
                             nullptr, nullptr, FALSE,
                             CREATE_NO_WINDOW,
                             nullptr, nullptr, &si, &pi);
    if (!ok) {
        err_out = "CreateProcessW failed (err=" + std::to_string(GetLastError()) + ")";
        return false;
    }
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    exit_code_out = code;
    return code == 0;
}

std::wstring system32_exe(const wchar_t* name) {
    wchar_t sysdir[MAX_PATH] = {};
    UINT n = GetSystemDirectoryW(sysdir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return std::wstring(L"C:\\Windows\\System32\\") + name;
    std::wstring p(sysdir, n);
    if (!p.empty() && p.back() != L'\\') p.push_back(L'\\');
    p += name;
    return p;
}

class WinSmbMountOps final : public plyfs::broker::SmbMountOps {
public:
    bool mount_smb(const std::string& loopback_ip, uint16_t port,
                   const std::string& /*share_name*/, const std::string& /*drive*/,
                   std::string& out_err) override {
        return add_portproxy("127.0.0.2", 445, loopback_ip, port, out_err);
    }

    bool unmount_smb(const std::string& /*drive*/, std::string& out_err) override {
        return delete_portproxy("127.0.0.2", 445, out_err);
    }

    bool add_portproxy(const std::string& listen_ip, uint16_t listen_port,
                       const std::string& connect_ip, uint16_t connect_port,
                       std::string& out_err) override {
        const std::wstring netsh = system32_exe(L"netsh.exe");
        const std::wstring cmd =
            L"\"" + netsh + L"\" interface portproxy add v4tov4 listenaddress=" +
            utf8_to_wide(listen_ip) + L" listenport=" + std::to_wstring(listen_port) +
            L" connectaddress=" + utf8_to_wide(connect_ip) +
            L" connectport=" + std::to_wstring(connect_port);
        DWORD code = 0;
        if (!run_system_exe_hidden(netsh, cmd, code, out_err)) {
            if (out_err.empty()) {
                out_err = "netsh portproxy add failed (rc=" + std::to_string(code) + ")";
            }
            return false;
        }
        return true;
    }

    bool delete_portproxy(const std::string& listen_ip, uint16_t listen_port,
                          std::string& out_err) override {
        const std::wstring netsh = system32_exe(L"netsh.exe");
        const std::wstring cmd =
            L"\"" + netsh + L"\" interface portproxy delete v4tov4 listenaddress=" +
            utf8_to_wide(listen_ip) + L" listenport=" + std::to_wstring(listen_port);
        DWORD code = 0;
        if (!run_system_exe_hidden(netsh, cmd, code, out_err)) {
            if (out_err.empty()) {
                out_err = "netsh portproxy delete failed (rc=" + std::to_string(code) + ")";
            }
            return false;
        }
        return true;
    }

    bool create_dir_symlink(const std::string& link_path,
                            const std::string& target_unc,
                            std::string& out_err) override {
        const std::wstring wlink = utf8_to_wide(link_path);
        const std::wstring wtarget = utf8_to_wide(target_unc);
        if (!CreateSymbolicLinkW(wlink.c_str(), wtarget.c_str(), SYMBOLIC_LINK_FLAG_DIRECTORY)) {
            out_err = "CreateSymbolicLinkW failed (err=" + std::to_string(GetLastError()) + ")";
            return false;
        }
        return true;
    }

    bool remove_dir_symlink(const std::string& link_path, std::string& out_err) override {
        const std::wstring wlink = utf8_to_wide(link_path);
        const DWORD attrs = GetFileAttributesW(wlink.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            return true;  // already removed
        }
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
            out_err = "refusing to remove non-symlink path";
            return false;
        }
        if (!RemoveDirectoryW(wlink.c_str())) {
            out_err = "RemoveDirectoryW failed (err=" + std::to_string(GetLastError()) + ")";
            return false;
        }
        return true;
    }
};

int run_broker_host(const SvcConfig& cfg, bool is_scm) {
    auto smb_ops = std::make_shared<WinSmbMountOps>();
    plyfs::broker::BrokerRouter router(smb_ops);
    std::vector<plyfs::broker::LoadedExtensionModule> loaded_exts;

    if (!cfg.ext_dir.empty()) {
        plyfs::broker::ExtensionLoadPolicy policy;
        std::string policy_err;
        if (!build_effective_extension_policy(cfg, policy, policy_err)) {
            std::fprintf(stderr, "[plyfs-svc] extension policy failed: %s\n", policy_err.c_str());
            return 1;
        }
        std::string ext_err;
        if (!plyfs::broker::load_broker_extensions_from_dir(router, cfg.ext_dir, policy, loaded_exts, ext_err)) {
            std::fprintf(stderr, "[plyfs-svc] extension load failed: %s\n", ext_err.c_str());
            return 1;
        }
    }

    plyfs::broker::BrokerPipeServer server(router, cfg.pipe_name, cfg.allow_authenticated_users);
    std::string err;
    if (!server.start(err)) {
        std::fprintf(stderr, "[plyfs-svc] pipe server start failed: %s\n", err.c_str());
        plyfs::broker::unload_broker_extensions(loaded_exts);
        return 1;
    }

    if (!cfg.ready_file.empty()) {
        std::ofstream ofs(cfg.ready_file, std::ios::binary | std::ios::trunc);
        if (ofs) {
            ofs << "READY\n";
            ofs.flush();
        }
    }

    if (is_scm) {
        report_svc_state(SERVICE_RUNNING, NO_ERROR, 0);
    } else {
        std::printf("[plyfs-svc] listening on %ls (extensions=%zu)\n",
                    cfg.pipe_name.c_str(), loaded_exts.size());
        std::fflush(stdout);
    }

    while (!g_stop_requested.load(std::memory_order_acquire) && !router.shutdown_requested()) {
        Sleep(50);
    }

    server.stop();
    plyfs::broker::unload_broker_extensions(loaded_exts);
    return 0;
}

void WINAPI scm_service_main(DWORD, LPWSTR*) {
    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_status.dwServiceSpecificExitCode = 0;

    g_svc_status_handle = RegisterServiceCtrlHandlerW(g_active_cfg.service_name.c_str(), &scm_ctrl_handler);
    if (!g_svc_status_handle) return;

    report_svc_state(SERVICE_START_PENDING, NO_ERROR, 3000);
    const int rc = run_broker_host(g_active_cfg, true);
    report_svc_state(SERVICE_STOPPED, rc == 0 ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR, 0);
}

int cmd_status(const SvcConfig& cfg) {
    plyfs::broker::BrokerRequest req;
    req.cap = "core.sys.status";
    req.req_id = "plyfs-svc-status";
    plyfs::broker::BrokerResponse resp;
    std::string err;
    if (!plyfs::broker::send_broker_request(cfg.pipe_name, req, resp, err, 2000)) {
        std::fprintf(stderr, "ERR transport=%s\n", err.c_str());
        return 1;
    }
    if (!resp.ok) {
        std::fprintf(stderr, "ERR code=%s message=%s\n", resp.code.c_str(), resp.message.c_str());
        return 1;
    }
    std::printf("OK");
    for (const auto& [k, v] : resp.fields) {
        std::printf(" %s=%s", k.c_str(), v.c_str());
    }
    std::printf("\n");
    return 0;
}

int cmd_install(const SvcConfig& cfg) {
    wchar_t exe_path[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exe_path, MAX_PATH) == 0) {
        std::fprintf(stderr, "GetModuleFileNameW failed: %lu\n", GetLastError());
        return 1;
    }
    std::wstring cmdline = L"\"";
    cmdline += exe_path;
    cmdline += L"\" --broker-pipe \"";
    cmdline += cfg.pipe_name;
    cmdline += L"\"";
    if (!cfg.ext_dir.empty()) {
        cmdline += L" --ext-dir \"";
        cmdline += cfg.ext_dir;
        cmdline += L"\"";
    }
    if (!cfg.ext_config.empty()) {
        cmdline += L" --ext-config \"";
        cmdline += cfg.ext_config;
        cmdline += L"\"";
    }
    for (const auto& name : cfg.enable_exts) {
        cmdline += L" --enable-ext \"";
        cmdline += utf8_to_wide(name);
        cmdline += L"\"";
    }
    for (const auto& name : cfg.disable_exts) {
        cmdline += L" --disable-ext \"";
        cmdline += utf8_to_wide(name);
        cmdline += L"\"";
    }
    for (const auto& spec : cfg.pin_sha256_specs) {
        cmdline += L" --pin-sha256 \"";
        cmdline += utf8_to_wide(spec);
        cmdline += L"\"";
    }
    if (cfg.require_sha256) {
        cmdline += L" --require-sha256";
    }
    if (!cfg.allow_authenticated_users) {
        cmdline += L" --admin-only";
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        std::fprintf(stderr, "OpenSCManagerW failed: %lu (run as Administrator)\n", GetLastError());
        return 1;
    }
    SC_HANDLE svc = CreateServiceW(
        scm,
        cfg.service_name.c_str(),
        kDefaultServiceDisplayName,
        SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS,
        SERVICE_AUTO_START,
        SERVICE_ERROR_NORMAL,
        cmdline.c_str(),
        nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc) {
        std::fprintf(stderr, "CreateServiceW failed: %lu\n", GetLastError());
        CloseServiceHandle(scm);
        return 1;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    std::printf("OK installed service=%ls\n", cfg.service_name.c_str());
    return 0;
}

int cmd_uninstall(const SvcConfig& cfg) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        std::fprintf(stderr, "OpenSCManagerW failed: %lu (run as Administrator)\n", GetLastError());
        return 1;
    }
    SC_HANDLE svc = OpenServiceW(scm, cfg.service_name.c_str(), SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!svc) {
        std::fprintf(stderr, "OpenServiceW failed: %lu\n", GetLastError());
        CloseServiceHandle(scm);
        return 1;
    }
    SERVICE_STATUS st{};
    ControlService(svc, SERVICE_CONTROL_STOP, &st);
    BOOL ok = DeleteService(svc);
    DWORD err = GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!ok) {
        std::fprintf(stderr, "DeleteService failed: %lu\n", err);
        return 1;
    }
    std::printf("OK uninstalled service=%ls\n", cfg.service_name.c_str());
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    SvcConfig cfg;
    if (!parse_args(argc, argv, cfg)) {
        print_usage();
        return 2;
    }
    if (cfg.help_mode) {
        print_usage();
        return 0;
    }
    if (cfg.status_mode) return cmd_status(cfg);
    if (cfg.install_mode) return cmd_install(cfg);
    if (cfg.uninstall_mode) return cmd_uninstall(cfg);

    if (cfg.console_mode) {
        SetConsoleCtrlHandler(&console_ctrl_handler, TRUE);
        return run_broker_host(cfg, false);
    }

    g_active_cfg = cfg;
    std::vector<wchar_t> name_buf(cfg.service_name.begin(), cfg.service_name.end());
    name_buf.push_back(L'\0');
    SERVICE_TABLE_ENTRYW table[] = {
        {name_buf.data(), &scm_service_main},
        {nullptr, nullptr},
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        const DWORD err = GetLastError();
        if (err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            std::fprintf(stderr, "plyfs-svc must be started by SCM or with --console\n");
        } else {
            std::fprintf(stderr, "StartServiceCtrlDispatcherW failed: %lu\n", err);
        }
        return 1;
    }
    return 0;
}

#else
#include <cstdio>
int main() {
    std::fprintf(stderr, "plyfs-svc is Windows-only\n");
    return 1;
}
#endif
