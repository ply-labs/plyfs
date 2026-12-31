#include "shell_runtime.h"
#include "settings_dialog.h"
#include "../runtime/config/adjacent_mount_registry.h"
#include "../runtime/config/mount_ux_helpers.h"
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <cerrno>
#include <iterator>
#include <string>
#include <vector>

namespace {
bool ui_is_zh() noexcept {
    return fastfs::shell::is_zh_ui();
}
bool plyfs_service_is_running() noexcept {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"PlyFS", SERVICE_QUERY_STATUS);
    bool running = false;
    if (svc) {
        SERVICE_STATUS_PROCESS st{};
        DWORD needed = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                 reinterpret_cast<BYTE *>(&st), sizeof(st), &needed)) {
            running = (st.dwCurrentState == SERVICE_RUNNING);
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return running;
}

std::wstring quote_cli_arg(const std::wstring &arg) {
    std::wstring s = arg;
    while (s.size() > 3 && s.back() == L'\\') s.pop_back();
    if (!s.empty() && s.back() == L'\\') s.push_back(L'\\');
    return L"\"" + s + L"\"";
}

std::wstring utf8_to_wide_lossy(const std::string &s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

bool open_folder_in_explorer(const std::wstring &path) {
    if (path.empty()) return false;
    const HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool need_uninit = SUCCEEDED(hr);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) return false;
    SHELLEXECUTEINFOW open{};
    open.cbSize = sizeof(open);
    open.fMask = SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
    open.lpVerb = L"explore";
    open.lpFile = path.c_str();
    open.nShow = SW_SHOWNORMAL;
    const bool ok = ShellExecuteExW(&open) != FALSE;
    if (need_uninit) CoUninitialize();
    return ok;
}

DWORD run_plyfs_cli_hidden(const std::wstring &product_dir,
                           const std::wstring &args,
                           std::wstring *stderr_out) {
    if (stderr_out) stderr_out->clear();
    const std::wstring exe = product_dir + L"\\plyfs.exe";
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE read_pipe = nullptr, write_pipe = nullptr;
    if (!CreatePipe(&read_pipe, &write_pipe, &sa, 0)) {
        return ERROR_PIPE_NOT_CONNECTED;
    }
    SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = write_pipe;
    si.hStdError = write_pipe;

    std::wstring cmd = L"\"" + exe + L"\" " + args;
    PROCESS_INFORMATION pi{};
    const BOOL created = CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                                        CREATE_NO_WINDOW, nullptr, product_dir.c_str(), &si, &pi);
    CloseHandle(write_pipe);
    if (!created) {
        const DWORD err = GetLastError();
        CloseHandle(read_pipe);
        return err ? err : ERROR_FILE_NOT_FOUND;
    }
    CloseHandle(pi.hThread);

    std::string captured;
    char buf[1024];
    DWORD got = 0;
    while (ReadFile(read_pipe, buf, sizeof(buf), &got, nullptr) && got > 0) {
        if (captured.size() < 8192) {
            captured.append(buf, got);
        }
    }
    CloseHandle(read_pipe);
    WaitForSingleObject(pi.hProcess, 60000);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);

    if (stderr_out && !captured.empty()) {
        *stderr_out = utf8_to_wide_lossy(captured);
    }
    return exit_code;
}

std::wstring active_mounts_tsv_path() {
    PWSTR local_app = nullptr;
    std::wstring root;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local_app)) && local_app) {
        root = local_app;
        CoTaskMemFree(local_app);
    }
    if (root.empty()) {
        wchar_t buf[MAX_PATH + 1]{};
        const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
        if (n > 0 && n < MAX_PATH) root.assign(buf, n);
    }
    if (root.empty()) return {};
    if (root.back() != L'\\') root.push_back(L'\\');
    return root + L"PlyFS\\runtime\\active-mounts.v1.tsv";
}

std::vector<plyfs::ux::ActiveMountEntry> load_active_mounts_snapshot(
    const std::wstring &product_dir) {
    // Trigger a quick live list to synchronize active-mounts.v1.tsv with the service.
    (void)run_plyfs_cli_hidden(product_dir, L"ls", nullptr);
    const std::wstring path = active_mounts_tsv_path();
    if (path.empty()) return {};
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    std::string content;
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0) {
        if (content.size() < 4 * 1024 * 1024) {
            content.append(buf, got);
        }
    }
    CloseHandle(h);
    return plyfs::ux::parse_active_mounts_tsv(content);
}

enum class MultiMountChoice { Cancel, UnmountAll, OpenSettings };

MultiMountChoice show_multi_mount_unmount_dialog(
    bool zh,
    const std::vector<plyfs::ux::ActiveMountEntry> &matches) {
    const std::wstring count_w = std::to_wstring(matches.size());
    const std::wstring main_inst = zh
        ? (L"\u8be5\u6587\u4ef6\u5f53\u524d\u5df2\u6302\u8f7d\u5230 " + count_w + L" \u4e2a\u76ee\u5f55\uff1a")
        : (L"This file is currently mounted in " + count_w + L" locations:");
    const std::wstring body = utf8_to_wide_lossy(
        plyfs::ux::format_multi_mount_dialog_body(matches, zh));

    using TaskDialogIndirectFn = HRESULT (WINAPI *)(
        const TASKDIALOGCONFIG *, int *, int *, BOOL *);
    HMODULE comctl = LoadLibraryW(L"comctl32.dll");
    auto fn = comctl
        ? reinterpret_cast<TaskDialogIndirectFn>(
              GetProcAddress(comctl, "TaskDialogIndirect"))
        : nullptr;
    if (fn != nullptr) {
        constexpr int kBtnUnmountAll = 1001;
        constexpr int kBtnSettings = 1002;
        const std::wstring btn_unmount = zh
            ? (L"\u5168\u90e8\u5378\u8f7d (" + count_w + L")")
            : (L"Unmount All (" + count_w + L")");
        const std::wstring btn_settings = zh
            ? L"\u6253\u5f00 PlyFS \u8bbe\u7f6e..."
            : L"Open PlyFS Settings...";
        TASKDIALOG_BUTTON buttons[2] = {
            {kBtnUnmountAll, btn_unmount.c_str()},
            {kBtnSettings, btn_settings.c_str()},
        };
        TASKDIALOGCONFIG cfg{};
        cfg.cbSize = sizeof(cfg);
        cfg.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_POSITION_RELATIVE_TO_WINDOW;
        cfg.dwCommonButtons = TDCBF_CANCEL_BUTTON;
        cfg.pszWindowTitle = L"PlyFS";
        cfg.pszMainIcon = TD_INFORMATION_ICON;
        cfg.pszMainInstruction = main_inst.c_str();
        cfg.pszContent = body.c_str();
        cfg.cButtons = 2;
        cfg.pButtons = buttons;
        cfg.nDefaultButton = kBtnUnmountAll;
        int pressed = IDCANCEL;
        const HRESULT hr = fn(&cfg, &pressed, nullptr, nullptr);
        if (comctl) FreeLibrary(comctl);
        if (SUCCEEDED(hr)) {
            if (pressed == kBtnUnmountAll) return MultiMountChoice::UnmountAll;
            if (pressed == kBtnSettings) return MultiMountChoice::OpenSettings;
            return MultiMountChoice::Cancel;
        }
    } else if (comctl) {
        FreeLibrary(comctl);
    }

    // Fallback when Common Controls v6 TaskDialogIndirect is unavailable.
    std::wstring fallback = main_inst + L"\n\n" + body + L"\n";
    fallback += zh
        ? L"\u662f\u5426\u4e00\u6b21\u6027\u5378\u8f7d\u4e0a\u8ff0\u5168\u90e8\u6302\u8f7d\uff1f"
        : L"Unmount all of the above mounts now?";
    const int res = MessageBoxW(
        nullptr, fallback.c_str(), L"PlyFS",
        MB_YESNO | MB_ICONQUESTION | MB_SETFOREGROUND | MB_TOPMOST);
    return res == IDYES ? MultiMountChoice::UnmountAll : MultiMountChoice::Cancel;
}

bool pick_folder_dialog(bool zh, std::wstring *selected_folder) {
    if (selected_folder) selected_folder->clear();
    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    if (FAILED(hr)) return false;
    bool ok = false;
    IFileOpenDialog *dialog = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_PPV_ARGS(&dialog))) && dialog) {
        DWORD opts = 0;
        if (SUCCEEDED(dialog->GetOptions(&opts))) {
            dialog->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
        }
        dialog->SetTitle(zh ? L"\u9009\u62e9 PlyFS \u56fa\u5b9a\u6302\u8f7d\u76ee\u6807\u6587\u4ef6\u5939"
                            : L"Choose Folder for PlyFS Persistent Mount");
        dialog->SetOkButtonLabel(zh ? L"\u56fa\u5b9a\u6302\u8f7d" : L"Pin Mount");
        if (SUCCEEDED(dialog->Show(nullptr))) {
            IShellItem *item = nullptr;
            if (SUCCEEDED(dialog->GetResult(&item)) && item) {
                PWSTR path = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                    if (selected_folder) *selected_folder = path;
                    ok = !selected_folder->empty();
                    CoTaskMemFree(path);
                }
                item->Release();
            }
        }
        dialog->Release();
    }
    CoUninitialize();
    return ok;
}
} // namespace

int wmain(int argc, wchar_t **argv) {
#ifndef FASTFS_SHELL_TEST_HOOKS
    if (argc == 2 && wcscmp(argv[1], L"--settings") == 0) {
        const std::wstring prod = fastfs::shell::module_directory(nullptr);
        return fastfs::shell::run_settings_dialog(prod, ui_is_zh(), 0);
    }
    if (argc == 2 && wcscmp(argv[1], L"--mounts") == 0) {
        const std::wstring prod = fastfs::shell::module_directory(nullptr);
        return fastfs::shell::run_settings_dialog(prod, ui_is_zh(), 3);
    }
    if (argc == 2 && wcscmp(argv[1], L"--uninstall-check") == 0) {
        const std::wstring prod = fastfs::shell::module_directory(nullptr);
        return fastfs::shell::run_active_mounts_uninstall_dialog(prod, ui_is_zh());
    }
    if (argc >= 2 && argc <= 3 && wcscmp(argv[1], L"--quick-mount") == 0) {
        const std::wstring prod = fastfs::shell::module_directory(nullptr);
        const std::wstring default_dir = (argc == 3 && argv[2] && *argv[2])
            ? fastfs::shell::canonicalize_local_path(argv[2])
            : std::wstring{};
        return fastfs::shell::run_quick_mount_dialog(prod, default_dir, ui_is_zh());
    }
    if (argc == 3 && wcscmp(argv[1], L"--apply-system-config") == 0 && argv[2] && *argv[2]) {
        std::string err;
        return fastfs::shell::apply_system_config_from_temp_file(argv[2], &err) ? 0 : 1;
    }
    if (argc == 3 && wcscmp(argv[1], L"--mount-adjacent") == 0 && argv[2] && *argv[2]) {
        const bool zh = ui_is_zh();
        const std::wstring prod = fastfs::shell::module_directory(nullptr);
        const std::wstring source = fastfs::shell::canonicalize_local_path(argv[2]);

        // Idempotent reuse: if this source already has an active sibling mount in the
        // same parent directory, focus/open it instead of creating a duplicate folder.
        const auto active = load_active_mounts_snapshot(prod);
        const std::string existing_u8 = plyfs::ux::find_existing_adjacent_mount(
            active, plyfs::adjacent::wide_to_utf8(source));
        if (!existing_u8.empty()) {
            const std::wstring existing_dir = utf8_to_wide_lossy(existing_u8);
            const DWORD attrs = GetFileAttributesW(existing_dir.c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES &&
                (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                return open_folder_in_explorer(existing_dir) ? 0 : 1;
            }
        }

        const std::wstring target_dir = fastfs::shell::compute_adjacent_mount_path(source);
        if (target_dir.empty() || !CreateDirectoryW(target_dir.c_str(), nullptr)) {
            const wchar_t *msg = zh
                ? L"PlyFS \u65e0\u6cd5\u5728\u6e90\u6587\u4ef6\u65c1\u8fb9\u521b\u5efa\u6302\u8f7d\u76ee\u5f55\uff08\u8bf7\u68c0\u67e5\u76ee\u5f55\u5199\u6743\u9650\uff09\u3002"
                : L"PlyFS could not create an adjacent mount folder next to the source file (check folder write permissions).";
            MessageBoxW(nullptr, msg, L"PlyFS",
                        MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST);
            return 1;
        }
        std::wstring output;
        const DWORD rc = run_plyfs_cli_hidden(
            prod,
            L"mount --open " + quote_cli_arg(source) + L" " + quote_cli_arg(target_dir),
            &output);
        if (rc != 0) {
            RemoveDirectoryW(target_dir.c_str());
            std::wstring msg = zh
                ? L"PlyFS \u6302\u8f7d\u5230\u65c1\u8fb9\u5931\u8d25\u3002\n\n"
                : L"PlyFS mount next to file failed.\n\n";
            if (!output.empty()) {
                msg += output.size() > 600 ? output.substr(0, 600) : output;
            }
            MessageBoxW(nullptr, msg.c_str(), L"PlyFS",
                        MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST);
            return static_cast<int>(rc);
        }
        plyfs::adjacent::record_adjacent_mount(source, target_dir);
        return 0;
    }
    if (argc == 3 && wcscmp(argv[1], L"--pin") == 0 && argv[2] && *argv[2]) {
        const bool zh = ui_is_zh();
        std::wstring target_dir;
        if (!pick_folder_dialog(zh, &target_dir)) {
            return 0;
        }
        const std::wstring prod = fastfs::shell::module_directory(nullptr);
        const std::wstring source = fastfs::shell::canonicalize_local_path(argv[2]);
        std::wstring output;
        const DWORD rc = run_plyfs_cli_hidden(
            prod,
            L"mount --persistent --open " + quote_cli_arg(source) + L" " + quote_cli_arg(target_dir),
            &output);
        if (rc != 0) {
            std::wstring msg = zh
                ? L"PlyFS \u56fa\u5b9a\u6302\u8f7d\u5931\u8d25\u3002\n\n"
                : L"PlyFS persistent mount failed.\n\n";
            if (!output.empty()) {
                msg += output.size() > 600 ? output.substr(0, 600) : output;
            }
            MessageBoxW(nullptr, msg.c_str(), L"PlyFS",
                        MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST);
            return static_cast<int>(rc);
        }
        return 0;
    }
    if (argc == 3 &&
        (wcscmp(argv[1], L"--unmount-source") == 0 || wcscmp(argv[1], L"--unmount-dir") == 0) &&
        argv[2] && *argv[2]) {
        const bool zh = ui_is_zh();
        const bool is_unmount_source = (wcscmp(argv[1], L"--unmount-source") == 0);
        const std::wstring prod = fastfs::shell::module_directory(nullptr);
        const std::wstring target = fastfs::shell::canonicalize_local_path(argv[2]);

        if (is_unmount_source) {
            const auto active = load_active_mounts_snapshot(prod);
            const auto matches = plyfs::ux::find_active_mounts_for_source(
                active, plyfs::adjacent::wide_to_utf8(target));
            if (matches.size() > 1) {
                const auto choice = show_multi_mount_unmount_dialog(zh, matches);
                if (choice == MultiMountChoice::Cancel) {
                    return 0;
                }
                if (choice == MultiMountChoice::OpenSettings) {
                    return fastfs::shell::run_settings_dialog(prod, zh, 3);
                }
                std::wstring output;
                const DWORD rc = run_plyfs_cli_hidden(
                    prod, L"unmount --all " + quote_cli_arg(target), &output);
                if (rc != 0) {
                    std::wstring msg = zh
                        ? L"PlyFS \u6279\u91cf\u5378\u8f7d\u5931\u8d25\u3002\n\n"
                        : L"PlyFS bulk unmount failed.\n\n";
                    if (!output.empty()) {
                        msg += output.size() > 600 ? output.substr(0, 600) : output;
                    }
                    MessageBoxW(nullptr, msg.c_str(), L"PlyFS",
                                MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST);
                    return static_cast<int>(rc);
                }
                for (const auto &m : matches) {
                    const std::wstring mp_w = utf8_to_wide_lossy(m.mount_point);
                    if (!mp_w.empty()) {
                        plyfs::adjacent::cleanup_tracked_adjacent_mount(mp_w);
                    }
                }
                plyfs::adjacent::cleanup_tracked_adjacent_mount(target);
                return 0;
            }
        }

        std::wstring output;
        const DWORD rc = run_plyfs_cli_hidden(
            prod, L"unmount " + quote_cli_arg(target), &output);
        if (rc != 0) {
            std::wstring msg = zh
                ? L"PlyFS \u5378\u8f7d\u5931\u8d25\u3002\n\n"
                : L"PlyFS unmount failed.\n\n";
            if (!output.empty()) {
                msg += output.size() > 600 ? output.substr(0, 600) : output;
            }
            MessageBoxW(nullptr, msg.c_str(), L"PlyFS",
                        MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST);
            return static_cast<int>(rc);
        }
        plyfs::adjacent::cleanup_tracked_adjacent_mount(target);
        return 0;
    }
    if (argc == 3 && wcscmp(argv[1], L"--notify") == 0 && argv[2] && *argv[2]) {
        const bool zh = ui_is_zh();
        const wchar_t *reason = argv[2];
        if (wcscmp(reason, L"not-ready") == 0 && plyfs_service_is_running()) {
            reason = L"failed";
        }
        const wchar_t *msg = zh
            ? L"PlyFS Windows 服务当前未运行。\n\n"
              L"资源管理器右键挂载依赖 PlyFS Windows 服务：\n"
              L"  1. 请以管理员身份重新运行安装程序，并勾选“Install and start PlyFS Windows Service”；\n"
              L"  2. 或在终端运行 `plyfs doctor` 排查环境状态。\n\n"
              L"如果暂不安装系统服务，也可在终端免管理员直接前台挂载：\n"
              L"  plyfs mount --direct <压缩包或镜像路径> <挂载目录>"
            : L"PlyFS Windows Service is not running.\n\n"
              L"Explorer context-menu mounting requires the PlyFS Windows Service:\n"
              L"  1. Re-run the installer as Administrator with 'Install and start PlyFS Windows Service' checked;\n"
              L"  2. Or run `plyfs doctor` in a terminal to diagnose.\n\n"
              L"Without the Windows Service, you can mount directly in a terminal without Administrator privileges:\n"
              L"  plyfs mount --direct <archive-or-image> <mount-folder>";
        if (wcscmp(reason, L"timeout") == 0) {
            msg = zh
                ? L"PlyFS 准备虚拟文件夹超时。\n\n"
                  L"请在终端运行 `plyfs doctor` 排查，或尝试前台直接挂载：\n"
                  L"  plyfs mount --direct <压缩包或镜像路径> <挂载目录>"
                : L"PlyFS mount timed out while preparing the virtual folder.\n\n"
                  L"Check `plyfs doctor` or try mounting directly from a terminal:\n"
                  L"  plyfs mount --direct <archive-or-image> <mount-folder>";
        } else if (wcscmp(reason, L"failed") == 0) {
            msg = zh
                ? L"PlyFS 无法挂载所选文件。\n\n"
                  L"请在终端运行 `plyfs inspect <文件>` 或 `plyfs doctor` 查看详细信息。"
                : L"PlyFS could not mount the selected file.\n\n"
                  L"Run `plyfs inspect <file>` or `plyfs doctor` in a terminal for details.";
        }
        MessageBoxW(nullptr, msg, L"PlyFS",
                    MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST);
        return 0;
    }
#endif
    if (argc != 3 || wcscmp(argv[1], L"--handoff") != 0 || !*argv[2]) return 2;
    for (const wchar_t *p = argv[2]; *p; ++p) if (*p < L'0' || *p > L'9') return 2;
    wchar_t *end = nullptr;
    errno = 0;
    unsigned long long raw = wcstoull(argv[2], &end, 10);
    if (errno || !end || *end || !raw || raw > UINTPTR_MAX) return 2;
    HANDLE section = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(raw));
    fastfs::shell::AcceptedMount mount;
    fastfs::shell::ClientOptions options;
    uint32_t timeout = 0;
    bool valid = fastfs::shell::read_handoff(section, &mount, &options, &timeout);
    CloseHandle(section);
    if (!valid) return 2;
    options.product_directory = fastfs::shell::module_directory(nullptr);
    auto status = fastfs::shell::wait_ready(mount, options, timeout);
    if (status != fastfs::shell::WaitResult::Ready) {
#ifndef FASTFS_SHELL_TEST_HOOKS
        const bool zh = ui_is_zh();
        const wchar_t *msg = (status == fastfs::shell::WaitResult::Timeout)
            ? (zh ? L"PlyFS 准备虚拟文件夹超时。\n\n"
                    L"请运行 `plyfs doctor` 排查，或尝试前台直接挂载：\n"
                    L"  plyfs mount --direct <压缩包或镜像路径> <挂载目录>"
                  : L"PlyFS mount timed out while preparing the virtual folder.\n\n"
                    L"Run `plyfs doctor` or try mounting directly from a terminal:\n"
                    L"  plyfs mount --direct <archive-or-image> <mount-folder>")
            : (zh ? L"PlyFS 无法挂载所选文件。\n\n"
                    L"请运行 `plyfs inspect <文件>` 或 `plyfs doctor` 查看详细信息。"
                  : L"PlyFS could not mount the selected file.\n\n"
                    L"Run `plyfs inspect <file>` or `plyfs doctor` in a terminal for details.");
        MessageBoxW(nullptr, msg, L"PlyFS",
                    MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST);
#endif
        return status == fastfs::shell::WaitResult::Timeout ? 4 : 5;
    }
#ifdef FASTFS_SHELL_TEST_HOOKS
    // 自动测试只证明 READY；显式人工 E2E 才允许打开本轮 namespace 的目录。
    // 必须与 handoff 中的唯一 suffix 完全相等，产品构建不读取该测试开关。
    wchar_t explorer_suffix[65]{};
    DWORD suffix_size = GetEnvironmentVariableW(L"FASTFS_SHELL_TEST_OPEN_EXPLORER",
        explorer_suffix, static_cast<DWORD>(std::size(explorer_suffix)));
    if (!suffix_size || suffix_size >= std::size(explorer_suffix) ||
        options.test_namespace_suffix.empty() || options.test_namespace_suffix != explorer_suffix)
        return 0;
#endif
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, mount.mount_point.data(),
                                static_cast<int>(mount.mount_point.size()), nullptr, 0);
    if (n <= 0) return 2;
    std::wstring path(n, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, mount.mount_point.data(),
                         static_cast<int>(mount.mount_point.size()), path.data(), n);
    return open_folder_in_explorer(path) ? 0 : 5;
}
