#include "settings_dialog.h"
#include "../runtime/config/adjacent_mount_registry.h"
#include "../runtime/config/mount_ux_helpers.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>

#include <atomic>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace fastfs::shell {
namespace {

constexpr UINT WM_APP_QUICK_MOUNT_DONE = WM_APP + 201;

enum QuickMountCtrlId : int {
    IDC_QM_EDT_SRC       = 2101,
    IDC_QM_BTN_BROWSE_F  = 2102,
    IDC_QM_RAD_SUBDIR    = 2103,
    IDC_QM_RAD_TEMP      = 2104,
    IDC_QM_RAD_CUSTOM    = 2105,
    IDC_QM_EDT_CUSTOM    = 2106,
    IDC_QM_BTN_BROWSE_D  = 2107,
    IDC_QM_CHK_PERSIST   = 2108,
    IDC_QM_CHK_FALLBACK  = 2109,
    IDC_QM_LBL_STATUS    = 2110,
    IDC_QM_BTN_MOUNT     = 2111,
    IDC_QM_BTN_CANCEL    = 2112,
    IDC_QM_LBL_HINT      = 2113,
};

std::wstring qm_utf8_to_wide(const std::string &s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(
        CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string qm_wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

bool qm_open_explorer(const std::wstring &dir) {
    if (dir.empty()) return false;
    SHELLEXECUTEINFOW open{};
    open.cbSize = sizeof(open);
    open.fMask = SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
    open.lpVerb = L"explore";
    open.lpFile = dir.c_str();
    open.nShow = SW_SHOWNORMAL;
    return ShellExecuteExW(&open) != FALSE;
}

DWORD qm_run_cli(const std::wstring &product_dir,
                 const std::wstring &args,
                 std::string *out_utf8) {
    if (out_utf8) out_utf8->clear();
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
    const BOOL created = CreateProcessW(
        exe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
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
        if (captured.size() < 8192) captured.append(buf, got);
    }
    CloseHandle(read_pipe);
    WaitForSingleObject(pi.hProcess, 180000);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    if (out_utf8) *out_utf8 = std::move(captured);
    return exit_code;
}

std::wstring qm_local_appdata_plyfs_dir() {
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
    return root + L"PlyFS";
}

std::wstring qm_active_mounts_tsv_path() {
    const std::wstring dir = qm_local_appdata_plyfs_dir();
    return dir.empty() ? std::wstring{} : (dir + L"\\runtime\\active-mounts.v1.tsv");
}

std::vector<std::string> qm_load_mru_history() {
    const std::wstring dir = qm_local_appdata_plyfs_dir();
    if (dir.empty()) return {};
    const std::wstring path = dir + L"\\quick-mount-history.v1.txt";
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    std::string content;
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0) {
        if (content.size() < 65536) content.append(buf, got);
    }
    CloseHandle(h);
    return plyfs::ux::parse_mru_history_lines(content, 15);
}

void qm_save_mru_history_entry(const std::string &source_utf8) {
    if (source_utf8.empty() || plyfs::ux::has_embedded_credentials_utf8(source_utf8)) return;
    const std::wstring dir = qm_local_appdata_plyfs_dir();
    if (dir.empty()) return;
    CreateDirectoryW(dir.c_str(), nullptr);
    const auto updated = plyfs::ux::record_mru_history_entry(qm_load_mru_history(), source_utf8, 15);
    const std::string data = plyfs::ux::serialize_mru_history_lines(updated);
    const std::wstring path = dir + L"\\quick-mount-history.v1.txt";
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                           nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    if (!data.empty()) {
        (void)WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);
    }
    CloseHandle(h);
}

std::vector<plyfs::ux::ActiveMountEntry> qm_load_active_mounts(const std::wstring &product_dir) {
    (void)qm_run_cli(product_dir, L"ls", nullptr);
    const std::wstring path = qm_active_mounts_tsv_path();
    if (path.empty()) return {};
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    std::string content;
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0) {
        if (content.size() < 4 * 1024 * 1024) content.append(buf, got);
    }
    CloseHandle(h);
    return plyfs::ux::parse_active_mounts_tsv(content);
}

std::wstring qm_pick_unique_child_dir(const std::wstring &parent_dir,
                                      const std::wstring &base_name) {
    std::wstring parent = parent_dir;
    while (parent.size() > 3 && (parent.back() == L'\\' || parent.back() == L'/')) {
        parent.pop_back();
    }
    if (parent.empty() || base_name.empty()) return {};
    const std::wstring sep = (parent.back() == L'\\') ? L"" : L"\\";
    const std::wstring first = parent + sep + base_name;
    if (GetFileAttributesW(first.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return first;
    }
    const std::wstring second = parent + sep + base_name + L" (mounted)";
    if (GetFileAttributesW(second.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return second;
    }
    for (int i = 2; i <= 99; ++i) {
        const std::wstring cand =
            parent + sep + base_name + L" (mounted " + std::to_wstring(i) + L")";
        if (GetFileAttributesW(cand.c_str()) == INVALID_FILE_ATTRIBUTES) {
            return cand;
        }
    }
    return {};
}

std::wstring qm_read_clipboard_candidate() {
    if (!OpenClipboard(nullptr)) return {};
    std::wstring text;
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    if (h) {
        const wchar_t *p = static_cast<const wchar_t *>(GlobalLock(h));
        if (p) {
            const size_t len = wcsnlen(p, 2048);
            if (len > 0 && len < 2048) text.assign(p, len);
            GlobalUnlock(h);
        }
    }
    CloseClipboard();
    if (text.empty()) return {};
    const std::string trimmed = plyfs::ux::trim_ascii_and_quotes(qm_wide_to_utf8(text));
    if (!plyfs::ux::looks_like_mountable_source_utf8(trimmed)) return {};
    return qm_utf8_to_wide(trimmed);
}

bool qm_pick_path_dialog(HWND owner, bool folder_mode, bool zh, std::wstring *out) {
    if (out) out->clear();
    IFileOpenDialog *dlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
                                IID_PPV_ARGS(&dlg))) || !dlg) {
        return false;
    }
    DWORD opts = 0;
    if (SUCCEEDED(dlg->GetOptions(&opts))) {
        opts |= FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST;
        if (folder_mode) opts |= FOS_PICKFOLDERS;
        dlg->SetOptions(opts);
    }
    dlg->SetTitle(folder_mode
        ? (zh ? L"\u9009\u62e9\u6302\u8f7d\u76ee\u6807\u6587\u4ef6\u5939" : L"Choose Mount Folder")
        : (zh ? L"\u9009\u62e9\u8981\u6302\u8f7d\u7684\u538b\u7f29\u5305\u6216\u955c\u50cf\u6587\u4ef6"
              : L"Choose Archive or Image to Mount"));
    bool ok = false;
    if (SUCCEEDED(dlg->Show(owner))) {
        IShellItem *item = nullptr;
        if (SUCCEEDED(dlg->GetResult(&item)) && item) {
            PWSTR p = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &p)) && p) {
                if (out) *out = p;
                ok = out && !out->empty();
                CoTaskMemFree(p);
            }
            item->Release();
        }
    }
    dlg->Release();
    return ok;
}

struct AsyncQuickMountResult {
    DWORD exit_code = 1;
    bool reused_existing = false;
    std::wstring existing_dir;
    std::wstring created_dir;
    std::wstring source_w;
    bool record_adjacent = false;
    std::string cli_output;
};

struct QuickMountState {
    std::wstring product_dir;
    std::wstring default_parent_dir;
    bool zh = false;
    int dpi = 96;
    HFONT font = nullptr;
    HFONT font_bold = nullptr;
    bool busy = false;
    int exit_code = 0;
    std::shared_ptr<std::atomic<HWND>> alive_hwnd;

    int S(int px) const noexcept { return MulDiv(px, dpi, 96); }

    std::wstring get_text(HWND hwnd, int id) const {
        HWND c = GetDlgItem(hwnd, id);
        if (!c) return {};
        const int len = GetWindowTextLengthW(c);
        if (len <= 0) return {};
        std::wstring s(static_cast<size_t>(len) + 1, L'\0');
        const int got = GetWindowTextW(c, s.data(), len + 1);
        s.resize(got > 0 ? static_cast<size_t>(got) : 0);
        return s;
    }

    void sync_enable_states(HWND hwnd) {
        const bool custom_sel =
            (SendMessageW(GetDlgItem(hwnd, IDC_QM_RAD_CUSTOM), BM_GETCHECK, 0, 0) == BST_CHECKED);
        const bool temp_sel =
            (SendMessageW(GetDlgItem(hwnd, IDC_QM_RAD_TEMP), BM_GETCHECK, 0, 0) == BST_CHECKED);
        EnableWindow(GetDlgItem(hwnd, IDC_QM_EDT_CUSTOM), !busy && custom_sel);
        EnableWindow(GetDlgItem(hwnd, IDC_QM_BTN_BROWSE_D), !busy && custom_sel);
        EnableWindow(GetDlgItem(hwnd, IDC_QM_CHK_PERSIST), !busy && !temp_sel);
        if (temp_sel) {
            SendMessageW(GetDlgItem(hwnd, IDC_QM_CHK_PERSIST), BM_SETCHECK, BST_UNCHECKED, 0);
        }
        EnableWindow(GetDlgItem(hwnd, IDC_QM_EDT_SRC), !busy);
        EnableWindow(GetDlgItem(hwnd, IDC_QM_BTN_BROWSE_F), !busy);
        EnableWindow(GetDlgItem(hwnd, IDC_QM_RAD_SUBDIR), !busy && !default_parent_dir.empty());
        EnableWindow(GetDlgItem(hwnd, IDC_QM_RAD_TEMP), !busy);
        EnableWindow(GetDlgItem(hwnd, IDC_QM_RAD_CUSTOM), !busy);
        EnableWindow(GetDlgItem(hwnd, IDC_QM_CHK_FALLBACK), !busy);
        EnableWindow(GetDlgItem(hwnd, IDC_QM_BTN_MOUNT), !busy);
    }

    void on_mount_click(HWND hwnd) {
        if (busy) return;
        const std::string src_trimmed =
            plyfs::ux::trim_ascii_and_quotes(qm_wide_to_utf8(get_text(hwnd, IDC_QM_EDT_SRC)));
        if (src_trimmed.empty()) {
            MessageBoxW(
                hwnd,
                zh ? L"\u8bf7\u8f93\u5165\u8fdc\u7a0b\u7f51\u5740\u6216\u672c\u5730\u6587\u4ef6/\u76ee\u5f55\u8def\u5f84\u3002"
                   : L"Please enter a remote URL or local file/directory path.",
                L"PlyFS", MB_OK | MB_ICONWARNING);
            SetFocus(GetDlgItem(hwnd, IDC_QM_EDT_SRC));
            return;
        }

        const bool use_subdir =
            !default_parent_dir.empty() &&
            (SendMessageW(GetDlgItem(hwnd, IDC_QM_RAD_SUBDIR), BM_GETCHECK, 0, 0) == BST_CHECKED);
        const bool use_custom =
            (SendMessageW(GetDlgItem(hwnd, IDC_QM_RAD_CUSTOM), BM_GETCHECK, 0, 0) == BST_CHECKED);
        const bool persistent =
            (SendMessageW(GetDlgItem(hwnd, IDC_QM_CHK_PERSIST), BM_GETCHECK, 0, 0) == BST_CHECKED);
        const bool fallback_dl =
            (SendMessageW(GetDlgItem(hwnd, IDC_QM_CHK_FALLBACK), BM_GETCHECK, 0, 0) == BST_CHECKED);

        std::wstring custom_target;
        if (use_custom) {
            custom_target = qm_utf8_to_wide(
                plyfs::ux::trim_ascii_and_quotes(qm_wide_to_utf8(get_text(hwnd, IDC_QM_EDT_CUSTOM))));
            if (custom_target.empty()) {
                MessageBoxW(
                    hwnd,
                    zh ? L"\u8bf7\u8f93\u5165\u6216\u9009\u62e9\u81ea\u5b9a\u4e49\u6302\u8f7d\u76ee\u5f55\u6216\u76d8\u7b26\uff08\u5982 Z:\uff09\u3002"
                       : L"Please enter or choose a custom mount folder or drive letter (e.g. Z:).",
                    L"PlyFS", MB_OK | MB_ICONWARNING);
                SetFocus(GetDlgItem(hwnd, IDC_QM_EDT_CUSTOM));
                return;
            }
        }

        busy = true;
        sync_enable_states(hwnd);
        SetWindowTextW(
            GetDlgItem(hwnd, IDC_QM_LBL_STATUS),
            zh ? L"\u6b63\u5728\u8fde\u63a5\u5e76\u6302\u8f7d\uff0c\u8bf7\u7a0d\u5019..."
               : L"Connecting and mounting, please wait...");

        auto alive = alive_hwnd;
        const std::wstring prod = product_dir;
        const std::wstring parent_dir = default_parent_dir;
        std::thread([alive, prod, parent_dir, src_trimmed, use_subdir, use_custom,
                     custom_target, persistent, fallback_dl]() {
            auto *res = new AsyncQuickMountResult();
            res->source_w = qm_utf8_to_wide(src_trimmed);

            plyfs::ux::QuickMountOptions opts;
            opts.source = src_trimmed;
            opts.persistent = persistent;
            opts.fallback_download = fallback_dl;
            opts.open_in_explorer = true;

            if (use_subdir && !parent_dir.empty()) {
                // Idempotent reuse if this exact source is already mounted in parent_dir.
                const auto active = qm_load_active_mounts(prod);
                const std::string existing = plyfs::ux::find_existing_mount_in_parent(
                    active, src_trimmed, qm_wide_to_utf8(parent_dir));
                if (!existing.empty()) {
                    const std::wstring existing_w = qm_utf8_to_wide(existing);
                    const DWORD attrs = GetFileAttributesW(existing_w.c_str());
                    if (attrs != INVALID_FILE_ATTRIBUTES &&
                        (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                        res->exit_code = 0;
                        res->reused_existing = true;
                        res->existing_dir = existing_w;
                        HWND h = alive->load();
                        if (h) PostMessageW(h, WM_APP_QUICK_MOUNT_DONE, 0, reinterpret_cast<LPARAM>(res));
                        else delete res;
                        return;
                    }
                }
                const std::wstring folder_name =
                    qm_utf8_to_wide(plyfs::ux::derive_mount_folder_name_utf8(src_trimmed));
                const std::wstring target_dir = qm_pick_unique_child_dir(parent_dir, folder_name);
                if (target_dir.empty() || !CreateDirectoryW(target_dir.c_str(), nullptr)) {
                    res->exit_code = 1;
                    res->cli_output = "Could not create mount subfolder in current directory.";
                    HWND h = alive->load();
                    if (h) PostMessageW(h, WM_APP_QUICK_MOUNT_DONE, 0, reinterpret_cast<LPARAM>(res));
                    else delete res;
                    return;
                }
                res->created_dir = target_dir;
                res->record_adjacent = !persistent;
                opts.target_mount_point = qm_wide_to_utf8(target_dir);
            } else if (use_custom) {
                opts.target_mount_point = qm_wide_to_utf8(custom_target);
            }

            const std::wstring cli_args =
                qm_utf8_to_wide(plyfs::ux::build_quick_mount_cli_args_utf8(opts));
            res->exit_code = qm_run_cli(prod, cli_args, &res->cli_output);
            if (res->exit_code != 0 && !res->created_dir.empty()) {
                RemoveDirectoryW(res->created_dir.c_str());
            } else if (res->exit_code == 0 && res->record_adjacent && !res->created_dir.empty()) {
                plyfs::adjacent::record_adjacent_mount(res->source_w, res->created_dir);
            }

            HWND h = alive->load();
            if (h) {
                PostMessageW(h, WM_APP_QUICK_MOUNT_DONE, 0, reinterpret_cast<LPARAM>(res));
            } else {
                delete res;
            }
        }).detach();
    }

    void update_protocol_hint(HWND hwnd, const std::wstring &override_src = {}) {
        const std::wstring src_w = override_src.empty() ? get_text(hwnd, IDC_QM_EDT_SRC) : override_src;
        const std::string hint = plyfs::ux::detect_source_protocol_hint_utf8(qm_wide_to_utf8(src_w), zh);
        if (HWND lbl = GetDlgItem(hwnd, IDC_QM_LBL_HINT)) {
            SetWindowTextW(lbl, qm_utf8_to_wide(hint).c_str());
        }
    }

    void on_mount_done(HWND hwnd, AsyncQuickMountResult *res) {
        std::unique_ptr<AsyncQuickMountResult> guard(res);
        busy = false;
        sync_enable_states(hwnd);
        if (!res) return;
        if (res->exit_code == 0) {
            qm_save_mru_history_entry(qm_wide_to_utf8(res->source_w));
            if (res->reused_existing && !res->existing_dir.empty()) {
                qm_open_explorer(res->existing_dir);
            }
            exit_code = 0;
            DestroyWindow(hwnd);
            return;
        }
        SetWindowTextW(
            GetDlgItem(hwnd, IDC_QM_LBL_STATUS),
            zh ? L"\u6302\u8f7d\u5931\u8d25\uff0c\u8bf7\u68c0\u67e5\u94fe\u63a5\u6216\u670d\u52a1\u72b6\u6001\u3002"
               : L"Mount failed. Check the source URL/path or PlyFS service status.");
        const std::string safe_src =
            plyfs::ux::redact_source_credentials_utf8(qm_wide_to_utf8(res->source_w));
        std::wstring msg = zh
            ? (L"PlyFS \u5feb\u901f\u6302\u8f7d\u5931\u8d25\u3002\n\n\u6765\u6e90\uff1a" + qm_utf8_to_wide(safe_src))
            : (L"PlyFS Quick Mount failed.\n\nSource: " + qm_utf8_to_wide(safe_src));
        if (!res->cli_output.empty()) {
            const std::string safe_out = plyfs::ux::redact_source_credentials_utf8(res->cli_output);
            msg += L"\n\n";
            msg += qm_utf8_to_wide(safe_out.size() > 600 ? safe_out.substr(0, 600) : safe_out);
        }
        MessageBoxW(hwnd, msg.c_str(), L"PlyFS", MB_OK | MB_ICONWARNING);
    }
};

HWND qm_add_ctrl(HWND parent, const wchar_t *cls, const wchar_t *text,
                 DWORD style, DWORD ex_style, int x, int y, int w, int h,
                 int id, HFONT font) {
    HWND c = CreateWindowExW(
        ex_style, cls, text, WS_CHILD | WS_VISIBLE | style,
        x, y, w, h, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
        GetModuleHandleW(nullptr), nullptr);
    if (c && font) SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    return c;
}

LRESULT CALLBACK QuickMountWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto *st = reinterpret_cast<QuickMountState *>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
    case WM_CREATE: {
        auto *cs = reinterpret_cast<CREATESTRUCTW *>(lp);
        st = static_cast<QuickMountState *>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        if (st && st->alive_hwnd) st->alive_hwnd->store(hwnd);

        const bool zh = st->zh;
        auto S = [&](int v) { return st->S(v); };

        LOGFONTW lf{};
        lf.lfHeight = -MulDiv(9, st->dpi, 72);
        lf.lfWeight = FW_NORMAL;
        wcscpy_s(lf.lfFaceName, zh ? L"Microsoft YaHei UI" : L"Segoe UI");
        st->font = CreateFontIndirectW(&lf);
        lf.lfWeight = FW_SEMIBOLD;
        st->font_bold = CreateFontIndirectW(&lf);

        const int pad = S(14);
        const int cw = S(512);
        int y = pad;

        qm_add_ctrl(hwnd, L"STATIC",
                    zh ? L"\u8f93\u5165\u8fdc\u7a0b\u7f51\u5740\u6216\u672c\u5730\u6587\u4ef6/\u76ee\u5f55\u8def\u5f84\uff1a"
                       : L"Enter a remote URL or local archive/image/folder path:",
                    0, 0, pad, y, cw, S(20), 0, st->font_bold);
        y += S(24);

        HWND edt_src = qm_add_ctrl(hwnd, L"COMBOBOX", L"",
                                   CBS_DROPDOWN | CBS_AUTOHSCROLL | WS_VSCROLL | WS_TABSTOP, 0,
                                   pad, y, S(416), S(180), IDC_QM_EDT_SRC, st->font);
        if (edt_src) {
            for (const auto &item : qm_load_mru_history()) {
                const std::wstring w = qm_utf8_to_wide(item);
                SendMessageW(edt_src, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(w.c_str()));
            }
        }
        qm_add_ctrl(hwnd, L"BUTTON", zh ? L"\u6d4f\u89c8\u6587\u4ef6..." : L"Browse...",
                    BS_PUSHBUTTON | WS_TABSTOP, 0, pad + S(424), y, S(88), S(26),
                    IDC_QM_BTN_BROWSE_F, st->font);
        y += S(30);

        qm_add_ctrl(hwnd, L"STATIC",
                    qm_utf8_to_wide(plyfs::ux::detect_source_protocol_hint_utf8("", zh)).c_str(),
                    SS_ENDELLIPSIS, 0, pad, y, cw, S(18), IDC_QM_LBL_HINT, st->font);
        y += S(28);

        qm_add_ctrl(hwnd, L"BUTTON", zh ? L"\u6302\u8f7d\u4f4d\u7f6e" : L"Mount Destination",
                    BS_GROUPBOX, 0, pad, y, cw, S(124), 0, st->font_bold);
        int ry = y + S(24);
        std::wstring subdir_lbl = zh
            ? L"\u6302\u8f7d\u5230\u5f53\u524d\u76ee\u5f55\u5b50\u6587\u4ef6\u5939"
            : L"Mount into subfolder of current directory";
        if (!st->default_parent_dir.empty()) {
            subdir_lbl += L" (" + st->default_parent_dir + L")";
        }
        HWND rad_sub = qm_add_ctrl(hwnd, L"BUTTON", subdir_lbl.c_str(),
                                   BS_AUTORADIOBUTTON | WS_GROUP | WS_TABSTOP, 0,
                                   pad + S(12), ry, S(488), S(22), IDC_QM_RAD_SUBDIR, st->font);
        ry += S(28);
        HWND rad_tmp = qm_add_ctrl(hwnd, L"BUTTON",
                                   zh ? L"\u4e34\u65f6\u865a\u62df\u76ee\u5f55\uff08\u81ea\u52a8\u6253\u5f00\u8d44\u6e90\u7ba1\u7406\u5668\uff09"
                                      : L"Temporary virtual folder (auto-open in Explorer)",
                                   BS_AUTORADIOBUTTON | WS_TABSTOP, 0,
                                   pad + S(12), ry, S(488), S(22), IDC_QM_RAD_TEMP, st->font);
        ry += S(28);
        qm_add_ctrl(hwnd, L"BUTTON",
                    zh ? L"\u81ea\u5b9a\u4e49\u76ee\u5f55\u6216\u76d8\u7b26\uff1a"
                       : L"Custom folder or drive:",
                    BS_AUTORADIOBUTTON | WS_TABSTOP, 0,
                    pad + S(12), ry + S(2), S(148), S(22), IDC_QM_RAD_CUSTOM, st->font);
        qm_add_ctrl(hwnd, L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE,
                    pad + S(162), ry, S(254), S(24), IDC_QM_EDT_CUSTOM, st->font);
        qm_add_ctrl(hwnd, L"BUTTON", zh ? L"\u6d4f\u89c8..." : L"Browse...",
                    BS_PUSHBUTTON | WS_TABSTOP, 0,
                    pad + S(422), ry, S(78), S(24), IDC_QM_BTN_BROWSE_D, st->font);

        SendMessageW(!st->default_parent_dir.empty() ? rad_sub : rad_tmp, BM_SETCHECK, BST_CHECKED, 0);

        y += S(136);
        qm_add_ctrl(hwnd, L"BUTTON",
                    zh ? L"\u56fa\u5b9a\u6302\u8f7d\uff08\u91cd\u542f\u540e\u81ea\u52a8\u6062\u590d\uff0c\u9700\u6307\u5b9a\u76ee\u5f55\uff09"
                       : L"Persistent mount (auto-restore after reboot; requires target folder)",
                    BS_AUTOCHECKBOX | WS_TABSTOP, 0,
                    pad, y, cw, S(22), IDC_QM_CHK_PERSIST, st->font);
        y += S(26);
        HWND chk_fb = qm_add_ctrl(hwnd, L"BUTTON",
                                  zh ? L"HTTP \u670d\u52a1\u7aef\u4e0d\u652f\u6301 Range \u65f6\u81ea\u52a8\u56de\u9000\u5b8c\u6574\u4e0b\u8f7d (--fallback-download)"
                                     : L"Fall back to full download if HTTP Range is unsupported (--fallback-download)",
                                  BS_AUTOCHECKBOX | WS_TABSTOP, 0,
                                  pad, y, cw, S(22), IDC_QM_CHK_FALLBACK, st->font);
        SendMessageW(chk_fb, BM_SETCHECK, BST_CHECKED, 0);
        y += S(32);

        qm_add_ctrl(hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0,
                    pad, y + S(6), S(308), S(20), IDC_QM_LBL_STATUS, st->font);
        qm_add_ctrl(hwnd, L"BUTTON", zh ? L"\u7acb\u5373\u6302\u8f7d" : L"Mount",
                    BS_DEFPUSHBUTTON | WS_TABSTOP, 0,
                    pad + S(320), y, S(104), S(30), IDC_QM_BTN_MOUNT, st->font);
        qm_add_ctrl(hwnd, L"BUTTON", zh ? L"\u53d6\u6d88" : L"Cancel",
                    BS_PUSHBUTTON | WS_TABSTOP, 0,
                    pad + S(432), y, S(80), S(30), IDC_QM_BTN_CANCEL, st->font);

        // Pre-fill from clipboard if it looks like a supported URL or local path.
        const std::wstring clip = qm_read_clipboard_candidate();
        if (!clip.empty() && edt_src) {
            SetWindowTextW(edt_src, clip.c_str());
            SendMessageW(edt_src, CB_SETEDITSEL, 0, MAKELPARAM(0, -1));
        }
        st->update_protocol_hint(hwnd, clip);
        st->sync_enable_states(hwnd);
        if (edt_src) SetFocus(edt_src);
        return 0;
    }
    case WM_APP_QUICK_MOUNT_DONE:
        if (st) st->on_mount_done(hwnd, reinterpret_cast<AsyncQuickMountResult *>(lp));
        return 0;
    case WM_COMMAND: {
        if (!st) break;
        const int id = LOWORD(wp);
        const int code = HIWORD(wp);
        if (id == IDC_QM_EDT_SRC && code == CBN_EDITCHANGE) {
            st->update_protocol_hint(hwnd);
            return 0;
        }
        if (id == IDC_QM_EDT_SRC && code == CBN_SELCHANGE) {
            HWND cmb = GetDlgItem(hwnd, IDC_QM_EDT_SRC);
            const LRESULT sel = cmb ? SendMessageW(cmb, CB_GETCURSEL, 0, 0) : CB_ERR;
            if (sel != CB_ERR) {
                const LRESULT len = SendMessageW(cmb, CB_GETLBTEXTLEN, static_cast<WPARAM>(sel), 0);
                if (len > 0 && len < 4096) {
                    std::wstring picked(static_cast<size_t>(len) + 1, L'\0');
                    SendMessageW(cmb, CB_GETLBTEXT, static_cast<WPARAM>(sel), reinterpret_cast<LPARAM>(picked.data()));
                    picked.resize(static_cast<size_t>(len));
                    st->update_protocol_hint(hwnd, picked);
                }
            }
            return 0;
        }
        if (code != BN_CLICKED) break;
        switch (id) {
        case IDC_QM_RAD_SUBDIR:
        case IDC_QM_RAD_TEMP:
        case IDC_QM_RAD_CUSTOM:
            st->sync_enable_states(hwnd);
            return 0;
        case IDC_QM_BTN_BROWSE_F: {
            std::wstring picked;
            if (qm_pick_path_dialog(hwnd, false, st->zh, &picked)) {
                SetWindowTextW(GetDlgItem(hwnd, IDC_QM_EDT_SRC), picked.c_str());
                st->update_protocol_hint(hwnd, picked);
            }
            return 0;
        }
        case IDC_QM_BTN_BROWSE_D: {
            std::wstring picked;
            if (qm_pick_path_dialog(hwnd, true, st->zh, &picked)) {
                SetWindowTextW(GetDlgItem(hwnd, IDC_QM_EDT_CUSTOM), picked.c_str());
            }
            return 0;
        }
        case IDC_QM_BTN_MOUNT:
        case IDOK:
            st->on_mount_click(hwnd);
            return 0;
        case IDC_QM_BTN_CANCEL:
        case IDCANCEL:
            if (!st->busy) DestroyWindow(hwnd);
            return 0;
        default:
            break;
        }
        break;
    }
    case WM_CLOSE:
        if (!st || !st->busy) DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (st) {
            if (st->alive_hwnd) st->alive_hwnd->store(nullptr);
            if (st->font) { DeleteObject(st->font); st->font = nullptr; }
            if (st->font_bold) { DeleteObject(st->font_bold); st->font_bold = nullptr; }
        }
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

int run_quick_mount_dialog(const std::wstring &product_dir,
                           const std::wstring &default_parent_dir,
                           bool zh) {
    const HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    const bool need_uninit = SUCCEEDED(hr);

    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);

    QuickMountState state;
    state.product_dir = product_dir;
    state.default_parent_dir = default_parent_dir;
    state.zh = zh;
    state.alive_hwnd = std::make_shared<std::atomic<HWND>>(nullptr);

    HDC hdc = GetDC(nullptr);
    if (hdc) {
        state.dpi = GetDeviceCaps(hdc, LOGPIXELSX);
        if (state.dpi < 96) state.dpi = 96;
        ReleaseDC(nullptr, hdc);
    }

    const wchar_t *kClass = L"PlyFSQuickMountDialogClass";
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = QuickMountWndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(1));
    wc.hIconSm = static_cast<HICON>(LoadImageW(wc.hInstance, MAKEINTRESOURCEW(1), IMAGE_ICON,
                                               GetSystemMetrics(SM_CXSMICON),
                                               GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = kClass;
    RegisterClassExW(&wc);

    RECT rc{0, 0, state.S(540), state.S(342)};
    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
    AdjustWindowRectEx(&rc, style, FALSE, 0);
    const int win_w = rc.right - rc.left;
    const int win_h = rc.bottom - rc.top;
    const int sx = (GetSystemMetrics(SM_CXSCREEN) - win_w) / 2;
    const int sy = (GetSystemMetrics(SM_CYSCREEN) - win_h) / 2;

    const wchar_t *title = zh
        ? L"PlyFS \u5feb\u901f\u6302\u8f7d\uff08\u7f51\u5740 / \u6587\u4ef6\uff09"
        : L"PlyFS Quick Mount (URL / File)";
    HWND hwnd = CreateWindowExW(
        0, kClass, title, style, sx, sy, win_w, win_h,
        nullptr, nullptr, GetModuleHandleW(nullptr), &state);
    if (!hwnd) {
        if (need_uninit) CoUninitialize();
        return 1;
    }
    ShowWindow(hwnd, SW_SHOWNORMAL);
    SetForegroundWindow(hwnd);
    UpdateWindow(hwnd);

    MSG m{};
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(hwnd, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    if (need_uninit) CoUninitialize();
    return state.exit_code;
}

} // namespace fastfs::shell
