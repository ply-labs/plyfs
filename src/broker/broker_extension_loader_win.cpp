#ifdef _WIN32

#include "broker_extension_api.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <utility>
#include <vector>

#ifndef LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
#define LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR 0x00000100
#endif
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

namespace plyfs::broker {

namespace {

void copy_cstr(const std::string& src, char* dst, size_t cap) {
    if (!dst || cap == 0) return;
    const size_t n = (src.size() < cap - 1) ? src.size() : (cap - 1);
    if (n > 0) std::memcpy(dst, src.data(), n);
    dst[n] = '\0';
}

std::string wide_to_utf8(const std::wstring& ws) {
    if (ws.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), out.data(), len, nullptr, nullptr);
    return out;
}

bool is_safe_ext_dir(const std::wstring& dir) {
    if (dir.size() < 3) return false;
    // Require absolute drive-letter path (e.g., C:\Program Files\plyfs\brokers)
    const wchar_t drv = dir[0];
    const bool is_alpha = (drv >= L'A' && drv <= L'Z') || (drv >= L'a' && drv <= L'z');
    if (!is_alpha || dir[1] != L':' || (dir[2] != L'\\' && dir[2] != L'/')) return false;
    if (dir.find(L"..") != std::wstring::npos) return false;
    return true;
}

void set_resp_trampoline(void* resp_ctx,
                         int ok,
                         const char* code,
                         const char* message,
                         const PlyfsBrokerKvC* fields,
                         size_t field_count) {
    if (!resp_ctx) return;
    auto* resp = static_cast<BrokerResponse*>(resp_ctx);
    resp->ok = (ok != 0);
    resp->code = code ? code : (resp->ok ? "OK" : "ERR_EXTENSION");
    resp->message = message ? message : "";
    resp->fields.clear();
    if (fields && field_count > 0) {
        for (size_t i = 0; i < field_count; ++i) {
            if (fields[i].key && fields[i].value) {
                resp->fields[fields[i].key] = fields[i].value;
            }
        }
    }
}

int host_register_capability(void* host_ctx,
                             const char* cap,
                             PlyfsBrokerCapabilityFn handler,
                             void* user_ctx) {
    if (!host_ctx || !cap || !handler) return -1;
    auto* router = static_cast<BrokerRouter*>(host_ctx);
    const std::string cap_str(cap);
    const bool ok = router->register_capability(
        cap_str,
        [handler, user_ctx](const CallerIdentity& caller, const BrokerRequest& req) -> BrokerResponse {
            PlyfsBrokerCallerC c_caller{};
            c_caller.sid = caller.sid.c_str();
            c_caller.pid = caller.pid;
            c_caller.is_admin = caller.is_admin ? 1 : 0;

            std::vector<PlyfsBrokerKvC> c_fields;
            c_fields.reserve(req.fields.size());
            for (const auto& [k, v] : req.fields) {
                c_fields.push_back(PlyfsBrokerKvC{k.c_str(), v.c_str()});
            }

            PlyfsBrokerRequestC c_req{};
            c_req.cap = req.cap.c_str();
            c_req.req_id = req.req_id.c_str();
            c_req.lease_pid = req.lease_pid;
            c_req.fields = c_fields.empty() ? nullptr : c_fields.data();
            c_req.field_count = c_fields.size();

            BrokerResponse resp;
            resp.ok = false;
            resp.code = "ERR_EXTENSION";
            resp.message = "extension handler did not populate response";
            handler(user_ctx, &c_caller, &c_req, &set_resp_trampoline, &resp);
            return resp;
        });
    return ok ? 0 : -1;
}

int host_acquire_lease(void* host_ctx,
                       const char* cap,
                       const char* resource_key,
                       const char* owner_sid,
                       uint32_t lease_pid,
                       PlyfsBrokerCleanupFn cleanup_fn,
                       void* cleanup_ctx,
                       char* out_lease_id,
                       size_t out_lease_id_cap) {
    if (!host_ctx || !cap || !resource_key || !owner_sid) return -1;
    auto* router = static_cast<BrokerRouter*>(host_ctx);
    LeaseCleanupFn cb;
    if (cleanup_fn) {
        cb = [cleanup_fn, cleanup_ctx]() { cleanup_fn(cleanup_ctx); };
    }
    const std::string lid = router->acquire_lease(cap, resource_key, owner_sid, lease_pid, std::move(cb));
    copy_cstr(lid, out_lease_id, out_lease_id_cap);
    return 0;
}

int host_release_lease(void* host_ctx,
                       const char* lease_id,
                       const PlyfsBrokerCallerC* caller,
                       char* out_code,
                       size_t out_code_cap,
                       char* out_err,
                       size_t out_err_cap) {
    if (!host_ctx || !lease_id || !caller || !caller->sid) return -1;
    auto* router = static_cast<BrokerRouter*>(host_ctx);
    CallerIdentity id{caller->sid, caller->pid, caller->is_admin != 0};
    std::string code;
    std::string err;
    const bool ok = router->release_lease(lease_id, id, code, err);
    copy_cstr(code, out_code, out_code_cap);
    copy_cstr(err, out_err, out_err_cap);
    return ok ? 0 : -1;
}

}  // namespace

bool load_broker_extensions_from_dir(BrokerRouter& router,
                                     const std::wstring& ext_dir,
                                     const ExtensionLoadPolicy& policy,
                                     std::vector<LoadedExtensionModule>& out_loaded,
                                     std::string& out_err) {
    if (!is_safe_ext_dir(ext_dir)) {
        out_err = "extension directory must be an absolute path without parent traversal";
        return false;
    }

    const DWORD attrs = GetFileAttributesW(ext_dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        out_err = "extension directory does not exist";
        return false;
    }

    std::wstring base = ext_dir;
    if (!base.empty() && base.back() != L'\\' && base.back() != L'/') base.push_back(L'\\');
    const std::wstring pattern = base + L"*.dll";

    WIN32_FIND_DATAW fd{};
    HANDLE hfind = FindFirstFileW(pattern.c_str(), &fd);
    if (hfind == INVALID_HANDLE_VALUE) {
        // Empty extension directory is valid (0 extensions loaded).
        return true;
    }

    PlyfsBrokerHostApiC host_api{};
    host_api.abi_version = PLYFS_BROKER_EXT_ABI_VERSION;
    host_api.register_capability = &host_register_capability;
    host_api.acquire_lease = &host_acquire_lease;
    host_api.release_lease = &host_release_lease;

    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        const std::wstring dll_name_w(fd.cFileName);
        const std::string dll_name = wide_to_utf8(dll_name_w);
        const std::wstring dll_path = base + dll_name_w;

        std::string actual_sha;
        if (policy.needs_sha256_for(dll_name)) {
            std::string hash_err;
            if (!sha256_file_hex_wide(dll_path, actual_sha, hash_err)) {
                std::fprintf(stderr, "[plyfs-broker] skipped extension %s: %s\n",
                             dll_name.c_str(), hash_err.c_str());
                continue;
            }
        }

        std::string policy_reason;
        if (!evaluate_extension_policy(policy, dll_name, actual_sha, policy_reason)) {
            std::fprintf(stderr, "[plyfs-broker] skipped extension %s: %s\n",
                         dll_name.c_str(), policy_reason.c_str());
            continue;
        }

        HMODULE mod = LoadLibraryExW(
            dll_path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!mod) {
            std::fprintf(stderr, "[plyfs-broker] failed to load extension %ls (winerr=%lu)\n",
                         dll_path.c_str(), GetLastError());
            continue;
        }

        FARPROC raw = GetProcAddress(mod, "plyfs_broker_register_extension");
        if (!raw) {
            std::fprintf(stderr, "[plyfs-broker] extension %ls missing plyfs_broker_register_extension\n",
                         dll_path.c_str());
            FreeLibrary(mod);
            continue;
        }
        PlyfsBrokerRegisterExtensionFn reg_fn = nullptr;
        static_assert(sizeof(reg_fn) == sizeof(raw), "function pointer size mismatch");
        std::memcpy(&reg_fn, &raw, sizeof(reg_fn));

        const int reg_rc = reg_fn(&host_api, &router);
        if (reg_rc != 0) {
            std::fprintf(stderr, "[plyfs-broker] extension %ls registration failed (rc=%d)\n",
                         dll_path.c_str(), reg_rc);
            FreeLibrary(mod);
            continue;
        }
        out_loaded.push_back(LoadedExtensionModule{dll_path, static_cast<void*>(mod)});
    } while (FindNextFileW(hfind, &fd));

    FindClose(hfind);
    return true;
}

bool load_broker_extensions_from_dir(BrokerRouter& router,
                                     const std::wstring& ext_dir,
                                     std::vector<LoadedExtensionModule>& out_loaded,
                                     std::string& out_err) {
    ExtensionLoadPolicy default_policy;
    return load_broker_extensions_from_dir(router, ext_dir, default_policy, out_loaded, out_err);
}

void unload_broker_extensions(std::vector<LoadedExtensionModule>& loaded) {
    for (auto it = loaded.rbegin(); it != loaded.rend(); ++it) {
        if (it->module_handle) {
            FreeLibrary(static_cast<HMODULE>(it->module_handle));
            it->module_handle = nullptr;
        }
    }
    loaded.clear();
}

}  // namespace plyfs::broker

#endif  // _WIN32
