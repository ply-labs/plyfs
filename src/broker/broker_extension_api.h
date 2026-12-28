#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PLYFS_BROKER_EXT_ABI_VERSION 1u

typedef struct PlyfsBrokerCallerC {
    const char* sid;
    uint32_t pid;
    int is_admin;
} PlyfsBrokerCallerC;

typedef struct PlyfsBrokerKvC {
    const char* key;
    const char* value;
} PlyfsBrokerKvC;

typedef struct PlyfsBrokerRequestC {
    const char* cap;
    const char* req_id;
    uint32_t lease_pid;
    const PlyfsBrokerKvC* fields;
    size_t field_count;
} PlyfsBrokerRequestC;

typedef void (*PlyfsBrokerSetRespFn)(void* resp_ctx,
                                     int ok,
                                     const char* code,
                                     const char* message,
                                     const PlyfsBrokerKvC* fields,
                                     size_t field_count);

typedef void (*PlyfsBrokerCapabilityFn)(void* user_ctx,
                                        const PlyfsBrokerCallerC* caller,
                                        const PlyfsBrokerRequestC* req,
                                        PlyfsBrokerSetRespFn set_resp,
                                        void* resp_ctx);

typedef void (*PlyfsBrokerCleanupFn)(void* cleanup_ctx);

typedef struct PlyfsBrokerHostApiC {
    uint32_t abi_version;
    int (*register_capability)(void* host_ctx,
                               const char* cap,
                               PlyfsBrokerCapabilityFn handler,
                               void* user_ctx);
    int (*acquire_lease)(void* host_ctx,
                         const char* cap,
                         const char* resource_key,
                         const char* owner_sid,
                         uint32_t lease_pid,
                         PlyfsBrokerCleanupFn cleanup_fn,
                         void* cleanup_ctx,
                         char* out_lease_id,
                         size_t out_lease_id_cap);
    int (*release_lease)(void* host_ctx,
                         const char* lease_id,
                         const PlyfsBrokerCallerC* caller,
                         char* out_code,
                         size_t out_code_cap,
                         char* out_err,
                         size_t out_err_cap);
} PlyfsBrokerHostApiC;

// Extension DLLs export this symbol to register capabilities with plyfs-svc.
// Return 0 on success, non-zero on failure.
typedef int (*PlyfsBrokerRegisterExtensionFn)(const PlyfsBrokerHostApiC* host_api, void* host_ctx);

#ifdef __cplusplus
}  // extern "C"
#endif

#if defined(__cplusplus) && defined(_WIN32)
#include "broker_core.h"
#include "broker_extension_policy.h"

#include <string>
#include <vector>

namespace plyfs::broker {

struct LoadedExtensionModule {
    std::wstring path;
    void* module_handle = nullptr;
};

// Fail-closed extension loader:
// - Rejects relative paths or ".." traversal.
// - Evaluates `policy` (opt-in allowlist / disable list / optional SHA-256 pin) before LoadLibraryExW.
// - Loads *.dll from `ext_dir` using LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32.
// - Invokes exported `plyfs_broker_register_extension`.
bool load_broker_extensions_from_dir(BrokerRouter& router,
                                     const std::wstring& ext_dir,
                                     const ExtensionLoadPolicy& policy,
                                     std::vector<LoadedExtensionModule>& out_loaded,
                                     std::string& out_err);

bool load_broker_extensions_from_dir(BrokerRouter& router,
                                     const std::wstring& ext_dir,
                                     std::vector<LoadedExtensionModule>& out_loaded,
                                     std::string& out_err);

void unload_broker_extensions(std::vector<LoadedExtensionModule>& loaded);

}  // namespace plyfs::broker
#endif
