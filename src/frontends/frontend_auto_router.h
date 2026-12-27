/**
 * @file frontend_auto_router.h
 * @brief Cross-platform automatic mount frontend capability probe & router.
 *
 * Selects the fastest available zero-hydration mount backend for the current
 * host OS and kernel without requiring kernel driver installation:
 *   - Linux:   FUSE Passthrough (kernel >= 6.9 + /dev/fuse) -> FUSE3 -> SMB3 Loopback
 *   - Windows: SMB3 Loopback (+ Direct/SHM Portal for co-located clients)
 *   - macOS:   FSKit (macOS >= 15.4) -> SMB3 Loopback
 *   - Co-located clients opting into Direct SHM Portal: DirectShmPortal first.
 */

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace plyfs_frontend {

enum class HostOs : uint8_t {
    kUnknown = 0,
    kLinux = 1,
    kWindows = 2,
    kMacOs = 3,
};

enum class MountBackend : uint8_t {
    kAuto = 0,
    kFusePassthrough = 1,
    kFuse3 = 2,
    kFskit = 3,
    kSmbLoopback = 4,
    kDirectShmPortal = 5,
};

struct HostFrontendCaps {
    HostOs os = HostOs::kUnknown;
    int kernel_major = 0;
    int kernel_minor = 0;
    bool has_dev_fuse = false;
    bool has_fuse_passthrough = false;
    bool has_fskit = false;
    bool has_smb_loopback = true;
    bool has_direct_shm_portal = true;
};

struct AutoRouteOptions {
    MountBackend requested = MountBackend::kAuto;
    bool prefer_direct_portal = false;
    bool require_kernel_vfs = false;
    bool allow_fallback = true;
};

struct RouteDecision {
    bool ok = true;
    MountBackend selected = MountBackend::kSmbLoopback;
    bool fell_back = false;
    std::vector<MountBackend> fallback_chain;
    std::string reason;
};

const char *host_os_name(HostOs os) noexcept;
const char *backend_name(MountBackend backend) noexcept;
bool parse_backend_name(const std::string &name, MountBackend *out) noexcept;
bool parse_kernel_version(const std::string &release, int *major_out, int *minor_out) noexcept;

HostFrontendCaps probe_host_frontend_caps();
bool is_backend_available(MountBackend backend, const HostFrontendCaps &caps) noexcept;
RouteDecision select_mount_backend(const HostFrontendCaps &caps, const AutoRouteOptions &opts);
std::string format_probe_summary(const HostFrontendCaps &caps,
                                 const RouteDecision &decision,
                                 bool json);

}  // namespace plyfs_frontend
