/**
 * @file frontend_auto_router.cpp
 * @brief Cross-platform automatic mount frontend capability probe & router.
 */

#include "frontend_auto_router.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <sstream>

#if defined(__linux__) || defined(__APPLE__)
#include <sys/utsname.h>
#include <unistd.h>
#endif

namespace plyfs_frontend {

namespace {

std::string to_lower_ascii(std::string s) {
    for (char &c : s) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return s;
}

std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

[[maybe_unused]] bool is_kernel_at_least(int major, int minor, int req_major, int req_minor) noexcept {
    if (major > req_major) return true;
    if (major < req_major) return false;
    return minor >= req_minor;
}

std::vector<MountBackend> build_auto_candidates(const HostFrontendCaps &caps,
                                                const AutoRouteOptions &opts) {
    std::vector<MountBackend> chain;
    auto push_unique = [&](MountBackend b) {
        if (std::find(chain.begin(), chain.end(), b) == chain.end()) {
            chain.push_back(b);
        }
    };

    if (opts.prefer_direct_portal && !opts.require_kernel_vfs) {
        push_unique(MountBackend::kDirectShmPortal);
    }

    switch (caps.os) {
        case HostOs::kLinux:
            push_unique(MountBackend::kFusePassthrough);
            push_unique(MountBackend::kFuse3);
            push_unique(MountBackend::kSmbLoopback);
            break;
        case HostOs::kMacOs:
            push_unique(MountBackend::kFskit);
            push_unique(MountBackend::kSmbLoopback);
            break;
        case HostOs::kWindows:
        case HostOs::kUnknown:
        default:
            push_unique(MountBackend::kSmbLoopback);
            break;
    }

    return chain;
}

}  // namespace

const char *host_os_name(HostOs os) noexcept {
    switch (os) {
        case HostOs::kLinux: return "linux";
        case HostOs::kWindows: return "windows";
        case HostOs::kMacOs: return "macos";
        case HostOs::kUnknown:
        default: return "unknown";
    }
}

const char *backend_name(MountBackend backend) noexcept {
    switch (backend) {
        case MountBackend::kAuto: return "auto";
        case MountBackend::kFusePassthrough: return "fuse-passthrough";
        case MountBackend::kFuse3: return "fuse3";
        case MountBackend::kFskit: return "fskit";
        case MountBackend::kSmbLoopback: return "smb-loopback";
        case MountBackend::kDirectShmPortal: return "direct-shm-portal";
        default: return "unknown";
    }
}

bool parse_backend_name(const std::string &name, MountBackend *out) noexcept {
    if (!out) return false;
    const std::string s = to_lower_ascii(name);
    if (s == "auto") {
        *out = MountBackend::kAuto;
        return true;
    }
    if (s == "fuse-passthrough" || s == "fuse_passthrough") {
        *out = MountBackend::kFusePassthrough;
        return true;
    }
    if (s == "fuse3" || s == "fuse") {
        *out = MountBackend::kFuse3;
        return true;
    }
    if (s == "fskit") {
        *out = MountBackend::kFskit;
        return true;
    }
    if (s == "smb-loopback" || s == "smb_loopback" || s == "smb3" || s == "smb") {
        *out = MountBackend::kSmbLoopback;
        return true;
    }
    if (s == "direct-shm-portal" || s == "direct_shm_portal" || s == "portal" || s == "shm-portal") {
        *out = MountBackend::kDirectShmPortal;
        return true;
    }
    return false;
}

bool parse_kernel_version(const std::string &release, int *major_out, int *minor_out) noexcept {
    if (!major_out || !minor_out || release.empty()) return false;
    const char *p = release.c_str();
    char *end1 = nullptr;
    long maj = std::strtol(p, &end1, 10);
    if (end1 == p || maj < 0 || *end1 != '.') return false;
    char *end2 = nullptr;
    long min = std::strtol(end1 + 1, &end2, 10);
    if (end2 == end1 + 1 || min < 0) return false;
    *major_out = static_cast<int>(maj);
    *minor_out = static_cast<int>(min);
    return true;
}

HostFrontendCaps probe_host_frontend_caps() {
    HostFrontendCaps caps;
    caps.has_smb_loopback = true;
    caps.has_direct_shm_portal = true;

#if defined(__linux__)
    caps.os = HostOs::kLinux;
    struct utsname uts {};
    if (::uname(&uts) == 0) {
        (void)parse_kernel_version(uts.release, &caps.kernel_major, &caps.kernel_minor);
    }
    caps.has_dev_fuse = (::access("/dev/fuse", R_OK | W_OK) == 0);
    caps.has_fuse_passthrough =
        caps.has_dev_fuse && is_kernel_at_least(caps.kernel_major, caps.kernel_minor, 6, 9);
#elif defined(_WIN32)
    caps.os = HostOs::kWindows;
#elif defined(__APPLE__)
    caps.os = HostOs::kMacOs;
    struct utsname uts {};
    if (::uname(&uts) == 0) {
        (void)parse_kernel_version(uts.release, &caps.kernel_major, &caps.kernel_minor);
    }
    // macOS 15.4 corresponds to Darwin 24.4+
    caps.has_fskit = is_kernel_at_least(caps.kernel_major, caps.kernel_minor, 24, 4);
#else
    caps.os = HostOs::kUnknown;
#endif

    return caps;
}

bool is_backend_available(MountBackend backend, const HostFrontendCaps &caps) noexcept {
    switch (backend) {
        case MountBackend::kFusePassthrough:
            return caps.os == HostOs::kLinux && caps.has_fuse_passthrough;
        case MountBackend::kFuse3:
            return caps.os == HostOs::kLinux && caps.has_dev_fuse;
        case MountBackend::kFskit:
            return caps.os == HostOs::kMacOs && caps.has_fskit;
        case MountBackend::kSmbLoopback:
            return caps.has_smb_loopback;
        case MountBackend::kDirectShmPortal:
            return caps.has_direct_shm_portal;
        case MountBackend::kAuto:
        default:
            return false;
    }
}

RouteDecision select_mount_backend(const HostFrontendCaps &caps, const AutoRouteOptions &opts) {
    RouteDecision d;
    const auto candidates = build_auto_candidates(caps, opts);

    auto available_for_opts = [&](MountBackend b) -> bool {
        if (opts.require_kernel_vfs && b == MountBackend::kDirectShmPortal) {
            return false;
        }
        return is_backend_available(b, caps);
    };

    if (opts.requested != MountBackend::kAuto) {
        if (available_for_opts(opts.requested)) {
            d.ok = true;
            d.selected = opts.requested;
            d.fell_back = false;
            d.reason = std::string("explicitly requested backend '") + backend_name(opts.requested) + "' is available";
            for (MountBackend c : candidates) {
                if (c != d.selected && available_for_opts(c)) {
                    d.fallback_chain.push_back(c);
                }
            }
            return d;
        }

        if (!opts.allow_fallback) {
            d.ok = false;
            d.selected = opts.requested;
            d.fell_back = false;
            d.reason = std::string("requested backend '") + backend_name(opts.requested) +
                       "' is unavailable on " + host_os_name(caps.os) + " (fallback disabled)";
            return d;
        }

        // Fall back along auto chain
        for (MountBackend c : candidates) {
            if (available_for_opts(c)) {
                if (!d.fell_back) {
                    d.ok = true;
                    d.selected = c;
                    d.fell_back = true;
                    d.reason = std::string("requested backend '") + backend_name(opts.requested) +
                               "' unavailable; fell back to '" + backend_name(c) + "'";
                } else {
                    d.fallback_chain.push_back(c);
                }
            }
        }
        if (!d.fell_back) {
            d.ok = false;
            d.reason = "no mount backend available on host";
        }
        return d;
    }

    // Auto selection
    bool picked = false;
    for (MountBackend c : candidates) {
        if (!available_for_opts(c)) continue;
        if (!picked) {
            d.ok = true;
            d.selected = c;
            d.fell_back = false;
            picked = true;
            if (c == MountBackend::kDirectShmPortal) {
                d.reason = "co-located client opted into zero-copy Direct/SHM Portal";
            } else if (c == MountBackend::kFusePassthrough) {
                d.reason = "Linux kernel >= 6.9 with /dev/fuse supports native FUSE Passthrough";
            } else if (c == MountBackend::kFuse3) {
                d.reason = "Linux /dev/fuse available (kernel < 6.9); using FUSE3";
            } else if (c == MountBackend::kFskit) {
                d.reason = "macOS >= 15.4 supports native FSKit";
            } else {
                d.reason = std::string("selected driverless SMB3 loopback on ") + host_os_name(caps.os);
            }
        } else {
            d.fallback_chain.push_back(c);
        }
    }

    if (!picked) {
        d.ok = false;
        d.reason = "no mount backend available on host";
    }
    return d;
}

std::string format_probe_summary(const HostFrontendCaps &caps,
                                 const RouteDecision &decision,
                                 bool json) {
    std::ostringstream os;
    if (json) {
        os << "{"
           << "\"os\":\"" << host_os_name(caps.os) << "\","
           << "\"kernel\":\"" << caps.kernel_major << "." << caps.kernel_minor << "\","
           << "\"capabilities\":{"
           << "\"dev_fuse\":" << (caps.has_dev_fuse ? "true" : "false") << ","
           << "\"fuse_passthrough\":" << (caps.has_fuse_passthrough ? "true" : "false") << ","
           << "\"fskit\":" << (caps.has_fskit ? "true" : "false") << ","
           << "\"smb_loopback\":" << (caps.has_smb_loopback ? "true" : "false") << ","
           << "\"direct_shm_portal\":" << (caps.has_direct_shm_portal ? "true" : "false")
           << "},"
           << "\"decision\":{"
           << "\"ok\":" << (decision.ok ? "true" : "false") << ","
           << "\"selected\":\"" << backend_name(decision.selected) << "\","
           << "\"fell_back\":" << (decision.fell_back ? "true" : "false") << ","
           << "\"fallback_chain\":[";
        for (size_t i = 0; i < decision.fallback_chain.size(); ++i) {
            if (i > 0) os << ",";
            os << "\"" << backend_name(decision.fallback_chain[i]) << "\"";
        }
        os << "],"
           << "\"reason\":\"" << json_escape(decision.reason) << "\""
           << "}}\n";
        return os.str();
    }

    os << "plyfs frontend probe\n"
       << "  os               : " << host_os_name(caps.os)
       << " (kernel " << caps.kernel_major << "." << caps.kernel_minor << ")\n"
       << "  dev_fuse         : " << (caps.has_dev_fuse ? "yes" : "no") << "\n"
       << "  fuse_passthrough : " << (caps.has_fuse_passthrough ? "yes" : "no") << "\n"
       << "  fskit            : " << (caps.has_fskit ? "yes" : "no") << "\n"
       << "  smb_loopback     : " << (caps.has_smb_loopback ? "yes" : "no") << "\n"
       << "  direct_shm_portal: " << (caps.has_direct_shm_portal ? "yes" : "no") << "\n"
       << "  selected         : " << backend_name(decision.selected)
       << (decision.fell_back ? " (fallback)" : "") << "\n"
       << "  fallback_chain   : ";
    if (decision.fallback_chain.empty()) {
        os << "(none)\n";
    } else {
        for (size_t i = 0; i < decision.fallback_chain.size(); ++i) {
            if (i > 0) os << " -> ";
            os << backend_name(decision.fallback_chain[i]);
        }
        os << "\n";
    }
    os << "  reason           : " << decision.reason << "\n";
    return os.str();
}

}  // namespace plyfs_frontend
