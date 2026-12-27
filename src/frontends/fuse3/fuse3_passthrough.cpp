#include "fuse3_passthrough.h"

#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>

#ifdef __linux__
#include <dlfcn.h>
#include <sys/utsname.h>
#endif

namespace plyfs_fuse {

namespace {

constexpr uint64_t kCapSysAdminBit = 1ULL << 21;

#ifdef __linux__
int default_ioctl(int dev_fd, unsigned long req, void *arg) {
    return ::ioctl(dev_fd, req, arg);
}
#endif

std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '\\' || c == '"') {
            out.push_back('\\');
            out.push_back(c);
        } else if (c == '\n') {
            out.append("\\n");
        } else {
            out.push_back(c);
        }
    }
    return out;
}

}  // namespace

bool parse_linux_kernel_version(const std::string &release, int *out_major, int *out_minor) {
    if (release.empty()) return false;
    size_t i = 0;
    while (i < release.size() && std::isdigit(static_cast<unsigned char>(release[i]))) ++i;
    if (i == 0 || i >= release.size() || release[i] != '.') return false;
    int major = std::atoi(release.substr(0, i).c_str());

    size_t j = i + 1;
    while (j < release.size() && std::isdigit(static_cast<unsigned char>(release[j]))) ++j;
    if (j == i + 1) return false;
    int minor = std::atoi(release.substr(i + 1, j - (i + 1)).c_str());

    if (out_major) *out_major = major;
    if (out_minor) *out_minor = minor;
    return true;
}

bool parse_cap_eff_has_sys_admin(const std::string &cap_eff_hex) {
    if (cap_eff_hex.empty()) return false;
    size_t start = 0;
    while (start < cap_eff_hex.size() && std::isspace(static_cast<unsigned char>(cap_eff_hex[start]))) {
        ++start;
    }
    if (start >= cap_eff_hex.size()) return false;
    char *end = nullptr;
    unsigned long long val = std::strtoull(cap_eff_hex.c_str() + start, &end, 16);
    if (!end || end == cap_eff_hex.c_str() + start) return false;
    return (static_cast<uint64_t>(val) & kCapSysAdminBit) != 0;
}

PassthroughProbeResult probe_fuse_passthrough() {
    PassthroughProbeResult res;
#ifndef __linux__
    res.is_linux = false;
    res.reason = "non-Linux host (FUSE passthrough is Linux 6.9+ only)";
    return res;
#else
    res.is_linux = true;
    struct utsname uts{};
    if (::uname(&uts) == 0) {
        res.kernel_release = uts.release;
        if (parse_linux_kernel_version(res.kernel_release, &res.kernel_major, &res.kernel_minor)) {
            res.kernel_supported =
                (res.kernel_major > 6) || (res.kernel_major == 6 && res.kernel_minor >= 9);
        }
    }

    std::ifstream status("/proc/self/status");
    std::string line;
    while (std::getline(status, line)) {
        if (line.rfind("CapEff:", 0) == 0) {
            res.has_cap_sys_admin = parse_cap_eff_has_sys_admin(line.substr(7));
            break;
        }
    }

    // Dynamic symbol probe avoids hard link dependency on libfuse3 >= 3.17
    void *sym = ::dlsym(RTLD_DEFAULT, "fuse_passthrough_open");
    res.libfuse_has_api = (sym != nullptr);

    res.ioctl_ready = res.kernel_supported && res.has_cap_sys_admin;
    res.highlevel_ready = res.ioctl_ready && res.libfuse_has_api;

    if (!res.kernel_supported) {
        res.reason = "kernel < 6.9 (" + res.kernel_release + "); graceful fallback to standard FUSE3";
    } else if (!res.has_cap_sys_admin) {
        res.reason = "CAP_SYS_ADMIN not present in CapEff; graceful fallback to standard FUSE3";
    } else if (!res.libfuse_has_api) {
        res.reason = "kernel ioctl ready (Linux >= 6.9 + CAP_SYS_ADMIN), libfuse3 < 3.17 high-level API absent";
    } else {
        res.reason = "ready";
    }
    return res;
#endif
}

std::string format_passthrough_probe_json(const PassthroughProbeResult &res) {
    std::ostringstream oss;
    oss << "{\n"
        << "  \"is_linux\": " << (res.is_linux ? "true" : "false") << ",\n"
        << "  \"kernel_release\": \"" << json_escape(res.kernel_release) << "\",\n"
        << "  \"kernel_major\": " << res.kernel_major << ",\n"
        << "  \"kernel_minor\": " << res.kernel_minor << ",\n"
        << "  \"kernel_supported\": " << (res.kernel_supported ? "true" : "false") << ",\n"
        << "  \"has_cap_sys_admin\": " << (res.has_cap_sys_admin ? "true" : "false") << ",\n"
        << "  \"libfuse_has_api\": " << (res.libfuse_has_api ? "true" : "false") << ",\n"
        << "  \"ioctl_ready\": " << (res.ioctl_ready ? "true" : "false") << ",\n"
        << "  \"highlevel_ready\": " << (res.highlevel_ready ? "true" : "false") << ",\n"
        << "  \"reason\": \"" << json_escape(res.reason) << "\"\n"
        << "}\n";
    return oss.str();
}

PassthroughBackingRegistry::PassthroughBackingRegistry(IoctlFn custom_ioctl)
    : ioctl_fn_(std::move(custom_ioctl)) {
#ifdef __linux__
    if (!ioctl_fn_) {
        ioctl_fn_ = default_ioctl;
    }
#endif
}

uint32_t PassthroughBackingRegistry::open_backing(int dev_fuse_fd, int lower_fd) {
#ifdef __linux__
    if (dev_fuse_fd < 0 || lower_fd < 0 || !ioctl_fn_) {
        fallback_count_.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    FuseBackingMap map{};
    map.fd = lower_fd;
    map.flags = 0;
    map.padding = 0;
    const int id = ioctl_fn_(dev_fuse_fd, kFuseDevIocBackingOpen, &map);
    if (id <= 0) {
        fallback_count_.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    const uint32_t backing_id = static_cast<uint32_t>(id);
    {
        std::lock_guard<std::mutex> lk(mu_);
        active_[backing_id] = lower_fd;
    }
    total_opens_.fetch_add(1, std::memory_order_relaxed);
    return backing_id;
#else
    (void)dev_fuse_fd;
    (void)lower_fd;
    fallback_count_.fetch_add(1, std::memory_order_relaxed);
    return 0;
#endif
}

bool PassthroughBackingRegistry::close_backing(int dev_fuse_fd, uint32_t backing_id) {
#ifdef __linux__
    if (dev_fuse_fd < 0 || backing_id == 0 || !ioctl_fn_) return false;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = active_.find(backing_id);
        if (it == active_.end()) return false;
        active_.erase(it);
    }
    uint32_t id = backing_id;
    const int rc = ioctl_fn_(dev_fuse_fd, kFuseDevIocBackingClose, &id);
    total_closes_.fetch_add(1, std::memory_order_relaxed);
    return rc == 0;
#else
    (void)dev_fuse_fd;
    (void)backing_id;
    return false;
#endif
}

size_t PassthroughBackingRegistry::close_all(int dev_fuse_fd) {
#ifdef __linux__
    std::unordered_map<uint32_t, int> drained;
    {
        std::lock_guard<std::mutex> lk(mu_);
        drained.swap(active_);
    }
    size_t closed = 0;
    for (const auto &kv : drained) {
        uint32_t id = kv.first;
        if (dev_fuse_fd >= 0 && ioctl_fn_) {
            ioctl_fn_(dev_fuse_fd, kFuseDevIocBackingClose, &id);
        }
        total_closes_.fetch_add(1, std::memory_order_relaxed);
        ++closed;
    }
    return closed;
#else
    (void)dev_fuse_fd;
    return 0;
#endif
}

PassthroughStats PassthroughBackingRegistry::stats() const {
    PassthroughStats st{};
    {
        std::lock_guard<std::mutex> lk(mu_);
        st.active_backings = active_.size();
    }
    st.total_opens = total_opens_.load(std::memory_order_relaxed);
    st.total_closes = total_closes_.load(std::memory_order_relaxed);
    st.fallback_count = fallback_count_.load(std::memory_order_relaxed);
    return st;
}

}  // namespace plyfs_fuse
