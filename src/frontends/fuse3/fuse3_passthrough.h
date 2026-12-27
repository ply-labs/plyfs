/**
 * @file fuse3_passthrough.h
 *
 * Linux 6.9+ FUSE FOPEN_PASSTHROUGH (FUSE_DEV_IOC_BACKING_OPEN / CLOSE)
 * self-contained ABI definitions, runtime capability probe, and backing-fd registry.
 *
 * Compiles cleanly against both libfuse3 <= 3.16 (no passthrough headers) and
 * libfuse3 >= 3.17, gracefully falling back to standard FUSE3 when the host kernel
 * is < 6.9 or CAP_SYS_ADMIN is absent.
 */

#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>

#ifdef __linux__
#include <sys/ioctl.h>
#endif

namespace plyfs_fuse {

/// Linux 6.9+ FUSE open flag indicating reads/writes bypass userspace to backing_id.
inline constexpr uint32_t kFuseOpenPassthrough = (1u << 7);

/// libfuse3 3.17+ fuse_conn_info.capable / want capability bit for passthrough.
inline constexpr uint64_t kFuseCapPassthrough = (1ULL << 30);

/// Linux kernel FUSE device ioctl magic ('\xE5' = 229).
inline constexpr unsigned int kFuseDevIocMagic = 229u;

/// Matches Linux 6.9+ `struct fuse_backing_map` (include/uapi/linux/fuse.h).
struct FuseBackingMap {
    int32_t fd = -1;
    uint32_t flags = 0;
    uint64_t padding = 0;
};

static_assert(sizeof(FuseBackingMap) == 16, "FuseBackingMap must match Linux 6.9+ UAPI 16-byte layout");

#ifdef __linux__
inline constexpr unsigned long kFuseDevIocBackingOpen =
    _IOW(kFuseDevIocMagic, 1, FuseBackingMap);
inline constexpr unsigned long kFuseDevIocBackingClose =
    _IOW(kFuseDevIocMagic, 2, uint32_t);
#endif

enum class PassthroughMode {
    Auto = 0,  ///< Enable when Linux >= 6.9 + CAP_SYS_ADMIN; graceful fallback otherwise.
    On = 1,    ///< Require passthrough; fail fast if host cannot enable it.
    Off = 2    ///< Explicitly disable passthrough (always use standard FUSE3).
};

struct PassthroughProbeResult {
    bool is_linux = false;
    int kernel_major = 0;
    int kernel_minor = 0;
    bool kernel_supported = false;   ///< Linux >= 6.9
    bool has_cap_sys_admin = false;  ///< CAP_SYS_ADMIN (bit 21) in /proc/self/status CapEff
    bool libfuse_has_api = false;    ///< libfuse3 exports fuse_passthrough_open (3.17+)
    bool ioctl_ready = false;        ///< kernel_supported && has_cap_sys_admin
    bool highlevel_ready = false;    ///< ioctl_ready && libfuse_has_api
    std::string kernel_release;
    std::string reason;
};

/// Parse Linux `uname().release` string (e.g. "6.12.105+") into (major, minor).
bool parse_linux_kernel_version(const std::string &release, int *out_major, int *out_minor);

/// Check whether a `/proc/self/status` CapEff hex string has CAP_SYS_ADMIN (bit 21).
bool parse_cap_eff_has_sys_admin(const std::string &cap_eff_hex);

/// Probe current host kernel, effective capabilities, and loaded libfuse3 symbols.
PassthroughProbeResult probe_fuse_passthrough();

/// Serialize a PassthroughProbeResult as a compact JSON object.
std::string format_passthrough_probe_json(const PassthroughProbeResult &res);

struct PassthroughStats {
    uint64_t active_backings = 0;
    uint64_t total_opens = 0;
    uint64_t total_closes = 0;
    uint64_t fallback_count = 0;
};

/**
 * Thread-safe registry managing Linux 6.9+ FUSE_DEV_IOC_BACKING_OPEN / CLOSE
 * lifetimes for immutable read-only backing file descriptors.
 */
class PassthroughBackingRegistry {
public:
    /// Injectable ioctl function for deterministic unit testing without CAP_SYS_ADMIN.
    using IoctlFn = std::function<int(int dev_fd, unsigned long req, void *arg)>;

    explicit PassthroughBackingRegistry(IoctlFn custom_ioctl = nullptr);
    ~PassthroughBackingRegistry() = default;

    PassthroughBackingRegistry(const PassthroughBackingRegistry &) = delete;
    PassthroughBackingRegistry &operator=(const PassthroughBackingRegistry &) = delete;

    /**
     * Register `lower_fd` as a passthrough backing file on `/dev/fuse` (`dev_fuse_fd`).
     * @return positive backing_id (> 0) on success, or 0 on error (increments fallback_count).
     */
    uint32_t open_backing(int dev_fuse_fd, int lower_fd);

    /**
     * Release a previously registered `backing_id` via FUSE_DEV_IOC_BACKING_CLOSE.
     * @return true if closed cleanly, false if unknown or ioctl failed.
     */
    bool close_backing(int dev_fuse_fd, uint32_t backing_id);

    /** Close all currently tracked backing IDs (e.g. on unmount/destroy). */
    size_t close_all(int dev_fuse_fd);

    PassthroughStats stats() const;

private:
    IoctlFn ioctl_fn_;
    mutable std::mutex mu_;
    std::unordered_map<uint32_t, int> active_;
    std::atomic<uint64_t> total_opens_{0};
    std::atomic<uint64_t> total_closes_{0};
    std::atomic<uint64_t> fallback_count_{0};
};

}  // namespace plyfs_fuse
