/**
 * @file smb3_mount_helper.h
 * @brief Cross-platform SMB3 drive-letter and directory mount planner,
 *        executor, and privileged mount-delegation service (`PLYMNT01`).
 *
 * Supports:
 *   - Windows 11 24H2+ (build >= 26100): native `net use ... /TCPPORT:<port>`
 *     for drive-letter mounts and directory symlink mounts (zero Admin when
 *     Developer Mode is enabled; otherwise delegated to the plyfs mount service).
 *   - Windows 10 (build < 26100): automatic delegation to the privileged plyfs
 *     mount service (Named Pipe `\\.\pipe\plyfs-mount-svc`) for portproxy +
 *     `net use` + directory symlink (`mklink /D`) with atomic cleanup on unmount.
 *   - macOS: native unprivileged `mount_smbfs //guest@<host>:<port>/<share> <dir>`.
 *   - Linux: `mount -t cifs` (direct when root, or delegated over Unix socket).
 */

#pragma once

#include "../frontend_auto_router.h"

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace plyfs_smb3 {

enum class MountTargetKind : uint8_t {
    kInvalid = 0,
    kDriveLetter = 1,
    kDirectory = 2,
};

enum class MountStrategy : uint8_t {
    kDirectDrive = 0,
    kDirectDirectory = 1,
    kDelegatedService = 2,
    kNeedsPrivilegedService = 3,
    kUnsupported = 4,
};

enum class MountTransportTier : uint8_t {
    kWin11TcpPort = 0,             ///< Tier 1: Win11 24H2+ native /TCPPORT: over 127.0.0.1
    kWin10WintunMultichannel = 1,  ///< Tier 2: Win10 2-NIC Wintun FastLocalTcp (zero port-445 conflict)
    kWin10PortProxyFallback = 2,   ///< Tier 3: Win10 legacy portproxy / direct 445 fallback
    kPosixNative = 3,              ///< macOS mount_smbfs or Linux cifs.ko
};

struct MountHostEnv {
    plyfs_frontend::HostOs os = plyfs_frontend::HostOs::kUnknown;
    uint32_t win_build = 0;
    bool is_admin = false;
    bool developer_mode = false;
    bool has_tcpport = false;
    bool delegation_service_available = false;
    bool broker_service_available = false;
    bool port_445_busy = false;
    bool wintun_available = false;
};

struct MountRequest {
    std::string bind_address = "127.0.0.1";
    uint16_t port = 445;
    std::string share_name = "plyfs";
    std::string mount_target;          // e.g. "Z:", "C:\\work\\plyfs", "/mnt/plyfs"
    std::string delegation_endpoint;   // e.g. "\\\\.\\pipe\\plyfs-mount-svc" or "/tmp/plyfs-mount.sock"
    std::string proxy_bind_address = "127.0.0.2";  // Win10 portproxy loopback IP for port 445
    uint32_t wintun_nic_count = 2;                 // Win10 Wintun Multichannel NIC count (1..4)
    std::string wintun_primary_ip = "10.255.250.2";
    bool dry_run = false;
};

struct MountValidationResult {
    bool ok = true;
    std::string error;
};

struct MountPlan {
    bool ok = false;
    MountTargetKind target_kind = MountTargetKind::kInvalid;
    MountStrategy strategy = MountStrategy::kUnsupported;
    MountTransportTier transport_tier = MountTransportTier::kWin10PortProxyFallback;
    bool uses_tcpport = false;
    bool uses_portproxy = false;
    bool uses_wintun = false;
    bool uses_delegation = false;
    uint32_t multichannel_nics = 1;
    std::string unc_path;
    std::vector<std::string> mount_commands;
    std::vector<std::string> unmount_commands;
    std::string reason;
};

struct MountExecutionResult {
    bool ok = false;
    bool delegated = false;
    int exit_code = 0;
    std::string unc_path;
    std::string message;
};

const char *mount_target_kind_name(MountTargetKind kind) noexcept;
const char *mount_strategy_name(MountStrategy strategy) noexcept;
const char *mount_transport_tier_name(MountTransportTier tier) noexcept;
std::string default_delegation_endpoint(plyfs_frontend::HostOs os);

MountTargetKind classify_mount_target(const std::string &target,
                                      plyfs_frontend::HostOs os) noexcept;
MountValidationResult validate_mount_request(const MountRequest &req,
                                             plyfs_frontend::HostOs os);

MountHostEnv probe_mount_host_env(const std::string &delegation_endpoint = "");
MountPlan plan_smb_mount(const MountHostEnv &env, const MountRequest &req);
std::string format_mount_plan(const MountHostEnv &env,
                              const MountPlan &plan,
                              bool json);

// Wire framing for privileged mount delegation (`PLYMNT01`).
std::string encode_delegation_request(const std::string &action,
                                      const MountRequest &req);
bool decode_delegation_request(const std::string &wire,
                               std::string *action_out,
                               MountRequest *req_out,
                               std::string *error_out);

// Client-side execution (runs directly or delegates to plyfs mount service).
MountExecutionResult call_mount_delegation_service(const std::string &endpoint,
                                                   const std::string &action,
                                                   const MountRequest &req);
MountExecutionResult execute_smb_mount(const MountRequest &req,
                                       const MountHostEnv &env);
MountExecutionResult execute_smb_unmount(const MountRequest &req,
                                         const MountHostEnv &env);

// Server-side privileged mount delegation listener (Named Pipe on Windows,
// Unix domain socket on POSIX).
class MountDelegationServer {
public:
    MountDelegationServer(std::string endpoint, bool dry_run = false);
    ~MountDelegationServer();

    MountDelegationServer(const MountDelegationServer &) = delete;
    MountDelegationServer &operator=(const MountDelegationServer &) = delete;

    bool start();
    void stop();
    bool is_running() const noexcept { return running_.load(std::memory_order_acquire); }
    const std::string &endpoint() const noexcept { return endpoint_; }
    const std::string &last_error() const noexcept { return last_error_; }

    // Synchronous request handler (also used directly by unit tests).
    std::string handle_wire_request(const std::string &wire_line) const;

private:
    void serve_loop();

    std::string endpoint_;
    bool dry_run_ = false;
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_requested_{false};
    std::string last_error_;
    std::thread worker_;
#ifndef _WIN32
    int listen_fd_ = -1;
#endif
};

}  // namespace plyfs_smb3
