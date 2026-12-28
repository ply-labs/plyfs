#pragma once

#include "broker_protocol.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace plyfs::broker {

struct LeaseRecord {
    std::string lease_id;
    std::string cap;
    std::string resource_key;
    std::string owner_sid;
    uint32_t lease_pid = 0;
};

using CapabilityHandler =
    std::function<BrokerResponse(const CallerIdentity&, const BrokerRequest&)>;
using LeaseCleanupFn = std::function<void()>;

// Injectable OS backend for built-in core.smb.* capabilities (enables hermetic testing).
class SmbMountOps {
public:
    virtual ~SmbMountOps() = default;
    virtual bool mount_smb(const std::string& loopback_ip, uint16_t port,
                           const std::string& share_name, const std::string& drive,
                           std::string& out_err) = 0;
    virtual bool unmount_smb(const std::string& drive, std::string& out_err) = 0;

    // Optional fine-grained Win10 portproxy + directory symlink delegation ops
    // (allows user-session `net use` visibility while SYSTEM handles privileged steps).
    virtual bool add_portproxy(const std::string& /*listen_ip*/, uint16_t /*listen_port*/,
                               const std::string& /*connect_ip*/, uint16_t /*connect_port*/,
                               std::string& out_err) {
        out_err = "portproxy backend not configured";
        return false;
    }
    virtual bool delete_portproxy(const std::string& /*listen_ip*/, uint16_t /*listen_port*/,
                                  std::string& out_err) {
        out_err = "portproxy backend not configured";
        return false;
    }
    virtual bool create_dir_symlink(const std::string& /*link_path*/,
                                    const std::string& /*target_unc*/,
                                    std::string& out_err) {
        out_err = "symlink backend not configured";
        return false;
    }
    virtual bool remove_dir_symlink(const std::string& /*link_path*/, std::string& out_err) {
        out_err = "symlink backend not configured";
        return false;
    }
};

// Zero-dependency privileged broker router:
// - Enforces fail-closed capability allowlist & server-extracted caller SID isolation.
// - Tracks active leases by owner_sid and lease_pid for automatic crash cleanup.
// - Supports built-in core.sys.* / core.smb.* plus pluggable extension capabilities.
class BrokerRouter {
public:
    explicit BrokerRouter(std::shared_ptr<SmbMountOps> smb_ops = nullptr);

    bool register_capability(const std::string& cap, CapabilityHandler handler);
    BrokerResponse dispatch(const CallerIdentity& caller, const BrokerRequest& req);

    // Lease management API (used by built-in and extension capability handlers).
    std::string acquire_lease(const std::string& cap, const std::string& resource_key,
                              const std::string& owner_sid, uint32_t lease_pid,
                              LeaseCleanupFn cleanup);
    bool release_lease(const std::string& lease_id, const CallerIdentity& caller,
                       std::string& out_code, std::string& out_err);
    size_t reap_dead_pid(uint32_t dead_pid);
    std::vector<LeaseRecord> list_leases(const CallerIdentity& caller) const;

    bool shutdown_requested() const { return shutdown_requested_.load(std::memory_order_acquire); }

private:
    struct InternalLease {
        LeaseRecord record;
        LeaseCleanupFn cleanup;
    };

    BrokerResponse handle_sys_ping(const CallerIdentity& caller, const BrokerRequest& req);
    BrokerResponse handle_sys_status(const CallerIdentity& caller, const BrokerRequest& req);
    BrokerResponse handle_sys_list_leases(const CallerIdentity& caller, const BrokerRequest& req);
    BrokerResponse handle_sys_release_lease(const CallerIdentity& caller, const BrokerRequest& req);
    BrokerResponse handle_sys_shutdown(const CallerIdentity& caller, const BrokerRequest& req);
    BrokerResponse handle_smb_mount(const CallerIdentity& caller, const BrokerRequest& req);
    BrokerResponse handle_smb_unmount(const CallerIdentity& caller, const BrokerRequest& req);
    BrokerResponse handle_smb_portproxy_add(const CallerIdentity& caller, const BrokerRequest& req);
    BrokerResponse handle_smb_portproxy_del(const CallerIdentity& caller, const BrokerRequest& req);
    BrokerResponse handle_smb_symlink_create(const CallerIdentity& caller, const BrokerRequest& req);
    BrokerResponse handle_smb_symlink_remove(const CallerIdentity& caller, const BrokerRequest& req);

    mutable std::mutex mu_;
    std::shared_ptr<SmbMountOps> smb_ops_;
    std::map<std::string, CapabilityHandler> handlers_;
    std::map<std::string, InternalLease> leases_;
    uint64_t next_lease_seq_ = 1;
    std::atomic<uint64_t> total_requests_{0};
    std::atomic<uint64_t> denied_requests_{0};
    std::atomic<bool> shutdown_requested_{false};
};

}  // namespace plyfs::broker
