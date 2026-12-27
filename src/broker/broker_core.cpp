#include "broker_core.h"

#include <cstdlib>

namespace plyfs::broker {

namespace {

BrokerResponse make_err(const std::string& code, const std::string& message) {
    BrokerResponse r;
    r.ok = false;
    r.code = code;
    r.message = message;
    return r;
}

}  // namespace

BrokerRouter::BrokerRouter(std::shared_ptr<SmbMountOps> smb_ops)
    : smb_ops_(std::move(smb_ops)) {
    register_capability("core.sys.ping", [this](const CallerIdentity& c, const BrokerRequest& r) {
        return handle_sys_ping(c, r);
    });
    register_capability("core.sys.status", [this](const CallerIdentity& c, const BrokerRequest& r) {
        return handle_sys_status(c, r);
    });
    register_capability("core.sys.list_leases", [this](const CallerIdentity& c, const BrokerRequest& r) {
        return handle_sys_list_leases(c, r);
    });
    register_capability("core.sys.release_lease", [this](const CallerIdentity& c, const BrokerRequest& r) {
        return handle_sys_release_lease(c, r);
    });
    register_capability("core.sys.shutdown", [this](const CallerIdentity& c, const BrokerRequest& r) {
        return handle_sys_shutdown(c, r);
    });
    register_capability("core.smb.mount", [this](const CallerIdentity& c, const BrokerRequest& r) {
        return handle_smb_mount(c, r);
    });
    register_capability("core.smb.unmount", [this](const CallerIdentity& c, const BrokerRequest& r) {
        return handle_smb_unmount(c, r);
    });
}

bool BrokerRouter::register_capability(const std::string& cap, CapabilityHandler handler) {
    if (!is_valid_capability_name(cap) || !handler) return false;
    std::lock_guard<std::mutex> lk(mu_);
    handlers_[cap] = std::move(handler);
    return true;
}

BrokerResponse BrokerRouter::dispatch(const CallerIdentity& caller, const BrokerRequest& req) {
    total_requests_.fetch_add(1, std::memory_order_relaxed);
    if (caller.sid.empty()) {
        denied_requests_.fetch_add(1, std::memory_order_relaxed);
        return make_err("ERR_UNAUTHENTICATED", "missing caller SID");
    }
    if (!is_valid_capability_name(req.cap)) {
        denied_requests_.fetch_add(1, std::memory_order_relaxed);
        return make_err("ERR_INVALID_CAP", "invalid capability name");
    }

    CapabilityHandler handler;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = handlers_.find(req.cap);
        if (it == handlers_.end()) {
            denied_requests_.fetch_add(1, std::memory_order_relaxed);
            return make_err("ERR_UNKNOWN_CAP", "capability not registered");
        }
        handler = it->second;
    }
    return handler(caller, req);
}

std::string BrokerRouter::acquire_lease(const std::string& cap, const std::string& resource_key,
                                        const std::string& owner_sid, uint32_t lease_pid,
                                        LeaseCleanupFn cleanup) {
    std::lock_guard<std::mutex> lk(mu_);
    const std::string id = "lease-" + std::to_string(next_lease_seq_++);
    InternalLease entry;
    entry.record.lease_id = id;
    entry.record.cap = cap;
    entry.record.resource_key = resource_key;
    entry.record.owner_sid = owner_sid;
    entry.record.lease_pid = lease_pid;
    entry.cleanup = std::move(cleanup);
    leases_.emplace(id, std::move(entry));
    return id;
}

bool BrokerRouter::release_lease(const std::string& lease_id, const CallerIdentity& caller,
                                 std::string& out_code, std::string& out_err) {
    LeaseCleanupFn cleanup;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = leases_.find(lease_id);
        if (it == leases_.end()) {
            out_code = "ERR_NOT_FOUND";
            out_err = "lease not found";
            return false;
        }
        if (!caller.is_admin && it->second.record.owner_sid != caller.sid) {
            denied_requests_.fetch_add(1, std::memory_order_relaxed);
            out_code = "ERR_ACCESS_DENIED";
            out_err = "lease owned by another SID";
            return false;
        }
        cleanup = std::move(it->second.cleanup);
        leases_.erase(it);
    }
    if (cleanup) cleanup();
    return true;
}

size_t BrokerRouter::reap_dead_pid(uint32_t dead_pid) {
    if (dead_pid == 0) return 0;
    std::vector<LeaseCleanupFn> cleanups;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto it = leases_.begin(); it != leases_.end();) {
            if (it->second.record.lease_pid == dead_pid) {
                if (it->second.cleanup) {
                    cleanups.push_back(std::move(it->second.cleanup));
                }
                it = leases_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& fn : cleanups) {
        fn();
    }
    return cleanups.size();
}

std::vector<LeaseRecord> BrokerRouter::list_leases(const CallerIdentity& caller) const {
    std::vector<LeaseRecord> out;
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& [id, entry] : leases_) {
        (void)id;
        if (caller.is_admin || entry.record.owner_sid == caller.sid) {
            out.push_back(entry.record);
        }
    }
    return out;
}

BrokerResponse BrokerRouter::handle_sys_ping(const CallerIdentity& caller, const BrokerRequest&) {
    BrokerResponse r;
    r.ok = true;
    r.fields["pong"] = "1";
    r.fields["caller_sid"] = caller.sid;
    r.fields["caller_pid"] = std::to_string(caller.pid);
    r.fields["caller_admin"] = caller.is_admin ? "1" : "0";
    return r;
}

BrokerResponse BrokerRouter::handle_sys_status(const CallerIdentity& caller, const BrokerRequest&) {
    BrokerResponse r;
    r.ok = true;
    r.fields["protocol"] = kWireMagic;
    r.fields["total_requests"] = std::to_string(total_requests_.load(std::memory_order_relaxed));
    r.fields["denied_requests"] = std::to_string(denied_requests_.load(std::memory_order_relaxed));
    r.fields["visible_leases"] = std::to_string(list_leases(caller).size());
    {
        std::lock_guard<std::mutex> lk(mu_);
        r.fields["registered_caps"] = std::to_string(handlers_.size());
    }
    return r;
}

BrokerResponse BrokerRouter::handle_sys_list_leases(const CallerIdentity& caller, const BrokerRequest&) {
    auto list = list_leases(caller);
    BrokerResponse r;
    r.ok = true;
    r.fields["count"] = std::to_string(list.size());
    for (size_t i = 0; i < list.size(); ++i) {
        const std::string p = "lease_" + std::to_string(i) + "_";
        r.fields[p + "id"] = list[i].lease_id;
        r.fields[p + "cap"] = list[i].cap;
        r.fields[p + "resource"] = list[i].resource_key;
        r.fields[p + "owner_sid"] = list[i].owner_sid;
        r.fields[p + "pid"] = std::to_string(list[i].lease_pid);
    }
    return r;
}

BrokerResponse BrokerRouter::handle_sys_release_lease(const CallerIdentity& caller, const BrokerRequest& req) {
    auto it = req.fields.find("lease_id");
    if (it == req.fields.end() || it->second.empty()) {
        return make_err("ERR_INVALID_ARG", "missing lease_id");
    }
    std::string code, err;
    if (!release_lease(it->second, caller, code, err)) {
        return make_err(code, err);
    }
    BrokerResponse r;
    r.ok = true;
    r.fields["released"] = it->second;
    return r;
}

BrokerResponse BrokerRouter::handle_sys_shutdown(const CallerIdentity& caller, const BrokerRequest&) {
    if (!caller.is_admin) {
        denied_requests_.fetch_add(1, std::memory_order_relaxed);
        return make_err("ERR_ACCESS_DENIED", "shutdown requires Administrator privileges");
    }
    shutdown_requested_.store(true, std::memory_order_release);
    BrokerResponse r;
    r.ok = true;
    r.fields["shutting_down"] = "1";
    return r;
}

BrokerResponse BrokerRouter::handle_smb_mount(const CallerIdentity& caller, const BrokerRequest& req) {
    if (!smb_ops_) {
        return make_err("ERR_UNAVAILABLE", "smb mount backend not configured");
    }
    auto ip_it = req.fields.find("bind_ip");
    auto port_it = req.fields.find("port");
    auto share_it = req.fields.find("share");
    auto drive_it = req.fields.find("drive");
    if (ip_it == req.fields.end() || port_it == req.fields.end() ||
        share_it == req.fields.end() || drive_it == req.fields.end()) {
        return make_err("ERR_INVALID_ARG", "required: bind_ip, port, share, drive");
    }
    if (!is_loopback_ipv4(ip_it->second)) {
        denied_requests_.fetch_add(1, std::memory_order_relaxed);
        return make_err("ERR_POLICY_DENIED", "bind_ip must be 127.0.0.0/8 loopback");
    }
    unsigned long port_val = std::strtoul(port_it->second.c_str(), nullptr, 10);
    if (port_val == 0 || port_val > 65535) {
        return make_err("ERR_INVALID_ARG", "invalid port");
    }
    if (!is_safe_share_name(share_it->second)) {
        denied_requests_.fetch_add(1, std::memory_order_relaxed);
        return make_err("ERR_POLICY_DENIED", "invalid share name");
    }
    if (!is_safe_mount_drive(drive_it->second)) {
        denied_requests_.fetch_add(1, std::memory_order_relaxed);
        return make_err("ERR_POLICY_DENIED", "drive must be D:..Z:");
    }

    std::string err;
    const std::string drive = drive_it->second;
    if (!smb_ops_->mount_smb(ip_it->second, static_cast<uint16_t>(port_val),
                             share_it->second, drive, err)) {
        return make_err("ERR_MOUNT_FAILED", err.empty() ? "mount failed" : err);
    }

    auto ops = smb_ops_;
    const uint32_t lease_pid = (req.lease_pid != 0) ? req.lease_pid : caller.pid;
    const std::string lease_id = acquire_lease(
        "core.smb.mount", drive, caller.sid, lease_pid,
        [ops, drive]() {
            std::string ignore_err;
            ops->unmount_smb(drive, ignore_err);
        });

    BrokerResponse r;
    r.ok = true;
    r.fields["lease_id"] = lease_id;
    r.fields["drive"] = drive;
    return r;
}

BrokerResponse BrokerRouter::handle_smb_unmount(const CallerIdentity& caller, const BrokerRequest& req) {
    auto drive_it = req.fields.find("drive");
    if (drive_it == req.fields.end() || !is_safe_mount_drive(drive_it->second)) {
        return make_err("ERR_INVALID_ARG", "valid drive required");
    }
    std::string target_lease;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& [id, entry] : leases_) {
            if (entry.record.cap == "core.smb.mount" &&
                entry.record.resource_key == drive_it->second) {
                target_lease = id;
                break;
            }
        }
    }
    if (target_lease.empty()) {
        return make_err("ERR_NOT_FOUND", "no active smb mount lease for drive");
    }
    std::string code, err;
    if (!release_lease(target_lease, caller, code, err)) {
        return make_err(code, err);
    }
    BrokerResponse r;
    r.ok = true;
    r.fields["unmounted"] = drive_it->second;
    return r;
}

}  // namespace plyfs::broker
