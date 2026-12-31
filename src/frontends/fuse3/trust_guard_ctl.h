/**
 * @file trust_guard_ctl.h
 *
 * Phase 2: CLI preset parser & UDS control-plane command handlers for
 * OverlayStore TrustBoundaryGuard (status, dynamic approval grant/revoke,
 * and denial/checkpoint audit log inspection).
 */

#pragma once

#include "control/control_protocol.h"
#include "overlay_store.h"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

namespace plyfs_fuse {

inline bool parse_trust_guard_preset(const std::string &preset,
                                     bool *enabled_out,
                                     plyfs::security::GuardPolicyConfig *cfg_out,
                                     std::string *err_out = nullptr) {
    if (enabled_out) *enabled_out = false;
    plyfs::security::GuardPolicyConfig cfg;
    if (preset.empty() || preset == "off" || preset == "none") {
        cfg.enabled = false;
        if (enabled_out) *enabled_out = false;
        if (cfg_out) *cfg_out = cfg;
        return true;
    }
    if (preset == "agent-strict" || preset == "strict" || preset == "on") {
        cfg.enabled = true;
        cfg.enforce_noexec_on_scratch = true;
        cfg.require_checkpoint_before_write_ask = true;
    } else if (preset == "agent-no-ckpt") {
        cfg.enabled = true;
        cfg.enforce_noexec_on_scratch = true;
        cfg.require_checkpoint_before_write_ask = false;
    } else if (preset == "agent-allow-exec") {
        cfg.enabled = true;
        cfg.enforce_noexec_on_scratch = false;
        cfg.require_checkpoint_before_write_ask = true;
    } else {
        if (err_out) {
            *err_out = "Invalid --trust-guard preset: " + preset +
                       " (expected off|agent-strict|agent-no-ckpt|agent-allow-exec)";
        }
        return false;
    }
    if (enabled_out) *enabled_out = true;
    if (cfg_out) *cfg_out = cfg;
    return true;
}

inline bool parse_u64_strict(const std::string &s, uint64_t *out) {
    if (s.empty() || !out) return false;
    char *end = nullptr;
    errno = 0;
    const unsigned long long val = std::strtoull(s.c_str(), &end, 10);
    if (errno != 0 || !end || end == s.c_str() || *end != '\0') return false;
    *out = static_cast<uint64_t>(val);
    return true;
}

/// Dispatch TRUST_GUARD_* UDS control-plane commands against `store`.
/// Returns true if `req.cmd` was handled (response populated in `*resp`),
/// or false if `req.cmd` is not a trust-guard command.
inline bool try_handle_trust_guard_control_cmd(
    OverlayStore *store,
    const control::ControlRequest &req,
    control::ControlResponse *resp) {
    if (!resp) return false;

    if (req.cmd == "TRUST_GUARD_STATUS") {
        if (!store) {
            resp->ok = false;
            resp->error_code = "EINVAL";
            resp->error_errno = EINVAL;
            resp->message = "missing_store";
            return true;
        }
        const auto st = store->trust_guard_status();
        resp->fields["enabled"] = st.enabled ? "1" : "0";
        resp->fields["enforce_noexec"] = st.enforce_noexec_on_scratch ? "1" : "0";
        resp->fields["require_checkpoint"] = st.require_checkpoint_before_write_ask ? "1" : "0";
        resp->fields["eval_count"] = std::to_string(st.eval_count);
        resp->fields["deny_count"] = std::to_string(st.deny_count);
        resp->fields["checkpoint_signals"] = std::to_string(st.checkpoint_signals);
        resp->fields["active_approvals"] = std::to_string(st.active_approvals);
        resp->fields["audit_entries"] = std::to_string(st.audit_entries);
        if (!st.last_checkpoint.empty()) {
            resp->fields["last_checkpoint"] = st.last_checkpoint;
        }
        return true;
    }

    if (req.cmd == "TRUST_GUARD_GRANT") {
        if (!store) {
            resp->ok = false;
            resp->error_code = "EINVAL";
            resp->error_errno = EINVAL;
            resp->message = "missing_store";
            return true;
        }
        std::string raw_path;
        if (auto it = req.fields.find("canonical_path"); it != req.fields.end()) {
            raw_path = it->second;
        } else if (auto it2 = req.fields.find("path"); it2 != req.fields.end()) {
            raw_path = it2->second;
        }
        std::string canon;
        if (raw_path.empty() ||
            !plyfs::security::TrustBoundaryGuard::canonicalize_workspace_path(raw_path, &canon) ||
            canon.empty()) {
            resp->ok = false;
            resp->error_code = "EINVAL";
            resp->error_errno = EINVAL;
            resp->message = "invalid_canonical_path";
            return true;
        }

        uint64_t parent_ino = 0;
        uint64_t target_ino = 0;
        if (auto it = req.fields.find("parent_ino"); it != req.fields.end() && !it->second.empty()) {
            if (!parse_u64_strict(it->second, &parent_ino)) {
                resp->ok = false;
                resp->error_code = "EINVAL";
                resp->error_errno = EINVAL;
                resp->message = "invalid_parent_ino";
                return true;
            }
        }
        if (auto it = req.fields.find("target_ino"); it != req.fields.end() && !it->second.empty()) {
            if (!parse_u64_strict(it->second, &target_ino)) {
                resp->ok = false;
                resp->error_code = "EINVAL";
                resp->error_errno = EINVAL;
                resp->message = "invalid_target_ino";
                return true;
            }
        }
        if (parent_ino == 0) {
            resp->ok = false;
            resp->error_code = "EINVAL";
            resp->error_errno = EINVAL;
            resp->message = "missing_parent_ino";
            return true;
        }

        static std::atomic<uint64_t> g_auto_nonce{100000};
        uint64_t nonce = 0;
        if (auto it = req.fields.find("nonce"); it != req.fields.end() && !it->second.empty()) {
            if (!parse_u64_strict(it->second, &nonce)) {
                resp->ok = false;
                resp->error_code = "EINVAL";
                resp->error_errno = EINVAL;
                resp->message = "invalid_nonce";
                return true;
            }
        }
        if (nonce == 0) {
            nonce = g_auto_nonce.fetch_add(1, std::memory_order_relaxed);
        }

        uint64_t expires_at_ms = 0;
        if (auto it = req.fields.find("expires_at_unix_ms");
            it != req.fields.end() && !it->second.empty()) {
            if (!parse_u64_strict(it->second, &expires_at_ms)) {
                resp->ok = false;
                resp->error_code = "EINVAL";
                resp->error_errno = EINVAL;
                resp->message = "invalid_expires_at_unix_ms";
                return true;
            }
        } else if (auto it2 = req.fields.find("ttl_ms");
                   it2 != req.fields.end() && !it2->second.empty()) {
            uint64_t ttl_ms = 0;
            if (!parse_u64_strict(it2->second, &ttl_ms)) {
                resp->ok = false;
                resp->error_code = "EINVAL";
                resp->error_errno = EINVAL;
                resp->message = "invalid_ttl_ms";
                return true;
            }
            if (ttl_ms > 0) {
                const uint64_t now_ms = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count());
                expires_at_ms = now_ms + ttl_ms;
            }
        }

        bool allow_exec_bit = false;
        if (auto it = req.fields.find("allow_exec_bit"); it != req.fields.end()) {
            allow_exec_bit = (it->second == "1" || it->second == "true");
        }

        plyfs::security::ApprovalToken tok;
        tok.parent_ino = parent_ino;
        tok.target_ino = target_ino;
        tok.canonical_path = canon;
        tok.nonce = nonce;
        tok.expires_at_unix_ms = expires_at_ms;
        tok.allow_exec_bit = allow_exec_bit;
        store->grant_trust_approval(tok);

        resp->fields["canonical_path"] = canon;
        resp->fields["parent_ino"] = std::to_string(parent_ino);
        resp->fields["target_ino"] = std::to_string(target_ino);
        resp->fields["nonce"] = std::to_string(nonce);
        resp->fields["expires_at_unix_ms"] = std::to_string(expires_at_ms);
        return true;
    }

    if (req.cmd == "TRUST_GUARD_REVOKE") {
        if (!store) {
            resp->ok = false;
            resp->error_code = "EINVAL";
            resp->error_errno = EINVAL;
            resp->message = "missing_store";
            return true;
        }
        uint64_t nonce = 0;
        auto it = req.fields.find("nonce");
        if (it == req.fields.end() || !parse_u64_strict(it->second, &nonce) || nonce == 0) {
            resp->ok = false;
            resp->error_code = "EINVAL";
            resp->error_errno = EINVAL;
            resp->message = "invalid_nonce";
            return true;
        }
        const bool removed = store->revoke_trust_approval(nonce);
        resp->fields["nonce"] = std::to_string(nonce);
        resp->fields["revoked"] = removed ? "1" : "0";
        return true;
    }

    if (req.cmd == "TRUST_GUARD_REVOKE_ALL") {
        if (!store) {
            resp->ok = false;
            resp->error_code = "EINVAL";
            resp->error_errno = EINVAL;
            resp->message = "missing_store";
            return true;
        }
        store->clear_trust_approvals();
        resp->fields["cleared"] = "1";
        return true;
    }

    if (req.cmd == "TRUST_GUARD_AUDIT_LIST") {
        if (!store) {
            resp->ok = false;
            resp->error_code = "EINVAL";
            resp->error_errno = EINVAL;
            resp->message = "missing_store";
            return true;
        }
        std::size_t limit = 64;
        if (auto it = req.fields.find("limit"); it != req.fields.end() && !it->second.empty()) {
            uint64_t v = 0;
            if (parse_u64_strict(it->second, &v) && v > 0 && v <= 256) {
                limit = static_cast<std::size_t>(v);
            }
        }
        const auto events = store->list_trust_guard_audit(limit);
        resp->fields["count"] = std::to_string(events.size());
        resp->fields["deny_count"] = std::to_string(store->trust_guard_deny_count());
        resp->fields["checkpoint_signals"] = std::to_string(store->trust_guard_checkpoint_signals());
        for (std::size_t i = 0; i < events.size(); ++i) {
            const auto &e = events[i];
            resp->fields["e." + std::to_string(i)] =
                std::to_string(e.seq) + "|" +
                std::to_string(e.unix_ms) + "|" +
                e.op + "|" +
                e.decision + "|" +
                e.tier + "|" +
                std::to_string(e.posix_errno) + "|" +
                e.canonical_path + "|" +
                e.matched_rule + "|" +
                e.reason;
        }
        return true;
    }

    if (req.cmd == "TRUST_GUARD_AUDIT_CLEAR") {
        if (!store) {
            resp->ok = false;
            resp->error_code = "EINVAL";
            resp->error_errno = EINVAL;
            resp->message = "missing_store";
            return true;
        }
        store->clear_trust_guard_audit();
        resp->fields["cleared"] = "1";
        return true;
    }

    return false;
}

} // namespace plyfs_fuse
