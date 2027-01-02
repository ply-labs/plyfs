/**
 * @file smb_frontend.cpp
 *
 * Pure-MIT SMB3 Loopback VfsFrontend plugin (`smb-frontend.dll`).
 * Adapts any plyfs Backend (NTFS, ZIP/TAR, HTTP sparse, SquashFS, DwarFS, ...)
 * to `plyfs_smb3::ISmb3ReadonlySource`, serves it over loopback SMB3 with
 * Large MTU / Compounding / Lease V2 / CoW overlay, and mounts drive letters
 * (`M:`) or directories (`mklink /D`) via `smb3_mount_helper`.
 */

#include "smb3_loopback_server.h"
#include "smb3_mount_helper.h"
#include "smb3_wintun_transport.h"

#include "../../contracts/fastfs_runtime_contract.h"
#include "../../vfsbridge/backend.h"
#include "../../runtime/mount_plan/format_probe.h"
#include "../../vfsbridge/vfsbridge.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <condition_variable>
#include <cwctype>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

std::string to_utf8(const std::wstring &ws) {
    if (ws.empty()) return {};
    const int n = WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                        out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring from_utf8(const std::string &s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(
        CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::wstring rel_utf8_to_win_path(const std::string &rel) {
    if (rel.empty()) return {};
    std::wstring w = from_utf8(rel);
    for (wchar_t &c : w) {
        if (c == L'/') c = L'\\';
    }
    while (!w.empty() && w.front() == L'\\') w.erase(w.begin());
    while (!w.empty() && w.back() == L'\\') w.pop_back();
    return w;
}

std::wstring to_lower_wide(const std::wstring &ws) {
    std::wstring out = ws;
    for (wchar_t &c : out) c = static_cast<wchar_t>(std::towlower(c));
    return out;
}

uint64_t filetime_to_unix_sec(uint64_t ft) noexcept {
    constexpr uint64_t kEpochDiff = 116444736000000000ULL;
    if (ft <= kEpochDiff) return 0;
    return (ft - kEpochDiff) / 10000000ULL;
}

std::string normalize_mount_target_utf8(const std::wstring &mp) {
    std::string s = to_utf8(mp);
    while (s.size() > 2 && (s.back() == '\\' || s.back() == '/')) {
        s.pop_back();
    }
    if (s.size() == 3 && std::isalpha(static_cast<unsigned char>(s[0])) &&
        s[1] == ':' && (s[2] == '\\' || s[2] == '/')) {
        s.resize(2);
    }
    return s;
}

class VfsSmb3ReadonlySource final : public plyfs_smb3::ISmb3ReadonlySource {
public:
    explicit VfsSmb3ReadonlySource(std::vector<std::shared_ptr<Backend>> lowers,
                                   size_t max_open_handles = 32)
        : lowers_(std::move(lowers)), max_open_handles_(max_open_handles) {}

    ~VfsSmb3ReadonlySource() override {
        std::lock_guard<std::mutex> lk(pool_mu_);
        for (auto &kv : pool_) {
            if (kv.second.first && kv.second.first->fh != nullptr && kv.second.first->bk) {
                kv.second.first->bk->close(kv.second.first->fh);
                kv.second.first->fh = nullptr;
            }
        }
        pool_.clear();
        lru_.clear();
    }

    bool stat_entry(const std::string &rel_path,
                    plyfs_smb3::Smb3EntryMeta *out) const override {
        if (!out) return false;
        if (rel_path.empty()) {
            out->name.clear();
            out->is_dir = true;
            out->size = 0;
            out->mtime_unix_sec = 0;
            return true;
        }
        const std::wstring wrel = rel_utf8_to_win_path(rel_path);
        for (auto it = lowers_.rbegin(); it != lowers_.rend(); ++it) {
            FileStat st{};
            if ((*it)->stat(wrel, &st) == 0) {
                const size_t slash = rel_path.find_last_of('/');
                out->name = (slash == std::string::npos) ? rel_path : rel_path.substr(slash + 1);
                out->is_dir = st.is_directory ||
                              ((st.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
                out->size = out->is_dir ? 0 : st.file_size;
                out->mtime_unix_sec = filetime_to_unix_sec(st.last_write_time);
                return true;
            }
        }
        return false;
    }

    bool list_dir(const std::string &rel_path,
                  std::vector<plyfs_smb3::Smb3EntryMeta> *out) const override {
        if (!out) return false;
        out->clear();
        const std::wstring wrel = rel_utf8_to_win_path(rel_path);
        bool any_ok = false;
        std::unordered_set<std::wstring> seen;
        for (auto it = lowers_.rbegin(); it != lowers_.rend(); ++it) {
            std::vector<DirEntry> entries;
            if ((*it)->readdir(wrel, &entries) != 0) {
                continue;
            }
            any_ok = true;
            for (const auto &de : entries) {
                if (de.name.empty() || de.name == L"." || de.name == L"..") continue;
                const std::wstring key = to_lower_wide(de.name);
                if (!seen.insert(key).second) continue;
                plyfs_smb3::Smb3EntryMeta m{};
                m.name = to_utf8(de.name);
                m.is_dir = (de.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                m.size = m.is_dir ? 0 : de.file_size;
                m.mtime_unix_sec = filetime_to_unix_sec(de.last_write_time);
                out->push_back(std::move(m));
            }
        }
        return any_ok;
    }

    int64_t read_at(const std::string &rel_path,
                    uint64_t offset,
                    uint8_t *buf,
                    size_t len) const override {
        if (!buf || len == 0) return 0;
        auto h = acquire_handle(rel_path);
        if (!h || !h->bk || h->fh == nullptr) return -1;
        std::lock_guard<std::mutex> io_lk(h->io_mu);
        size_t got = 0;
        const int rc = h->bk->read(h->fh, buf, len, offset, &got);
        if (rc != 0) return -1;
        return static_cast<int64_t>(got);
    }

    uint64_t total_virtual_bytes() const override {
        return 0;
    }

private:
    struct CachedHandle final {
        std::shared_ptr<Backend> bk;
        FileHandle fh = nullptr;
        std::mutex io_mu;

        ~CachedHandle() {
            if (bk && fh != nullptr) {
                bk->close(fh);
                fh = nullptr;
            }
        }
    };

    std::shared_ptr<CachedHandle> acquire_handle(const std::string &rel_path) const {
        {
            std::lock_guard<std::mutex> lk(pool_mu_);
            auto it = pool_.find(rel_path);
            if (it != pool_.end()) {
                lru_.splice(lru_.begin(), lru_, it->second.second);
                return it->second.first;
            }
        }

        const std::wstring wrel = rel_utf8_to_win_path(rel_path);
        std::shared_ptr<Backend> owner_bk;
        FileHandle fh = nullptr;
        for (auto it = lowers_.rbegin(); it != lowers_.rend(); ++it) {
            if ((*it)->open(wrel, &fh, false) == 0 && fh != nullptr) {
                owner_bk = *it;
                break;
            }
        }
        if (!owner_bk || fh == nullptr) return nullptr;

        auto entry = std::make_shared<CachedHandle>();
        entry->bk = std::move(owner_bk);
        entry->fh = fh;

        std::lock_guard<std::mutex> lk(pool_mu_);
        auto existing = pool_.find(rel_path);
        if (existing != pool_.end()) {
            lru_.splice(lru_.begin(), lru_, existing->second.second);
            return existing->second.first;
        }
        lru_.push_front(rel_path);
        pool_.emplace(rel_path, std::make_pair(entry, lru_.begin()));
        while (pool_.size() > max_open_handles_ && !lru_.empty()) {
            const std::string victim = lru_.back();
            lru_.pop_back();
            pool_.erase(victim);
        }
        return entry;
    }

    std::vector<std::shared_ptr<Backend>> lowers_;
    size_t max_open_handles_ = 32;
    mutable std::mutex pool_mu_;
    mutable std::list<std::string> lru_;
    mutable std::unordered_map<
        std::string,
        std::pair<std::shared_ptr<CachedHandle>, std::list<std::string>::iterator>> pool_;
};

class SmbFrontend final : public VfsFrontend {
public:
    explicit SmbFrontend(FrontendConfig config) : config_(std::move(config)) {}

    ~SmbFrontend() override {
        unmount();
    }

    int mount() override {
        error_.clear();
        if (config_.mount_point.empty()) {
            error_ = "empty SMB3 mount point";
            return 1;
        }

        std::vector<std::wstring> lower_paths = config_.lower_paths;
        if (lower_paths.empty() && !config_.lower_path.empty()) {
            lower_paths.push_back(config_.lower_path);
        }
        if (lower_paths.empty()) {
            error_ = "SMB3 frontend requires at least one lower source path";
            return 1;
        }

        std::vector<std::shared_ptr<Backend>> lowers;
        lowers.reserve(lower_paths.size());
        for (const auto &lp : lower_paths) {
            BackendPlan plan;
            if (!config_.lower_backend_name.empty()) {
                plan.backend_name = config_.lower_backend_name;
                plan.effective_source_path = lp;
            } else {
                std::string probe_err;
                if (!vfsbridge_resolve_backend(lp, &plan, &probe_err)) {
                    error_ = probe_err + ": " + to_utf8(lp);
                    return 1;
                }
            }
            const std::string bk_name = !plan.backend_name.empty()
                ? plan.backend_name
                : std::string(vfsbridge_backend_type_name(plan.backend));
            const std::wstring effective_lp =
                !plan.effective_source_path.empty() ? plan.effective_source_path : lp;
            if (!vfsbridge_backend_registered_by_name(bk_name)) {
                error_ = "backend plugin not loaded: " + bk_name;
                return 1;
            }
            std::unique_ptr<Backend> bk = vfsbridge_create_backend_by_name(bk_name, effective_lp);
            if (!bk) {
                error_ = "failed to open lower backend '" + bk_name + "': " + to_utf8(lp);
                return 1;
            }
            lowers.push_back(std::shared_ptr<Backend>(std::move(bk)));
        }

        auto source = std::make_shared<VfsSmb3ReadonlySource>(std::move(lowers));
        host_env_ = plyfs_smb3::probe_mount_host_env();
        const bool use_wintun = !host_env_.has_tcpport && host_env_.wintun_available;

        plyfs_smb3::Smb3ServerOptions opts{};
        opts.share_name = "plyfs";
        const bool want_ro = ((config_.mount_flags & FASTFS_MOUNT_FLAG_READ_ONLY) != 0) &&
                             config_.upper_path.empty() &&
                             !config_.single_layer_writable;
        opts.read_only = want_ro;
        opts.remote_cold = false;
        for (const auto &lp : lower_paths) {
            auto has_prefix_ci = [](const std::wstring &str, const wchar_t *pfx) {
                const size_t n = std::wcslen(pfx);
                return str.size() >= n && _wcsnicmp(str.c_str(), pfx, n) == 0;
            };
            const bool is_torrent_ext =
                lp.size() > 8 && _wcsicmp(lp.c_str() + (lp.size() - 8), L".torrent") == 0;
            if (is_torrent_ext ||
                has_prefix_ci(lp, L"rclone://") || has_prefix_ci(lp, L"torrent://") ||
                has_prefix_ci(lp, L"magnet:") || has_prefix_ci(lp, L"http://") ||
                has_prefix_ci(lp, L"https://") || has_prefix_ci(lp, L"s3://") ||
                has_prefix_ci(lp, L"dav://") || has_prefix_ci(lp, L"davs://") ||
                has_prefix_ci(lp, L"webdav://") || has_prefix_ci(lp, L"webdavs://") ||
                has_prefix_ci(lp, L"ftp://")) {
                opts.remote_cold = true;
                break;
            }
        }
        opts.enable_zero_copy_wire = false;
        opts.enable_shm_portal = false;
        opts.max_dialect = 0x0300u; // SMB 3.0.0: Multichannel + Large MTU + Lease V2 for Windows mrxsmb20

        plyfs_smb3::WintunTransportOptions wt_opts{};
        if (use_wintun) {
            wt_opts.nic_count = 2;
            wt_opts.mtu = 9000;
            wt_opts.smb_port = 445;
            const auto nics = plyfs_smb3::plan_wintun_nics(wt_opts);
            opts.bind_address = nics.front().server_ip;
            opts.port = wt_opts.smb_port;
            opts.max_io_bytes = 1024u * 1024u;
            opts.multichannel_count = static_cast<uint32_t>(nics.size());
            opts.multichannel_ipv4_addrs.clear();
            for (const auto &nic : nics) {
                opts.multichannel_ipv4_addrs.push_back(nic.server_ip);
            }
            server_ = std::make_unique<plyfs_smb3::Smb3LoopbackServer>(std::move(source), opts);
            wintun_transport_ = std::make_unique<plyfs_smb3::Smb3WintunTransport>(server_.get(), wt_opts);
            if (!wintun_transport_->start()) {
                error_ = "SMB3 Wintun transport failed to start: " + wintun_transport_->last_error();
                wintun_transport_.reset();
                server_.reset();
                return 1;
            }
        } else {
            opts.bind_address = "127.0.0.1";
            opts.port = 0; // ephemeral non-445 loopback port
            server_ = std::make_unique<plyfs_smb3::Smb3LoopbackServer>(std::move(source), opts);
            if (!server_->start()) {
                error_ = "SMB3 loopback server failed to start: " + server_->last_error();
                server_.reset();
                return 1;
            }
        }

        mount_req_ = {};
        mount_req_.bind_address = use_wintun ? "127.0.0.1" : server_->bind_address();
        mount_req_.port = use_wintun ? wt_opts.smb_port : server_->port();
        mount_req_.share_name = server_->share_name();
        mount_req_.mount_target = normalize_mount_target_utf8(config_.mount_point);
        mount_req_.wintun_nic_count = wt_opts.nic_count;
        if (use_wintun && !wintun_transport_->nics().empty()) {
            mount_req_.wintun_primary_ip = wintun_transport_->nics().front().server_ip;
        }
        mount_req_.delegation_endpoint = host_env_.delegation_service_available
                                             ? plyfs_smb3::default_delegation_endpoint(host_env_.os)
                                             : "";

        const auto mres = plyfs_smb3::execute_smb_mount(mount_req_, host_env_);
        if (!mres.ok) {
            error_ = "SMB3 mount failed: " + mres.message;
            if (wintun_transport_) {
                wintun_transport_->stop();
                wintun_transport_.reset();
            }
            server_->stop();
            server_.reset();
            return 1;
        }
        mounted_ = true;
        return 0;
    }

    int run() override {
        std::unique_lock<std::mutex> lk(stop_mu_);
        stop_cv_.wait(lk, [&]() { return stop_requested_.load(std::memory_order_acquire); });
        return 0;
    }

    void stop() override {
        stop_requested_.store(true, std::memory_order_release);
        stop_cv_.notify_all();
    }

    void unmount() override {
        stop();
        if (mounted_) {
            (void)plyfs_smb3::execute_smb_unmount(mount_req_, host_env_);
            mounted_ = false;
        }
        if (wintun_transport_) {
            wintun_transport_->stop();
            wintun_transport_.reset();
        }
        if (server_) {
            server_->stop();
            server_.reset();
        }
    }

    const char *name() const override {
        return "smb";
    }

    const std::string &last_error() const override {
        return error_;
    }

private:
    FrontendConfig config_;
    std::unique_ptr<plyfs_smb3::Smb3LoopbackServer> server_;
    std::unique_ptr<plyfs_smb3::Smb3WintunTransport> wintun_transport_;
    plyfs_smb3::MountHostEnv host_env_{};
    plyfs_smb3::MountRequest mount_req_{};
    bool mounted_ = false;
    std::atomic<bool> stop_requested_{false};
    std::mutex stop_mu_;
    std::condition_variable stop_cv_;
    std::string error_;
};

static std::unique_ptr<VfsFrontend> create_smb_frontend(const FrontendConfig &config) {
    return std::make_unique<SmbFrontend>(config);
}

static bool smb_available() {
    const auto env = plyfs_smb3::probe_mount_host_env();
    plyfs_smb3::MountRequest probe_req{};
    probe_req.bind_address = "127.0.0.1";
    probe_req.port = 14450;
    probe_req.share_name = "plyfs";
    probe_req.mount_target = "Z:";
    probe_req.delegation_endpoint = env.delegation_service_available ? plyfs_smb3::default_delegation_endpoint(env.os) : "";
    const auto plan = plyfs_smb3::plan_smb_mount(env, probe_req);
    return plan.ok;
}

} // namespace

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    vfsbridge_register(FrontendType::Smb, create_smb_frontend, smb_available);
    vfsbridge_register_frontend_descriptor(
        FrontendType::Smb,
        {FRONTEND_CAP_REQUIRES_MISSING_DIR | FRONTEND_CAP_DRIVE_LETTER |
         FRONTEND_CAP_ZERO_DISK_WRITE, 80});
}
