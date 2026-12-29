/**
 * @file plyfs_smb_loopback_main.cpp
 * @brief Standalone driverless zero-hydration loopback SMB2/3 mount CLI
 *        (`plyfs-smb-loopback` / `plyfs mount --backend auto|smb-loopback`).
 *
 * Usage:
 *   plyfs-smb-loopback --probe [--json] [--prefer-direct-portal]
 *   plyfs-smb-loopback --mount-plan --mount <Z:|dir> [--port <n>] [--wintun] [--wintun-nics <1..4>]
 *                      [--mount-service <ep>] [--json]
 *   plyfs-smb-loopback --mount-service-serve <pipe_or_sock> [--dry-run]
 *   plyfs-smb-loopback --lower <dir> [--backend auto|smb-loopback]
 *                      [--transport auto|tcp|wintun] [--wintun] [--wintun-nics <1..4>]
 *                      [--wintun-mtu <1500..9000>] [--wintun-dll <path>]
 *                      [--bind 127.0.0.1] [--port 0] [--share plyfs] [--rw] [--no-meta-cache]
 *                      [--mount <Z:|dir>] [--mount-service <ep>] [--ready-file <path>]
 */

#include "../frontend_auto_router.h"
#include "smb3_loopback_server.h"
#include "smb3_mount_helper.h"
#include "smb3_wintun_transport.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace {

std::atomic<bool> g_stop{false};

void handle_signal(int) {
    g_stop.store(true, std::memory_order_release);
}

void write_ready_file(const std::string &path,
                      const std::string &bind_addr,
                      uint16_t port,
                      const std::string &share,
                      const std::string &transport_name,
                      uint32_t nics) {
    if (path.empty()) return;
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return;
    out << "READY\n"
        << "transport=" << transport_name << "\n"
        << "nics=" << nics << "\n"
        << "bind=" << bind_addr << "\n"
        << "port=" << port << "\n"
        << "share=" << share << "\n"
        << "unc=\\\\" << bind_addr << "\\" << share << "\n";
}

void print_usage(const char *prog) {
    const char *p = prog ? prog : "plyfs-smb-loopback";
    std::fprintf(stderr,
                 "Usage: %s --probe [--json] [--prefer-direct-portal]\n"
                 "       %s --mount-plan --mount <Z:|dir> [--bind <ip>] [--port <n>] [--share <name>]\n"
                 "          [--transport auto|tcp|wintun] [--wintun] [--wintun-nics <1..4>]\n"
                 "          [--mount-service <pipe_or_sock>] [--proxy-bind <ip>] [--json]\n"
                 "       %s --mount-service-serve <pipe_or_sock> [--dry-run]\n"
                 "       %s --lower <dir> [--backend auto|smb-loopback]\n"
                 "          [--transport auto|tcp|wintun] [--wintun] [--wintun-nics <1..4>]\n"
                 "          [--wintun-mtu <1500..9000>] [--wintun-dll <path>]\n"
                 "          [--bind <ip>] [--port <n>] [--share <name>] [--rw] [--cow-budget-mb <mb>]\n"
                 "          [--no-meta-cache] [--mount <Z:|dir>] [--mount-service <pipe_or_sock>]\n"
                 "          [--proxy-bind <ip>] [--dry-run] [--ready-file <path>]\n",
                 p, p, p, p);
}

enum class TransportArg {
    kAuto,
    kTcp,
    kWintun,
};

bool parse_transport_arg(const std::string &s, TransportArg *out) {
    if (!out) return false;
    if (s == "auto") { *out = TransportArg::kAuto; return true; }
    if (s == "tcp") { *out = TransportArg::kTcp; return true; }
    if (s == "wintun") { *out = TransportArg::kWintun; return true; }
    return false;
}

}  // namespace

int main(int argc, char **argv) {
    std::string lower_dir;
    std::string ready_file;
    std::string mount_target;
    std::string mount_service_ep;
    std::string mount_service_serve_ep;
    std::string proxy_bind_address = "127.0.0.2";
    std::string backend_arg = "auto";
    std::string transport_str = "auto";
    std::string wintun_dll_path;
    uint32_t wintun_nics = 2u;
    uint32_t wintun_mtu = 9000u;
    bool probe_only = false;
    bool mount_plan_only = false;
    bool dry_run = false;
    bool json_output = false;
    bool prefer_direct_portal = false;
    plyfs_smb3::Smb3ServerOptions opts;
    opts.bind_address = "127.0.0.1";
    opts.port = 0;
    opts.share_name = "plyfs";
    opts.read_only = true;

    for (int i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (std::strcmp(a, "--probe") == 0) {
            probe_only = true;
        } else if (std::strcmp(a, "--mount-plan") == 0) {
            mount_plan_only = true;
        } else if (std::strcmp(a, "--dry-run") == 0) {
            dry_run = true;
        } else if (std::strcmp(a, "--json") == 0) {
            json_output = true;
        } else if (std::strcmp(a, "--prefer-direct-portal") == 0) {
            prefer_direct_portal = true;
        } else if (std::strcmp(a, "--wintun") == 0) {
            transport_str = "wintun";
        } else if (std::strcmp(a, "--transport") == 0 && i + 1 < argc) {
            transport_str = argv[++i];
        } else if (std::strcmp(a, "--wintun-nics") == 0 && i + 1 < argc) {
            wintun_nics = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(a, "--wintun-mtu") == 0 && i + 1 < argc) {
            wintun_mtu = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(a, "--wintun-dll") == 0 && i + 1 < argc) {
            wintun_dll_path = argv[++i];
        } else if (std::strcmp(a, "--no-meta-cache") == 0) {
            opts.enable_metadata_cache = false;
            opts.enable_dir_prefetch = false;
        } else if (std::strcmp(a, "--backend") == 0 && i + 1 < argc) {
            backend_arg = argv[++i];
        } else if (std::strcmp(a, "--lower") == 0 && i + 1 < argc) {
            lower_dir = argv[++i];
        } else if (std::strcmp(a, "--bind") == 0 && i + 1 < argc) {
            opts.bind_address = argv[++i];
        } else if (std::strcmp(a, "--port") == 0 && i + 1 < argc) {
            opts.port = static_cast<uint16_t>(std::atoi(argv[++i]));
        } else if (std::strcmp(a, "--share") == 0 && i + 1 < argc) {
            opts.share_name = argv[++i];
        } else if (std::strcmp(a, "--rw") == 0) {
            opts.read_only = false;
        } else if (std::strcmp(a, "--cow-budget-mb") == 0 && i + 1 < argc) {
            opts.cow_budget_bytes = static_cast<uint64_t>(std::strtoull(argv[++i], nullptr, 10)) * 1024ULL * 1024ULL;
        } else if (std::strcmp(a, "--mount") == 0 && i + 1 < argc) {
            mount_target = argv[++i];
        } else if (std::strcmp(a, "--mount-service") == 0 && i + 1 < argc) {
            mount_service_ep = argv[++i];
        } else if (std::strcmp(a, "--mount-service-serve") == 0 && i + 1 < argc) {
            mount_service_serve_ep = argv[++i];
        } else if (std::strcmp(a, "--proxy-bind") == 0 && i + 1 < argc) {
            proxy_bind_address = argv[++i];
        } else if (std::strcmp(a, "--ready-file") == 0 && i + 1 < argc) {
            ready_file = argv[++i];
        } else if (std::strcmp(a, "-h") == 0 || std::strcmp(a, "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            std::fprintf(stderr, "Unknown argument: %s\n", a);
            print_usage(argv[0]);
            return 2;
        }
    }

    TransportArg transport_arg = TransportArg::kAuto;
    if (!parse_transport_arg(transport_str, &transport_arg)) {
        std::fprintf(stderr, "Invalid --transport value: %s (expected auto|tcp|wintun)\n",
                     transport_str.c_str());
        return 2;
    }

    if (!mount_service_serve_ep.empty()) {
        std::signal(SIGINT, handle_signal);
        std::signal(SIGTERM, handle_signal);
        plyfs_smb3::MountDelegationServer svc(mount_service_serve_ep, dry_run);
        if (!svc.start()) {
            std::fprintf(stderr, "Failed to start mount delegation service on %s: %s\n",
                         mount_service_serve_ep.c_str(), svc.last_error().c_str());
            return 1;
        }
        std::printf("plyfs-mount-svc listening on %s (dry_run=%s)\n",
                    svc.endpoint().c_str(), dry_run ? "true" : "false");
        std::fflush(stdout);
        while (!g_stop.load(std::memory_order_acquire)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        svc.stop();
        return 0;
    }

    if (mount_plan_only) {
        if (mount_target.empty()) {
            std::fprintf(stderr, "--mount-plan requires --mount <Z:|dir>\n");
            return 2;
        }
        plyfs_smb3::MountRequest mreq;
        mreq.bind_address = opts.bind_address;
        mreq.port = (opts.port == 0) ? 44500 : opts.port;
        mreq.share_name = opts.share_name;
        mreq.mount_target = mount_target;
        mreq.delegation_endpoint = mount_service_ep;
        mreq.proxy_bind_address = proxy_bind_address;
        mreq.wintun_nic_count = wintun_nics;
        mreq.dry_run = dry_run;
        auto menv = plyfs_smb3::probe_mount_host_env(mount_service_ep);
        if (transport_arg == TransportArg::kTcp) {
            menv.wintun_available = false;
        } else if (transport_arg == TransportArg::kWintun && !wintun_dll_path.empty()) {
            menv.wintun_available = true;
        }
        const auto mplan = plyfs_smb3::plan_smb_mount(menv, mreq);
        const std::string out = plyfs_smb3::format_mount_plan(menv, mplan, json_output);
        std::fwrite(out.data(), 1, out.size(), stdout);
        std::fflush(stdout);
        return mplan.ok ? 0 : 1;
    }

    plyfs_frontend::MountBackend requested_backend = plyfs_frontend::MountBackend::kAuto;
    if (!plyfs_frontend::parse_backend_name(backend_arg, &requested_backend)) {
        std::fprintf(stderr, "Invalid --backend value: %s\n", backend_arg.c_str());
        return 2;
    }

    const auto host_caps = plyfs_frontend::probe_host_frontend_caps();
    plyfs_frontend::AutoRouteOptions route_opts;
    route_opts.requested = requested_backend;
    route_opts.prefer_direct_portal = prefer_direct_portal;
    const auto route = plyfs_frontend::select_mount_backend(host_caps, route_opts);

    if (probe_only) {
        std::string summary = plyfs_frontend::format_probe_summary(host_caps, route, json_output);
        std::fwrite(summary.data(), 1, summary.size(), stdout);
        std::fflush(stdout);
        return route.ok ? 0 : 1;
    }

    if (lower_dir.empty()) {
        print_usage(argv[0]);
        return 2;
    }

    if (requested_backend != plyfs_frontend::MountBackend::kAuto &&
        requested_backend != plyfs_frontend::MountBackend::kSmbLoopback) {
        std::fprintf(stderr,
                     "Note: plyfs-smb-loopback serves the smb-loopback backend; "
                     "host auto-router recommends '%s' (%s).\n",
                     plyfs_frontend::backend_name(route.selected),
                     route.reason.c_str());
    }

    // Decide whether to use Tier 2 multi-NIC Wintun FastLocalTcp transport
    auto mount_env = plyfs_smb3::probe_mount_host_env(mount_service_ep);
    bool use_wintun = false;
    if (transport_arg == TransportArg::kWintun) {
        use_wintun = true;
    } else if (transport_arg == TransportArg::kAuto) {
        // Tier 2 auto-route on Windows 10 (build < 26100) when wintun.dll is available
        if ((mount_env.os == plyfs_frontend::HostOs::kWindows) && !mount_env.has_tcpport && mount_env.wintun_available) {
            use_wintun = true;
        }
    }

    if (use_wintun) {
#ifndef _WIN32
        std::fprintf(stderr,
                     "Error: --wintun / --transport wintun is only supported on Windows hosts.\n");
        return 1;
#else
        if (wintun_dll_path.empty() && !plyfs_smb3::probe_wintun_available()) {
            std::fprintf(stderr,
                         "Error: wintun.dll not found (pass --wintun-dll <path> or place wintun.dll next to executable).\n");
            return 1;
        }
#endif
    }

    plyfs_smb3::WintunTransportOptions wopts;
    wopts.nic_count = wintun_nics;
    wopts.mtu = wintun_mtu;
    wopts.wintun_dll_path = wintun_dll_path;
    const auto planned_nics = plyfs_smb3::plan_wintun_nics(wopts);

    if (use_wintun) {
        // SMB 3.0.0 gives Windows mrxsmb20 full Multichannel + Large MTU + Lease V2 without
        // requiring SMB 3.1.1 preauth negotiate contexts.
        opts.max_dialect = 0x0300u;
        opts.multichannel_ipv4_addrs.clear();
        for (const auto &nic : planned_nics) {
            opts.multichannel_ipv4_addrs.push_back(nic.server_ip);
        }
        opts.multichannel_count = static_cast<uint32_t>(opts.multichannel_ipv4_addrs.size());
        opts.bind_address = planned_nics.empty() ? "10.255.250.2" : planned_nics[0].server_ip;
        opts.port = 445u;
    } else if ((mount_env.os == plyfs_frontend::HostOs::kWindows)) {
        opts.max_dialect = 0x0300u;
    }

    auto src = std::make_shared<plyfs_smb3::HostDirReadonlySource>(lower_dir);
    plyfs_smb3::Smb3LoopbackServer srv(src, opts);
    std::unique_ptr<plyfs_smb3::Smb3WintunTransport> wintun_transport;

    std::string active_bind = opts.bind_address;
    uint16_t active_port = opts.port;
    std::string active_transport = "tcp-loopback";
    uint32_t active_nics = 1u;

    if (use_wintun) {
        wintun_transport = std::make_unique<plyfs_smb3::Smb3WintunTransport>(&srv, wopts);
        if (!wintun_transport->start()) {
            std::fprintf(stderr, "Failed to start SMB3 Wintun transport: %s\n",
                         wintun_transport->last_error().c_str());
            return 1;
        }
        active_bind = wintun_transport->nics().empty() ? "10.255.250.2" : wintun_transport->nics()[0].server_ip;
        active_port = 445u;
        active_transport = "win10-wintun-multichannel";
        active_nics = static_cast<uint32_t>(wintun_transport->nics().size());
    } else {
        if (!srv.start()) {
            std::fprintf(stderr, "Failed to start SMB3 loopback server: %s\n", srv.last_error().c_str());
            return 1;
        }
        active_bind = srv.bind_address();
        active_port = srv.port();
        active_transport = ((mount_env.os == plyfs_frontend::HostOs::kWindows) && mount_env.has_tcpport)
                               ? "win11-tcpport"
                               : "tcp-loopback";
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    write_ready_file(ready_file, active_bind, active_port, srv.share_name(), active_transport, active_nics);
    std::printf("plyfs-smb-loopback listening on %s:%u (\\\\%s\\%s, %s, transport=%s, nics=%u, host-auto=%s)\n",
                active_bind.c_str(),
                static_cast<unsigned>(active_port),
                active_bind.c_str(),
                srv.share_name().c_str(),
                opts.read_only ? "ro" : "cow-rw",
                active_transport.c_str(),
                static_cast<unsigned>(active_nics),
                plyfs_frontend::backend_name(route.selected));
    std::fflush(stdout);

    bool mounted = false;
    plyfs_smb3::MountRequest mount_req;
    if (!mount_target.empty()) {
        mount_req.bind_address = use_wintun ? "127.0.0.1" : active_bind;
        mount_req.port = active_port;
        mount_req.share_name = srv.share_name();
        mount_req.mount_target = mount_target;
        mount_req.delegation_endpoint = mount_service_ep;
        mount_req.proxy_bind_address = proxy_bind_address;
        mount_req.wintun_nic_count = active_nics;
        mount_req.wintun_primary_ip = active_bind;
        mount_req.dry_run = dry_run;
        if (use_wintun) {
            mount_env.wintun_available = true;
            mount_env.has_tcpport = false;
        } else if (transport_arg == TransportArg::kTcp) {
            mount_env.wintun_available = false;
        }
        const auto mres = plyfs_smb3::execute_smb_mount(mount_req, mount_env);
        if (!mres.ok) {
            std::fprintf(stderr, "warning: mount failed (%s)\n", mres.message.c_str());
        } else {
            mounted = true;
            std::printf("mounted %s -> %s (tier=%s, delegated=%s)\n",
                        mount_target.c_str(),
                        mres.unc_path.c_str(),
                        active_transport.c_str(),
                        mres.delegated ? "true" : "false");
            std::fflush(stdout);
        }
    }

    while (!g_stop.load(std::memory_order_acquire)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    if (mounted && !mount_target.empty()) {
        const auto ures = plyfs_smb3::execute_smb_unmount(mount_req, mount_env);
        if (!ures.ok) {
            std::fprintf(stderr, "warning: unmount failed (%s)\n", ures.message.c_str());
        }
    }

    if (wintun_transport) {
        wintun_transport->stop();
    } else {
        srv.stop();
    }
    return 0;
}
