/**
 * @file plyfs_smb_loopback_main.cpp
 * @brief Standalone driverless zero-hydration loopback SMB2/3 mount CLI
 *        (`plyfs-smb-loopback` / `plyfs mount --backend auto|smb-loopback`).
 *
 * Usage:
 *   plyfs-smb-loopback --probe [--json] [--prefer-direct-portal]
 *   plyfs-smb-loopback --mount-plan --mount <Z:|dir> [--port <n>] [--mount-service <ep>] [--json]
 *   plyfs-smb-loopback --mount-service-serve <pipe_or_sock> [--dry-run]
 *   plyfs-smb-loopback --lower <dir> [--backend auto|smb-loopback]
 *                      [--bind 127.0.0.1] [--port 0] [--share plyfs] [--rw]
 *                      [--mount <Z:|dir>] [--mount-service <ep>] [--ready-file <path>]
 */

#include "../frontend_auto_router.h"
#include "smb3_loopback_server.h"
#include "smb3_mount_helper.h"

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
                      const std::string &share) {
    if (path.empty()) return;
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return;
    out << "READY\n"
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
                 "          [--mount-service <pipe_or_sock>] [--proxy-bind <ip>] [--json]\n"
                 "       %s --mount-service-serve <pipe_or_sock> [--dry-run]\n"
                 "       %s --lower <dir> [--backend auto|smb-loopback] [--bind <ip>] [--port <n>]\n"
                 "          [--share <name>] [--rw] [--cow-budget-mb <mb>]\n"
                 "          [--mount <Z:|dir>] [--mount-service <pipe_or_sock>] [--proxy-bind <ip>]\n"
                 "          [--dry-run] [--ready-file <path>]\n",
                 p, p, p, p);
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
        mreq.dry_run = dry_run;
        const auto menv = plyfs_smb3::probe_mount_host_env(mount_service_ep);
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

    auto src = std::make_shared<plyfs_smb3::HostDirReadonlySource>(lower_dir);
    plyfs_smb3::Smb3LoopbackServer srv(src, opts);
    if (!srv.start()) {
        std::fprintf(stderr, "Failed to start SMB3 loopback server: %s\n", srv.last_error().c_str());
        return 1;
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    write_ready_file(ready_file, srv.bind_address(), srv.port(), srv.share_name());
    std::printf("plyfs-smb-loopback listening on %s:%u (\\\\%s\\%s, %s, host-auto=%s)\n",
                srv.bind_address().c_str(),
                static_cast<unsigned>(srv.port()),
                srv.bind_address().c_str(),
                srv.share_name().c_str(),
                opts.read_only ? "ro" : "cow-rw",
                plyfs_frontend::backend_name(route.selected));
    std::fflush(stdout);

    bool mounted = false;
    plyfs_smb3::MountRequest mount_req;
    plyfs_smb3::MountHostEnv mount_env;
    if (!mount_target.empty()) {
        mount_req.bind_address = srv.bind_address();
        mount_req.port = srv.port();
        mount_req.share_name = srv.share_name();
        mount_req.mount_target = mount_target;
        mount_req.delegation_endpoint = mount_service_ep;
        mount_req.proxy_bind_address = proxy_bind_address;
        mount_req.dry_run = dry_run;
        mount_env = plyfs_smb3::probe_mount_host_env(mount_service_ep);
        const auto mres = plyfs_smb3::execute_smb_mount(mount_req, mount_env);
        if (!mres.ok) {
            std::fprintf(stderr, "warning: mount failed (%s)\n", mres.message.c_str());
        } else {
            mounted = true;
            std::printf("mounted %s -> %s (delegated=%s)\n",
                        mount_target.c_str(),
                        mres.unc_path.c_str(),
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

    srv.stop();
    return 0;
}
