/**
 * @file plyfs_smb_loopback_main.cpp
 * @brief Standalone driverless zero-hydration loopback SMB2/3 mount CLI
 *        (`plyfs-smb-loopback` / `plyfs mount --backend auto|smb-loopback`).
 *
 * Usage:
 *   plyfs-smb-loopback --probe [--json] [--prefer-direct-portal]
 *   plyfs-smb-loopback --lower <dir> [--backend auto|smb-loopback]
 *                      [--bind 127.0.0.2] [--port 445]
 *                      [--share plyfs] [--rw] [--mount Z:] [--ready-file <path>]
 */

#include "../frontend_auto_router.h"
#include "smb3_loopback_server.h"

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
    std::fprintf(stderr,
                 "Usage: %s --probe [--json] [--prefer-direct-portal]\n"
                 "       %s --lower <dir> [--backend auto|smb-loopback] [--bind <ip>] [--port <n>]\n"
                 "          [--share <name>] [--rw] [--cow-budget-mb <mb>] [--mount <drive:>]\n"
                 "          [--ready-file <path>]\n",
                 prog ? prog : "plyfs-smb-loopback",
                 prog ? prog : "plyfs-smb-loopback");
}

}  // namespace

int main(int argc, char **argv) {
    std::string lower_dir;
    std::string ready_file;
    std::string mount_drive;
    std::string backend_arg = "auto";
    bool probe_only = false;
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
            mount_drive = argv[++i];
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

#ifdef _WIN32
    bool mounted = false;
    if (!mount_drive.empty()) {
        std::string cmd = "net use " + mount_drive + " \\\\" + srv.bind_address() + "\\" +
                          srv.share_name() + " /persistent:no";
        int rc = std::system(cmd.c_str());
        if (rc != 0) {
            std::fprintf(stderr, "warning: net use exited with code %d\n", rc);
        } else {
            mounted = true;
        }
    }
#endif

    while (!g_stop.load(std::memory_order_acquire)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

#ifdef _WIN32
    if (mounted && !mount_drive.empty()) {
        std::string cmd = "net use " + mount_drive + " /delete /y";
        (void)std::system(cmd.c_str());
    }
#endif

    srv.stop();
    return 0;
}
