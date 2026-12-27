/**
 * @file plyfs_smb_loopback_main.cpp
 * @brief Standalone driverless zero-hydration loopback SMB2/3 mount CLI
 *        (`plyfs-smb-loopback` / `plyfs mount --backend smb-loopback`).
 *
 * Usage:
 *   plyfs-smb-loopback --lower <dir> [--bind 127.0.0.2] [--port 445]
 *                      [--share plyfs] [--rw] [--mount Z:] [--ready-file <path>]
 */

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
                 "Usage: %s --lower <dir> [--bind <ip>] [--port <n>] [--share <name>]\n"
                 "          [--rw] [--cow-budget-mb <mb>] [--mount <drive:>] [--ready-file <path>]\n",
                 prog ? prog : "plyfs-smb-loopback");
}

}  // namespace

int main(int argc, char **argv) {
    std::string lower_dir;
    std::string ready_file;
    std::string mount_drive;
    plyfs_smb3::Smb3ServerOptions opts;
    opts.bind_address = "127.0.0.1";
    opts.port = 0;
    opts.share_name = "plyfs";
    opts.read_only = true;

    for (int i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (std::strcmp(a, "--lower") == 0 && i + 1 < argc) {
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

    if (lower_dir.empty()) {
        print_usage(argv[0]);
        return 2;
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
    std::printf("plyfs-smb-loopback listening on %s:%u (\\\\%s\\%s, %s)\n",
                srv.bind_address().c_str(),
                static_cast<unsigned>(srv.port()),
                srv.bind_address().c_str(),
                srv.share_name().c_str(),
                opts.read_only ? "ro" : "cow-rw");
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
