#ifdef _WIN32

#include "broker/broker_core.h"
#include "broker/broker_pipe_win.h"
#include "broker/broker_protocol.h"

#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <memory>
#include <set>
#include <string>
#include <thread>

using namespace plyfs::broker;

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "[FAIL] %s\n", msg);
    }
}

class TrackingSmbOps final : public SmbMountOps {
public:
    bool mount_smb(const std::string&, uint16_t, const std::string&,
                   const std::string& drive, std::string& out_err) override {
        if (mounted.count(drive)) {
            out_err = "already mounted";
            return false;
        }
        mounted.insert(drive);
        mount_calls.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    bool unmount_smb(const std::string& drive, std::string& out_err) override {
        if (!mounted.erase(drive)) {
            out_err = "not mounted";
            return false;
        }
        unmount_calls.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    std::set<std::string> mounted;
    std::atomic<int> mount_calls{0};
    std::atomic<int> unmount_calls{0};
};

}  // namespace

int main() {
    auto smb = std::make_shared<TrackingSmbOps>();
    BrokerRouter router(smb);
    const DWORD my_pid = GetCurrentProcessId();
    const std::wstring pipe_name = L"\\\\.\\pipe\\plyfs-broker-test-" + std::to_wstring(my_pid);

    BrokerPipeServer server(router, pipe_name, true);
    std::string err;
    check(server.start(err), "BrokerPipeServer::start()");
    std::this_thread::sleep_for(std::chrono::milliseconds(80));

    // 1. Live Named Pipe core.sys.ping -> verifies OS-extracted real SID & real client PID
    BrokerRequest ping_req;
    ping_req.cap = "core.sys.ping";
    ping_req.req_id = "ping-1";
    BrokerResponse ping_resp;
    check(send_broker_request(pipe_name, ping_req, ping_resp, err), "send core.sys.ping over Named Pipe");
    check(ping_resp.ok && ping_resp.fields["pong"] == "1", "ping ok & pong=1");
    check(ping_resp.fields["caller_sid"].rfind("S-1-", 0) == 0, "real Windows SID extracted");
    check(ping_resp.fields["caller_pid"] == std::to_string(my_pid), "real client PID extracted");

    // 2. Live Named Pipe policy check: C: drive blocked fail-closed
    BrokerRequest bad_req;
    bad_req.cap = "core.smb.mount";
    bad_req.fields = {{"bind_ip", "127.0.0.1"}, {"port", "4450"}, {"share", "s"}, {"drive", "C:"}};
    BrokerResponse bad_resp;
    check(send_broker_request(pipe_name, bad_req, bad_resp, err), "send bad C: mount");
    check(!bad_resp.ok && bad_resp.code == "ERR_POLICY_DENIED", "C: mount denied over live pipe");

    // 3. Real child process crash/exit lease watchdog test!
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    wchar_t cmd[] = L"cmd.exe /c exit 0";
    BOOL spawned = CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    check(spawned != 0, "spawn short-lived child process for lease_pid watchdog");
    if (spawned) {
        const uint32_t child_pid = static_cast<uint32_t>(pi.dwProcessId);
        BrokerRequest mnt_req;
        mnt_req.cap = "core.smb.mount";
        mnt_req.lease_pid = child_pid;
        mnt_req.fields = {{"bind_ip", "127.0.0.1"}, {"port", "4450"}, {"share", "demo"}, {"drive", "W:"}};
        BrokerResponse mnt_resp;
        check(send_broker_request(pipe_name, mnt_req, mnt_resp, err), "send core.smb.mount with child lease_pid");
        check(mnt_resp.ok && smb->mount_calls.load() == 1, "mount W: succeeded");

        // Wait for child to exit and watchdog (50ms poll) to auto-unmount W:
        WaitForSingleObject(pi.hProcess, 3000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        bool auto_unmounted = false;
        for (int i = 0; i < 40; ++i) {
            if (smb->unmount_calls.load() == 1) {
                auto_unmounted = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        check(auto_unmounted, "watchdog auto-unmounted W: after child lease_pid exited");
    }

    // 4. Verify live core.sys.status telemetry
    BrokerRequest st_req;
    st_req.cap = "core.sys.status";
    BrokerResponse st_resp;
    check(send_broker_request(pipe_name, st_req, st_resp, err), "send core.sys.status");
    check(st_resp.ok && st_resp.fields["protocol"] == kWireMagic, "status protocol == PLYBRK01");
    check(st_resp.fields["visible_leases"] == "0", "0 visible leases after watchdog reap");

    server.stop();
    check(!server.is_running(), "BrokerPipeServer::stop() clean");

    std::printf("[SUMMARY] test_plyfs_broker_pipe_win: PASS=%d FAIL=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}

#else
int main() { return 0; }
#endif
