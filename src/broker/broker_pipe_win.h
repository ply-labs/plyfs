#pragma once

#ifdef _WIN32

#include "broker_core.h"
#include "broker_protocol.h"

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>

namespace plyfs::broker {

constexpr const wchar_t* kDefaultBrokerPipeName = L"\\\\.\\pipe\\plyfs-broker";

// Windows ACL-hardened Named Pipe server for BrokerRouter:
// - PIPE_REJECT_REMOTE_CLIENTS (strictly local loopback).
// - SDDL DACL limited to LOCAL SYSTEM, Administrators, and optionally Authenticated Users.
// - Extracts caller SID, PID, and Admin status directly from OS pipe token (ImpersonateNamedPipeClient).
// - Runs a background lease_pid watchdog that automatically reaps leases of exited client processes.
class BrokerPipeServer {
public:
    BrokerPipeServer(BrokerRouter& router,
                     std::wstring pipe_name = kDefaultBrokerPipeName,
                     bool allow_authenticated_users = true);
    ~BrokerPipeServer();

    BrokerPipeServer(const BrokerPipeServer&) = delete;
    BrokerPipeServer& operator=(const BrokerPipeServer&) = delete;

    bool start(std::string& out_err);
    void stop();
    bool is_running() const { return running_.load(std::memory_order_acquire); }

private:
    void accept_loop();
    void watchdog_loop();
    void handle_client_pipe(void* pipe_handle);

    BrokerRouter& router_;
    std::wstring pipe_name_;
    bool allow_authenticated_users_ = true;
    void* stop_event_ = nullptr;
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_requested_{false};
    std::thread accept_thread_;
    std::thread watchdog_thread_;
};

// Synchronous Named Pipe client helper (with WaitNamedPipeW retry on ERROR_PIPE_BUSY).
bool send_broker_request(const std::wstring& pipe_name,
                         const BrokerRequest& req,
                         BrokerResponse& out_resp,
                         std::string& out_err,
                         uint32_t timeout_ms = 3000);

}  // namespace plyfs::broker

#endif  // _WIN32
