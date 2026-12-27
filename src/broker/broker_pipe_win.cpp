#ifdef _WIN32

#include "broker_pipe_win.h"

#include <windows.h>
#include <sddl.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <set>
#include <vector>

namespace plyfs::broker {

namespace {

bool read_exact_overlapped(HANDLE h, uint8_t* dst, DWORD len, HANDLE stop_event) {
    DWORD got_total = 0;
    while (got_total < len) {
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return false;

        DWORD chunk = 0;
        BOOL ok = ReadFile(h, dst + got_total, len - got_total, &chunk, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                HANDLE waits[2] = {ov.hEvent, stop_event};
                DWORD count = stop_event ? 2U : 1U;
                DWORD wr = WaitForMultipleObjects(count, waits, FALSE, 5000);
                if (wr != WAIT_OBJECT_0 || !GetOverlappedResult(h, &ov, &chunk, FALSE)) {
                    CancelIo(h);
                    CloseHandle(ov.hEvent);
                    return false;
                }
            } else {
                CloseHandle(ov.hEvent);
                return false;
            }
        }
        CloseHandle(ov.hEvent);
        if (chunk == 0) return false;
        got_total += chunk;
    }
    return true;
}

bool write_exact_overlapped(HANDLE h, const uint8_t* src, DWORD len, HANDLE stop_event) {
    DWORD sent_total = 0;
    while (sent_total < len) {
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return false;

        DWORD chunk = 0;
        BOOL ok = WriteFile(h, src + sent_total, len - sent_total, &chunk, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                HANDLE waits[2] = {ov.hEvent, stop_event};
                DWORD count = stop_event ? 2U : 1U;
                DWORD wr = WaitForMultipleObjects(count, waits, FALSE, 5000);
                if (wr != WAIT_OBJECT_0 || !GetOverlappedResult(h, &ov, &chunk, FALSE)) {
                    CancelIo(h);
                    CloseHandle(ov.hEvent);
                    return false;
                }
            } else {
                CloseHandle(ov.hEvent);
                return false;
            }
        }
        CloseHandle(ov.hEvent);
        if (chunk == 0) return false;
        sent_total += chunk;
    }
    return true;
}

bool read_exact_sync(HANDLE h, uint8_t* dst, DWORD len) {
    DWORD got_total = 0;
    while (got_total < len) {
        DWORD chunk = 0;
        if (!ReadFile(h, dst + got_total, len - got_total, &chunk, nullptr) || chunk == 0) {
            return false;
        }
        got_total += chunk;
    }
    return true;
}

bool write_exact_sync(HANDLE h, const uint8_t* src, DWORD len) {
    DWORD sent_total = 0;
    while (sent_total < len) {
        DWORD chunk = 0;
        if (!WriteFile(h, src + sent_total, len - sent_total, &chunk, nullptr) || chunk == 0) {
            return false;
        }
        sent_total += chunk;
    }
    return true;
}

bool extract_pipe_caller_identity(HANDLE pipe, CallerIdentity& out_caller) {
    out_caller = CallerIdentity{};
    ULONG pid = 0;
    if (GetNamedPipeClientProcessId(pipe, &pid)) {
        out_caller.pid = static_cast<uint32_t>(pid);
    }

    if (!ImpersonateNamedPipeClient(pipe)) {
        return false;
    }

    bool ok = false;
    HANDLE tok = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok)) {
        DWORD needed = 0;
        GetTokenInformation(tok, TokenUser, nullptr, 0, &needed);
        if (needed > 0) {
            std::vector<uint8_t> buf(needed);
            if (GetTokenInformation(tok, TokenUser, buf.data(), needed, &needed)) {
                auto* tu = reinterpret_cast<TOKEN_USER*>(buf.data());
                LPSTR sid_str = nullptr;
                if (ConvertSidToStringSidA(tu->User.Sid, &sid_str) && sid_str) {
                    out_caller.sid = sid_str;
                    LocalFree(sid_str);
                    ok = true;
                }
            }
        }

        SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
        PSID admin_sid = nullptr;
        if (AllocateAndInitializeSid(
                &nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                0, 0, 0, 0, 0, 0, &admin_sid)) {
            BOOL is_member = FALSE;
            if (CheckTokenMembership(tok, admin_sid, &is_member) && is_member) {
                out_caller.is_admin = true;
            }
            FreeSid(admin_sid);
        }
        CloseHandle(tok);
    }

    RevertToSelf();
    return ok && !out_caller.sid.empty();
}

HANDLE create_hardened_pipe(const std::wstring& pipe_name, bool allow_authenticated_users) {
    const wchar_t* sddl = allow_authenticated_users
                              ? L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"
                              : L"D:(A;;GA;;;SY)(A;;GA;;;BA)";

    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa{};
    SECURITY_ATTRIBUTES* sa_ptr = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &sd, nullptr)) {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;
        sa_ptr = &sa;
    }

    HANDLE h = CreateNamedPipeW(
        pipe_name.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_UNLIMITED_INSTANCES,
        static_cast<DWORD>(kMaxFrameBytes + 4),
        static_cast<DWORD>(kMaxFrameBytes + 4),
        0,
        sa_ptr);

    if (sd) {
        LocalFree(sd);
    }
    return h;
}

bool is_pid_dead(uint32_t pid) {
    if (pid == 0) return false;
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(pid));
    if (!h) {
        DWORD err = GetLastError();
        // ERROR_INVALID_PARAMETER means the PID no longer exists; ERROR_ACCESS_DENIED means it exists.
        return err == ERROR_INVALID_PARAMETER;
    }
    DWORD wr = WaitForSingleObject(h, 0);
    CloseHandle(h);
    return wr == WAIT_OBJECT_0;
}

}  // namespace

BrokerPipeServer::BrokerPipeServer(BrokerRouter& router,
                                   std::wstring pipe_name,
                                   bool allow_authenticated_users)
    : router_(router),
      pipe_name_(std::move(pipe_name)),
      allow_authenticated_users_(allow_authenticated_users) {}

BrokerPipeServer::~BrokerPipeServer() {
    stop();
}

bool BrokerPipeServer::start(std::string& out_err) {
    if (running_.load(std::memory_order_acquire)) {
        return true;
    }
    stop_requested_.store(false, std::memory_order_release);
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ev) {
        out_err = "CreateEventW failed";
        return false;
    }
    stop_event_ = ev;
    running_.store(true, std::memory_order_release);
    accept_thread_ = std::thread(&BrokerPipeServer::accept_loop, this);
    watchdog_thread_ = std::thread(&BrokerPipeServer::watchdog_loop, this);
    return true;
}

void BrokerPipeServer::stop() {
    stop_requested_.store(true, std::memory_order_release);
    if (stop_event_) {
        SetEvent(static_cast<HANDLE>(stop_event_));
    }
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    if (watchdog_thread_.joinable()) {
        watchdog_thread_.join();
    }
    if (stop_event_) {
        CloseHandle(static_cast<HANDLE>(stop_event_));
        stop_event_ = nullptr;
    }
    running_.store(false, std::memory_order_release);
}

void BrokerPipeServer::accept_loop() {
    HANDLE stop_ev = static_cast<HANDLE>(stop_event_);
    while (!stop_requested_.load(std::memory_order_acquire)) {
        HANDLE pipe = create_hardened_pipe(pipe_name_, allow_authenticated_users_);
        if (pipe == INVALID_HANDLE_VALUE) {
            WaitForSingleObject(stop_ev, 50);
            continue;
        }

        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) {
            CloseHandle(pipe);
            WaitForSingleObject(stop_ev, 50);
            continue;
        }

        bool connected = false;
        if (ConnectNamedPipe(pipe, &ov)) {
            connected = true;
        } else {
            DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED) {
                connected = true;
            } else if (err == ERROR_IO_PENDING) {
                HANDLE waits[2] = {ov.hEvent, stop_ev};
                DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (wr == WAIT_OBJECT_0) {
                    DWORD dummy = 0;
                    connected = (GetOverlappedResult(pipe, &ov, &dummy, FALSE) != 0);
                } else {
                    CancelIo(pipe);
                }
            }
        }
        CloseHandle(ov.hEvent);

        if (!connected || stop_requested_.load(std::memory_order_acquire)) {
            CloseHandle(pipe);
            if (stop_requested_.load(std::memory_order_acquire)) break;
            continue;
        }

        handle_client_pipe(pipe);
        FlushFileBuffers(pipe);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
}

void BrokerPipeServer::handle_client_pipe(void* pipe_handle) {
    HANDLE pipe = static_cast<HANDLE>(pipe_handle);
    HANDLE stop_ev = static_cast<HANDLE>(stop_event_);

    uint8_t hdr[4]{};
    if (!read_exact_overlapped(pipe, hdr, 4, stop_ev)) {
        return;
    }
    const uint32_t body_len =
        static_cast<uint32_t>(hdr[0]) |
        (static_cast<uint32_t>(hdr[1]) << 8) |
        (static_cast<uint32_t>(hdr[2]) << 16) |
        (static_cast<uint32_t>(hdr[3]) << 24);
    if (body_len == 0 || body_len > kMaxFrameBytes) {
        return;
    }

    std::vector<uint8_t> frame(4 + body_len);
    std::memcpy(frame.data(), hdr, 4);
    if (!read_exact_overlapped(pipe, frame.data() + 4, body_len, stop_ev)) {
        return;
    }

    BrokerResponse resp;
    CallerIdentity caller;
    BrokerRequest req;
    if (!extract_pipe_caller_identity(pipe, caller)) {
        resp.ok = false;
        resp.code = "ERR_UNAUTHENTICATED";
        resp.message = "failed to extract pipe caller identity";
    } else if (!decode_request(frame.data(), frame.size(), req)) {
        resp.ok = false;
        resp.code = "ERR_BAD_FRAME";
        resp.message = "malformed PLYBRK01 request frame";
    } else {
        resp = router_.dispatch(caller, req);
    }

    std::vector<uint8_t> out_frame;
    if (encode_response(resp, out_frame)) {
        write_exact_overlapped(pipe, out_frame.data(), static_cast<DWORD>(out_frame.size()), stop_ev);
    }
}

void BrokerPipeServer::watchdog_loop() {
    HANDLE stop_ev = static_cast<HANDLE>(stop_event_);
    const CallerIdentity sys_admin{"S-1-5-18", 0, true};
    while (!stop_requested_.load(std::memory_order_acquire)) {
        if (WaitForSingleObject(stop_ev, 50) == WAIT_OBJECT_0) {
            break;
        }
        auto leases = router_.list_leases(sys_admin);
        std::set<uint32_t> pids;
        for (const auto& l : leases) {
            if (l.lease_pid != 0) {
                pids.insert(l.lease_pid);
            }
        }
        for (uint32_t pid : pids) {
            if (is_pid_dead(pid)) {
                router_.reap_dead_pid(pid);
            }
        }
    }
}

bool send_broker_request(const std::wstring& pipe_name,
                         const BrokerRequest& req,
                         BrokerResponse& out_resp,
                         std::string& out_err,
                         uint32_t timeout_ms) {
    std::vector<uint8_t> req_frame;
    if (!encode_request(req, req_frame)) {
        out_err = "encode_request failed";
        return false;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    HANDLE pipe = INVALID_HANDLE_VALUE;
    while (true) {
        pipe = CreateFileW(
            pipe_name.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            nullptr);
        if (pipe != INVALID_HANDLE_VALUE) break;
        DWORD err = GetLastError();
        if (std::chrono::steady_clock::now() >= deadline) {
            out_err = "CreateFileW(pipe) timeout (err=" + std::to_string(err) + ")";
            return false;
        }
        if (err == ERROR_PIPE_BUSY) {
            WaitNamedPipeW(pipe_name.c_str(), 100);
        } else {
            Sleep(25);
        }
    }

    bool ok = write_exact_sync(pipe, req_frame.data(), static_cast<DWORD>(req_frame.size()));
    if (!ok) {
        CloseHandle(pipe);
        out_err = "WriteFile(pipe) failed";
        return false;
    }

    uint8_t hdr[4]{};
    if (!read_exact_sync(pipe, hdr, 4)) {
        CloseHandle(pipe);
        out_err = "ReadFile(pipe header) failed";
        return false;
    }
    const uint32_t body_len =
        static_cast<uint32_t>(hdr[0]) |
        (static_cast<uint32_t>(hdr[1]) << 8) |
        (static_cast<uint32_t>(hdr[2]) << 16) |
        (static_cast<uint32_t>(hdr[3]) << 24);
    if (body_len == 0 || body_len > kMaxFrameBytes) {
        CloseHandle(pipe);
        out_err = "invalid response frame size";
        return false;
    }

    std::vector<uint8_t> resp_frame(4 + body_len);
    std::memcpy(resp_frame.data(), hdr, 4);
    if (!read_exact_sync(pipe, resp_frame.data() + 4, body_len)) {
        CloseHandle(pipe);
        out_err = "ReadFile(pipe body) failed";
        return false;
    }
    CloseHandle(pipe);

    if (!decode_response(resp_frame.data(), resp_frame.size(), out_resp)) {
        out_err = "decode_response failed";
        return false;
    }
    return true;
}

}  // namespace plyfs::broker

#endif  // _WIN32
