#pragma once

/**
 * @file smb3_wintun_transport.h
 * @brief Zero-lwIP multi-NIC Wintun FastLocalTcp transport for SMB 3.0.0 Multichannel
 *        on Windows 10 (build < 26100) without port 445 / LanmanServer conflicts.
 *
 * Architecture:
 *  - Portable cross-platform core (`FastLocalTcpEngine`, IPv4/TCP checksums,
 *    NIC planner) runs identically on Linux, macOS, and Windows for deterministic
 *    packet-level unit testing without kernel drivers.
 *  - Windows runtime (`Smb3WintunTransport`) dynamically loads `wintun.dll`
 *    (zero static link dependency), creates N point-to-point `/30` Wintun adapters
 *    (`10.255.(250+k).1` <-> `10.255.(250+k).2`, MTU 9000, port 445), and drives
 *    N independent `FastLocalTcpEngine` worker threads directly into
 *    `Smb3LoopbackServer::process_wire_frame()`.
 */

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace plyfs_smb3 {

class Smb3LoopbackServer;

struct WintunNicConfig {
    uint32_t nic_index = 0;
    std::string adapter_name;      ///< e.g. "PlyfsTun0"
    std::string client_ip;         ///< e.g. "10.255.250.1" (host NIC IP)
    std::string server_ip;         ///< e.g. "10.255.250.2" (virtual SMB3 server IP)
    uint32_t client_ipv4_host = 0; ///< Host byte order
    uint32_t server_ipv4_host = 0; ///< Host byte order
    uint8_t prefix_len = 30;
    uint32_t mtu = 9000;
};

struct WintunTransportOptions {
    uint32_t nic_count = 2;                   ///< Clamped to [1, 4]; default 2-NIC Multichannel
    uint8_t base_third_octet = 250;           ///< 10.255.(250+k).1/30 <-> .2
    uint32_t mtu = 9000;                      ///< Clamped to [1500, 9000]
    uint16_t smb_port = 445;
    uint32_t ring_capacity_bytes = 0x800000u; ///< 8 MiB Wintun ring per NIC
    std::string wintun_dll_path;              ///< Optional explicit path to wintun.dll
};

struct WintunTransportStats {
    uint64_t rx_packets = 0;
    uint64_t tx_packets = 0;
    uint64_t smb_frames = 0;
    uint64_t tx_drops = 0;
    uint64_t fast_retransmits = 0;
    uint64_t rto_retransmits = 0;
};

// Portable IPv4/TCP helpers (host byte order for uint32_t IPv4 addresses)
bool parse_ipv4_host_order(const std::string &ip, uint32_t *out) noexcept;
std::string format_ipv4_host_order(uint32_t ip);
uint16_t compute_ipv4_checksum(const uint8_t *hdr, size_t len = 20) noexcept;
uint16_t compute_tcp_checksum(uint32_t src_ip_host,
                              uint32_t dst_ip_host,
                              const uint8_t *tcp_seg,
                              size_t len) noexcept;

/// Plans deterministic `/30` point-to-point Wintun NIC configs for 1..4 NICs.
std::vector<WintunNicConfig> plan_wintun_nics(const WintunTransportOptions &opts);

/// Searches standard locations for `wintun.dll` (returns empty on non-Windows).
std::string find_wintun_dll(const std::string &hint_path = "");

/// Returns true iff `wintun.dll` is present and loadable on Windows.
bool probe_wintun_available(const std::string &hint_path = "");

/**
 * Pure user-space zero-lwIP IPv4/TCP engine for a single virtual SMB3 server IP.
 * Drives `Smb3LoopbackServer::process_wire_frame()` directly over NetBIOS-framed
 * TCP streams with jumbo MSS, Window Scaling (shift 7), out-of-order reassembly,
 * 2 MiB in-flight window, 3-dupACK fast retransmit, and 5 ms RTO retransmit.
 */
class FastLocalTcpEngine {
public:
    using PacketSendFn = std::function<bool(const uint8_t *pkt, size_t len)>;

    FastLocalTcpEngine(Smb3LoopbackServer *server,
                       uint32_t server_ipv4_host,
                       uint16_t smb_port,
                       uint32_t mtu,
                       uint32_t initial_isn,
                       PacketSendFn send_fn);

    /// Ingest a raw IPv4 packet from the virtual NIC at monotonic timestamp `now_us`.
    void on_rx_ipv4(const uint8_t *pkt, size_t len, uint64_t now_us);

    /// Flush pending TX segments, ACKs, RTO timers, and reap closed connections.
    /// Returns true if any packet was transmitted.
    bool poll_tx_and_timers(uint64_t now_us);

    size_t active_connection_count() const noexcept { return conns_.size(); }
    WintunTransportStats stats() const noexcept;

private:
    struct FastConn {
        uint32_t peer_ip = 0;
        uint16_t peer_port = 0;
        uint64_t smb_sid = 0;
        uint32_t smb_tid = 0;
        uint32_t rcv_nxt = 0;
        uint32_t snd_una = 0;
        uint32_t snd_nxt = 0;
        uint32_t peer_wnd = 256u * 1024u;
        uint8_t peer_wscale = 0;
        uint16_t peer_mss = 1460;
        bool established = false;
        bool closed = false;
        bool need_ack = false;
        uint32_t dup_acks = 0;
        uint64_t last_progress_us = 0;
        std::vector<uint8_t> rx_buf;
        std::vector<uint8_t> tx_buf;
        std::vector<uint8_t> smb_reply;
        size_t tx_base_off = 0;
        size_t tx_sent_off = 0;
        std::map<uint32_t, std::vector<uint8_t>> ooo_rx;

        void compact_tx();
    };

    bool send_tcp_seg(uint32_t dst_ip,
                      uint16_t dst_port,
                      uint32_t seq,
                      uint32_t ack,
                      uint8_t flags,
                      uint16_t wnd,
                      const uint8_t *payload,
                      size_t payload_len,
                      uint16_t syn_mss = 0);
    FastConn *find_conn(uint32_t ip, uint16_t port) noexcept;
    void process_smb_frames(FastConn *c);
    bool flush_conn_tx(FastConn *c, uint64_t now_us);
    void retransmit_una(FastConn *c, uint64_t now_us, bool is_fast);

    Smb3LoopbackServer *server_ = nullptr;
    uint32_t server_ip_ = 0;
    uint16_t smb_port_ = 445;
    uint32_t mtu_ = 9000;
    uint16_t ip_id_ = 1;
    uint32_t next_isn_ = 0x10203040u;
    PacketSendFn send_fn_;
    std::vector<uint8_t> tx_scratch_;
    std::vector<std::unique_ptr<FastConn>> conns_;

    std::atomic<uint64_t> rx_pkts_{0};
    std::atomic<uint64_t> tx_pkts_{0};
    std::atomic<uint64_t> smb_frames_{0};
    std::atomic<uint64_t> tx_drops_{0};
    std::atomic<uint64_t> fast_retx_{0};
    std::atomic<uint64_t> rto_retx_{0};
};

/**
 * Multi-NIC Wintun transport binding 1..4 virtual adapters to an `Smb3LoopbackServer`.
 * On Windows: dynamically loads `wintun.dll`, brings up N adapters, runs N worker threads.
 * On POSIX: `start()` cleanly returns false with an informative error message.
 */
class Smb3WintunTransport {
public:
    Smb3WintunTransport(Smb3LoopbackServer *server, WintunTransportOptions opts = {});
    ~Smb3WintunTransport();

    Smb3WintunTransport(const Smb3WintunTransport &) = delete;
    Smb3WintunTransport &operator=(const Smb3WintunTransport &) = delete;

    bool start();
    void stop();
    bool is_running() const noexcept { return running_.load(std::memory_order_acquire); }
    const std::vector<WintunNicConfig> &nics() const noexcept { return nics_; }
    WintunTransportStats stats() const noexcept;
    const std::string &last_error() const noexcept { return last_error_; }

private:
    struct Impl;

    Smb3LoopbackServer *server_ = nullptr;
    WintunTransportOptions opts_;
    std::vector<WintunNicConfig> nics_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_requested_{false};
    std::string last_error_;
    std::unique_ptr<Impl> impl_;
};

}  // namespace plyfs_smb3
