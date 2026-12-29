/**
 * @file smb3_wintun_transport.cpp
 * @brief Zero-lwIP multi-NIC Wintun FastLocalTcp transport for SMB 3.0.0 Multichannel.
 */

#include "smb3_wintun_transport.h"
#include "smb3_loopback_server.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#endif

namespace plyfs_smb3 {

namespace {

constexpr uint8_t kTcpFin = 0x01;
constexpr uint8_t kTcpSyn = 0x02;
constexpr uint8_t kTcpRst = 0x04;
constexpr uint8_t kTcpPsh = 0x08;
constexpr uint8_t kTcpAck = 0x10;

constexpr uint64_t kRtoTimeoutUs = 5000ULL;           // 5 ms local tunnel RTO
constexpr size_t kMaxInFlightBytes = 2u * 1024u * 1024u;
constexpr size_t kMaxBurstBytes = 256u * 1024u;

inline uint16_t rd16_be(const uint8_t *p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t rd32_be(const uint8_t *p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline void wr16_be(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

inline void wr32_be(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

// Endian-independent RFC 1071 16-bit big-endian one's complement accumulator.
inline uint64_t sum_be16(const uint8_t *p, size_t len) noexcept {
    uint64_t sum = 0;
    while (len >= 2) {
        sum += (static_cast<uint64_t>(p[0]) << 8) | static_cast<uint64_t>(p[1]);
        p += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += static_cast<uint64_t>(p[0]) << 8;
    }
    return sum;
}

inline uint16_t fold_csum_be(uint64_t sum) noexcept {
    sum = (sum & 0xFFFFFFFFULL) + (sum >> 32);
    sum = (sum & 0xFFFFULL) + (sum >> 16);
    sum = (sum & 0xFFFFULL) + (sum >> 16);
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

void parse_syn_options(const uint8_t *opt, size_t len, uint16_t *mss, uint8_t *wscale) noexcept {
    size_t i = 0;
    while (i < len) {
        const uint8_t kind = opt[i];
        if (kind == 0) break;
        if (kind == 1) {
            ++i;
            continue;
        }
        if (i + 1 >= len) break;
        const uint8_t olen = opt[i + 1];
        if (olen < 2 || i + olen > len) break;
        if (kind == 2 && olen == 4 && mss) {
            *mss = rd16_be(opt + i + 2);
        } else if (kind == 3 && olen == 3 && wscale) {
            *wscale = std::min<uint8_t>(opt[i + 2], 14);
        }
        i += olen;
    }
}

#ifdef _WIN32

struct WintunApi {
    typedef struct _WINTUN_ADAPTER *ADAPTER_HANDLE;
    typedef struct _WINTUN_SESSION *SESSION_HANDLE;

    typedef ADAPTER_HANDLE(WINAPI *CreateAdapterFn)(LPCWSTR, LPCWSTR, const GUID *);
    typedef ADAPTER_HANDLE(WINAPI *OpenAdapterFn)(LPCWSTR);
    typedef void(WINAPI *CloseAdapterFn)(ADAPTER_HANDLE);
    typedef void(WINAPI *GetAdapterLuidFn)(ADAPTER_HANDLE, NET_LUID *);
    typedef SESSION_HANDLE(WINAPI *StartSessionFn)(ADAPTER_HANDLE, DWORD);
    typedef void(WINAPI *EndSessionFn)(SESSION_HANDLE);
    typedef HANDLE(WINAPI *GetReadWaitEventFn)(SESSION_HANDLE);
    typedef BYTE *(WINAPI *ReceivePacketFn)(SESSION_HANDLE, DWORD *);
    typedef void(WINAPI *ReleaseReceivePacketFn)(SESSION_HANDLE, const BYTE *);
    typedef BYTE *(WINAPI *AllocateSendPacketFn)(SESSION_HANDLE, DWORD);
    typedef void(WINAPI *SendPacketFn)(SESSION_HANDLE, const BYTE *);

    HMODULE mod = nullptr;
    CreateAdapterFn create_adapter = nullptr;
    OpenAdapterFn open_adapter = nullptr;
    CloseAdapterFn close_adapter = nullptr;
    GetAdapterLuidFn get_adapter_luid = nullptr;
    StartSessionFn start_session = nullptr;
    EndSessionFn end_session = nullptr;
    GetReadWaitEventFn get_read_wait_event = nullptr;
    ReceivePacketFn receive_packet = nullptr;
    ReleaseReceivePacketFn release_receive_packet = nullptr;
    AllocateSendPacketFn allocate_send_packet = nullptr;
    SendPacketFn send_packet = nullptr;

    bool load(const std::string &dll_path, std::string *err_out) {
        mod = LoadLibraryA(dll_path.c_str());
        if (!mod) {
            if (err_out) {
                *err_out = "LoadLibraryA('" + dll_path + "') failed (err=" +
                           std::to_string(GetLastError()) + ")";
            }
            return false;
        }
        auto resolve = [this](const char *name) -> void * {
            return reinterpret_cast<void *>(GetProcAddress(mod, name));
        };
        create_adapter = reinterpret_cast<CreateAdapterFn>(resolve("WintunCreateAdapter"));
        open_adapter = reinterpret_cast<OpenAdapterFn>(resolve("WintunOpenAdapter"));
        close_adapter = reinterpret_cast<CloseAdapterFn>(resolve("WintunCloseAdapter"));
        get_adapter_luid = reinterpret_cast<GetAdapterLuidFn>(resolve("WintunGetAdapterLUID"));
        start_session = reinterpret_cast<StartSessionFn>(resolve("WintunStartSession"));
        end_session = reinterpret_cast<EndSessionFn>(resolve("WintunEndSession"));
        get_read_wait_event = reinterpret_cast<GetReadWaitEventFn>(resolve("WintunGetReadWaitEvent"));
        receive_packet = reinterpret_cast<ReceivePacketFn>(resolve("WintunReceivePacket"));
        release_receive_packet = reinterpret_cast<ReleaseReceivePacketFn>(resolve("WintunReleaseReceivePacket"));
        allocate_send_packet = reinterpret_cast<AllocateSendPacketFn>(resolve("WintunAllocateSendPacket"));
        send_packet = reinterpret_cast<SendPacketFn>(resolve("WintunSendPacket"));

        if (!create_adapter || !close_adapter || !get_adapter_luid ||
            !start_session || !end_session || !get_read_wait_event ||
            !receive_packet || !release_receive_packet ||
            !allocate_send_packet || !send_packet) {
            if (err_out) *err_out = "wintun.dll missing required exported symbols";
            FreeLibrary(mod);
            mod = nullptr;
            return false;
        }
        return true;
    }

    void unload() {
        if (mod) {
            FreeLibrary(mod);
            mod = nullptr;
        }
    }
};

bool configure_wintun_nic_ip_and_mtu(const WintunApi &api,
                                     WintunApi::ADAPTER_HANDLE adapter,
                                     const WintunNicConfig &nic,
                                     std::string *err_out) {
    HMODULE iphlp = LoadLibraryA("iphlpapi.dll");
    if (!iphlp) {
        if (err_out) *err_out = "LoadLibraryA('iphlpapi.dll') failed";
        return false;
    }
    using InitUnicastFn = VOID(NETIOAPI_API_ *)(PMIB_UNICASTIPADDRESS_ROW);
    using CreateUnicastFn = NETIO_STATUS(NETIOAPI_API_ *)(const MIB_UNICASTIPADDRESS_ROW *);
    using InitIpIfFn = VOID(NETIOAPI_API_ *)(PMIB_IPINTERFACE_ROW);
    using GetIpIfFn = NETIO_STATUS(NETIOAPI_API_ *)(PMIB_IPINTERFACE_ROW);
    using SetIpIfFn = NETIO_STATUS(NETIOAPI_API_ *)(PMIB_IPINTERFACE_ROW);

    auto pInitUnicast = reinterpret_cast<InitUnicastFn>(
        reinterpret_cast<void *>(GetProcAddress(iphlp, "InitializeUnicastIpAddressEntry")));
    auto pCreateUnicast = reinterpret_cast<CreateUnicastFn>(
        reinterpret_cast<void *>(GetProcAddress(iphlp, "CreateUnicastIpAddressEntry")));
    auto pInitIpIf = reinterpret_cast<InitIpIfFn>(
        reinterpret_cast<void *>(GetProcAddress(iphlp, "InitializeIpInterfaceEntry")));
    auto pGetIpIf = reinterpret_cast<GetIpIfFn>(
        reinterpret_cast<void *>(GetProcAddress(iphlp, "GetIpInterfaceEntry")));
    auto pSetIpIf = reinterpret_cast<SetIpIfFn>(
        reinterpret_cast<void *>(GetProcAddress(iphlp, "SetIpInterfaceEntry")));

    if (!pInitUnicast || !pCreateUnicast) {
        FreeLibrary(iphlp);
        if (err_out) *err_out = "iphlpapi.dll missing CreateUnicastIpAddressEntry";
        return false;
    }

    NET_LUID luid{};
    api.get_adapter_luid(adapter, &luid);

    MIB_UNICASTIPADDRESS_ROW ip_row{};
    pInitUnicast(&ip_row);
    ip_row.InterfaceLuid = luid;
    ip_row.Address.Ipv4.sin_family = AF_INET;
    ip_row.Address.Ipv4.sin_addr.S_un.S_un_b.s_b1 = static_cast<UCHAR>((nic.client_ipv4_host >> 24) & 0xFFu);
    ip_row.Address.Ipv4.sin_addr.S_un.S_un_b.s_b2 = static_cast<UCHAR>((nic.client_ipv4_host >> 16) & 0xFFu);
    ip_row.Address.Ipv4.sin_addr.S_un.S_un_b.s_b3 = static_cast<UCHAR>((nic.client_ipv4_host >> 8) & 0xFFu);
    ip_row.Address.Ipv4.sin_addr.S_un.S_un_b.s_b4 = static_cast<UCHAR>(nic.client_ipv4_host & 0xFFu);
    ip_row.OnLinkPrefixLength = nic.prefix_len;
    ip_row.DadState = IpDadStatePreferred;

    const DWORD rc = pCreateUnicast(&ip_row);
    if (rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS) {
        FreeLibrary(iphlp);
        if (err_out) {
            *err_out = "CreateUnicastIpAddressEntry failed for " + nic.adapter_name +
                       " (rc=" + std::to_string(rc) + ")";
        }
        return false;
    }

    if (pInitIpIf && pGetIpIf && pSetIpIf) {
        MIB_IPINTERFACE_ROW if_row{};
        pInitIpIf(&if_row);
        if_row.Family = AF_INET;
        if_row.InterfaceLuid = luid;
        if (pGetIpIf(&if_row) == NO_ERROR) {
            if_row.NlMtu = nic.mtu;
            if_row.SitePrefixLength = 0;
            pSetIpIf(&if_row);
        }
    }

    FreeLibrary(iphlp);
    return true;
}

bool file_exists_win(const std::string &path) {
    if (path.empty()) return false;
    const DWORD attr = GetFileAttributesA(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

#endif  // _WIN32

}  // namespace

bool parse_ipv4_host_order(const std::string &ip, uint32_t *out) noexcept {
    if (ip.empty()) return false;
    uint32_t accum = 0;
    int parts = 0;
    size_t pos = 0;
    while (pos < ip.size()) {
        size_t dot = ip.find('.', pos);
        const size_t end = (dot == std::string::npos) ? ip.size() : dot;
        const size_t seg_len = end - pos;
        if (seg_len == 0 || seg_len > 3) return false;
        uint32_t val = 0;
        for (size_t i = pos; i < end; ++i) {
            const unsigned char c = static_cast<unsigned char>(ip[i]);
            if (!std::isdigit(c)) return false;
            val = val * 10u + static_cast<uint32_t>(c - '0');
        }
        if (val > 255u) return false;
        accum = (accum << 8) | val;
        ++parts;
        if (dot == std::string::npos) break;
        pos = dot + 1;
        if (pos == ip.size()) return false;  // trailing dot
    }
    if (parts != 4) return false;
    if (out) *out = accum;
    return true;
}

std::string format_ipv4_host_order(uint32_t ip) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  static_cast<unsigned>((ip >> 24) & 0xFFu),
                  static_cast<unsigned>((ip >> 16) & 0xFFu),
                  static_cast<unsigned>((ip >> 8) & 0xFFu),
                  static_cast<unsigned>(ip & 0xFFu));
    return std::string(buf);
}

uint16_t compute_ipv4_checksum(const uint8_t *hdr, size_t len) noexcept {
    return fold_csum_be(sum_be16(hdr, len));
}

uint16_t compute_tcp_checksum(uint32_t src_ip_host,
                              uint32_t dst_ip_host,
                              const uint8_t *tcp_seg,
                              size_t len) noexcept {
    uint8_t pseudo[12];
    wr32_be(pseudo + 0, src_ip_host);
    wr32_be(pseudo + 4, dst_ip_host);
    pseudo[8] = 0;
    pseudo[9] = 6;
    wr16_be(pseudo + 10, static_cast<uint16_t>(len));
    return fold_csum_be(sum_be16(pseudo, 12) + sum_be16(tcp_seg, len));
}

std::vector<WintunNicConfig> plan_wintun_nics(const WintunTransportOptions &opts) {
    const uint32_t count = std::max<uint32_t>(1u, std::min<uint32_t>(opts.nic_count, 4u));
    const uint32_t mtu = std::max<uint32_t>(1500u, std::min<uint32_t>(opts.mtu, 9000u));
    std::vector<WintunNicConfig> out;
    out.reserve(count);
    for (uint32_t k = 0; k < count; ++k) {
        const uint8_t oct3 = static_cast<uint8_t>((static_cast<uint32_t>(opts.base_third_octet) + k) & 0xFFu);
        WintunNicConfig nic;
        nic.nic_index = k;
        nic.adapter_name = "PlyfsTun" + std::to_string(k);
        nic.client_ipv4_host = (10u << 24) | (255u << 16) | (static_cast<uint32_t>(oct3) << 8) | 1u;
        nic.server_ipv4_host = (10u << 24) | (255u << 16) | (static_cast<uint32_t>(oct3) << 8) | 2u;
        nic.client_ip = format_ipv4_host_order(nic.client_ipv4_host);
        nic.server_ip = format_ipv4_host_order(nic.server_ipv4_host);
        nic.prefix_len = 30;
        nic.mtu = mtu;
        out.push_back(std::move(nic));
    }
    return out;
}

std::string find_wintun_dll(const std::string &hint_path) {
#ifdef _WIN32
    if (!hint_path.empty() && file_exists_win(hint_path)) {
        return hint_path;
    }
    const char *env_path = std::getenv("PLYFS_WINTUN_DLL");
    if (env_path && *env_path && file_exists_win(env_path)) {
        return std::string(env_path);
    }
    // Check beside current executable.
    char exe_buf[MAX_PATH] = {};
    const DWORD exe_len = GetModuleFileNameA(nullptr, exe_buf, MAX_PATH);
    if (exe_len > 0 && exe_len < MAX_PATH) {
        std::string exe_dir(exe_buf, exe_len);
        const size_t slash = exe_dir.find_last_of("\\/");
        if (slash != std::string::npos) {
            const std::string beside = exe_dir.substr(0, slash + 1) + "wintun.dll";
            if (file_exists_win(beside)) return beside;
        }
    }
    // Check standard DLL search path.
    char found_buf[MAX_PATH] = {};
    const DWORD found_len = SearchPathA(nullptr, "wintun.dll", nullptr, MAX_PATH, found_buf, nullptr);
    if (found_len > 0 && found_len < MAX_PATH) {
        return std::string(found_buf, found_len);
    }
    // Check well-known signed Wintun installations.
    static constexpr const char *kWellKnown[] = {
        "C:\\Program Files\\Tailscale\\wintun.dll",
        "C:\\Program Files\\WireGuard\\wintun.dll",
    };
    for (const char *candidate : kWellKnown) {
        if (file_exists_win(candidate)) return std::string(candidate);
    }
    return {};
#else
    (void)hint_path;
    return {};
#endif
}

bool probe_wintun_available(const std::string &hint_path) {
    return !find_wintun_dll(hint_path).empty();
}

// ============================================================================
// FastLocalTcpEngine (Portable zero-lwIP IPv4/TCP -> SMB2/3 wire state machine)
// ============================================================================

void FastLocalTcpEngine::FastConn::compact_tx() {
    if (tx_base_off == tx_buf.size()) {
        tx_buf.clear();
        tx_base_off = 0;
        tx_sent_off = 0;
    } else if (tx_base_off >= 262144u) {
        const size_t rem = tx_buf.size() - tx_base_off;
        std::memmove(tx_buf.data(), tx_buf.data() + tx_base_off, rem);
        tx_buf.resize(rem);
        tx_sent_off -= tx_base_off;
        tx_base_off = 0;
    }
}

FastLocalTcpEngine::FastLocalTcpEngine(Smb3LoopbackServer *server,
                                       uint32_t server_ipv4_host,
                                       uint16_t smb_port,
                                       uint32_t mtu,
                                       uint32_t initial_isn,
                                       PacketSendFn send_fn)
    : server_(server),
      server_ip_(server_ipv4_host),
      smb_port_(smb_port),
      mtu_(std::max<uint32_t>(1500u, std::min<uint32_t>(mtu, 9000u))),
      next_isn_(initial_isn),
      send_fn_(std::move(send_fn)) {
    tx_scratch_.resize(mtu_);
}

FastLocalTcpEngine::FastConn *FastLocalTcpEngine::find_conn(uint32_t ip,
                                                            uint16_t port) noexcept {
    for (auto &c : conns_) {
        if (!c->closed && c->peer_ip == ip && c->peer_port == port) {
            return c.get();
        }
    }
    return nullptr;
}

bool FastLocalTcpEngine::send_tcp_seg(uint32_t dst_ip,
                                      uint16_t dst_port,
                                      uint32_t seq,
                                      uint32_t ack,
                                      uint8_t flags,
                                      uint16_t wnd,
                                      const uint8_t *payload,
                                      size_t payload_len,
                                      uint16_t syn_mss) {
    const size_t opt_len = syn_mss ? 8u : 0u;
    const size_t tcp_hdr_len = 20u + opt_len;
    const size_t tot_len = 20u + tcp_hdr_len + payload_len;
    if (tot_len > mtu_ || !send_fn_) return false;

    uint8_t *pkt = tx_scratch_.data();
    pkt[0] = 0x45;
    pkt[1] = 0x00;
    wr16_be(pkt + 2, static_cast<uint16_t>(tot_len));
    wr16_be(pkt + 4, ip_id_++);
    wr16_be(pkt + 6, 0x4000);
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[10] = 0;
    pkt[11] = 0;
    wr32_be(pkt + 12, server_ip_);
    wr32_be(pkt + 16, dst_ip);
    wr16_be(pkt + 10, compute_ipv4_checksum(pkt, 20));

    uint8_t *tcp = pkt + 20;
    wr16_be(tcp + 0, smb_port_);
    wr16_be(tcp + 2, dst_port);
    wr32_be(tcp + 4, seq);
    wr32_be(tcp + 8, ack);
    tcp[12] = static_cast<uint8_t>((tcp_hdr_len / 4u) << 4);
    tcp[13] = flags;
    wr16_be(tcp + 14, wnd);
    tcp[16] = 0;
    tcp[17] = 0;
    tcp[18] = 0;
    tcp[19] = 0;
    if (syn_mss) {
        tcp[20] = 2;
        tcp[21] = 4;
        wr16_be(tcp + 22, syn_mss);
        tcp[24] = 1;
        tcp[25] = 3;
        tcp[26] = 3;
        tcp[27] = 7;
    }
    if (payload_len > 0 && payload) {
        std::memcpy(tcp + tcp_hdr_len, payload, payload_len);
    }
    wr16_be(tcp + 16, compute_tcp_checksum(server_ip_, dst_ip, tcp, tcp_hdr_len + payload_len));

    if (!send_fn_(pkt, tot_len)) {
        tx_drops_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    tx_pkts_.fetch_add(1, std::memory_order_relaxed);
    return true;
}

void FastLocalTcpEngine::process_smb_frames(FastConn *c) {
    if (!server_) {
        c->closed = true;
        return;
    }
    size_t pos = 0;
    while (c->rx_buf.size() - pos >= 4u) {
        const uint32_t nb_len = (static_cast<uint32_t>(c->rx_buf[pos + 1]) << 16) |
                                (static_cast<uint32_t>(c->rx_buf[pos + 2]) << 8) |
                                static_cast<uint32_t>(c->rx_buf[pos + 3]);
        if (nb_len == 0 || nb_len > 16u * 1024u * 1024u) {
            c->closed = true;
            return;
        }
        if (c->rx_buf.size() - pos < 4u + nb_len) break;

        c->smb_reply.clear();
        c->smb_reply.resize(4u, 0);
        const bool ok = server_->process_wire_frame(
            c->rx_buf.data() + pos + 4u, nb_len, &c->smb_reply, &c->smb_sid, &c->smb_tid);
        pos += 4u + nb_len;
        smb_frames_.fetch_add(1, std::memory_order_relaxed);
        if (!ok) {
            c->closed = true;
            return;
        }
        if (c->smb_reply.size() > 4u) {
            const uint32_t rlen = static_cast<uint32_t>(c->smb_reply.size() - 4u);
            c->smb_reply[0] = 0x00;
            c->smb_reply[1] = static_cast<uint8_t>((rlen >> 16) & 0xFFu);
            c->smb_reply[2] = static_cast<uint8_t>((rlen >> 8) & 0xFFu);
            c->smb_reply[3] = static_cast<uint8_t>(rlen & 0xFFu);
            const size_t old_sz = c->tx_buf.size();
            c->tx_buf.resize(old_sz + c->smb_reply.size());
            std::memcpy(c->tx_buf.data() + old_sz, c->smb_reply.data(), c->smb_reply.size());
        }
    }
    if (pos > 0) {
        const size_t rem = c->rx_buf.size() - pos;
        if (rem > 0) {
            std::memmove(c->rx_buf.data(), c->rx_buf.data() + pos, rem);
        }
        c->rx_buf.resize(rem);
    }
}

bool FastLocalTcpEngine::flush_conn_tx(FastConn *c, uint64_t now_us) {
    if (!c->established || c->closed) return false;
    bool did_send = false;
    const size_t max_wnd = std::min<size_t>(
        std::max<size_t>(c->peer_wnd, c->peer_mss), kMaxInFlightBytes);
    size_t burst_sent = 0;

    while (c->tx_sent_off < c->tx_buf.size() && burst_sent < kMaxBurstBytes) {
        const size_t in_flight = c->tx_sent_off - c->tx_base_off;
        if (in_flight >= max_wnd) break;
        const size_t avail = c->tx_buf.size() - c->tx_sent_off;
        const size_t chunk = std::min<size_t>({avail, static_cast<size_t>(c->peer_mss), max_wnd - in_flight});
        if (chunk == 0) break;
        const uint8_t flags = kTcpAck | ((c->tx_sent_off + chunk == c->tx_buf.size()) ? kTcpPsh : 0);
        if (!send_tcp_seg(c->peer_ip, c->peer_port, c->snd_nxt, c->rcv_nxt, flags, 65535u,
                          c->tx_buf.data() + c->tx_sent_off, chunk)) {
            break;
        }
        c->snd_nxt += static_cast<uint32_t>(chunk);
        c->tx_sent_off += chunk;
        burst_sent += chunk;
        c->need_ack = false;
        did_send = true;
        if (in_flight == 0) c->last_progress_us = now_us;
    }

    if (c->need_ack) {
        if (send_tcp_seg(c->peer_ip, c->peer_port, c->snd_nxt, c->rcv_nxt, kTcpAck, 65535u, nullptr, 0)) {
            c->need_ack = false;
            did_send = true;
        }
    }
    return did_send;
}

void FastLocalTcpEngine::retransmit_una(FastConn *c, uint64_t now_us, bool is_fast) {
    if (c->tx_sent_off <= c->tx_base_off) return;
    const size_t seg_len = std::min<size_t>(c->tx_sent_off - c->tx_base_off, c->peer_mss);
    const uint8_t flags = kTcpAck | ((c->tx_base_off + seg_len == c->tx_buf.size()) ? kTcpPsh : 0);
    if (send_tcp_seg(c->peer_ip, c->peer_port, c->snd_una, c->rcv_nxt, flags, 65535u,
                     c->tx_buf.data() + c->tx_base_off, seg_len)) {
        c->last_progress_us = now_us;
        if (is_fast) {
            fast_retx_.fetch_add(1, std::memory_order_relaxed);
        } else {
            rto_retx_.fetch_add(1, std::memory_order_relaxed);
        }
    }
}

void FastLocalTcpEngine::on_rx_ipv4(const uint8_t *pkt, size_t len, uint64_t now_us) {
    rx_pkts_.fetch_add(1, std::memory_order_relaxed);
    if (!pkt || len < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6) return;
    const size_t ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4u;
    const uint16_t ip_tot_len = rd16_be(pkt + 2);
    if (ihl < 20 || ip_tot_len > len || ihl + 20 > ip_tot_len) return;

    const uint32_t src_ip = rd32_be(pkt + 12);
    const uint32_t dst_ip = rd32_be(pkt + 16);
    if (dst_ip != server_ip_) return;

    const uint8_t *tcp = pkt + ihl;
    const size_t tcp_len = ip_tot_len - ihl;
    const uint16_t src_port = rd16_be(tcp + 0);
    const uint16_t dst_port = rd16_be(tcp + 2);
    if (dst_port != smb_port_) return;

    const uint32_t seq = rd32_be(tcp + 4);
    const uint32_t ack = rd32_be(tcp + 8);
    const size_t doff = static_cast<size_t>(tcp[12] >> 4) * 4u;
    if (doff < 20 || doff > tcp_len) return;
    const uint8_t flags = tcp[13];
    const uint16_t raw_wnd = rd16_be(tcp + 14);
    const uint8_t *payload = tcp + doff;
    const size_t payload_len = tcp_len - doff;

    if (flags & kTcpRst) {
        if (FastConn *c = find_conn(src_ip, src_port)) c->closed = true;
        return;
    }

    if (flags & kTcpSyn) {
        if (FastConn *old = find_conn(src_ip, src_port)) old->closed = true;
        auto c = std::make_unique<FastConn>();
        c->peer_ip = src_ip;
        c->peer_port = src_port;
        const uint16_t local_mss = static_cast<uint16_t>(mtu_ - 40u);
        c->peer_mss = local_mss;
        if (doff > 20) parse_syn_options(tcp + 20, doff - 20, &c->peer_mss, &c->peer_wscale);
        if (c->peer_mss == 0 || c->peer_mss > local_mss) c->peer_mss = local_mss;
        c->peer_wnd = static_cast<uint32_t>(raw_wnd) << c->peer_wscale;
        c->rcv_nxt = seq + 1u;
        const uint32_t isn = next_isn_;
        next_isn_ += 0x01000000u;
        c->snd_una = isn;
        c->snd_nxt = isn + 1u;
        c->last_progress_us = now_us;
        c->rx_buf.reserve(128u * 1024u);
        c->tx_buf.reserve(2u * 1024u * 1024u);
        send_tcp_seg(src_ip, src_port, isn, c->rcv_nxt, kTcpSyn | kTcpAck, 65535u, nullptr, 0, local_mss);
        conns_.push_back(std::move(c));
        return;
    }

    FastConn *c = find_conn(src_ip, src_port);
    if (!c) {
        send_tcp_seg(src_ip, src_port, ack, seq + static_cast<uint32_t>(payload_len),
                     kTcpRst | kTcpAck, 0, nullptr, 0);
        return;
    }

    if (flags & kTcpAck) {
        c->peer_wnd = static_cast<uint32_t>(raw_wnd) << c->peer_wscale;
        if (!c->established) {
            if (ack == c->snd_nxt) {
                c->snd_una = ack;
                c->established = true;
                c->last_progress_us = now_us;
            }
        } else {
            const int32_t adv = static_cast<int32_t>(ack - c->snd_una);
            const size_t in_flight = c->tx_sent_off - c->tx_base_off;
            if (adv > 0 && static_cast<size_t>(adv) <= in_flight) {
                c->snd_una = ack;
                c->tx_base_off += static_cast<size_t>(adv);
                c->dup_acks = 0;
                c->last_progress_us = now_us;
                c->compact_tx();
            } else if (ack == c->snd_una && in_flight > 0 && payload_len == 0 && !(flags & kTcpFin)) {
                if (++c->dup_acks == 3) {
                    retransmit_una(c, now_us, true);
                }
            }
        }
    }

    if (payload_len > 0) {
        if (seq == c->rcv_nxt) {
            const size_t osz = c->rx_buf.size();
            c->rx_buf.resize(osz + payload_len);
            std::memcpy(c->rx_buf.data() + osz, payload, payload_len);
            c->rcv_nxt += static_cast<uint32_t>(payload_len);
            c->need_ack = true;
            while (!c->ooo_rx.empty()) {
                auto it = c->ooo_rx.find(c->rcv_nxt);
                if (it == c->ooo_rx.end()) break;
                const size_t o2 = c->rx_buf.size();
                c->rx_buf.resize(o2 + it->second.size());
                std::memcpy(c->rx_buf.data() + o2, it->second.data(), it->second.size());
                c->rcv_nxt += static_cast<uint32_t>(it->second.size());
                c->ooo_rx.erase(it);
            }
            process_smb_frames(c);
        } else if (static_cast<int32_t>(seq - c->rcv_nxt) > 0) {
            if (c->ooo_rx.size() < 64u) {
                c->ooo_rx[seq].assign(payload, payload + payload_len);
            }
            send_tcp_seg(c->peer_ip, c->peer_port, c->snd_nxt, c->rcv_nxt, kTcpAck, 65535u, nullptr, 0);
        } else {
            c->need_ack = true;
        }
    }

    if (flags & kTcpFin) {
        if (seq + static_cast<uint32_t>(payload_len) == c->rcv_nxt) {
            c->rcv_nxt += 1u;
            send_tcp_seg(c->peer_ip, c->peer_port, c->snd_nxt, c->rcv_nxt, kTcpFin | kTcpAck, 65535u, nullptr, 0);
            c->closed = true;
        }
    }
}

bool FastLocalTcpEngine::poll_tx_and_timers(uint64_t now_us) {
    bool did_work = false;
    for (auto &c : conns_) {
        if (!c->closed) {
            if (flush_conn_tx(c.get(), now_us)) did_work = true;
            if (c->established && !c->closed && c->tx_sent_off > c->tx_base_off &&
                now_us >= c->last_progress_us &&
                (now_us - c->last_progress_us) >= kRtoTimeoutUs) {
                retransmit_una(c.get(), now_us, false);
                did_work = true;
            }
        }
    }
    conns_.erase(
        std::remove_if(conns_.begin(), conns_.end(),
                       [](const std::unique_ptr<FastConn> &c) { return c->closed; }),
        conns_.end());
    return did_work;
}

WintunTransportStats FastLocalTcpEngine::stats() const noexcept {
    WintunTransportStats s;
    s.rx_packets = rx_pkts_.load(std::memory_order_relaxed);
    s.tx_packets = tx_pkts_.load(std::memory_order_relaxed);
    s.smb_frames = smb_frames_.load(std::memory_order_relaxed);
    s.tx_drops = tx_drops_.load(std::memory_order_relaxed);
    s.fast_retransmits = fast_retx_.load(std::memory_order_relaxed);
    s.rto_retransmits = rto_retx_.load(std::memory_order_relaxed);
    return s;
}

// ============================================================================
// Smb3WintunTransport (Windows Multi-NIC Wintun runtime + POSIX clean stub)
// ============================================================================

struct Smb3WintunTransport::Impl {
#ifdef _WIN32
    struct Worker {
        WintunNicConfig nic;
        WintunApi::ADAPTER_HANDLE adapter = nullptr;
        WintunApi::SESSION_HANDLE session = nullptr;
        std::unique_ptr<FastLocalTcpEngine> engine;
        std::thread thread;
    };

    WintunApi api;
    std::vector<std::unique_ptr<Worker>> workers;
    HMODULE winmm_mod = nullptr;
    bool timer_period_set = false;
#endif
};

Smb3WintunTransport::Smb3WintunTransport(Smb3LoopbackServer *server, WintunTransportOptions opts)
    : server_(server), opts_(std::move(opts)), nics_(plan_wintun_nics(opts_)) {}

Smb3WintunTransport::~Smb3WintunTransport() {
    stop();
}

bool Smb3WintunTransport::start() {
    if (running_.load(std::memory_order_acquire)) return true;
    last_error_.clear();
    if (!server_) {
        last_error_ = "Smb3WintunTransport requires a non-null Smb3LoopbackServer";
        return false;
    }

#ifdef _WIN32
    const std::string dll_path = find_wintun_dll(opts_.wintun_dll_path);
    if (dll_path.empty()) {
        last_error_ = "wintun.dll not found";
        return false;
    }

    auto impl = std::make_unique<Impl>();
    if (!impl->api.load(dll_path, &last_error_)) {
        return false;
    }

    // Request 1 ms timer resolution via dynamic winmm.dll (optional best-effort).
    impl->winmm_mod = LoadLibraryA("winmm.dll");
    if (impl->winmm_mod) {
        using TimeBeginFn = UINT(WINAPI *)(UINT);
        auto fnBegin = reinterpret_cast<TimeBeginFn>(
            reinterpret_cast<void *>(GetProcAddress(impl->winmm_mod, "timeBeginPeriod")));
        if (fnBegin && fnBegin(1) == 0) {
            impl->timer_period_set = true;
        }
    }

    LARGE_INTEGER qpc_freq{};
    QueryPerformanceFrequency(&qpc_freq);
    const double qpc_to_us = (qpc_freq.QuadPart > 0)
                                 ? (1000000.0 / static_cast<double>(qpc_freq.QuadPart))
                                 : 1.0;

    stop_requested_.store(false, std::memory_order_release);

    for (const auto &nic : nics_) {
        auto w = std::make_unique<Impl::Worker>();
        w->nic = nic;

        std::wstring wname(nic.adapter_name.begin(), nic.adapter_name.end());
        w->adapter = impl->api.create_adapter(wname.c_str(), L"PlyfsWintun", nullptr);
        if (!w->adapter) {
            last_error_ = "WintunCreateAdapter(" + nic.adapter_name + ") failed (err=" +
                          std::to_string(GetLastError()) + ")";
            impl_ = std::move(impl);
            stop();
            return false;
        }
        if (!configure_wintun_nic_ip_and_mtu(impl->api, w->adapter, nic, &last_error_)) {
            impl->api.close_adapter(w->adapter);
            w->adapter = nullptr;
            impl_ = std::move(impl);
            stop();
            return false;
        }
        w->session = impl->api.start_session(w->adapter, opts_.ring_capacity_bytes);
        if (!w->session) {
            last_error_ = "WintunStartSession(" + nic.adapter_name + ") failed (err=" +
                          std::to_string(GetLastError()) + ")";
            impl->api.close_adapter(w->adapter);
            w->adapter = nullptr;
            impl_ = std::move(impl);
            stop();
            return false;
        }

        WintunApi *api_ptr = &impl->api;
        WintunApi::SESSION_HANDLE sess = w->session;
        const uint32_t initial_isn = 0x10203040u + nic.nic_index * 0x10000000u;
        w->engine = std::make_unique<FastLocalTcpEngine>(
            server_,
            nic.server_ipv4_host,
            opts_.smb_port,
            nic.mtu,
            initial_isn,
            [api_ptr, sess](const uint8_t *pkt, size_t len) -> bool {
                BYTE *out = api_ptr->allocate_send_packet(sess, static_cast<DWORD>(len));
                if (!out) return false;
                std::memcpy(out, pkt, len);
                api_ptr->send_packet(sess, out);
                return true;
            });

        impl->workers.push_back(std::move(w));
    }

    impl_ = std::move(impl);
    running_.store(true, std::memory_order_release);

    for (auto &w : impl_->workers) {
        Impl::Worker *wp = w.get();
        WintunApi *api_ptr = &impl_->api;
        wp->thread = std::thread([this, wp, api_ptr, qpc_to_us]() {
            HANDLE read_evt = api_ptr->get_read_wait_event(wp->session);
            uint64_t last_work_us = 0;
            LARGE_INTEGER qpc{};
            QueryPerformanceCounter(&qpc);
            last_work_us = static_cast<uint64_t>(static_cast<double>(qpc.QuadPart) * qpc_to_us);

            while (!stop_requested_.load(std::memory_order_acquire)) {
                QueryPerformanceCounter(&qpc);
                const uint64_t now_us = static_cast<uint64_t>(static_cast<double>(qpc.QuadPart) * qpc_to_us);
                bool did_work = false;
                for (int batch = 0; batch < 32; ++batch) {
                    DWORD pkt_size = 0;
                    BYTE *pkt = api_ptr->receive_packet(wp->session, &pkt_size);
                    if (!pkt) break;
                    did_work = true;
                    wp->engine->on_rx_ipv4(pkt, static_cast<size_t>(pkt_size), now_us);
                    api_ptr->release_receive_packet(wp->session, pkt);
                }
                if (wp->engine->poll_tx_and_timers(now_us)) {
                    did_work = true;
                }
                if (did_work) {
                    last_work_us = now_us;
                } else if (now_us >= last_work_us && (now_us - last_work_us) < 1000ULL) {
                    SwitchToThread();
                } else {
                    WaitForSingleObject(read_evt, 2);
                }
            }
        });
    }
    return true;
#else
    last_error_ = "Wintun transport is only supported on Windows";
    return false;
#endif
}

void Smb3WintunTransport::stop() {
    stop_requested_.store(true, std::memory_order_release);
#ifdef _WIN32
    if (impl_) {
        for (auto &w : impl_->workers) {
            if (w->thread.joinable()) {
                w->thread.join();
            }
        }
        for (auto &w : impl_->workers) {
            if (w->session && impl_->api.end_session) {
                impl_->api.end_session(w->session);
                w->session = nullptr;
            }
            if (w->adapter && impl_->api.close_adapter) {
                impl_->api.close_adapter(w->adapter);
                w->adapter = nullptr;
            }
        }
        impl_->workers.clear();
        if (impl_->winmm_mod) {
            if (impl_->timer_period_set) {
                using TimeEndFn = UINT(WINAPI *)(UINT);
                auto fnEnd = reinterpret_cast<TimeEndFn>(
                    reinterpret_cast<void *>(GetProcAddress(impl_->winmm_mod, "timeEndPeriod")));
                if (fnEnd) fnEnd(1);
                impl_->timer_period_set = false;
            }
            FreeLibrary(impl_->winmm_mod);
            impl_->winmm_mod = nullptr;
        }
        impl_->api.unload();
        impl_.reset();
    }
#endif
    running_.store(false, std::memory_order_release);
}

WintunTransportStats Smb3WintunTransport::stats() const noexcept {
    WintunTransportStats total{};
#ifdef _WIN32
    if (impl_) {
        for (const auto &w : impl_->workers) {
            if (w->engine) {
                const auto s = w->engine->stats();
                total.rx_packets += s.rx_packets;
                total.tx_packets += s.tx_packets;
                total.smb_frames += s.smb_frames;
                total.tx_drops += s.tx_drops;
                total.fast_retransmits += s.fast_retransmits;
                total.rto_retransmits += s.rto_retransmits;
            }
        }
    }
#endif
    return total;
}

}  // namespace plyfs_smb3
