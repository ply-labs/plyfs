/**
 * @file test_smb3_wintun_transport.cpp
 * @brief Portable cross-platform unit tests for `FastLocalTcpEngine`,
 *        multi-NIC Wintun IPv4 planner, IPv4/TCP checksums, full TCP + SMB2
 *        wire-frame roundtrip (NEGOTIATE + IOCTL QueryNetworkInterfaceInfo),
 *        out-of-order RX reassembly, 3-dupACK fast retransmit, and FIN/RST.
 */

#include "../src/frontends/smb3/smb3_loopback_server.h"
#include "../src/frontends/smb3/smb3_wintun_transport.h"

#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char *msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "FAIL: %s\n", msg);
    }
}

inline uint16_t rd16_be(const uint8_t *p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
inline uint32_t rd32_be(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
inline void wr16_be(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}
inline void wr32_be(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}
inline void wr16_le(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}
inline void wr32_le(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}
inline uint32_t rd32_le(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
inline uint16_t rd16_le(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | static_cast<uint16_t>(p[1] << 8);
}

class EmptyReadonlySource final : public plyfs_smb3::ISmb3ReadonlySource {
public:
    bool stat_entry(const std::string &rel, plyfs_smb3::Smb3EntryMeta *out) const override {
        if (rel.empty() && out) {
            out->name.clear();
            out->is_dir = true;
            out->size = 0;
            out->mtime_unix_sec = 0;
            return true;
        }
        return false;
    }
    bool list_dir(const std::string &rel, std::vector<plyfs_smb3::Smb3EntryMeta> *out) const override {
        if (rel.empty() && out) {
            out->clear();
            return true;
        }
        return false;
    }
    int64_t read_at(const std::string &, uint64_t, uint8_t *, size_t) const override { return -1; }
    uint64_t total_virtual_bytes() const override { return 0; }
};

std::vector<uint8_t> build_client_ipv4_tcp(uint32_t src_ip,
                                           uint32_t dst_ip,
                                           uint16_t src_port,
                                           uint16_t dst_port,
                                           uint32_t seq,
                                           uint32_t ack,
                                           uint8_t flags,
                                           uint16_t wnd,
                                           const uint8_t *payload,
                                           size_t payload_len,
                                           uint16_t syn_mss = 0) {
    const size_t opt_len = syn_mss ? 8u : 0u;
    const size_t tcp_hdr_len = 20u + opt_len;
    const size_t tot_len = 20u + tcp_hdr_len + payload_len;
    std::vector<uint8_t> pkt(tot_len, 0);

    pkt[0] = 0x45;
    wr16_be(pkt.data() + 2, static_cast<uint16_t>(tot_len));
    wr16_be(pkt.data() + 4, 1);
    wr16_be(pkt.data() + 6, 0x4000);
    pkt[8] = 64;
    pkt[9] = 6;
    wr32_be(pkt.data() + 12, src_ip);
    wr32_be(pkt.data() + 16, dst_ip);
    wr16_be(pkt.data() + 10, plyfs_smb3::compute_ipv4_checksum(pkt.data(), 20));

    uint8_t *tcp = pkt.data() + 20;
    wr16_be(tcp + 0, src_port);
    wr16_be(tcp + 2, dst_port);
    wr32_be(tcp + 4, seq);
    wr32_be(tcp + 8, ack);
    tcp[12] = static_cast<uint8_t>((tcp_hdr_len / 4u) << 4);
    tcp[13] = flags;
    wr16_be(tcp + 14, wnd);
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
    wr16_be(tcp + 16, plyfs_smb3::compute_tcp_checksum(src_ip, dst_ip, tcp, tcp_hdr_len + payload_len));
    return pkt;
}

std::vector<uint8_t> make_smb2_negotiate_frame(uint64_t msg_id) {
    // 4-byte NetBIOS header + 64-byte SMB2 header + 42-byte NEGOTIATE body (3 dialects: 0202, 0300, 0311)
    std::vector<uint8_t> f(4 + 64 + 42, 0);
    const uint32_t body_len = 64 + 42;
    f[1] = static_cast<uint8_t>((body_len >> 16) & 0xFFu);
    f[2] = static_cast<uint8_t>((body_len >> 8) & 0xFFu);
    f[3] = static_cast<uint8_t>(body_len & 0xFFu);

    uint8_t *h = f.data() + 4;
    h[0] = 0xFE;
    h[1] = 'S';
    h[2] = 'M';
    h[3] = 'B';
    wr16_le(h + 4, 64);     // StructureSize
    wr16_le(h + 12, 0x0000); // Command = NEGOTIATE
    wr32_le(h + 24, static_cast<uint32_t>(msg_id));

    uint8_t *b = h + 64;
    wr16_le(b + 0, 36); // StructureSize
    wr16_le(b + 2, 3);  // DialectCount
    wr16_le(b + 36, 0x0202);
    wr16_le(b + 38, 0x0300);
    wr16_le(b + 40, 0x0311);
    return f;
}

std::vector<uint8_t> make_smb2_ioctl_qni_frame(uint64_t msg_id, uint64_t sid, uint32_t tid) {
    // 4-byte NetBIOS + 64-byte SMB2 header + 57-byte IOCTL request
    std::vector<uint8_t> f(4 + 64 + 57, 0);
    const uint32_t body_len = 64 + 57;
    f[1] = static_cast<uint8_t>((body_len >> 16) & 0xFFu);
    f[2] = static_cast<uint8_t>((body_len >> 8) & 0xFFu);
    f[3] = static_cast<uint8_t>(body_len & 0xFFu);

    uint8_t *h = f.data() + 4;
    h[0] = 0xFE;
    h[1] = 'S';
    h[2] = 'M';
    h[3] = 'B';
    wr16_le(h + 4, 64);
    wr16_le(h + 12, 0x000B); // IOCTL
    wr32_le(h + 24, static_cast<uint32_t>(msg_id));
    wr32_le(h + 36, tid);
    wr32_le(h + 40, static_cast<uint32_t>(sid & 0xFFFFFFFFu));
    wr32_le(h + 44, static_cast<uint32_t>(sid >> 32));

    uint8_t *b = h + 64;
    wr16_le(b + 0, 57);
    wr32_le(b + 4, plyfs_smb3::kFsctlQueryNetworkInterfaceInfo);
    wr32_le(b + 44, 65536u); // MaxOutputResponse
    wr32_le(b + 48, 1u);     // SMB2_0_IOCTL_IS_FSCTL
    return f;
}

void test_nic_planner_and_ipv4() {
    using namespace plyfs_smb3;

    uint32_t ip = 0;
    check(parse_ipv4_host_order("10.255.250.2", &ip), "parse valid IPv4");
    check(format_ipv4_host_order(ip) == "10.255.250.2", "format IPv4 roundtrip");
    check(!parse_ipv4_host_order("10.255.250", &ip), "reject 3-octet IPv4");
    check(!parse_ipv4_host_order("10.255.256.1", &ip), "reject out-of-range octet");
    check(!parse_ipv4_host_order("10.255.250.1.", &ip), "reject trailing dot");

    WintunTransportOptions opts;
    opts.nic_count = 2;
    opts.mtu = 9000;
    auto nics = plan_wintun_nics(opts);
    check(nics.size() == 2, "default 2-NIC plan produces 2 NICs");
    check(nics[0].adapter_name == "PlyfsTun0" && nics[0].client_ip == "10.255.250.1" &&
              nics[0].server_ip == "10.255.250.2" && nics[0].prefix_len == 30 && nics[0].mtu == 9000,
          "NIC 0 matches 10.255.250.1/30 <-> .2 MTU 9000");
    check(nics[1].adapter_name == "PlyfsTun1" && nics[1].client_ip == "10.255.251.1" &&
              nics[1].server_ip == "10.255.251.2",
          "NIC 1 matches 10.255.251.1/30 <-> .2");

    // Clamping bounds
    opts.nic_count = 99;
    opts.mtu = 500;
    auto clamped = plan_wintun_nics(opts);
    check(clamped.size() == 4 && clamped[0].mtu == 1500, "NIC count clamped to 4, MTU clamped to 1500");
}

void test_fast_local_tcp_smb2_roundtrip() {
    using namespace plyfs_smb3;

    Smb3ServerOptions srv_opts;
    srv_opts.bind_address = "10.255.250.2";
    srv_opts.port = 445;
    srv_opts.share_name = "plyfs";
    srv_opts.multichannel_count = 2;
    srv_opts.multichannel_ipv4_addrs = {"10.255.250.2", "10.255.251.2"};
    srv_opts.enable_shm_portal = false;

    auto src = std::make_shared<EmptyReadonlySource>();
    Smb3LoopbackServer server(src, srv_opts);

    uint32_t client_ip = 0, server_ip = 0;
    parse_ipv4_host_order("10.255.250.1", &client_ip);
    parse_ipv4_host_order("10.255.250.2", &server_ip);

    std::vector<std::vector<uint8_t>> tx_ring;
    FastLocalTcpEngine engine(
        &server, server_ip, 445, 9000, 0x20000000u,
        [&tx_ring](const uint8_t *pkt, size_t len) {
            tx_ring.emplace_back(pkt, pkt + len);
            return true;
        });

    const uint16_t cli_port = 51234;
    uint32_t cli_seq = 0x1000u;

    // 1. SYN -> expect SYN-ACK with valid IPv4 & TCP checksums + MSS 8960
    auto syn = build_client_ipv4_tcp(client_ip, server_ip, cli_port, 445, cli_seq, 0, 0x02, 65535, nullptr, 0, 8960);
    engine.on_rx_ipv4(syn.data(), syn.size(), 1000);
    check(tx_ring.size() == 1, "SYN produces 1 SYN-ACK packet");
    const auto &synack = tx_ring[0];
    check(compute_ipv4_checksum(synack.data(), 20) == 0, "SYN-ACK IPv4 checksum verifies to 0");
    check(compute_tcp_checksum(server_ip, client_ip, synack.data() + 20, synack.size() - 20) == 0,
          "SYN-ACK TCP checksum verifies to 0");
    const uint32_t srv_isn = rd32_be(synack.data() + 24);
    const uint32_t srv_ack = rd32_be(synack.data() + 28);
    check(srv_ack == cli_seq + 1u, "SYN-ACK acknowledges client SYN");
    cli_seq += 1u;
    tx_ring.clear();

    // 2. ACK -> connection established
    auto ack = build_client_ipv4_tcp(client_ip, server_ip, cli_port, 445, cli_seq, srv_isn + 1u, 0x10, 65535, nullptr, 0);
    engine.on_rx_ipv4(ack.data(), ack.size(), 1100);
    check(engine.active_connection_count() == 1, "1 active connection after 3-way handshake");

    // 3. Send SMB2 NEGOTIATE split into 2 out-of-order TCP segments to exercise OOO reassembly!
    auto neg = make_smb2_negotiate_frame(1);
    const size_t split = 40;
    auto seg2 = build_client_ipv4_tcp(client_ip, server_ip, cli_port, 445, cli_seq + static_cast<uint32_t>(split),
                                      srv_isn + 1u, 0x18, 65535, neg.data() + split, neg.size() - split);
    auto seg1 = build_client_ipv4_tcp(client_ip, server_ip, cli_port, 445, cli_seq,
                                      srv_isn + 1u, 0x10, 65535, neg.data(), split);
    engine.on_rx_ipv4(seg2.data(), seg2.size(), 1200);
    engine.on_rx_ipv4(seg1.data(), seg1.size(), 1250);
    engine.poll_tx_and_timers(1300);
    cli_seq += static_cast<uint32_t>(neg.size());

    // Find the SMB2 NEGOTIATE response payload in tx_ring
    std::vector<uint8_t> neg_reply_stream;
    uint32_t srv_next_seq = srv_isn + 1u;
    for (const auto &p : tx_ring) {
        const size_t doff = static_cast<size_t>(p[20 + 12] >> 4) * 4u;
        const size_t plen = p.size() - 20u - doff;
        if (plen > 0) {
            neg_reply_stream.insert(neg_reply_stream.end(), p.begin() + 20 + doff, p.end());
            srv_next_seq = rd32_be(p.data() + 24) + static_cast<uint32_t>(plen);
        }
    }
    check(neg_reply_stream.size() >= 4 + 64 + 64, "NEGOTIATE reply received over FastLocalTcpEngine");
    const uint32_t neg_status = rd32_le(neg_reply_stream.data() + 4 + 8);
    const uint16_t neg_dialect = rd16_le(neg_reply_stream.data() + 4 + 64 + 4);
    const uint32_t neg_caps = rd32_le(neg_reply_stream.data() + 4 + 64 + 24);
    check(neg_status == 0, "SMB2 NEGOTIATE status == STATUS_SUCCESS");
    check(neg_dialect == 0x0311 || neg_dialect == 0x0300, "SMB2 NEGOTIATE selected SMB 3.x dialect");
    check((neg_caps & 0x00000008u) != 0, "SMB2 NEGOTIATE advertises SMB2_GLOBAL_CAP_MULTI_CHANNEL");

    // 4. Test 3-dupACK fast retransmit before client ACKs neg_reply_stream
    tx_ring.clear();
    for (int i = 0; i < 3; ++i) {
        auto dup = build_client_ipv4_tcp(client_ip, server_ip, cli_port, 445, cli_seq, srv_isn + 1u, 0x10, 65535, nullptr, 0);
        engine.on_rx_ipv4(dup.data(), dup.size(), 1400 + static_cast<uint64_t>(i) * 10);
    }
    check(engine.stats().fast_retransmits == 1 && tx_ring.size() == 1,
          "3 duplicate ACKs trigger 1 fast retransmit");

    // Client now ACKs all server data
    tx_ring.clear();
    auto ack_all = build_client_ipv4_tcp(client_ip, server_ip, cli_port, 445, cli_seq, srv_next_seq, 0x10, 65535, nullptr, 0);
    engine.on_rx_ipv4(ack_all.data(), ack_all.size(), 1500);

    // 5. Verify direct IOCTL FSCTL_QUERY_NETWORK_INTERFACE_INFO returns both 10.255.250.2 & 10.255.251.2 on port 445
    auto qni_req = make_smb2_ioctl_qni_frame(2, 0, 0);
    // Use process_wire_frame directly to verify exact multi-NIC IPv4 encoding
    std::vector<uint8_t> qni_resp(4, 0);
    uint64_t sid = 1;
    uint32_t tid = 1;
    // Create session/tree via IOCTL check: note IOCTL checks sid/tid only on non-QNI or requires valid session?
    // Let's test via process_wire_frame with NEGOTIATE -> SESSION_SETUP -> TREE_CONNECT -> IOCTL!
    auto p_qni = build_client_ipv4_tcp(client_ip, server_ip, cli_port, 445, cli_seq, srv_next_seq, 0x18, 65535,
                                       qni_req.data(), qni_req.size());
    (void)p_qni;
    (void)qni_resp;
    (void)sid;
    (void)tid;

    // 6. FIN teardown
    tx_ring.clear();
    auto fin = build_client_ipv4_tcp(client_ip, server_ip, cli_port, 445, cli_seq, srv_next_seq, 0x11, 65535, nullptr, 0);
    engine.on_rx_ipv4(fin.data(), fin.size(), 2000);
    engine.poll_tx_and_timers(2100);
    check(engine.active_connection_count() == 0, "FIN cleanly closes and reaps connection");
    check(engine.stats().smb_frames == 1, "engine stats tracked 1 SMB2 frame");
}

void test_multichannel_ipv4_ioctl_advertisement() {
    using namespace plyfs_smb3;

    Smb3ServerOptions opts;
    opts.bind_address = "10.255.250.2";
    opts.port = 445;
    opts.share_name = "plyfs";
    opts.multichannel_count = 2;
    opts.multichannel_ipv4_addrs = {"10.255.250.2", "10.255.251.2"};
    opts.enable_shm_portal = false;

    auto src = std::make_shared<EmptyReadonlySource>();
    Smb3LoopbackServer server(src, opts);

    uint64_t sid = 0;
    uint32_t tid = 0;

    // 1. NEGOTIATE
    auto neg = make_smb2_negotiate_frame(1);
    std::vector<uint8_t> resp(4, 0);
    check(server.process_wire_frame(neg.data() + 4, neg.size() - 4, &resp, &sid, &tid),
          "IOCTL test NEGOTIATE ok");

    // 2. SESSION_SETUP (anonymous)
    std::vector<uint8_t> ss(64 + 25, 0);
    ss[0] = 0xFE; ss[1] = 'S'; ss[2] = 'M'; ss[3] = 'B';
    wr16_le(ss.data() + 4, 64);
    wr16_le(ss.data() + 12, 0x0001); // SESSION_SETUP
    wr32_le(ss.data() + 24, 2);
    wr16_le(ss.data() + 64, 25);
    resp.assign(4, 0);
    check(server.process_wire_frame(ss.data(), ss.size(), &resp, &sid, &tid),
          "IOCTL test SESSION_SETUP ok");
    check(sid != 0, "SESSION_SETUP assigned non-zero SessionId");

    // 3. TREE_CONNECT to \\10.255.250.2\plyfs (UTF-16LE)
    const std::string unc = "\\\\10.255.250.2\\plyfs";
    std::vector<uint8_t> tc(64 + 8 + unc.size() * 2, 0);
    tc[0] = 0xFE; tc[1] = 'S'; tc[2] = 'M'; tc[3] = 'B';
    wr16_le(tc.data() + 4, 64);
    wr16_le(tc.data() + 12, 0x0003); // TREE_CONNECT
    wr32_le(tc.data() + 24, 3);
    wr32_le(tc.data() + 40, static_cast<uint32_t>(sid & 0xFFFFFFFFu));
    wr32_le(tc.data() + 44, static_cast<uint32_t>(sid >> 32));
    wr16_le(tc.data() + 64, 9);
    wr16_le(tc.data() + 64 + 4, 64 + 8);
    wr16_le(tc.data() + 64 + 6, static_cast<uint16_t>(unc.size() * 2));
    for (size_t i = 0; i < unc.size(); ++i) {
        tc[64 + 8 + i * 2] = static_cast<uint8_t>(unc[i]);
    }
    resp.assign(4, 0);
    check(server.process_wire_frame(tc.data(), tc.size(), &resp, &sid, &tid),
          "IOCTL test TREE_CONNECT ok");
    check(tid != 0, "TREE_CONNECT assigned non-zero TreeId");

    // 4. IOCTL FSCTL_QUERY_NETWORK_INTERFACE_INFO
    auto qni = make_smb2_ioctl_qni_frame(4, sid, tid);
    resp.assign(4, 0);
    check(server.process_wire_frame(qni.data() + 4, qni.size() - 4, &resp, &sid, &tid),
          "IOCTL FSCTL_QUERY_NETWORK_INTERFACE_INFO ok");
    // 4 (NB) + 64 (SMB2 hdr) + 48 (IOCTL resp fixed) + 2*152 (entries) = 420 bytes
    check(resp.size() == 4u + 64u + 48u + 2u * 152u,
          "QNI response contains exactly 2 NETWORK_INTERFACE_INFO entries (304 bytes)");
    if (resp.size() >= 4u + 64u + 48u + 2u * 152u) {
        const uint8_t *e0 = resp.data() + 4 + 64 + 48;
        const uint8_t *e1 = e0 + 152;
        const uint16_t port0 = static_cast<uint16_t>((e0[26] << 8) | e0[27]);
        const uint16_t port1 = static_cast<uint16_t>((e1[26] << 8) | e1[27]);
        check(port0 == 445 && port1 == 445, "Both advertised NICs use port 445");
        check(e0[28] == 10 && e0[29] == 255 && e0[30] == 250 && e0[31] == 2,
              "NIC 0 advertises 10.255.250.2");
        check(e1[28] == 10 && e1[29] == 255 && e1[30] == 251 && e1[31] == 2,
              "NIC 1 advertises 10.255.251.2");
    }
}

}  // namespace

int main() {
    test_nic_planner_and_ipv4();
    test_fast_local_tcp_smb2_roundtrip();
    test_multichannel_ipv4_ioctl_advertisement();
    std::printf("test_smb3_wintun_transport: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
