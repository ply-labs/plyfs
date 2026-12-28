#include "broker/broker_core.h"
#include "broker/broker_protocol.h"

#include <cstdio>
#include <memory>
#include <set>
#include <string>
#include <vector>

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

class MockSmbMountOps final : public SmbMountOps {
public:
    bool mount_smb(const std::string&, uint16_t, const std::string&,
                   const std::string& drive, std::string& out_err) override {
        if (mounted.count(drive)) {
            out_err = "already mounted";
            return false;
        }
        mounted.insert(drive);
        ++mount_calls;
        return true;
    }
    bool unmount_smb(const std::string& drive, std::string& out_err) override {
        if (!mounted.erase(drive)) {
            out_err = "not mounted";
            return false;
        }
        ++unmount_calls;
        return true;
    }
    bool add_portproxy(const std::string& listen_ip, uint16_t listen_port,
                       const std::string& /*connect_ip*/, uint16_t /*connect_port*/,
                       std::string& out_err) override {
        const std::string k = listen_ip + ":" + std::to_string(listen_port);
        if (proxies.count(k)) { out_err = "proxy exists"; return false; }
        proxies.insert(k);
        ++proxy_add_calls;
        return true;
    }
    bool delete_portproxy(const std::string& listen_ip, uint16_t listen_port,
                          std::string& out_err) override {
        const std::string k = listen_ip + ":" + std::to_string(listen_port);
        if (!proxies.erase(k)) { out_err = "proxy missing"; return false; }
        ++proxy_del_calls;
        return true;
    }
    bool create_dir_symlink(const std::string& link_path, const std::string& /*target_unc*/,
                            std::string& out_err) override {
        if (symlinks.count(link_path)) { out_err = "symlink exists"; return false; }
        symlinks.insert(link_path);
        ++sym_add_calls;
        return true;
    }
    bool remove_dir_symlink(const std::string& link_path, std::string& out_err) override {
        if (!symlinks.erase(link_path)) { out_err = "symlink missing"; return false; }
        ++sym_del_calls;
        return true;
    }
    std::set<std::string> mounted;
    std::set<std::string> proxies;
    std::set<std::string> symlinks;
    int mount_calls = 0;
    int unmount_calls = 0;
    int proxy_add_calls = 0;
    int proxy_del_calls = 0;
    int sym_add_calls = 0;
    int sym_del_calls = 0;
};

void test_wire_codec_and_validators() {
    check(is_valid_capability_name("core.sys.ping"), "valid cap: core.sys.ping");
    check(is_valid_capability_name("ext.demo.echo_1"), "valid cap: ext.demo.echo_1");
    check(!is_valid_capability_name("single"), "invalid cap: single segment");
    check(!is_valid_capability_name("core..ping"), "invalid cap: double dot");
    check(!is_valid_capability_name("CORE.SYS"), "invalid cap: uppercase");

    check(is_loopback_ipv4("127.0.0.1"), "valid loopback: 127.0.0.1");
    check(is_loopback_ipv4("127.255.0.42"), "valid loopback: 127.255.0.42");
    check(!is_loopback_ipv4("192.168.1.1"), "reject LAN IP");
    check(!is_loopback_ipv4("0.0.0.0"), "reject 0.0.0.0");
    check(!is_loopback_ipv4("127.0.0.256"), "reject octet > 255");

    check(is_safe_share_name("plyfs_root-1.0"), "valid share name");
    check(!is_safe_share_name(".."), "reject dot-dot share");
    check(!is_safe_share_name("a/b"), "reject slash in share");

    check(is_safe_mount_drive("V:"), "allow V:");
    check(!is_safe_mount_drive("C:"), "block system drive C:");
    check(!is_safe_mount_drive("A:"), "block legacy drive A:");
    check(!is_safe_mount_drive("v:"), "reject lowercase drive");

    BrokerRequest req;
    req.cap = "core.smb.mount";
    req.req_id = "req-42";
    req.lease_pid = 12345;
    req.fields["bind_ip"] = "127.0.0.1";
    req.fields["note"] = "line1\nline2\\slash";

    std::vector<uint8_t> frame;
    check(encode_request(req, frame), "encode_request ok");
    BrokerRequest dec;
    check(decode_request(frame.data(), frame.size(), dec), "decode_request ok");
    check(dec.cap == req.cap && dec.req_id == req.req_id && dec.lease_pid == 12345,
          "decoded request header matches");
    check(dec.fields["note"] == "line1\nline2\\slash", "decoded escaped field matches");

    // Corrupt magic must fail-closed
    frame[4] = 'X';
    check(!decode_request(frame.data(), frame.size(), dec), "corrupt magic rejected");

    BrokerResponse resp;
    resp.ok = false;
    resp.code = "ERR_ACCESS_DENIED";
    resp.message = "admin required";
    resp.fields["detail"] = "sid_mismatch";
    std::vector<uint8_t> rframe;
    check(encode_response(resp, rframe), "encode_response ok");
    BrokerResponse rdec;
    check(decode_response(rframe.data(), rframe.size(), rdec), "decode_response ok");
    check(!rdec.ok && rdec.code == "ERR_ACCESS_DENIED" && rdec.fields["detail"] == "sid_mismatch",
          "decoded response matches");
}

void test_sid_isolation_and_lease_watchdog() {
    auto smb = std::make_shared<MockSmbMountOps>();
    BrokerRouter router(smb);

    CallerIdentity user_a{"S-1-5-21-1001", 2001, false};
    CallerIdentity user_b{"S-1-5-21-1002", 2002, false};
    CallerIdentity admin{"S-1-5-21-500", 500, true};

    // 1. Non-admin shutdown rejected, admin shutdown allowed
    BrokerRequest shut;
    shut.cap = "core.sys.shutdown";
    auto r1 = router.dispatch(user_a, shut);
    check(!r1.ok && r1.code == "ERR_ACCESS_DENIED", "non-admin shutdown denied");
    check(!router.shutdown_requested(), "shutdown_requested still false");

    // 2. Policy rejection for non-loopback IP and C: drive
    BrokerRequest bad_ip;
    bad_ip.cap = "core.smb.mount";
    bad_ip.fields = {{"bind_ip", "10.0.0.5"}, {"port", "4450"}, {"share", "data"}, {"drive", "V:"}};
    auto r_ip = router.dispatch(user_a, bad_ip);
    check(!r_ip.ok && r_ip.code == "ERR_POLICY_DENIED", "non-loopback SMB mount denied");

    BrokerRequest bad_drv = bad_ip;
    bad_drv.fields["bind_ip"] = "127.0.0.1";
    bad_drv.fields["drive"] = "C:";
    auto r_drv = router.dispatch(user_a, bad_drv);
    check(!r_drv.ok && r_drv.code == "ERR_POLICY_DENIED", "C: drive mount denied");

    // 3. Valid mount by user_a creates lease bound to user_a SID & pid 2001
    BrokerRequest mnt = bad_drv;
    mnt.fields["drive"] = "V:";
    auto r_mnt = router.dispatch(user_a, mnt);
    check(r_mnt.ok && smb->mount_calls == 1 && smb->mounted.count("V:") == 1,
          "user_a loopback SMB mount succeeded");

    // 4. SID isolation: user_b cannot see or unmount user_a's lease
    check(router.list_leases(user_a).size() == 1, "user_a sees 1 lease");
    check(router.list_leases(user_b).empty(), "user_b sees 0 leases");
    check(router.list_leases(admin).size() == 1, "admin sees 1 lease");

    BrokerRequest unmnt;
    unmnt.cap = "core.smb.unmount";
    unmnt.fields["drive"] = "V:";
    auto r_b_unmnt = router.dispatch(user_b, unmnt);
    check(!r_b_unmnt.ok && r_b_unmnt.code == "ERR_ACCESS_DENIED",
          "user_b denied unmounting user_a drive");
    check(smb->mounted.count("V:") == 1, "V: still mounted after denied unmount");

    // 5. Crash lease watchdog: reap_dead_pid(2001) automatically unmounts V:
    size_t reaped = router.reap_dead_pid(2001);
    check(reaped == 1 && smb->unmount_calls == 1 && smb->mounted.empty(),
          "crash lease watchdog automatically unmounted V:");
    check(router.list_leases(admin).empty(), "0 active leases after reap");

    // 6. Pluggable extension capability registration
    check(router.register_capability("ext.demo.echo", [](const CallerIdentity& c, const BrokerRequest& rq) {
              BrokerResponse resp;
              resp.ok = true;
              resp.fields["echo"] = rq.fields.count("msg") ? rq.fields.at("msg") : "";
              resp.fields["sid"] = c.sid;
              return resp;
          }),
          "register ext.demo.echo");

    BrokerRequest echo_req;
    echo_req.cap = "ext.demo.echo";
    echo_req.fields["msg"] = "hello-broker";
    auto r_echo = router.dispatch(user_b, echo_req);
    check(r_echo.ok && r_echo.fields["echo"] == "hello-broker" && r_echo.fields["sid"] == user_b.sid,
          "extension capability dispatched with verified caller SID");

    // 6b. Portproxy & directory symlink delegation + PID-crash lease auto-reap
    {
        BrokerRequest pp_bad;
        pp_bad.cap = "core.smb.portproxy_add";
        pp_bad.fields = {{"listen_ip", "127.0.0.2"}, {"listen_port", "8080"},
                         {"connect_ip", "127.0.0.1"}, {"connect_port", "14450"}};
        auto r_pbad = router.dispatch(user_a, pp_bad);
        check(!r_pbad.ok && r_pbad.code == "ERR_POLICY_DENIED", "portproxy non-445 listen_port denied");

        BrokerRequest pp_ok = pp_bad;
        pp_ok.fields["listen_port"] = "445";
        pp_ok.lease_pid = 3001;
        auto r_pok = router.dispatch(user_a, pp_ok);
        check(r_pok.ok && smb->proxy_add_calls == 1 && smb->proxies.count("127.0.0.2:445") == 1,
              "portproxy_add loopback:445 succeeded");

        BrokerRequest sym_bad;
        sym_bad.cap = "core.smb.symlink_create";
        sym_bad.fields = {{"link_path", "C:\\Temp\\..\\evil"}, {"target_unc", "\\\\127.0.0.2\\plyfs"}};
        auto r_sbad = router.dispatch(user_a, sym_bad);
        check(!r_sbad.ok && r_sbad.code == "ERR_POLICY_DENIED", "symlink traversal link_path denied");

        BrokerRequest sym_bad_unc;
        sym_bad_unc.cap = "core.smb.symlink_create";
        sym_bad_unc.fields = {{"link_path", "C:\\Temp\\plyfs_mnt"}, {"target_unc", "\\\\10.0.0.1\\share"}};
        auto r_sbad2 = router.dispatch(user_a, sym_bad_unc);
        check(!r_sbad2.ok && r_sbad2.code == "ERR_POLICY_DENIED", "symlink non-loopback target_unc denied");

        BrokerRequest sym_ok;
        sym_ok.cap = "core.smb.symlink_create";
        sym_ok.lease_pid = 3001;
        sym_ok.fields = {{"link_path", "C:\\Temp\\plyfs_mnt"}, {"target_unc", "\\\\127.0.0.2\\plyfs"}};
        auto r_sok = router.dispatch(user_a, sym_ok);
        check(r_sok.ok && smb->sym_add_calls == 1 && smb->symlinks.count("C:\\Temp\\plyfs_mnt") == 1,
              "symlink_create succeeded");

        // Crash of PID 3001 reaps BOTH portproxy and symlink leases automatically!
        size_t reaped_smb = router.reap_dead_pid(3001);
        check(reaped_smb == 2 && smb->proxies.empty() && smb->symlinks.empty(),
              "PID crash auto-reaped both portproxy and symlink leases");
    }

    // 7. Admin shutdown succeeds
    auto r_shut = router.dispatch(admin, shut);
    check(r_shut.ok && router.shutdown_requested(), "admin shutdown succeeded");
}

}  // namespace

int main() {
    test_wire_codec_and_validators();
    test_sid_isolation_and_lease_watchdog();
    std::printf("[SUMMARY] test_plyfs_broker: PASS=%d FAIL=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
