#include "smb3_loopback_server.h"

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

using namespace plyfs_smb3;

static int g_checks = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << "FAIL at line " << __LINE__ << ": " #cond << "\n";      \
            return 1;                                                            \
        }                                                                        \
        ++g_checks;                                                              \
    } while (0)

namespace {

/// Synthetic 16 GiB virtual tree (16 x 1 GiB deterministic files) with 0 bytes on disk.
class Synthetic16GiBSource : public ISmb3ReadonlySource {
public:
    static constexpr size_t kNumFiles = 16;
    static constexpr uint64_t kFileSize = 1024ULL * 1024ULL * 1024ULL;  // 1 GiB each

    bool stat_entry(const std::string &rel_path, Smb3EntryMeta *out) const override {
        if (rel_path.empty()) {
            out->name = "";
            out->is_dir = true;
            out->size = 0;
            return true;
        }
        int idx = parse_shard_idx(rel_path);
        if (idx >= 0) {
            out->name = rel_path;
            out->is_dir = false;
            out->size = kFileSize;
            return true;
        }
        if (rel_path == "readme.txt") {
            out->name = "readme.txt";
            out->is_dir = false;
            out->size = 16;
            return true;
        }
        return false;
    }

    bool list_dir(const std::string &rel_path, std::vector<Smb3EntryMeta> *out) const override {
        out->clear();
        if (!rel_path.empty()) return false;
        for (size_t i = 0; i < kNumFiles; ++i) {
            Smb3EntryMeta m;
            m.name = "shard_" + std::to_string(i) + ".bin";
            m.is_dir = false;
            m.size = kFileSize;
            out->push_back(std::move(m));
        }
        out->push_back({"readme.txt", false, 16, 0});
        return true;
    }

    int64_t read_at(const std::string &rel_path,
                    uint64_t offset,
                    uint8_t *buf,
                    size_t len) const override {
        if (rel_path == "readme.txt") {
            static const char kReadme[] = "ORIGINAL_README\n";
            if (offset >= 16) return 0;
            size_t avail = std::min<size_t>(len, 16 - static_cast<size_t>(offset));
            std::memcpy(buf, kReadme + offset, avail);
            return static_cast<int64_t>(avail);
        }
        int idx = parse_shard_idx(rel_path);
        if (idx < 0) return -1;
        if (offset >= kFileSize) return 0;
        size_t avail = static_cast<size_t>(std::min<uint64_t>(len, kFileSize - offset));
        for (size_t i = 0; i < avail; ++i) {
            buf[i] = static_cast<uint8_t>(((offset + i) ^ static_cast<uint64_t>(idx * 37 + 11)) & 0xFFu);
        }
        return static_cast<int64_t>(avail);
    }

    uint64_t total_virtual_bytes() const override {
        return kNumFiles * kFileSize + 16;
    }

private:
    static int parse_shard_idx(const std::string &rel) {
        if (rel.rfind("shard_", 0) != 0 || rel.size() < 11 || rel.substr(rel.size() - 4) != ".bin") {
            return -1;
        }
        int v = std::atoi(rel.substr(6, rel.size() - 10).c_str());
        return (v >= 0 && v < static_cast<int>(kNumFiles)) ? v : -1;
    }
};

void wr16(std::vector<uint8_t> &v, size_t off, uint16_t val) {
    v[off] = static_cast<uint8_t>(val & 0xFFu);
    v[off + 1] = static_cast<uint8_t>((val >> 8) & 0xFFu);
}
void wr32(std::vector<uint8_t> &v, size_t off, uint32_t val) {
    v[off] = static_cast<uint8_t>(val & 0xFFu);
    v[off + 1] = static_cast<uint8_t>((val >> 8) & 0xFFu);
    v[off + 2] = static_cast<uint8_t>((val >> 16) & 0xFFu);
    v[off + 3] = static_cast<uint8_t>((val >> 24) & 0xFFu);
}
void wr64(std::vector<uint8_t> &v, size_t off, uint64_t val) {
    wr32(v, off, static_cast<uint32_t>(val & 0xFFFFFFFFu));
    wr32(v, off + 4, static_cast<uint32_t>(val >> 32));
}
uint16_t rd16(const uint8_t *p) { return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8); }
uint32_t rd32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t rd64(const uint8_t *p) {
    return static_cast<uint64_t>(rd32(p)) | (static_cast<uint64_t>(rd32(p + 4)) << 32);
}

std::vector<uint8_t> to_utf16le(const std::string &s) {
    std::vector<uint8_t> out(s.size() * 2, 0);
    for (size_t i = 0; i < s.size(); ++i) out[i * 2] = static_cast<uint8_t>(s[i]);
    return out;
}

class MiniSmb2Client {
public:
    bool connect_to(const std::string &ip, uint16_t port) {
        sock_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (sock_ < 0) return false;
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        ::inet_pton(AF_INET, ip.c_str(), &addr.sin_addr);
        return ::connect(sock_, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0;
    }
    ~MiniSmb2Client() {
        if (sock_ >= 0) ::close(sock_);
    }

    std::vector<uint8_t> make_req(uint16_t cmd, size_t body_len) {
        std::vector<uint8_t> f(64 + body_len, 0);
        f[0] = 0xFE; f[1] = 'S'; f[2] = 'M'; f[3] = 'B';
        wr16(f, 4, 64);
        wr16(f, 12, cmd);
        wr16(f, 14, 1);
        wr64(f, 24, next_mid_++);
        wr32(f, 36, tree_id_);
        wr64(f, 40, session_id_);
        return f;
    }

    bool roundtrip(const std::vector<uint8_t> &req, std::vector<uint8_t> *reply, uint32_t *status_out) {
        uint32_t n = static_cast<uint32_t>(req.size());
        uint8_t nb[4] = {0, static_cast<uint8_t>((n >> 16) & 0xFF),
                         static_cast<uint8_t>((n >> 8) & 0xFF), static_cast<uint8_t>(n & 0xFF)};
        if (::send(sock_, nb, 4, 0) != 4) return false;
        size_t sent = 0;
        while (sent < req.size()) {
            ssize_t r = ::send(sock_, req.data() + sent, req.size() - sent, 0);
            if (r <= 0) return false;
            sent += static_cast<size_t>(r);
        }
        uint8_t rnb[4]{};
        size_t got = 0;
        while (got < 4) {
            ssize_t r = ::recv(sock_, rnb + got, 4 - got, 0);
            if (r <= 0) return false;
            got += static_cast<size_t>(r);
        }
        uint32_t rlen = (static_cast<uint32_t>(rnb[1]) << 16) |
                        (static_cast<uint32_t>(rnb[2]) << 8) | static_cast<uint32_t>(rnb[3]);
        reply->resize(rlen);
        got = 0;
        while (got < rlen) {
            ssize_t r = ::recv(sock_, reply->data() + got, rlen - got, 0);
            if (r <= 0) return false;
            got += static_cast<size_t>(r);
        }
        if (status_out) *status_out = rd32(reply->data() + 8);
        return true;
    }

    bool handshake(const std::string &share_unc, uint16_t *dialect_out) {
        // 1. NEGOTIATE (propose 0x0302, 0x0311)
        auto neg = make_req(0x0000, 40);
        wr16(neg, 64, 36);
        wr16(neg, 66, 2);
        wr16(neg, 100, 0x0302);
        wr16(neg, 102, 0x0311);
        std::vector<uint8_t> rep;
        uint32_t st = 1;
        if (!roundtrip(neg, &rep, &st) || st != 0) return false;
        if (dialect_out) *dialect_out = rd16(rep.data() + 68);

        // 2. SESSION_SETUP
        auto ss = make_req(0x0001, 24);
        wr16(ss, 64, 25);
        if (!roundtrip(ss, &rep, &st) || st != 0) return false;
        session_id_ = rd64(rep.data() + 40);

        // 3. TREE_CONNECT
        auto unc16 = to_utf16le(share_unc);
        auto tc = make_req(0x0003, 8 + unc16.size());
        wr16(tc, 64, 9);
        wr16(tc, 68, 72);
        wr16(tc, 70, static_cast<uint16_t>(unc16.size()));
        std::memcpy(tc.data() + 72, unc16.data(), unc16.size());
        if (!roundtrip(tc, &rep, &st) || st != 0) return false;
        tree_id_ = rd32(rep.data() + 36);
        return tree_id_ != 0 && session_id_ != 0;
    }

    uint32_t create_file(const std::string &path, uint32_t disposition, uint64_t *fid_out, uint64_t *eof_out = nullptr) {
        auto p16 = to_utf16le(path);
        auto req = make_req(0x0005, 56 + p16.size());
        wr16(req, 64, 57);
        wr32(req, 100, disposition);
        wr16(req, 108, 120);
        wr16(req, 110, static_cast<uint16_t>(p16.size()));
        if (!p16.empty()) std::memcpy(req.data() + 120, p16.data(), p16.size());
        std::vector<uint8_t> rep;
        uint32_t st = 1;
        if (!roundtrip(req, &rep, &st)) return 0xFFFFFFFFu;
        if (st == 0 && rep.size() >= 152) {
            if (eof_out) *eof_out = rd64(rep.data() + 112);
            if (fid_out) *fid_out = rd64(rep.data() + 128);
        }
        return st;
    }

    uint32_t read_file(uint64_t fid, uint64_t offset, uint32_t len, std::vector<uint8_t> *data_out) {
        auto req = make_req(0x0008, 48);
        wr16(req, 64, 49);
        wr32(req, 68, len);
        wr64(req, 72, offset);
        wr64(req, 80, fid);
        wr64(req, 88, fid);
        std::vector<uint8_t> rep;
        uint32_t st = 1;
        if (!roundtrip(req, &rep, &st)) return 0xFFFFFFFFu;
        if (st == 0 && rep.size() >= 80) {
            uint8_t doff = rep[66];
            uint32_t dlen = rd32(rep.data() + 68);
            if (data_out && doff + dlen <= rep.size()) {
                data_out->assign(rep.begin() + doff, rep.begin() + doff + dlen);
            }
        }
        return st;
    }

    uint32_t write_file(uint64_t fid, uint64_t offset, const std::string &payload) {
        auto req = make_req(0x0009, 48 + payload.size());
        wr16(req, 64, 49);
        wr16(req, 66, 112);
        wr32(req, 68, static_cast<uint32_t>(payload.size()));
        wr64(req, 72, offset);
        wr64(req, 80, fid);
        wr64(req, 88, fid);
        std::memcpy(req.data() + 112, payload.data(), payload.size());
        std::vector<uint8_t> rep;
        uint32_t st = 1;
        if (!roundtrip(req, &rep, &st)) return 0xFFFFFFFFu;
        return st;
    }

    uint32_t close_file(uint64_t fid) {
        auto req = make_req(0x0006, 24);
        wr16(req, 64, 24);
        wr64(req, 72, fid);
        wr64(req, 80, fid);
        std::vector<uint8_t> rep;
        uint32_t st = 1;
        if (!roundtrip(req, &rep, &st)) return 0xFFFFFFFFu;
        return st;
    }

    uint32_t query_dir(uint64_t fid, std::vector<uint8_t> *out) {
        auto req = make_req(0x000E, 32);
        wr16(req, 64, 33);
        req[66] = 0x25;
        wr64(req, 72, fid);
        wr64(req, 80, fid);
        std::vector<uint8_t> rep;
        uint32_t st = 1;
        if (!roundtrip(req, &rep, &st)) return 0xFFFFFFFFu;
        if (st == 0 && out && rep.size() >= 72) {
            uint16_t off = rd16(rep.data() + 66);
            uint32_t len = rd32(rep.data() + 68);
            if (off + len <= rep.size()) out->assign(rep.begin() + off, rep.begin() + off + len);
        }
        return st;
    }

private:
    int sock_ = -1;
    uint64_t next_mid_ = 0;
    uint64_t session_id_ = 0;
    uint32_t tree_id_ = 0;
};

}  // namespace

int main() {
    auto src = std::make_shared<Synthetic16GiBSource>();
    CHECK(src->total_virtual_bytes() >= 16ULL * 1024ULL * 1024ULL * 1024ULL);

    // 1. Path traversal guardrail
    {
        std::string out;
        CHECK(!Smb3LoopbackServer::normalize_rel_path("..\\..\\etc\\passwd", &out));
        CHECK(Smb3LoopbackServer::normalize_rel_path("\\dir\\sub\\file.bin", &out) && out == "dir/sub/file.bin");
    }

    // 2. CoW-enabled loopback SMB 3.1.1 server serving 16 GiB virtual tree with 0 B local hydration
    {
        Smb3ServerOptions opts;
        opts.bind_address = "127.0.0.1";
        opts.port = 0;
        opts.share_name = "plyfs";
        opts.read_only = false;

        Smb3LoopbackServer srv(src, opts);
        CHECK(srv.start());
        CHECK(srv.port() > 0);

        MiniSmb2Client cli;
        CHECK(cli.connect_to("127.0.0.1", srv.port()));

        uint16_t dialect = 0;
        CHECK(cli.handshake("\\\\127.0.0.1\\plyfs", &dialect));
        CHECK(dialect == 0x0311);  // Negotiated SMB 3.1.1

        // Open 1 GiB virtual shard #7 and read at 700 MiB offset -> 0 B CoW hydration
        uint64_t fid = 0, eof = 0;
        CHECK(cli.create_file("shard_7.bin", 1, &fid, &eof) == 0);
        CHECK(eof == Synthetic16GiBSource::kFileSize);

        constexpr uint64_t kOff = 700ULL * 1024ULL * 1024ULL + 123;
        std::vector<uint8_t> got;
        CHECK(cli.read_file(fid, kOff, 4096, &got) == 0);
        CHECK(got.size() == 4096);
        for (size_t i = 0; i < got.size(); ++i) {
            uint8_t expect = static_cast<uint8_t>(((kOff + i) ^ static_cast<uint64_t>(7 * 37 + 11)) & 0xFFu);
            CHECK(got[i] == expect);
        }
        CHECK(cli.close_file(fid) == 0);
        CHECK(srv.stats().cow_bytes_used == 0);  // Zero local hydration!

        // Reject traversal over wire
        CHECK(cli.create_file("..\\secret.txt", 1, &fid) == 0xC0000033u);

        // Enumerate root directory
        CHECK(cli.create_file("", 1, &fid) == 0);
        std::vector<uint8_t> dir_bytes;
        CHECK(cli.query_dir(fid, &dir_bytes) == 0 && !dir_bytes.empty());
        CHECK(cli.query_dir(fid, &dir_bytes) == 0x80000006u);  // STATUS_NO_MORE_FILES
        CHECK(cli.close_file(fid) == 0);

        // CoW overwrite readme.txt + verify isolation + atomic rollback_cow()
        CHECK(cli.create_file("readme.txt", 5 /* OVERWRITE_IF */, &fid) == 0);
        CHECK(cli.write_file(fid, 0, "COW_MUTATED_DATA") == 0);
        CHECK(cli.read_file(fid, 0, 16, &got) == 0);
        CHECK(std::string(got.begin(), got.end()) == "COW_MUTATED_DATA");
        CHECK(cli.close_file(fid) == 0);
        CHECK(srv.stats().cow_bytes_used == 16);

        srv.rollback_cow();
        CHECK(srv.stats().cow_bytes_used == 0);

        // Read readme.txt again -> restored to original read-only backing
        CHECK(cli.create_file("readme.txt", 1, &fid) == 0);
        CHECK(cli.read_file(fid, 0, 16, &got) == 0);
        CHECK(std::string(got.begin(), got.end()) == "ORIGINAL_README\n");
        CHECK(cli.close_file(fid) == 0);

        srv.stop();
    }

    // 3. Read-only mode rejects writes with STATUS_MEDIA_WRITE_PROTECTED
    {
        Smb3ServerOptions opts;
        opts.read_only = true;
        Smb3LoopbackServer srv(src, opts);
        CHECK(srv.start());

        MiniSmb2Client cli;
        CHECK(cli.connect_to("127.0.0.1", srv.port()));
        CHECK(cli.handshake("\\\\127.0.0.1\\plyfs", nullptr));

        uint64_t fid = 0;
        CHECK(cli.create_file("newfile.txt", 2 /* FILE_CREATE */, &fid) == 0xC00000A2u);
        CHECK(cli.create_file("readme.txt", 1, &fid) == 0);
        CHECK(cli.write_file(fid, 0, "NOPE") == 0xC00000A2u);
        CHECK(cli.close_file(fid) == 0);

        srv.stop();
    }

    std::cout << "test_smb3_loopback: ALL " << g_checks << " CHECKS PASSED\n";
    return 0;
}
