#include "smb3_loopback_server.h"

#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace plyfs_smb3;

static std::atomic<int> g_checks{0};
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << "FAIL at line " << __LINE__ << ": " #cond << "\n";      \
            return 1;                                                            \
        }                                                                        \
        g_checks.fetch_add(1, std::memory_order_relaxed);                        \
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
        size_t avail = std::min<size_t>(len, static_cast<size_t>(kFileSize - offset));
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

    std::vector<uint8_t> make_req(uint16_t cmd, size_t body_len, uint32_t flags = 0) {
        std::vector<uint8_t> f(64 + body_len, 0);
        f[0] = 0xFE; f[1] = 'S'; f[2] = 'M'; f[3] = 'B';
        wr16(f, 4, 64);
        wr16(f, 12, cmd);
        wr16(f, 14, 1);
        wr32(f, 16, flags);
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

    bool handshake(const std::string &share_unc,
                   uint16_t *dialect_out,
                   uint32_t *caps_out = nullptr,
                   uint32_t *max_read_out = nullptr) {
        auto neg = make_req(0x0000, 40);
        wr16(neg, 64, 36);
        wr16(neg, 66, 2);
        wr16(neg, 100, 0x0302);
        wr16(neg, 102, 0x0311);
        std::vector<uint8_t> rep;
        uint32_t st = 1;
        if (!roundtrip(neg, &rep, &st) || st != 0) return false;
        if (dialect_out) *dialect_out = rd16(rep.data() + 68);
        if (caps_out) *caps_out = rd32(rep.data() + 88);
        if (max_read_out) *max_read_out = rd32(rep.data() + 96);

        auto ss = make_req(0x0001, 24);
        wr16(ss, 64, 25);
        if (!roundtrip(ss, &rep, &st) || st != 0) return false;
        session_id_ = rd64(rep.data() + 40);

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

    uint32_t create_file(const std::string &path, uint32_t disposition, uint64_t *fid_out, uint64_t *eof_out = nullptr, uint32_t create_opts = 0) {
        auto p16 = to_utf16le(path);
        auto req = make_req(0x0005, 56 + p16.size());
        wr16(req, 64, 57);
        wr32(req, 100, disposition);
        wr32(req, 104, create_opts);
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

    uint32_t create_with_lease_v2(const std::string &path,
                                  uint32_t req_lease_state,
                                  uint64_t *fid_out,
                                  uint8_t *oplock_out,
                                  uint32_t *granted_lease_out) {
        auto p16 = to_utf16le(path);
        auto req = make_req(0x0005, 56 + p16.size());
        wr16(req, 64, 57);
        req[67] = 0xFF;
        wr32(req, 100, 1);
        wr16(req, 108, 120);
        wr16(req, 110, static_cast<uint16_t>(p16.size()));
        if (!p16.empty()) std::memcpy(req.data() + 120, p16.data(), p16.size());

        while ((req.size() & 7u) != 0) req.push_back(0);
        uint32_t ctx_off = static_cast<uint32_t>(req.size());
        const uint32_t ctx_len = 24 + 52;
        req.resize(ctx_off + ctx_len, 0);
        wr32(req, 112, ctx_off);
        wr32(req, 116, ctx_len);

        wr16(req, ctx_off + 4, 16);
        wr16(req, ctx_off + 6, 4);
        wr16(req, ctx_off + 10, 24);
        wr32(req, ctx_off + 12, 52);
        std::memcpy(req.data() + ctx_off + 16, "RqLs", 4);
        for (int i = 0; i < 16; ++i) req[ctx_off + 24 + i] = static_cast<uint8_t>(0xA0 + i);
        wr32(req, ctx_off + 24 + 16, req_lease_state);

        std::vector<uint8_t> rep;
        uint32_t st = 1;
        if (!roundtrip(req, &rep, &st)) return 0xFFFFFFFFu;
        if (st == 0 && rep.size() >= 152) {
            if (oplock_out) *oplock_out = rep[66];
            if (fid_out) *fid_out = rd64(rep.data() + 128);
            uint32_t rctx_off = rd32(rep.data() + 144);
            uint32_t rctx_len = rd32(rep.data() + 148);
            if (granted_lease_out && rctx_off > 0 && rctx_off + rctx_len <= rep.size() && rctx_len >= 76) {
                uint16_t doff = rd16(rep.data() + rctx_off + 10);
                *granted_lease_out = rd32(rep.data() + rctx_off + doff + 16);
            }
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

    uint32_t query_info(uint64_t fid, uint8_t info_type, uint8_t info_class, std::vector<uint8_t> *out, uint32_t max_out = 65536u) {
        auto req = make_req(0x0010, 40);
        wr16(req, 64, 41);
        req[66] = info_type;
        req[67] = info_class;
        wr32(req, 68, max_out);
        wr64(req, 88, fid);
        wr64(req, 96, fid);
        std::vector<uint8_t> rep;
        uint32_t st = 1;
        if (!roundtrip(req, &rep, &st)) return 0xFFFFFFFFu;
        if ((st == 0 || st == 0x80000005u) && out && rep.size() >= 72) {
            uint16_t off = rd16(rep.data() + 66);
            uint32_t len = rd32(rep.data() + 68);
            if (off + len <= rep.size()) out->assign(rep.begin() + off, rep.begin() + off + len);
        }
        return st;
    }

    uint32_t set_info_rename(uint64_t fid, const std::string &dst_name, bool replace_if_exists) {
        auto n16 = to_utf16le(dst_name);
        std::vector<uint8_t> payload(20u + n16.size(), 0);
        payload[0] = replace_if_exists ? 1 : 0;
        wr32(payload, 16, static_cast<uint32_t>(n16.size()));
        if (!n16.empty()) std::memcpy(payload.data() + 20u, n16.data(), n16.size());
        auto req = make_req(0x0011, 32u + payload.size());
        wr16(req, 64, 33);
        req[66] = 1;  // File
        req[67] = 10; // FileRenameInformation
        wr32(req, 68, static_cast<uint32_t>(payload.size()));
        wr16(req, 72, 96);
        wr64(req, 80, fid);
        wr64(req, 88, fid);
        std::memcpy(req.data() + 96, payload.data(), payload.size());
        std::vector<uint8_t> rep;
        uint32_t st = 1;
        if (!roundtrip(req, &rep, &st)) return 0xFFFFFFFFu;
        return st;
    }

    uint32_t set_info(uint64_t fid, uint8_t info_type, uint8_t info_class, const std::vector<uint8_t> &buf) {
        auto req = make_req(0x0011, 32 + buf.size());
        wr16(req, 64, 33);
        req[66] = info_type;
        req[67] = info_class;
        wr32(req, 68, static_cast<uint32_t>(buf.size()));
        wr16(req, 72, 96);
        wr64(req, 80, fid);
        wr64(req, 88, fid);
        if (!buf.empty()) std::memcpy(req.data() + 96, buf.data(), buf.size());
        std::vector<uint8_t> rep;
        uint32_t st = 1;
        if (!roundtrip(req, &rep, &st)) return 0xFFFFFFFFu;
        return st;
    }

    uint32_t query_dir_ex(uint64_t fid, uint8_t info_class, uint8_t flags, const std::string &pat, std::vector<uint8_t> *out) {
        auto p16 = to_utf16le(pat);
        auto req = make_req(0x000E, 32 + p16.size());
        wr16(req, 64, 33);
        req[66] = info_class;
        req[67] = flags;
        wr64(req, 72, fid);
        wr64(req, 80, fid);
        wr16(req, 88, 96);
        wr16(req, 90, static_cast<uint16_t>(p16.size()));
        wr32(req, 92, 65536u);
        if (!p16.empty()) std::memcpy(req.data() + 96, p16.data(), p16.size());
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

    uint32_t ioctl(uint32_t ctl_code,
                   uint64_t fid,
                   const std::vector<uint8_t> &in_data,
                   std::vector<uint8_t> *out_data) {
        auto req = make_req(0x000B, 56 + in_data.size());
        wr16(req, 64, 57);
        wr32(req, 68, ctl_code);
        wr64(req, 72, fid);
        wr64(req, 80, fid);
        wr32(req, 88, 120);
        wr32(req, 92, static_cast<uint32_t>(in_data.size()));
        wr32(req, 104, 65536);
        if (!in_data.empty()) std::memcpy(req.data() + 120, in_data.data(), in_data.size());
        std::vector<uint8_t> rep;
        uint32_t st = 1;
        if (!roundtrip(req, &rep, &st)) return 0xFFFFFFFFu;
        if (st == 0 && out_data && rep.size() >= 112) {
            uint32_t out_off = rd32(rep.data() + 96);
            uint32_t out_len = rd32(rep.data() + 100);
            if (out_off + out_len <= rep.size()) {
                out_data->assign(rep.begin() + out_off, rep.begin() + out_off + out_len);
            }
        }
        return st;
    }

    bool compound_open_stat_read_close(const std::string &path,
                                       uint32_t read_len,
                                       uint32_t *st_create,
                                       uint32_t *st_qinfo,
                                       uint32_t *st_read,
                                       uint32_t *st_close,
                                       std::vector<uint8_t> *read_out) {
        auto p16 = to_utf16le(path);
        auto p1 = make_req(0x0005, 56 + p16.size(), 0);
        wr16(p1, 64, 57);
        wr32(p1, 100, 1);
        wr16(p1, 108, 120);
        wr16(p1, 110, static_cast<uint16_t>(p16.size()));
        if (!p16.empty()) std::memcpy(p1.data() + 120, p16.data(), p16.size());

        constexpr uint32_t kRelated = 0x00000004u;
        constexpr uint64_t kSentinel = 0xFFFFFFFFFFFFFFFFULL;

        auto p2 = make_req(0x0010, 40, kRelated);
        wr16(p2, 64, 41);
        p2[66] = 1;
        p2[67] = 5;
        wr64(p2, 88, kSentinel);
        wr64(p2, 96, kSentinel);

        auto p3 = make_req(0x0008, 48, kRelated);
        wr16(p3, 64, 49);
        wr32(p3, 68, read_len);
        wr64(p3, 72, 0);
        wr64(p3, 80, kSentinel);
        wr64(p3, 88, kSentinel);

        auto p4 = make_req(0x0006, 24, kRelated);
        wr16(p4, 64, 24);
        wr64(p4, 72, kSentinel);
        wr64(p4, 80, kSentinel);

        auto append_pdu = [](std::vector<uint8_t> &frame, const std::vector<uint8_t> &pdu, bool has_next) {
            size_t start = frame.size();
            frame.insert(frame.end(), pdu.begin(), pdu.end());
            if (has_next) {
                while ((frame.size() & 7u) != 0) frame.push_back(0);
                wr32(frame, start + 20, static_cast<uint32_t>(frame.size() - start));
            }
        };

        std::vector<uint8_t> compound;
        append_pdu(compound, p1, true);
        append_pdu(compound, p2, true);
        append_pdu(compound, p3, true);
        append_pdu(compound, p4, false);

        std::vector<uint8_t> rep;
        if (!roundtrip(compound, &rep, nullptr)) return false;

        size_t off = 0;
        std::vector<size_t> offs;
        while (off + 64 <= rep.size()) {
            offs.push_back(off);
            uint32_t next = rd32(rep.data() + off + 20);
            if (next == 0) break;
            off += next;
        }
        if (offs.size() != 4) return false;
        if (st_create) *st_create = rd32(rep.data() + offs[0] + 8);
        if (st_qinfo) *st_qinfo = rd32(rep.data() + offs[1] + 8);
        if (st_read) *st_read = rd32(rep.data() + offs[2] + 8);
        if (st_close) *st_close = rd32(rep.data() + offs[3] + 8);
        if (read_out && rd32(rep.data() + offs[2] + 8) == 0) {
            size_t rbase = offs[2];
            uint8_t doff = rep[rbase + 66];
            uint32_t dlen = rd32(rep.data() + rbase + 68);
            if (rbase + doff + dlen <= rep.size()) {
                read_out->assign(rep.begin() + rbase + doff, rep.begin() + rbase + doff + dlen);
            }
        }
        return true;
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

    // 2. CoW-enabled loopback SMB 3.1.1 server + Phase 7.5 + Phase 7.6 tests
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
        uint32_t caps = 0;
        uint32_t max_read = 0;
        CHECK(cli.handshake("\\\\127.0.0.1\\plyfs", &dialect, &caps, &max_read));
        CHECK(dialect == 0x0311);
        CHECK((caps & 0x0000002Eu) == 0x0000002Eu);
        CHECK(max_read == 4u * 1024u * 1024u);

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
        CHECK(srv.stats().cow_bytes_used == 0);

        CHECK(cli.create_file("..\\secret.txt", 1, &fid) == 0xC0000033u);

        CHECK(cli.create_file("", 1, &fid) == 0);
        std::vector<uint8_t> dir_bytes;
        CHECK(cli.query_dir(fid, &dir_bytes) == 0 && !dir_bytes.empty());
        CHECK(cli.query_dir(fid, &dir_bytes) == 0x80000006u);
        CHECK(cli.close_file(fid) == 0);

        CHECK(cli.create_file("readme.txt", 5, &fid) == 0);
        CHECK(cli.write_file(fid, 0, "COW_MUTATED_DATA") == 0);
        CHECK(cli.read_file(fid, 0, 16, &got) == 0);
        CHECK(std::string(got.begin(), got.end()) == "COW_MUTATED_DATA");
        CHECK(cli.close_file(fid) == 0);
        CHECK(srv.stats().cow_bytes_used == 16);

        srv.rollback_cow();
        CHECK(srv.stats().cow_bytes_used == 0);

        CHECK(cli.create_file("readme.txt", 1, &fid) == 0);
        CHECK(cli.read_file(fid, 0, 16, &got) == 0);
        CHECK(std::string(got.begin(), got.end()) == "ORIGINAL_README\n");
        CHECK(cli.close_file(fid) == 0);

        // 2b. Lease V2 (RWH / RH)
        uint8_t oplock = 0;
        uint32_t granted = 0;
        CHECK(cli.create_with_lease_v2("readme.txt", 0x07u, &fid, &oplock, &granted) == 0);
        CHECK(oplock == 0xFF && granted == 0x07u);
        CHECK(cli.close_file(fid) == 0);

        oplock = 0; granted = 0;
        CHECK(cli.create_with_lease_v2("", 0x07u, &fid, &oplock, &granted) == 0);
        CHECK(oplock == 0xFF && granted == 0x03u);
        CHECK(cli.close_file(fid) == 0);
        CHECK(srv.stats().leases_granted >= 2);

        // 2c. Related Compounding
        uint32_t sc = 1, sq = 1, sr = 1, scl = 1;
        got.clear();
        CHECK(cli.compound_open_stat_read_close("readme.txt", 16, &sc, &sq, &sr, &scl, &got));
        CHECK(sc == 0 && sq == 0 && sr == 0 && scl == 0);
        CHECK(std::string(got.begin(), got.end()) == "ORIGINAL_README\n");
        CHECK(srv.stats().compound_chains_served >= 1);

        CHECK(cli.compound_open_stat_read_close("does_not_exist.txt", 16, &sc, &sq, &sr, &scl, nullptr));
        CHECK(sc == 0xC0000034u && sq == 0xC0000034u && sr == 0xC0000034u && scl == 0xC0000034u);

        // 2d. SMB2 IOCTL (Multichannel + Reflink + Stats + Rollback)
        std::vector<uint8_t> ioctl_out;
        CHECK(cli.ioctl(kFsctlQueryNetworkInterfaceInfo, 0, {}, &ioctl_out) == 0);
        CHECK(ioctl_out.size() == 4u * 152u);
        CHECK(rd32(ioctl_out.data() + 8) == 0x00000001u);

        uint64_t src_fid = 0, dst_fid = 0;
        CHECK(cli.create_file("readme.txt", 1, &src_fid) == 0);
        CHECK(cli.create_file("cloned.txt", 2, &dst_fid) == 0);
        std::vector<uint8_t> dup_in(40, 0);
        wr64(dup_in, 0, src_fid);
        wr64(dup_in, 8, src_fid);
        wr64(dup_in, 32, 16);
        CHECK(cli.ioctl(kFsctlDuplicateExtentsToFile, dst_fid, dup_in, &ioctl_out) == 0);
        CHECK(cli.read_file(dst_fid, 0, 16, &got) == 0);
        CHECK(std::string(got.begin(), got.end()) == "ORIGINAL_README\n");
        CHECK(cli.close_file(src_fid) == 0);
        CHECK(cli.close_file(dst_fid) == 0);
        CHECK(srv.stats().reflink_bytes_cloned == 16);

        CHECK(cli.ioctl(kFsctlPlyfsQueryStats, 0, {}, &ioctl_out) == 0);
        CHECK(ioctl_out.size() == 48u);
        CHECK(rd64(ioctl_out.data() + 24) == 16);

        CHECK(cli.ioctl(kFsctlPlyfsCowRollback, 0, {}, &ioctl_out) == 0);
        CHECK(ioctl_out.size() == 16u && rd64(ioctl_out.data() + 0) == 16);
        CHECK(srv.stats().cow_bytes_used == 0);
        CHECK(cli.create_file("cloned.txt", 1, &fid) == 0xC0000034u);

        // 2e. Phase 7.6: Virtual .plyfs/portal manifest + FSCTL_PLYFS_QUERY_PORTAL SHM Fast-Path
        CHECK(cli.create_file(".plyfs\\portal", 1, &fid, &eof) == 0);
        CHECK(eof > 0);
        CHECK(cli.read_file(fid, 0, static_cast<uint32_t>(eof), &got) == 0);
        std::string manifest(got.begin(), got.end());
        CHECK(manifest.find("protocol=plyfs-smb3-portal/1") != std::string::npos);
        CHECK(manifest.find("ioctl_query_portal=0x0009C003") != std::string::npos);
        CHECK(cli.close_file(fid) == 0);

        CHECK(cli.create_file("readme.txt", 1, &fid) == 0);
        CHECK(cli.ioctl(kFsctlPlyfsQueryPortal, fid, {}, &ioctl_out) == 0);
        CHECK(ioctl_out.size() > 44u);
        CHECK(std::memcmp(ioctl_out.data(), "PLYSHM01", 8) == 0);
        CHECK(rd32(ioctl_out.data() + 8) == kSmb3PortalVersion);
        CHECK(rd32(ioctl_out.data() + 12) == kSmb3PortalAlignment);
        uint64_t p_off = rd64(ioctl_out.data() + 16);
        uint64_t p_sz = rd64(ioctl_out.data() + 24);
        uint32_t name_len = rd32(ioctl_out.data() + 40);
        CHECK(p_off == kSmb3PortalDataOffset && p_sz == 16 && 44u + name_len == ioctl_out.size());
        std::string shm_name(reinterpret_cast<const char *>(ioctl_out.data() + 44u), name_len);

        // Map OS-named SHM directly from client side and verify 64 KiB aligned data
        int shm_fd = ::shm_open(shm_name.c_str(), O_RDONLY, 0);
        CHECK(shm_fd >= 0);
        size_t map_sz = static_cast<size_t>(p_off + 65536u);
        void *mptr = ::mmap(nullptr, map_sz, PROT_READ, MAP_SHARED, shm_fd, 0);
        ::close(shm_fd);
        CHECK(mptr != MAP_FAILED);
        const uint8_t *mp = static_cast<const uint8_t *>(mptr);
        CHECK(std::memcmp(mp, "PLYSHM01", 8) == 0);
        CHECK(std::string(reinterpret_cast<const char *>(mp + p_off), p_sz) == "ORIGINAL_README\n");
        ::munmap(mptr, map_sz);
        CHECK(cli.close_file(fid) == 0);
        CHECK(srv.stats().portal_grants >= 1);

        // 2f. Phase 7.6: 4-thread concurrent Multichannel read stress
        std::atomic<int> mc_errors{0};
        std::vector<std::thread> workers;
        for (int ch = 0; ch < 4; ++ch) {
            workers.emplace_back([&, ch]() {
                MiniSmb2Client wcli;
                if (!wcli.connect_to("127.0.0.1", srv.port()) ||
                    !wcli.handshake("\\\\127.0.0.1\\plyfs", nullptr)) {
                    mc_errors.fetch_add(1);
                    return;
                }
                uint64_t wfid = 0;
                std::string fname = "shard_" + std::to_string(ch) + ".bin";
                if (wcli.create_file(fname, 1, &wfid) != 0) { mc_errors.fetch_add(1); return; }
                std::vector<uint8_t> buf;
                for (int r = 0; r < 16; ++r) {
                    uint64_t off = static_cast<uint64_t>(r) * 65536ULL + static_cast<uint64_t>(ch) * 4096ULL;
                    if (wcli.read_file(wfid, off, 4096, &buf) != 0 || buf.size() != 4096) {
                        mc_errors.fetch_add(1);
                        break;
                    }
                    uint8_t expect0 = static_cast<uint8_t>((off ^ static_cast<uint64_t>(ch * 37 + 11)) & 0xFFu);
                    if (buf[0] != expect0) { mc_errors.fetch_add(1); break; }
                }
                wcli.close_file(wfid);
            });
        }
        for (auto &w : workers) w.join();
        CHECK(mc_errors.load() == 0);

        srv.stop();

        // Verify stop() cleanly unlinked the SHM segment (zero /dev/shm leak!)
        int gone_fd = ::shm_open(shm_name.c_str(), O_RDONLY, 0);
        CHECK(gone_fd < 0 && errno == ENOENT);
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
        CHECK(cli.create_file("newfile.txt", 2, &fid) == 0xC00000A2u);
        CHECK(cli.create_file("readme.txt", 1, &fid) == 0);
        CHECK(cli.write_file(fid, 0, "NOPE") == 0xC00000A2u);
        CHECK(cli.close_file(fid) == 0);

        srv.stop();
    }

    // 4. HostDirReadonlySource lock-free LRU handle pool stress (max_open_handles = 2 across 5 files)
    {
        namespace fs = std::filesystem;
        fs::path tmp = fs::temp_directory_path() / ("plyfs_smb3_lru_" + std::to_string(::getpid()));
        std::error_code ec;
        fs::remove_all(tmp, ec);
        fs::create_directories(tmp, ec);
        for (int i = 0; i < 5; ++i) {
            std::ofstream out(tmp / ("f" + std::to_string(i) + ".txt"), std::ios::binary);
            out << "FILE_CONTENT_" << i << "_OK";
        }
        HostDirReadonlySource host_src(tmp.string(), /*max_open_handles=*/2);
        uint8_t buf[32]{};
        for (int round = 0; round < 3; ++round) {
            for (int i = 0; i < 5; ++i) {
                int64_t n = host_src.read_at("f" + std::to_string(i) + ".txt", 0, buf, sizeof(buf));
                std::string expect = "FILE_CONTENT_" + std::to_string(i) + "_OK";
                CHECK(n == static_cast<int64_t>(expect.size()));
                CHECK(std::string(reinterpret_cast<char *>(buf), static_cast<size_t>(n)) == expect);
            }
        }
        // 5. Phase 8: Zero-Copy Direct Portal (PLYDIR01), sendfile() wire read,
        //    SHM Lock-Free Ring (PLYRNG01), and FSCTL_PLYFS_PREFETCH_HINTS
        {
            std::vector<uint8_t> big(256u * 1024u);
            for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<uint8_t>((i * 131u + 7u) & 0xFFu);
            {
                std::ofstream out(tmp / "big_ro.bin", std::ios::binary);
                out.write(reinterpret_cast<const char *>(big.data()), static_cast<std::streamsize>(big.size()));
            }
            auto hsrc = std::make_shared<HostDirReadonlySource>(tmp.string(), 16);
            Smb3ServerOptions popts;
            popts.read_only = false;
            popts.enable_shm_portal = true;
            popts.enable_zero_copy_wire = true;
            popts.zero_copy_wire_threshold = 65536u;
            Smb3LoopbackServer psrv(hsrc, popts);
            CHECK(psrv.start());

            MiniSmb2Client pcli;
            CHECK(pcli.connect_to("127.0.0.1", psrv.port()));
            CHECK(pcli.handshake("\\\\127.0.0.1\\plyfs", nullptr));

            // 5a. Tech 2: sendfile() zero-copy wire read (>= 64 KiB)
            uint64_t bfid = 0;
            CHECK(pcli.create_file("big_ro.bin", 1, &bfid) == 0);
            std::vector<uint8_t> got_big;
            CHECK(pcli.read_file(bfid, 0, static_cast<uint32_t>(big.size()), &got_big) == 0);
            CHECK(got_big == big);
            CHECK(psrv.stats().zero_copy_wire_bytes == big.size());

            // 5b. Tech 1: PLYDIR01 Zero-Copy Direct Portal
            std::vector<uint8_t> req_dir(4, 0);
            wr32(req_dir, 0, kPortalReqDirectBacking);
            std::vector<uint8_t> dir_out;
            CHECK(pcli.ioctl(kFsctlPlyfsQueryPortal, bfid, req_dir, &dir_out) == 0);
            CHECK(dir_out.size() > 56u);
            CHECK(std::memcmp(dir_out.data(), "PLYDIR01", 8) == 0);
            uint64_t d_sz = rd64(dir_out.data() + 24);
            uint32_t d_plen = rd32(dir_out.data() + 52);
            CHECK(d_sz == big.size() && 56u + d_plen == dir_out.size());
            std::string d_path(reinterpret_cast<const char *>(dir_out.data() + 56u), d_plen);
            int dfd = ::open(d_path.c_str(), O_RDONLY);
            CHECK(dfd >= 0);
            void *dmap = ::mmap(nullptr, static_cast<size_t>(d_sz), PROT_READ, MAP_SHARED, dfd, 0);
            ::close(dfd);
            CHECK(dmap != MAP_FAILED);
            CHECK(std::memcmp(dmap, big.data(), big.size()) == 0);
            ::munmap(dmap, static_cast<size_t>(d_sz));
            CHECK(psrv.stats().direct_portal_grants >= 1);

            // 5c. Tech 4: FSCTL_PLYFS_PREFETCH_HINTS
            std::vector<uint8_t> pf_in(8u + 16u, 0);
            wr32(pf_in, 0, 1u);
            wr64(pf_in, 8, 0ULL);
            wr32(pf_in, 16, 65536u);
            wr32(pf_in, 20, 1u);
            std::vector<uint8_t> pf_out;
            CHECK(pcli.ioctl(kFsctlPlyfsPrefetchHints, bfid, pf_in, &pf_out) == 0);
            CHECK(pf_out.size() == 16u && rd32(pf_out.data() + 0) == 1u && rd64(pf_out.data() + 8) == 65536ULL);
            CHECK(psrv.stats().prefetch_hints_accepted >= 1);
            CHECK(pcli.close_file(bfid) == 0);

            // 5d. Tech 3: SHM Lock-Free SQ/CQ Ring-Buffer (PLYRNG01)
            std::vector<uint8_t> ring_out;
            CHECK(pcli.ioctl(kFsctlPlyfsOpenRing, 0, {}, &ring_out) == 0);
            CHECK(ring_out.size() > 44u && std::memcmp(ring_out.data(), "PLYRNG01", 8) == 0);
            uint32_t r_entries = rd32(ring_out.data() + 12);
            uint64_t r_doff = rd64(ring_out.data() + 16);
            uint64_t r_dcap = rd64(ring_out.data() + 24);
            uint32_t r_nlen = rd32(ring_out.data() + 40);
            std::string r_name(reinterpret_cast<const char *>(ring_out.data() + 44u), r_nlen);
            int rfd = ::shm_open(r_name.c_str(), O_RDWR, 0);
            CHECK(rfd >= 0);
            size_t r_tot = static_cast<size_t>(r_doff + r_dcap);
            void *rmap = ::mmap(nullptr, r_tot, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
            ::close(rfd);
            CHECK(rmap != MAP_FAILED);

            auto *rbase = static_cast<uint8_t *>(rmap);
            auto *rhdr = reinterpret_cast<ShmRingHeader *>(rbase);
            auto *sqes = reinterpret_cast<ShmRingSqe *>(rbase + kSmb3RingSqOffset);
            auto *cqes = reinterpret_cast<ShmRingCqe *>(rbase + kSmb3RingSqOffset + r_entries * sizeof(ShmRingSqe));
            uint8_t *arena = rbase + r_doff;
            const uint32_t rmask = r_entries - 1u;

            auto ring_call = [&](const ShmRingSqe &sqe) -> ShmRingCqe {
                uint32_t t = rhdr->sq_tail.load(std::memory_order_relaxed);
                uint32_t ch = rhdr->cq_head.load(std::memory_order_relaxed);
                sqes[t & rmask] = sqe;
                rhdr->sq_tail.store(t + 1u, std::memory_order_release);
                while (rhdr->cq_tail.load(std::memory_order_acquire) == ch) {}
                ShmRingCqe cqe = cqes[ch & rmask];
                rhdr->cq_head.store(ch + 1u, std::memory_order_release);
                return cqe;
            };

            // PING
            ShmRingSqe s{};
            s.user_data = 101;
            s.opcode = kRingOpPing;
            ShmRingCqe c = ring_call(s);
            CHECK(c.user_data == 101 && c.status == 0);

            // STAT big_ro.bin
            const std::string pstr = "big_ro.bin";
            std::memcpy(arena, pstr.data(), pstr.size());
            s = ShmRingSqe{};
            s.user_data = 102;
            s.opcode = kRingOpStat;
            s.shm_path_off = 0;
            s.path_len = static_cast<uint16_t>(pstr.size());
            c = ring_call(s);
            CHECK(c.user_data == 102 && c.status == 0 && c.file_size == big.size());

            // READ_INTO_SHM 4096 bytes at offset 4096
            s = ShmRingSqe{};
            s.user_data = 103;
            s.opcode = kRingOpReadIntoShm;
            s.shm_path_off = 0;
            s.path_len = static_cast<uint16_t>(pstr.size());
            s.file_offset = 4096;
            s.length = 4096;
            s.shm_data_off = 4096;
            c = ring_call(s);
            CHECK(c.user_data == 103 && c.status == 0 && c.bytes_xfer == 4096);
            CHECK(std::memcmp(arena + 4096, big.data() + 4096, 4096) == 0);

            // COW_WRITE + COW_ROLLBACK via SHM Ring
            const char *wmsg = "RING_COW_PAYLOAD";
            std::memcpy(arena + 8192, wmsg, 16);
            s = ShmRingSqe{};
            s.user_data = 104;
            s.opcode = kRingOpCowWrite;
            s.shm_path_off = 0;
            s.path_len = static_cast<uint16_t>(pstr.size());
            s.file_offset = 0;
            s.length = 16;
            s.shm_data_off = 8192;
            c = ring_call(s);
            CHECK(c.user_data == 104 && c.status == 0 && c.bytes_xfer == 16);
            CHECK(psrv.stats().cow_bytes_used >= big.size());

            s = ShmRingSqe{};
            s.user_data = 105;
            s.opcode = kRingOpCowRollback;
            c = ring_call(s);
            CHECK(c.user_data == 105 && c.status == 0 && psrv.stats().cow_bytes_used == 0);
            CHECK(psrv.stats().shm_ring_ops_served >= 5);

            ::munmap(rmap, r_tot);
            psrv.stop();

            // Verify zero /dev/shm leak after stop()
            int rgone = ::shm_open(r_name.c_str(), O_RDONLY, 0);
            CHECK(rgone < 0 && errno == ENOENT);
        }

        fs::remove_all(tmp, ec);
    }

    // 6. Windows mrxsmb20 compatibility: QUERY_INFO classes (4/5/6/7/9/18/22/34/35/48/55/59 + FS 1/3/4/5/7),
    //    O(1) QUERY_DIRECTORY exact/wildcard/FileNamesInformation, case-insensitive TREE_CONNECT,
    //    and direct process_wire_frame() dispatch.
    {
        Smb3ServerOptions wopts;
        wopts.bind_address = "127.0.0.1";
        wopts.port = 0;
        wopts.share_name = "plyfs";
        wopts.read_only = false;
        Smb3LoopbackServer wsrv(src, wopts);
        CHECK(wsrv.start());

        MiniSmb2Client wcli;
        CHECK(wcli.connect_to("127.0.0.1", wsrv.port()));
        // Case-insensitive share name
        CHECK(wcli.handshake("\\\\127.0.0.1\\PLYFS", nullptr));

        uint64_t qfid = 0;
        CHECK(wcli.create_file("readme.txt", 1, &qfid) == 0);

        std::vector<uint8_t> qi;
        CHECK(wcli.query_info(qfid, 1, 4, &qi) == 0 && qi.size() == 40u);   // FileBasicInformation
        CHECK(wcli.query_info(qfid, 1, 5, &qi) == 0 && qi.size() == 24u && rd64(qi.data() + 8) == 16u); // FileStandardInformation
        CHECK(wcli.query_info(qfid, 1, 6, &qi) == 0 && qi.size() == 8u && rd64(qi.data()) == qfid);     // FileInternalInformation
        CHECK(wcli.query_info(qfid, 1, 7, &qi) == 0 && qi.size() == 4u);   // FileEaInformation
        CHECK(wcli.query_info(qfid, 1, 9, &qi) == 0 && qi.size() == 4u + 22u && rd32(qi.data()) == 22u);  // FileNameInformation ("\readme.txt")
        CHECK(wcli.query_info(qfid, 1, 18, &qi) == 0 && qi.size() == 100u + 22u && rd64(qi.data() + 48) == 16u); // FileAllInformation
        CHECK(wcli.query_info(qfid, 1, 22, &qi) == 0xC00000BBu);           // FileStreamInformation -> STATUS_NOT_SUPPORTED
        CHECK(wcli.query_info(qfid, 1, 34, &qi) == 0 && qi.size() == 56u && rd64(qi.data() + 40) == 16u); // FileNetworkOpenInformation
        CHECK(wcli.query_info(qfid, 1, 35, &qi) == 0 && qi.size() == 8u);  // FileAttributeTagInformation
        CHECK(wcli.query_info(qfid, 1, 48, &qi) == 0 && qi.size() == 4u + 22u && rd32(qi.data()) == 22u); // FileNormalizedNameInformation
        CHECK(wcli.query_info(qfid, 1, 55, &qi) == 0 && qi.size() == 72u && rd64(qi.data() + 48) == 16u); // FileStatInformation
        CHECK(wcli.query_info(qfid, 1, 59, &qi) == 0 && qi.size() == 24u && rd64(qi.data()) == 0x504C5931ULL && rd64(qi.data() + 8) == qfid); // FileIdInformation

        // Filesystem QUERY_INFO classes (info_type == 2)
        CHECK(wcli.query_info(qfid, 2, 1, &qi) == 0 && qi.size() >= 18u && rd32(qi.data() + 8) == 0x504C5931u); // FileFsVolumeInformation
        CHECK(wcli.query_info(qfid, 2, 3, &qi) == 0 && qi.size() == 24u);  // FileFsSizeInformation
        CHECK(wcli.query_info(qfid, 2, 4, &qi) == 0 && qi.size() == 8u && rd32(qi.data()) == 7u); // FileFsDeviceInformation
        CHECK(wcli.query_info(qfid, 2, 5, &qi) == 0 && qi.size() >= 12u);  // FileFsAttributeInformation
        CHECK(wcli.query_info(qfid, 2, 7, &qi) == 0 && qi.size() == 32u);  // FileFsFullSizeInformation
        CHECK(wcli.close_file(qfid) == 0);

        // QUERY_DIRECTORY exact-name O(1) fast path + FileNamesInformation (12) + wildcard
        uint64_t dfid = 0;
        CHECK(wcli.create_file("", 1, &dfid) == 0);
        std::vector<uint8_t> dbuf;
        CHECK(wcli.query_dir_ex(dfid, 12, 0x01, "readme.txt", &dbuf) == 0 && dbuf.size() == 12u + 20u && rd32(dbuf.data() + 8) == 20u);
        CHECK(wcli.query_dir_ex(dfid, 12, 0x00, "readme.txt", &dbuf) == 0x80000006u);
        CHECK(wcli.query_dir_ex(dfid, 37, 0x01, "shard_0.*", &dbuf) == 0 && !dbuf.empty());
        CHECK(wcli.query_dir_ex(dfid, 37, 0x01, "no_such_pattern_*", &dbuf) == 0xC000000Fu);
        CHECK(wcli.close_file(dfid) == 0);

        // Empty CoW subdirectory wildcard listing must return "." and ".." (Windows FindFirstFileW/Git opendir)
        uint64_t edfid = 0;
        CHECK(wcli.create_file("empty_sub", 2, &edfid, nullptr, 0x00000001u) == 0);
        CHECK(wcli.query_dir_ex(edfid, 37, 0x01, "*", &dbuf) == 0 && !dbuf.empty());
        CHECK(wcli.query_dir_ex(edfid, 37, 0x00, "*", &dbuf) == 0x80000006u);
        CHECK(wcli.close_file(edfid) == 0);

        // QUERY_INFO info_type=3 (Security Descriptor 72B + STATUS_BUFFER_TOO_SMALL probe)
        uint64_t sfid = 0;
        CHECK(wcli.create_file("readme.txt", 1, &sfid) == 0);
        std::vector<uint8_t> sd_buf;
        CHECK(wcli.query_info(sfid, 3, 0, &sd_buf) == 0 && sd_buf.size() == 72u && sd_buf[0] == 1u);
        CHECK(wcli.close_file(sfid) == 0);

        // CoW case-insensitive lookup + FileLinkInformation (class 11) + FileBasicInformation mtime (class 4)
        uint64_t cfid = 0;
        CHECK(wcli.create_file("MixedCaseGap.txt", 5, &cfid) == 0);
        CHECK(wcli.write_file(cfid, 0, "GAP_PAYLOAD") == 0);
        // Set mtime = 1700000000 via FileBasicInformation (class 4)
        std::vector<uint8_t> bi(40, 0);
        uint64_t ft_1700 = (1700000000ULL + 11644473600ULL) * 10000000ULL;
        wr64(bi, 16, ft_1700);
        CHECK(wcli.set_info(cfid, 1, 4, bi) == 0);
        // Create hardlink via FileLinkInformation (class 11)
        std::vector<uint8_t> lnk16 = to_utf16le("linked_gap.txt");
        std::vector<uint8_t> lnk_buf(20 + lnk16.size(), 0);
        lnk_buf[0] = 0; // ReplaceIfExists = false
        wr32(lnk_buf, 16, static_cast<uint32_t>(lnk16.size()));
        std::memcpy(lnk_buf.data() + 20, lnk16.data(), lnk16.size());
        CHECK(wcli.set_info(cfid, 1, 11, lnk_buf) == 0);
        CHECK(wcli.close_file(cfid) == 0);

        // Read CoW file via lowercase path & verify mtime persisted
        uint64_t lcfid = 0;
        CHECK(wcli.create_file("mixedcasegap.txt", 1, &lcfid) == 0);
        std::vector<uint8_t> lc_got;
        CHECK(wcli.read_file(lcfid, 0, 64, &lc_got) == 0 && std::string(lc_got.begin(), lc_got.end()) == "GAP_PAYLOAD");
        std::vector<uint8_t> bi_out;
        CHECK(wcli.query_info(lcfid, 1, 4, &bi_out) == 0 && bi_out.size() == 40u && rd64(bi_out.data() + 16) == ft_1700);
        CHECK(wcli.close_file(lcfid) == 0);

        // Verify linked_gap.txt content
        uint64_t hlfid = 0;
        CHECK(wcli.create_file("linked_gap.txt", 1, &hlfid) == 0);
        std::vector<uint8_t> hl_got;
        CHECK(wcli.read_file(hlfid, 0, 64, &hl_got) == 0 && std::string(hl_got.begin(), hl_got.end()) == "GAP_PAYLOAD");
        CHECK(wcli.close_file(hlfid) == 0);

        // FileLinkInformationEx (72), FileRenameInformationEx (65), FileDispositionInformationEx (64)
        uint64_t ex_fid = 0;
        CHECK(wcli.create_file("ex_src.txt", 5, &ex_fid) == 0);
        CHECK(wcli.write_file(ex_fid, 0, "EX_PAYLOAD") == 0);
        std::vector<uint8_t> lk_name = to_utf16le("ex_link.txt");
        std::vector<uint8_t> lk_buf(20 + lk_name.size(), 0);
        lk_buf[0] = 1; // FILE_LINK_REPLACE_IF_EXISTS
        wr32(lk_buf, 16, static_cast<uint32_t>(lk_name.size()));
        std::memcpy(lk_buf.data() + 20, lk_name.data(), lk_name.size());
        CHECK(wcli.set_info(ex_fid, 1, 72, lk_buf) == 0);
        std::vector<uint8_t> rn_name = to_utf16le("ex_renamed.txt");
        std::vector<uint8_t> rn_buf(20 + rn_name.size(), 0);
        rn_buf[0] = 1; // FILE_RENAME_REPLACE_IF_EXISTS
        wr32(rn_buf, 16, static_cast<uint32_t>(rn_name.size()));
        std::memcpy(rn_buf.data() + 20, rn_name.data(), rn_name.size());
        CHECK(wcli.set_info(ex_fid, 1, 65, rn_buf) == 0);
        std::vector<uint8_t> del_buf(4, 0);
        del_buf[0] = 0x03; // FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS
        CHECK(wcli.set_info(ex_fid, 1, 64, del_buf) == 0);
        CHECK(wcli.close_file(ex_fid) == 0);
        uint64_t gone_fid = 0;
        CHECK(wcli.create_file("ex_renamed.txt", 1, &gone_fid) == 0xC0000034u);
        uint64_t exl_fid = 0;
        CHECK(wcli.create_file("ex_link.txt", 1, &exl_fid) == 0);
        std::vector<uint8_t> exl_got;
        CHECK(wcli.read_file(exl_fid, 0, 64, &exl_got) == 0 && std::string(exl_got.begin(), exl_got.end()) == "EX_PAYLOAD");
        CHECK(wcli.close_file(exl_fid) == 0);

        // Direct process_wire_frame() dispatch (SMB2 ECHO)
        std::vector<uint8_t> echo_req(64 + 4, 0);
        echo_req[0] = 0xFE; echo_req[1] = 'S'; echo_req[2] = 'M'; echo_req[3] = 'B';
        wr16(echo_req, 4, 64);
        wr16(echo_req, 12, 0x000Du);
        wr16(echo_req, 64, 4);
        std::vector<uint8_t> echo_rep(4, 0);
        uint64_t wf_sid = 0;
        uint32_t wf_tid = 0;
        CHECK(wsrv.process_wire_frame(echo_req.data(), echo_req.size(), &echo_rep, &wf_sid, &wf_tid));
        CHECK(echo_rep.size() == 4u + 68u && rd32(echo_rep.data() + 4u + 8u) == 0u);

        // QUERY_INFO OutputBufferLength truncation -> STATUS_BUFFER_OVERFLOW (0x80000005)
        CHECK(wcli.create_file("readme.txt", 1, &qfid) == 0);
        CHECK(wcli.query_info(qfid, 2, 1, &qi, 18u) == 0x80000005u && qi.size() == 18u && rd32(qi.data() + 8) == 0x504C5931u);
        CHECK(wcli.close_file(qfid) == 0);

        // SET_INFO FileRenameInformation (class 10) for atomic lockfile rename (git init/config)
        uint64_t rfid = 0;
        CHECK(wcli.create_file("cfg.lock", 5, &rfid) == 0);
        CHECK(wcli.write_file(rfid, 0, "GIT_CONFIG_OK") == 0);
        CHECK(wcli.set_info_rename(rfid, "cfg.final", true) == 0);
        CHECK(wcli.close_file(rfid) == 0);
        CHECK(wcli.create_file("cfg.lock", 1, &rfid) == 0xC0000034u);
        CHECK(wcli.create_file("cfg.final", 1, &rfid) == 0);
        std::vector<uint8_t> rdata;
        CHECK(wcli.read_file(rfid, 0, 13, &rdata) == 0 && std::string(rdata.begin(), rdata.end()) == "GIT_CONFIG_OK");
        CHECK(wcli.close_file(rfid) == 0);

        wsrv.stop();
    }

    // Regression test: QUERY_INFO SMB2_0_INFO_FILESYSTEM non-size classes (1, 4, 5)
    // must NOT call source_->total_virtual_bytes() (which previously caused ~400ms
    // stalls per Win32 stat/open on large HostDirReadonlySource trees).
    {
        class CountingReadonlySource final : public ISmb3ReadonlySource {
        public:
            mutable std::atomic<int> total_bytes_calls{0};
            bool stat_entry(const std::string &rel_path, Smb3EntryMeta *out) const override {
                if (rel_path.empty()) {
                    out->name = "";
                    out->is_dir = true;
                    out->size = 0;
                    return true;
                }
                if (rel_path == "probe.txt") {
                    out->name = "probe.txt";
                    out->is_dir = false;
                    out->size = 4;
                    return true;
                }
                return false;
            }
            bool list_dir(const std::string &rel_path, std::vector<Smb3EntryMeta> *out) const override {
                if (!rel_path.empty()) return false;
                Smb3EntryMeta e{};
                e.name = "probe.txt";
                e.is_dir = false;
                e.size = 4;
                out->push_back(e);
                return true;
            }
            int64_t read_at(const std::string &rel_path, uint64_t offset, uint8_t *buf, size_t len) const override {
                if (rel_path != "probe.txt") return -1;
                static const char kData[] = "test";
                if (offset >= 4) return 0;
                size_t n = std::min<size_t>(len, static_cast<size_t>(4 - offset));
                std::memcpy(buf, kData + offset, n);
                return static_cast<int64_t>(n);
            }
            uint64_t total_virtual_bytes() const override {
                total_bytes_calls.fetch_add(1);
                return 4096ULL * 1024ULL;
            }
        };

        auto csrc = std::make_shared<CountingReadonlySource>();
        Smb3ServerOptions copts;
        copts.read_only = true;
        Smb3LoopbackServer csrv(csrc, copts);
        CHECK(csrv.start());
        MiniSmb2Client ccli;
        CHECK(ccli.connect_to("127.0.0.1", csrv.port()));
        CHECK(ccli.handshake("\\\\127.0.0.1\\plyfs", nullptr));

        uint64_t cfid = 0;
        CHECK(ccli.create_file("probe.txt", 1, &cfid) == 0);
        std::vector<uint8_t> cqi;
        CHECK(ccli.query_info(cfid, 2, 1, &cqi) == 0); // FileFsVolumeInformation
        CHECK(ccli.query_info(cfid, 2, 4, &cqi) == 0); // FileFsDeviceInformation
        CHECK(ccli.query_info(cfid, 2, 5, &cqi) == 0); // FileFsAttributeInformation
        CHECK(csrc->total_bytes_calls.load() == 0);

        CHECK(ccli.query_info(cfid, 2, 7, &cqi) == 0); // FileFsFullSizeInformation
        CHECK(csrc->total_bytes_calls.load() == 1);
        CHECK(ccli.query_info(cfid, 2, 3, &cqi) == 0); // FileFsSizeInformation
        CHECK(csrc->total_bytes_calls.load() == 2);
        CHECK(ccli.close_file(cfid) == 0);
        csrv.stop();
    }

    // Regression test: CoW file mtime must remain stable across subsequent stat/QUERY_INFO
    // calls (required by Git index stat-cache / git stash create / git merge).
    {
        std::filesystem::path mdir = std::filesystem::temp_directory_path() / "plyfs_smb3_mtime_test";
        std::filesystem::create_directories(mdir);
        auto msrc = std::make_shared<HostDirReadonlySource>(mdir.string());
        Smb3ServerOptions mopts;
        mopts.read_only = false;
        Smb3LoopbackServer msrv(msrc, mopts);
        CHECK(msrv.start());
        MiniSmb2Client mcli;
        CHECK(mcli.connect_to("127.0.0.1", msrv.port()));
        CHECK(mcli.handshake("\\\\127.0.0.1\\plyfs", nullptr));

        uint64_t mfid = 0;
        CHECK(mcli.create_file("stable_mtime.txt", 5, &mfid) == 0);
        CHECK(mcli.write_file(mfid, 0, "hello") == 0);
        std::vector<uint8_t> bi1;
        CHECK(mcli.query_info(mfid, 1, 4, &bi1) == 0 && bi1.size() >= 40);
        uint64_t lwt1 = 0;
        std::memcpy(&lwt1, bi1.data() + 16, 8);
        CHECK(mcli.close_file(mfid) == 0);

        std::this_thread::sleep_for(std::chrono::milliseconds(1100));

        CHECK(mcli.create_file("stable_mtime.txt", 1, &mfid) == 0);
        std::vector<uint8_t> bi2;
        CHECK(mcli.query_info(mfid, 1, 4, &bi2) == 0 && bi2.size() >= 40);
        uint64_t lwt2 = 0;
        std::memcpy(&lwt2, bi2.data() + 16, 8);
        CHECK(lwt1 == lwt2);

        // Rename preserves stable mtime
        CHECK(mcli.set_info_rename(mfid, "stable_mtime_renamed.txt", true) == 0);
        CHECK(mcli.close_file(mfid) == 0);
        CHECK(mcli.create_file("stable_mtime_renamed.txt", 1, &mfid) == 0);
        std::vector<uint8_t> bi3;
        CHECK(mcli.query_info(mfid, 1, 4, &bi3) == 0 && bi3.size() >= 40);
        uint64_t lwt3 = 0;
        std::memcpy(&lwt3, bi3.data() + 16, 8);
        CHECK(lwt3 == lwt1);
        CHECK(mcli.close_file(mfid) == 0);
        msrv.stop();
        std::error_code rm_ec;
        std::filesystem::remove_all(mdir, rm_ec);
    }

    // Regression test: kCmdCreate parent-directory validation (0xC000003A / 0xC0000103)
    // and QUERY_DIRECTORY FileIdExtdDirectoryInformation (60, name_off=88) /
    // FileIdExtdBothDirectoryInformation (63, name_off=114).
    {
        std::filesystem::path pdir = std::filesystem::temp_directory_path() / "plyfs_smb3_pr79_test";
        std::error_code rm_ec;
        std::filesystem::remove_all(pdir, rm_ec);
        std::filesystem::create_directories(pdir);
        auto psrc = std::make_shared<HostDirReadonlySource>(pdir.string());
        Smb3ServerOptions popts;
        popts.read_only = false;
        Smb3LoopbackServer psrv(psrc, popts);
        CHECK(psrv.start());
        MiniSmb2Client pcli;
        CHECK(pcli.connect_to("127.0.0.1", psrv.port()));
        CHECK(pcli.handshake("\\\\127.0.0.1\\plyfs", nullptr));

        uint64_t pfid = 0;
        // Missing parent directory must fail with STATUS_OBJECT_PATH_NOT_FOUND (0xC000003A)
        CHECK(pcli.create_file("missing_parent\\child.txt", 5, &pfid) == 0xC000003Au);
        CHECK(pcli.create_file("missing_parent\\sub", 2, &pfid, nullptr, 0x00000001u) == 0xC000003Au);

        // Creating a child under a regular file must fail with STATUS_NOT_A_DIRECTORY (0xC0000103)
        CHECK(pcli.create_file("plain.txt", 5, &pfid) == 0);
        CHECK(pcli.close_file(pfid) == 0);
        CHECK(pcli.create_file("plain.txt\\nested.txt", 5, &pfid) == 0xC0000103u);

        // Creating parent dir first allows creating nested children
        CHECK(pcli.create_file("dlcs", 2, &pfid, nullptr, 0x00000001u) == 0);
        CHECK(pcli.close_file(pfid) == 0);
        CHECK(pcli.create_file("dlcs\\preorder_pack", 2, &pfid, nullptr, 0x00000001u) == 0);
        CHECK(pcli.close_file(pfid) == 0);

        auto parse_names_at_off = [](const std::vector<uint8_t> &buf, size_t name_off) {
            std::vector<std::string> names;
            size_t off = 0;
            while (off + name_off <= buf.size()) {
                uint32_t next_off = rd32(buf.data() + off);
                uint32_t name_len = rd32(buf.data() + off + 60);
                if (off + name_off + name_len <= buf.size()) {
                    std::string s;
                    for (uint32_t i = 0; i + 1 < name_len; i += 2) {
                        s.push_back(static_cast<char>(buf[off + name_off + i]));
                    }
                    names.push_back(std::move(s));
                }
                if (next_off == 0) break;
                off += next_off;
            }
            return names;
        };

        // Class 60: FileIdExtdDirectoryInformation -> FileName at offset 88
        uint64_t dfid = 0;
        CHECK(pcli.create_file("dlcs", 1, &dfid) == 0);
        std::vector<uint8_t> buf60;
        CHECK(pcli.query_dir_ex(dfid, 60, 0x01u, "*", &buf60) == 0 && !buf60.empty());
        auto names60 = parse_names_at_off(buf60, 88u);
        bool found60 = false;
        for (const auto &n : names60) {
            if (n == "preorder_pack") found60 = true;
        }
        CHECK(found60);

        // Class 63: FileIdExtdBothDirectoryInformation -> FileName at offset 114
        std::vector<uint8_t> buf63;
        CHECK(pcli.query_dir_ex(dfid, 63, 0x01u, "*", &buf63) == 0 && !buf63.empty());
        auto names63 = parse_names_at_off(buf63, 114u);
        bool found63 = false;
        for (const auto &n : names63) {
            if (n == "preorder_pack") found63 = true;
        }
        CHECK(found63);

        CHECK(pcli.close_file(dfid) == 0);
        psrv.stop();
        std::filesystem::remove_all(pdir, rm_ec);
    }

    std::cout << "test_smb3_loopback: ALL " << g_checks.load() << " CHECKS PASSED\n";
    return 0;
}
