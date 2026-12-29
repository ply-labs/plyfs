#include "smb3_loopback_server.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

using namespace plyfs_smb3;

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char *expr, int line) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
    }
}
#define CHECK(expr) check((expr), #expr, __LINE__)

static void wr16(std::vector<uint8_t> &b, size_t off, uint16_t v) {
    b[off] = static_cast<uint8_t>(v & 0xFFu);
    b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}
static void wr32(std::vector<uint8_t> &b, size_t off, uint32_t v) {
    for (int i = 0; i < 4; ++i) b[off + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
}
static void wr64(std::vector<uint8_t> &b, size_t off, uint64_t v) {
    for (int i = 0; i < 8; ++i) b[off + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
}
static uint32_t rd32(const std::vector<uint8_t> &b, size_t off) {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(b[off + i]) << (i * 8);
    return v;
}
static uint64_t rd64(const std::vector<uint8_t> &b, size_t off) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(b[off + i]) << (i * 8);
    return v;
}

static std::vector<uint8_t> utf16le(const std::string &s) {
    std::vector<uint8_t> out;
    out.reserve(s.size() * 2);
    for (unsigned char c : s) {
        out.push_back(c);
        out.push_back(0);
    }
    return out;
}

static std::vector<uint8_t> make_hdr(uint16_t cmd, uint64_t msg_id, uint32_t tid, uint64_t sid) {
    std::vector<uint8_t> b(64, 0);
    b[0] = 0xFE; b[1] = 'S'; b[2] = 'M'; b[3] = 'B';
    wr16(b, 4, 64);
    wr16(b, 12, cmd);
    wr16(b, 14, 1);
    wr64(b, 24, msg_id);
    wr32(b, 36, tid);
    wr64(b, 40, sid);
    return b;
}

// Counting in-memory readonly source to verify exact backend call counts
class CountingSource : public ISmb3ReadonlySource {
public:
    mutable std::atomic<uint64_t> stat_calls{0};
    mutable std::atomic<uint64_t> list_calls{0};
    std::unordered_map<std::string, std::string> files;

    bool stat_entry(const std::string &rel_path, Smb3EntryMeta *out) const override {
        stat_calls.fetch_add(1, std::memory_order_relaxed);
        if (rel_path.empty() || rel_path == "dir") {
            out->name = rel_path;
            out->is_dir = true;
            out->size = 0;
            out->mtime_unix_sec = 1700000100ULL;
            return true;
        }
        auto it = files.find(rel_path);
        if (it == files.end()) return false;
        size_t sl = rel_path.rfind('/');
        out->name = (sl == std::string::npos) ? rel_path : rel_path.substr(sl + 1);
        out->is_dir = false;
        out->size = it->second.size();
        out->mtime_unix_sec = 1700000200ULL;
        return true;
    }

    bool list_dir(const std::string &rel_path, std::vector<Smb3EntryMeta> *out) const override {
        list_calls.fetch_add(1, std::memory_order_relaxed);
        out->clear();
        if (rel_path.empty()) {
            Smb3EntryMeta d{"dir", true, 0, 1700000100ULL};
            out->push_back(d);
            return true;
        }
        if (rel_path != "dir") return false;
        for (const auto &kv : files) {
            if (kv.first.rfind("dir/", 0) == 0) {
                Smb3EntryMeta m{};
                m.name = kv.first.substr(4);
                m.is_dir = false;
                m.size = kv.second.size();
                m.mtime_unix_sec = 1700000200ULL;
                out->push_back(std::move(m));
            }
        }
        return true;
    }

    int64_t read_at(const std::string &rel_path, uint64_t offset, uint8_t *buf, size_t len) const override {
        auto it = files.find(rel_path);
        if (it == files.end()) return -1;
        if (offset >= it->second.size()) return 0;
        size_t n = std::min<size_t>(len, it->second.size() - static_cast<size_t>(offset));
        std::memcpy(buf, it->second.data() + offset, n);
        return static_cast<int64_t>(n);
    }

    uint64_t total_virtual_bytes() const override { return 1024ULL * 1024ULL; }
};

struct WireClient {
    Smb3LoopbackServer &srv;
    uint64_t sid = 0;
    uint32_t tid = 0;
    uint64_t mid = 1;

    uint32_t send(const std::vector<uint8_t> &req, std::vector<uint8_t> *resp) {
        resp->clear();
        bool ok = srv.process_wire_frame(req.data(), req.size(), resp, &sid, &tid);
        if (!ok || resp->size() < 64) return 0xFFFFFFFFu;
        return rd32(*resp, 8);
    }

    void handshake() {
        std::vector<uint8_t> resp;
        // NEGOTIATE
        auto neg = make_hdr(0x0000, mid++, 0, 0);
        neg.resize(64 + 38, 0);
        wr16(neg, 64, 36);
        wr16(neg, 66, 1);
        wr16(neg, 64 + 36, 0x0300);
        CHECK(send(neg, &resp) == 0);
        // SESSION_SETUP
        auto ss = make_hdr(0x0001, mid++, 0, 0);
        ss.resize(64 + 24, 0);
        wr16(ss, 64, 25);
        send(ss, &resp);
        sid = rd64(resp, 40);
        // TREE_CONNECT
        auto path16 = utf16le("\\\\127.0.0.1\\plyfs");
        auto tc = make_hdr(0x0003, mid++, 0, sid);
        tc.resize(64 + 8 + path16.size(), 0);
        wr16(tc, 64, 9);
        wr16(tc, 68, 72);
        wr16(tc, 70, static_cast<uint16_t>(path16.size()));
        std::memcpy(tc.data() + 72, path16.data(), path16.size());
        CHECK(send(tc, &resp) == 0);
        tid = rd32(resp, 36);
    }

    uint32_t create_open(const std::string &path, uint32_t disp, uint32_t create_opts,
                         uint64_t *fid_out, uint64_t *size_out = nullptr) {
        auto name16 = utf16le(path);
        auto req = make_hdr(0x0005, mid++, tid, sid);
        req.resize(64 + 56 + name16.size(), 0);
        wr16(req, 64, 57);
        wr32(req, 64 + 24, 0x0012019Fu); // desired access
        wr32(req, 64 + 36, disp);        // FILE_OPEN=1, FILE_CREATE=2, FILE_OVERWRITE_IF=5
        wr32(req, 64 + 40, create_opts);
        wr16(req, 64 + 44, static_cast<uint16_t>(64 + 56));
        wr16(req, 64 + 46, static_cast<uint16_t>(name16.size()));
        if (!name16.empty()) std::memcpy(req.data() + 64 + 56, name16.data(), name16.size());
        std::vector<uint8_t> resp;
        uint32_t st = send(req, &resp);
        if (st == 0 && resp.size() >= 64 + 88) {
            if (fid_out) *fid_out = rd64(resp, 64 + 64);
            if (size_out) *size_out = rd64(resp, 64 + 48);
        }
        return st;
    }

    uint32_t query_dir(uint64_t fid, const std::string &pat, uint8_t flags = 0) {
        auto pat16 = utf16le(pat);
        auto req = make_hdr(0x000E, mid++, tid, sid);
        req.resize(64 + 32 + pat16.size(), 0);
        wr16(req, 64, 33);
        req[66] = 37; // FileIdBothDirectoryInformation
        req[67] = flags;
        wr64(req, 64 + 8, fid);
        wr16(req, 64 + 24, static_cast<uint16_t>(64 + 32));
        wr16(req, 64 + 26, static_cast<uint16_t>(pat16.size()));
        wr32(req, 64 + 28, 65536u);
        if (!pat16.empty()) std::memcpy(req.data() + 64 + 32, pat16.data(), pat16.size());
        std::vector<uint8_t> resp;
        return send(req, &resp);
    }

    uint32_t query_info_basic(uint64_t fid) {
        auto req = make_hdr(0x0010, mid++, tid, sid);
        req.resize(64 + 40, 0);
        wr16(req, 64, 41);
        req[66] = 1;  // SMB2_0_INFO_FILE
        req[67] = 34; // FileNetworkOpenInformation
        wr32(req, 68, 4096);
        wr64(req, 64 + 24, fid);
        std::vector<uint8_t> resp;
        return send(req, &resp);
    }

    uint32_t close_fid(uint64_t fid) {
        auto req = make_hdr(0x0006, mid++, tid, sid);
        req.resize(64 + 24, 0);
        wr16(req, 64, 24);
        wr64(req, 64 + 8, fid);
        std::vector<uint8_t> resp;
        return send(req, &resp);
    }
};

void test_dir_prefetch_and_stat_cache() {
    auto src = std::make_shared<CountingSource>();
    constexpr int kFiles = 200;
    for (int i = 0; i < kFiles; ++i) {
        src->files["dir/file_" + std::to_string(i) + ".dat"] = "payload_" + std::to_string(i);
    }

    Smb3ServerOptions opts;
    opts.read_only = false;
    opts.enable_metadata_cache = true;
    opts.enable_dir_prefetch = true;
    opts.metadata_cache_ttl_ms = 5000u;
    Smb3LoopbackServer srv(src, opts);
    WireClient cli{srv};
    cli.handshake();

    // Open "dir" and enumerate "*" -> populates dir_cache_ + batch-prefetches all 200 children into stat_cache_
    uint64_t dir_fid = 0;
    CHECK(cli.create_open("dir", 1, 0x00000001u, &dir_fid) == 0);
    CHECK(cli.query_dir(dir_fid, "*") == 0);
    CHECK(cli.close_fid(dir_fid) == 0);

    auto st_after_enum = srv.stats();
    CHECK(src->list_calls.load() == 1);
    CHECK(st_after_enum.dir_cache_misses == 1);
    CHECK(st_after_enum.dir_prefetch_entries == static_cast<uint64_t>(kFiles));

    uint64_t stat_calls_before = src->stat_calls.load();

    // Now open + QUERY_INFO + close ALL 200 files -> 0 backend stat_entry calls!
    for (int i = 0; i < kFiles; ++i) {
        uint64_t fid = 0;
        uint64_t sz = 0;
        std::string p = "dir\\file_" + std::to_string(i) + ".dat";
        CHECK(cli.create_open(p, 1, 0, &fid, &sz) == 0);
        CHECK(sz == ("payload_" + std::to_string(i)).size());
        CHECK(cli.query_info_basic(fid) == 0);
        CHECK(cli.close_fid(fid) == 0);
    }

    CHECK(src->stat_calls.load() == stat_calls_before);
    auto st_after_open = srv.stats();
    CHECK(st_after_open.meta_cache_hits >= static_cast<uint64_t>(kFiles * 2));

    // Repeated directory enumeration hits dir_cache_ (0 extra list_dir calls)
    uint64_t dir_fid2 = 0;
    CHECK(cli.create_open("dir", 1, 0x00000001u, &dir_fid2) == 0);
    CHECK(cli.query_dir(dir_fid2, "*") == 0);
    CHECK(cli.close_fid(dir_fid2) == 0);
    CHECK(src->list_calls.load() == 1);
    CHECK(srv.stats().dir_cache_hits >= 1);

    // Negative stat caching: 10 probes to missing file -> only 1 backend stat_entry call
    uint64_t before_neg = src->stat_calls.load();
    for (int i = 0; i < 10; ++i) {
        uint64_t fid = 0;
        CHECK(cli.create_open("dir\\nonexistent.dll", 1, 0, &fid) != 0);
    }
    CHECK(src->stat_calls.load() == before_neg + 1);

    // CoW instant coherence: create a new file over the previously negative-cached path!
    uint64_t cow_fid = 0;
    CHECK(cli.create_open("dir\\nonexistent.dll", 2, 0, &cow_fid) == 0);
    CHECK(cli.close_fid(cow_fid) == 0);
    // Re-open with FILE_OPEN must immediately succeed despite negative cache!
    CHECK(cli.create_open("dir\\nonexistent.dll", 1, 0, &cow_fid) == 0);
    CHECK(cli.close_fid(cow_fid) == 0);

    // Rollback CoW clears CoW + invalidates cache; file becomes missing again
    srv.rollback_cow();
    CHECK(cli.create_open("dir\\nonexistent.dll", 1, 0, &cow_fid) != 0);
}

void test_ttl_and_invalidation_and_bounds() {
    auto src = std::make_shared<CountingSource>();
    for (int i = 0; i < 50; ++i) {
        src->files["dir/k_" + std::to_string(i)] = "x";
    }
    Smb3ServerOptions opts;
    opts.enable_metadata_cache = true;
    opts.metadata_cache_ttl_ms = 40u;
    opts.metadata_cache_max_entries = 16u;
    opts.dir_cache_max_entries = 4u;
    Smb3LoopbackServer srv(src, opts);
    WireClient cli{srv};
    cli.handshake();

    uint64_t fid = 0;
    CHECK(cli.create_open("dir\\k_0", 1, 0, &fid) == 0);
    CHECK(cli.close_fid(fid) == 0);
    uint64_t c1 = src->stat_calls.load();

    // Immediate second open hits cache
    CHECK(cli.create_open("dir\\k_0", 1, 0, &fid) == 0);
    CHECK(cli.close_fid(fid) == 0);
    CHECK(src->stat_calls.load() == c1);

    // Explicit invalidation forces re-stat
    srv.invalidate_metadata_cache();
    CHECK(cli.create_open("dir\\k_0", 1, 0, &fid) == 0);
    CHECK(cli.close_fid(fid) == 0);
    CHECK(src->stat_calls.load() == c1 + 1);

    // TTL expiry forces re-stat
    std::this_thread::sleep_for(std::chrono::milliseconds(60));
    CHECK(cli.create_open("dir\\k_0", 1, 0, &fid) == 0);
    CHECK(cli.close_fid(fid) == 0);
    CHECK(src->stat_calls.load() == c1 + 2);

    // Bounded FIFO eviction works without crash across 50 > 16 entries
    for (int i = 0; i < 50; ++i) {
        CHECK(cli.create_open("dir\\k_" + std::to_string(i), 1, 0, &fid) == 0);
        CHECK(cli.close_fid(fid) == 0);
    }
}

void test_host_dir_fast_paths() {
    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "plyfs_meta_cache_host_test";
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp / "sub" / "empty_sub");
    for (int i = 0; i < 200; ++i) {
        std::ofstream ofs(tmp / "sub" / ("f_" + std::to_string(i) + ".txt"), std::ios::binary);
        ofs << "hello_" << i;
    }

    HostDirReadonlySource hsrc(tmp.string());
    Smb3EntryMeta m{};
    CHECK(hsrc.stat_entry("sub", &m) && m.is_dir);
    CHECK(hsrc.stat_entry("sub/f_42.txt", &m) && !m.is_dir && m.size == 8 && m.mtime_unix_sec > 0);
    CHECK(!hsrc.stat_entry("sub/does_not_exist", &m));

    std::vector<Smb3EntryMeta> entries;
    CHECK(hsrc.list_dir("sub", &entries));
    CHECK(entries.size() == 201); // 200 files + empty_sub
    CHECK(hsrc.list_dir("sub/empty_sub", &entries));
    CHECK(entries.empty());

    fs::remove_all(tmp, ec);
}

} // namespace

int main() {
    test_dir_prefetch_and_stat_cache();
    test_ttl_and_invalidation_and_bounds();
    test_host_dir_fast_paths();
    std::cout << "test_smb3_meta_cache: " << g_pass << " passed, " << g_fail << " failed\n";
    return g_fail == 0 ? 0 : 1;
}
