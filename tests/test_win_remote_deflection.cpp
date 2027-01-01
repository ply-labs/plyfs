#include "frontends/smb3/smb3_loopback_server.h"
#include "runtime/security/scanner_deflection.h"

#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {

class CountingMockSource final : public plyfs_smb3::ISmb3ReadonlySource {
public:
    bool stat_entry(const std::string &rel_path, plyfs_smb3::Smb3EntryMeta *out) const override {
        stat_calls.fetch_add(1);
        if (rel_path.empty()) {
            out->name = "";
            out->is_dir = true;
            out->size = 0;
            out->mtime_unix_sec = 1700000000;
            return true;
        }
        if (rel_path == "movie.mkv") {
            out->name = "movie.mkv";
            out->is_dir = false;
            out->size = 4096;
            out->mtime_unix_sec = 1700000000;
            return true;
        }
        return false;
    }
    bool list_dir(const std::string &rel_path, std::vector<plyfs_smb3::Smb3EntryMeta> *out) const override {
        if (!rel_path.empty()) return false;
        out->push_back({"movie.mkv", false, 4096, 1700000000});
        return true;
    }
    int64_t read_at(const std::string &, uint64_t, uint8_t *, size_t) const override { return 0; }
    uint64_t total_virtual_bytes() const override { return 4096; }

    mutable std::atomic<uint64_t> stat_calls{0};
};

void wr16(std::vector<uint8_t> &b, size_t off, uint16_t v) {
    b[off] = static_cast<uint8_t>(v & 0xFFu);
    b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}
void wr32(std::vector<uint8_t> &b, size_t off, uint32_t v) {
    for (int i = 0; i < 4; ++i) b[off + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
}
void wr64(std::vector<uint8_t> &b, size_t off, uint64_t v) {
    for (int i = 0; i < 8; ++i) b[off + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
}
uint32_t rd32(const std::vector<uint8_t> &b, size_t off) {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(b[off + i]) << (i * 8);
    return v;
}

std::vector<uint8_t> make_smb2_create(uint64_t msg_id, uint64_t sid, uint32_t tid, const std::string &ascii_path) {
    std::vector<uint8_t> name16;
    for (char c : ascii_path) {
        name16.push_back(static_cast<uint8_t>(c));
        name16.push_back(0);
    }
    const size_t body_off = 64;
    const size_t name_off = body_off + 56;
    std::vector<uint8_t> pdu(name_off + name16.size(), 0);
    pdu[0] = 0xFE; pdu[1] = 'S'; pdu[2] = 'M'; pdu[3] = 'B';
    wr16(pdu, 4, 64);
    wr16(pdu, 12, 0x0005); // kCmdCreate
    wr64(pdu, 24, msg_id);
    wr32(pdu, 36, tid);
    wr64(pdu, 40, sid);
    wr16(pdu, body_off + 0, 57); // StructureSize
    wr32(pdu, body_off + 36, 1); // FILE_OPEN
    wr16(pdu, body_off + 44, static_cast<uint16_t>(name_off));
    wr16(pdu, body_off + 46, static_cast<uint16_t>(name16.size()));
    if (!name16.empty()) std::memcpy(pdu.data() + name_off, name16.data(), name16.size());
    return pdu;
}

} // namespace

int main() {
    // 1. Scanner deflection policy checks
    assert(plyfs::security::is_remote_junk_probe_name("desktop.ini"));
    assert(plyfs::security::is_remote_junk_probe_name("sub\\Thumbs.db"));
    assert(plyfs::security::is_remote_junk_probe_name("._movie.mkv"));
    assert(!plyfs::security::is_remote_junk_probe_name("movie.mkv"));
    assert(plyfs::security::is_known_scanner_process_name("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe"));
    assert(plyfs::security::is_known_scanner_process_name("C:\\Windows\\System32\\SearchIndexer.exe"));
    assert(!plyfs::security::is_known_scanner_process_name("C:\\Program Files\\VideoLAN\\VLC\\vlc.exe"));

    // 2. SMB3 remote_cold wire-frame verification
    auto src = std::make_shared<CountingMockSource>();
    plyfs_smb3::Smb3ServerOptions opts;
    opts.read_only = true;
    opts.remote_cold = true;
    plyfs_smb3::Smb3LoopbackServer srv(src, opts);

    uint64_t sid = 1;
    uint32_t tid = 1;
    std::vector<uint8_t> reply;

    // Junk probes must return STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034) with 0 backend stat calls
    auto req_ini = make_smb2_create(1, sid, tid, "desktop.ini");
    reply.clear();
    assert(srv.process_wire_frame(req_ini.data(), req_ini.size(), &reply, &sid, &tid));
    assert(rd32(reply, 8) == 0xC0000034u);

    auto req_thumbs = make_smb2_create(2, sid, tid, "dir\\Thumbs.db");
    reply.clear();
    assert(srv.process_wire_frame(req_thumbs.data(), req_thumbs.size(), &reply, &sid, &tid));
    assert(rd32(reply, 8) == 0xC0000034u);

    assert(src->stat_calls.load() == 0);
    assert(srv.stats().junk_probes_deflected == 2);

    // Real file must succeed with FILE_ATTRIBUTE_OFFLINE (0x1000) | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS (0x400000)
    auto req_real = make_smb2_create(3, sid, tid, "movie.mkv");
    reply.clear();
    assert(srv.process_wire_frame(req_real.data(), req_real.size(), &reply, &sid, &tid));
    assert(rd32(reply, 8) == 0u);
    const uint32_t attrs = rd32(reply, 64 + 56);
    assert((attrs & 0x00000001u) != 0); // READONLY
    assert((attrs & 0x00001000u) != 0); // OFFLINE
    assert((attrs & 0x00400000u) != 0); // RECALL_ON_DATA_ACCESS
    assert(src->stat_calls.load() == 1);

    std::cout << "test_win_remote_deflection: ALL PASS (deflected=2, stat_calls=1, attrs=0x"
              << std::hex << attrs << std::dec << ")\n";
    return 0;
}
