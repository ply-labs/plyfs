#include "smb3_loopback_server.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <new>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/sendfile.h>
#endif
#endif
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#include <immintrin.h>
#endif

namespace plyfs_smb3 {

namespace {

namespace fs = std::filesystem;

// ---- MS-SMB2 Protocol Constants ----
constexpr uint8_t kSmb2Magic[4] = {0xFE, 'S', 'M', 'B'};
constexpr size_t kSmb2HeaderSize = 64;

constexpr uint16_t kCmdNegotiate = 0x0000;
constexpr uint16_t kCmdSessionSetup = 0x0001;
constexpr uint16_t kCmdLogoff = 0x0002;
constexpr uint16_t kCmdTreeConnect = 0x0003;
constexpr uint16_t kCmdTreeDisconnect = 0x0004;
constexpr uint16_t kCmdCreate = 0x0005;
constexpr uint16_t kCmdClose = 0x0006;
constexpr uint16_t kCmdFlush = 0x0007;
constexpr uint16_t kCmdRead = 0x0008;
constexpr uint16_t kCmdWrite = 0x0009;
constexpr uint16_t kCmdIoctl = 0x000B;
constexpr uint16_t kCmdEcho = 0x000D;
constexpr uint16_t kCmdQueryDirectory = 0x000E;
constexpr uint16_t kCmdQueryInfo = 0x0010;
constexpr uint16_t kCmdSetInfo = 0x0011;

constexpr uint32_t kFlagServerToRedir = 0x00000001u;
constexpr uint32_t kFlagRelatedOperations = 0x00000004u;

constexpr uint64_t kRelatedFileIdSentinel = 0xFFFFFFFFFFFFFFFFULL;
constexpr uint32_t kRelatedTreeIdSentinel = 0xFFFFFFFFu;

// SMB2 Negotiate capabilities
constexpr uint32_t kCapLeasing = 0x00000002u;
constexpr uint32_t kCapLargeMtu = 0x00000004u;
constexpr uint32_t kCapMultiChannel = 0x00000008u;
constexpr uint32_t kCapDirectoryLeasing = 0x00000020u;

// SMB2 Oplock & Lease flags
constexpr uint8_t kOplockLevelNone = 0x00;
constexpr uint8_t kOplockLevelLease = 0xFF;
constexpr uint32_t kLeaseReadCaching = 0x00000001u;
constexpr uint32_t kLeaseHandleCaching = 0x00000002u;
constexpr uint32_t kLeaseWriteCaching = 0x00000004u;

// NTSTATUS codes
constexpr uint32_t kStatusSuccess = 0x00000000u;
constexpr uint32_t kStatusNoMoreFiles = 0x80000006u;
constexpr uint32_t kStatusNotImplemented = 0xC0000002u;
constexpr uint32_t kStatusInvalidParameter = 0xC000000Du;
constexpr uint32_t kStatusEndOfFile = 0xC0000011u;
constexpr uint32_t kStatusAccessDenied = 0xC0000022u;
constexpr uint32_t kStatusObjectNameInvalid = 0xC0000033u;
constexpr uint32_t kStatusObjectNameNotFound = 0xC0000034u;
constexpr uint32_t kStatusObjectNameCollision = 0xC0000035u;
constexpr uint32_t kStatusDiskFull = 0xC000007Fu;
constexpr uint32_t kStatusMediaWriteProtected = 0xC00000A2u;
constexpr uint32_t kStatusNotSupported = 0xC00000BBu;
constexpr uint32_t kStatusFileClosed = 0xC0000128u;
constexpr uint32_t kStatusBadNetworkName = 0xC00000CCu;

// File attributes
constexpr uint32_t kAttrReadonly = 0x00000001u;
constexpr uint32_t kAttrDirectory = 0x00000010u;
constexpr uint32_t kAttrNormal = 0x00000080u;

// Create dispositions
constexpr uint32_t kFileSupersede = 0;
constexpr uint32_t kFileOpen = 1;
constexpr uint32_t kFileCreate = 2;
constexpr uint32_t kFileOpenIf = 3;
constexpr uint32_t kFileOverwrite = 4;
constexpr uint32_t kFileOverwriteIf = 5;

// Create options
constexpr uint32_t kFileDirectoryFile = 0x00000001u;
constexpr uint32_t kFileDeleteOnClose = 0x00001000u;

// SHM Portal & Ring Header Magics (8 bytes)
constexpr char kPortalMagic[8] = {'P', 'L', 'Y', 'S', 'H', 'M', '0', '1'};
constexpr char kDirectPortalMagic[8] = {'P', 'L', 'Y', 'D', 'I', 'R', '0', '1'};
constexpr char kRingMagic[8] = {'P', 'L', 'Y', 'R', 'N', 'G', '0', '1'};

inline void cpu_relax() {
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
    _mm_pause();
#else
    std::this_thread::yield();
#endif
}

// Little-endian helpers
uint16_t rd16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}
uint32_t rd32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t rd64(const uint8_t *p) {
    return static_cast<uint64_t>(rd32(p)) | (static_cast<uint64_t>(rd32(p + 4)) << 32);
}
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
void wr32_raw(uint8_t *p, uint32_t val) {
    p[0] = static_cast<uint8_t>(val & 0xFFu);
    p[1] = static_cast<uint8_t>((val >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((val >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((val >> 24) & 0xFFu);
}
void wr64_raw(uint8_t *p, uint64_t val) {
    wr32_raw(p, static_cast<uint32_t>(val & 0xFFFFFFFFu));
    wr32_raw(p + 4, static_cast<uint32_t>(val >> 32));
}
void push16(std::vector<uint8_t> &v, uint16_t val) {
    size_t off = v.size();
    v.resize(off + 2);
    wr16(v, off, val);
}
void push32(std::vector<uint8_t> &v, uint32_t val) {
    size_t off = v.size();
    v.resize(off + 4);
    wr32(v, off, val);
}

uint64_t fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(data[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

uint64_t unix_to_filetime(uint64_t unix_sec) {
    if (unix_sec == 0) unix_sec = static_cast<uint64_t>(std::time(nullptr));
    return (unix_sec + 11644473600ULL) * 10000000ULL;
}

std::string utf16le_to_utf8(const uint8_t *data, size_t byte_len) {
    std::string out;
    size_t n = byte_len / 2;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        uint16_t cu = rd16(data + i * 2);
        if (cu == 0) break;
        if (cu < 0x80) {
            out.push_back(static_cast<char>(cu));
        } else if (cu < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cu >> 6)));
            out.push_back(static_cast<char>(0x80 | (cu & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xE0 | (cu >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cu >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cu & 0x3F)));
        }
    }
    return out;
}

std::vector<uint8_t> utf8_to_utf16le(const std::string &s) {
    std::vector<uint8_t> out;
    out.reserve(s.size() * 2);
    for (unsigned char c : s) {
        push16(out, static_cast<uint16_t>(c));
    }
    return out;
}

std::string parent_rel(const std::string &rel) {
    size_t pos = rel.rfind('/');
    return (pos == std::string::npos) ? std::string() : rel.substr(0, pos);
}

std::string base_rel(const std::string &rel) {
    size_t pos = rel.rfind('/');
    return (pos == std::string::npos) ? rel : rel.substr(pos + 1);
}

uint64_t current_pid() {
#ifdef _WIN32
    return static_cast<uint64_t>(::GetCurrentProcessId());
#else
    return static_cast<uint64_t>(::getpid());
#endif
}

void tune_loopback_socket(int64_t s, bool is_listener) {
    int buf_sz = 4 * 1024 * 1024;  // 4 MiB socket buffers
#ifdef _WIN32
    SOCKET ws = static_cast<SOCKET>(s);
    ::setsockopt(ws, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char *>(&buf_sz), sizeof(buf_sz));
    ::setsockopt(ws, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char *>(&buf_sz), sizeof(buf_sz));
    if (!is_listener) {
        int nodelay = 1;
        ::setsockopt(ws, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&nodelay), sizeof(nodelay));
    }
    constexpr DWORD kSioLoopbackFastPath = 0x98000010u;
    int fast_path = 1;
    DWORD bytes_ret = 0;
    ::WSAIoctl(ws, kSioLoopbackFastPath, &fast_path, sizeof(fast_path),
               nullptr, 0, &bytes_ret, nullptr, nullptr);
#else
    int fd = static_cast<int>(s);
    ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    if (!is_listener) {
        int nodelay = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    }
#endif
}

#ifdef _WIN32
void ensure_winsock() {
    static std::once_flag once;
    std::call_once(once, []() {
        WSADATA wsa{};
        ::WSAStartup(MAKEWORD(2, 2), &wsa);
    });
}
void close_sock(int64_t s) {
    if (s >= 0) {
        ::shutdown(static_cast<SOCKET>(s), SD_BOTH);
        ::closesocket(static_cast<SOCKET>(s));
    }
}
bool send_all(int64_t s, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int chunk = static_cast<int>(std::min<size_t>(len - sent, 4u * 1024u * 1024u));
        int n = ::send(static_cast<SOCKET>(s), reinterpret_cast<const char *>(buf + sent), chunk, 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
bool recv_all(int64_t s, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int chunk = static_cast<int>(std::min<size_t>(len - got, 4u * 1024u * 1024u));
        int n = ::recv(static_cast<SOCKET>(s), reinterpret_cast<char *>(buf + got), chunk, 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}
#else
void close_sock(int64_t s) {
    if (s >= 0) {
        ::shutdown(static_cast<int>(s), SHUT_RDWR);
        ::close(static_cast<int>(s));
    }
}
bool send_all(int64_t s, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
#ifdef MSG_NOSIGNAL
        ssize_t n = ::send(static_cast<int>(s), buf + sent, len - sent, MSG_NOSIGNAL);
#else
        ssize_t n = ::send(static_cast<int>(s), buf + sent, len - sent, 0);
#endif
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
bool recv_all(int64_t s, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = ::recv(static_cast<int>(s), buf + got, len - got, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}
#endif

void init_smb2_reply_header(std::vector<uint8_t> &reply,
                            uint16_t cmd,
                            uint32_t status,
                            uint64_t msg_id,
                            uint32_t tree_id,
                            uint64_t session_id,
                            uint16_t credits = 1,
                            bool is_related = false) {
    reply.assign(kSmb2HeaderSize, 0);
    std::memcpy(reply.data(), kSmb2Magic, 4);
    wr16(reply, 4, static_cast<uint16_t>(kSmb2HeaderSize));
    wr16(reply, 6, 1);
    wr32(reply, 8, status);
    wr16(reply, 12, cmd);
    wr16(reply, 14, credits);
    wr32(reply, 16, kFlagServerToRedir | (is_related ? kFlagRelatedOperations : 0u));
    wr32(reply, 20, 0);
    wr64(reply, 24, msg_id);
    wr32(reply, 36, tree_id);
    wr64(reply, 40, session_id);
}

void append_smb2_error_body(std::vector<uint8_t> &reply) {
    push16(reply, 9);
    reply.push_back(0);
    reply.push_back(0);
    push32(reply, 0);
    reply.push_back(0);
}

struct ParsedLeaseRequest {
    bool present = false;
    bool is_v2 = false;
    uint8_t lease_key[16]{};
    uint32_t requested_state = 0;
    uint8_t parent_lease_key[16]{};
    uint32_t flags = 0;
};

ParsedLeaseRequest parse_create_lease_context(const uint8_t *pdu,
                                              size_t pdu_len,
                                              uint32_t ctx_off,
                                              uint32_t ctx_len) {
    ParsedLeaseRequest res{};
    if (ctx_off < kSmb2HeaderSize || ctx_len == 0 ||
        static_cast<size_t>(ctx_off) + static_cast<size_t>(ctx_len) > pdu_len) {
        return res;
    }
    size_t pos = ctx_off;
    size_t end = static_cast<size_t>(ctx_off) + static_cast<size_t>(ctx_len);
    for (int guard = 0; guard < 16 && pos + 16 <= end; ++guard) {
        uint32_t next = rd32(pdu + pos + 0);
        uint16_t name_off = rd16(pdu + pos + 4);
        uint16_t name_len = rd16(pdu + pos + 6);
        uint16_t data_off = rd16(pdu + pos + 10);
        uint32_t data_len = rd32(pdu + pos + 12);
        if (name_len == 4 &&
            pos + name_off + 4 <= end &&
            std::memcmp(pdu + pos + name_off, "RqLs", 4) == 0) {
            if (pos + data_off + 32 <= end && data_len >= 32) {
                const uint8_t *d = pdu + pos + data_off;
                res.present = true;
                std::memcpy(res.lease_key, d + 0, 16);
                res.requested_state = rd32(d + 16);
                res.flags = rd32(d + 20);
                if (data_len >= 52 && pos + data_off + 52 <= end) {
                    res.is_v2 = true;
                    std::memcpy(res.parent_lease_key, d + 32, 16);
                }
                return res;
            }
        }
        if (next == 0 || pos + next > end) break;
        pos += next;
    }
    return res;
}

void append_lease_response_context(std::vector<uint8_t> &reply,
                                   size_t create_body_base,
                                   const ParsedLeaseRequest &req,
                                   uint32_t granted_state) {
    while ((reply.size() & 7u) != 0) reply.push_back(0);
    uint32_t ctx_off = static_cast<uint32_t>(reply.size());
    const uint32_t data_len = req.is_v2 ? 52u : 32u;
    const size_t ctx_size = 24u + data_len;
    reply.resize(ctx_off + ctx_size, 0);

    wr32(reply, ctx_off + 0, 0);
    wr16(reply, ctx_off + 4, 16);
    wr16(reply, ctx_off + 6, 4);
    wr16(reply, ctx_off + 10, 24);
    wr32(reply, ctx_off + 12, data_len);
    std::memcpy(reply.data() + ctx_off + 16, "RqLs", 4);

    size_t d = ctx_off + 24;
    std::memcpy(reply.data() + d + 0, req.lease_key, 16);
    wr32(reply, d + 16, granted_state);
    wr32(reply, d + 20, req.flags & 0x00000004u);
    wr64(reply, d + 24, 0);
    if (req.is_v2) {
        std::memcpy(reply.data() + d + 32, req.parent_lease_key, 16);
        wr16(reply, d + 48, 1);
        wr16(reply, d + 50, 0);
    }

    reply[create_body_base + 2] = kOplockLevelLease;
    wr32(reply, create_body_base + 80, ctx_off);
    wr32(reply, create_body_base + 84, static_cast<uint32_t>(ctx_size));
}

}  // namespace

// ---- HostDirReadonlySource (Lock-Free POSIX / Thread-Safe Win32 LRU Handle Pool) ----

HostDirReadonlySource::OpenFd::~OpenFd() {
    if (raw_handle < 0) return;
#ifdef _WIN32
    HANDLE wh = reinterpret_cast<HANDLE>(static_cast<intptr_t>(raw_handle));
    if (wh != INVALID_HANDLE_VALUE && wh != nullptr) {
        ::CloseHandle(wh);
    }
#else
    ::close(static_cast<int>(raw_handle));
#endif
}

HostDirReadonlySource::HostDirReadonlySource(std::string root_dir, size_t max_open_handles)
    : root_dir_(std::move(root_dir)),
      max_open_handles_(std::max<size_t>(1, max_open_handles)) {}

HostDirReadonlySource::~HostDirReadonlySource() {
    std::lock_guard<std::mutex> lk(pool_mu_);
    pool_.clear();
    lru_order_.clear();
}

std::shared_ptr<HostDirReadonlySource::OpenFd>
HostDirReadonlySource::acquire_handle(const std::string &rel_path) const {
    {
        std::lock_guard<std::mutex> lk(pool_mu_);
        auto it = pool_.find(rel_path);
        if (it != pool_.end()) {
            lru_order_.splice(lru_order_.begin(), lru_order_, it->second.second);
            return it->second.first;
        }
    }

    // Open outside pool_mu_ to avoid blocking concurrent threads on open()
    fs::path p = fs::path(root_dir_) / rel_path;
    int64_t raw = -1;
#ifdef _WIN32
    HANDLE wh = ::CreateFileW(
        p.wstring().c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (wh == INVALID_HANDLE_VALUE) return nullptr;
    raw = static_cast<int64_t>(reinterpret_cast<intptr_t>(wh));
#else
    int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return nullptr;
    raw = static_cast<int64_t>(fd);
#endif
    auto guard = std::make_shared<OpenFd>(raw);

    std::lock_guard<std::mutex> lk(pool_mu_);
    auto it = pool_.find(rel_path);
    if (it != pool_.end()) {
        lru_order_.splice(lru_order_.begin(), lru_order_, it->second.second);
        return it->second.first;  // guard closes duplicate handle on scope exit
    }
    if (pool_.size() >= max_open_handles_ && !lru_order_.empty()) {
        const std::string &victim = lru_order_.back();
        pool_.erase(victim);
        lru_order_.pop_back();
    }
    lru_order_.push_front(rel_path);
    pool_.emplace(rel_path, std::make_pair(guard, lru_order_.begin()));
    return guard;
}

bool HostDirReadonlySource::stat_entry(const std::string &rel_path, Smb3EntryMeta *out) const {
    if (!out) return false;
    std::error_code ec;
    fs::path p = rel_path.empty() ? fs::path(root_dir_) : (fs::path(root_dir_) / rel_path);
    auto st = fs::status(p, ec);
    if (ec || !fs::exists(st)) return false;
    out->name = base_rel(rel_path);
    out->is_dir = fs::is_directory(st);
    out->size = out->is_dir ? 0 : fs::file_size(p, ec);
    out->mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
    return true;
}

bool HostDirReadonlySource::list_dir(const std::string &rel_path, std::vector<Smb3EntryMeta> *out) const {
    if (!out) return false;
    out->clear();
    std::error_code ec;
    fs::path p = rel_path.empty() ? fs::path(root_dir_) : (fs::path(root_dir_) / rel_path);
    if (!fs::is_directory(p, ec)) return false;
    for (const auto &ent : fs::directory_iterator(p, ec)) {
        if (ec) break;
        Smb3EntryMeta m;
        m.name = ent.path().filename().string();
        std::error_code sec;
        m.is_dir = ent.is_directory(sec);
        m.size = m.is_dir ? 0 : ent.file_size(sec);
        m.mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
        out->push_back(std::move(m));
    }
    return true;
}

int64_t HostDirReadonlySource::read_at(const std::string &rel_path,
                                       uint64_t offset,
                                       uint8_t *buf,
                                       size_t len) const {
    if (!buf) return -1;
    auto handle = acquire_handle(rel_path);
    if (!handle) return -1;

#ifndef _WIN32
    // Lock-free atomic positioned read across all Multichannel threads!
    ssize_t n = ::pread(static_cast<int>(handle->raw_handle), buf, len, static_cast<off_t>(offset));
    return (n < 0) ? -1 : static_cast<int64_t>(n);
#else
    std::lock_guard<std::mutex> iolk(handle->io_mu);
    HANDLE wh = reinterpret_cast<HANDLE>(static_cast<intptr_t>(handle->raw_handle));
    size_t total = 0;
    while (total < len) {
        OVERLAPPED ov{};
        uint64_t pos = offset + total;
        ov.Offset = static_cast<DWORD>(pos & 0xFFFFFFFFULL);
        ov.OffsetHigh = static_cast<DWORD>(pos >> 32);
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - total, 0x7FFFFFFFu));
        DWORD got = 0;
        BOOL ok = ::ReadFile(wh, buf + total, chunk, &got, &ov);
        if (!ok) {
            DWORD err = ::GetLastError();
            if (err == ERROR_HANDLE_EOF) break;
            return (total > 0) ? static_cast<int64_t>(total) : -1;
        }
        if (got == 0) break;
        total += static_cast<size_t>(got);
        if (got < chunk) break;
    }
    return static_cast<int64_t>(total);
#endif
}

uint64_t HostDirReadonlySource::total_virtual_bytes() const {
    uint64_t total = 0;
    std::error_code ec;
    for (const auto &ent : fs::recursive_directory_iterator(root_dir_, ec)) {
        if (ec) break;
        std::error_code fec;
        if (ent.is_regular_file(fec)) total += ent.file_size(fec);
    }
    return total;
}

bool HostDirReadonlySource::resolve_direct_backing(const std::string &rel_path,
                                                   Smb3DirectBacking *out) const {
    if (!out || rel_path.empty()) return false;
    fs::path p = fs::path(root_dir_) / rel_path;
#ifdef _WIN32
    auto handle = acquire_handle(rel_path);
    if (!handle) return false;
    HANDLE wh = reinterpret_cast<HANDLE>(static_cast<intptr_t>(handle->raw_handle));
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(wh, &info)) return false;
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return false;
    uint64_t sz = (static_cast<uint64_t>(info.nFileSizeHigh) << 32) |
                  static_cast<uint64_t>(info.nFileSizeLow);
    if (sz == 0) return false;
    out->host_path = p.string();
    out->byte_offset = 0;
    out->byte_length = sz;
    out->file_seal = (static_cast<uint64_t>(info.dwVolumeSerialNumber) << 32) ^
                     ((static_cast<uint64_t>(info.nFileIndexHigh) << 32) |
                      static_cast<uint64_t>(info.nFileIndexLow));
    out->mtime_ns = ((static_cast<uint64_t>(info.ftLastWriteTime.dwHighDateTime) << 32) |
                     static_cast<uint64_t>(info.ftLastWriteTime.dwLowDateTime)) * 100ULL;
    return true;
#else
    struct stat st{};
    if (::stat(p.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) return false;
    out->host_path = p.string();
    out->byte_offset = 0;
    out->byte_length = static_cast<uint64_t>(st.st_size);
    out->file_seal = (static_cast<uint64_t>(st.st_dev) << 32) ^ static_cast<uint64_t>(st.st_ino);
#ifdef __APPLE__
    out->mtime_ns = static_cast<uint64_t>(st.st_mtimespec.tv_sec) * 1000000000ULL +
                    static_cast<uint64_t>(st.st_mtimespec.tv_nsec);
#else
    out->mtime_ns = static_cast<uint64_t>(st.st_mtim.tv_sec) * 1000000000ULL +
                    static_cast<uint64_t>(st.st_mtim.tv_nsec);
#endif
    return true;
#endif
}

bool HostDirReadonlySource::advise_read(const std::string &rel_path,
                                        uint64_t offset,
                                        size_t len,
                                        uint32_t /*flags*/) const {
    if (len == 0) return false;
    auto handle = acquire_handle(rel_path);
    if (!handle) return false;
#ifdef __linux__
    return ::posix_fadvise(static_cast<int>(handle->raw_handle),
                           static_cast<off_t>(offset),
                           static_cast<off_t>(len),
                           POSIX_FADV_WILLNEED) == 0;
#else
    (void)offset;
    return true;
#endif
}

bool HostDirReadonlySource::supports_zero_copy_sendfile() const {
#if defined(__linux__) || defined(_WIN32)
    return true;
#else
    return false;
#endif
}

bool HostDirReadonlySource::sendfile_to_socket(const std::string &rel_path,
                                               uint64_t offset,
                                               size_t len,
                                               int64_t client_sock,
                                               const uint8_t *hdr,
                                               size_t hdr_len) const {
    auto handle = acquire_handle(rel_path);
    if (!handle) return false;
#ifdef __linux__
    // Send NetBIOS + SMB2 READ header with MSG_MORE so kernel coalesces with sendfile()
    size_t hsent = 0;
    while (hsent < hdr_len) {
        int sflags = MSG_NOSIGNAL;
        if (len > 0) sflags |= MSG_MORE;
        ssize_t n = ::send(static_cast<int>(client_sock), hdr + hsent, hdr_len - hsent, sflags);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        hsent += static_cast<size_t>(n);
    }
    off_t sf_off = static_cast<off_t>(offset);
    size_t rem = len;
    int fd = static_cast<int>(handle->raw_handle);
    int sfd = static_cast<int>(client_sock);
    while (rem > 0) {
        ssize_t n = ::sendfile(sfd, fd, &sf_off, rem);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        rem -= static_cast<size_t>(n);
    }
    return true;
#elif defined(_WIN32)
    SOCKET ws = static_cast<SOCKET>(client_sock);
    static std::atomic<LPFN_TRANSMITFILE> cached_tx{nullptr};
    LPFN_TRANSMITFILE fn_tx = cached_tx.load(std::memory_order_acquire);
    if (!fn_tx) {
        GUID guid = WSAID_TRANSMITFILE;
        DWORD bytes_ret = 0;
        if (::WSAIoctl(ws, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof(guid),
                       &fn_tx, sizeof(fn_tx), &bytes_ret, nullptr, nullptr) == 0 && fn_tx) {
            cached_tx.store(fn_tx, std::memory_order_release);
        }
    }
    if (!fn_tx || len > 0x7FFFFFFEu) return false;
    std::lock_guard<std::mutex> iolk(handle->io_mu);
    HANDLE wh = reinterpret_cast<HANDLE>(static_cast<intptr_t>(handle->raw_handle));
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(offset);
    if (!::SetFilePointerEx(wh, li, nullptr, FILE_BEGIN)) return false;
    TRANSMIT_FILE_BUFFERS tfb{};
    tfb.Head = const_cast<uint8_t *>(hdr);
    tfb.HeadLength = static_cast<DWORD>(hdr_len);
    return fn_tx(ws, wh, static_cast<DWORD>(len), 0, nullptr, &tfb, 0) != FALSE;
#else
    (void)offset;
    (void)len;
    (void)client_sock;
    (void)hdr;
    (void)hdr_len;
    return false;
#endif
}

// ---- ShmPortalRegion RAII ----

Smb3LoopbackServer::ShmPortalRegion::~ShmPortalRegion() {
#ifdef _WIN32
    if (mapped_ptr) {
        ::UnmapViewOfFile(mapped_ptr);
        mapped_ptr = nullptr;
    }
    if (os_handle >= 0) {
        HANDLE h = reinterpret_cast<HANDLE>(static_cast<intptr_t>(os_handle));
        if (h != nullptr && h != INVALID_HANDLE_VALUE) ::CloseHandle(h);
        os_handle = -1;
    }
#else
    if (mapped_ptr && mapped_ptr != MAP_FAILED && total_size > 0) {
        ::munmap(mapped_ptr, static_cast<size_t>(total_size));
        mapped_ptr = nullptr;
    }
    if (os_handle >= 0) {
        ::close(static_cast<int>(os_handle));
        os_handle = -1;
    }
    if (!shm_name.empty()) {
        ::shm_unlink(shm_name.c_str());
    }
#endif
}

Smb3LoopbackServer::ShmRingRegion::~ShmRingRegion() {
    stop_flag.store(true, std::memory_order_release);
    if (worker.joinable()) {
        worker.join();
    }
#ifdef _WIN32
    if (mapped_ptr) {
        ::UnmapViewOfFile(mapped_ptr);
        mapped_ptr = nullptr;
    }
    if (os_handle >= 0) {
        HANDLE h = reinterpret_cast<HANDLE>(static_cast<intptr_t>(os_handle));
        if (h != nullptr && h != INVALID_HANDLE_VALUE) ::CloseHandle(h);
        os_handle = -1;
    }
#else
    if (mapped_ptr && mapped_ptr != MAP_FAILED && total_size > 0) {
        ::munmap(mapped_ptr, static_cast<size_t>(total_size));
        mapped_ptr = nullptr;
    }
    if (os_handle >= 0) {
        ::close(static_cast<int>(os_handle));
        os_handle = -1;
    }
    if (!shm_name.empty()) {
        ::shm_unlink(shm_name.c_str());
    }
#endif
}

// ---- Smb3LoopbackServer ----

Smb3LoopbackServer::Smb3LoopbackServer(std::shared_ptr<ISmb3ReadonlySource> source,
                                       Smb3ServerOptions opts)
    : source_(std::move(source)), opts_(std::move(opts)) {
    const uint8_t guid[16] = {
        0x50, 0x4C, 0x59, 0x46, 0x53, 0x33, 0x4C, 0x42,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };
    std::memcpy(server_guid_, guid, 16);
}

Smb3LoopbackServer::~Smb3LoopbackServer() {
    stop();
}

bool Smb3LoopbackServer::normalize_rel_path(const std::string &raw, std::string *out) {
    if (!out) return false;
    std::string s = raw;
    std::replace(s.begin(), s.end(), '\\', '/');
    std::vector<std::string> parts;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && s[i] == '/') ++i;
        if (i >= s.size()) break;
        size_t j = s.find('/', i);
        std::string seg = (j == std::string::npos) ? s.substr(i) : s.substr(i, j - i);
        if (seg == "..") return false;
        if (seg != "." && !seg.empty()) {
            parts.push_back(std::move(seg));
        }
        if (j == std::string::npos) break;
        i = j + 1;
    }
    std::string res;
    for (size_t k = 0; k < parts.size(); ++k) {
        if (k > 0) res.push_back('/');
        res.append(parts[k]);
    }
    *out = std::move(res);
    return true;
}

bool Smb3LoopbackServer::start() {
    if (running_.load(std::memory_order_acquire)) return true;
#ifdef _WIN32
    ensure_winsock();
#endif
    int64_t sock = static_cast<int64_t>(::socket(AF_INET, SOCK_STREAM, 0));
    if (sock < 0) {
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "socket() failed";
        return false;
    }

    int opt = 1;
    ::setsockopt(static_cast<int>(sock), SOL_SOCKET, SO_REUSEADDR,
                 reinterpret_cast<const char *>(&opt), sizeof(opt));
    tune_loopback_socket(sock, /*is_listener=*/true);

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(opts_.port);
    if (::inet_pton(AF_INET, opts_.bind_address.c_str(), &addr.sin_addr) != 1) {
        close_sock(sock);
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "invalid bind_address: " + opts_.bind_address;
        return false;
    }

    if (::bind(static_cast<int>(sock), reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        close_sock(sock);
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "bind() failed on " + opts_.bind_address;
        return false;
    }

    if (::listen(static_cast<int>(sock), 64) != 0) {
        close_sock(sock);
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "listen() failed";
        return false;
    }

    struct sockaddr_in bound{};
    socklen_t blen = sizeof(bound);
    if (::getsockname(static_cast<int>(sock), reinterpret_cast<struct sockaddr *>(&bound), &blen) == 0) {
        bound_port_ = ntohs(bound.sin_port);
    }

    listen_sock_ = sock;
    stop_requested_.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);
    accept_thread_ = std::thread(&Smb3LoopbackServer::accept_loop, this);
    return true;
}

void Smb3LoopbackServer::stop() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        stop_shm_rings();
        clear_shm_portals();
        return;
    }
    stop_requested_.store(true, std::memory_order_release);
    if (listen_sock_ >= 0) {
        close_sock(listen_sock_);
        listen_sock_ = -1;
    }
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    std::vector<int64_t> clients;
    std::vector<std::thread> threads;
    {
        std::lock_guard<std::mutex> lk(clients_mu_);
        clients.swap(active_clients_);
        threads.swap(client_threads_);
    }
    for (int64_t s : clients) close_sock(s);
    for (auto &t : threads) {
        if (t.joinable()) t.join();
    }
    stop_shm_rings();
    clear_shm_portals();
}

std::string Smb3LoopbackServer::last_error() const {
    std::lock_guard<std::mutex> lk(err_mu_);
    return last_error_;
}

void Smb3LoopbackServer::clear_shm_portals() {
    std::lock_guard<std::mutex> lk(portal_mu_);
    shm_portals_.clear();
    ++portal_generation_;
}

void Smb3LoopbackServer::stop_shm_rings() {
    std::vector<std::unique_ptr<ShmRingRegion>> rings;
    {
        std::lock_guard<std::mutex> lk(portal_mu_);
        rings.swap(shm_rings_);
    }
    for (auto &r : rings) {
        if (!r) continue;
        r->stop_flag.store(true, std::memory_order_release);
        if (r->mapped_ptr) {
            auto *hdr = reinterpret_cast<ShmRingHeader *>(r->mapped_ptr);
            hdr->flags |= 1u;
        }
        if (r->worker.joinable()) {
            r->worker.join();
        }
    }
    // Destruction of `rings` unmaps and unlinks each SHM object safely after worker join.
}

void Smb3LoopbackServer::rollback_cow() {
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        cow_files_.clear();
        cow_dirs_.clear();
        cow_whiteouts_.clear();
        cow_bytes_used_ = 0;
    }
    clear_shm_portals();
}

Smb3ServerStats Smb3LoopbackServer::stats() const {
    Smb3ServerStats s{};
    s.requests_served = requests_served_.load(std::memory_order_relaxed);
    s.compound_chains_served = compound_chains_served_.load(std::memory_order_relaxed);
    s.leases_granted = leases_granted_.load(std::memory_order_relaxed);
    s.reflink_bytes_cloned = reflink_bytes_cloned_.load(std::memory_order_relaxed);
    s.portal_grants = portal_grants_.load(std::memory_order_relaxed);
    s.direct_portal_grants = direct_portal_grants_.load(std::memory_order_relaxed);
    s.zero_copy_wire_bytes = zero_copy_wire_bytes_.load(std::memory_order_relaxed);
    s.shm_ring_ops_served = shm_ring_ops_served_.load(std::memory_order_relaxed);
    s.prefetch_hints_accepted = prefetch_hints_accepted_.load(std::memory_order_relaxed);
    s.bytes_read = bytes_read_.load(std::memory_order_relaxed);
    s.bytes_written = bytes_written_.load(std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(state_mu_);
    s.cow_bytes_used = cow_bytes_used_;
    s.cow_files_modified = cow_files_.size();
    s.cow_whiteouts = cow_whiteouts_.size();
    return s;
}

std::string Smb3LoopbackServer::build_virtual_portal_manifest() const {
    return "protocol=plyfs-smb3-portal/1\n"
           "ioctl_query_portal=0x0009C003\n"
           "ioctl_open_ring=0x0009C004\n"
           "ioctl_prefetch_hints=0x0009C005\n"
           "ioctl_cow_rollback=0x0009C001\n"
           "ioctl_query_stats=0x0009C002\n"
           "direct_portal=1\n"
           "alignment=65536\n"
           "data_offset=65536\n"
           "multichannel=" + std::to_string(opts_.multichannel_count) + "\n";
}

bool Smb3LoopbackServer::is_cow_untouched(const std::string &rel_path) const {
    if (rel_path.empty() || rel_path == ".plyfs" || rel_path == ".plyfs/portal") return false;
    std::lock_guard<std::mutex> lk(state_mu_);
    return cow_files_.find(rel_path) == cow_files_.end() &&
           cow_whiteouts_.find(rel_path) == cow_whiteouts_.end();
}

uint32_t Smb3LoopbackServer::publish_shm_portal(const std::string &rel_path,
                                                uint32_t req_flags,
                                                std::vector<uint8_t> *descriptor_out) {
    if (!opts_.enable_shm_portal || !descriptor_out) return kStatusNotSupported;
    Smb3EntryMeta meta{};
    if (!merged_stat(rel_path, &meta) || meta.is_dir) return kStatusObjectNameNotFound;
    if (meta.size > opts_.max_portal_bytes) return kStatusDiskFull;

    // Tech 1: Zero-Copy Direct Backing Portal (PLYDIR01) when caller opts in and file is RO & untouched
    if ((req_flags & kPortalReqDirectBacking) != 0 && source_ && is_cow_untouched(rel_path)) {
        Smb3DirectBacking db{};
        if (source_->resolve_direct_backing(rel_path, &db) &&
            db.byte_length > 0 && db.byte_length <= opts_.max_portal_bytes &&
            !db.host_path.empty()) {
            uint64_t gen = 1;
            {
                std::lock_guard<std::mutex> plk(portal_mu_);
                gen = portal_generation_;
            }
            descriptor_out->assign(56u + db.host_path.size(), 0);
            std::memcpy(descriptor_out->data(), kDirectPortalMagic, 8);
            wr32(*descriptor_out, 8, kSmb3PortalVersion);
            wr32(*descriptor_out, 12, kSmb3PortalAlignment);
            wr64(*descriptor_out, 16, db.byte_offset);
            wr64(*descriptor_out, 24, db.byte_length);
            wr64(*descriptor_out, 32, gen);
            wr64(*descriptor_out, 40, db.file_seal);
            wr32(*descriptor_out, 48, kPortalReqDirectBacking);
            wr32(*descriptor_out, 52, static_cast<uint32_t>(db.host_path.size()));
            std::memcpy(descriptor_out->data() + 56u, db.host_path.data(), db.host_path.size());
            direct_portal_grants_.fetch_add(1, std::memory_order_relaxed);
            portal_grants_.fetch_add(1, std::memory_order_relaxed);
            return kStatusSuccess;
        }
    }

    auto encode_desc = [&](const ShmPortalRegion &reg) {
        descriptor_out->assign(44u + reg.shm_name.size(), 0);
        std::memcpy(descriptor_out->data(), kPortalMagic, 8);
        wr32(*descriptor_out, 8, kSmb3PortalVersion);
        wr32(*descriptor_out, 12, kSmb3PortalAlignment);
        wr64(*descriptor_out, 16, kSmb3PortalDataOffset);
        wr64(*descriptor_out, 24, reg.data_size);
        wr64(*descriptor_out, 32, reg.generation);
        wr32(*descriptor_out, 40, static_cast<uint32_t>(reg.shm_name.size()));
        if (!reg.shm_name.empty()) {
            std::memcpy(descriptor_out->data() + 44u, reg.shm_name.data(), reg.shm_name.size());
        }
    };

    std::lock_guard<std::mutex> plk(portal_mu_);
    auto existing = shm_portals_.find(rel_path);
    if (existing != shm_portals_.end() && existing->second &&
        existing->second->data_size == meta.size) {
        encode_desc(*existing->second);
        portal_grants_.fetch_add(1, std::memory_order_relaxed);
        return kStatusSuccess;
    }

    uint64_t total_size = kSmb3PortalDataOffset + ((meta.size + 65535ULL) & ~65535ULL);
    if (total_size < kSmb3PortalDataOffset + 65536ULL) {
        total_size = kSmb3PortalDataOffset + 65536ULL;
    }

    auto reg = std::make_unique<ShmPortalRegion>();
    reg->data_size = meta.size;
    reg->total_size = total_size;
    reg->generation = portal_generation_;
    uint64_t seq = next_portal_seq_++;

#ifdef _WIN32
    reg->shm_name = "Local\\plyfs_smb3_p_" + std::to_string(current_pid()) + "_" + std::to_string(seq);
    std::wstring wname(reg->shm_name.begin(), reg->shm_name.end());
    DWORD hi = static_cast<DWORD>(total_size >> 32);
    DWORD lo = static_cast<DWORD>(total_size & 0xFFFFFFFFULL);
    HANDLE hmap = ::CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, hi, lo, wname.c_str());
    if (!hmap) return kStatusAccessDenied;
    void *ptr = ::MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, static_cast<SIZE_T>(total_size));
    if (!ptr) {
        ::CloseHandle(hmap);
        return kStatusAccessDenied;
    }
    reg->os_handle = static_cast<int64_t>(reinterpret_cast<intptr_t>(hmap));
    reg->mapped_ptr = ptr;
#else
    reg->shm_name = "/plyfs_smb3_p_" + std::to_string(current_pid()) + "_" + std::to_string(seq);
    ::shm_unlink(reg->shm_name.c_str());
    int fd = ::shm_open(reg->shm_name.c_str(), O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) return kStatusAccessDenied;
    if (::ftruncate(fd, static_cast<off_t>(total_size)) != 0) {
        ::close(fd);
        ::shm_unlink(reg->shm_name.c_str());
        return kStatusDiskFull;
    }
    void *ptr = ::mmap(nullptr, static_cast<size_t>(total_size), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        ::close(fd);
        ::shm_unlink(reg->shm_name.c_str());
        return kStatusAccessDenied;
    }
    reg->os_handle = static_cast<int64_t>(fd);
    reg->mapped_ptr = ptr;
#endif

    // Populate 64 KiB-aligned payload directly into SHM
    uint8_t *base = static_cast<uint8_t *>(reg->mapped_ptr);
    std::memset(base, 0, 64);
    uint8_t *data_dst = base + kSmb3PortalDataOffset;
    uint64_t copied = 0;
    while (copied < meta.size) {
        size_t chunk = static_cast<size_t>(std::min<uint64_t>(meta.size - copied, 4ULL * 1024ULL * 1024ULL));
        int64_t n = merged_read_at(rel_path, copied, data_dst + copied, chunk);
        if (n <= 0) break;
        copied += static_cast<uint64_t>(n);
    }
    reg->data_size = copied;

    // Write 64-byte portal header
    std::memcpy(base + 0, kPortalMagic, 8);
    wr32_raw(base + 8, kSmb3PortalVersion);
    wr32_raw(base + 12, kSmb3PortalAlignment);
    wr64_raw(base + 16, kSmb3PortalDataOffset);
    wr64_raw(base + 24, copied);
    wr64_raw(base + 32, reg->generation);
    wr64_raw(base + 40, fnv1a_64(data_dst, static_cast<size_t>(std::min<uint64_t>(copied, 65536ULL))));

    encode_desc(*reg);
    shm_portals_[rel_path] = std::move(reg);
    portal_grants_.fetch_add(1, std::memory_order_relaxed);
    return kStatusSuccess;
}

uint32_t Smb3LoopbackServer::open_shm_ring(std::vector<uint8_t> *descriptor_out) {
    if (!opts_.enable_shm_portal || !descriptor_out) return kStatusNotSupported;
    std::lock_guard<std::mutex> plk(portal_mu_);
    if (shm_rings_.size() >= opts_.max_shm_rings) return kStatusDiskFull;

    uint32_t entries = opts_.shm_ring_entries;
    if (entries < 16u) entries = 16u;
    if (entries > 256u) entries = 256u;
    // Round down to power of two
    uint32_t pow2 = 16u;
    while ((pow2 << 1) <= entries) pow2 <<= 1;
    entries = pow2;

    uint64_t arena_cap = std::max<uint64_t>(opts_.shm_ring_arena_bytes, 256ULL * 1024ULL);
    arena_cap = (arena_cap + 65535ULL) & ~65535ULL;
    uint64_t total_size = kSmb3RingDataOffset + arena_cap;

    auto reg = std::make_unique<ShmRingRegion>();
    reg->total_size = total_size;
    reg->generation = portal_generation_;
    reg->entries = entries;
    reg->data_capacity = arena_cap;
    uint64_t seq = next_portal_seq_++;

#ifdef _WIN32
    reg->shm_name = "Local\\plyfs_smb3_r_" + std::to_string(current_pid()) + "_" + std::to_string(seq);
    std::wstring wname(reg->shm_name.begin(), reg->shm_name.end());
    DWORD hi = static_cast<DWORD>(total_size >> 32);
    DWORD lo = static_cast<DWORD>(total_size & 0xFFFFFFFFULL);
    HANDLE hmap = ::CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, hi, lo, wname.c_str());
    if (!hmap) return kStatusAccessDenied;
    void *ptr = ::MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, static_cast<SIZE_T>(total_size));
    if (!ptr) {
        ::CloseHandle(hmap);
        return kStatusAccessDenied;
    }
    reg->os_handle = static_cast<int64_t>(reinterpret_cast<intptr_t>(hmap));
    reg->mapped_ptr = ptr;
#else
    reg->shm_name = "/plyfs_smb3_r_" + std::to_string(current_pid()) + "_" + std::to_string(seq);
    ::shm_unlink(reg->shm_name.c_str());
    int fd = ::shm_open(reg->shm_name.c_str(), O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) return kStatusAccessDenied;
    if (::ftruncate(fd, static_cast<off_t>(total_size)) != 0) {
        ::close(fd);
        ::shm_unlink(reg->shm_name.c_str());
        return kStatusDiskFull;
    }
    void *ptr = ::mmap(nullptr, static_cast<size_t>(total_size), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        ::close(fd);
        ::shm_unlink(reg->shm_name.c_str());
        return kStatusAccessDenied;
    }
    reg->os_handle = static_cast<int64_t>(fd);
    reg->mapped_ptr = ptr;
#endif

    auto *hdr = new (reg->mapped_ptr) ShmRingHeader();
    std::memcpy(hdr->magic, kRingMagic, 8);
    hdr->version = kSmb3RingVersion;
    hdr->ring_entries = entries;
    hdr->generation = reg->generation;
    hdr->data_offset = kSmb3RingDataOffset;
    hdr->data_capacity = arena_cap;
    hdr->flags = 0;
    hdr->reserved0 = 0;
    hdr->sq_head.store(0, std::memory_order_relaxed);
    hdr->sq_tail.store(0, std::memory_order_relaxed);
    hdr->cq_head.store(0, std::memory_order_relaxed);
    hdr->cq_tail.store(0, std::memory_order_relaxed);
    hdr->srv_sleeping.store(0, std::memory_order_relaxed);
    hdr->sq_doorbell.store(0, std::memory_order_relaxed);
    hdr->last_active_ns.store(0, std::memory_order_relaxed);

    descriptor_out->assign(44u + reg->shm_name.size(), 0);
    std::memcpy(descriptor_out->data(), kRingMagic, 8);
    wr32(*descriptor_out, 8, kSmb3RingVersion);
    wr32(*descriptor_out, 12, entries);
    wr64(*descriptor_out, 16, kSmb3RingDataOffset);
    wr64(*descriptor_out, 24, arena_cap);
    wr64(*descriptor_out, 32, reg->generation);
    wr32(*descriptor_out, 40, static_cast<uint32_t>(reg->shm_name.size()));
    std::memcpy(descriptor_out->data() + 44u, reg->shm_name.data(), reg->shm_name.size());

    ShmRingRegion *raw_reg = reg.get();
    reg->worker = std::thread(&Smb3LoopbackServer::ring_worker_loop, this, raw_reg);
    shm_rings_.push_back(std::move(reg));
    return kStatusSuccess;
}

void Smb3LoopbackServer::ring_worker_loop(ShmRingRegion *reg) {
    auto *base = static_cast<uint8_t *>(reg->mapped_ptr);
    auto *hdr = reinterpret_cast<ShmRingHeader *>(base);
    const uint32_t mask = reg->entries - 1u;
    auto *sqes = reinterpret_cast<ShmRingSqe *>(base + kSmb3RingSqOffset);
    auto *cqes = reinterpret_cast<ShmRingCqe *>(base + kSmb3RingSqOffset + static_cast<size_t>(reg->entries) * sizeof(ShmRingSqe));
    uint8_t *arena = base + kSmb3RingDataOffset;

    uint32_t idle_spins = 0;
    while (!reg->stop_flag.load(std::memory_order_acquire) &&
           !stop_requested_.load(std::memory_order_acquire)) {
        uint32_t h = hdr->sq_head.load(std::memory_order_relaxed);
        uint32_t t = hdr->sq_tail.load(std::memory_order_acquire);
        if (h == t) {
            if (idle_spins < 4000u) {
                ++idle_spins;
                cpu_relax();
                continue;
            }
            hdr->srv_sleeping.store(1u, std::memory_order_seq_cst);
            if (hdr->sq_tail.load(std::memory_order_seq_cst) == h &&
                !reg->stop_flag.load(std::memory_order_acquire) &&
                !stop_requested_.load(std::memory_order_acquire)) {
                std::this_thread::sleep_for(std::chrono::microseconds(50));
            }
            hdr->srv_sleeping.store(0u, std::memory_order_release);
            idle_spins = 0;
            continue;
        }
        idle_spins = 0;

        ShmRingSqe sqe = sqes[h & mask];
        ShmRingCqe cqe{};
        cqe.user_data = sqe.user_data;
        cqe.status = kStatusSuccess;
        cqe.generation = static_cast<uint32_t>(reg->generation & 0xFFFFFFFFULL);

        auto extract_path = [&](std::string *rel_out) -> bool {
            if (sqe.path_len == 0) {
                rel_out->clear();
                return true;
            }
            if (static_cast<uint64_t>(sqe.shm_path_off) + sqe.path_len > reg->data_capacity) {
                return false;
            }
            std::string raw(reinterpret_cast<const char *>(arena + sqe.shm_path_off), sqe.path_len);
            return normalize_rel_path(raw, rel_out);
        };

        switch (sqe.opcode) {
        case kRingOpPing:
            cqe.status = kStatusSuccess;
            break;
        case kRingOpStat: {
            std::string rel;
            Smb3EntryMeta meta{};
            if (!extract_path(&rel)) {
                cqe.status = kStatusObjectNameInvalid;
            } else if (!merged_stat(rel, &meta)) {
                cqe.status = kStatusObjectNameNotFound;
            } else {
                cqe.file_size = meta.size;
                cqe.attrs = meta.is_dir ? kAttrDirectory : (opts_.read_only ? kAttrReadonly : kAttrNormal);
            }
            break;
        }
        case kRingOpReadIntoShm: {
            std::string rel;
            if (!extract_path(&rel)) {
                cqe.status = kStatusObjectNameInvalid;
            } else if (sqe.shm_data_off > reg->data_capacity ||
                       sqe.length > reg->data_capacity - sqe.shm_data_off) {
                cqe.status = kStatusInvalidParameter;
            } else {
                int64_t n = merged_read_at(rel, sqe.file_offset, arena + sqe.shm_data_off, sqe.length);
                if (n < 0) {
                    cqe.status = kStatusObjectNameNotFound;
                } else {
                    cqe.bytes_xfer = static_cast<uint32_t>(n);
                    bytes_read_.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
                }
            }
            break;
        }
        case kRingOpCowWrite: {
            std::string rel;
            if (!extract_path(&rel)) {
                cqe.status = kStatusObjectNameInvalid;
            } else if (sqe.shm_data_off > reg->data_capacity ||
                       sqe.length > reg->data_capacity - sqe.shm_data_off) {
                cqe.status = kStatusInvalidParameter;
            } else {
                cqe.status = cow_write_at(rel, sqe.file_offset, arena + sqe.shm_data_off, sqe.length);
                if (cqe.status == kStatusSuccess) {
                    cqe.bytes_xfer = sqe.length;
                    bytes_written_.fetch_add(sqe.length, std::memory_order_relaxed);
                }
            }
            break;
        }
        case kRingOpCowRollback:
            rollback_cow();
            cqe.status = kStatusSuccess;
            break;
        default:
            cqe.status = kStatusNotSupported;
            break;
        }

        uint32_t ct = hdr->cq_tail.load(std::memory_order_relaxed);
        cqes[ct & mask] = cqe;
        hdr->sq_head.store(h + 1u, std::memory_order_release);
        hdr->cq_tail.store(ct + 1u, std::memory_order_release);
        shm_ring_ops_served_.fetch_add(1, std::memory_order_relaxed);
    }
}

void Smb3LoopbackServer::accept_loop() {
    while (!stop_requested_.load(std::memory_order_acquire)) {
        struct sockaddr_in peer{};
        socklen_t plen = sizeof(peer);
        int64_t c = static_cast<int64_t>(
            ::accept(static_cast<int>(listen_sock_), reinterpret_cast<struct sockaddr *>(&peer), &plen));
        if (c < 0) {
            if (stop_requested_.load(std::memory_order_acquire)) break;
            continue;
        }
        tune_loopback_socket(c, /*is_listener=*/false);
        std::lock_guard<std::mutex> lk(clients_mu_);
        active_clients_.push_back(c);
        client_threads_.emplace_back(&Smb3LoopbackServer::handle_client, this, c);
    }
}

void Smb3LoopbackServer::handle_client(int64_t client_sock) {
    uint64_t conn_session_id = 0;
    uint32_t conn_tree_id = 0;

    std::vector<uint8_t> req_buf;
    std::vector<uint8_t> wire_reply;
    req_buf.reserve(64u * 1024u);
    wire_reply.reserve(64u * 1024u);

    while (!stop_requested_.load(std::memory_order_acquire)) {
        uint8_t nb_hdr[4]{};
        if (!recv_all(client_sock, nb_hdr, 4)) break;
        uint32_t frame_len = (static_cast<uint32_t>(nb_hdr[1]) << 16) |
                             (static_cast<uint32_t>(nb_hdr[2]) << 8) |
                             static_cast<uint32_t>(nb_hdr[3]);
        if (frame_len < kSmb2HeaderSize || frame_len > 16u * 1024u * 1024u) break;

        req_buf.resize(frame_len);
        if (!recv_all(client_sock, req_buf.data(), frame_len)) break;

        wire_reply.resize(4);
        ZeroCopyReadSpan zc{};
        if (!dispatch_smb2_frame(req_buf.data(), req_buf.size(), &wire_reply,
                                 &conn_session_id, &conn_tree_id, &zc)) {
            break;
        }

        uint32_t rlen = static_cast<uint32_t>(wire_reply.size() - 4u) + (zc.active ? zc.length : 0u);
        wire_reply[0] = 0x00;
        wire_reply[1] = static_cast<uint8_t>((rlen >> 16) & 0xFFu);
        wire_reply[2] = static_cast<uint8_t>((rlen >> 8) & 0xFFu);
        wire_reply[3] = static_cast<uint8_t>(rlen & 0xFFu);

        if (zc.active) {
            if (!source_->sendfile_to_socket(zc.rel_path, zc.offset, zc.length,
                                             client_sock, wire_reply.data(), wire_reply.size())) {
                break;  // Prevent stream desync if zero-copy send fails mid-frame
            }
            zero_copy_wire_bytes_.fetch_add(zc.length, std::memory_order_relaxed);
        } else {
            if (!send_all(client_sock, wire_reply.data(), wire_reply.size())) {
                break;
            }
        }
    }
    close_sock(client_sock);
}

bool Smb3LoopbackServer::merged_stat(const std::string &rel_path, Smb3EntryMeta *out) const {
    if (!out) return false;
    if (opts_.enable_shm_portal) {
        if (rel_path == ".plyfs") {
            out->name = ".plyfs";
            out->is_dir = true;
            out->size = 0;
            out->mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
            return true;
        }
        if (rel_path == ".plyfs/portal") {
            out->name = "portal";
            out->is_dir = false;
            out->size = build_virtual_portal_manifest().size();
            out->mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
            return true;
        }
    }
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        if (rel_path.empty()) {
            out->name = "";
            out->is_dir = true;
            out->size = 0;
            out->mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
            return true;
        }
        if (cow_whiteouts_.count(rel_path) > 0) return false;
        auto fit = cow_files_.find(rel_path);
        if (fit != cow_files_.end()) {
            out->name = base_rel(rel_path);
            out->is_dir = false;
            out->size = fit->second.size();
            out->mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
            return true;
        }
        if (cow_dirs_.count(rel_path) > 0) {
            out->name = base_rel(rel_path);
            out->is_dir = true;
            out->size = 0;
            out->mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
            return true;
        }
    }
    return source_ ? source_->stat_entry(rel_path, out) : false;
}

bool Smb3LoopbackServer::merged_list_dir(const std::string &rel_path,
                                         std::vector<Smb3EntryMeta> *out) const {
    if (!out) return false;
    out->clear();
    if (opts_.enable_shm_portal && rel_path == ".plyfs") {
        Smb3EntryMeta m;
        m.name = "portal";
        m.is_dir = false;
        m.size = build_virtual_portal_manifest().size();
        m.mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
        out->push_back(std::move(m));
        return true;
    }
    std::lock_guard<std::mutex> lk(state_mu_);
    std::unordered_map<std::string, Smb3EntryMeta> merged;

    if (source_) {
        std::vector<Smb3EntryMeta> base_entries;
        if (source_->list_dir(rel_path, &base_entries)) {
            for (auto &e : base_entries) {
                std::string child = rel_path.empty() ? e.name : (rel_path + "/" + e.name);
                if (cow_whiteouts_.count(child) == 0) {
                    merged[e.name] = std::move(e);
                }
            }
        }
    }
    for (const auto &kv : cow_files_) {
        if (parent_rel(kv.first) == rel_path) {
            Smb3EntryMeta m;
            m.name = base_rel(kv.first);
            m.is_dir = false;
            m.size = kv.second.size();
            m.mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
            merged[m.name] = std::move(m);
        }
    }
    for (const auto &d : cow_dirs_) {
        if (parent_rel(d) == rel_path) {
            Smb3EntryMeta m;
            m.name = base_rel(d);
            m.is_dir = true;
            m.size = 0;
            m.mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
            merged[m.name] = std::move(m);
        }
    }
    out->reserve(merged.size());
    for (auto &kv : merged) out->push_back(std::move(kv.second));
    std::sort(out->begin(), out->end(), [](const Smb3EntryMeta &a, const Smb3EntryMeta &b) {
        return a.name < b.name;
    });
    return true;
}

int64_t Smb3LoopbackServer::merged_read_at(const std::string &rel_path,
                                           uint64_t offset,
                                           uint8_t *buf,
                                           size_t len) const {
    if (opts_.enable_shm_portal && rel_path == ".plyfs/portal") {
        std::string manifest = build_virtual_portal_manifest();
        if (offset >= manifest.size()) return 0;
        size_t avail = static_cast<size_t>(std::min<uint64_t>(len, manifest.size() - offset));
        if (avail > 0) std::memcpy(buf, manifest.data() + offset, avail);
        return static_cast<int64_t>(avail);
    }
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        if (cow_whiteouts_.count(rel_path) > 0) return -1;
        auto fit = cow_files_.find(rel_path);
        if (fit != cow_files_.end()) {
            const auto &vec = fit->second;
            if (offset >= vec.size()) return 0;
            size_t avail = static_cast<size_t>(std::min<uint64_t>(len, vec.size() - offset));
            if (avail > 0) std::memcpy(buf, vec.data() + offset, avail);
            return static_cast<int64_t>(avail);
        }
    }
    return source_ ? source_->read_at(rel_path, offset, buf, len) : -1;
}

uint32_t Smb3LoopbackServer::cow_create_entry(const std::string &rel_path, bool is_dir, bool truncate) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        cow_whiteouts_.erase(rel_path);
        if (is_dir) {
            cow_dirs_.insert(rel_path);
            return kStatusSuccess;
        }
        auto it = cow_files_.find(rel_path);
        if (it != cow_files_.end()) {
            if (truncate) {
                cow_bytes_used_ -= it->second.size();
                it->second.clear();
            }
            return kStatusSuccess;
        }
        std::vector<uint8_t> data;
        Smb3EntryMeta meta;
        if (!truncate && source_ && source_->stat_entry(rel_path, &meta) && !meta.is_dir && meta.size > 0) {
            if (cow_bytes_used_ + meta.size > opts_.cow_budget_bytes) {
                return kStatusDiskFull;
            }
            data.resize(static_cast<size_t>(meta.size));
            int64_t n = source_->read_at(rel_path, 0, data.data(), data.size());
            if (n < 0) return kStatusAccessDenied;
            data.resize(static_cast<size_t>(n));
        }
        cow_bytes_used_ += data.size();
        cow_files_.emplace(rel_path, std::move(data));
    }
    {
        std::lock_guard<std::mutex> plk(portal_mu_);
        shm_portals_.erase(rel_path);
    }
    return kStatusSuccess;
}

uint32_t Smb3LoopbackServer::cow_write_at(const std::string &rel_path,
                                          uint64_t offset,
                                          const uint8_t *data,
                                          size_t len) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        auto it = cow_files_.find(rel_path);
        if (it == cow_files_.end()) {
            std::vector<uint8_t> base;
            Smb3EntryMeta meta;
            if (cow_whiteouts_.count(rel_path) == 0 && source_ &&
                source_->stat_entry(rel_path, &meta) && !meta.is_dir && meta.size > 0) {
                if (cow_bytes_used_ + meta.size > opts_.cow_budget_bytes) return kStatusDiskFull;
                base.resize(static_cast<size_t>(meta.size));
                int64_t n = source_->read_at(rel_path, 0, base.data(), base.size());
                if (n > 0) base.resize(static_cast<size_t>(n));
                else base.clear();
            }
            cow_bytes_used_ += base.size();
            cow_whiteouts_.erase(rel_path);
            it = cow_files_.emplace(rel_path, std::move(base)).first;
        }

        uint64_t end_pos = offset + len;
        if (end_pos > it->second.size()) {
            uint64_t growth = end_pos - it->second.size();
            if (cow_bytes_used_ + growth > opts_.cow_budget_bytes) return kStatusDiskFull;
            it->second.resize(static_cast<size_t>(end_pos), 0);
            cow_bytes_used_ += growth;
        }
        if (len > 0) {
            std::memcpy(it->second.data() + offset, data, len);
        }
    }
    {
        std::lock_guard<std::mutex> plk(portal_mu_);
        shm_portals_.erase(rel_path);
    }
    return kStatusSuccess;
}

uint32_t Smb3LoopbackServer::cow_delete_entry(const std::string &rel_path) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        auto it = cow_files_.find(rel_path);
        if (it != cow_files_.end()) {
            cow_bytes_used_ -= it->second.size();
            cow_files_.erase(it);
        }
        cow_dirs_.erase(rel_path);
        cow_whiteouts_.insert(rel_path);
    }
    {
        std::lock_guard<std::mutex> plk(portal_mu_);
        shm_portals_.erase(rel_path);
    }
    return kStatusSuccess;
}

uint32_t Smb3LoopbackServer::cow_set_eof(const std::string &rel_path, uint64_t new_size) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    uint32_t st = cow_write_at(rel_path, 0, nullptr, 0);
    if (st != kStatusSuccess) return st;
    std::lock_guard<std::mutex> lk(state_mu_);
    auto it = cow_files_.find(rel_path);
    if (it == cow_files_.end()) return kStatusObjectNameNotFound;
    if (new_size > it->second.size()) {
        uint64_t growth = new_size - it->second.size();
        if (cow_bytes_used_ + growth > opts_.cow_budget_bytes) return kStatusDiskFull;
        cow_bytes_used_ += growth;
        it->second.resize(static_cast<size_t>(new_size), 0);
    } else if (new_size < it->second.size()) {
        cow_bytes_used_ -= (it->second.size() - new_size);
        it->second.resize(static_cast<size_t>(new_size));
    }
    return kStatusSuccess;
}

uint32_t Smb3LoopbackServer::cow_duplicate_extents(const std::string &src_path,
                                                   uint64_t src_off,
                                                   const std::string &dst_path,
                                                   uint64_t dst_off,
                                                   uint64_t byte_count) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    if (byte_count == 0) return kStatusSuccess;
    if (byte_count > opts_.cow_budget_bytes) return kStatusDiskFull;
    std::vector<uint8_t> tmp(static_cast<size_t>(byte_count));
    int64_t n = merged_read_at(src_path, src_off, tmp.data(), tmp.size());
    if (n < 0) return kStatusObjectNameNotFound;
    if (static_cast<uint64_t>(n) < byte_count) {
        std::memset(tmp.data() + n, 0, static_cast<size_t>(byte_count - static_cast<uint64_t>(n)));
    }
    uint32_t st = cow_write_at(dst_path, dst_off, tmp.data(), tmp.size());
    if (st == kStatusSuccess) {
        reflink_bytes_cloned_.fetch_add(byte_count, std::memory_order_relaxed);
    }
    return st;
}

bool Smb3LoopbackServer::dispatch_smb2_frame(const uint8_t *req_data,
                                             size_t req_len,
                                             std::vector<uint8_t> *reply,
                                             uint64_t *conn_session_id,
                                             uint32_t *conn_tree_id,
                                             ZeroCopyReadSpan *zc_out) {
    if (!req_data || req_len < kSmb2HeaderSize || std::memcmp(req_data, kSmb2Magic, 4) != 0) {
        return false;
    }

    CompoundState cstate{};
    cstate.session_id = *conn_session_id;
    cstate.tree_id = *conn_tree_id;

    size_t off = 0;
    size_t pdu_count = 0;
    std::vector<uint8_t> sub_reply;

    while (off + kSmb2HeaderSize <= req_len) {
        const uint8_t *pdu = req_data + off;
        if (std::memcmp(pdu, kSmb2Magic, 4) != 0) return false;
        uint32_t next_cmd = rd32(pdu + 20);
        size_t pdu_len = (next_cmd == 0) ? (req_len - off) : static_cast<size_t>(next_cmd);
        if (pdu_len < kSmb2HeaderSize || off + pdu_len > req_len) return false;

        bool is_related = (pdu_count > 0) && ((rd32(pdu + 16) & kFlagRelatedOperations) != 0);
        bool is_tail = (next_cmd == 0);
        sub_reply.clear();
        if (!dispatch_single_pdu(pdu, pdu_len, is_related, is_tail, &sub_reply,
                                 conn_session_id, conn_tree_id, &cstate, zc_out)) {
            return false;
        }

        size_t sub_start = reply->size();
        reply->insert(reply->end(), sub_reply.begin(), sub_reply.end());

        if (next_cmd != 0) {
            size_t smb_payload_len = reply->size() - 4u;
            size_t pad = (8u - (smb_payload_len & 7u)) & 7u;
            if (pad > 0) reply->resize(reply->size() + pad, 0);
            uint32_t reply_next = static_cast<uint32_t>(reply->size() - sub_start);
            wr32(*reply, sub_start + 20, reply_next);
            off += pdu_len;
            ++pdu_count;
        } else {
            ++pdu_count;
            break;
        }
    }

    if (pdu_count > 1) {
        compound_chains_served_.fetch_add(1, std::memory_order_relaxed);
    }
    return pdu_count > 0;
}

bool Smb3LoopbackServer::dispatch_single_pdu(const uint8_t *pdu,
                                             size_t pdu_len,
                                             bool is_related,
                                             bool is_tail_pdu,
                                             std::vector<uint8_t> *reply,
                                             uint64_t *conn_session_id,
                                             uint32_t *conn_tree_id,
                                             CompoundState *cstate,
                                             ZeroCopyReadSpan *zc_out) {
    requests_served_.fetch_add(1, std::memory_order_relaxed);

    const uint16_t cmd = rd16(pdu + 12);
    const uint16_t credit_req = std::max<uint16_t>(1, rd16(pdu + 14));
    const uint16_t credit_grant = std::min<uint16_t>(std::max<uint16_t>(credit_req, 32), opts_.max_credits);
    const uint64_t msg_id = rd64(pdu + 24);
    uint32_t req_tree_id = rd32(pdu + 36);
    uint64_t req_session_id = rd64(pdu + 40);
    if (is_related) {
        if (req_session_id == kRelatedFileIdSentinel) req_session_id = cstate->session_id;
        if (req_tree_id == kRelatedTreeIdSentinel) req_tree_id = cstate->tree_id;
    }

    const uint8_t *body = pdu + kSmb2HeaderSize;
    const size_t body_len = pdu_len - kSmb2HeaderSize;

    auto fail = [&](uint32_t status) {
        cstate->last_status = status;
        init_smb2_reply_header(*reply, cmd, status, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        append_smb2_error_body(*reply);
        return true;
    };

    auto resolve_fid = [&](uint64_t raw_fid) -> uint64_t {
        if (is_related && raw_fid == kRelatedFileIdSentinel && cstate->has_file_id) {
            return cstate->file_id;
        }
        return raw_fid;
    };

    if (is_related && cstate->last_status != kStatusSuccess && cmd != kCmdCreate) {
        return fail(cstate->last_status);
    }

    switch (cmd) {
    case kCmdNegotiate: {
        uint16_t chosen = 0x0302;
        if (body_len >= 36) {
            uint16_t dcount = rd16(body + 2);
            uint16_t best = 0;
            for (uint16_t i = 0; i < dcount && static_cast<size_t>(36) + static_cast<size_t>(i + 1) * 2u <= body_len; ++i) {
                uint16_t d = rd16(body + 36 + i * 2);
                if (d == 0x0311 || d == 0x0302 || d == 0x0300 || d == 0x0210 || d == 0x0202) {
                    if (d > best) best = d;
                }
            }
            if (best != 0) chosen = best;
        }
        uint32_t caps = kCapLargeMtu;
        if (opts_.enable_leases) {
            caps |= kCapLeasing | kCapDirectoryLeasing;
        }
        if (opts_.multichannel_count > 1) {
            caps |= kCapMultiChannel;
        }
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, 0, 0, credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 64, 0);
        wr16(*reply, base + 0, 65);
        wr16(*reply, base + 2, 0x0001);
        wr16(*reply, base + 4, chosen);
        std::memcpy(reply->data() + base + 8, server_guid_, 16);
        wr32(*reply, base + 24, caps);
        wr32(*reply, base + 28, opts_.max_io_bytes);
        wr32(*reply, base + 32, opts_.max_io_bytes);
        wr32(*reply, base + 36, opts_.max_io_bytes);
        wr64(*reply, base + 40, unix_to_filetime(0));
        wr64(*reply, base + 48, unix_to_filetime(0));
        wr16(*reply, base + 56, static_cast<uint16_t>(kSmb2HeaderSize + 64));
        wr16(*reply, base + 58, 0);
        return true;
    }

    case kCmdSessionSetup: {
        uint64_t sid = req_session_id;
        if (sid == 0) {
            std::lock_guard<std::mutex> lk(state_mu_);
            sid = next_session_id_++;
        }
        *conn_session_id = sid;
        cstate->session_id = sid;
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, 0, sid, credit_grant, is_related);
        push16(*reply, 9);
        push16(*reply, 0x0001);
        push16(*reply, static_cast<uint16_t>(kSmb2HeaderSize + 8));
        push16(*reply, 0);
        return true;
    }

    case kCmdLogoff: {
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, 0, req_session_id,
                               credit_grant, is_related);
        push16(*reply, 4);
        push16(*reply, 0);
        return true;
    }

    case kCmdTreeConnect: {
        if (body_len < 8) return fail(kStatusInvalidParameter);
        uint16_t path_off = rd16(body + 4);
        uint16_t path_len = rd16(body + 6);
        if (path_off < kSmb2HeaderSize || static_cast<size_t>(path_off) + path_len > pdu_len) {
            return fail(kStatusInvalidParameter);
        }
        std::string unc = utf16le_to_utf8(pdu + path_off, path_len);
        size_t last_sep = unc.find_last_of("\\/");
        std::string share = (last_sep == std::string::npos) ? unc : unc.substr(last_sep + 1);
        if (share != opts_.share_name && share != "IPC$") {
            return fail(kStatusBadNetworkName);
        }
        uint32_t tid = 0;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            tid = next_tree_id_++;
        }
        *conn_tree_id = tid;
        cstate->tree_id = tid;
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, tid, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 16, 0);
        wr16(*reply, base + 0, 16);
        (*reply)[base + 2] = (share == "IPC$") ? 0x02 : 0x01;
        wr32(*reply, base + 4, opts_.enable_leases ? 0x00000000u : 0x00000030u);
        wr32(*reply, base + 12, 0x001F01FFu);
        return true;
    }

    case kCmdTreeDisconnect: {
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        push16(*reply, 4);
        push16(*reply, 0);
        return true;
    }

    case kCmdCreate: {
        if (body_len < 56) return fail(kStatusInvalidParameter);
        uint32_t disposition = rd32(body + 36);
        uint32_t create_opts = rd32(body + 40);
        uint16_t name_off = rd16(body + 44);
        uint16_t name_len = rd16(body + 46);
        uint32_t ctx_off = rd32(body + 48);
        uint32_t ctx_len = rd32(body + 52);

        std::string raw_name;
        if (name_len > 0) {
            if (name_off < kSmb2HeaderSize || static_cast<size_t>(name_off) + name_len > pdu_len) {
                return fail(kStatusInvalidParameter);
            }
            raw_name = utf16le_to_utf8(pdu + name_off, name_len);
        }
        std::string rel;
        if (!normalize_rel_path(raw_name, &rel)) {
            return fail(kStatusObjectNameInvalid);
        }

        Smb3EntryMeta meta{};
        bool exists = merged_stat(rel, &meta);
        uint32_t create_action = 1;

        if (disposition == kFileOpen) {
            if (!exists) return fail(kStatusObjectNameNotFound);
        } else if (disposition == kFileCreate) {
            if (exists) return fail(kStatusObjectNameCollision);
            uint32_t st = cow_create_entry(rel, (create_opts & kFileDirectoryFile) != 0, true);
            if (st != kStatusSuccess) return fail(st);
            merged_stat(rel, &meta);
            create_action = 2;
        } else if (disposition == kFileOpenIf || disposition == kFileOverwriteIf || disposition == kFileSupersede) {
            bool trunc = (disposition == kFileOverwriteIf || disposition == kFileSupersede);
            if (!exists || trunc) {
                uint32_t st = cow_create_entry(rel, (create_opts & kFileDirectoryFile) != 0, trunc);
                if (st != kStatusSuccess) return fail(st);
                merged_stat(rel, &meta);
                create_action = exists ? 3 : 2;
            }
        } else if (disposition == kFileOverwrite) {
            if (!exists) return fail(kStatusObjectNameNotFound);
            uint32_t st = cow_create_entry(rel, false, true);
            if (st != kStatusSuccess) return fail(st);
            merged_stat(rel, &meta);
            create_action = 3;
        }

        uint64_t fid = 0;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            fid = next_file_id_++;
            OpenHandle h{};
            h.persistent_id = fid;
            h.volatile_id = fid;
            h.rel_path = rel;
            h.is_dir = meta.is_dir;
            h.delete_on_close = (create_opts & kFileDeleteOnClose) != 0;
            handles_[fid] = std::move(h);
        }

        cstate->file_id = fid;
        cstate->has_file_id = true;
        cstate->last_status = kStatusSuccess;

        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 88, 0);
        wr16(*reply, base + 0, 89);
        (*reply)[base + 2] = kOplockLevelNone;
        wr32(*reply, base + 4, create_action);
        uint64_t ft = unix_to_filetime(meta.mtime_unix_sec);
        wr64(*reply, base + 8, ft);
        wr64(*reply, base + 16, ft);
        wr64(*reply, base + 24, ft);
        wr64(*reply, base + 32, ft);
        wr64(*reply, base + 40, (meta.size + 4095ULL) & ~4095ULL);
        wr64(*reply, base + 48, meta.size);
        uint32_t attrs = meta.is_dir ? kAttrDirectory : (opts_.read_only ? kAttrReadonly : kAttrNormal);
        wr32(*reply, base + 56, attrs);
        wr64(*reply, base + 64, fid);
        wr64(*reply, base + 72, fid);

        if (opts_.enable_leases && ctx_len > 0) {
            ParsedLeaseRequest lreq = parse_create_lease_context(pdu, pdu_len, ctx_off, ctx_len);
            if (lreq.present) {
                uint32_t max_state = meta.is_dir
                    ? (kLeaseReadCaching | kLeaseHandleCaching)
                    : (kLeaseReadCaching | kLeaseHandleCaching | kLeaseWriteCaching);
                uint32_t granted = (lreq.requested_state & max_state);
                if (granted == 0) granted = kLeaseReadCaching;
                append_lease_response_context(*reply, base, lreq, granted);
                leases_granted_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        return true;
    }

    case kCmdClose: {
        if (body_len < 24) return fail(kStatusInvalidParameter);
        uint64_t fid = resolve_fid(rd64(body + 8));
        std::string del_path;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            if (it->second.delete_on_close) del_path = it->second.rel_path;
            handles_.erase(it);
        }
        if (!del_path.empty()) {
            cow_delete_entry(del_path);
        }
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 60, 0);
        wr16(*reply, base + 0, 60);
        return true;
    }

    case kCmdFlush: {
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        push16(*reply, 4);
        push16(*reply, 0);
        return true;
    }

    case kCmdRead: {
        if (body_len < 48) return fail(kStatusInvalidParameter);
        uint32_t length = rd32(body + 4);
        uint64_t offset = rd64(body + 8);
        uint64_t fid = resolve_fid(rd64(body + 16));
        uint32_t capped = std::min(length, opts_.max_io_bytes);

        std::string rel;
        bool trigger_prefetch = false;
        uint64_t pf_off = 0;
        size_t pf_len = 0;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            rel = it->second.rel_path;
            if (opts_.enable_auto_prefetch && capped > 0 &&
                cow_files_.find(rel) == cow_files_.end() && rel != ".plyfs/portal") {
                if (offset == it->second.seq_expected_off) {
                    ++it->second.seq_streak;
                } else {
                    it->second.seq_streak = 1;
                }
                it->second.seq_expected_off = offset + capped;
                if (it->second.seq_streak >= 3u && it->second.seq_expected_off >= it->second.seq_prefetched_end) {
                    pf_off = it->second.seq_expected_off;
                    pf_len = std::min<size_t>(static_cast<size_t>(capped) * 2u, opts_.max_io_bytes);
                    it->second.seq_prefetched_end = pf_off + pf_len;
                    trigger_prefetch = true;
                }
            }
        }
        if (trigger_prefetch && source_) {
            source_->advise_read(rel, pf_off, pf_len, 0u);
        }

        // Tech 2: Kernel zero-copy sendfile() / TransmitFile() on large tail-of-chain RO reads
        if (opts_.enable_zero_copy_wire && is_tail_pdu && zc_out &&
            capped >= opts_.zero_copy_wire_threshold && source_ &&
            source_->supports_zero_copy_sendfile() && is_cow_untouched(rel)) {
            Smb3EntryMeta meta{};
            if (source_->stat_entry(rel, &meta) && !meta.is_dir) {
                if (offset >= meta.size) return fail(kStatusEndOfFile);
                uint32_t actual = static_cast<uint32_t>(
                    std::min<uint64_t>(capped, meta.size - offset));
                init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                                       credit_grant, is_related);
                size_t base = reply->size();
                reply->resize(base + 16u, 0);
                wr16(*reply, base + 0, 17);
                (*reply)[base + 2] = static_cast<uint8_t>(kSmb2HeaderSize + 16);
                wr32(*reply, base + 4, actual);
                zc_out->active = true;
                zc_out->rel_path = std::move(rel);
                zc_out->offset = offset;
                zc_out->length = actual;
                bytes_read_.fetch_add(actual, std::memory_order_relaxed);
                cstate->last_status = kStatusSuccess;
                return true;
            }
        }

        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 16u + static_cast<size_t>(capped));
        wr16(*reply, base + 0, 17);
        (*reply)[base + 2] = static_cast<uint8_t>(kSmb2HeaderSize + 16);
        (*reply)[base + 3] = 0;
        wr32(*reply, base + 8, 0);
        wr32(*reply, base + 12, 0);

        int64_t n = (capped > 0) ? merged_read_at(rel, offset, reply->data() + base + 16u, capped) : 0;
        if (n < 0) return fail(kStatusObjectNameNotFound);
        if (n == 0 && capped > 0) return fail(kStatusEndOfFile);
        reply->resize(base + 16u + static_cast<size_t>(n));
        wr32(*reply, base + 4, static_cast<uint32_t>(n));
        bytes_read_.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
        cstate->last_status = kStatusSuccess;
        return true;
    }

    case kCmdWrite: {
        if (body_len < 48) return fail(kStatusInvalidParameter);
        uint16_t data_off = rd16(body + 2);
        uint32_t length = rd32(body + 4);
        uint64_t offset = rd64(body + 8);
        uint64_t fid = resolve_fid(rd64(body + 16));
        if (data_off < kSmb2HeaderSize || static_cast<size_t>(data_off) + length > pdu_len) {
            return fail(kStatusInvalidParameter);
        }
        std::string rel;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            rel = it->second.rel_path;
        }
        uint32_t st = cow_write_at(rel, offset, pdu + data_off, length);
        if (st != kStatusSuccess) return fail(st);
        bytes_written_.fetch_add(length, std::memory_order_relaxed);
        cstate->last_status = kStatusSuccess;

        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 16, 0);
        wr16(*reply, base + 0, 17);
        wr32(*reply, base + 4, length);
        return true;
    }

    case kCmdIoctl: {
        if (body_len < 56) return fail(kStatusInvalidParameter);
        uint32_t ctl_code = rd32(body + 4);
        uint64_t fid = resolve_fid(rd64(body + 8));
        uint32_t in_off = rd32(body + 24);
        uint32_t in_len = rd32(body + 28);
        if (in_len > 0 && (in_off < kSmb2HeaderSize || static_cast<size_t>(in_off) + in_len > pdu_len)) {
            return fail(kStatusInvalidParameter);
        }

        std::vector<uint8_t> out_payload;
        if (ctl_code == kFsctlDuplicateExtentsToFile) {
            if (in_len < 40) return fail(kStatusInvalidParameter);
            const uint8_t *in_p = pdu + in_off;
            uint64_t src_fid = rd64(in_p + 0);
            uint64_t src_off = rd64(in_p + 16);
            uint64_t dst_off = rd64(in_p + 24);
            uint64_t byte_cnt = rd64(in_p + 32);
            std::string src_rel, dst_rel;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                auto sit = handles_.find(src_fid);
                auto dit = handles_.find(fid);
                if (sit == handles_.end() || dit == handles_.end()) return fail(kStatusFileClosed);
                src_rel = sit->second.rel_path;
                dst_rel = dit->second.rel_path;
            }
            uint32_t st = cow_duplicate_extents(src_rel, src_off, dst_rel, dst_off, byte_cnt);
            if (st != kStatusSuccess) return fail(st);
        } else if (ctl_code == kFsctlQueryNetworkInterfaceInfo) {
            uint32_t n_if = std::max<uint32_t>(1u, std::min<uint32_t>(opts_.multichannel_count, 8u));
            struct in_addr ipv4{};
            ::inet_pton(AF_INET, opts_.bind_address.c_str(), &ipv4);
            constexpr size_t kEntrySz = 152u;
            out_payload.assign(n_if * kEntrySz, 0);
            for (uint32_t i = 0; i < n_if; ++i) {
                size_t e = static_cast<size_t>(i) * kEntrySz;
                wr32(out_payload, e + 0, (i + 1u < n_if) ? static_cast<uint32_t>(kEntrySz) : 0u);
                wr32(out_payload, e + 4, i + 1u);
                wr32(out_payload, e + 8, 0x00000001u);
                wr64(out_payload, e + 16, 10000000000ULL);
                wr16(out_payload, e + 24, 2u);
                out_payload[e + 26] = static_cast<uint8_t>((bound_port_ >> 8) & 0xFFu);
                out_payload[e + 27] = static_cast<uint8_t>(bound_port_ & 0xFFu);
                std::memcpy(out_payload.data() + e + 28, &ipv4, 4);
            }
        } else if (ctl_code == kFsctlPlyfsCowRollback) {
            Smb3ServerStats prev = stats();
            rollback_cow();
            out_payload.assign(16, 0);
            wr64(out_payload, 0, prev.cow_bytes_used);
            wr64(out_payload, 8, prev.cow_files_modified);
        } else if (ctl_code == kFsctlPlyfsQueryStats) {
            Smb3ServerStats st = stats();
            out_payload.assign(48, 0);
            wr64(out_payload, 0, st.requests_served);
            wr64(out_payload, 8, st.bytes_read);
            wr64(out_payload, 16, st.bytes_written);
            wr64(out_payload, 24, st.cow_bytes_used);
            wr64(out_payload, 32, st.cow_files_modified);
            wr64(out_payload, 40, st.compound_chains_served);
        } else if (ctl_code == kFsctlPlyfsQueryPortal) {
            std::string rel;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                auto it = handles_.find(fid);
                if (it == handles_.end()) return fail(kStatusFileClosed);
                rel = it->second.rel_path;
            }
            uint32_t req_flags = (in_len >= 4u) ? rd32(pdu + in_off) : 0u;
            uint32_t st = publish_shm_portal(rel, req_flags, &out_payload);
            if (st != kStatusSuccess) return fail(st);
        } else if (ctl_code == kFsctlPlyfsOpenRing) {
            uint32_t st = open_shm_ring(&out_payload);
            if (st != kStatusSuccess) return fail(st);
        } else if (ctl_code == kFsctlPlyfsPrefetchHints) {
            if (in_len < 8u) return fail(kStatusInvalidParameter);
            uint32_t count = rd32(pdu + in_off);
            if (count > 64u || in_len < 8u + static_cast<size_t>(count) * 16u) {
                return fail(kStatusInvalidParameter);
            }
            std::string rel;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                auto it = handles_.find(fid);
                if (it == handles_.end()) return fail(kStatusFileClosed);
                rel = it->second.rel_path;
            }
            uint32_t accepted = 0;
            uint64_t bytes_hinted = 0;
            if (source_ && is_cow_untouched(rel)) {
                for (uint32_t i = 0; i < count; ++i) {
                    const uint8_t *hp = pdu + in_off + 8u + static_cast<size_t>(i) * 16u;
                    uint64_t hoff = rd64(hp + 0);
                    uint32_t hlen = std::min(rd32(hp + 8), opts_.max_io_bytes);
                    uint32_t hflg = rd32(hp + 12);
                    if (hlen > 0 && source_->advise_read(rel, hoff, hlen, hflg)) {
                        ++accepted;
                        bytes_hinted += hlen;
                    }
                }
            }
            prefetch_hints_accepted_.fetch_add(accepted, std::memory_order_relaxed);
            out_payload.assign(16, 0);
            wr32(out_payload, 0, accepted);
#ifdef __linux__
            wr32(out_payload, 4, accepted > 0 ? 1u : 0u);
#elif defined(_WIN32)
            wr32(out_payload, 4, accepted > 0 ? 2u : 0u);
#else
            wr32(out_payload, 4, 0u);
#endif
            wr64(out_payload, 8, bytes_hinted);
        } else {
            return fail(kStatusNotSupported);
        }

        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 48u + out_payload.size(), 0);
        wr16(*reply, base + 0, 49);
        wr32(*reply, base + 4, ctl_code);
        wr64(*reply, base + 8, fid);
        wr64(*reply, base + 16, fid);
        wr32(*reply, base + 24, static_cast<uint32_t>(kSmb2HeaderSize + 48u));
        wr32(*reply, base + 28, 0);
        wr32(*reply, base + 32, static_cast<uint32_t>(kSmb2HeaderSize + 48u));
        wr32(*reply, base + 36, static_cast<uint32_t>(out_payload.size()));
        if (!out_payload.empty()) {
            std::memcpy(reply->data() + base + 48u, out_payload.data(), out_payload.size());
        }
        return true;
    }

    case kCmdQueryDirectory: {
        if (body_len < 32) return fail(kStatusInvalidParameter);
        uint8_t flags = body[3];
        uint64_t fid = resolve_fid(rd64(body + 8));
        std::string rel;
        bool done = false;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            if ((flags & 0x01u) != 0) it->second.enum_done = false;
            done = it->second.enum_done;
            rel = it->second.rel_path;
            it->second.enum_done = true;
        }
        if (done) return fail(kStatusNoMoreFiles);

        std::vector<Smb3EntryMeta> entries;
        merged_list_dir(rel, &entries);
        if (entries.empty()) return fail(kStatusNoMoreFiles);

        std::vector<uint8_t> dir_buf;
        for (size_t i = 0; i < entries.size(); ++i) {
            const auto &e = entries[i];
            std::vector<uint8_t> name16 = utf8_to_utf16le(e.name);
            size_t rec_start = dir_buf.size();
            size_t raw_size = 104 + name16.size();
            size_t aligned_size = (raw_size + 7u) & ~size_t(7u);
            bool is_last = (i + 1 == entries.size());
            dir_buf.resize(rec_start + (is_last ? raw_size : aligned_size), 0);

            wr32(dir_buf, rec_start + 0, is_last ? 0u : static_cast<uint32_t>(aligned_size));
            uint64_t ft = unix_to_filetime(e.mtime_unix_sec);
            wr64(dir_buf, rec_start + 8, ft);
            wr64(dir_buf, rec_start + 16, ft);
            wr64(dir_buf, rec_start + 24, ft);
            wr64(dir_buf, rec_start + 32, ft);
            wr64(dir_buf, rec_start + 40, e.size);
            wr64(dir_buf, rec_start + 48, (e.size + 4095ULL) & ~4095ULL);
            wr32(dir_buf, rec_start + 56, e.is_dir ? kAttrDirectory : kAttrNormal);
            wr32(dir_buf, rec_start + 60, static_cast<uint32_t>(name16.size()));
            if (!name16.empty()) {
                std::memcpy(dir_buf.data() + rec_start + 104, name16.data(), name16.size());
            }
        }

        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 8 + dir_buf.size(), 0);
        wr16(*reply, base + 0, 9);
        wr16(*reply, base + 2, static_cast<uint16_t>(kSmb2HeaderSize + 8));
        wr32(*reply, base + 4, static_cast<uint32_t>(dir_buf.size()));
        std::memcpy(reply->data() + base + 8, dir_buf.data(), dir_buf.size());
        return true;
    }

    case kCmdQueryInfo: {
        if (body_len < 40) return fail(kStatusInvalidParameter);
        uint8_t info_type = body[2];
        uint8_t info_class = body[3];
        uint64_t fid = resolve_fid(rd64(body + 24));
        std::string rel;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            rel = it->second.rel_path;
        }
        std::vector<uint8_t> out_buf;
        if (info_type == 1) {
            Smb3EntryMeta meta{};
            if (!merged_stat(rel, &meta)) return fail(kStatusObjectNameNotFound);
            uint64_t ft = unix_to_filetime(meta.mtime_unix_sec);
            uint32_t attrs = meta.is_dir ? kAttrDirectory : (opts_.read_only ? kAttrReadonly : kAttrNormal);
            if (info_class == 4) {
                out_buf.assign(40, 0);
                wr64(out_buf, 0, ft);
                wr64(out_buf, 8, ft);
                wr64(out_buf, 16, ft);
                wr64(out_buf, 24, ft);
                wr32(out_buf, 32, attrs);
            } else {
                out_buf.assign(24, 0);
                wr64(out_buf, 0, (meta.size + 4095ULL) & ~4095ULL);
                wr64(out_buf, 8, meta.size);
                wr32(out_buf, 16, 1);
                out_buf[21] = meta.is_dir ? 1 : 0;
            }
        } else if (info_type == 2) {
            uint64_t vbytes = source_ ? source_->total_virtual_bytes() : 0;
            uint64_t total_units = std::max<uint64_t>((vbytes + 4095ULL) / 4096ULL, 2621440ULL);
            out_buf.assign(24, 0);
            wr64(out_buf, 0, total_units);
            wr64(out_buf, 8, opts_.read_only ? 0ULL : (opts_.cow_budget_bytes / 4096ULL));
            wr32(out_buf, 16, 8);
            wr32(out_buf, 20, 512);
        } else {
            return fail(kStatusNotImplemented);
        }

        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 8 + out_buf.size(), 0);
        wr16(*reply, base + 0, 9);
        wr16(*reply, base + 2, static_cast<uint16_t>(kSmb2HeaderSize + 8));
        wr32(*reply, base + 4, static_cast<uint32_t>(out_buf.size()));
        std::memcpy(reply->data() + base + 8, out_buf.data(), out_buf.size());
        return true;
    }

    case kCmdSetInfo: {
        if (body_len < 32) return fail(kStatusInvalidParameter);
        uint8_t info_type = body[2];
        uint8_t info_class = body[3];
        uint32_t buf_len = rd32(body + 4);
        uint16_t buf_off = rd16(body + 8);
        uint64_t fid = resolve_fid(rd64(body + 16));
        if (buf_off < kSmb2HeaderSize || static_cast<size_t>(buf_off) + buf_len > pdu_len) {
            return fail(kStatusInvalidParameter);
        }
        std::string rel;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            rel = it->second.rel_path;
        }
        if (info_type == 1 && info_class == 13 && buf_len >= 1) {
            if (pdu[buf_off] != 0) {
                uint32_t st = cow_delete_entry(rel);
                if (st != kStatusSuccess) return fail(st);
            }
        } else if (info_type == 1 && info_class == 20 && buf_len >= 8) {
            uint64_t new_eof = rd64(pdu + buf_off);
            uint32_t st = cow_set_eof(rel, new_eof);
            if (st != kStatusSuccess) return fail(st);
        }
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        push16(*reply, 2);
        return true;
    }

    case kCmdEcho: {
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        push16(*reply, 4);
        push16(*reply, 0);
        return true;
    }

    default:
        return fail(kStatusNotImplemented);
    }
}

}  // namespace plyfs_smb3
