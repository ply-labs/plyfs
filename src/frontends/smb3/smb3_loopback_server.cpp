#include "smb3_loopback_server.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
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
constexpr uint16_t kCmdEcho = 0x000D;
constexpr uint16_t kCmdQueryDirectory = 0x000E;
constexpr uint16_t kCmdQueryInfo = 0x0010;
constexpr uint16_t kCmdSetInfo = 0x0011;

constexpr uint32_t kFlagServerToRedir = 0x00000001u;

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
        int chunk = static_cast<int>(std::min<size_t>(len - sent, 1024u * 1024u));
        int n = ::send(static_cast<SOCKET>(s), reinterpret_cast<const char *>(buf + sent), chunk, 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
bool recv_all(int64_t s, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int chunk = static_cast<int>(std::min<size_t>(len - got, 1024u * 1024u));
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
                            uint16_t credits = 1) {
    reply.assign(kSmb2HeaderSize, 0);
    std::memcpy(reply.data(), kSmb2Magic, 4);
    wr16(reply, 4, static_cast<uint16_t>(kSmb2HeaderSize));
    wr16(reply, 6, 1);
    wr32(reply, 8, status);
    wr16(reply, 12, cmd);
    wr16(reply, 14, credits);
    wr32(reply, 16, kFlagServerToRedir);
    wr32(reply, 20, 0);
    wr64(reply, 24, msg_id);
    wr32(reply, 36, tree_id);
    wr64(reply, 40, session_id);
}

void append_smb2_error_body(std::vector<uint8_t> &reply) {
    // SMB2 ERROR Response (StructureSize = 9, 8 bytes + 1 byte error data)
    push16(reply, 9);
    reply.push_back(0);
    reply.push_back(0);
    push32(reply, 0);
    reply.push_back(0);
}

}  // namespace

// ---- HostDirReadonlySource ----

HostDirReadonlySource::HostDirReadonlySource(std::string root_dir)
    : root_dir_(std::move(root_dir)) {}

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
    fs::path p = fs::path(root_dir_) / rel_path;
#ifndef _WIN32
    int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = ::pread(fd, buf, len, static_cast<off_t>(offset));
    ::close(fd);
    return (n < 0) ? -1 : static_cast<int64_t>(n);
#else
    std::ifstream in(p, std::ios::binary);
    if (!in) return -1;
    in.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!in) return 0;
    in.read(reinterpret_cast<char *>(buf), static_cast<std::streamsize>(len));
    return static_cast<int64_t>(in.gcount());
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
        if (seg == "..") return false;  // reject path traversal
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

    if (::listen(static_cast<int>(sock), 16) != 0) {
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
    if (!running_.exchange(false, std::memory_order_acq_rel)) return;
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
}

std::string Smb3LoopbackServer::last_error() const {
    std::lock_guard<std::mutex> lk(err_mu_);
    return last_error_;
}

void Smb3LoopbackServer::rollback_cow() {
    std::lock_guard<std::mutex> lk(state_mu_);
    cow_files_.clear();
    cow_dirs_.clear();
    cow_whiteouts_.clear();
    cow_bytes_used_ = 0;
}

Smb3ServerStats Smb3LoopbackServer::stats() const {
    Smb3ServerStats s{};
    s.requests_served = requests_served_.load(std::memory_order_relaxed);
    s.bytes_read = bytes_read_.load(std::memory_order_relaxed);
    s.bytes_written = bytes_written_.load(std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(state_mu_);
    s.cow_bytes_used = cow_bytes_used_;
    s.cow_files_modified = cow_files_.size();
    s.cow_whiteouts = cow_whiteouts_.size();
    return s;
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
        int nodelay = 1;
        ::setsockopt(static_cast<int>(c), IPPROTO_TCP, TCP_NODELAY,
                     reinterpret_cast<const char *>(&nodelay), sizeof(nodelay));
        std::lock_guard<std::mutex> lk(clients_mu_);
        active_clients_.push_back(c);
        client_threads_.emplace_back(&Smb3LoopbackServer::handle_client, this, c);
    }
}

void Smb3LoopbackServer::handle_client(int64_t client_sock) {
    uint64_t conn_session_id = 0;
    uint32_t conn_tree_id = 0;

    while (!stop_requested_.load(std::memory_order_acquire)) {
        uint8_t nb_hdr[4]{};
        if (!recv_all(client_sock, nb_hdr, 4)) break;
        uint32_t frame_len = (static_cast<uint32_t>(nb_hdr[1]) << 16) |
                             (static_cast<uint32_t>(nb_hdr[2]) << 8) |
                             static_cast<uint32_t>(nb_hdr[3]);
        if (frame_len < kSmb2HeaderSize || frame_len > 16u * 1024u * 1024u) break;

        std::vector<uint8_t> req(frame_len);
        if (!recv_all(client_sock, req.data(), frame_len)) break;

        std::vector<uint8_t> reply;
        if (!dispatch_smb2_frame(req, &reply, &conn_session_id, &conn_tree_id)) break;

        uint32_t rlen = static_cast<uint32_t>(reply.size());
        uint8_t out_nb[4] = {
            0x00,
            static_cast<uint8_t>((rlen >> 16) & 0xFFu),
            static_cast<uint8_t>((rlen >> 8) & 0xFFu),
            static_cast<uint8_t>(rlen & 0xFFu)
        };
        if (!send_all(client_sock, out_nb, 4) || !send_all(client_sock, reply.data(), reply.size())) {
            break;
        }
    }
    close_sock(client_sock);
}

bool Smb3LoopbackServer::merged_stat(const std::string &rel_path, Smb3EntryMeta *out) const {
    if (!out) return false;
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
    return source_ ? source_->stat_entry(rel_path, out) : false;
}

bool Smb3LoopbackServer::merged_list_dir(const std::string &rel_path,
                                         std::vector<Smb3EntryMeta> *out) const {
    if (!out) return false;
    out->clear();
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
    return source_ ? source_->read_at(rel_path, offset, buf, len) : -1;
}

uint32_t Smb3LoopbackServer::cow_create_entry(const std::string &rel_path, bool is_dir, bool truncate) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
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
    // Copy-up from read-only source if not truncating and source file exists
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
    return kStatusSuccess;
}

uint32_t Smb3LoopbackServer::cow_write_at(const std::string &rel_path,
                                          uint64_t offset,
                                          const uint8_t *data,
                                          size_t len) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    std::lock_guard<std::mutex> lk(state_mu_);
    auto it = cow_files_.find(rel_path);
    if (it == cow_files_.end()) {
        // Lazy copy-up on first write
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
    return kStatusSuccess;
}

uint32_t Smb3LoopbackServer::cow_delete_entry(const std::string &rel_path) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    std::lock_guard<std::mutex> lk(state_mu_);
    auto it = cow_files_.find(rel_path);
    if (it != cow_files_.end()) {
        cow_bytes_used_ -= it->second.size();
        cow_files_.erase(it);
    }
    cow_dirs_.erase(rel_path);
    cow_whiteouts_.insert(rel_path);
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

bool Smb3LoopbackServer::dispatch_smb2_frame(const std::vector<uint8_t> &req,
                                             std::vector<uint8_t> *reply,
                                             uint64_t *conn_session_id,
                                             uint32_t *conn_tree_id) {
    if (req.size() < kSmb2HeaderSize || std::memcmp(req.data(), kSmb2Magic, 4) != 0) {
        return false;
    }
    requests_served_.fetch_add(1, std::memory_order_relaxed);

    const uint16_t cmd = rd16(req.data() + 12);
    const uint64_t msg_id = rd64(req.data() + 24);
    const uint32_t req_tree_id = rd32(req.data() + 36);
    const uint64_t req_session_id = rd64(req.data() + 40);
    const uint8_t *body = req.data() + kSmb2HeaderSize;
    const size_t body_len = req.size() - kSmb2HeaderSize;

    auto fail = [&](uint32_t status) {
        init_smb2_reply_header(*reply, cmd, status, msg_id, req_tree_id, req_session_id);
        append_smb2_error_body(*reply);
        return true;
    };

    switch (cmd) {
    case kCmdNegotiate: {
        uint16_t chosen = 0x0302;  // SMB 3.0.2 default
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
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, 0, 0, 32);
        // SMB2 NEGOTIATE Response (StructureSize = 65, 64 fixed bytes)
        size_t base = reply->size();
        reply->resize(base + 64, 0);
        wr16(*reply, base + 0, 65);
        wr16(*reply, base + 2, 0x0001);  // Signing enabled (not required on loopback)
        wr16(*reply, base + 4, chosen);
        std::memcpy(reply->data() + base + 8, server_guid_, 16);
        wr32(*reply, base + 24, 0x00000004u);  // SMB2_GLOBAL_CAP_LARGE_MTU
        wr32(*reply, base + 28, opts_.max_io_bytes);
        wr32(*reply, base + 32, opts_.max_io_bytes);
        wr32(*reply, base + 36, opts_.max_io_bytes);
        wr64(*reply, base + 40, unix_to_filetime(0));
        wr64(*reply, base + 48, unix_to_filetime(0));
        wr16(*reply, base + 56, static_cast<uint16_t>(kSmb2HeaderSize + 64));
        wr16(*reply, base + 58, 0);  // empty security buffer for loopback guest
        return true;
    }

    case kCmdSessionSetup: {
        uint64_t sid = req_session_id;
        if (sid == 0) {
            std::lock_guard<std::mutex> lk(state_mu_);
            sid = next_session_id_++;
        }
        *conn_session_id = sid;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, 0, sid, 32);
        // SMB2 SESSION_SETUP Response (StructureSize = 9, 8 fixed bytes)
        push16(*reply, 9);
        push16(*reply, 0x0001);  // SMB2_SESSION_FLAG_IS_GUEST
        push16(*reply, static_cast<uint16_t>(kSmb2HeaderSize + 8));
        push16(*reply, 0);
        return true;
    }

    case kCmdLogoff: {
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, 0, req_session_id);
        push16(*reply, 4);
        push16(*reply, 0);
        return true;
    }

    case kCmdTreeConnect: {
        if (body_len < 8) return fail(kStatusInvalidParameter);
        uint16_t path_off = rd16(body + 4);
        uint16_t path_len = rd16(body + 6);
        if (path_off < kSmb2HeaderSize || path_off + path_len > req.size()) {
            return fail(kStatusInvalidParameter);
        }
        std::string unc = utf16le_to_utf8(req.data() + path_off, path_len);
        // Accept \\host\<share_name> or IPC$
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
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, tid, req_session_id, 32);
        // SMB2 TREE_CONNECT Response (StructureSize = 16)
        size_t base = reply->size();
        reply->resize(base + 16, 0);
        wr16(*reply, base + 0, 16);
        (*reply)[base + 2] = (share == "IPC$") ? 0x02 : 0x01;  // PIPE or DISK
        wr32(*reply, base + 4, 0x00000030u);  // NO_CACHING
        wr32(*reply, base + 12, 0x001F01FFu); // MaximalAccess
        return true;
    }

    case kCmdTreeDisconnect: {
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id);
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
        std::string raw_name;
        if (name_len > 0) {
            if (name_off < kSmb2HeaderSize || name_off + name_len > req.size()) {
                return fail(kStatusInvalidParameter);
            }
            raw_name = utf16le_to_utf8(req.data() + name_off, name_len);
        }
        std::string rel;
        if (!normalize_rel_path(raw_name, &rel)) {
            return fail(kStatusObjectNameInvalid);
        }

        Smb3EntryMeta meta{};
        bool exists = merged_stat(rel, &meta);
        uint32_t create_action = 1;  // FILE_OPENED

        if (disposition == kFileOpen) {
            if (!exists) return fail(kStatusObjectNameNotFound);
        } else if (disposition == kFileCreate) {
            if (exists) return fail(kStatusObjectNameCollision);
            uint32_t st = cow_create_entry(rel, (create_opts & kFileDirectoryFile) != 0, true);
            if (st != kStatusSuccess) return fail(st);
            merged_stat(rel, &meta);
            create_action = 2;  // FILE_CREATED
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

        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id);
        // SMB2 CREATE Response (StructureSize = 89, 88 fixed bytes)
        size_t base = reply->size();
        reply->resize(base + 88, 0);
        wr16(*reply, base + 0, 89);
        wr32(*reply, base + 4, create_action);
        uint64_t ft = unix_to_filetime(meta.mtime_unix_sec);
        wr64(*reply, base + 8, ft);
        wr64(*reply, base + 16, ft);
        wr64(*reply, base + 24, ft);
        wr64(*reply, base + 32, ft);
        wr64(*reply, base + 40, (meta.size + 4095ULL) & ~4095ULL);  // AllocationSize
        wr64(*reply, base + 48, meta.size);                         // EndOfFile
        uint32_t attrs = meta.is_dir ? kAttrDirectory : (opts_.read_only ? kAttrReadonly : kAttrNormal);
        wr32(*reply, base + 56, attrs);
        wr64(*reply, base + 64, fid);
        wr64(*reply, base + 72, fid);
        return true;
    }

    case kCmdClose: {
        if (body_len < 24) return fail(kStatusInvalidParameter);
        uint64_t fid = rd64(body + 8);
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
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id);
        size_t base = reply->size();
        reply->resize(base + 60, 0);
        wr16(*reply, base + 0, 60);
        return true;
    }

    case kCmdFlush: {
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id);
        push16(*reply, 4);
        push16(*reply, 0);
        return true;
    }

    case kCmdRead: {
        if (body_len < 48) return fail(kStatusInvalidParameter);
        uint32_t length = rd32(body + 4);
        uint64_t offset = rd64(body + 8);
        uint64_t fid = rd64(body + 16);
        std::string rel;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            rel = it->second.rel_path;
        }
        uint32_t capped = std::min(length, opts_.max_io_bytes);
        std::vector<uint8_t> data(capped);
        int64_t n = merged_read_at(rel, offset, data.data(), capped);
        if (n < 0) return fail(kStatusObjectNameNotFound);
        if (n == 0 && capped > 0) return fail(kStatusEndOfFile);
        bytes_read_.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);

        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id);
        // SMB2 READ Response (StructureSize = 17, 16 fixed bytes + data)
        size_t base = reply->size();
        reply->resize(base + 16 + static_cast<size_t>(n), 0);
        wr16(*reply, base + 0, 17);
        (*reply)[base + 2] = static_cast<uint8_t>(kSmb2HeaderSize + 16);  // DataOffset
        wr32(*reply, base + 4, static_cast<uint32_t>(n));
        if (n > 0) {
            std::memcpy(reply->data() + base + 16, data.data(), static_cast<size_t>(n));
        }
        return true;
    }

    case kCmdWrite: {
        if (body_len < 48) return fail(kStatusInvalidParameter);
        uint16_t data_off = rd16(body + 2);
        uint32_t length = rd32(body + 4);
        uint64_t offset = rd64(body + 8);
        uint64_t fid = rd64(body + 16);
        if (data_off < kSmb2HeaderSize || data_off + length > req.size()) {
            return fail(kStatusInvalidParameter);
        }
        std::string rel;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            rel = it->second.rel_path;
        }
        uint32_t st = cow_write_at(rel, offset, req.data() + data_off, length);
        if (st != kStatusSuccess) return fail(st);
        bytes_written_.fetch_add(length, std::memory_order_relaxed);

        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id);
        size_t base = reply->size();
        reply->resize(base + 16, 0);
        wr16(*reply, base + 0, 17);
        wr32(*reply, base + 4, length);
        return true;
    }

    case kCmdQueryDirectory: {
        if (body_len < 32) return fail(kStatusInvalidParameter);
        uint8_t flags = body[3];
        uint64_t fid = rd64(body + 8);
        std::string rel;
        bool done = false;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            if ((flags & 0x01u) != 0) it->second.enum_done = false;  // SMB2_RESTART_SCANS
            done = it->second.enum_done;
            rel = it->second.rel_path;
            it->second.enum_done = true;
        }
        if (done) return fail(kStatusNoMoreFiles);

        std::vector<Smb3EntryMeta> entries;
        merged_list_dir(rel, &entries);
        if (entries.empty()) return fail(kStatusNoMoreFiles);

        // Encode FileIdBothDirectoryInformation (class 0x25) records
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

        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id);
        // SMB2 QUERY_DIRECTORY Response (StructureSize = 9, 8 fixed bytes + output)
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
        uint64_t fid = rd64(body + 24);
        std::string rel;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            rel = it->second.rel_path;
        }
        std::vector<uint8_t> out_buf;
        if (info_type == 1) {  // SMB2_0_INFO_FILE
            Smb3EntryMeta meta{};
            if (!merged_stat(rel, &meta)) return fail(kStatusObjectNameNotFound);
            uint64_t ft = unix_to_filetime(meta.mtime_unix_sec);
            uint32_t attrs = meta.is_dir ? kAttrDirectory : (opts_.read_only ? kAttrReadonly : kAttrNormal);
            if (info_class == 4) {  // FileBasicInformation (40 bytes)
                out_buf.assign(40, 0);
                wr64(out_buf, 0, ft);
                wr64(out_buf, 8, ft);
                wr64(out_buf, 16, ft);
                wr64(out_buf, 24, ft);
                wr32(out_buf, 32, attrs);
            } else {  // FileStandardInformation (24 bytes) default
                out_buf.assign(24, 0);
                wr64(out_buf, 0, (meta.size + 4095ULL) & ~4095ULL);
                wr64(out_buf, 8, meta.size);
                wr32(out_buf, 16, 1);
                out_buf[21] = meta.is_dir ? 1 : 0;
            }
        } else if (info_type == 2) {  // SMB2_0_INFO_FILESYSTEM
            uint64_t vbytes = source_ ? source_->total_virtual_bytes() : 0;
            uint64_t total_units = std::max<uint64_t>((vbytes + 4095ULL) / 4096ULL, 2621440ULL);
            out_buf.assign(24, 0);  // FileFsSizeInformation
            wr64(out_buf, 0, total_units);
            wr64(out_buf, 8, opts_.read_only ? 0ULL : (opts_.cow_budget_bytes / 4096ULL));
            wr32(out_buf, 16, 8);     // SectorsPerAllocationUnit
            wr32(out_buf, 20, 512);   // BytesPerSector
        } else {
            return fail(kStatusNotImplemented);
        }

        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id);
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
        uint64_t fid = rd64(body + 16);
        if (buf_off < kSmb2HeaderSize || buf_off + buf_len > req.size()) {
            return fail(kStatusInvalidParameter);
        }
        std::string rel;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            rel = it->second.rel_path;
        }
        if (info_type == 1 && info_class == 13 && buf_len >= 1) {  // FileDispositionInformation
            if (req[buf_off] != 0) {
                uint32_t st = cow_delete_entry(rel);
                if (st != kStatusSuccess) return fail(st);
            }
        } else if (info_type == 1 && info_class == 20 && buf_len >= 8) {  // FileEndOfFileInformation
            uint64_t new_eof = rd64(req.data() + buf_off);
            uint32_t st = cow_set_eof(rel, new_eof);
            if (st != kStatusSuccess) return fail(st);
        }
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id);
        push16(*reply, 2);
        return true;
    }

    case kCmdEcho: {
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id);
        push16(*reply, 4);
        push16(*reply, 0);
        return true;
    }

    default:
        return fail(kStatusNotImplemented);
    }
}

}  // namespace plyfs_smb3
