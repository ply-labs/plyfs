#pragma once

/**
 * @file smb3_loopback_server.h
 * @brief Pure-MIT self-contained loopback SMB2/SMB3 (MS-SMB2 2.0.2..3.1.1)
 *        zero-hydration read-only & CoW-overlay server.
 *
 * Primary consumer: Windows driverless zero-hydration mounting over loopback
 * TCP (e.g. 127.0.0.2 or configurable non-445 port), requiring zero kernel
 * filter drivers and zero local file hydration. Portable across Linux, macOS,
 * and Windows for deterministic protocol and CoW verification.
 */

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace plyfs_smb3 {

struct Smb3EntryMeta {
    std::string name;
    bool is_dir = false;
    uint64_t size = 0;
    uint64_t mtime_unix_sec = 0;
};

/**
 * Minimal read-only backing source for zero-hydration virtual trees.
 * Implementations stream bytes on demand without hydrating files locally.
 */
class ISmb3ReadonlySource {
public:
    virtual ~ISmb3ReadonlySource() = default;

    /// Normalize relative path uses '/' with no leading slash ("" = root).
    virtual bool stat_entry(const std::string &rel_path, Smb3EntryMeta *out) const = 0;
    virtual bool list_dir(const std::string &rel_path, std::vector<Smb3EntryMeta> *out) const = 0;
    virtual int64_t read_at(const std::string &rel_path,
                            uint64_t offset,
                            uint8_t *buf,
                            size_t len) const = 0;
    virtual uint64_t total_virtual_bytes() const = 0;
};

/// Read-only source backed directly by a host directory (zero copy, zero hydration).
class HostDirReadonlySource : public ISmb3ReadonlySource {
public:
    explicit HostDirReadonlySource(std::string root_dir);

    bool stat_entry(const std::string &rel_path, Smb3EntryMeta *out) const override;
    bool list_dir(const std::string &rel_path, std::vector<Smb3EntryMeta> *out) const override;
    int64_t read_at(const std::string &rel_path,
                    uint64_t offset,
                    uint8_t *buf,
                    size_t len) const override;
    uint64_t total_virtual_bytes() const override;

private:
    std::string root_dir_;
};

struct Smb3ServerOptions {
    std::string bind_address = "127.0.0.1";
    uint16_t port = 0;  ///< 0 = ephemeral non-445 port
    std::string share_name = "plyfs";
    bool read_only = true;
    uint32_t max_io_bytes = 1024u * 1024u;  ///< 1 MiB
    uint64_t cow_budget_bytes = 50ULL * 1024ULL * 1024ULL;  ///< 50 MiB default CoW cap
};

struct Smb3ServerStats {
    uint64_t requests_served = 0;
    uint64_t bytes_read = 0;
    uint64_t bytes_written = 0;
    uint64_t cow_bytes_used = 0;
    uint64_t cow_files_modified = 0;
    uint64_t cow_whiteouts = 0;
};

class Smb3LoopbackServer {
public:
    Smb3LoopbackServer(std::shared_ptr<ISmb3ReadonlySource> source,
                       Smb3ServerOptions opts = {});
    ~Smb3LoopbackServer();

    Smb3LoopbackServer(const Smb3LoopbackServer &) = delete;
    Smb3LoopbackServer &operator=(const Smb3LoopbackServer &) = delete;

    /// Bind loopback TCP socket and start serving MS-SMB2/3 frames.
    bool start();

    /// Stop listener, close active sockets, and join worker threads.
    void stop();

    bool is_running() const noexcept { return running_.load(std::memory_order_acquire); }
    std::string bind_address() const { return opts_.bind_address; }
    uint16_t port() const noexcept { return bound_port_; }
    std::string share_name() const { return opts_.share_name; }
    std::string last_error() const;

    /// Atomically discard all CoW modifications and whiteouts.
    void rollback_cow();

    /// Snapshot current telemetry and CoW footprint.
    Smb3ServerStats stats() const;

    /// Normalize a Windows/SMB relative path; returns false on traversal ("..").
    static bool normalize_rel_path(const std::string &raw, std::string *out);

private:
    struct OpenHandle {
        uint64_t persistent_id = 0;
        uint64_t volatile_id = 0;
        std::string rel_path;
        bool is_dir = false;
        bool enum_done = false;
        bool delete_on_close = false;
    };

    void accept_loop();
    void handle_client(int64_t client_sock);
    bool dispatch_smb2_frame(const std::vector<uint8_t> &req,
                             std::vector<uint8_t> *reply,
                             uint64_t *conn_session_id,
                             uint32_t *conn_tree_id);

    // Merged read-only + CoW overlay helpers
    bool merged_stat(const std::string &rel_path, Smb3EntryMeta *out) const;
    bool merged_list_dir(const std::string &rel_path, std::vector<Smb3EntryMeta> *out) const;
    int64_t merged_read_at(const std::string &rel_path, uint64_t offset, uint8_t *buf, size_t len) const;
    uint32_t cow_write_at(const std::string &rel_path, uint64_t offset, const uint8_t *data, size_t len);
    uint32_t cow_create_entry(const std::string &rel_path, bool is_dir, bool truncate);
    uint32_t cow_delete_entry(const std::string &rel_path);
    uint32_t cow_set_eof(const std::string &rel_path, uint64_t new_size);

    std::shared_ptr<ISmb3ReadonlySource> source_;
    Smb3ServerOptions opts_;
    uint8_t server_guid_[16]{};

    int64_t listen_sock_ = -1;
    uint16_t bound_port_ = 0;
    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> running_{false};
    std::thread accept_thread_;

    mutable std::mutex clients_mu_;
    std::vector<int64_t> active_clients_;
    std::vector<std::thread> client_threads_;

    mutable std::mutex state_mu_;
    uint64_t next_session_id_ = 0x1001ULL;
    uint32_t next_tree_id_ = 1u;
    uint64_t next_file_id_ = 1u;
    std::unordered_map<uint64_t, OpenHandle> handles_;

    // CoW overlay state (zero local hydration of unmodified read-only files)
    std::unordered_map<std::string, std::vector<uint8_t>> cow_files_;
    std::set<std::string> cow_dirs_;
    std::set<std::string> cow_whiteouts_;
    uint64_t cow_bytes_used_ = 0;

    std::atomic<uint64_t> requests_served_{0};
    std::atomic<uint64_t> bytes_read_{0};
    std::atomic<uint64_t> bytes_written_{0};

    mutable std::mutex err_mu_;
    std::string last_error_;
};

}  // namespace plyfs_smb3
