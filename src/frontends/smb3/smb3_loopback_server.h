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
 *
 * Phase 7.5 / 7.6 / 8 Turbo features:
 *  - SMB2 Related & Unrelated Compounding (single-RTT CREATE+QUERY+READ+CLOSE)
 *  - Large MTU (4 MiB default) + generous multi-credit window (512 credits)
 *  - File/Directory Lease V2 (RWH/RH) for zero-hydration OS page-cache hits
 *  - Loopback socket fast-path (SIO_LOOPBACK_FAST_PATH, 4 MiB buffers, 1-send framing)
 *  - Lock-free POSIX / thread-safe Win32 bounded LRU FD/HANDLE pool (true Multichannel scaling)
 *  - Kernel zero-copy wire reads (Linux sendfile() / Windows dynamic TransmitFile())
 *  - Hybrid SHM & Zero-Copy Direct Portal (PLYSHM01 / PLYDIR01 via FSCTL_PLYFS_QUERY_PORTAL)
 *  - Lock-free SPSC SHM SQ/CQ Ring-Buffer RPC (PLYRNG01 via FSCTL_PLYFS_OPEN_RING)
 *  - Prefetch Hints & Sequential Auto-Readahead (FSCTL_PLYFS_PREFETCH_HINTS)
 */

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace plyfs_smb3 {

// Public FSCTL control codes supported by SMB2 IOCTL (0x000B)
constexpr uint32_t kFsctlDuplicateExtentsToFile = 0x00098344u;
constexpr uint32_t kFsctlQueryNetworkInterfaceInfo = 0x001401FCu;
constexpr uint32_t kFsctlPlyfsCowRollback = 0x0009C001u;
constexpr uint32_t kFsctlPlyfsQueryStats = 0x0009C002u;
constexpr uint32_t kFsctlPlyfsQueryPortal = 0x0009C003u;
constexpr uint32_t kFsctlPlyfsOpenRing = 0x0009C004u;
constexpr uint32_t kFsctlPlyfsPrefetchHints = 0x0009C005u;

// Hybrid SHM Fast-Path Portal layout constants (64 KiB aligned data region)
constexpr uint32_t kSmb3PortalVersion = 1u;
constexpr uint32_t kSmb3PortalAlignment = 65536u;
constexpr uint64_t kSmb3PortalDataOffset = 65536ULL;
constexpr uint32_t kPortalReqDirectBacking = 0x00000001u;

// ---- Lock-Free SHM SQ/CQ Ring-Buffer POD Contracts ("PLYRNG01") ----
constexpr uint32_t kSmb3RingVersion = 1u;
constexpr uint64_t kSmb3RingSqOffset = 4096ULL;
constexpr uint64_t kSmb3RingDataOffset = 65536ULL;

enum Smb3RingOp : uint8_t {
    kRingOpPing = 1,
    kRingOpStat = 2,
    kRingOpReadIntoShm = 3,
    kRingOpCowWrite = 4,
    kRingOpCowRollback = 5,
};

struct alignas(64) ShmRingHeader {
    // Cacheline 0: immutable metadata
    char magic[8];
    uint32_t version;
    uint32_t ring_entries;
    uint64_t generation;
    uint64_t data_offset;
    uint64_t data_capacity;
    uint32_t flags;        // bit 0: server_closing
    uint32_t reserved0;
    uint8_t pad0[16];

    // Cacheline 1: SQ head (server writes)
    std::atomic<uint32_t> sq_head;
    uint8_t pad1[60];

    // Cacheline 2: SQ tail (client writes)
    std::atomic<uint32_t> sq_tail;
    uint8_t pad2[60];

    // Cacheline 3: CQ head (client writes)
    std::atomic<uint32_t> cq_head;
    uint8_t pad3[60];

    // Cacheline 4: CQ tail (server writes)
    std::atomic<uint32_t> cq_tail;
    uint8_t pad4[60];

    // Cacheline 5: adaptive wakeup doorbell
    std::atomic<uint32_t> srv_sleeping;
    std::atomic<uint32_t> sq_doorbell;
    std::atomic<uint64_t> last_active_ns;
    uint8_t pad5[48];
};

struct alignas(64) ShmRingSqe {
    uint64_t user_data;
    uint8_t opcode;
    uint8_t flags;
    uint16_t path_len;
    uint32_t length;
    uint64_t file_offset;
    uint64_t shm_data_off;
    uint32_t shm_path_off;
    uint32_t reserved0;
    uint8_t reserved1[24];
};

struct alignas(64) ShmRingCqe {
    uint64_t user_data;
    uint32_t status;
    uint32_t bytes_xfer;
    uint64_t file_size;
    uint32_t attrs;
    uint32_t generation;
    uint64_t reserved[4];
};

static_assert(std::atomic<uint32_t>::is_always_lock_free,
              "std::atomic<uint32_t> must be lock-free for cross-process SHM ring");
static_assert(std::atomic<uint64_t>::is_always_lock_free,
              "std::atomic<uint64_t> must be lock-free for cross-process SHM ring");
static_assert(sizeof(ShmRingHeader) == 384, "ShmRingHeader must be 384 bytes");
static_assert(sizeof(ShmRingSqe) == 64, "ShmRingSqe must be 64 bytes");
static_assert(sizeof(ShmRingCqe) == 64, "ShmRingCqe must be 64 bytes");

struct Smb3DirectBacking {
    std::string host_path;
    uint64_t byte_offset = 0;
    uint64_t byte_length = 0;
    uint64_t file_seal = 0;
    uint64_t mtime_ns = 0;
};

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

    /// Optional zero-copy direct backing resolution (0-copy PLYDIR01 portal).
    virtual bool resolve_direct_backing(const std::string & /*rel_path*/,
                                        Smb3DirectBacking * /*out*/) const {
        return false;
    }

    /// Optional async prefetch / OS read-ahead hint (POSIX fadvise / CAS io_uring hook).
    virtual bool advise_read(const std::string & /*rel_path*/,
                             uint64_t /*offset*/,
                             size_t /*len*/,
                             uint32_t /*flags*/) const {
        return false;
    }

    /// Optional kernel zero-copy wire transfer (Linux sendfile / Win32 dynamic TransmitFile).
    virtual bool supports_zero_copy_sendfile() const { return false; }
    virtual bool sendfile_to_socket(const std::string & /*rel_path*/,
                                    uint64_t /*offset*/,
                                    size_t /*len*/,
                                    int64_t /*client_sock*/,
                                    const uint8_t * /*hdr*/,
                                    size_t /*hdr_len*/) const {
        return false;
    }
};

/// Read-only source backed directly by a host directory (zero copy, zero hydration)
/// with a bounded LRU handle pool. On POSIX, pread() and sendfile() execute lock-free
/// outside pool_mu_ so Multichannel client threads scale across cores without contention.
class HostDirReadonlySource : public ISmb3ReadonlySource {
public:
    explicit HostDirReadonlySource(std::string root_dir, size_t max_open_handles = 64);
    ~HostDirReadonlySource() override;

    bool stat_entry(const std::string &rel_path, Smb3EntryMeta *out) const override;
    bool list_dir(const std::string &rel_path, std::vector<Smb3EntryMeta> *out) const override;
    int64_t read_at(const std::string &rel_path,
                    uint64_t offset,
                    uint8_t *buf,
                    size_t len) const override;
    uint64_t total_virtual_bytes() const override;

    bool resolve_direct_backing(const std::string &rel_path,
                                Smb3DirectBacking *out) const override;
    bool advise_read(const std::string &rel_path,
                     uint64_t offset,
                     size_t len,
                     uint32_t flags) const override;
    bool supports_zero_copy_sendfile() const override;
    bool sendfile_to_socket(const std::string &rel_path,
                            uint64_t offset,
                            size_t len,
                            int64_t client_sock,
                            const uint8_t *hdr,
                            size_t hdr_len) const override;

private:
    struct OpenFd {
        int64_t raw_handle = -1;
#ifdef _WIN32
        std::mutex io_mu;
#endif
        explicit OpenFd(int64_t h) : raw_handle(h) {}
        ~OpenFd();
        OpenFd(const OpenFd &) = delete;
        OpenFd &operator=(const OpenFd &) = delete;
    };

    std::shared_ptr<OpenFd> acquire_handle(const std::string &rel_path) const;

    std::string root_dir_;
    size_t max_open_handles_ = 64;
    mutable std::mutex pool_mu_;
    mutable std::list<std::string> lru_order_;
    mutable std::unordered_map<
        std::string,
        std::pair<std::shared_ptr<OpenFd>, std::list<std::string>::iterator>> pool_;
    mutable std::once_flag total_bytes_once_;
    mutable uint64_t cached_total_bytes_ = 0;
};

struct Smb3ServerOptions {
    std::string bind_address = "127.0.0.1";
    uint16_t port = 0;  ///< 0 = ephemeral non-445 port
    std::string share_name = "plyfs";
    bool read_only = true;
    uint32_t max_io_bytes = 4u * 1024u * 1024u;  ///< 4 MiB Large MTU default
    uint64_t cow_budget_bytes = 50ULL * 1024ULL * 1024ULL;  ///< 50 MiB default CoW cap
    bool enable_leases = true;          ///< Grant RWH/RH Lease V2 for volatile OS page cache
    uint16_t max_credits = 512u;        ///< Generous credit window for pipelined I/O
    uint32_t multichannel_count = 4u;   ///< Logical RSS interfaces advertised via FSCTL
    /// Optional explicit IPv4 addresses advertised via FSCTL_QUERY_NETWORK_INTERFACE_INFO
    /// (e.g. {"10.255.250.2", "10.255.251.2"} for multi-NIC Wintun Multichannel).
    /// When empty, `multichannel_count` entries of `bind_address` are advertised.
    std::vector<std::string> multichannel_ipv4_addrs;
    bool enable_shm_portal = true;      ///< Expose .plyfs/portal + SHM Portal + SHM Ring
    uint64_t max_portal_bytes = 128ULL * 1024ULL * 1024ULL;  ///< Per-file SHM portal cap (128 MiB)
    bool enable_zero_copy_wire = true;  ///< Use sendfile() / TransmitFile() for large RO reads
    uint32_t zero_copy_wire_threshold = 65536u;  ///< Minimum read length for zero-copy wire path
    uint32_t max_shm_rings = 8u;        ///< Max concurrent SHM SQ/CQ ring instances
    uint32_t shm_ring_entries = 64u;    ///< Power-of-two entries per SHM ring
    uint64_t shm_ring_arena_bytes = 4ULL * 1024ULL * 1024ULL;  ///< 4 MiB staging arena per ring
    bool enable_auto_prefetch = true;   ///< Trigger advise_read() on sequential read streaks
    uint16_t max_dialect = 0x0311u;     ///< Maximum SMB2/3 dialect to negotiate (0x0202..0x0311)
    bool enable_metadata_cache = true;  ///< Cache read-only lower-layer stat & directory listings
    uint32_t metadata_cache_ttl_ms = 5000u;     ///< TTL in ms for lower-layer metadata cache (0 = no expiry)
    size_t metadata_cache_max_entries = 16384u; ///< Max cached stat entries (FIFO-bounded)
    size_t dir_cache_max_entries = 1024u;       ///< Max cached directory listings (FIFO-bounded)
    bool enable_dir_prefetch = true;    ///< Batch-populate child stat cache on QUERY_DIRECTORY
    bool remote_cold = false;           ///< Mark files OFFLINE|RECALL_ON_DATA_ACCESS & deflect OS junk probes
};

struct Smb3ServerStats {
    uint64_t requests_served = 0;
    uint64_t compound_chains_served = 0;
    uint64_t leases_granted = 0;
    uint64_t reflink_bytes_cloned = 0;
    uint64_t portal_grants = 0;
    uint64_t direct_portal_grants = 0;
    uint64_t zero_copy_wire_bytes = 0;
    uint64_t shm_ring_ops_served = 0;
    uint64_t prefetch_hints_accepted = 0;
    uint64_t bytes_read = 0;
    uint64_t bytes_written = 0;
    uint64_t cow_bytes_used = 0;
    uint64_t cow_files_modified = 0;
    uint64_t cow_whiteouts = 0;
    uint64_t meta_cache_hits = 0;
    uint64_t meta_cache_misses = 0;
    uint64_t dir_cache_hits = 0;
    uint64_t dir_cache_misses = 0;
    uint64_t dir_prefetch_entries = 0;
    uint64_t junk_probes_deflected = 0;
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

    /// Stop listener, close active sockets, join ring workers, unlink SHM portals, and join threads.
    void stop();

    bool is_running() const noexcept { return running_.load(std::memory_order_acquire); }
    std::string bind_address() const { return opts_.bind_address; }
    uint16_t port() const noexcept { return bound_port_; }
    std::string share_name() const { return opts_.share_name; }
    std::string last_error() const;

    /// Atomically discard all CoW modifications, whiteouts, and published SHM portals.
    void rollback_cow();

    /// Clear cached lower-layer metadata and directory listings.
    void invalidate_metadata_cache();

    /// Snapshot current telemetry and CoW footprint.
    Smb3ServerStats stats() const;

    /// Normalize a Windows/SMB relative path; returns false on traversal ("..").
    static bool normalize_rel_path(const std::string &raw, std::string *out);

    /// Dispatch one raw SMB1/SMB2/SMB3 wire frame (without 4-byte NetBIOS prefix) into *reply.
    /// Callers pre-size *reply to 4 bytes if they want to prepend the NetBIOS length header in-place.
    bool process_wire_frame(const uint8_t *req_data,
                            size_t req_len,
                            std::vector<uint8_t> *reply,
                            uint64_t *conn_session_id,
                            uint32_t *conn_tree_id);

private:
    struct OpenHandle {
        uint64_t persistent_id = 0;
        uint64_t volatile_id = 0;
        std::string rel_path;
        bool is_dir = false;
        bool enum_done = false;
        bool delete_on_close = false;
        uint64_t seq_expected_off = 0;
        uint32_t seq_streak = 0;
        uint64_t seq_prefetched_end = 0;
        size_t dir_enum_idx = 0;
        std::shared_ptr<const std::vector<Smb3EntryMeta>> dir_enum_cache;
    };

    struct CachedStatEntry {
        bool exists = false;
        Smb3EntryMeta meta;
        uint64_t expires_ms = 0;
    };

    struct CachedDirEntry {
        bool exists = false;
        std::shared_ptr<const std::vector<Smb3EntryMeta>> entries;
        uint64_t expires_ms = 0;
    };

    struct CompoundState {
        uint64_t session_id = 0;
        uint32_t tree_id = 0;
        uint64_t file_id = 0;
        bool has_file_id = false;
        uint32_t last_status = 0;
    };

    struct ZeroCopyReadSpan {
        bool active = false;
        std::string rel_path;
        uint64_t offset = 0;
        uint32_t length = 0;
    };

    struct ShmPortalRegion {
        std::string shm_name;
        uint64_t data_size = 0;
        uint64_t total_size = 0;
        uint64_t generation = 0;
        void *mapped_ptr = nullptr;
        int64_t os_handle = -1;
        ~ShmPortalRegion();
    };

    struct ShmRingRegion {
        std::string shm_name;
        uint64_t total_size = 0;
        uint64_t generation = 0;
        uint32_t entries = 64;
        uint64_t data_capacity = 0;
        void *mapped_ptr = nullptr;
        int64_t os_handle = -1;
        std::atomic<bool> stop_flag{false};
        std::thread worker;
        ~ShmRingRegion();
    };

    void accept_loop();
    void handle_client(int64_t client_sock);
    void ring_worker_loop(ShmRingRegion *reg);

    bool dispatch_smb2_frame(const uint8_t *req_data,
                             size_t req_len,
                             std::vector<uint8_t> *reply,
                             uint64_t *conn_session_id,
                             uint32_t *conn_tree_id,
                             ZeroCopyReadSpan *zc_out);

    bool dispatch_single_pdu(const uint8_t *pdu,
                             size_t pdu_len,
                             bool is_related,
                             bool is_tail_pdu,
                             std::vector<uint8_t> *out_pdu,
                             uint64_t *conn_session_id,
                             uint32_t *conn_tree_id,
                             CompoundState *cstate,
                             ZeroCopyReadSpan *zc_out);

    // Merged read-only + CoW overlay helpers
    bool lookup_lower_stat(const std::string &rel_path, Smb3EntryMeta *out) const;
    bool lookup_lower_list_dir(const std::string &rel_path,
                               std::shared_ptr<const std::vector<Smb3EntryMeta>> *out) const;
    bool merged_stat(const std::string &rel_path, Smb3EntryMeta *out) const;
    bool merged_list_dir(const std::string &rel_path, std::vector<Smb3EntryMeta> *out) const;
    int64_t merged_read_at(const std::string &rel_path, uint64_t offset, uint8_t *buf, size_t len) const;
    bool is_cow_untouched(const std::string &rel_path) const;
    uint32_t cow_write_at(const std::string &rel_path, uint64_t offset, const uint8_t *data, size_t len);
    uint32_t cow_create_entry(const std::string &rel_path, bool is_dir, bool truncate);
    uint32_t cow_delete_entry(const std::string &rel_path);
    std::string resolve_cow_key_locked(const std::string &rel_path) const;
    uint32_t cow_rename_entry(const std::string &src_rel, const std::string &dst_rel, bool replace_if_exists);
    uint32_t cow_link_entry(const std::string &src_rel, const std::string &dst_rel, bool replace_if_exists);
    uint32_t cow_set_eof(const std::string &rel_path, uint64_t new_size);
    uint32_t cow_duplicate_extents(const std::string &src_path,
                                   uint64_t src_off,
                                   const std::string &dst_path,
                                   uint64_t dst_off,
                                   uint64_t byte_count);

    std::string build_virtual_portal_manifest() const;
    uint32_t publish_shm_portal(const std::string &rel_path,
                                uint32_t req_flags,
                                std::vector<uint8_t> *descriptor_out);
    uint32_t open_shm_ring(std::vector<uint8_t> *descriptor_out);
    void clear_shm_portals();
    void stop_shm_rings();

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
    std::unordered_map<std::string, uint64_t> cow_mtimes_;
    uint64_t cow_bytes_used_ = 0;
    std::atomic<bool> has_cow_state_{false};

    // Bounded lower-layer metadata & directory listing cache (never caches CoW overlay)
    mutable std::mutex meta_cache_mu_;
    mutable std::unordered_map<std::string, CachedStatEntry> stat_cache_;
    mutable std::deque<std::string> stat_cache_fifo_;
    mutable std::unordered_map<std::string, CachedDirEntry> dir_cache_;
    mutable std::deque<std::string> dir_cache_fifo_;

    // Hybrid SHM fast-path portal & lock-free ring registry
    mutable std::mutex portal_mu_;
    uint64_t portal_generation_ = 1;
    uint64_t next_portal_seq_ = 1;
    std::unordered_map<std::string, std::unique_ptr<ShmPortalRegion>> shm_portals_;
    std::vector<std::unique_ptr<ShmRingRegion>> shm_rings_;

    std::atomic<uint64_t> requests_served_{0};
    std::atomic<uint64_t> compound_chains_served_{0};
    std::atomic<uint64_t> leases_granted_{0};
    std::atomic<uint64_t> reflink_bytes_cloned_{0};
    std::atomic<uint64_t> portal_grants_{0};
    std::atomic<uint64_t> direct_portal_grants_{0};
    std::atomic<uint64_t> zero_copy_wire_bytes_{0};
    std::atomic<uint64_t> shm_ring_ops_served_{0};
    std::atomic<uint64_t> prefetch_hints_accepted_{0};
    std::atomic<uint64_t> bytes_read_{0};
    std::atomic<uint64_t> bytes_written_{0};
    mutable std::atomic<uint64_t> meta_cache_hits_{0};
    mutable std::atomic<uint64_t> meta_cache_misses_{0};
    mutable std::atomic<uint64_t> dir_cache_hits_{0};
    mutable std::atomic<uint64_t> dir_cache_misses_{0};
    mutable std::atomic<uint64_t> dir_prefetch_entries_{0};
    mutable std::atomic<uint64_t> junk_probes_deflected_{0};

    mutable std::mutex err_mu_;
    std::string last_error_;
};

}  // namespace plyfs_smb3
