# Loopback SMB3 Frontend: Performance Baseline & Optimization Roadmap

`plyfs` provides a driverless, zero-hydration, unprivileged **Loopback SMB 2.1 / 3.0 / 3.1.1** server (`src/frontends/smb3/`, CLI `plyfs-smb-loopback`) for environments where kernel filesystem drivers (WinFsp, Dokany, FUSE) or Windows optional features (ProjFS) cannot be installed or enabled.

## 1. Real-Hardware Multi-Frontend Baseline (2026-12-27)

Workload: `64 MiB` sequential read (`1 MiB` blocks), `4 KiB x 1,024` random read, `1,000` metadata ops.

### Linux (`x86_64`, Kernel `6.12.105+`)
| Frontend / Primitive | 64 MiB Seq Read | 4 KiB Rand Read | Metadata (1,000 ops) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Aligned 64K SlabView (in-process)** | `5,654.7 MB/s` | `390,359 IOPS` | `591.1 us` (Merkle verify) | Zero-copy read-only CAS slab |
| **Native FS (`pread` buffered)** | `2,871.5 MB/s` | `1,129,902 IOPS` | `0.9 us/op` (`stat`) | OS page cache baseline |
| **`O_DIRECT io_uring` (QD=32, `/dev/vdb`)** | `159.2 MB/s` (4K) | `40,763 IOPS` | — | **2.02x** vs `O_DIRECT pread` (`20,195 IOPS`) |
| **Loopback SMB3 (baseline)** | `561.9 MB/s` | `19,432 IOPS` (`51.5 us`) | `61.8 us/op` (`CREATE+CLOSE`) | CoW 1 MiB write `426.3 MB/s`, rollback `1.0 us` |

### Windows 10 (`x86_64`, Unprivileged Sandbox)
| Frontend / Primitive | 64 MiB Seq Read | 4 KiB Rand Read | Metadata (1,000 ops) | Zero Hydration | Driver / Admin |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Aligned 64K SlabView (in-process)** | `12,678.3 MB/s` | `2,632,391 IOPS` | `434.4 us` (Merkle verify) | Yes | None |
| **Native NTFS (baseline)** | `1,958.5–3,978.5 MB/s` | `20,901–50,068 IOPS` | `408.2–856.8 us/op` | N/A | None |
| **WinFsp (`memfs-x64`)** | `1,376.7 MB/s` | `4,606 IOPS` | `1,971.2 us/op` | Yes | `winfsp-x64.sys` (GPLv3) |
| **Loopback SMB3 (baseline)** | `453.1 MB/s` | `1,664 IOPS` | `1,009.5 us/op` | **Yes** | **Zero driver, zero Admin** |
| **ProjFS (`PrjFlt`)** | High after hydration | High after hydration | Native after hydration | **No (full-file disk hydration)** | Requires Admin `Client-ProjFS` |
| **Dokany (`dokan2.sys`)** | Lower than WinFsp | Lower than WinFsp | Slower than WinFsp | Yes | `dokan2.sys` (LGPLv3) |

## 2. Phase 7.5 SMB3 Turbo Acceleration Plan

The baseline Loopback SMB3 server handles single synchronous PDUs with 64 KiB read/write limits and no client caching leases. Phase 7.5 implements five protocol-standard and OS socket optimizations with zero external dependencies:

1. **SMB2 Related Compounding (`SMB2_FLAGS_RELATED_OPERATIONS`)**
   - Execute chained `CREATE -> QUERY_INFO -> READ -> CLOSE` (or `CREATE -> WRITE -> CLOSE`) inside a single TCP round-trip, propagating the newly created `FileId` across related commands (`0xFFFFFFFFFFFFFFFF` sentinel).
   - Cuts small-file open/stat/read/close round-trips by up to **75%**.
2. **Large MTU (`SMB2_GLOBAL_CAP_LARGE_MTU`, 4 MiB) + Generous Credit Window (`>= 512`)**
   - Advertise `MaxTransactSize = MaxReadSize = MaxWriteSize = 4 MiB` with multi-credit charging (`CreditCharge`), eliminating artificial 64 KiB fragmentation on sequential reads and writes.
3. **File & Directory Leases (`SMB2_CREATE_REQUEST_LEASE_V2` — `RWH` / `RH`)**
   - Parse `RqLs` create contexts and return `RWH` (files) / `RH` (directories) Lease V2 responses so native OS SMB redirectors (`mrxsmb20.sys` / Linux `cifs.ko`) can cache hot files and directory listings in volatile OS page cache while preserving **0-byte disk hydration**.
4. **Loopback Socket Fast-Path (`SIO_LOOPBACK_FAST_PATH` + 4 MiB Buffers + `TCP_NODELAY`)**
   - Enable `TCP_NODELAY`, `SO_SNDBUF`/`SO_RCVBUF = 4 MiB`, and Windows `SIO_LOOPBACK_FAST_PATH` (`0x98000010`) on both listener and accepted sockets to bypass unnecessary loopback firewall/TCP overhead.
5. **Server-Side Zero-Copy CoW Reflink & Control IOCTLs (`SMB2 IOCTL`)**
   - Support standard `FSCTL_DUPLICATE_EXTENTS_TO_FILE` (`0x00098344`) for zero-network-traffic server-side file cloning inside the CoW overlay.
   - Support `FSCTL_QUERY_NETWORK_INTERFACE_INFO` (`0x001401FC`) for SMB3 Multichannel discovery on loopback.
   - Support vendor-private `FSCTL` control codes (`0x0009C001` CoW rollback, `0x0009C002` CoW stats/portal query) for sub-millisecond sandbox resets directly over an open SMB handle.

## 3. Future Phases (Phase 7.6+)

- **Multichannel Parallelism**: Multiple concurrent TCP connections per session for multi-core cold reads and 4K random IOPS.
- **Zero-Copy Socket Transfers**: `splice()` (Linux) and `TransmitFile()` (Windows) on read-only lower files.
- **Hybrid SHM Data Plane**: Optional out-of-band 64 KiB aligned `SlabView` shared-memory portal negotiated via SMB2 `IOCTL` for in-process callers needing multi-GB/s throughput alongside full SMB3 compatibility.

## 4. Phase 7.5 Verified Results (Linux `x86_64`, Kernel `6.12.105+`)

| Metric | Phase 7 Baseline | Phase 7.5 Turbo | Speedup |
| :--- | :---: | :---: | :---: |
| **64 MiB Seq Read** | `561.9 MB/s` (`113.90 ms`) | **`1,674.6 MB/s`** (`38.2 ms`, 4 MiB Large MTU) | **2.98x** |
| **4 KiB Rand Read (1,024 ops)** | `19,432 IOPS` (`52.70 ms`) | **`46,969 IOPS`** (`21.80 ms`, LRU FD pool + 1-send) | **2.42x** |
| **Metadata (1,000 ops)** | `61.8 us/op` (`CREATE+CLOSE`, 2 RTT) | **`23.0 us/op`** (`CREATE+QUERY_INFO+CLOSE`, 1-RTT Compound) | **2.69x** |
| **Unit & Wire Tests** | `4,133 / 4,133 PASS` | **`4,200 / 4,200 PASS`** (`-Wall -Wextra -Werror`) | +67 checks |

## 5. Phase 7.6 Verified Results: 4-Channel Multichannel + `.plyfs/portal` SHM Fast-Path (Linux `x86_64`)

Phase 7.6 upgrades `HostDirReadonlySource` to lock-free `std::shared_ptr<OpenFd>` `pread()` for concurrent multi-channel reads, and adds a cross-platform OS-named shared-memory fast-path portal (POSIX `shm_open`/`mmap`, Win32 `CreateFileMappingW`/`MapViewOfFile`) discovered via virtual `.plyfs/portal` and `FSCTL_PLYFS_QUERY_PORTAL` (`0x0009C003`). Regions are 64 KiB-aligned (`PLYSHM01` header + FNV-1a digest), automatically invalidated on CoW writes, and unlinked on `rollback_cow()` / `stop()`.

| Metric | Phase 7 Baseline | Phase 7.5 Turbo (1-Ch) | Phase 7.6 (4-Ch Multichannel / SHM Portal) | Total Speedup vs Baseline |
| :--- | :---: | :---: | :---: | :---: |
| **64 MiB Seq Read (SMB Wire)** | `561.9 MB/s` | `1,674.6 MB/s` | `1,145.1 MB/s` (4-Ch 4×16 MiB burst) | **2.98x** (1-Ch) / **2.04x** (4-Ch) |
| **4 KiB Rand Read (SMB Wire)** | `19,432 IOPS` | `46,969 IOPS` | **`152,579 IOPS`** (4-Ch lock-free `pread`) | **7.85x** (**3.25x** vs P7.5) |
| **Metadata (1,000 ops)** | `61.8 us/op` | **`23.0 us/op`** | **`23.0 us/op`** (1-RTT Compound) | **2.69x** |
| **64 MiB Seq Read (SHM Portal)** | `561.9 MB/s` | `1,674.6 MB/s` | **`6,537.1 MB/s`** (`9.79 ms`, setup `40.52 ms`) | **11.63x** (**3.90x** vs P7.5) |
| **4 KiB Rand Read (SHM Portal)** | `19,432 IOPS` | `46,969 IOPS` | **`40,219,953 IOPS`** (`0.10 ms` / 4,096 ops) | **2,070x** (**856x** vs P7.5) |
| **Unit & Wire Tests** | `4,133 / 4,133` | `4,200 / 4,200` | **`4,217 / 4,217 PASS`** (`-Wall -Wextra -Werror`) | +84 checks |

## 6. Phase 8 Verified Results: Full Dual-OS Black-Tech Stack (`spark` Linux + `Win10`)

Phase 8 adds four zero-external-dependency upgrades (`-lpthread` on Linux, `-lws2_32` only on Windows via dynamic `WSAIoctl(WSAID_TRANSMITFILE)`):
1. **Zero-Copy Direct Portal (`PLYDIR01`)**: Opt-in via `kPortalReqDirectBacking` (`0x1`) on `FSCTL_PLYFS_QUERY_PORTAL` (`0x0009C003`); maps unmodified read-only files directly with 0 copy and 0 double-RAM, falling back seamlessly to `PLYSHM01` for CoW/virtual files.
2. **Kernel Zero-Copy Wire Read (`sendfile()` / dynamic `TransmitFile()`)**: Enabled on tail-of-chain (`next_cmd == 0`) read-only reads `>= 64 KiB`, keeping 4 KiB random reads on the single-`send` fast path.
3. **SHM Lock-Free SQ/CQ Ring-Buffer (`PLYRNG01`, `FSCTL_PLYFS_OPEN_RING = 0x0009C004`)**: 64-byte cacheline-isolated POD SPSC ring (`PING`, `STAT`, `READ_INTO_SHM`, `COW_WRITE`, `COW_ROLLBACK`) with hybrid adaptive spin-then-sleep wakeup and guaranteed worker-join before `shm_unlink`.
4. **Prefetch Hints & Auto-Readahead (`FSCTL_PLYFS_PREFETCH_HINTS = 0x0009C005`)**: Virtual `ISmb3ReadonlySource::advise_read()` hook (`posix_fadvise` on Linux) + 3-streak sequential auto-prefetch.

### Linux (`x86_64`, Kernel `6.12.105+`, ASan+UBSan Clean, `4,249/4,249 PASS`)
| Metric | Phase 7 Baseline | Phase 7.5/7.6 | Phase 8 Full Stack | Speedup vs Baseline |
| :--- | :---: | :---: | :---: | :---: |
| **64 MiB Seq Read (1-Ch Wire)** | `561.9 MB/s` | `1,674.6 MB/s` | **`2,645.1 MB/s`** (`sendfile()`) | **4.71x** |
| **64 MiB Seq Read (4-Ch Wire)** | `561.9 MB/s` | `1,145.1 MB/s` | **`3,126.2 MB/s`** (4-Ch `sendfile()`) | **5.56x** (**2.73x** vs P7.6) |
| **4 KiB Rand Read (4-Ch Wire)** | `19,432 IOPS` | `152,579 IOPS` | **`141,701 IOPS`** (lock-free `pread`) | **7.29x** |
| **64 MiB Portal Setup Latency** | — | `40.52 ms` (`PLYSHM01`) | **`0.07 ms`** (`PLYDIR01`, 0-copy) | **579x faster setup** |
| **64 MiB Direct Portal Seq Read** | `561.9 MB/s` | `6,537.1 MB/s` | **`5,948.5 MB/s`** (0 extra RAM) | **10.59x** |
| **SHM Ring RPC (`PING` / `STAT`)** | `61.8 us/op` | `23.0 us/op` (1-RTT) | **`0.43 us` / `2.65 us`** (`PLYRNG01`) | **23.3x** (`STAT`) |

### Windows 10 (`x86_64`, Unprivileged Sandbox, `-lws2_32` only, `HOST_POLLUTED=False`)
| Metric | Phase 7 Baseline | Phase 8 Full Stack | Speedup vs Baseline |
| :--- | :---: | :---: | :---: |
| **64 MiB Seq Read (1-Ch Wire)** | `453.1 MB/s` | **`734.0 MB/s`** (dynamic `TransmitFile()`) | **1.62x** |
| **4 KiB Rand Read (4-Ch Wire)** | `1,664 IOPS` | **`13,415 IOPS`** (beats WinFsp `4,606 IOPS` by 2.91x) | **8.06x** |
| **64 MiB Direct Portal (`PLYDIR01`)** | `453.1 MB/s` | **`1,465.4 MB/s`** (`1.05 ms` setup, 0-copy `CreateFileMappingW`) | **3.23x** |
| **SHM Ring RPC (`PING` / `STAT`)** | `1,009.5 us/op` | **`0.40 us`** (`PING`, 2.5M ops/s) / **`672.1 us`** (`STAT` NTFS) | **2,524x** transport / **1.50x** NTFS stat |

## 7. Frontend Tier Matrix & Cross-Platform Auto Router (`--probe` / `--backend auto`)

| Platform | Tier-1 Default (Zero Third-Party Drivers) | Co-Located Ultra-Fast Path | Tier-2 / Legacy Optional |
| :--- | :--- | :--- | :--- |
| **Linux** | `fuse-passthrough` (kernel `>= 6.9`) -> `fuse3` -> `smb-loopback` | `direct-shm-portal` (`PLYDIR01` / `PLYRNG01`) | — |
| **macOS** | `fskit` (macOS `>= 15.4`) -> `smb-loopback` | `direct-shm-portal` (`PLYDIR01` / `PLYRNG01`) | macFUSE (kext) |
| **Windows** | **`smb-loopback`** (SMB3 Turbo) | `direct-shm-portal` (`PLYDIR01` / `PLYRNG01`) | WinFsp (GPLv3), Dokany (LGPLv3) |

`src/frontends/frontend_auto_router.{h,cpp}` provides a zero-dependency capability probe and deterministic router integrated into `plyfs-smb-loopback --probe [--json] [--prefer-direct-portal] [--backend <name>]`.

## 8. Drive-Letter & Directory Mounting + Privileged Delegation Service (`PLYMNT01`)

`src/frontends/smb3/smb3_mount_helper.{h,cpp}` extends `plyfs-smb-loopback --mount <Z:|dir>` to support both drive letters and directory mountpoints without requiring manual administrator commands from end users:

- **Windows 11 24H2+ (build `>= 26100`)**:
  - Drive letter (`--mount Z:`): uses native `net use Z: \\127.0.0.1\plyfs /TCPPORT:<port> /persistent:no` (zero Admin, zero port 445 conflict).
  - Directory (`--mount C:\work\plyfs`): establishes a drive-letter-less SMB session (`net use \\127.0.0.1\plyfs /TCPPORT:<port>`) + NTFS directory symlink (`mklink /D`); zero Admin when Developer Mode is enabled, or automatically delegated when disabled.
- **Windows 10 (build `< 26100`)**:
  - Because `mrxsmb20.sys` requires TCP port `445` and `mklink /D` requires either Admin or Developer Mode, unprivileged clients automatically delegate to the `plyfs` mount service (`--mount-service \\.\pipe\plyfs-mount-svc`) over the `PLYMNT01` Named Pipe protocol.
  - The service atomically configures loopback `portproxy` (`127.0.0.2:445 -> 127.0.0.1:<port>`), runs `net use` and `mklink /D`, and tears down all three on unmount with zero host residue.
- **macOS & Linux**:
  - macOS mounts directories directly without Admin via `mount_smbfs //guest@127.0.0.1:<port>/<share> <dir>`.
  - Linux mounts directories via `mount -t cifs` (direct when root, or delegated over Unix Domain Socket `--mount-service /tmp/plyfs-mount-svc.sock`).
- **Diagnostics & Service CLI**:
  - `plyfs-smb-loopback --mount-plan --mount <Z:|dir> [--port <n>] [--mount-service <ep>] [--json]`
  - `plyfs-smb-loopback --mount-service-serve <pipe_or_sock> [--dry-run]`
