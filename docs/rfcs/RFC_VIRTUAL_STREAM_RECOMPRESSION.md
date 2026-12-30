# RFC: VirtualStream & VirtualZip Secondary Recompression Engine

- **Status**: Draft (Prototypes & Benchmarks Validated)
- **Target Repositories**: `ply-labs/plyfs` (runtime VFS synthesis), `ply-labs/plyfs-backends` (pack-time scanners & recipe emitters)
- **Scope**: Lossless & zero-reencode secondary recompression of pre-compressed containers (`.zip`, `.jar`, `.apk`, `.gz`, `.pdf`, Git `.pack`, `.png`, `.bz2`, `.lz4`, `.jpg`, `.wav`, game `.pak`) with on-the-fly virtual file synthesis via `pread()` and tunable mount/archive profiles.

---

## 1. Motivation, Goals & Non-Goals

### 1.1 Problem Statement
Modern filesystems and archive containers (`plyfs` solid blocks backed by Zstd/XZ/LZMA) hit an entropy wall whenever input files are already compressed with Deflate/zlib/gzip/bzip2 (`.jar`, `.apk`, `.pdf`, `.gz`, Git `.pack`, `.png`, `.bz2`, `.docx`, game `.zip`/`.pak`). Because pre-compression destroys cross-file byte similarity, solid compression over 30 Debian JARs saves only **10.7%** with `xz -6`, over 4 PDFs saves only **3.6%**, and over 24 PNGs saves only **2.9%**.

Unpacking those files breaks application expectations (apps expect `.jar`/`.apk`/`.pdf`/`.png` as single files, and package managers or verifiers may check exact SHA-1/SHA-256 hashes or APK Signing Block v2/v3 signatures).

### 1.2 Goals
1. **Secondary Recompression Gain**: Unpack embedded compressed streams at pack time into a deduplicated solid payload store so outer solid compression (Zstd/XZ) recovers **17%–45%** additional storage over compressing the original archives directly.
2. **Two Runtime Synthesis Modes**:
   - **`STORE` Mode (Zero-CPU Read Path)**: Synthesize a valid uncompressed ZIP container (`method=0`) on the fly, preserving 4 KiB `zipalign` padding (`0xD935` extra) when requested. Ideal for games, unverified asset packs, and hot read workloads.
   - **`EXACT` Mode (100% Bit-Exact SHA-256 Preservation)**: Reconstruct the exact original byte stream (including ZIP headers, APK Signing Block v2/v3, PDF `FlateDecode` objects, `.gz` headers/trailers, Git `.pack` objects, multi-`IDAT` PNGs, `.bz2`) using a 3-tier codec pipeline (`L1 deterministic` -> `L2 preflate-rs` -> `L3 raw fallback`).
3. **Single Unified Runtime**: Keep the runtime VFS engine completely format-agnostic. All format knowledge lives in pluggable pack-time scanners that emit a uniform segment recipe.
4. **Mount-First with Optional Archive-Max Profile**: Preserve millisecond random-read mounting by default (`mount-fast` / `balanced`), while exposing `--profile archive-max` for cold archival/distribution when random reads are not required.
5. **Strict Compatibility & Safety**:
   - Never break `java -jar` (OpenJDK `libjli` ZIP64 pitfall).
   - Never break APK Signing Block v2/v3, Maven/Gradle sidecar `.sha1`/`.sha256` verification, or encrypted ZIP entries.
   - Never change a file's visible `st_size` or byte contents mid-open (no runtime hash-guessing).

### 1.3 Non-Goals
- Mutating or stripping cryptographic signatures (APK v2/v3, JAR v1, GPG `.asc`) inside the VFS layer.
- Supporting lossy recompression (e.g., lossy JPEG/WebP/video transcoding) in this RFC.
- Attempting `EXACT` re-encoding on version-unstable high-ratio codecs (`Zstd`, `Brotli`, `WOFF2`) or bundling proprietary closed-source codecs (e.g., Oodle DLLs) in core; those are passed through as `L3 raw` (or left to external opt-in plugins).
- Breaking changes to existing `plyfs` raw-file metadata layouts; `VirtualStream` is strictly additive via an inode attribute/recipe pointer.

---

## 2. Empirical Benchmark Evidence (Prototype Receipts)

All prototypes were compiled with `-Wall -Wextra -Werror` and benchmarked against `xz -6 -T0` on real corpora (Linux x86_64):

### 2.1 ZIP / JAR / Android APK Corpora (`vzip_mvp` v1–v3)

| Corpus | Files / Entries | Raw Size | `orig + xz -6` | `VirtualStream + xz -6` | Gain vs Raw | Gain vs `orig + xz` | Bit-Exact / Verify |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Debian `/usr/share/java/*.jar` | 30 JARs / 9,357 entries | 15.38 MiB | 13.74 MiB | **8.25 MiB** (`STORE`) / **8.38 MiB** (`EXACT`) | -46.4% / -45.5% | **-40.0%** / **-39.0%** | 30/30 SHA-256 PASS (100% L1 zlib) |
| Android 14 System APKs (batch) | 12 APKs (v2/v3 signed) | 103.66 MiB | 31.08 MiB | **24.26 MiB** (`EXACT`) | -76.6% | **-21.9%** | 12/12 SHA-256 PASS |
| Full Android 14 System Image Audit | 46 APKs (all v2/v3) | 291.77 MiB | — | 95.7% already `STORE` (273.61 MiB); 4.3% Deflate (19,319 entries) | — | — | **19,319/19,319 (100%) L1 zlib**, full reencode 1.91 s (1 core) |

### 2.2 Non-PK Generic `ZlibGzipScanner`, `PngIdatScanner` & `Bzip2Scanner` Corpora (`PLYVSTR1`)

| Format & Scanner | Files | Streams (`L1` / `L2` / `L3`) | Raw Size | `orig + xz -6` | `VirtualStream + xz -6` | Gain vs Raw | Gain vs `orig + xz` | Bit-Exact |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **GZIP (`.gz`)** (`ZlibGzipScanner`) | 8 | 3 L1 / 5 L2 (`preflate-rs`) / 0 L3 | 475.7 KiB | 295.6 KiB | **217.3 KiB** | **-54.3%** | **-26.5%** | 100% |
| **PDF (`FlateDecode`)** (`ZlibGzipScanner`) | 4 | 200 L1 / 0 L2 / 0 L3 (`patch=0 B`) | 742.3 KiB | 715.6 KiB | **491.8 KiB** | **-33.8%** | **-31.3%** | 100% |
| **Git `.pack`** (`ZlibGzipScanner`) | 2 | 937 L1 / 0 L2 / 0 L3 (`patch=0 B`) | 26,207.5 KiB | 20,148.2 KiB | **19,458.6 KiB** | **-25.8%** | **-3.4%** | 100% |
| **BZip2 (`.bz2`)** (`Bzip2Scanner`) | 12 | **12 L1 (100%)** / 0 L2 / 0 L3 (`86.1 ms`) | 171.3 KiB | 94.4 KiB | **72.2 KiB** | **-57.8%** | **-23.5%** | 100% |
| **PNG (same 8, raw scan baseline)** | 8 | Single-`IDAT` only | 1,987.7 KiB | 1,977.7 KiB | 1,962.1 KiB | -1.3% | -0.8% | 100% |
| **PNG (same 8, `PngIdatScanner`)** | 8 | 6 L1 / 1 L2 / 1 L3 (up to 52 `IDAT`s) | 1,987.7 KiB | 1,977.6 KiB | **1,645.9 KiB** | **-17.2%** | **-16.8%** | 100% |
| **PNG (wide 24, `PngIdatScanner`)** | 24 | 20 L1 (83.3%) / 2 L2 / 2 L3 | 3,227.8 KiB | 3,134.3 KiB | **2,539.2 KiB** | **-21.3%** | **-19.0%** | 100% |

#### Critical Negative Finding: Do NOT Unfilter PNG Scanlines
Tested 100% reversible PNG unfiltering (`Sub`/`Up`/`Average`/`Paeth` -> raw pixels -> refilter) and channel-planar separation on the same 24 PNGs (`3,227.8 KiB` raw, `orig + xz -6 = 3,134.3 KiB`):
- **Keep PNG filtered scanlines + `xz -6`**: **`2,503.3 KiB` (`-20.1%` vs `orig_xz`)** — **Best**
- Unfiltered interleaved RGB/RGBA + `xz -6`: `2,728.2 KiB` (`-13.0%` vs `orig_xz`, **7.1% worse**)
- Unfiltered planar R/G/B/A + `xz -6`: `3,208.2 KiB` (`+2.4%` vs `orig_xz`, **worse than raw PNG**)

*Design Rule*: PNG's 2D spatial row filters already remove horizontal/vertical gradients that 1D LZMA/Zstd cannot model. `PngIdatScanner` MUST store filtered scanlines verbatim (zero unfilter/refilter CPU overhead and 7.1% smaller output).

### 2.3 File Ordering & Solid Block Granularity Receipts (`step249` / `step249b`)

Evaluated Path Order vs Extension+Size Order vs Content Similarity Ordering (`SimHash64` / `SimHash256`) across fixed-size mountable solid blocks (`xz -6`):

| Corpus | Solid Block Size | Path Order | Extension+Size | Similarity Ordering | Archive-Max (Single Solid) |
| --- | --- | --- | --- | --- | --- |
| Single tree (`/usr/include`, 1,500 files, `20.07 MiB`) | 4 MiB (5 blocks) | **2.81 MiB (14.0%)** | 2.91 MiB (+3.6%) | 2.93 MiB (+4.4%) | 2.73 MiB (13.6%) |
| Single tree (`/usr/include`, 1,500 files, `20.07 MiB`) | 16 MiB (2 blocks) | **2.71 MiB (13.5%)** | 2.78 MiB (+2.3%) | 2.77 MiB (+2.2%) | — |
| Cross-directory (30 unpacked JARs + doc + py, 9,292 files, `37.15 MiB`) | 2 MiB (19 blocks) | **10.25 MiB (27.6%)** | 10.27 MiB (+0.1%) | 10.34 MiB (+0.8%) | **9.73 MiB (26.2%)** |
| Cross-directory (9,292 files, `37.15 MiB`) | 4 MiB (10 blocks) | **10.00 MiB (26.9%)** | 10.06 MiB (+0.6%) | 10.05 MiB (+0.5%) | — |
| Cross-directory (9,292 files, `37.15 MiB`) | 16 MiB (3 blocks) | 9.79 MiB (26.3%) | **9.76 MiB (-0.3%)** | 9.77 MiB (-0.2%) | — |

*Design Rule*:
1. **95%+ of compression gains come from `VirtualStream` stream-unpacking + content-addressed deduplication**, not exotic file permutation.
2. **4 MiB–16 MiB random-access blocks sit within 2.7% of a non-random-access single solid archive**, proving `plyfs` does not need to sacrifice mountability or wrap DwarFS via double-FUSE.
3. **Default to Path Order + Content Deduplication**; expose `--order=similarity` (256-bit) strictly as an opt-in flag for multi-version/multi-snapshot trees.

### 2.4 L2 Preflate Engine Selection: `preflate-rs` v0.8.0 vs `deus-libri/preflate` (C++)

Benchmarked on 120,000 B real `.class` streams (10/10 bit-exact PASS):

| Stream Type | `preflate-rs` v0.8.0 (Patch / Reencode) | `deus-libri/preflate` C++ (Patch / Reencode) | Speedup (`preflate-rs`) |
| --- | --- | --- | --- |
| Standard `zlib` L6 (`40,647 B`) | 31 B (0.026%) / 12.00 ms | 3 B (0.003%) / 12.58 ms | 1.05x |
| Multi-block `Z_SYNC_FLUSH` (`41,636 B`) | **142 B (0.118%)** / **7.89 ms** | 885 B (0.738%) / 21.10 ms | **2.67x** |
| `libdeflate` L6 (`40,809 B`) | **602 B (0.502%)** / **4.95 ms** (~24.2 MB/s) | 892 B (0.743%) / 26.69 ms | **5.39x** |
| `libdeflate` L12 (`39,429 B`) | 3,254 B (2.712%) / **20.28 ms** | 2,751 B (2.292%) / 27.22 ms | **1.34x** |

- **Decision**: Adopt `microsoft/preflate-rs` v0.8.0 (`#![forbid(unsafe_code)]`, Apache-2.0, 4 pure-Rust deps) wrapped via a minimal 3-symbol C-ABI shim (`plyfs_preflate_decode`, `plyfs_preflate_reencode`, `plyfs_preflate_free`) behind an **optional CMake flag** `PLYFS_ENABLE_PREFLATE` (~420 KB net stripped binary delta; single stripped v3 binary = 722 KB).

---

## 3. Unified Two-Layer Architecture

Instead of hardcoding separate runtime synthesizers for ZIP, GZIP, PDF, PNG, and BZip2, `plyfs` separates **runtime synthesis** from **pack-time discovery**:

```
Pack Time (plyfs-backends)                    Runtime (plyfs VFS)
┌─────────────────────────────┐               ┌────────────────────────────────────┐
│ Pluggable Scanners          │               │ Generic Segment Engine             │
│  ├─ ZipScanner (EXACT/STORE)│               │  VirtualStreamView                 │
│  ├─ ZlibGzipScanner         │──► Recipe ──► │   ├─ O(log N) binary-search pread  │
│  ├─ PngIdatScanner          │  (PLYVSTR1)   │   ├─ InlineSkeleton (memcpy)       │
│  ├─ Bzip2Scanner            │               │   ├─ BlobDirect (zero-copy pread)  │
│  └─ Media/LZ4 (Phase 2/3)   │               │   └─ CodecReencode (L1/L2 + LRU)   │
└─────────────────────────────┘               └────────────────────────────────────┘
```

### 3.1 Layer 1: Runtime Generic Segment Engine (`VirtualStreamView`)

A virtual file of logical size `virtual_size` is represented as a sorted, contiguous, non-overlapping array of `SegmentDesc` covering `[0, virtual_size)`:

1. **`SEG_INLINE_SKELETON`**: Raw bytes stored directly inside the compact skeleton buffer (ZIP local headers, central directory, EOCD, APK Signing Block v2/v3, PDF object dictionaries, `.gz` headers/CRC32 trailers, Git pack headers, PNG non-`IDAT` chunks & `IDAT` headers/CRCs). Served by `memcpy` in O(1).
2. **`SEG_BLOB_DIRECT`**: Uncompressed bytes stored in the deduplicated content-addressed payload store (ZIP `STORE` entries, or raw `L3` fallback streams). Served by direct `pread()` into the solid payload cache with zero CPU re-encoding.
3. **`SEG_CODEC_REENCODE`**: A compressed stream (or a sliced range of a single reconstructed stream, e.g., multi-`IDAT` PNG chunks referencing `(stream_id, slice_offset, slice_len)`) reconstructed deterministically from `(uncompressed_blob_id, codec_kind, codec_params, patch_slice)`:
   - **`CODEC_ZLIB_L1`**: Standard `zlib` `deflateInit2` with fingerprinted `(level, windowBits, memLevel, strategy)` — 0 B patch.
   - **`CODEC_PREFLATE_L2`**: `preflate-rs` reconstruction from `(uncompressed_blob, patch_bytes)` — covers `libdeflate`, `miniz`, `Z_SYNC_FLUSH`, `pigz`, and custom Huffman encoders.
   - **`CODEC_BZIP2_L1`**: Standard `libbz2` (`BZh1`–`BZh9`, blockSize100k read directly from header byte 3, 0 B patch, algorithmically frozen).
   - **Reserved Media & Fast-Block Slots (Phase 2/3)**:
     - **`CODEC_JXL_LOSSLESS`**: Lossless JPEG recompression (`libjxl`, ~20% savings, 100% bit-exact JPEG reconstruction).
     - **`CODEC_FLAC_PCM`**: Lossless PCM audio (`libFLAC`, ~40%–60% savings, 100% bit-exact WAV/AIFF reconstruction).
     - **`CODEC_LZ4_L1`**: Deterministic LZ4 frame/block re-encoding (500–800 MB/s, pins `lz4_codec_ver`).

**Runtime `pread(buf, len, offset)` & Caching**:
- Locate the starting segment via `std::upper_bound` (`O(log N)`).
- `SEG_INLINE_SKELETON` and `SEG_BLOB_DIRECT` bypass codec caches completely.
- `SEG_CODEC_REENCODE` materializes the logical stream once into a bounded thread-safe **LRU Reencoded Stream Cache** (default 32 MiB, configurable via `--vstream-cache-mb`), keyed by `(inode_id, stream_id)`. Multi-`IDAT` PNG chunks referencing the same `stream_id` share a single cached reencode buffer.

### 3.2 Layer 2: Pluggable Pack-Time Scanners

| Scanner | Target Formats | Output Mode(s) | Key Invariants & Guardrails |
| --- | --- | --- | --- |
| **`ZipScanner`** | `.zip`, `.jar`, `.apk`, `.aar`, `.war`, `.docx`, `.xlsx`, `.pak` | `EXACT` or `STORE` | - **OpenJDK `libjli` ZIP64 Rule**: Emit ZIP64 extra fields *strictly* for entries/offsets exceeding `0xFFFFFFFF` (4 GiB); never emit `0xFFFFFFFF` sentinels on `META-INF/*` or `< 4 GiB` JARs.<br>- **4 KiB `zipalign` (`STORE` mode)**: Preserve 4 KiB alignment on uncompressed `.so`/resource entries via standard `0xD935` padding extra.<br>- **Encrypted entries** (`flag & 0x1`): Automatically routed to `SEG_BLOB_DIRECT` (`L3 raw`), never decrypted.<br>- **APK Signing Block v2/v3**: Detected via `"APK Sig Block 42"` magic before EOCD/CD; forces `EXACT` unless policy explicitly overrides. |
| **`ZlibGzipScanner`** | `.gz`, `.pdf`, Git `.pack`, raw zlib blobs | `EXACT` | - Scans `0x1F 0x8B 0x08` (GZIP) and valid 2-byte zlib headers (`(cmf*256 + flg) % 31 == 0`, `CM=8`, `FDICT=0`, `CINFO<=7`).<br>- Accepts a candidate stream only when `inflate` reaches `Z_STREAM_END` with valid Adler-32/CRC32 and `compressed_len >= 128 B`.<br>- Uses **`FLEVEL`-guided L1 probing with 4 KiB streaming early-abort** (rejects mismatched zlib params in `<0.5 ms`) -> `L2 preflate-rs` -> `L3 raw` fallback. |
| **`PngIdatScanner`** | `.png` | `EXACT` | - Parses PNG chunk table, stitches consecutive `IDAT` payloads into one logical zlib stream, keeps **filtered scanlines verbatim** (no unfiltering), runs `FLEVEL`-guided 4 KiB early-abort `L1` -> `L2 preflate-rs`, and emits per-`IDAT` slice segments referencing the shared `stream_id`. |
| **`Bzip2Scanner`** | `.bz2` | `EXACT` | - Matches `BZh[1-9]` header, reads `blockSize100k` directly from byte 3, verifies `libbz2` round-trip (`0 B` patch), else falls back to `L3 raw`. |
| **`JxlLosslessScanner` / `FlacScanner` / `Lz4Scanner`** (Phase 2/3) | `.jpg`, `.wav`, `.lz4`, game `.pak` | `EXACT` | - Content-type categorizer routes incompressible streams (`.mp4`, `.zst`, `.bk2`) directly to zero-compression passthrough (`L3`), while routing `.jpg` -> `libjxl --lossless_jpeg=1`, `.wav` -> `FLAC`, and `.lz4` -> `LZ4` (with codec version pinning). |

---

## 4. Binary Recipe Format & Compatibility Policy

### 4.1 Unified Recipe Header (`PLYVSTR1`)

```c
struct PlyVStreamHeader {
    uint8_t  magic[8];            // "PLYVSTR1"
    uint16_t format_version;      // 1
    uint16_t codec_abi_ver;       // Packed codec version pins (preflate_rs=0x0008, lz4, etc.)
    uint32_t flags;               // bit0: IS_STORE_VIEW, bit1: HAS_ZIP_DUAL_RECIPE
    uint64_t virtual_size;        // Exact st_size exposed to VFS
    uint8_t  orig_sha256[32];     // Expected SHA-256 (for EXACT self-check / audit)
    uint32_t stream_count;        // Logical codec streams (shared across PNG IDAT slices)
    uint32_t segment_count;
    uint32_t skeleton_bytes;      // Compressed or raw skeleton blob length
    uint32_t patch_pool_bytes;    // Concatenated L2 preflate patches
};

struct PlyVStreamSegment {
    uint64_t virtual_offset;      // Sorted ascending
    uint32_t virtual_length;
    uint8_t  seg_kind;            // 0=INLINE_SKELETON, 1=BLOB_DIRECT, 2=CODEC_REENCODE
    uint8_t  codec_kind;          // 0=NONE, 1=ZLIB_RAW_L1, 2=ZLIB_WRAP_L1, 3=GZIP_L1,
                                  // 4=PREFLATE_RAW_L2, 5=PREFLATE_ZLIB_L2, 6=PREFLATE_GZIP_L2,
                                  // 7=BZIP2_L1, 8=LZ4_L1, 9=JXL_LOSSLESS, 10=FLAC_PCM
    uint16_t codec_flags;         // Packed codec params (e.g., level:4, wbits:4, mem:4, strat:4)
    uint64_t payload_ref;         // Skeleton offset OR content-addressed blob ID OR stream_id
    uint32_t stream_slice_offset; // Offset inside logical reconstructed stream (for PNG IDATs)
    uint32_t patch_offset;        // Offset into patch_pool (L2 only)
    uint32_t patch_length;        // Length in patch_pool (L2 only)
};
```

### 4.2 Patch Size Cap & L2 -> L3 Fallback
- Default **`max_preflate_patch_ratio = 0.05`** (5% of uncompressed size, or 20% of compressed size for high-ratio PNG scanlines).
- If `preflate-rs` produces a patch exceeding the cap (or fails on an exotic encoder), the pack-time scanner immediately falls back to **`SEG_BLOB_DIRECT` (`L3 raw`)**, storing the original compressed bytes verbatim so compression ratio and runtime latency never regress.

### 4.3 `codec_abi_ver` Pinning & `Cargo.lock` Policy
Because `preflate-rs` patch bytes (and LZ4 HC streams) depend on the exact predictor/encoder version:
1. Every recipe using version-sensitive codecs records `codec_abi_ver` (e.g., `PREFLATE_RS_0_8`).
2. `ply-labs/plyfs` pins the exact `preflate-rs` version in `Cargo.lock` and treats predictor version bumps as a new `codec_abi_ver` enum value.
3. If a build without `PLYFS_ENABLE_PREFLATE` (or with an older runtime) opens a file containing an unsupported `codec_abi_ver`, `open()` returns `-EOPNOTSUPP` with a structured diagnostic log rather than silently returning corrupted bytes.

---

## 5. Pack Profiles, 4-Scenario Auto-Routing & View Switching

### 5.1 Three Pack Profiles (`--profile`)

Using the same container format and `PLYVSTR1` recipe schema, users choose their latency-vs-ratio trade-off at pack time:

| Profile | Target Use Case | Solid Block Size | Outer Compressor | `VirtualStream` Policy | File Ordering |
| --- | --- | --- | --- | --- | --- |
| `--profile mount-fast` | Hot random-read mounts, games, runnable images | `1–4 MiB` | Zstd (fast/medium) | ZIP `STORE` preferred; skip heavy L2 | Path Order |
| `--profile balanced` *(default)* | Everyday mountable archives & general storage | `4–16 MiB` | Zstd high / categorized | `auto` 4-scenario router (`L1` + `L2`) | Path Order + Dedup |
| `--profile archive-max` | Cold archival / distribution (random read not required) | `64–256 MiB` (or single solid) | XZ / LZMA2 large dict | All lossless scanners (`Zip`, `ZlibGzip`, `PngIdat`, `Bzip2`, `JxlLossless`, `Flac`) | Optional `--order=similarity` |

### 5.2 Default 4-Scenario Capability Router (`pack --mode=auto`)

| Scenario | Detection Heuristic | Default Mode | Rationale |
| --- | --- | --- | --- |
| **1. Cold Storage / Archives** | General `.zip`, `.gz`, `.pdf`, `.png`, `.bz2`, Git `.pack` | `EXACT` | Preserves SHA-256 for backups, deduplication, and forensic/archival fidelity. |
| **2. Games & Unverified Asset Packs** | Large `.zip`/`.pak` without signature/sidecar hash (or matched by `.plyfs-pack.toml`) | `STORE` | Zero-CPU random `pread()`, avoids anti-cheat/load-time stalls; `st_size` is stable from mount time. |
| **3. Maven `.m2` / Gradle / Package Caches** | `.jar`/`.aar` with sibling `.sha1`, `.md5`, `.sha256`, or `.asc` | `EXACT` | Build tools verify sidecar hashes; never spoof sidecar files. |
| **4. Android APKs** | `.apk` with `"APK Sig Block 42"` or `--android-api >= 24` | `EXACT` (API ≥ 24) / `STORE` + 4 KiB `zipalign` (API ≤ 23 or unsigned) | Android 7+ enforces v2/v3 full-file APK Signing Block verification; older/unsigned APKs benefit from zero-CPU `STORE` + `zipalign`. |

*Design Rule*: **No mid-open mode switching.** A file's mode (`STORE` vs `EXACT`) is fixed at mount/inode level so `st_size`, kernel Page Cache, and `mmap` stay 100% consistent.

### 5.3 `.plyfs-pack.toml` Override Rules

```toml
[virtual_stream]
profile = "balanced"
default_mode = "auto"
max_preflate_patch_ratio = 0.05
enable_non_pk_scanners = ["zlib_gzip", "png_idat", "bzip2"]

[[rules]]
glob = "games/**/*.pak"
mode = "store"

[[rules]]
glob = "backups/**/*"
mode = "exact"

[[rules]]
glob = "secrets/**/*.zip"
mode = "bypass"
```

### 5.4 Per-File View Switching & Kernel Cache Invalidation
For archives packed with dual recipes (`HAS_ZIP_DUAL_RECIPE`, storing both `STORE` and `EXACT` skeletons over the **same** deduplicated uncompressed blobs), users can switch a file's view on demand (e.g., `plyfsctl view set <path> exact|store`, or Windows Explorer shell context menu *"PlyFS: Switch to Exact Original Hash"*):

1. **Precondition**: Refuse with `EBUSY` if open file handles (`open_refcount > 0`) exist, or mark pending until last `release()`.
2. **Metadata Flip**: Atomically toggle the inode's active recipe pointer and increment `inode_generation`.
3. **Kernel Cache Invalidation**:
   - **Linux FUSE3 (Low-Level Engine)**: Call `fuse_lowlevel_notify_inval_inode(se, ino, 0, 0)` to flush kernel dentry/attribute (`st_size`) and Page Cache pages immediately.
   - **Windows WinFsp**: Bump `FileInfo.ChangeTime` / `IndexNumber` generation and purge cached sections via `FspFileSystemNotifyBegin` / `FspFileSystemNotifyEnd` (or require handle reopen).

---

## 6. Integration Map, Backend Interop & Phased Rollout

### 6.1 Repository Placement & DwarFS Interop Note
- **`ply-labs/plyfs-backends`**:
  - `src/vstream/scanner_zip.cpp` (`ZipScanner`: `EXACT` + `STORE` + `zipalign` + ZIP64 guard)
  - `src/vstream/scanner_zlib_gzip.cpp` (`ZlibGzipScanner`: `.gz`, `.pdf`, Git `.pack`)
  - `src/vstream/scanner_png_idat.cpp` (`PngIdatScanner`: multi-`IDAT` chunk stitching, filtered scanlines preserved)
  - `src/vstream/scanner_bzip2.cpp` (`Bzip2Scanner`: `BZh[1-9]` L1 0 B patch)
  - `src/vstream/recipe_writer.cpp` (`PLYVSTR1` serializer + payload deduplication + profile presets)
  - *DwarFS Interop*: Rather than layering a second FUSE daemon over DwarFS with fragile external sidecar metadata, `plyfs` adopts DwarFS's best ideas natively (categorization, incompressible passthrough, tunable block profiles, opt-in similarity ordering). If DwarFS image interoperability is desired later, it should be implemented as a single-layer read-only backend reading embedded `.plyfs_vstream/` recipes directly inside `plyfs`.
- **`ply-labs/plyfs`**:
  - `src/vstream/vstream_view.cpp` (Generic Segment Engine + `O(log N)` `pread()` + shared `stream_id` LRU cache)
  - `src/vstream/codec_zlib.cpp` (L1 `zlib` deterministic re-encoder + 4 KiB early-abort probe)
  - `third_party/preflate_cabi/` (Optional Rust crate behind `-DPLYFS_ENABLE_PREFLATE=ON`)
  - `src/fuse/fuse3_ll.cpp` & `src/winfsp/winfsp_ops.cpp` (`getattr` -> `virtual_size`, `read` -> `VirtualStreamView::pread`, view-switch invalidation hook)

### 6.2 Phased Delivery
- **Phase 1 (MVP-1 — Pure C++, Zero Rust Dependency)**:
  - Land `VirtualStreamView` + `ZipScanner` (`STORE` + `L1 zlib` `EXACT` + `L3 raw` fallback) + 4-scenario router + `--profile` presets + FUSE3/WinFsp `pread()` wiring.
  - Covers **100%** of Debian JARs, **100%** of Android 14 system APKs, **100%** of tested PDFs and Git `.pack` files, and **83%+** of PNGs with zero new build-toolchain requirements.
- **Phase 2 (MVP-2 — Optional `preflate-rs` L2 + Non-PK & Media Scanners)**:
  - Add `-DPLYFS_ENABLE_PREFLATE=ON` (`preflate_cabi` staticlib) + `ZlibGzipScanner` + `PngIdatScanner` + `Bzip2Scanner` + `.plyfs-pack.toml`, plus optional `JxlLossless` (`libjxl`) & `FlacScanner` (`libFLAC`).
- **Phase 3 (MVP-3 — UX & Extended Codecs)**:
  - Add `plyfsctl view set`, Windows Explorer right-click view switcher with kernel cache invalidation, `Lz4Scanner`, and opt-in `--order=similarity`.
