/**
 * @file plyfs_vstream_c.h
 *
 * Pure C11, MIT-licensed in-process data-plane ABI (`c_abi = "plyfs_vstream_v1"`)
 * for plyfs VirtualStream / VirtualZip containers and recipe views.
 *
 * Design invariants:
 *   1. Strict C11 (`<stddef.h>`, `<stdint.h>` only; zero C++, `<windows.h>`, or `wchar_t`).
 *   2. All paths are UTF-8 NUL-terminated strings (`const char *`).
 *   3. Fail-closed load-time ABI layout self-check (`plyfs_vstream_query_abi_layout`).
 *   4. Caller-allocated output buffers; every opaque handle is freed by its paired `*_close`.
 *   5. `noexcept` boundary returning `0` on success or negative POSIX `errno` on failure.
 */

#ifndef PLYFS_VSTREAM_C_H
#define PLYFS_VSTREAM_C_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#if defined(PLYFS_VSTREAM_BUILD_SHARED)
#define PLYFS_VSTREAM_API __declspec(dllexport)
#elif defined(PLYFS_VSTREAM_USE_SHARED)
#define PLYFS_VSTREAM_API __declspec(dllimport)
#else
#define PLYFS_VSTREAM_API
#endif
#elif defined(__GNUC__) || defined(__clang__)
#define PLYFS_VSTREAM_API __attribute__((visibility("default")))
#else
#define PLYFS_VSTREAM_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define PLYFS_VSTREAM_C_ABI_VERSION 1u
#define PLYFS_VSTREAM_C_ABI_NAME "plyfs_vstream_v1"

#define PLYFS_VSTREAM_RECIPE_HEADER_BYTES 40u
#define PLYFS_VSTREAM_FLAG_STORE_VIEW 0x0001u

#define PLYFS_VSTREAM_STAT_IS_DIR 0x0001u
#define PLYFS_VSTREAM_STAT_IS_READONLY 0x0002u

typedef struct plyfs_vstream_mount plyfs_vstream_mount_t;
typedef struct plyfs_vstream_file plyfs_vstream_file_t;
typedef struct plyfs_vstream_view plyfs_vstream_view_t;

/**
 * Load-time ABI layout descriptor for fail-closed FFI verification.
 */
typedef struct plyfs_vstream_abi_layout {
    uint32_t abi_version;         /* PLYFS_VSTREAM_C_ABI_VERSION (1) */
    uint32_t struct_size;         /* sizeof(plyfs_vstream_abi_layout_t) */
    uint32_t recipe_info_size;    /* sizeof(plyfs_vstream_recipe_info_t) */
    uint32_t stat_size;           /* sizeof(plyfs_vstream_stat_t) */
    uint32_t pack_opts_size;      /* sizeof(plyfs_vstream_pack_opts_t) */
    uint32_t pack_stats_size;     /* sizeof(plyfs_vstream_pack_stats_t) */
    uint32_t stat_size_offset;    /* offsetof(plyfs_vstream_stat_t, size) */
    uint32_t recipe_vsize_offset; /* offsetof(plyfs_vstream_recipe_info_t, virtual_size) */
} plyfs_vstream_abi_layout_t;

/**
 * Parsed, bounds-checked `PLYVSTR1` 40-byte recipe header metadata.
 */
typedef struct plyfs_vstream_recipe_info {
    uint16_t version;
    uint16_t flags;
    uint32_t codec_abi_ver;
    uint64_t virtual_size;
    uint32_t skeleton_len;
    uint32_t patch_pool_len;
    uint32_t stream_count;
    uint32_t segment_count;
    uint64_t expected_wire_bytes;
} plyfs_vstream_recipe_info_t;

/**
 * Virtual file/directory metadata returned by `plyfs_vstream_stat`.
 */
typedef struct plyfs_vstream_stat {
    uint64_t size;
    uint64_t mtime_ns;
    uint32_t flags; /* PLYFS_VSTREAM_STAT_* bitmask */
    uint32_t reserved;
} plyfs_vstream_stat_t;

/**
 * Options for `plyfs_vstream_pack_dir`. Initialize via `plyfs_vstream_pack_opts_init`.
 */
typedef struct plyfs_vstream_pack_opts {
    uint32_t struct_size;          /* must equal sizeof(plyfs_vstream_pack_opts_t) */
    uint32_t reserved;
    uint64_t stripe_bytes;         /* 0 => default 4 MiB solid pack stripes */
    uint64_t min_virtualize_bytes; /* 0 => default 512 bytes */
} plyfs_vstream_pack_opts_t;

/**
 * Summary statistics populated by `plyfs_vstream_pack_dir`.
 */
typedef struct plyfs_vstream_pack_stats {
    uint64_t dirs_created;
    uint64_t files_total;
    uint64_t files_virtualized;
    uint64_t files_passthrough;
    uint64_t blobs_written;
    uint64_t stripes_written;
    uint64_t original_bytes;
    uint64_t recipe_bytes;
    uint64_t blob_payload_bytes;
    uint64_t passthrough_bytes;
} plyfs_vstream_pack_stats_t;

/**
 * Host-supplied blob reader callback for `plyfs_vstream_open_recipe_view`.
 * Must return 0 on success (setting `*out_bytes_read`) or negative POSIX errno.
 */
typedef int (*plyfs_vstream_blob_read_fn)(void *user_ctx,
                                          uint64_t blob_id,
                                          void *buf,
                                          size_t size,
                                          uint64_t offset,
                                          size_t *out_bytes_read);

/** Populate `out_layout` with compiled struct sizes and field offsets for fail-closed ABI checks. */
PLYFS_VSTREAM_API int plyfs_vstream_query_abi_layout(plyfs_vstream_abi_layout_t *out_layout);

/** Initialize `opts` with library defaults and `struct_size`. */
PLYFS_VSTREAM_API void plyfs_vstream_pack_opts_init(plyfs_vstream_pack_opts_t *opts);

/**
 * Validate a complete `PLYVSTR1` recipe buffer (40-byte header + exact wire size).
 * @return 0 on success, -EINVAL / -EBADMSG / -ENOTSUP on malformed or unsupported input.
 */
PLYFS_VSTREAM_API int plyfs_vstream_probe_recipe_bytes(const uint8_t *data,
                                     size_t len,
                                     plyfs_vstream_recipe_info_t *out_info);

/**
 * Pack a local directory tree (`src_dir_utf8`) into a VirtualStream container directory
 * (`dst_dir_utf8`) containing `PLYVSTR1` recipes and `.plyvstr/` solid pack stripes.
 *
 * @param opts      Optional pack options (NULL uses library defaults).
 * @param out_stats Optional statistics output (may be NULL).
 * @return 0 on success, negative POSIX errno on failure.
 */
PLYFS_VSTREAM_API int plyfs_vstream_pack_dir(const char *src_dir_utf8,
                           const char *dst_dir_utf8,
                           const plyfs_vstream_pack_opts_t *opts,
                           plyfs_vstream_pack_stats_t *out_stats);

/**
 * Open a VirtualStream container directory read-only, hiding `.plyvstr/` metadata and
 * synthesizing `PLYVSTR1` files bit-for-bit on demand.
 *
 * @param per_file_cache_bytes Bounded LRU stream cache per virtual file (0 => 16 MiB default).
 * @return 0 on success, negative POSIX errno on failure.
 */
PLYFS_VSTREAM_API int plyfs_vstream_open_dir(const char *root_dir_utf8,
                           size_t per_file_cache_bytes,
                           plyfs_vstream_mount_t **out_mount);

/** Close and release a mounted container handle. Safe to call with NULL. */
PLYFS_VSTREAM_API void plyfs_vstream_close_mount(plyfs_vstream_mount_t *mount);

/** Stat a UTF-8 relative path inside a mounted container (`.plyvstr/` returns -ENOENT). */
PLYFS_VSTREAM_API int plyfs_vstream_stat(plyfs_vstream_mount_t *mount,
                       const char *rel_path_utf8,
                       plyfs_vstream_stat_t *out_stat);

/** Open a file inside a mounted container for read-only `pread`. */
PLYFS_VSTREAM_API int plyfs_vstream_open_file(plyfs_vstream_mount_t *mount,
                            const char *rel_path_utf8,
                            plyfs_vstream_file_t **out_file);

/** Read up to `size` bytes at `offset` into caller-allocated `buf`. */
PLYFS_VSTREAM_API int plyfs_vstream_pread(plyfs_vstream_mount_t *mount,
                        plyfs_vstream_file_t *file,
                        void *buf,
                        size_t size,
                        uint64_t offset,
                        size_t *out_bytes_read);

/** Close a file handle opened from `mount`. Safe to call with NULL. */
PLYFS_VSTREAM_API void plyfs_vstream_close_file(plyfs_vstream_mount_t *mount,
                              plyfs_vstream_file_t *file);

/**
 * Open a standalone single-file `VirtualStreamView` from an in-memory `PLYVSTR1` recipe
 * and a caller-supplied blob reader callback (e.g. backed by `PLYSLAB3` or CAS).
 */
PLYFS_VSTREAM_API int plyfs_vstream_open_recipe_view(const uint8_t *recipe_bytes,
                                   size_t recipe_len,
                                   plyfs_vstream_blob_read_fn blob_reader,
                                   void *user_ctx,
                                   size_t cache_budget_bytes,
                                   plyfs_vstream_view_t **out_view);

/** Query the synthesized virtual file size of a `plyfs_vstream_view_t`. */
PLYFS_VSTREAM_API int plyfs_vstream_view_size(const plyfs_vstream_view_t *view,
                            uint64_t *out_virtual_size);

/** Random-access read from a `plyfs_vstream_view_t` into caller-allocated `buf`. */
PLYFS_VSTREAM_API int plyfs_vstream_view_pread(plyfs_vstream_view_t *view,
                             void *buf,
                             size_t size,
                             uint64_t offset,
                             size_t *out_bytes_read);

/** Close and release a `plyfs_vstream_view_t`. Safe to call with NULL. */
PLYFS_VSTREAM_API void plyfs_vstream_view_close(plyfs_vstream_view_t *view);

#ifdef __cplusplus
}
#endif

#endif /* PLYFS_VSTREAM_C_H */
