/**
 * @file plyfs_slab4_c.h
 *
 * Pure-MIT C11 ABI for the unified PLYSLAB4-EROFS single-file snapshot format.
 *
 * Binary layout (all little-endian):
 *   0x0000 .. 0x03FF : PlySlab4Preamble (1,024 B, 64 B aligned, CRC32C)
 *   0x0400 .. 0x0FFF : Standard EROFS v1 super_block (magic 0xE0F5E1E2, blkszbits=12)
 *   0x1000 .. data_end : Standard EROFS v1 FLAT_PLAIN metadata & 4 KiB-aligned payload arena
 *                        (regular file raw_blkaddr * 4096 == PlySlab4VdsoEntry::cas_offset)
 *   vdso_table_offset  : 4 KiB-aligned open-addressing hash table of 64 B PlySlab4VdsoEntry
 *   strtab_offset      : 4 KiB-aligned UTF-8 NUL-delimited normalized path string table
 *   merkle_offset      : 4 KiB-aligned PLMK1 lazy Merkle tree covering [0x0400 .. erofs_total_bytes)
 *   EOF - 64 .. EOF    : PlySlab4Footer (64 B, reverse magic "4BALSPLP" + root hash mirror)
 *
 * Design invariants:
 *   - Pure C11 compatible: zero C++, zero <windows.h>, zero GPL dependencies.
 *   - Exported directly by libplyfs (PLYFS_API).
 */

#ifndef PLYFS_SLAB4_C_H
#define PLYFS_SLAB4_C_H

#include <stddef.h>
#include <stdint.h>

#include "plyfs_c.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/*  Format Constants                                                  */
/* ------------------------------------------------------------------ */

#define PLYFS_SLAB4_FORMAT_VERSION      4u
#define PLYFS_SLAB4_PAGE_SIZE           4096u
#define PLYFS_SLAB4_EROFS_SUPER_OFFSET  0x0400u
#define PLYFS_SLAB4_EROFS_MAGIC         0xE0F5E1E2u

/* PlySlab4Preamble::flags */
#define PLYFS_SLAB4_FLAG_EROFS_BODY     (1u << 0)
#define PLYFS_SLAB4_FLAG_VDSO_HASH      (1u << 1)
#define PLYFS_SLAB4_FLAG_PLMK1          (1u << 2)
#define PLYFS_SLAB4_FLAG_REMOTE_SPARSE  (1u << 3)

/* PlySlab4Preamble::hash_algo */
#define PLYFS_SLAB4_HASH_BLAKE3_256     1u
#define PLYFS_SLAB4_HASH_SHA256         2u

/* PlySlab4VdsoEntry::slot_state (matches plyrun-boost-core/src/plyfs_vdso.rs) */
#define PLYFS_SLAB4_VDSO_SLOT_EMPTY     0u
#define PLYFS_SLAB4_VDSO_SLOT_OCCUPIED  1u

/* PlySlab4VdsoEntry::mode_flags (matches plyrun-boost-core/src/plyfs_vdso.rs) */
#define PLYFS_SLAB4_VDSO_MODE_REG       0x0001u
#define PLYFS_SLAB4_VDSO_MODE_EXEC      0x0002u
#define PLYFS_SLAB4_VDSO_MODE_IMMUT_CAS 0x0004u
#define PLYFS_SLAB4_VDSO_MODE_DIR       0x0008u

/* ------------------------------------------------------------------ */
/*  On-Disk Structures (Fixed-Size, Little-Endian)                    */
/* ------------------------------------------------------------------ */

typedef struct PlySlab4Preamble {
    uint8_t  magic[8];             /* "PLYSLAB4" */
    uint32_t format_version;       /* 4 */
    uint32_t flags;                /* bit0: EROFS_BODY, bit1: VDSO_HASH, bit2: PLMK1 */
    uint32_t page_size;            /* 4096 */
    uint32_t hash_algo;            /* 1 = BLAKE3-256, 2 = SHA-256 */
    uint64_t erofs_total_bytes;    /* EROFS blocks * 4096 */
    uint64_t data_offset;          /* 4 KiB-aligned payload arena start */
    uint64_t data_len;             /* 4 KiB-aligned payload arena length */
    uint64_t vdso_table_offset;    /* 4 KiB-aligned VDSO hash table offset */
    uint64_t vdso_table_len;       /* vdso_slot_count * 64 */
    uint64_t vdso_slot_count;      /* power of 2, load factor <= 0.5 */
    uint64_t strtab_offset;        /* 4 KiB-aligned UTF-8 NUL-delimited path table */
    uint64_t strtab_len;           /* exact byte length of strtab */
    uint64_t merkle_offset;        /* 4 KiB-aligned PLMK1 Merkle tree offset */
    uint64_t merkle_len;           /* exact byte length of PLMK1 section */
    uint32_t merkle_chunk_bytes;   /* default 4096 (or 65536) */
    uint32_t merkle_levels;        /* number of Merkle tree levels (>= 1) */
    uint8_t  root_merkle_hash[32]; /* Merkle root covering [0x0400 .. erofs_total_bytes) */
    uint32_t header_crc32c;        /* CRC32C over bytes [0 .. offsetof(header_crc32c)) */
    uint8_t  _reserved[876];       /* zero-padded to 1,024 B */
} PlySlab4Preamble;

typedef struct PlySlab4VdsoEntry {
    uint64_t path_hash;            /* 128-bit normalized path hash low lane */
    uint64_t path_hash_hi;         /* 128-bit normalized path hash high lane */
    uint64_t size;                 /* exact file size in bytes */
    uint64_t mtime_epoch;          /* modification time (Unix epoch seconds) */
    uint64_t cas_offset;           /* absolute file offset (4 KiB aligned == EROFS raw_blkaddr*4096) */
    uint32_t mode_flags;           /* PLYFS_SLAB4_VDSO_MODE_* bitmask */
    uint32_t slot_state;           /* 0 = EMPTY, 1 = OCCUPIED */
    uint32_t strtab_off;           /* byte offset into strtab */
    uint32_t strtab_len;           /* byte length in strtab (excluding NUL) */
    uint64_t erofs_nid;            /* EROFS inode NID for cross-channel correlation */
} PlySlab4VdsoEntry;

typedef struct PlySlab4Footer {
    uint8_t  reverse_magic[8];     /* "4BALSPLP" */
    uint32_t format_version;       /* 4 */
    uint32_t preamble_crc32c;      /* mirror of PlySlab4Preamble::header_crc32c */
    uint64_t total_file_bytes;     /* exact total .plyslab file size */
    uint8_t  root_merkle_hash[32]; /* mirror of PlySlab4Preamble::root_merkle_hash */
    uint32_t footer_crc32c;        /* CRC32C over bytes [0 .. offsetof(footer_crc32c)) */
    uint32_t _reserved;            /* 0 */
} PlySlab4Footer;

#if defined(__cplusplus)
static_assert(sizeof(PlySlab4Preamble) == 1024u, "PlySlab4Preamble must be 1024 bytes");
static_assert(sizeof(PlySlab4VdsoEntry) == 64u, "PlySlab4VdsoEntry must be 64 bytes");
static_assert(sizeof(PlySlab4Footer) == 64u, "PlySlab4Footer must be 64 bytes");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(PlySlab4Preamble) == 1024u, "PlySlab4Preamble must be 1024 bytes");
_Static_assert(sizeof(PlySlab4VdsoEntry) == 64u, "PlySlab4VdsoEntry must be 64 bytes");
_Static_assert(sizeof(PlySlab4Footer) == 64u, "PlySlab4Footer must be 64 bytes");
#endif

/* ------------------------------------------------------------------ */
/*  Runtime Handle, Zero-Copy View & Packer Options                   */
/* ------------------------------------------------------------------ */

typedef struct plyfs_slab4 plyfs_slab4_t;

typedef struct plyfs_slab4_view_t {
    uint32_t struct_size;
    uint32_t format_version;
    const uint8_t *base_ptr;            /* read-only mmap base of entire .plyslab file */
    uint64_t file_size;
    uint64_t erofs_total_bytes;
    uint64_t data_offset;
    uint64_t data_len;
    const PlySlab4VdsoEntry *vdso_table;
    uint64_t vdso_slot_count;
    const char *strtab;
    uint64_t strtab_len;
    const uint8_t *merkle_base;
    uint64_t merkle_len;
    uint32_t merkle_chunk_bytes;
    uint32_t merkle_levels;
    uint8_t  root_merkle_hash[32];
    int32_t  backing_fd;                /* POSIX read-only fd (>= 0), or -1 on Windows */
    uint32_t flags;
} plyfs_slab4_view_t;

typedef struct plyfs_slab4_pack_opts_t {
    uint32_t struct_size;
    uint32_t version;
    uint32_t merkle_chunk_bytes;        /* 0 -> default 4096; must be multiple of 4096 */
    uint32_t hash_algo;                 /* 0 -> default PLYFS_SLAB4_HASH_SHA256 (2) */
    uint64_t build_time_epoch;          /* 0 -> deterministic 0 or current epoch */
    uint32_t reserved;
} plyfs_slab4_pack_opts_t;

static inline void plyfs_slab4_pack_opts_init(plyfs_slab4_pack_opts_t *opts) {
    if (!opts) return;
    opts->struct_size = (uint32_t)sizeof(*opts);
    opts->version = PLYFS_SLAB4_FORMAT_VERSION;
    opts->merkle_chunk_bytes = PLYFS_SLAB4_PAGE_SIZE;
    opts->hash_algo = PLYFS_SLAB4_HASH_SHA256;
    opts->build_time_epoch = 0u;
    opts->reserved = 0u;
}

/* ------------------------------------------------------------------ */
/*  Exported Pure-MIT C11 API                                         */
/* ------------------------------------------------------------------ */

/**
 * Open and read-only mmap a PLYSLAB4-EROFS image, validating preamble CRC32C,
 * EROFS v1 superblock magic, section bounds, PLMK1 header, and footer mirrors.
 *
 * @return 0 on success, negative errno-like code on failure (-EINVAL, -ENOENT, -EBADMSG, -EIO).
 */
PLYFS_API int plyfs_slab4_open(const char *path, plyfs_slab4_t **out);

/**
 * Retrieve zero-copy read-only pointers and layout metadata for an open slab4 image.
 *
 * @return 0 on success, negative errno-like code on failure.
 */
PLYFS_API int plyfs_slab4_view(const plyfs_slab4_t *h, plyfs_slab4_view_t *out);

/**
 * O(1) open-addressing lookup of a normalized path in the embedded VDSO hash table.
 * Leading "/" and "./" are normalized transparently.
 *
 * @return 0 on hit, -2 (-ENOENT) on miss, negative errno on invalid arguments.
 */
PLYFS_API int plyfs_slab4_lookup(const plyfs_slab4_t *h,
                                 const char *norm_path,
                                 PlySlab4VdsoEntry *out);

/**
 * Lazy O(k log N) PLMK1 Merkle verification for byte range [abs_offset, abs_offset + len)
 * inside the protected region [0x0400 .. erofs_total_bytes).
 *
 * @return 0 if every overlapping chunk authenticates to root_merkle_hash,
 *         -74 (-EBADMSG) on corruption/tampering, -22 (-EINVAL) on out-of-range args.
 */
PLYFS_API int plyfs_slab4_verify_range(const plyfs_slab4_t *h,
                                       uint64_t abs_offset,
                                       uint32_t len);

/**
 * Unmap and release an open slab4 handle. Safe to call with NULL.
 */
PLYFS_API void plyfs_slab4_close(plyfs_slab4_t *h);

/**
 * Pack a host directory tree into a single unified PLYSLAB4-EROFS (.plyslab) file.
 * Emits standard 4 KiB-aligned EROFS v1 (FLAT_PLAIN, no inline tail packing),
 * embedded 64 B VDSO open-addressing table, UTF-8 strtab, PLMK1 lazy Merkle tree,
 * and 64 B footer.
 *
 * @return 0 on success, negative errno-like code on failure.
 */
PLYFS_API int plyfs_slab4_pack_dir(const char *src_dir,
                                   const char *out_path,
                                   const plyfs_slab4_pack_opts_t *opts);

/**
 * Compute the canonical 128-bit VDSO path hash (lo, hi) matching plyfs_vdso.rs.
 *
 * @return 0 on success, -22 (-EINVAL) on NULL arguments.
 */
PLYFS_API int plyfs_slab4_hash_path(const char *path,
                                    uint64_t *out_lo,
                                    uint64_t *out_hi);

#ifdef __cplusplus
}
#endif

#endif /* PLYFS_SLAB4_C_H */
