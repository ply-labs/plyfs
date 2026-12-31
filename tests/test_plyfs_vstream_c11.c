#include "plyfs/plyfs_vstream_c.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <direct.h>
#define MKDIR_ONE(p) _mkdir(p)
#else
#include <sys/stat.h>
#define MKDIR_ONE(p) mkdir((p), 0755)
#endif

static void check(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "[FAIL] %s\n", msg);
        exit(1);
    }
}

static void put_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void put_u64_le(uint8_t *p, uint64_t v) {
    put_u32_le(p, (uint32_t)(v & 0xFFFFFFFFu));
    put_u32_le(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFu));
}

typedef struct mock_blob_ctx {
    const uint8_t *data;
    size_t len;
} mock_blob_ctx_t;

static int mock_blob_reader(void *user_ctx,
                            uint64_t blob_id,
                            void *buf,
                            size_t size,
                            uint64_t offset,
                            size_t *out_bytes_read) {
    const mock_blob_ctx_t *ctx = (const mock_blob_ctx_t *)user_ctx;
    if (!ctx || blob_id != 1u || !out_bytes_read) {
        return -ENOENT;
    }
    if (offset >= (uint64_t)ctx->len) {
        *out_bytes_read = 0;
        return 0;
    }
    size_t avail = ctx->len - (size_t)offset;
    size_t to_copy = size < avail ? size : avail;
    if (to_copy > 0) {
        memcpy(buf, ctx->data + (size_t)offset, to_copy);
    }
    *out_bytes_read = to_copy;
    return 0;
}

int main(void) {
    /* 1. ADR-005 Fail-Closed ABI layout self-check */
    plyfs_vstream_abi_layout_t layout;
    memset(&layout, 0, sizeof(layout));
    check(plyfs_vstream_query_abi_layout(&layout) == 0, "query_abi_layout ok");
    check(layout.abi_version == PLYFS_VSTREAM_C_ABI_VERSION, "abi_version == 1");
    check(layout.struct_size == (uint32_t)sizeof(plyfs_vstream_abi_layout_t), "layout size");
    check(layout.recipe_info_size == (uint32_t)sizeof(plyfs_vstream_recipe_info_t), "recipe_info size");
    check(layout.stat_size == (uint32_t)sizeof(plyfs_vstream_stat_t), "stat size");
    check(layout.pack_opts_size == (uint32_t)sizeof(plyfs_vstream_pack_opts_t), "pack_opts size");
    check(layout.pack_stats_size == (uint32_t)sizeof(plyfs_vstream_pack_stats_t), "pack_stats size");
    check(layout.stat_size_offset == (uint32_t)offsetof(plyfs_vstream_stat_t, size), "stat.size offset");
    check(layout.recipe_vsize_offset == (uint32_t)offsetof(plyfs_vstream_recipe_info_t, virtual_size),
          "recipe_info.virtual_size offset");
    check(plyfs_vstream_query_abi_layout(NULL) == -EINVAL, "null layout rejected");

    /* 2. PLYVSTR1 probe + callback-backed VirtualStreamView (InlineSkeleton + RawBlob) */
    const char *skel_str = "HEADER:";
    const char *blob_str = "PAYLOAD-FROM-CALLBACK";
    const size_t skel_len = strlen(skel_str);
    const size_t blob_len = strlen(blob_str);
    const size_t seg_count = 2u;
    const size_t wire_len = PLYFS_VSTREAM_RECIPE_HEADER_BYTES + skel_len + seg_count * 52u;

    uint8_t *wire = (uint8_t *)calloc(1u, wire_len);
    check(wire != NULL, "alloc wire");
    memcpy(wire, "PLYVSTR1", 8);
    put_u16_le(wire + 8, 1u);
    put_u16_le(wire + 10, PLYFS_VSTREAM_FLAG_STORE_VIEW);
    put_u32_le(wire + 12, 1u);
    put_u64_le(wire + 16, (uint64_t)(skel_len + blob_len));
    put_u32_le(wire + 24, (uint32_t)skel_len);
    put_u32_le(wire + 28, 0u);
    put_u32_le(wire + 32, 0u);
    put_u32_le(wire + 36, (uint32_t)seg_count);

    memcpy(wire + 40, skel_str, skel_len);
    /* Segment 0: InlineSkeleton [0..skel_len) -> kind=0, source_offset=0 (+24) */
    uint8_t *seg0 = wire + 40 + skel_len;
    put_u64_le(seg0 + 0, 0u);
    put_u64_le(seg0 + 8, (uint64_t)skel_len);
    seg0[16] = 0u; /* InlineSkeleton */
    put_u64_le(seg0 + 24, 0u); /* source_offset */

    /* Segment 1: RawBlob [skel_len..skel_len+blob_len) -> kind=1, source_offset=0 (+24), blob_id=1 (+40) */
    uint8_t *seg1 = seg0 + 52;
    put_u64_le(seg1 + 0, (uint64_t)skel_len);
    put_u64_le(seg1 + 8, (uint64_t)blob_len);
    seg1[16] = 1u; /* RawBlob */
    put_u64_le(seg1 + 24, 0u); /* source_offset */
    put_u64_le(seg1 + 40, 1u); /* blob_id */

    plyfs_vstream_recipe_info_t info;
    check(plyfs_vstream_probe_recipe_bytes(wire, wire_len, &info) == 0, "probe valid wire");
    check(info.version == 1u, "version 1");
    check((info.flags & PLYFS_VSTREAM_FLAG_STORE_VIEW) != 0, "store view flag");
    check(info.virtual_size == (uint64_t)(skel_len + blob_len), "virtual_size exact");
    check(info.expected_wire_bytes == (uint64_t)wire_len, "wire len exact");
    check(plyfs_vstream_probe_recipe_bytes(wire, wire_len - 1u, &info) < 0, "truncated wire rejected");

    mock_blob_ctx_t bctx;
    bctx.data = (const uint8_t *)blob_str;
    bctx.len = blob_len;
    plyfs_vstream_view_t *view = NULL;
    check(plyfs_vstream_open_recipe_view(wire, wire_len, mock_blob_reader, &bctx, 0, &view) == 0,
          "open_recipe_view ok");
    uint64_t vsize = 0;
    check(plyfs_vstream_view_size(view, &vsize) == 0 && vsize == (uint64_t)(skel_len + blob_len),
          "view_size exact");

    char out_buf[64];
    memset(out_buf, 0, sizeof(out_buf));
    size_t got = 0;
    check(plyfs_vstream_view_pread(view, out_buf, sizeof(out_buf), 0, &got) == 0, "view_pread ok");
    check(got == skel_len + blob_len, "view_pread full length");
    check(strcmp(out_buf, "HEADER:PAYLOAD-FROM-CALLBACK") == 0, "view_pread bit-exact");

    /* Unaligned partial pread crossing InlineSkeleton -> RawBlob boundary */
    memset(out_buf, 0, sizeof(out_buf));
    check(plyfs_vstream_view_pread(view, out_buf, 10, 4, &got) == 0, "cross-boundary pread ok");
    check(got == 10 && memcmp(out_buf, "ER:PAYLOAD", 10) == 0, "cross-boundary bytes exact");
    plyfs_vstream_view_close(view);
    free(wire);

    /* 3. Directory pack -> mount -> stat -> pread roundtrip over pure C11 API */
    const char *src_dir = "plyfs_c11_vstream_src";
    const char *dst_dir = "plyfs_c11_vstream_dst";
    (void)MKDIR_ONE(src_dir);
    (void)MKDIR_ONE(dst_dir);

    FILE *fp = fopen("plyfs_c11_vstream_src/hello.txt", "wb");
    check(fp != NULL, "create sample input file");
    const char *sample = "pure-c11-plyfs-vstream-roundtrip-2026";
    check(fwrite(sample, 1, strlen(sample), fp) == strlen(sample), "write sample input");
    fclose(fp);

    plyfs_vstream_pack_opts_t popts;
    plyfs_vstream_pack_opts_init(&popts);
    plyfs_vstream_pack_stats_t pstats;
    memset(&pstats, 0, sizeof(pstats));
    check(plyfs_vstream_pack_dir(src_dir, dst_dir, &popts, &pstats) == 0, "pack_dir ok");
    check(pstats.files_total >= 1u, "packed at least 1 file");

    plyfs_vstream_mount_t *mount = NULL;
    check(plyfs_vstream_open_dir(dst_dir, 0, &mount) == 0, "open_dir ok");

    plyfs_vstream_stat_t st;
    check(plyfs_vstream_stat(mount, "/.plyvstr", &st) == -ENOENT, ".plyvstr hidden");
    check(plyfs_vstream_stat(mount, "/hello.txt", &st) == 0, "stat hello.txt ok");
    check(st.size == (uint64_t)strlen(sample), "stat size matches");
    check((st.flags & PLYFS_VSTREAM_STAT_IS_DIR) == 0, "hello.txt is file");

    plyfs_vstream_file_t *fh = NULL;
    check(plyfs_vstream_open_file(mount, "/hello.txt", &fh) == 0, "open_file ok");
    memset(out_buf, 0, sizeof(out_buf));
    check(plyfs_vstream_pread(mount, fh, out_buf, sizeof(out_buf), 0, &got) == 0, "pread ok");
    check(got == strlen(sample) && strcmp(out_buf, sample) == 0, "mount pread bit-exact");

    plyfs_vstream_close_file(mount, fh);
    plyfs_vstream_close_mount(mount);

    printf("ALL test_plyfs_vstream_c11 CHECKS PASSED (abi=%s v%u)\n",
           PLYFS_VSTREAM_C_ABI_NAME, (unsigned)layout.abi_version);
    return 0;
}
