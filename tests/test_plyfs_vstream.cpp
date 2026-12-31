#include "vstream/stream_scanners.h"
#include "vstream/vstream_backend.h"
#include "vstream/vstream_recipe.h"
#include "vstream/vstream_view.h"
#include "vstream/zip_scanner.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <string>
#include <vector>

#ifdef PLYFS_VSTREAM_HAS_ZLIB
#include <zlib.h>
#endif

#if !defined(_WIN32)
#include <dlfcn.h>
#endif

#define CHECK(cond)                                                                           \
    do {                                                                                      \
        if (!(cond)) {                                                                        \
            std::cerr << "CHECK FAILED at " << __FILE__ << ":" << __LINE__ << ": " #cond "\n"; \
            std::exit(1);                                                                     \
        }                                                                                     \
    } while (0)

using namespace plyfs::vstream;

namespace {

struct InMemoryBlobStore {
    std::map<std::string, uint64_t> by_content;
    std::map<uint64_t, std::vector<uint8_t>> by_id;
    uint64_t next_id = 1;

    BlobWriterFn writer() {
        return [this](const uint8_t *data, size_t len) -> uint64_t {
            std::string key(reinterpret_cast<const char *>(data), len);
            auto it = by_content.find(key);
            if (it != by_content.end()) return it->second;
            const uint64_t id = next_id++;
            by_content.emplace(std::move(key), id);
            by_id.emplace(id, std::vector<uint8_t>(data, data + len));
            return id;
        };
    }

    BlobReaderFn reader() const {
        return [this](uint64_t blob_id, void *buf, size_t size, uint64_t offset,
                      size_t *bytes_read) -> int {
            auto it = by_id.find(blob_id);
            if (it == by_id.end()) return ENOENT;
            const auto &vec = it->second;
            if (offset >= vec.size()) {
                *bytes_read = 0;
                return 0;
            }
            const size_t avail = vec.size() - static_cast<size_t>(offset);
            const size_t take = (size < avail) ? size : avail;
            std::memcpy(buf, vec.data() + static_cast<size_t>(offset), take);
            *bytes_read = take;
            return 0;
        };
    }
};

void wr16(std::vector<uint8_t> &out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
}

void wr32(std::vector<uint8_t> &out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

void wr_be32(std::vector<uint8_t> &out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
}

uint16_t rd16(const uint8_t *p) {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                                 (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t rd32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

struct SyntheticEntry {
    std::string name;
    std::vector<uint8_t> payload;
    uint16_t method = 0;
    int deflate_level = 6;
    bool encrypted = false;
};

std::vector<uint8_t> build_synthetic_zip(const std::vector<SyntheticEntry> &entries,
                                         bool with_apk_sig_block = false) {
    std::vector<uint8_t> zip;
    struct CdRec {
        std::string name;
        uint16_t method = 0;
        uint16_t flag = 0;
        uint32_t crc = 0;
        uint32_t comp_size = 0;
        uint32_t uncomp_size = 0;
        uint32_t local_off = 0;
    };
    std::vector<CdRec> cds;

    for (const auto &e : entries) {
        std::vector<uint8_t> comp = e.payload;
        uint32_t crc = 0;
#ifdef PLYFS_VSTREAM_HAS_ZLIB
        crc = static_cast<uint32_t>(
            ::crc32(0L, e.payload.data(), static_cast<uInt>(e.payload.size())));
        if (e.method == 8 && !e.encrypted) {
            z_stream zs{};
            CHECK(deflateInit2(&zs, e.deflate_level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) ==
                  Z_OK);
            comp.resize(deflateBound(&zs, static_cast<uLong>(e.payload.size())) + 64);
            zs.next_in = const_cast<Bytef *>(e.payload.data());
            zs.avail_in = static_cast<uInt>(e.payload.size());
            zs.next_out = comp.data();
            zs.avail_out = static_cast<uInt>(comp.size());
            CHECK(deflate(&zs, Z_FINISH) == Z_STREAM_END);
            comp.resize(static_cast<size_t>(zs.total_out));
            deflateEnd(&zs);
        }
#endif
        CdRec cd;
        cd.name = e.name;
        cd.method = e.method;
        cd.flag = e.encrypted ? 0x0001u : 0u;
        cd.crc = crc;
        cd.comp_size = static_cast<uint32_t>(comp.size());
        cd.uncomp_size = static_cast<uint32_t>(e.payload.size());
        cd.local_off = static_cast<uint32_t>(zip.size());
        cds.push_back(cd);

        wr32(zip, 0x04034b50u);
        wr16(zip, 20u);
        wr16(zip, cd.flag);
        wr16(zip, cd.method);
        wr16(zip, 0u);
        wr16(zip, 0u);
        wr32(zip, cd.crc);
        wr32(zip, cd.comp_size);
        wr32(zip, cd.uncomp_size);
        wr16(zip, static_cast<uint16_t>(e.name.size()));
        wr16(zip, 0u);
        zip.insert(zip.end(), e.name.begin(), e.name.end());
        zip.insert(zip.end(), comp.begin(), comp.end());
    }

    if (with_apk_sig_block) {
        const char kMagic[16] = {'A', 'P', 'K', ' ', 'S', 'i', 'g', ' ',
                                 'B', 'l', 'o', 'c', 'k', ' ', '4', '2'};
        const std::vector<uint8_t> pad(16, 0xAAu);
        zip.insert(zip.end(), pad.begin(), pad.end());
        zip.insert(zip.end(), kMagic, kMagic + 16);
    }

    const uint32_t cd_off = static_cast<uint32_t>(zip.size());
    for (const auto &cd : cds) {
        wr32(zip, 0x02014b50u);
        wr16(zip, 20u);
        wr16(zip, 20u);
        wr16(zip, cd.flag);
        wr16(zip, cd.method);
        wr16(zip, 0u);
        wr16(zip, 0u);
        wr32(zip, cd.crc);
        wr32(zip, cd.comp_size);
        wr32(zip, cd.uncomp_size);
        wr16(zip, static_cast<uint16_t>(cd.name.size()));
        wr16(zip, 0u);
        wr16(zip, 0u);
        wr16(zip, 0u);
        wr16(zip, 0u);
        wr32(zip, 0u);
        wr32(zip, cd.local_off);
        zip.insert(zip.end(), cd.name.begin(), cd.name.end());
    }
    const uint32_t cd_size = static_cast<uint32_t>(zip.size()) - cd_off;
    wr32(zip, 0x06054b50u);
    wr16(zip, 0u);
    wr16(zip, 0u);
    wr16(zip, static_cast<uint16_t>(cds.size()));
    wr16(zip, static_cast<uint16_t>(cds.size()));
    wr32(zip, cd_size);
    wr32(zip, cd_off);
    wr16(zip, 0u);
    return zip;
}

std::vector<uint8_t> read_all_view(VirtualStreamView &view, size_t step = 137) {
    std::vector<uint8_t> out;
    std::vector<uint8_t> chunk(step);
    uint64_t off = 0;
    while (true) {
        size_t n = 0;
        CHECK(view.pread(chunk.data(), chunk.size(), off, &n) == 0);
        if (n == 0) break;
        out.insert(out.end(), chunk.begin(), chunk.begin() + static_cast<ptrdiff_t>(n));
        off += n;
    }
    return out;
}

void test_recipe_roundtrip_and_fuzz_reject() {
    VirtualStreamRecipe r;
    r.skeleton = {'H', 'E', 'A', 'D', 'T', 'A', 'I', 'L'};
    r.patch_pool = {1, 2, 3};
    StreamDescriptor st;
    st.blob_id = 42;
    st.uncompressed_size = 100;
    st.compressed_size = 20;
    st.codec_kind = CodecKind::PreflateRawL2;
    st.patch_offset = 0;
    st.patch_length = 3;
    r.streams.push_back(st);

    SegmentDescriptor s0{0, 4, SegKind::InlineSkeleton, CodecKind::None, 0, 0, 0, 0, 0};
    SegmentDescriptor s1{4, 10, SegKind::CodecReencode, CodecKind::PreflateRawL2, 0, 0, 0, 0, 0};
    SegmentDescriptor s2{14, 10, SegKind::CodecReencode, CodecKind::PreflateRawL2, 0, 0, 10, 0, 0};
    SegmentDescriptor s3{24, 4, SegKind::InlineSkeleton, CodecKind::None, 0, 4, 0, 0, 0};
    r.segments = {s0, s1, s2, s3};
    r.header.virtual_size = 28;
    r.header.codec_abi_ver = kCodecAbiPreflateRs08;

    std::vector<uint8_t> wire;
    std::string err;
    CHECK(serialize_recipe(r, wire, &err));

    VirtualStreamRecipe decoded;
    CHECK(deserialize_recipe(wire.data(), wire.size(), decoded, &err));
    CHECK(decoded.header.virtual_size == 28);
    CHECK(decoded.header.codec_abi_ver == kCodecAbiPreflateRs08);
    CHECK(decoded.segments.size() == 4);
    CHECK(decoded.segments[2].stream_slice_offset == 10);

    std::vector<uint8_t> bad = wire;
    bad[0] = 'X';
    CHECK(!deserialize_recipe(bad.data(), bad.size(), decoded, &err));
    CHECK(!deserialize_recipe(wire.data(), wire.size() - 1, decoded, &err));

    r.segments[1].virtual_offset = 5;
    CHECK(!validate_recipe(r, &err));
    std::cout << "[PASS] test_recipe_roundtrip_and_fuzz_reject\n";
}

void test_view_pread_and_shared_slice_cache() {
    InMemoryBlobStore store;
    const std::string plain_str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const uint64_t bid = store.writer()(
        reinterpret_cast<const uint8_t *>(plain_str.data()), plain_str.size());

    int codec_calls = 0;
    ExternalCodecFn rev_codec = [&](const StreamDescriptor &, const uint8_t *p, size_t n,
                                    const uint8_t *, size_t, std::vector<uint8_t> &out) -> int {
        ++codec_calls;
        out.assign(p, p + n);
        for (size_t i = 0; i < n / 2; ++i) std::swap(out[i], out[n - 1 - i]);
        return 0;
    };

    VirtualStreamRecipe r;
    r.skeleton = {'[', '|', ']'};
    StreamDescriptor st;
    st.blob_id = bid;
    st.uncompressed_size = plain_str.size();
    st.compressed_size = static_cast<uint32_t>(plain_str.size());
    st.codec_kind = CodecKind::Lz4L1;
    r.streams.push_back(st);

    r.segments = {
        {0, 1, SegKind::InlineSkeleton, CodecKind::None, 0, 0, 0, 0, 0},
        {1, 18, SegKind::CodecReencode, CodecKind::Lz4L1, 0, 0, 0, 0, 0},
        {19, 1, SegKind::InlineSkeleton, CodecKind::None, 0, 1, 0, 0, 0},
        {20, 18, SegKind::CodecReencode, CodecKind::Lz4L1, 0, 0, 18, 0, 0},
        {38, 1, SegKind::InlineSkeleton, CodecKind::None, 0, 2, 0, 0, 0},
    };
    r.header.virtual_size = 39;

    VirtualStreamView view(r, store.reader(), 4096, rev_codec);
    std::string rev(plain_str.rbegin(), plain_str.rend());
    const std::string expected = "[" + rev.substr(0, 18) + "|" + rev.substr(18, 18) + "]";

    std::string got(39, '\0');
    size_t nread = 0;
    CHECK(view.pread(got.data(), 100, 0, &nread) == 0);
    CHECK(nread == 39);
    CHECK(got == expected);
    CHECK(codec_calls == 1);

    for (size_t off = 0; off < expected.size(); ++off) {
        char ch = 0;
        CHECK(view.pread(&ch, 1, off, &nread) == 0);
        CHECK(nread == 1 && ch == expected[off]);
    }
    CHECK(codec_calls == 1);
    const auto stats = view.cache_stats();
    CHECK(stats.misses == 1 && stats.hits >= 36);

    char dummy = 0;
    CHECK(view.pread(&dummy, 10, 39, &nread) == 0 && nread == 0);
    view.clear_cache();
    CHECK(view.cache_stats().cached_streams == 0);
    std::cout << "[PASS] test_view_pread_and_shared_slice_cache\n";
}

void test_zip_scanner_and_backend_e2e() {
    std::vector<uint8_t> repeated(4096);
    for (size_t i = 0; i < repeated.size(); ++i) {
        repeated[i] = static_cast<uint8_t>('A' + (i % 26));
    }
    std::vector<uint8_t> raw_bin(1024, 0x5Au);
    std::vector<uint8_t> enc_bytes = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};

    const std::vector<SyntheticEntry> entries = {
        {"classes/Main.class", repeated, 8, 6, false},
        {"classes/Dup.class", repeated, 8, 9, false},
        {"assets/raw.bin", raw_bin, 0, 0, false},
        {"secret.bin", enc_bytes, 8, 6, true},
    };

    const auto plain_zip = build_synthetic_zip(entries, false);
    const auto signed_apk = build_synthetic_zip(entries, true);

    ZipRoutingContext ctx;
    ctx.filename = "app.apk";
    ctx.android_api = 34;
    CHECK(route_zip_policy(signed_apk.data(), signed_apk.size(), ctx) == RoutingMode::Exact);

    ctx.android_api = 23;
    CHECK(route_zip_policy(plain_zip.data(), plain_zip.size(), ctx) == RoutingMode::Store);

    ctx.filename = "artifact.jar";
    ctx.android_api = 0;
    ctx.has_sidecar_hash = true;
    CHECK(route_zip_policy(plain_zip.data(), plain_zip.size(), ctx) == RoutingMode::Exact);

    ctx.has_sidecar_hash = false;
    ctx.filename = "game.pak";
    CHECK(route_zip_policy(plain_zip.data(), plain_zip.size(), ctx) == RoutingMode::Store);

    ctx.filename = "backup.zip";
    ctx.profile = PackProfile::ArchiveMax;
    CHECK(route_zip_policy(plain_zip.data(), plain_zip.size(), ctx) == RoutingMode::Exact);

    InMemoryBlobStore store;
    VirtualStreamRecipe exact_recipe;
    ZipScanStats exact_stats;
    ZipRoutingContext exact_ctx;
    exact_ctx.filename = "signed.apk";
    exact_ctx.android_api = 34;
    CHECK(scan_zip_to_recipe(signed_apk.data(), signed_apk.size(), exact_ctx, store.writer(),
                             exact_recipe, &exact_stats));
    CHECK(exact_stats.chosen_mode == RoutingMode::Exact);
    CHECK(exact_stats.has_apk_sig_block);
    CHECK(exact_stats.encrypted_entries == 1);
#ifdef PLYFS_VSTREAM_HAS_ZLIB
    CHECK(exact_stats.l1_zlib_hits == 2);
    CHECK(store.by_id.size() == 3);
#endif

    VirtualStreamRecipe store_recipe;
    ZipScanStats store_stats;
    ZipRoutingContext store_ctx;
    store_ctx.filename = "assets.pak";
    store_ctx.requested_mode = RoutingMode::Store;
    store_ctx.enable_zipalign_store = true;
    CHECK(scan_zip_to_recipe(plain_zip.data(), plain_zip.size(), store_ctx, store.writer(),
                             store_recipe, &store_stats));
    CHECK(store_stats.chosen_mode == RoutingMode::Store);
    CHECK((store_recipe.header.flags & kRecipeFlagStoreView) != 0);

    VirtualStreamBackend backend(L"vstream://test", store.reader());
    CHECK(backend.register_virtual_file(L"apks\\signed.apk", exact_recipe));
    CHECK(backend.register_virtual_file(L"games\\assets.pak", store_recipe));

    FileStat st{};
    CHECK(backend.stat(L"apks\\signed.apk", &st) == 0);
    CHECK(!st.is_directory && st.file_size == signed_apk.size());

    FileHandle fh = nullptr;
    CHECK(backend.open(L"apks\\signed.apk", &fh, true) == EROFS);
    CHECK(backend.open(L"apks\\signed.apk", &fh, false) == 0);

    std::vector<uint8_t> rebuilt;
    uint64_t off = 0;
    uint8_t buf[137];
    while (true) {
        size_t nread = 0;
        CHECK(backend.read(fh, buf, sizeof(buf), off, &nread) == 0);
        if (nread == 0) break;
        rebuilt.insert(rebuilt.end(), buf, buf + nread);
        off += nread;
    }
    CHECK(backend.close(fh) == 0);
    CHECK(rebuilt == signed_apk);

    CHECK(backend.stat(L"games\\assets.pak", &st) == 0);
    CHECK(backend.open(L"games\\assets.pak", &fh, false) == 0);
    std::vector<uint8_t> store_zip(static_cast<size_t>(st.file_size));
    size_t nread = 0;
    CHECK(backend.read(fh, store_zip.data(), store_zip.size(), 0, &nread) == 0);
    CHECK(nread == store_zip.size());
    CHECK(backend.close(fh) == 0);

    size_t pos = 0;
    int aligned_checked = 0;
    while (pos + 30 <= store_zip.size() && rd32(store_zip.data() + pos) == 0x04034b50u) {
        const uint16_t method = rd16(store_zip.data() + pos + 8);
        const uint32_t csz = rd32(store_zip.data() + pos + 18);
        const uint16_t nlen = rd16(store_zip.data() + pos + 26);
        const uint16_t elen = rd16(store_zip.data() + pos + 28);
        const size_t data_off = pos + 30 + nlen + elen;
        if (method == 0 && csz > 0) {
            CHECK((data_off % 4096u) == 0);
            ++aligned_checked;
        }
        pos = data_off + csz;
    }
#ifdef PLYFS_VSTREAM_HAS_ZLIB
    CHECK(aligned_checked == 3);
#else
    CHECK(aligned_checked == 1);
#endif

    std::vector<DirEntry> entries_root;
    CHECK(backend.readdir(L"", &entries_root) == 0);
    CHECK(entries_root.size() == 2);
    CHECK(!backend.format_cache_stats().empty());
    backend.trim_idle_caches(0);

    std::cout << "[PASS] test_zip_scanner_and_backend_e2e (aligned_entries=" << aligned_checked
              << ")\n";
}

void test_png_multi_idat_and_zlib_gzip_scanners() {
#ifdef PLYFS_VSTREAM_HAS_ZLIB
    // 1) Synthetic Multi-IDAT PNG (3 IDAT chunks sharing 1 zlib stream)
    std::vector<uint8_t> scanlines(8192);
    for (size_t i = 0; i < scanlines.size(); ++i) {
        scanlines[i] = static_cast<uint8_t>((i * 7u + (i / 64u)) & 0xFFu);
    }

    z_stream zs{};
    CHECK(deflateInit2(&zs, 6, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY) == Z_OK);
    std::vector<uint8_t> zcomp(deflateBound(&zs, static_cast<uLong>(scanlines.size())) + 64);
    zs.next_in = scanlines.data();
    zs.avail_in = static_cast<uInt>(scanlines.size());
    zs.next_out = zcomp.data();
    zs.avail_out = static_cast<uInt>(zcomp.size());
    CHECK(deflate(&zs, Z_FINISH) == Z_STREAM_END);
    zcomp.resize(static_cast<size_t>(zs.total_out));
    deflateEnd(&zs);

    auto append_png_chunk = [](std::vector<uint8_t> &png, const char type[4],
                               const uint8_t *payload, size_t len) {
        wr_be32(png, static_cast<uint32_t>(len));
        const size_t t_off = png.size();
        png.insert(png.end(), type, type + 4);
        if (len > 0) png.insert(png.end(), payload, payload + len);
        const uint32_t crc = static_cast<uint32_t>(
            ::crc32(0L, png.data() + t_off, static_cast<uInt>(4 + len)));
        wr_be32(png, crc);
    };

    std::vector<uint8_t> png = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    std::vector<uint8_t> ihdr(13, 0);
    append_png_chunk(png, "IHDR", ihdr.data(), ihdr.size());
    const size_t s1 = zcomp.size() / 3;
    const size_t s2 = zcomp.size() / 3;
    const size_t s3 = zcomp.size() - s1 - s2;
    append_png_chunk(png, "IDAT", zcomp.data(), s1);
    append_png_chunk(png, "IDAT", zcomp.data() + s1, s2);
    append_png_chunk(png, "IDAT", zcomp.data() + s1 + s2, s3);
    append_png_chunk(png, "IEND", nullptr, 0);

    InMemoryBlobStore store;
    VirtualStreamRecipe png_recipe;
    StreamScanStats png_stats;
    CHECK(scan_png_idat_to_recipe(png.data(), png.size(), store.writer(), png_recipe, &png_stats));
    CHECK(png_stats.format == DetectedFormat::Png);
    CHECK(png_stats.idat_chunks == 3);
    CHECK(png_stats.l1_hits == 1);
    CHECK(png_recipe.streams.size() == 1);

    VirtualStreamView png_view(png_recipe, store.reader());
    CHECK(read_all_view(png_view, 97) == png);
    CHECK(png_view.cache_stats().misses == 1);

    // 2) RFC 1952 GZIP with FNAME
    std::vector<uint8_t> gz_plain(4096);
    for (size_t i = 0; i < gz_plain.size(); ++i) {
        gz_plain[i] = static_cast<uint8_t>('a' + (i % 13));
    }
    z_stream gzs{};
    CHECK(deflateInit2(&gzs, 9, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) == Z_OK);
    std::vector<uint8_t> gz_raw(deflateBound(&gzs, static_cast<uLong>(gz_plain.size())) + 64);
    gzs.next_in = gz_plain.data();
    gzs.avail_in = static_cast<uInt>(gz_plain.size());
    gzs.next_out = gz_raw.data();
    gzs.avail_out = static_cast<uInt>(gz_raw.size());
    CHECK(deflate(&gzs, Z_FINISH) == Z_STREAM_END);
    gz_raw.resize(static_cast<size_t>(gzs.total_out));
    deflateEnd(&gzs);

    std::vector<uint8_t> gz = {0x1F, 0x8B, 0x08, 0x08, 0, 0, 0, 0, 0, 3};
    const std::string fname = "sample.txt";
    gz.insert(gz.end(), fname.begin(), fname.end());
    gz.push_back(0);
    gz.insert(gz.end(), gz_raw.begin(), gz_raw.end());
    wr32(gz, static_cast<uint32_t>(
                 ::crc32(0L, gz_plain.data(), static_cast<uInt>(gz_plain.size()))));
    wr32(gz, static_cast<uint32_t>(gz_plain.size()));

    VirtualStreamRecipe gz_recipe;
    StreamScanStats gz_stats;
    CHECK(scan_zlib_gzip_to_recipe(gz.data(), gz.size(), store.writer(), gz_recipe, &gz_stats));
    CHECK(gz_stats.format == DetectedFormat::Gzip);
    CHECK(gz_stats.l1_hits == 1);
    VirtualStreamView gz_view(gz_recipe, store.reader());
    CHECK(read_all_view(gz_view, 53) == gz);

    // 3) Synthetic PDF-like container with 2 embedded zlib streams
    std::vector<uint8_t> pdf;
    const std::string p_hdr = "%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n";
    const std::string p_mid = "\nendstream\nendobj\n2 0 obj\nstream\n";
    const std::string p_end = "\nendstream\nendobj\n%%EOF\n";
    pdf.insert(pdf.end(), p_hdr.begin(), p_hdr.end());
    pdf.insert(pdf.end(), zcomp.begin(), zcomp.end());
    pdf.insert(pdf.end(), p_mid.begin(), p_mid.end());
    pdf.insert(pdf.end(), zcomp.begin(), zcomp.end());
    pdf.insert(pdf.end(), p_end.begin(), p_end.end());

    VirtualStreamRecipe pdf_recipe;
    StreamScanStats pdf_stats;
    ZipRoutingContext auto_ctx;
    auto_ctx.filename = "doc.pdf";
    CHECK(scan_file_auto_to_recipe(pdf.data(), pdf.size(), auto_ctx, store.writer(),
                                   pdf_recipe, &pdf_stats));
    CHECK(pdf_stats.format == DetectedFormat::EmbeddedZlib);
    CHECK(pdf_stats.l1_hits == 2);
    VirtualStreamView pdf_view(pdf_recipe, store.reader());
    CHECK(read_all_view(pdf_view, 113) == pdf);
    std::cout << "[PASS] test_png_multi_idat_and_zlib_gzip_scanners\n";
#else
    std::cout << "[SKIP] test_png_multi_idat_and_zlib_gzip_scanners (no zlib)\n";
#endif
}

void test_bzip2_scanner_and_l2_preflate_hook() {
    InMemoryBlobStore store;

    // 1) BZip2 L1 roundtrip if libbz2 is available at compile-time or runtime
    if (VirtualStreamView::is_bzip2_runtime_available()) {
#if !defined(_WIN32)
        using BzCompFn = int (*)(char *, unsigned int *, char *, unsigned int, int, int, int);
        void *h = ::dlopen("libbz2.so.1.0", RTLD_LAZY | RTLD_LOCAL);
        if (!h) h = ::dlopen("libbz2.so.1", RTLD_LAZY | RTLD_LOCAL);
        if (h) {
            void *sym = ::dlsym(h, "BZ2_bzBuffToBuffCompress");
            if (sym) {
                BzCompFn comp = nullptr;
                std::memcpy(&comp, &sym, sizeof(comp));
                std::string text;
                for (int i = 0; i < 200; ++i) text += "plyfs-vstream-bzip2-determinism-check-";
                std::vector<uint8_t> bz(text.size() + 4096);
                unsigned int blen = static_cast<unsigned int>(bz.size());
                CHECK(comp(reinterpret_cast<char *>(bz.data()), &blen,
                           const_cast<char *>(text.data()),
                           static_cast<unsigned int>(text.size()), 9, 0, 30) == 0);
                bz.resize(blen);

                VirtualStreamRecipe bz_recipe;
                StreamScanStats bz_stats;
                ZipRoutingContext ctx;
                ctx.filename = "data.bz2";
                CHECK(scan_file_auto_to_recipe(bz.data(), bz.size(), ctx, store.writer(),
                                               bz_recipe, &bz_stats));
                CHECK(bz_stats.format == DetectedFormat::Bzip2);
                CHECK(bz_stats.l1_hits == 1);
                CHECK(bz_recipe.patch_pool.empty());

                VirtualStreamView bz_view(bz_recipe, store.reader());
                CHECK(read_all_view(bz_view, 89) == bz);
                std::cout << "[PASS] test_bzip2_scanner (0-byte patch L1)\n";
            }
        }
#endif
    }

    // 2) Simulated L2 Preflate decode + reencode hook on non-zlib stream
    std::vector<uint8_t> fake_comp = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22};
    std::vector<uint8_t> gz_l2 = {0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 3};
    gz_l2.insert(gz_l2.end(), fake_comp.begin(), fake_comp.end());
    for (int i = 0; i < 8; ++i) gz_l2.push_back(0x11);

    PreflateDecodeFn mock_decode = [](const uint8_t *c, size_t n,
                                      std::vector<uint8_t> &plain,
                                      std::vector<uint8_t> &patch) -> int {
        plain.resize(n);
        for (size_t i = 0; i < n; ++i) plain[i] = static_cast<uint8_t>(c[i] ^ 0x5Au);
        patch = {0x5Au};
        return 0;
    };
    ExternalCodecFn mock_reencode = [](const StreamDescriptor &,
                                       const uint8_t *plain, size_t n,
                                       const uint8_t *patch, size_t pn,
                                       std::vector<uint8_t> &out) -> int {
        if (pn != 1) return EINVAL;
        out.resize(n);
        for (size_t i = 0; i < n; ++i) out[i] = static_cast<uint8_t>(plain[i] ^ patch[0]);
        return 0;
    };

    VirtualStreamRecipe l2_recipe;
    StreamScanStats l2_stats;
    CHECK(scan_zlib_gzip_to_recipe(gz_l2.data(), gz_l2.size(), store.writer(),
                                   l2_recipe, &l2_stats, nullptr, mock_decode));
    CHECK(l2_stats.l2_preflate_hits == 1);
    CHECK(l2_recipe.header.codec_abi_ver == kCodecAbiPreflateRs08);
    VirtualStreamView l2_view(l2_recipe, store.reader(), 4096, mock_reencode);
    CHECK(read_all_view(l2_view, 7) == gz_l2);
    std::cout << "[PASS] test_l2_preflate_hook_roundtrip\n";
}


void test_lz4_frame_scanner() {
    InMemoryBlobStore store;

    // 1) Fail-closed passthrough on truncated/malformed LZ4 magic header
    {
        std::vector<uint8_t> bad_lz4 = {0x04, 0x22, 0x4D, 0x18, 0x64, 0x40, 0xA7, 0xFF, 0xEE, 0xDD, 0xCC, 0xBB};
        VirtualStreamRecipe r;
        StreamScanStats st;
        ZipRoutingContext ctx;
        ctx.filename = "corrupt.lz4";
        CHECK(scan_file_auto_to_recipe(bad_lz4.data(), bad_lz4.size(), ctx, store.writer(), r, &st));
        CHECK(st.format == DetectedFormat::Lz4);
        CHECK(st.l1_hits == 0);
        VirtualStreamView view(r, store.reader());
        CHECK(read_all_view(view, 5) == bad_lz4);
    }

    // 2) Live LZ4 Frame L1 bit-exact roundtrip across fast (level=0) & HC (level=9) when liblz4 is present
    if (VirtualStreamView::is_lz4_runtime_available()) {
#if !defined(_WIN32)
        struct TestLz4FrameInfo {
            unsigned int blockSizeID;
            unsigned int blockMode;
            unsigned int contentChecksumFlag;
            unsigned int frameType;
            unsigned long long contentSize;
            unsigned int dictID;
            unsigned int blockChecksumFlag;
        };
        struct TestLz4Prefs {
            TestLz4FrameInfo frameInfo;
            int compressionLevel;
            unsigned int autoFlush;
            unsigned int favorDecSpeed;
            unsigned int reserved[3];
        };
        using BoundFn = size_t (*)(size_t, const TestLz4Prefs *);
        using CompFn = size_t (*)(void *, size_t, const void *, size_t, const TestLz4Prefs *);
        using IsErrFn = unsigned (*)(size_t);

        void *h = ::dlopen("liblz4.so.1", RTLD_LAZY | RTLD_LOCAL);
        if (!h) h = ::dlopen("liblz4.so", RTLD_LAZY | RTLD_LOCAL);
        if (!h) h = ::dlopen("liblz4.1.dylib", RTLD_LAZY | RTLD_LOCAL);
        if (!h) h = ::dlopen("liblz4.dylib", RTLD_LAZY | RTLD_LOCAL);
        if (h) {
            BoundFn bound_fn = nullptr;
            CompFn comp_fn = nullptr;
            IsErrFn is_err_fn = nullptr;
            void *s1 = ::dlsym(h, "LZ4F_compressFrameBound");
            void *s2 = ::dlsym(h, "LZ4F_compressFrame");
            void *s3 = ::dlsym(h, "LZ4F_isError");
            if (s1 && s2 && s3) {
                std::memcpy(&bound_fn, &s1, sizeof(bound_fn));
                std::memcpy(&comp_fn, &s2, sizeof(comp_fn));
                std::memcpy(&is_err_fn, &s3, sizeof(is_err_fn));

                std::string payload;
                for (int i = 0; i < 400; ++i) {
                    payload += "plyfs-vstream-lz4-frame-determinism-line-" + std::to_string(i) + "\n";
                }

                // Case A: default fast (level=0, 64KB independent, contentChecksum=1, contentSize=len)
                // Case B: HC (level=9, 256KB linked, contentChecksum=0, blockChecksum=1, contentSize=0)
                TestLz4Prefs cases[2]{};
                cases[0].frameInfo.blockSizeID = 4;
                cases[0].frameInfo.blockMode = 1;
                cases[0].frameInfo.contentChecksumFlag = 1;
                cases[0].frameInfo.contentSize = payload.size();
                cases[0].compressionLevel = 0;

                cases[1].frameInfo.blockSizeID = 5;
                cases[1].frameInfo.blockMode = 0;
                cases[1].frameInfo.contentChecksumFlag = 0;
                cases[1].frameInfo.blockChecksumFlag = 1;
                cases[1].frameInfo.contentSize = 0;
                cases[1].compressionLevel = 9;

                for (int ci = 0; ci < 2; ++ci) {
                    const size_t cap = bound_fn(payload.size(), &cases[ci]);
                    std::vector<uint8_t> lz4_bytes(cap);
                    const size_t n = comp_fn(lz4_bytes.data(), lz4_bytes.size(),
                                             payload.data(), payload.size(), &cases[ci]);
                    CHECK(!is_err_fn(n) && n >= 11);
                    lz4_bytes.resize(n);

                    VirtualStreamRecipe recipe;
                    StreamScanStats stats;
                    ZipRoutingContext ctx;
                    ctx.filename = (ci == 0) ? "fast.lz4" : "hc9.lz4";
                    CHECK(scan_file_auto_to_recipe(lz4_bytes.data(), lz4_bytes.size(), ctx,
                                                   store.writer(), recipe, &stats));
                    CHECK(stats.format == DetectedFormat::Lz4);
                    CHECK(stats.l1_hits == 1);
                    CHECK(recipe.patch_pool.empty());
                    CHECK(recipe.streams.size() == 1 && recipe.streams[0].codec_kind == CodecKind::Lz4L1);

                    // Serialize / deserialize PLYVSTR1 roundtrip
                    std::vector<uint8_t> wire;
                    CHECK(serialize_recipe(recipe, wire));
                    VirtualStreamRecipe decoded;
                    CHECK(deserialize_recipe(wire.data(), wire.size(), decoded));

                    VirtualStreamView view(decoded, store.reader());
                    CHECK(read_all_view(view, 73) == lz4_bytes);
                }
                std::cout << "[PASS] test_lz4_frame_scanner (0-byte patch L1 fast+HC9)\n";
            }
        }
#endif
    } else {
        std::cout << "[PASS] test_lz4_frame_scanner (passthrough fallback; liblz4 not present)\n";
    }
}

} // namespace

int main() {
    test_recipe_roundtrip_and_fuzz_reject();
    test_view_pread_and_shared_slice_cache();
    test_zip_scanner_and_backend_e2e();
    test_png_multi_idat_and_zlib_gzip_scanners();
    test_bzip2_scanner_and_l2_preflate_hook();
    test_lz4_frame_scanner();
    std::cout << "ALL_PLYFS_VSTREAM_TESTS_PASSED\n";
    return 0;
}
