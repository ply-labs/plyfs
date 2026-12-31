#include "unionfs/slab_backend.h"
#include "vstream/vstream_container.h"

#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#if defined(PLYFS_VSTREAM_HAS_ZLIB)
#include <zlib.h>
#endif

namespace fs = std::filesystem;
using namespace plyfs::vstream;

namespace {

void check(bool cond, const char *msg) {
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        std::exit(1);
    }
}

void write_u16_le(std::vector<uint8_t> &buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
}

void write_u32_le(std::vector<uint8_t> &buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

void write_file_bytes(const fs::path &p, const std::vector<uint8_t> &data) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    check(static_cast<bool>(ofs), "create test input file");
    if (!data.empty()) {
        ofs.write(reinterpret_cast<const char *>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }
    check(static_cast<bool>(ofs), "write test input file");
}

#if defined(PLYFS_VSTREAM_HAS_ZLIB)
std::vector<uint8_t> deflate_raw_bytes(const std::vector<uint8_t> &plain, int level) {
    z_stream zs{};
    check(deflateInit2(&zs, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) == Z_OK,
          "deflateInit2 raw");
    std::vector<uint8_t> out(deflateBound(&zs, static_cast<uLong>(plain.size())) + 64u);
    zs.next_in = const_cast<Bytef *>(plain.data());
    zs.avail_in = static_cast<uInt>(plain.size());
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(out.size());
    check(deflate(&zs, Z_FINISH) == Z_STREAM_END, "deflate raw finish");
    out.resize(zs.total_out);
    deflateEnd(&zs);
    return out;
}

std::vector<uint8_t> gzip_bytes(const std::vector<uint8_t> &plain, int level) {
    z_stream zs{};
    check(deflateInit2(&zs, level, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) == Z_OK,
          "deflateInit2 gzip");
    std::vector<uint8_t> out(deflateBound(&zs, static_cast<uLong>(plain.size())) + 64u);
    zs.next_in = const_cast<Bytef *>(plain.data());
    zs.avail_in = static_cast<uInt>(plain.size());
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(out.size());
    check(deflate(&zs, Z_FINISH) == Z_STREAM_END, "deflate gzip finish");
    out.resize(zs.total_out);
    deflateEnd(&zs);
    return out;
}

struct ZipEntrySpec {
    std::string name;
    std::vector<uint8_t> plain;
    bool deflate = true;
    int level = 6;
};

std::vector<uint8_t> build_synthetic_zip(const std::vector<ZipEntrySpec> &entries) {
    std::vector<uint8_t> zip;
    struct CdRec {
        std::string name;
        uint16_t method;
        uint32_t crc;
        uint32_t comp_size;
        uint32_t uncomp_size;
        uint32_t lfh_off;
    };
    std::vector<CdRec> cds;

    for (const auto &e : entries) {
        const uint32_t crc = static_cast<uint32_t>(
            crc32(0u, e.plain.data(), static_cast<uInt>(e.plain.size())));
        std::vector<uint8_t> payload = e.deflate ? deflate_raw_bytes(e.plain, e.level) : e.plain;
        const uint16_t method = e.deflate ? 8u : 0u;
        const uint32_t lfh_off = static_cast<uint32_t>(zip.size());

        write_u32_le(zip, 0x04034b50u);
        write_u16_le(zip, 20u);
        write_u16_le(zip, 0u);
        write_u16_le(zip, method);
        write_u16_le(zip, 0u);
        write_u16_le(zip, 0u);
        write_u32_le(zip, crc);
        write_u32_le(zip, static_cast<uint32_t>(payload.size()));
        write_u32_le(zip, static_cast<uint32_t>(e.plain.size()));
        write_u16_le(zip, static_cast<uint16_t>(e.name.size()));
        write_u16_le(zip, 0u);
        zip.insert(zip.end(), e.name.begin(), e.name.end());
        zip.insert(zip.end(), payload.begin(), payload.end());

        cds.push_back(CdRec{e.name, method, crc,
                            static_cast<uint32_t>(payload.size()),
                            static_cast<uint32_t>(e.plain.size()),
                            lfh_off});
    }

    const uint32_t cd_off = static_cast<uint32_t>(zip.size());
    for (const auto &c : cds) {
        write_u32_le(zip, 0x02014b50u);
        write_u16_le(zip, 20u);
        write_u16_le(zip, 20u);
        write_u16_le(zip, 0u);
        write_u16_le(zip, c.method);
        write_u16_le(zip, 0u);
        write_u16_le(zip, 0u);
        write_u32_le(zip, c.crc);
        write_u32_le(zip, c.comp_size);
        write_u32_le(zip, c.uncomp_size);
        write_u16_le(zip, static_cast<uint16_t>(c.name.size()));
        write_u16_le(zip, 0u);
        write_u16_le(zip, 0u);
        write_u16_le(zip, 0u);
        write_u16_le(zip, 0u);
        write_u32_le(zip, 0u);
        write_u32_le(zip, c.lfh_off);
        zip.insert(zip.end(), c.name.begin(), c.name.end());
    }
    const uint32_t cd_size = static_cast<uint32_t>(zip.size()) - cd_off;

    write_u32_le(zip, 0x06054b50u);
    write_u16_le(zip, 0u);
    write_u16_le(zip, 0u);
    write_u16_le(zip, static_cast<uint16_t>(cds.size()));
    write_u16_le(zip, static_cast<uint16_t>(cds.size()));
    write_u32_le(zip, cd_size);
    write_u32_le(zip, cd_off);
    write_u16_le(zip, 0u);
    return zip;
}
#endif

std::vector<uint8_t> read_all_backend(Backend &b, const std::wstring &rel) {
    FileStat st{};
    check(b.stat(rel, &st) == 0, "stat virtual/passthrough file");
    check(!st.is_directory, "expected regular file");

    FileHandle fh = nullptr;
    check(b.open(rel, &fh, false) == 0 && fh != nullptr, "open file");

    std::vector<uint8_t> out(static_cast<size_t>(st.file_size));
    uint64_t off = 0;
    while (off < st.file_size) {
        const size_t step = std::min<size_t>(13107u, static_cast<size_t>(st.file_size - off));
        size_t got = 0;
        check(b.read(fh, out.data() + off, step, off, &got) == 0 && got > 0, "sequential read");
        off += got;
    }

    // Also test misaligned random-offset pread across stripe/segment boundaries
    if (st.file_size > 4096u) {
        const uint64_t probe_off = st.file_size / 3u + 17u;
        const size_t probe_len = std::min<size_t>(2048u, static_cast<size_t>(st.file_size - probe_off));
        std::vector<uint8_t> slice(probe_len);
        size_t got = 0;
        check(b.read(fh, slice.data(), probe_len, probe_off, &got) == 0 && got == probe_len,
              "random pread");
        check(std::memcmp(slice.data(), out.data() + probe_off, probe_len) == 0,
              "random pread matches sequential");
    }

    check(b.close(fh) == 0, "close file");
    return out;
}

} // namespace

int main() {
    const fs::path work = fs::temp_directory_path() / "plyfs_vstream_slab_test";
    std::error_code ec;
    fs::remove_all(work, ec);
    fs::create_directories(work);

    const fs::path src_dir = work / "src";
    const fs::path slab_path = work / "bundle.slab";

    // 1. Plain text passthrough file
    const std::string readme_str = "PlyFS VirtualStream + PLYSLAB3 container test!\n";
    const std::vector<uint8_t> readme_bytes(readme_str.begin(), readme_str.end());
    write_file_bytes(src_dir / "docs" / "readme.txt", readme_bytes);

    // 2. Literal "PLYVSTR1..." collision-test file (must roundtrip byte-exact without being misinterpreted as recipe)
    const std::string collision_str = "PLYVSTR1_USER_LITERAL_PAYLOAD_NOT_A_RECIPE_0123456789";
    const std::vector<uint8_t> collision_bytes(collision_str.begin(), collision_str.end());
    write_file_bytes(src_dir / "edge" / "literal_magic.bin", collision_bytes);

#if defined(PLYFS_VSTREAM_HAS_ZLIB)
    // 3. Multi-entry ZIP including a 600 KiB entry (forces multi-stripe blob with 128 KiB stripe_bytes)
    std::vector<uint8_t> big_text;
    big_text.reserve(600u * 1024u);
    const std::string pattern = "PLYFS_VSTREAM_SLAB_STRIPE_PATTERN_0123456789_ABCDEF_\n";
    while (big_text.size() < 600u * 1024u) {
        big_text.insert(big_text.end(), pattern.begin(), pattern.end());
    }
    std::vector<uint8_t> small_dex(32u * 1024u, 0x5Au);
    for (size_t i = 0; i < small_dex.size(); ++i) {
        small_dex[i] = static_cast<uint8_t>((i * 131u) & 0xFFu);
    }
    const std::vector<uint8_t> zip_bytes = build_synthetic_zip({
        {"assets/large.txt", big_text, true, 6},
        {"res/raw.bin", small_dex, false, 0},
    });
    write_file_bytes(src_dir / "app" / "sample.jar", zip_bytes);

    // 4. GZIP stream
    std::vector<uint8_t> gz_plain;
    for (int i = 0; i < 400; ++i) {
        const std::string line = "gzip-line-" + std::to_string(i) + ": plyfs virtualstream slab\n";
        gz_plain.insert(gz_plain.end(), line.begin(), line.end());
    }
    const std::vector<uint8_t> gz_bytes = gzip_bytes(gz_plain, 6);
    write_file_bytes(src_dir / "logs" / "trace.log.gz", gz_bytes);
#endif

    // Pack directory into PLYSLAB3 single-file container
    ContainerPackStats pstats{};
    {
        auto slab_rw = plyfs::make_slab_backend(slab_path.wstring());
        check(slab_rw != nullptr, "make_slab_backend writable");

        ContainerPackOptions opts{};
        opts.stripe_bytes = 128u * 1024u; // 128 KiB stripes to exercise multi-stripe splitting cleanly
        opts.zip_ctx.requested_mode = RoutingMode::Exact;
        std::string perr;
        check(pack_directory_to_backend(src_dir, slab_rw.get(), opts, &pstats, &perr),
              perr.empty() ? "pack_directory_to_backend" : perr.c_str());

        check(plyfs::slab_backend_write_footer(slab_rw.get()), "slab_backend_write_footer");
        check(plyfs::slab_backend_sync(slab_rw.get()), "slab_backend_sync");
    }

    // Verify strictly single-file .slab (no upper.blobs sidecar)
    check(fs::exists(slab_path), "bundle.slab exists");
    check(!fs::exists(work / "upper.blobs"), "strictly single-file PLYSLAB3 (no upper.blobs)");
#if defined(PLYFS_VSTREAM_HAS_ZLIB)
    check(pstats.files_virtualized >= 2u, "at least ZIP + GZIP virtualized");
    check(pstats.stripes_written > pstats.blobs_written, "multi-stripe blob splitting exercised");
#endif

    // Mount read-only via VirtualStreamContainerBackend
    {
        std::shared_ptr<Backend> slab_ro(plyfs::make_slab_backend_readonly(slab_path.wstring()));
        check(slab_ro != nullptr, "make_slab_backend_readonly");
        plyfs::SlabStats sstats{};
        check(plyfs::slab_backend_stats(slab_ro.get(), &sstats), "slab_backend_stats");
        check(sstats.loaded_from_footer, "PLYSLAB3 loaded from Tail Index Footer");

        VirtualStreamContainerBackend vcb(slab_ro);
        check(vcb.stripe_bytes() == 128u * 1024u, "manifest stripe_bytes restored");

        // Internal .plyvstr directory must be completely hidden
        FileStat hst{};
        check(vcb.stat(L".plyvstr", &hst) == ENOENT, ".plyvstr hidden from stat");
        check(vcb.stat(L".plyvstr\\manifest.v1", &hst) == ENOENT, ".plyvstr/manifest.v1 hidden from stat");

        std::vector<DirEntry> root_entries;
        check(vcb.readdir(L"", &root_entries) == 0, "readdir root");
        for (const auto &de : root_entries) {
            check(de.name != L".plyvstr", ".plyvstr hidden from root readdir");
        }

        // Read-only enforcement
        FileHandle wfh = nullptr;
        check(vcb.open(L"docs\\readme.txt", &wfh, true) == EROFS, "writable open rejected with EROFS");
        check(vcb.unlink(L"docs\\readme.txt") == EROFS, "unlink rejected with EROFS");

        // Verify 100% bit-exact reads for all files
        check(read_all_backend(vcb, L"docs\\readme.txt") == readme_bytes, "readme.txt exact");
        check(read_all_backend(vcb, L"edge\\literal_magic.bin") == collision_bytes, "literal_magic.bin collision-free exact");
#if defined(PLYFS_VSTREAM_HAS_ZLIB)
        check(read_all_backend(vcb, L"app\\sample.jar") == zip_bytes, "sample.jar 100% bit-exact");
        check(read_all_backend(vcb, L"logs\\trace.log.gz") == gz_bytes, "trace.log.gz 100% bit-exact");

        // Verify readdir reports exact virtual_size (not recipe wire size)
        std::vector<DirEntry> app_entries;
        check(vcb.readdir(L"app", &app_entries) == 0 && app_entries.size() == 1u, "readdir app");
        check(app_entries[0].file_size == zip_bytes.size(), "readdir reports exact virtual_size");
#endif
        std::cout << "[INFO] " << vcb.format_cache_stats() << "\n";
    }

    // Verify PLYSLAB3 RS(255,223) ECC bit-flip self-healing preserves 100% bit-exact VirtualStream synthesis
    {
        const uint64_t fsz = fs::file_size(slab_path);
        check(fsz > 512u, "slab file large enough for ECC bit-flip test");
        std::fstream fsio(slab_path, std::ios::binary | std::ios::in | std::ios::out);
        check(static_cast<bool>(fsio), "open slab for bit-flip injection");
        const std::streamoff corrupt_off =
            static_cast<std::streamoff>(std::min<uint64_t>(4096u, fsz / 4u)); // safely past 128B dual superblock
        char orig[4]{};
        fsio.seekg(corrupt_off);
        fsio.read(orig, 4);
        for (int i = 0; i < 4; ++i) orig[i] ^= static_cast<char>(0xA5);
        fsio.seekp(corrupt_off);
        fsio.write(orig, 4);
        fsio.flush();
        fsio.close();

        auto slab_repair = plyfs::make_slab_backend(slab_path.wstring());
        check(slab_repair != nullptr, "reopen slab writable for ECC scrub");
        plyfs::SlabScrubReport rep{};
        check(plyfs::slab_backend_scrub_and_repair(slab_repair.get(), &rep, true),
              "slab_backend_scrub_and_repair");
        check(rep.repaired_pages >= 1u && rep.unrecoverable_pages == 0u && rep.healthy,
              "RS(255,223) ECC repaired injected bit-flip cleanly");
        check(plyfs::slab_backend_sync(slab_repair.get()), "sync after ECC repair");
        slab_repair.reset();

        std::shared_ptr<Backend> slab_ro(plyfs::make_slab_backend_readonly(slab_path.wstring()));
        VirtualStreamContainerBackend vcb(slab_ro);
        check(read_all_backend(vcb, L"docs\\readme.txt") == readme_bytes, "post-ECC readme.txt exact");
        check(read_all_backend(vcb, L"edge\\literal_magic.bin") == collision_bytes, "post-ECC literal_magic.bin exact");
#if defined(PLYFS_VSTREAM_HAS_ZLIB)
        check(read_all_backend(vcb, L"app\\sample.jar") == zip_bytes, "post-ECC sample.jar 100% bit-exact");
        check(read_all_backend(vcb, L"logs\\trace.log.gz") == gz_bytes, "post-ECC trace.log.gz 100% bit-exact");
#endif
        std::cout << "[PASS] PLYSLAB3 RS(255,223) ECC self-healed " << rep.repaired_pages
                  << " page(s) and preserved 100% bit-exact VirtualStream synthesis\n";
    }

    // Verify PackProfile stripe sizing resolution
    {
        ContainerPackOptions po{};
        po.stripe_bytes = 0;
        po.zip_ctx.profile = PackProfile::MountFast;
        check(resolve_container_stripe_bytes(po) == kDefaultContainerStripeBytes,
              "MountFast resolves to 4 MiB stripe");
        po.zip_ctx.profile = PackProfile::MountBalanced;
        check(resolve_container_stripe_bytes(po) == kDefaultContainerStripeBytes,
              "MountBalanced resolves to 4 MiB stripe");
        po.zip_ctx.profile = PackProfile::ArchiveMax;
        check(resolve_container_stripe_bytes(po) == kArchiveMaxContainerStripeBytes,
              "ArchiveMax resolves to 16 MiB stripe");
        po.stripe_bytes = 256u * 1024u;
        check(resolve_container_stripe_bytes(po) == 256u * 1024u,
              "explicit stripe_bytes overrides PackProfile");
    }

#if defined(PLYFS_VSTREAM_HAS_ZLIB)
    // Verify cross-file & cross-zlib-level content-addressed blob deduplication
    {
        const fs::path dedup_src = work / "dedup_src";
        const fs::path dedup_slab_on = work / "dedup_on.slab";
        const fs::path dedup_slab_off = work / "dedup_off.slab";

        std::vector<uint8_t> shared_payload(32u * 1024u);
        for (size_t i = 0; i < shared_payload.size(); ++i) {
            shared_payload[i] = static_cast<uint8_t>((i * 37u + (i / 13u)) & 0xFFu);
        }
        std::vector<uint8_t> unique_payload(12u * 1024u);
        for (size_t i = 0; i < unique_payload.size(); ++i) {
            unique_payload[i] = static_cast<uint8_t>((i * 19u + 7u) & 0xFFu);
        }

        // Same plaintext compressed at DIFFERENT zlib levels (L1 vs L9) + intra-ZIP duplicate
        const auto zip_v1 = build_synthetic_zip({
            {"res/shared_a.bin", shared_payload, true, 1},
            {"res/shared_dup.bin", shared_payload, true, 6},
            {"res/unique_v1.bin", unique_payload, true, 6},
        });
        const auto zip_v2 = build_synthetic_zip({
            {"res/shared_a.bin", shared_payload, true, 9},
            {"res/unique_v1.bin", unique_payload, true, 3},
        });
        const auto gz_l1 = gzip_bytes(shared_payload, 1);
        const auto gz_l9 = gzip_bytes(shared_payload, 9);

        write_file_bytes(dedup_src / "v1" / "app.jar", zip_v1);
        write_file_bytes(dedup_src / "v2" / "app.jar", zip_v2);
        write_file_bytes(dedup_src / "logs" / "a.gz", gz_l1);
        write_file_bytes(dedup_src / "logs" / "b.gz", gz_l9);

        ContainerPackStats st_on{};
        ContainerPackStats st_off{};
        std::string derr;

        {
            auto slab_on = plyfs::make_slab_backend(dedup_slab_on.wstring());
            check(slab_on != nullptr, "create dedup_on slab");
            ContainerPackOptions opts_on{};
            opts_on.stripe_bytes = 64u * 1024u;
            opts_on.enable_blob_dedup = true;
            opts_on.zip_ctx.requested_mode = RoutingMode::Exact;
            check(pack_directory_to_backend(dedup_src, slab_on.get(), opts_on, &st_on, &derr),
                  "pack_directory_to_backend (dedup ON)");
            check(plyfs::slab_backend_write_footer(slab_on.get()), "write footer dedup_on slab");
            check(plyfs::slab_backend_sync(slab_on.get()), "sync dedup_on slab");
        }
        {
            auto slab_off = plyfs::make_slab_backend(dedup_slab_off.wstring());
            check(slab_off != nullptr, "create dedup_off slab");
            ContainerPackOptions opts_off{};
            opts_off.stripe_bytes = 64u * 1024u;
            opts_off.enable_blob_dedup = false;
            opts_off.zip_ctx.requested_mode = RoutingMode::Exact;
            check(pack_directory_to_backend(dedup_src, slab_off.get(), opts_off, &st_off, &derr),
                  "pack_directory_to_backend (dedup OFF)");
            check(plyfs::slab_backend_write_footer(slab_off.get()), "write footer dedup_off slab");
            check(plyfs::slab_backend_sync(slab_off.get()), "sync dedup_off slab");
        }

        // 7 total streams across 4 files, only 2 unique plaintexts -> 2 blobs written, 5 deduped!
        check(st_off.blobs_deduped == 0u && st_off.dedup_saved_bytes == 0u,
              "dedup OFF records zero deduped blobs");
        check(st_on.blobs_deduped >= 5u, "dedup ON deduplicated >= 5 cross-file/cross-level blobs");
        check(st_on.blobs_written + st_on.blobs_deduped == st_off.blobs_written,
              "written + deduped equals undeduplicated blob count");
        check(st_on.blob_payload_bytes + st_on.dedup_saved_bytes == st_off.blob_payload_bytes,
              "payload + saved equals undeduplicated payload bytes");
        check(st_on.dedup_saved_bytes >= 4u * shared_payload.size(),
              "dedup saved >= 4x shared_payload bytes");
        check(fs::file_size(dedup_slab_on) < fs::file_size(dedup_slab_off),
              "deduplicated .slab container is strictly smaller on disk");

        // Mount deduplicated .slab read-only and verify 100% bit-exact synthesis across all levels
        std::shared_ptr<Backend> slab_ro(plyfs::make_slab_backend_readonly(dedup_slab_on.wstring()));
        check(slab_ro != nullptr, "open dedup_on slab read-only");
        VirtualStreamContainerBackend vcb(slab_ro);
        check(read_all_backend(vcb, L"v1\\app.jar") == zip_v1, "dedup v1/app.jar (L1+L6) 100% bit-exact");
        check(read_all_backend(vcb, L"v2\\app.jar") == zip_v2, "dedup v2/app.jar (L9+L3) 100% bit-exact");
        check(read_all_backend(vcb, L"logs\\a.gz") == gz_l1, "dedup logs/a.gz (L1) 100% bit-exact");
        check(read_all_backend(vcb, L"logs\\b.gz") == gz_l9, "dedup logs/b.gz (L9) 100% bit-exact");

        // Verify container-level global bounded cache budget & cross-file LRU eviction
        {
            // Set a tight global budget strictly smaller than the combined cached streams of all 4 files
            const size_t full_cached = vcb.total_cached_bytes();
            check(full_cached > 64u, "4 virtual files populated stream caches");
            const size_t tight_budget = std::max<size_t>(1u, full_cached / 3u);
            vcb.set_total_cache_budget_bytes(tight_budget);
            check(vcb.total_cache_budget_bytes() == tight_budget, "global budget getter matches");
            check(vcb.total_cached_bytes() <= tight_budget || vcb.global_cache_evictions() >= 1u,
                  "setting tight budget evicted cold file caches");

            // Re-read all 4 files under tight global budget -> 100% bit-exact with cross-file LRU eviction
            check(read_all_backend(vcb, L"v1\\app.jar") == zip_v1, "budget v1/app.jar exact");
            check(read_all_backend(vcb, L"v2\\app.jar") == zip_v2, "budget v2/app.jar exact");
            check(read_all_backend(vcb, L"logs\\a.gz") == gz_l1, "budget logs/a.gz exact");
            check(read_all_backend(vcb, L"logs\\b.gz") == gz_l9, "budget logs/b.gz exact");
            check(vcb.global_cache_evictions() >= 2u, "cross-file global LRU evictions occurred");
            const std::string stats_str = vcb.format_cache_stats();
            check(stats_str.find("budget_bytes=" + std::to_string(tight_budget)) != std::string::npos,
                  "format_cache_stats reports budget_bytes");
            check(stats_str.find("global_evictions=") != std::string::npos,
                  "format_cache_stats reports global_evictions");

            // Verify prefer_zero_data_cache drops cached_bytes to 0 immediately
            BackendCacheHints zero_hints{};
            zero_hints.prefer_zero_data_cache = true;
            vcb.configure_cache(zero_hints);
            check(vcb.total_cached_bytes() == 0u, "prefer_zero_data_cache clears all virtual file caches");
            check(read_all_backend(vcb, L"logs\\a.gz") == gz_l1, "zero-cache mode still 100% bit-exact");
            check(vcb.total_cached_bytes() == 0u, "zero-cache mode keeps cached_bytes == 0 after read");
            std::cout << "[PASS] Global bounded cache budget & cross-file LRU eviction verified (evictions="
                      << vcb.global_cache_evictions() << ")\n";
        }

        std::cout << "[PASS] Cross-file content dedup verified (blobs=" << st_on.blobs_written
                  << ", deduped=" << st_on.blobs_deduped
                  << ", saved_bytes=" << st_on.dedup_saved_bytes
                  << ", slab_on=" << fs::file_size(dedup_slab_on)
                  << " B vs slab_off=" << fs::file_size(dedup_slab_off) << " B)\n";
    }
#endif

    fs::remove_all(work, ec);
    std::cout << "[PASS] test_plyfs_vstream_slab ALL CHECKS PASSED (files=" << pstats.files_total
              << ", virtualized=" << pstats.files_virtualized
              << ", blobs=" << pstats.blobs_written
              << ", stripes=" << pstats.stripes_written << ")\n";
    return 0;
}
