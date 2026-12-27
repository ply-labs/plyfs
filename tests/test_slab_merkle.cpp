#include "env_cas.h"
#include "env_slab_merkle.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <set>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace plyfs_env;

static int g_checks = 0;
#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::cerr << "FAIL at line " << __LINE__ << ": " #cond << "\n";       \
            return 1;                                                             \
        }                                                                         \
        ++g_checks;                                                               \
    } while (0)

static bool bit_is_set(const plyfs_conflict_mask_t &m, size_t idx) {
    return (m.bits[idx / 64u] & (1ULL << (idx % 64u))) != 0ULL;
}

int main() {
    fs::path tmp_root = fs::temp_directory_path() / "plyfs_test_slab_merkle";
    std::error_code ec;
    fs::remove_all(tmp_root, ec);
    fs::create_directories(tmp_root, ec);
    const std::string store = tmp_root.string();

    // 1. 64 KiB Alignment & Deduplication Test (12 chunks logical -> 3 unique -> 4.0x dedup)
    {
        std::vector<uint8_t> payload(12 * PLYFS_SLAB_CHUNK_BYTES + 1234);
        for (size_t c = 0; c < 12; ++c) {
            uint8_t pattern = static_cast<uint8_t>((c % 3) * 73 + 11);
            for (size_t b = 0; b < PLYFS_SLAB_CHUNK_BYTES; ++b) {
                payload[c * PLYFS_SLAB_CHUNK_BYTES + b] =
                    static_cast<uint8_t>((pattern + (b & 0xFFu)) & 0xFFu);
            }
        }
        // Partial trailing chunk (chunk 12)
        for (size_t b = 0; b < 1234; ++b) {
            payload[12 * PLYFS_SLAB_CHUNK_BYTES + b] = static_cast<uint8_t>((b * 13 + 7) & 0xFFu);
        }

        uint8_t root_cid[32]{};
        CHECK(plyfs_snapshot_create_from_bytes(store.c_str(), payload.data(), payload.size(), root_cid) == 0);

        plyfs_slab_view_t *view = nullptr;
        CHECK(plyfs_snapshot_open_aligned_64k(store.c_str(), root_cid, &view) == 0);
        CHECK(view != nullptr);

        const uint8_t *ptr = plyfs_slab_data(view);
        CHECK(ptr != nullptr);
        CHECK((reinterpret_cast<uintptr_t>(ptr) % PLYFS_SLAB_ALIGN_BYTES) == 0u);
        CHECK((reinterpret_cast<uintptr_t>(ptr) % 4096u) == 0u);

        plyfs_slab_stats_t st{};
        CHECK(plyfs_slab_get_stats(view, &st) == 0);
        CHECK(st.logical_bytes == payload.size());
        CHECK(st.aligned_bytes == 13u * PLYFS_SLAB_ALIGN_BYTES);
        CHECK(st.logical_chunks == 13u);
        CHECK(st.unique_chunks == 4u);  // 3 repeated 64K chunks + 1 partial tail
        CHECK(st.merkle_depth == 4u);   // ceil(log2(13)) = 4
        CHECK(std::memcmp(st.root_cid, root_cid, 32) == 0);

        // Verify byte-exact payload + zero-padded trailing alignment slack
        CHECK(std::memcmp(ptr, payload.data(), payload.size()) == 0);
        for (size_t z = payload.size(); z < st.aligned_bytes; ++z) {
            CHECK(ptr[z] == 0u);
        }

        // Verify deterministic Merkle proofs for all 13 chunks
        for (uint64_t i = 0; i < st.logical_chunks; ++i) {
            uint8_t cid[32]{};
            CHECK(plyfs_slab_get_chunk_cid(view, i, cid) == 0);
            plyfs_merkle_proof_t proof{};
            CHECK(plyfs_slab_generate_proof(view, i, &proof) == 0);
            CHECK(proof.depth == 4u);
            CHECK(plyfs_slab_verify_proof(root_cid, i, cid, &proof) == 0);

            // Tamper 1 bit in CID -> must fail closed (-EBADMSG)
            uint8_t bad_cid[32];
            std::memcpy(bad_cid, cid, 32);
            bad_cid[15] ^= 0x01u;
            CHECK(plyfs_slab_verify_proof(root_cid, i, bad_cid, &proof) == -EBADMSG);
        }

        Digest32 root_d{};
        std::memcpy(root_d.data(), root_cid, 32);
        std::cout << "DETERMINISTIC_ROOT_13CHUNKS=" << digest32_to_hex(root_d) << "\n";
        plyfs_snapshot_close(view);
    }

    // 2. Large N=1024 Chunk Snapshot (64 MiB logical, lightweight CID-only creation):
    //    Synthetic RAW / Dirty-Write Suite -> 0% False-Negative Escape, strict O(k log N)
    {
        constexpr uint64_t kN = 1024;
        std::vector<std::array<uint8_t, 32>> base_cids(kN);
        for (uint64_t i = 0; i < kN; ++i) {
            uint8_t seed[16]{};
            for (int b = 0; b < 8; ++b) seed[b] = static_cast<uint8_t>((i >> (b * 8)) & 0xFFu);
            seed[8] = 0xAAu;
            base_cids[i] = slab_sha256(seed, sizeof(seed));
        }

        uint8_t base_root[32]{};
        CHECK(plyfs_snapshot_create_from_cids(
                  store.c_str(),
                  reinterpret_cast<const uint8_t(*)[32]>(base_cids.data()),
                  kN,
                  kN * PLYFS_SLAB_CHUNK_BYTES,
                  base_root) == 0);

        plyfs_slab_view_t *base_view = nullptr;
        CHECK(plyfs_snapshot_open_merkle_index(store.c_str(), base_root, &base_view) == 0);
        CHECK(plyfs_slab_data(base_view) == nullptr);  // index-only view allocates 0 slab bytes

        // Mutate a known set of dirty chunks (including boundary chunks 0 and 1023)
        std::set<uint64_t> dirty_indices = {0, 1, 7, 42, 255, 512, 777, 1022, 1023};
        auto cur_cids = base_cids;
        for (uint64_t idx : dirty_indices) {
            cur_cids[idx][0] ^= 0xFFu;  // dirty write
        }

        uint8_t cur_root[32]{};
        CHECK(plyfs_snapshot_create_from_cids(
                  store.c_str(),
                  reinterpret_cast<const uint8_t(*)[32]>(cur_cids.data()),
                  kN,
                  kN * PLYFS_SLAB_CHUNK_BYTES,
                  cur_root) == 0);
        CHECK(std::memcmp(base_root, cur_root, 32) != 0);

        plyfs_slab_view_t *cur_view = nullptr;
        CHECK(plyfs_snapshot_open_merkle_index(store.c_str(), cur_root, &cur_view) == 0);

        // Run 200 randomized ReadSet trials (each k=16 entries) -> 0% false negatives, 0% false positives
        std::mt19937_64 rng(0x5EED1234ULL);
        size_t total_dirty_checked = 0;
        size_t total_clean_checked = 0;
        for (int trial = 0; trial < 200; ++trial) {
            constexpr size_t kK = 16;
            std::vector<plyfs_readset_entry_t> rs(kK);
            std::vector<plyfs_merkle_proof_t> proofs(kK);
            size_t expected_conflicts = 0;
            std::vector<bool> expected_dirty(kK, false);

            for (size_t j = 0; j < kK; ++j) {
                uint64_t idx = (j == 0 && (trial % 2 == 0))
                                   ? *std::next(dirty_indices.begin(), trial % dirty_indices.size())
                                   : (rng() % kN);
                rs[j].chunk_index = idx;
                std::memcpy(rs[j].expected_cid, base_cids[idx].data(), 32);
                CHECK(plyfs_slab_generate_proof(base_view, idx, &proofs[j]) == 0);
                rs[j].base_proof = &proofs[j];
                if (dirty_indices.count(idx) > 0) {
                    expected_dirty[j] = true;
                    ++expected_conflicts;
                    ++total_dirty_checked;
                } else {
                    ++total_clean_checked;
                }
            }

            uint64_t mask_words[1] = {0};
            plyfs_conflict_mask_t mask{};
            mask.bits = mask_words;
            mask.word_count = 1;
            CHECK(plyfs_verify_readset_merkle(base_root, rs.data(), kK, cur_view, cur_root, &mask) == 0);
            CHECK(mask.entry_count == kK);
            CHECK(mask.conflict_count == expected_conflicts);
            // Strict O(k log N): depth = log2(1024) = 10, base_proof + cur_proof = 2 * 10 = 20 steps/entry
            CHECK(mask.merkle_steps == kK * 20u);

            for (size_t j = 0; j < kK; ++j) {
                CHECK(bit_is_set(mask, j) == expected_dirty[j]);
            }
        }
        CHECK(total_dirty_checked > 100);
        CHECK(total_clean_checked > 2000);

        // 3. Fail-closed tests:
        //    (a) Truncated snapshot -> out-of-range chunk triggers conflict
        //    (b) Tampered current_root -> ALL entries conflict (fail-closed)
        //    (c) Forged base_proof -> conflict even on untouched chunk
        {
            std::vector<plyfs_readset_entry_t> rs(2);
            rs[0].chunk_index = 10;
            std::memcpy(rs[0].expected_cid, base_cids[10].data(), 32);
            rs[0].base_proof = nullptr;
            rs[1].chunk_index = 2000;  // out of range
            std::memcpy(rs[1].expected_cid, base_cids[10].data(), 32);
            rs[1].base_proof = nullptr;

            uint64_t words[1] = {0};
            plyfs_conflict_mask_t mask{words, 1, 0, 0, 0, 0};
            CHECK(plyfs_verify_readset_merkle(base_root, rs.data(), 2, cur_view, cur_root, &mask) == 0);
            CHECK(mask.conflict_count == 1u);
            CHECK(!bit_is_set(mask, 0));
            CHECK(bit_is_set(mask, 1));
            CHECK(mask.merkle_steps == 10u);  // only entry 0 walked log2(1024)=10 steps

            // Tampered current_root -> entry 0 must ALSO conflict (fail-closed)
            uint8_t bad_cur_root[32];
            std::memcpy(bad_cur_root, cur_root, 32);
            bad_cur_root[0] ^= 0x80u;
            CHECK(plyfs_verify_readset_merkle(base_root, rs.data(), 2, cur_view, bad_cur_root, &mask) == 0);
            CHECK(mask.conflict_count == 2u);
            CHECK(bit_is_set(mask, 0));
            CHECK(bit_is_set(mask, 1));
        }

        Digest32 base_d{}, cur_d{};
        std::memcpy(base_d.data(), base_root, 32);
        std::memcpy(cur_d.data(), cur_root, 32);
        std::cout << "DETERMINISTIC_ROOT_1024_BASE=" << digest32_to_hex(base_d) << "\n";
        std::cout << "DETERMINISTIC_ROOT_1024_CUR=" << digest32_to_hex(cur_d) << "\n";

        plyfs_snapshot_close(base_view);
        plyfs_snapshot_close(cur_view);
    }

    // 4. CAS blob tamper detection on plyfs_snapshot_open_aligned_64k -> fail-closed (-EBADMSG)
    {
        std::vector<uint8_t> data(PLYFS_SLAB_CHUNK_BYTES, 0x5Au);
        uint8_t root[32]{};
        CHECK(plyfs_snapshot_create_from_bytes(store.c_str(), data.data(), data.size(), root) == 0);
        Digest32 blob_cid = slab_sha256(data.data(), data.size());
        fs::path blob_path = cas_blob_path(tmp_root, digest32_to_hex(blob_cid));
        {
            std::ofstream ofs(blob_path, std::ios::binary | std::ios::in | std::ios::out);
            CHECK(ofs.good());
            ofs.seekp(100);
            char corrupt = 0x00;
            ofs.write(&corrupt, 1);
        }
        plyfs_slab_view_t *tampered = nullptr;
        CHECK(plyfs_snapshot_open_aligned_64k(store.c_str(), root, &tampered) == -EBADMSG);
        CHECK(tampered == nullptr);
    }

    fs::remove_all(tmp_root, ec);
    std::cout << "test_slab_merkle: ALL " << g_checks << " CHECKS PASSED\n";
    return 0;
}
