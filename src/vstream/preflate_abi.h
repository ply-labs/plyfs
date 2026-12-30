#pragma once

#include <cstddef>
#include <cstdint>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Optional C-ABI bridge for L2 preflate (e.g. preflate-rs v0.8.0) when built
 * with -DPLYFS_ENABLE_PREFLATE=ON.
 *
 * Returns 0 on success, non-zero errno-style code on failure.
 * Buffers returned via out_plain / out_patch / out_comp must be released via
 * plyfs_preflate_free().
 */
int plyfs_preflate_decode(const uint8_t *comp,
                          size_t comp_len,
                          uint8_t **out_plain,
                          size_t *out_plain_len,
                          uint8_t **out_patch,
                          size_t *out_patch_len);

int plyfs_preflate_reencode(const uint8_t *plain,
                            size_t plain_len,
                            const uint8_t *patch,
                            size_t patch_len,
                            uint8_t **out_comp,
                            size_t *out_comp_len);

void plyfs_preflate_free(uint8_t *ptr, size_t len);

#ifdef __cplusplus
}
#endif
