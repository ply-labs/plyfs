
# ================================================================
# dwarfs-backend 插件（Dwarfs GPL-dependent backend/plugin，独立 DLL）
# 当前目标不链接 libdwarfs import library；DwarfsBackend 通过 C ABI 运行时
# LoadLibraryW("dwarfs.dll")，因此发布时仍需按 Dwarfs 许可证提供 notices。
# MIT-only 包型显式关闭该 target。
# ================================================================
if(UNIONFS_BUILD_DWARFS)
    add_library(dwarfs-backend SHARED
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/dwarfs_backend.cpp"
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/dwarfs_backend_plugin.cpp"
    )
    target_include_directories(dwarfs-backend PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends
        ${PLYFS_BACKENDS_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src/backends
    )
    target_link_libraries(dwarfs-backend PRIVATE vfsbridge)

    set_target_properties(dwarfs-backend PROPERTIES
        OUTPUT_NAME "dwarfs-backend"
        PREFIX ""
    )
endif()

# ================================================================
# fastfs-block-container 静态库（纯 MIT：BlockImagePort/分区/虚拟磁盘/Android容器/HTTP Range，FA15.12）
# ================================================================
add_library(fastfs-block-container STATIC
    "${PLYFS_BACKENDS_DIR}/src/backends/common/block_image_port.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/common/io_diagnostics.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/common/partition_container.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/common/android_container.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/common/virtual_disk_container.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/common/encrypted_container.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/common/dmg_container.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/common/http_range_port.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/common/network_url_auth.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/common/ftp_range_port.cpp"
)
target_include_directories(fastfs-block-container PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_link_libraries(fastfs-block-container PUBLIC
    bcrypt
    ws2_32
)

# ================================================================
# archive-basic-core 静态库（纯 MIT：开源占位 ZIP/TAR 引擎，始终编译供单测回归）
# ================================================================
add_library(archive-basic-core STATIC
    "${PLYFS_BACKENDS_DIR}/src/backends/archive_basic/archive_basic_backend.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/common/deflate_checkpoint.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/zip/zip_fs.cpp"
)
target_include_directories(archive-basic-core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_compile_definitions(archive-basic-core PUBLIC
    PLYFS_HAVE_ZLIB_HEADER=1
    PLYFS_HAVE_ZSTD_HEADER=1
)
target_link_libraries(archive-basic-core PUBLIC
    fastfs-block-container
    vfsbridge
    z
    zstd
    lzma
    bz2
)

# ================================================================
# archive-backend 插件（纯 MIT 开源占位 archive-basic：ZIP/TAR + 运行时可选 libarchive）
# ================================================================
add_library(archive-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/archive_basic/archive_basic_plugin.cpp"
)
target_include_directories(archive-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(archive-backend PRIVATE
    archive-basic-core
    vfsbridge
    z
    zstd
    lzma
    bz2
)

set_target_properties(archive-backend PROPERTIES
    OUTPUT_NAME "archive-backend"
    PREFIX ""
)

# ================================================================
# git-backend 插件（MIT：裸 git 仓库只读后端，零第三方依赖——
# zlib1.dll 运行时动态加载，与 archive-backend 同风格）
# ================================================================
add_library(git-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/git_object_store.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/git_pack.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/git_backend.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/git_backend_plugin.cpp"
    src/gitfs/git_cli.cpp
    src/gitfs/git_process.cpp
)
target_include_directories(git-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(git-backend PRIVATE vfsbridge)

set_target_properties(git-backend PROPERTIES
    OUTPUT_NAME "git-backend"
    PREFIX ""
)

# ================================================================
# squashfs-backend 插件（MIT：libsquash BSD-2，编译时静态链接）
# ================================================================
set(SQUASHFS_SOURCES
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/fs.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/cache.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/hash.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/decompress.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/table.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/swap.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/stack.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/util.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/dir.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/file.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/tinfl.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/xattr.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/nonstd-pread.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/nonstd-stat.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/nonstd-makedev.c"
    "${PLYFS_BACKENDS_DIR}/poc/libsquash/nonstd-symlink.c"
)
# Note: squashfs-backend links against libsquash sources.
# The squashfuse library (BSD-2-Clause) is compiled directly into the plugin.
# FUSE-specific files (stat.c, traverse.c, xattr.c, extract.c, etc.) are excluded.
# The squashfuse.h header is provided by poc/libsquash/squashfuse.h (minimal stub).

add_library(squashfs-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/squashfs_backend.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/squashfs_backend_plugin.cpp"
    ${SQUASHFS_SOURCES}
)
target_include_directories(squashfs-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${PLYFS_BACKENDS_DIR}/poc/libsquash
)
target_link_libraries(squashfs-backend PRIVATE
    vfsbridge
    bcrypt z lzma lz4 zstd
)

set_target_properties(squashfs-backend PROPERTIES
    OUTPUT_NAME "squashfs-backend"
    PREFIX ""
)

# fat-backend 插件（纯 MIT：FAT32/VFAT LFN 可写文件系统后端，FA14.02）
add_library(fat-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/fat/fat32_image.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/fat/fat_backend.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/fat_backend_plugin.cpp"
)
target_include_directories(fat-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_link_libraries(fat-backend PRIVATE
    fastfs-block-container
    vfsbridge
)
set_target_properties(fat-backend PROPERTIES
    OUTPUT_NAME "fat-backend"
    PREFIX ""
)

# ext2-backend 插件（纯 MIT：基于 PosixBackendAdapter + BlockImagePort + Ext2Fs，FA14.04）
add_library(ext2-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/ext2/ext2_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/ext2_backend_plugin.cpp"
)
target_include_directories(ext2-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_link_libraries(ext2-backend PRIVATE
    fastfs-block-container
    vfsbridge
)
set_target_properties(ext2-backend PROPERTIES
    OUTPUT_NAME "ext2-backend"
    PREFIX ""
)

# exfat-backend 插件（纯 MIT：基于 PosixBackendAdapter + BlockImagePort + ExfatFs）
add_library(exfat-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/exfat/exfat_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/exfat_backend_plugin.cpp"
)
target_include_directories(exfat-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_link_libraries(exfat-backend PRIVATE
    fastfs-block-container
    vfsbridge
)
set_target_properties(exfat-backend PROPERTIES
    OUTPUT_NAME "exfat-backend"
    PREFIX ""
)

# iso-backend 插件（纯 MIT：ISO 9660 + Joliet + Rock Ridge 只读后端，FA14.07）
add_library(iso-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/iso/iso9660_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/iso_backend_plugin.cpp"
)
target_include_directories(iso-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_link_libraries(iso-backend PRIVATE
    fastfs-block-container
    vfsbridge
)
set_target_properties(iso-backend PROPERTIES
    OUTPUT_NAME "iso-backend"
    PREFIX ""
)

# erofs-backend 插件（纯 MIT：Linux EROFS 只读后端，FA14.07 / FA15.03b）
add_library(erofs-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/erofs/erofs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/erofs_backend_plugin.cpp"
)
target_include_directories(erofs-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(erofs-backend PRIVATE
    fastfs-block-container
    vfsbridge
    lz4
    lzma
)
set_target_properties(erofs-backend PROPERTIES
    OUTPUT_NAME "erofs-backend"
    PREFIX ""
)

# udf-backend 插件（纯 MIT：UDF 1.02～2.60 只读后端，FA14.11）
add_library(udf-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/udf/udf_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/udf_backend_plugin.cpp"
)
target_include_directories(udf-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_link_libraries(udf-backend PRIVATE
    fastfs-block-container
    vfsbridge
)
set_target_properties(udf-backend PROPERTIES
    OUTPUT_NAME "udf-backend"
    PREFIX ""
)

# asar-backend 插件（纯 MIT：Electron .asar 只读后端，FA14.11）
add_library(asar-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/asar/asar_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/asar_backend_plugin.cpp"
)
target_include_directories(asar-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_link_libraries(asar-backend PRIVATE
    fastfs-block-container
    vfsbridge
)
set_target_properties(asar-backend PROPERTIES
    OUTPUT_NAME "asar-backend"
    PREFIX ""
)

# f2fs-backend 插件（纯 MIT：F2FS 只读后端，FA14.13 / FA15.03b）
add_library(f2fs-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/f2fs/f2fs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/f2fs_backend_plugin.cpp"
)
target_include_directories(f2fs-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(f2fs-backend PRIVATE
    fastfs-block-container
    vfsbridge
    lz4
    zstd
)
set_target_properties(f2fs-backend PROPERTIES
    OUTPUT_NAME "f2fs-backend"
    PREFIX ""
)

# apfs-backend 插件（纯 MIT：APFS 只读后端 + UDIF DMG / LUKS2 / VeraCrypt / BitLocker 协同，FA15.10）
add_library(apfs-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/apfs/apfs_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/apfs_backend_plugin.cpp"
)
target_include_directories(apfs-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${MSYS2_MINGW64_INCLUDE_DIR}
)
target_link_libraries(apfs-backend PRIVATE
    fastfs-block-container
    vfsbridge
)
set_target_properties(apfs-backend PROPERTIES
    OUTPUT_NAME "apfs-backend"
    PREFIX ""
)

# wim-backend 插件（纯 MIT：Windows WIM 只读后端，FA14.14）
add_library(wim-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/wim/wim_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/wim_backend_plugin.cpp"
)
target_include_directories(wim-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
)
target_link_libraries(wim-backend PRIVATE
    fastfs-block-container
    vfsbridge
)
set_target_properties(wim-backend PROPERTIES
    OUTPUT_NAME "wim-backend"
    PREFIX ""
)

if(UNIONFS_BUILD_NTFS3G)
    # ntfs-backend 插件（GPLv2+：ntfs-3g + FuseOpsAdapter + BlockImagePort，FA14.09）
    set(NTFS3G_LIB_SOURCES
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/acls.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/attrib.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/attrlist.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/bitmap.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/bootsect.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/cache.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/collate.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/compat.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/compress.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/debug.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/device.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/dir.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/ea.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/efs.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/index.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/inode.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/ioctl.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/lcnalloc.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/logfile.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/logging.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/mft.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/misc.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/mst.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/object_id.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/realpath.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/reparse.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/runlist.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/security.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/unistr.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/volume.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/libntfs-3g/xattrs.c"
    )
    add_library(ntfs-backend SHARED
        ${NTFS3G_LIB_SOURCES}
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/src/ntfs-3g_common.c"
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/ntfs/ntfs3g_bridge.c"
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/ntfs/ntfs_block_io.cpp"
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse_shim/fuse_ops_adapter.cpp"
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/ntfs_backend_plugin.cpp"
    )
    target_include_directories(ntfs-backend BEFORE PRIVATE
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends/ntfs/compat
    )
    target_include_directories(ntfs-backend PRIVATE
        ${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/include
        ${PLYFS_PLUGINS_GPL_DIR}/third_party/ntfs-3g/include/ntfs-3g
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends
        ${PLYFS_BACKENDS_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src/backends
    )
    target_compile_definitions(ntfs-backend PRIVATE
        HAVE_CONFIG_H=1
        WINDOWS=1
    )
    target_compile_options(ntfs-backend PRIVATE
        $<$<COMPILE_LANGUAGE:C>:-mno-ms-bitfields>
    )
    target_link_libraries(ntfs-backend PRIVATE
    fastfs-block-container
        vfsbridge
    )
    set_target_properties(ntfs-backend PROPERTIES
        OUTPUT_NAME "ntfs-backend"
        PREFIX ""
    )
endif()

if(UNIONFS_BUILD_FUSE2FS)
    # fuse2fs-backend 插件（GPLv2+：e2fsprogs fuse2fs + libext2fs + FuseOpsAdapter + BlockImagePort，FA14.09）
    set(E2FSPROGS_LIB_SOURCES
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse2fs/generated/ext2fs/ext2_err.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/alloc.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/alloc_sb.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/alloc_stats.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/alloc_tables.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/atexit.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/badblocks.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/bb_inode.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/bitmaps.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/bitops.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/blkmap64_ba.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/blkmap64_rb.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/blknum.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/block.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/bmap.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/check_desc.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/closefs.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/crc16.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/crc32c.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/csum.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/dblist.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/dblist_dir.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/dirblock.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/dirhash.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/dir_iterate.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/expanddir.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/ext_attr.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/extent.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/fallocate.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/fileio.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/finddev.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/flushb.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/freefs.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/gen_bitmap.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/gen_bitmap64.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/get_num_dirs.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/get_pathname.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/getenv.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/getsize.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/getsectsize.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/hashmap.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/i_block.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/icount.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/ind_block.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/initialize.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/inline.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/inline_data.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/inode.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/io_manager.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/ismounted.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/link.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/llseek.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/lookup.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/mkdir.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/mkjournal.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/mmp.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/namei.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/native.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/newdir.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/nls_utf8.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/openfs.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/orphan.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/progress.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/punch.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/read_bb.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/read_bb_file.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/res_gdt.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/rw_bitmaps.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/sha512.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/swapfs.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/symlink.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/undo_io.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/unlink.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/valid_blk.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/version.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs/rbtree.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/et/com_err.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/et/error_message.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/et/et_name.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/et/init_et.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/uuid/clear.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/uuid/compare.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/uuid/copy.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/uuid/isnull.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/uuid/pack.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/uuid/parse.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/uuid/unpack.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/uuid/unparse.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/uuid/uuid_time.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/e2p/feature.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/e2p/uuid.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/e2p/parse_num.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/e2p/mntopts.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/e2p/ostype.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/e2p/hashstr.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/e2p/errcode.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/e2p/encoding.c"
        "${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/e2p/crypto_mode.c"
    )
    add_library(e2fsprogs_port_objs OBJECT
        ${E2FSPROGS_LIB_SOURCES}
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse2fs/ext4_block_io.cpp"
    )
    target_include_directories(e2fsprogs_port_objs BEFORE PRIVATE
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse2fs/compat
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse2fs/generated
    )
    target_include_directories(e2fsprogs_port_objs PRIVATE
        ${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib
        ${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends
        ${PLYFS_BACKENDS_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src/backends
    )
    target_compile_definitions(e2fsprogs_port_objs PRIVATE
        HAVE_CONFIG_H=1
    )

    add_library(fuse2fs-backend SHARED
        $<TARGET_OBJECTS:e2fsprogs_port_objs>
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse2fs/fuse2fs_bridge.c"
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse_shim/fuse_ops_adapter.cpp"
        "${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse2fs_backend_plugin.cpp"
    )
    target_include_directories(fuse2fs-backend BEFORE PRIVATE
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse2fs/compat
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends/fuse2fs/generated
    )
    target_include_directories(fuse2fs-backend PRIVATE
        ${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib
        ${PLYFS_PLUGINS_GPL_DIR}/third_party/e2fsprogs/lib/ext2fs
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src
        ${PLYFS_PLUGINS_GPL_DIR}/src/backends
        ${PLYFS_BACKENDS_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src/backends
    )
    target_compile_definitions(fuse2fs-backend PRIVATE
        HAVE_CONFIG_H=1
    )
    target_link_libraries(fuse2fs-backend PRIVATE
    fastfs-block-container
        vfsbridge
        pthread
        ole32
    )
    set_target_properties(fuse2fs-backend PROPERTIES
        OUTPUT_NAME "fuse2fs-backend"
        PREFIX ""
    )
endif()

if(UNIONFS_BUILD_BTRFS)
    # btrfs-backend 插件（纯 MIT 64-bit 安全 Btrfs 只读引擎：PosixBackendAdapter + BlockImagePort，FA14.09 P1）
    add_library(btrfs-backend SHARED
        "${PLYFS_BACKENDS_DIR}/src/backends/btrfs/btrfs_fs.cpp"
        "${PLYFS_BACKENDS_DIR}/src/backends/btrfs_backend_plugin.cpp"
    )
    target_include_directories(btrfs-backend PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src/backends
        ${MSYS2_MINGW64_INCLUDE_DIR}
    )
    target_link_libraries(btrfs-backend PRIVATE
    fastfs-block-container
        vfsbridge
        z
        zstd
    )
    set_target_properties(btrfs-backend PROPERTIES
        OUTPUT_NAME "btrfs-backend"
        PREFIX ""
    )
endif()

if(UNIONFS_BUILD_XFS)
    # xfs-backend 插件（纯 MIT 64-bit 安全 XFS 只读引擎：PosixBackendAdapter + BlockImagePort，FA14.09 P1）
    add_library(xfs-backend SHARED
        "${PLYFS_BACKENDS_DIR}/src/backends/xfs/xfs_fs.cpp"
        "${PLYFS_BACKENDS_DIR}/src/backends/xfs_backend_plugin.cpp"
    )
    target_include_directories(xfs-backend PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src/backends
    )
    target_link_libraries(xfs-backend PRIVATE
    fastfs-block-container
        vfsbridge
    )
    set_target_properties(xfs-backend PROPERTIES
        OUTPUT_NAME "xfs-backend"
        PREFIX ""
    )
endif()

if(UNIONFS_BUILD_SFTP)
    # sftp-core 静态库 + sftp-backend 插件（纯 MIT + BSD-3-Clause libssh2，免驱 Windows SSHFS）
    add_library(sftp-core STATIC
        "${PLYFS_BACKENDS_DIR}/src/backends/sftp/sftp_uri.cpp"
        "${PLYFS_BACKENDS_DIR}/src/backends/sftp/sftp_fs.cpp"
    )
    target_include_directories(sftp-core PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src/backends
        ${MSYS2_MINGW64_INCLUDE_DIR}
    )
    target_link_libraries(sftp-core PUBLIC
        vfsbridge
        ssh2
        ws2_32
    )

    add_library(sftp-backend SHARED
        "${PLYFS_BACKENDS_DIR}/src/backends/sftp_backend_plugin.cpp"
    )
    target_include_directories(sftp-backend PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src
        ${PLYFS_BACKENDS_DIR}/src/backends
        ${MSYS2_MINGW64_INCLUDE_DIR}
    )
    target_link_libraries(sftp-backend PRIVATE
        sftp-core
        vfsbridge
        ssh2
        ws2_32
    )
    set_target_properties(sftp-backend PROPERTIES
        OUTPUT_NAME "sftp-backend"
        PREFIX ""
    )
endif()


# rclone-backend 插件（纯 MIT：托管 rclone serve webdav 零盘缓存云盘后端）
add_library(rclone-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/webdav/webdav_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/rclone/rclone_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/rclone_backend_plugin.cpp"
)
target_include_directories(rclone-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src/backends
)
target_link_libraries(rclone-backend PRIVATE
    fastfs-block-container
    vfsbridge
    winhttp
    ws2_32
    bcrypt
)
set_target_properties(rclone-backend PROPERTIES
    OUTPUT_NAME "rclone-backend"
    PREFIX ""
)

# torrent-backend 插件（纯 MIT：BitTorrent .torrent BEP-3/BEP-52 + BEP-19 WebSeed 零盘缓存后端）
add_library(torrent-backend SHARED
    "${PLYFS_BACKENDS_DIR}/src/backends/torrent/torrent_fs.cpp"
    "${PLYFS_BACKENDS_DIR}/src/backends/torrent_backend_plugin.cpp"
)
target_include_directories(torrent-backend PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src
    ${PLYFS_BACKENDS_DIR}/src/backends
)
target_link_libraries(torrent-backend PRIVATE
    fastfs-block-container
    vfsbridge
    winhttp
    ws2_32
)
set_target_properties(torrent-backend PROPERTIES
    OUTPUT_NAME "torrent-backend"
    PREFIX ""
)
