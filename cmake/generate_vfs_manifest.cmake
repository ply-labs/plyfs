# Pure-CMake cross-platform generator for ADR-005 Schema v2 dual-channel plugins.d/plyfs.toml
# Usage:
#   cmake -DLIB_PATH=/path/to/libplyfs.so \
#         [-DBIN_PATH=/path/to/plyfs] \
#         -DVERSION=0.7.1 \
#         -DOUT_PATH=/path/to/plugins.d/plyfs.toml \
#         -P cmake/generate_vfs_manifest.cmake

if(NOT DEFINED LIB_PATH OR "${LIB_PATH}" STREQUAL "")
    message(FATAL_ERROR "generate_vfs_manifest.cmake: LIB_PATH is required")
endif()
if(NOT EXISTS "${LIB_PATH}")
    message(FATAL_ERROR "generate_vfs_manifest.cmake: LIB_PATH does not exist: ${LIB_PATH}")
endif()
if(NOT DEFINED OUT_PATH OR "${OUT_PATH}" STREQUAL "")
    message(FATAL_ERROR "generate_vfs_manifest.cmake: OUT_PATH is required")
endif()

if(NOT DEFINED VERSION OR "${VERSION}" STREQUAL "")
    set(VERSION "0.7.1")
endif()
if(NOT DEFINED PRODUCT OR "${PRODUCT}" STREQUAL "")
    set(PRODUCT "plyfs")
endif()
if(NOT DEFINED TIER OR "${TIER}" STREQUAL "")
    set(TIER "oss")
endif()
if(NOT DEFINED PRIORITY OR "${PRIORITY}" STREQUAL "")
    set(PRIORITY "10")
endif()
if(NOT DEFINED C_ABI OR "${C_ABI}" STREQUAL "")
    set(C_ABI "plyfs_vfs_v1")
endif()
if(NOT DEFINED BINARY OR "${BINARY}" STREQUAL "")
    set(BINARY "plyfs")
endif()

file(SHA256 "${LIB_PATH}" LIB_SHA256)
string(TOLOWER "${LIB_SHA256}" LIB_SHA256)
get_filename_component(LIB_NAME "${LIB_PATH}" NAME)

set(BIN_SHA_LINE "")
if(DEFINED BIN_PATH AND NOT "${BIN_PATH}" STREQUAL "" AND EXISTS "${BIN_PATH}")
    file(SHA256 "${BIN_PATH}" BIN_SHA256)
    string(TOLOWER "${BIN_SHA256}" BIN_SHA256)
    set(BIN_SHA_LINE "sha256 = \"${BIN_SHA256}\"\n")
endif()

get_filename_component(OUT_DIR "${OUT_PATH}" DIRECTORY)
if(NOT "${OUT_DIR}" STREQUAL "")
    file(MAKE_DIRECTORY "${OUT_DIR}")
endif()

set(MANIFEST_CONTENT
"schema = 2\n"
"product = \"${PRODUCT}\"\n"
"version = \"${VERSION}\"\n"
"tier = \"${TIER}\"\n"
"priority = ${PRIORITY}\n"
"min_core_abi = 1\n"
"binary = \"${BINARY}\"\n"
"commands = [\"fs\", \"mount\", \"cowgit\"]\n"
"${BIN_SHA_LINE}"
"shared_lib = \"${LIB_NAME}\"\n"
"c_abi = \"${C_ABI}\"\n"
"slab4_abi = \"plyfs_slab4_v4\"\n"
"shared_lib_sha256 = \"${LIB_SHA256}\"\n"
"description = \"PlyFS pure-MIT multi-FS VFS CLI + C11 data-plane DSO (ADR-005)\"\n"
)

string(CONCAT MANIFEST_TEXT ${MANIFEST_CONTENT})
file(WRITE "${OUT_PATH}" "${MANIFEST_TEXT}")
message(STATUS "Generated ADR-005 dual-channel manifest: ${OUT_PATH} (${LIB_NAME}, sha256=${LIB_SHA256})")
