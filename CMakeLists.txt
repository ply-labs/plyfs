cmake_minimum_required(VERSION 3.16)

option(PLYFS_BUILD_RUNTIME
    "Delegate to CMakeLists.runtime.txt for full PlyFS runtime + sibling-repo builds"
    OFF)
if(PLYFS_BUILD_RUNTIME AND EXISTS "${CMAKE_CURRENT_LIST_DIR}/CMakeLists.runtime.txt")
    include("${CMAKE_CURRENT_LIST_DIR}/CMakeLists.runtime.txt")
    return()
endif()

set(PLYFS_VERSION_OVERRIDE "" CACHE STRING
    "Optional release version override (e.g. 0.7.1 or 0.7.1-rc1) injected by CI from Git tag")
set(_plyfs_project_version "0.7.0")
if(PLYFS_VERSION_OVERRIDE)
    string(REGEX MATCH "^[0-9]+\.[0-9]+\.[0-9]+" _plyfs_ver_xyz "${PLYFS_VERSION_OVERRIDE}")
    if(_plyfs_ver_xyz)
        set(_plyfs_project_version "${_plyfs_ver_xyz}")
    endif()
endif()

project(plyfs
    VERSION ${_plyfs_project_version}
    LANGUAGES C CXX
)

# FA11 路线 C 独立工程：只构建与导出跨平台层 plyfs（规范头、窄 C ABI、Loader、路径/错误/视图模型），
# 不依赖仓库根 CMakeLists，不引入 WinFsp / ProjFS / Dokan / Dwarfs / arcfmt / 产品侧代码。
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(
        $<$<CONFIG:Release>:-ffunction-sections>
        $<$<CONFIG:Release>:-fdata-sections>
    )
    if(APPLE)
        add_link_options($<$<CONFIG:Release>:-Wl,-dead_strip>)
    else()
        add_link_options(
            $<$<CONFIG:Release>:-Wl,--gc-sections>
            $<$<CONFIG:Release>:-Wl,-s>
        )
    endif()
endif()

if(EXISTS "${CMAKE_CURRENT_LIST_DIR}/src/vfsbridge/plyfs_c.h")
    set(UNIONFS_ROOT "${CMAKE_CURRENT_LIST_DIR}")
else()
    get_filename_component(UNIONFS_ROOT
        "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
endif()

option(PLYFS_BUILD_SHARED "Build plyfs as a shared library" ON)
option(PLYFS_BUILD_TESTS "Build plyfs standalone contract tests" ON)
option(PLYFS_BUILD_BROKER "Build plyfs privileged broker core library and tests" ON)
option(PLYFS_INSTALL "Install plyfs artifacts and CMake config" ON)
set(PLYFS_OUTPUT_NAME "plyfs" CACHE STRING "Output base name of plyfs library")

set(PLYFS_SOURCES
    "${UNIONFS_ROOT}/src/vfsbridge/vfsbridge.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/vfsbridge_c.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/posix_backend_adapter.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/fuse_ops_adapter.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/cached_posix_fs_ops.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/frontend_pipeline.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/view_source.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/view_mutation.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/plyfs_path.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/plyfs_loader.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/plyfs_view.cpp"
    "${UNIONFS_ROOT}/src/vfsbridge/plyfs_slab4.cpp"
)

# 构建期硬约束：独立层工程只允许包含 src/vfsbridge/ 源文件
foreach(_s IN LISTS PLYFS_SOURCES)
    file(RELATIVE_PATH _rel "${UNIONFS_ROOT}" "${_s}")
    if(NOT _rel MATCHES "^src/vfsbridge/")
        message(FATAL_ERROR
            "plyfs 独立工程不得包含非层源文件：${_s}")
    endif()
endforeach()

if(PLYFS_BUILD_SHARED)
    add_library(plyfs SHARED ${PLYFS_SOURCES})
    target_compile_definitions(plyfs PRIVATE VFSBRIDGE_BUILD PLYFS_BUILD)
    set_target_properties(plyfs PROPERTIES OUTPUT_NAME "${PLYFS_OUTPUT_NAME}")
    if(WIN32)
        set_target_properties(plyfs PROPERTIES PREFIX "")
    endif()
else()
    add_library(plyfs STATIC ${PLYFS_SOURCES})
    set_target_properties(plyfs PROPERTIES OUTPUT_NAME "${PLYFS_OUTPUT_NAME}")
    target_compile_definitions(plyfs PUBLIC VFSBRIDGE_API= PLYFS_API=)
endif()
add_library(plyfs::plyfs ALIAS plyfs)

include(GNUInstallDirs)
file(GLOB PLYFS_PORT_HEADERS "${UNIONFS_ROOT}/src/vfsbridge/plyfs_*.h")
list(APPEND PLYFS_PORT_HEADERS "${UNIONFS_ROOT}/src/vfsbridge/fuse_compat.h")
set(PLYFS_GENERATED_INCLUDE_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated-include")
foreach(_hdr IN LISTS PLYFS_PORT_HEADERS)
    get_filename_component(_hdr_name "${_hdr}" NAME)
    configure_file("${_hdr}" "${PLYFS_GENERATED_INCLUDE_DIR}/plyfs/${_hdr_name}" COPYONLY)
endforeach()

target_include_directories(plyfs PUBLIC
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src>
    $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/vfsbridge>
    $<BUILD_INTERFACE:${PLYFS_GENERATED_INCLUDE_DIR}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/plyfs>
)

if(WIN32)
    target_link_libraries(plyfs PRIVATE ole32)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(plyfs PUBLIC Threads::Threads)
endif()

if(PLYFS_INSTALL)
    include(CMakePackageConfigHelpers)
    file(GLOB PLYFS_VFSBRIDGE_HEADERS "${UNIONFS_ROOT}/src/vfsbridge/*.h")
    install(FILES ${PLYFS_VFSBRIDGE_HEADERS}
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/vfsbridge")
    install(FILES ${PLYFS_PORT_HEADERS}
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs")

    install(TARGETS plyfs
        EXPORT plyfsTargets
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
        LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    )
    install(EXPORT plyfsTargets
        FILE plyfsTargets.cmake
        NAMESPACE plyfs::
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/plyfs"
    )
    configure_package_config_file(
        "${CMAKE_CURRENT_LIST_DIR}/plyfsConfig.cmake.in"
        "${CMAKE_CURRENT_BINARY_DIR}/plyfsConfig.cmake"
        INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/plyfs"
    )
    write_basic_package_version_file(
        "${CMAKE_CURRENT_BINARY_DIR}/plyfsConfigVersion.cmake"
        VERSION "${PROJECT_VERSION}"
        COMPATIBILITY SameMajorVersion
    )
    install(FILES
        "${CMAKE_CURRENT_BINARY_DIR}/plyfsConfig.cmake"
        "${CMAKE_CURRENT_BINARY_DIR}/plyfsConfigVersion.cmake"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/plyfs"
    )
    if(PLYFS_BUILD_SHARED AND EXISTS "${UNIONFS_ROOT}/cmake/generate_vfs_manifest.cmake")
        if(WIN32)
            set(_PLYFS_VFS_INSTALL_SUBDIR "${CMAKE_INSTALL_BINDIR}")
        else()
            set(_PLYFS_VFS_INSTALL_SUBDIR "${CMAKE_INSTALL_LIBDIR}")
        endif()
        set(_PLYFS_VFS_VER "${PROJECT_VERSION}")
        if(DEFINED PLYFS_VERSION_OVERRIDE AND NOT "${PLYFS_VERSION_OVERRIDE}" STREQUAL "")
            set(_PLYFS_VFS_VER "${PLYFS_VERSION_OVERRIDE}")
        endif()
        install(CODE "
            set(_vfs_prefix \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}\")
            set(_vfs_lib \"\${_vfs_prefix}/${_PLYFS_VFS_INSTALL_SUBDIR}/$<TARGET_FILE_NAME:plyfs>\")
            set(_vfs_out \"\${_vfs_prefix}/plugins.d/plyfs.toml\")
            execute_process(
                COMMAND \"${CMAKE_COMMAND}\"
                    \"-DLIB_PATH=\${_vfs_lib}\"
                    \"-DVERSION=${_PLYFS_VFS_VER}\"
                    \"-DOUT_PATH=\${_vfs_out}\"
                    -P \"${UNIONFS_ROOT}/cmake/generate_vfs_manifest.cmake\"
                RESULT_VARIABLE _vfs_res
            )
            if(NOT _vfs_res EQUAL 0)
                message(FATAL_ERROR \"Failed to generate plyfs.toml (rc=\${_vfs_res})\")
            endif()
        ")
    endif()
endif()

if(PLYFS_BUILD_TESTS)
    enable_testing()

    add_executable(test_plyfs
        "${UNIONFS_ROOT}/tests/test_plyfs.cpp"
    )
    target_link_libraries(test_plyfs PRIVATE plyfs::plyfs)
    add_test(NAME test_plyfs COMMAND test_plyfs)

    add_executable(test_fuse_ops_adapter
        "${UNIONFS_ROOT}/tests/test_fuse_ops_adapter.cpp"
        "${UNIONFS_ROOT}/examples/fuse-tarfs-port/tarfs_fuse.c"
    )
    target_include_directories(test_fuse_ops_adapter PRIVATE
        "${UNIONFS_ROOT}/examples/fuse-tarfs-port"
    )
    target_link_libraries(test_fuse_ops_adapter PRIVATE plyfs::plyfs)
    add_test(NAME test_fuse_ops_adapter COMMAND test_fuse_ops_adapter)

    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/plyfs_c11_check.c"
        "#include \"plyfs_c.h\"\n"
        "#include \"plyfs_vfs_c.h\"\n"
        "#include \"plyfs_slab4_c.h\"\n"
        "#include <stdio.h>\n"
        "int main(void) {\n"
        "    uint32_t ver = plyfs_abi_version();\n"
        "    uint64_t caps = plyfs_layer_capabilities();\n"
        "    plyfs_vfs_abi_layout_t layout;\n"
        "    plyfs_error_t lrc = plyfs_query_abi_layout(&layout);\n"
        "    plyfs_vfs_open_opts_t vopts;\n"
        "    plyfs_mount_opts_t mopts;\n"
        "    plyfs_fuse_mount_opts_t fopts;\n"
        "    plyfs_vfs_open_opts_init(&vopts);\n"
        "    plyfs_mount_opts_init(&mopts);\n"
        "    plyfs_fuse_mount_opts_init(&fopts);\n"
        "    printf(\"plyfs c11 abi=0x%08x layout=%uB caps=0x%llx\\n\", (unsigned)ver, (unsigned)layout.struct_size, (unsigned long long)layout.layer_capabilities);\n"
        "    return (lrc == PLYFS_OK && ver == PLYFS_ABI_VERSION_CURRENT && layout.abi_version == ver && layout.struct_size == sizeof(plyfs_vfs_abi_layout_t) && layout.layer_capabilities == caps && vopts.version == PLYFS_VFS_ABI_VERSION) ? 0 : 1;\n"
        "}\n"
    )
    add_executable(test_plyfs_c11
        "${CMAKE_CURRENT_BINARY_DIR}/plyfs_c11_check.c"
    )
    target_link_libraries(test_plyfs_c11 PRIVATE plyfs::plyfs)
    if(MSVC)
        target_compile_options(test_plyfs_c11 PRIVATE /TC /W4 /WX)
    else()
        target_compile_options(test_plyfs_c11 PRIVATE -Wall -Wextra -Werror)
    endif()
    set_target_properties(test_plyfs_c11 PROPERTIES
        C_STANDARD 11
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    add_test(NAME test_plyfs_c11 COMMAND test_plyfs_c11)

    add_executable(test_plyfs_slab4
        "${UNIONFS_ROOT}/tests/test_plyfs_slab4.cpp"
    )
    target_link_libraries(test_plyfs_slab4 PRIVATE plyfs::plyfs)
    add_test(NAME test_plyfs_slab4 COMMAND test_plyfs_slab4)

    add_executable(test_trust_boundary_guard
        tests/test_trust_boundary_guard.cpp
        src/runtime/security/trust_boundary_guard.cpp
    )
    target_include_directories(test_trust_boundary_guard PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
    )
    add_test(NAME test_trust_boundary_guard COMMAND test_trust_boundary_guard)

    add_executable(test_scanner_deflection
        tests/test_scanner_deflection.cpp
    )
    target_include_directories(test_scanner_deflection PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
    )
    if(MSVC)
        target_compile_options(test_scanner_deflection PRIVATE /W4 /WX)
    else()
        target_compile_options(test_scanner_deflection PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(NAME test_scanner_deflection COMMAND test_scanner_deflection)

    if(PLYFS_BUILD_SHARED AND EXISTS "${UNIONFS_ROOT}/cmake/generate_vfs_manifest.cmake")
        add_test(
            NAME test_plyfs_vfs_manifest_gen
            COMMAND "${CMAKE_COMMAND}"
                "-DLIB_PATH=$<TARGET_FILE:plyfs>"
                "-DVERSION=${PROJECT_VERSION}"
                "-DOUT_PATH=${CMAKE_CURRENT_BINARY_DIR}/plugins.d/plyfs.toml"
                "-P" "${UNIONFS_ROOT}/cmake/generate_vfs_manifest.cmake"
        )
    endif()
endif()

if(PLYFS_BUILD_BROKER)
    set(_plyfs_broker_sources
        "${UNIONFS_ROOT}/src/broker/broker_protocol.cpp"
        "${UNIONFS_ROOT}/src/broker/broker_core.cpp"
        "${UNIONFS_ROOT}/src/broker/broker_extension_policy.cpp"
    )
    if(WIN32)
        list(APPEND _plyfs_broker_sources
            "${UNIONFS_ROOT}/src/broker/broker_pipe_win.cpp"
            "${UNIONFS_ROOT}/src/broker/broker_extension_loader_win.cpp"
        )
    endif()
    add_library(plyfs-broker STATIC ${_plyfs_broker_sources})
    if(WIN32)
        target_link_libraries(plyfs-broker PUBLIC advapi32)
    endif()
    target_include_directories(plyfs-broker PUBLIC
        $<BUILD_INTERFACE:${UNIONFS_ROOT}/src>
        $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/broker>
    )
    if(MSVC)
        target_compile_options(plyfs-broker PRIVATE /W4 /WX)
    else()
        target_compile_options(plyfs-broker PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_library(plyfs::broker ALIAS plyfs-broker)

    if(WIN32)
        add_executable(plyfs-svc
            "${UNIONFS_ROOT}/src/broker/plyfs_svc_main.cpp"
        )
        target_link_libraries(plyfs-svc PRIVATE plyfs::broker advapi32)
        if(MSVC)
            target_compile_options(plyfs-svc PRIVATE /W4 /WX)
        else()
            target_compile_options(plyfs-svc PRIVATE -Wall -Wextra -Wpedantic -Werror)
            if(MINGW)
                target_link_options(plyfs-svc PRIVATE -static)
            endif()
        endif()
    endif()

    if(PLYFS_BUILD_TESTS)
        add_executable(test_plyfs_broker
            "${UNIONFS_ROOT}/tests/test_plyfs_broker.cpp"
        )
        target_link_libraries(test_plyfs_broker PRIVATE plyfs::broker)
        if(MSVC)
            target_compile_options(test_plyfs_broker PRIVATE /W4 /WX)
        else()
            target_compile_options(test_plyfs_broker PRIVATE -Wall -Wextra -Wpedantic -Werror)
        endif()
        add_test(NAME test_plyfs_broker COMMAND test_plyfs_broker)

        add_executable(test_plyfs_broker_policy
            "${UNIONFS_ROOT}/tests/test_plyfs_broker_policy.cpp"
        )
        target_link_libraries(test_plyfs_broker_policy PRIVATE plyfs::broker)
        if(MSVC)
            target_compile_options(test_plyfs_broker_policy PRIVATE /W4 /WX)
        else()
            target_compile_options(test_plyfs_broker_policy PRIVATE -Wall -Wextra -Wpedantic -Werror)
        endif()
        add_test(NAME test_plyfs_broker_policy COMMAND test_plyfs_broker_policy)

        if(WIN32)
            add_executable(test_plyfs_broker_pipe_win
                "${UNIONFS_ROOT}/tests/test_plyfs_broker_pipe_win.cpp"
            )
            target_link_libraries(test_plyfs_broker_pipe_win PRIVATE plyfs::broker)
            if(MSVC)
                target_compile_options(test_plyfs_broker_pipe_win PRIVATE /W4 /WX)
            else()
                target_compile_options(test_plyfs_broker_pipe_win PRIVATE -Wall -Wextra -Wpedantic -Werror)
            endif()
            add_test(NAME test_plyfs_broker_pipe_win COMMAND test_plyfs_broker_pipe_win)
        endif()
    endif()
endif()

option(PLYFS_BUILD_VSTREAM "Build VirtualStream recompression & virtual synthesis library" ON)
option(PLYFS_ENABLE_PREFLATE "Enable optional L2 preflate C-ABI codec bridge" OFF)
option(PLYFS_BUILD_VSTREAM_FUSE3_TEST "Build optional Linux FUSE3 live-mount E2E harness (links LGPL-2.1 libfuse3)" OFF)
set(PLYFS_PREFLATE_LIB "" CACHE FILEPATH "Optional path to preflate C-ABI library when PLYFS_ENABLE_PREFLATE=ON")

if(PLYFS_BUILD_VSTREAM)
    find_package(ZLIB QUIET)
    find_package(BZip2 QUIET)

    add_library(plyfs-vstream STATIC
        "${UNIONFS_ROOT}/src/vstream/vstream_recipe.cpp"
        "${UNIONFS_ROOT}/src/vstream/vstream_view.cpp"
        "${UNIONFS_ROOT}/src/vstream/zip_scanner.cpp"
        "${UNIONFS_ROOT}/src/vstream/stream_scanners.cpp"
        "${UNIONFS_ROOT}/src/vstream/vstream_backend.cpp"
        "${UNIONFS_ROOT}/src/vstream/vstream_container.cpp"
        "${UNIONFS_ROOT}/src/vstream/vstream_c.cpp"
    )
    target_include_directories(plyfs-vstream PUBLIC
        $<BUILD_INTERFACE:${UNIONFS_ROOT}/include>
        $<BUILD_INTERFACE:${UNIONFS_ROOT}/src>
        $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/vstream>
        $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/vfsbridge>
    )
    if(ZLIB_FOUND)
        target_link_libraries(plyfs-vstream PUBLIC ZLIB::ZLIB)
        target_compile_definitions(plyfs-vstream PUBLIC PLYFS_VSTREAM_HAS_ZLIB=1)
    endif()
    if(BZIP2_FOUND)
        target_link_libraries(plyfs-vstream PUBLIC BZip2::BZip2)
        target_compile_definitions(plyfs-vstream PUBLIC PLYFS_VSTREAM_HAS_BZIP2=1)
    elseif(UNIX)
        target_link_libraries(plyfs-vstream PUBLIC ${CMAKE_DL_LIBS})
    endif()
    if(PLYFS_ENABLE_PREFLATE AND PLYFS_PREFLATE_LIB)
        target_link_libraries(plyfs-vstream PUBLIC "${PLYFS_PREFLATE_LIB}")
        target_compile_definitions(plyfs-vstream PUBLIC PLYFS_VSTREAM_HAS_PREFLATE=1)
    endif()
    if(MSVC)
        target_compile_options(plyfs-vstream PRIVATE /W4 /WX)
    else()
        target_compile_options(plyfs-vstream PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_library(plyfs::vstream ALIAS plyfs-vstream)

    if(PLYFS_BUILD_SHARED)
        add_library(plyfs-vstream-shared SHARED
            "${UNIONFS_ROOT}/src/vstream/vstream_recipe.cpp"
            "${UNIONFS_ROOT}/src/vstream/vstream_view.cpp"
            "${UNIONFS_ROOT}/src/vstream/zip_scanner.cpp"
            "${UNIONFS_ROOT}/src/vstream/stream_scanners.cpp"
            "${UNIONFS_ROOT}/src/vstream/vstream_backend.cpp"
            "${UNIONFS_ROOT}/src/vstream/vstream_container.cpp"
            "${UNIONFS_ROOT}/src/vstream/vstream_c.cpp"
        )
        target_compile_definitions(plyfs-vstream-shared PRIVATE PLYFS_VSTREAM_BUILD_SHARED=1)
        set_target_properties(plyfs-vstream-shared PROPERTIES OUTPUT_NAME "plyfs_vstream")
        if(WIN32)
            set_target_properties(plyfs-vstream-shared PROPERTIES PREFIX "")
        endif()
        target_include_directories(plyfs-vstream-shared PUBLIC
            $<BUILD_INTERFACE:${UNIONFS_ROOT}/include>
            $<BUILD_INTERFACE:${UNIONFS_ROOT}/src>
            $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/vstream>
            $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/vfsbridge>
        )
        if(ZLIB_FOUND)
            target_link_libraries(plyfs-vstream-shared PUBLIC ZLIB::ZLIB)
            target_compile_definitions(plyfs-vstream-shared PUBLIC PLYFS_VSTREAM_HAS_ZLIB=1)
        endif()
        if(BZIP2_FOUND)
            target_link_libraries(plyfs-vstream-shared PUBLIC BZip2::BZip2)
            target_compile_definitions(plyfs-vstream-shared PUBLIC PLYFS_VSTREAM_HAS_BZIP2=1)
        elseif(UNIX)
            target_link_libraries(plyfs-vstream-shared PUBLIC ${CMAKE_DL_LIBS})
        endif()
        if(MSVC)
            target_compile_options(plyfs-vstream-shared PRIVATE /W4 /WX)
        else()
            target_compile_options(plyfs-vstream-shared PRIVATE -Wall -Wextra -Wpedantic -Werror)
        endif()

        if(PLYFS_INSTALL)
            install(FILES "${UNIONFS_ROOT}/include/plyfs/plyfs_vstream_c.h"
                DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs")
            install(TARGETS plyfs-vstream-shared
                RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
                LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
                ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
            )
            if(WIN32)
                set(_PLYFS_VSTREAM_INSTALL_SUBDIR "${CMAKE_INSTALL_BINDIR}")
            else()
                set(_PLYFS_VSTREAM_INSTALL_SUBDIR "${CMAKE_INSTALL_LIBDIR}")
            endif()
            set(_PLYFS_VSTREAM_VER "${PROJECT_VERSION}")
            if(DEFINED PLYFS_VERSION_OVERRIDE AND NOT "${PLYFS_VERSION_OVERRIDE}" STREQUAL "")
                set(_PLYFS_VSTREAM_VER "${PLYFS_VERSION_OVERRIDE}")
            endif()
            install(CODE "
                set(_vstream_prefix \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}\")
                set(_vstream_lib \"\${_vstream_prefix}/${_PLYFS_VSTREAM_INSTALL_SUBDIR}/$<TARGET_FILE_NAME:plyfs-vstream-shared>\")
                set(_vstream_out \"\${_vstream_prefix}/plugins.d/plyfs-vstream.toml\")
                execute_process(
                    COMMAND \"${CMAKE_COMMAND}\"
                        \"-DLIB_PATH=\${_vstream_lib}\"
                        \"-DVERSION=${_PLYFS_VSTREAM_VER}\"
                        \"-DOUT_PATH=\${_vstream_out}\"
                        -P \"${UNIONFS_ROOT}/cmake/generate_vstream_manifest.cmake\"
                    RESULT_VARIABLE _vstream_res
                )
                if(NOT _vstream_res EQUAL 0)
                    message(FATAL_ERROR \"Failed to generate plyfs-vstream.toml (rc=\${_vstream_res})\")
                endif()
            ")
        endif()
    endif()

    if(PLYFS_BUILD_TESTS)
        add_executable(test_plyfs_vstream
            "${UNIONFS_ROOT}/tests/test_plyfs_vstream.cpp"
        )
        target_link_libraries(test_plyfs_vstream PRIVATE plyfs::vstream)
        if(MSVC)
            target_compile_options(test_plyfs_vstream PRIVATE /W4 /WX)
        else()
            target_compile_options(test_plyfs_vstream PRIVATE -Wall -Wextra -Wpedantic -Werror)
        endif()
        add_test(NAME test_plyfs_vstream COMMAND test_plyfs_vstream)

        add_executable(test_plyfs_vstream_c11
            "${UNIONFS_ROOT}/tests/test_plyfs_vstream_c11.c"
        )
        target_link_libraries(test_plyfs_vstream_c11 PRIVATE plyfs::vstream)
        if(MSVC)
            target_compile_options(test_plyfs_vstream_c11 PRIVATE /TC /W4 /WX)
        else()
            target_compile_options(test_plyfs_vstream_c11 PRIVATE -Wall -Wextra -Wpedantic -Werror)
        endif()
        set_target_properties(test_plyfs_vstream_c11 PROPERTIES
            C_STANDARD 11
            C_STANDARD_REQUIRED ON
            C_EXTENSIONS OFF
        )
        add_test(NAME test_plyfs_vstream_c11 COMMAND test_plyfs_vstream_c11)

        if(PLYFS_BUILD_SHARED)
            add_test(
                NAME test_plyfs_vstream_manifest_gen
                COMMAND "${CMAKE_COMMAND}"
                    "-DLIB_PATH=$<TARGET_FILE:plyfs-vstream-shared>"
                    "-DVERSION=${PROJECT_VERSION}"
                    "-DOUT_PATH=${CMAKE_CURRENT_BINARY_DIR}/test_plugins.d/plyfs-vstream.toml"
                    -P "${UNIONFS_ROOT}/cmake/generate_vstream_manifest.cmake"
            )
        endif()

        add_executable(test_plyfs_vstream_slab
            "${UNIONFS_ROOT}/tests/test_plyfs_vstream_slab.cpp"
            "${UNIONFS_ROOT}/src/unionfs/slab_backend.cpp"
        )
        target_link_libraries(test_plyfs_vstream_slab PRIVATE plyfs::vstream)
        if(NOT WIN32)
            target_link_libraries(test_plyfs_vstream_slab PRIVATE Threads::Threads)
        endif()
        target_compile_definitions(test_plyfs_vstream_slab PRIVATE
            PLYFS_SLAB_STANDALONE=1
            PLYFS_HAVE_SLAB_BACKEND=1
        )
        set(_plyfs_osx_universal OFF)
        if(APPLE AND CMAKE_OSX_ARCHITECTURES)
            list(LENGTH CMAKE_OSX_ARCHITECTURES _plyfs_osx_arch_count)
            if(_plyfs_osx_arch_count GREATER 1)
                set(_plyfs_osx_universal ON)
            endif()
        endif()
        if(NOT _plyfs_osx_universal)
            find_package(PkgConfig QUIET)
            if(PkgConfig_FOUND)
                pkg_check_modules(VSTREAM_SLAB_LZ4 QUIET IMPORTED_TARGET liblz4)
            endif()
        endif()
        if(VSTREAM_SLAB_LZ4_FOUND)
            target_compile_definitions(test_plyfs_vstream_slab PRIVATE PLYFS_HAVE_LZ4=1)
            target_link_libraries(test_plyfs_vstream_slab PRIVATE PkgConfig::VSTREAM_SLAB_LZ4)
        endif()
        if(MSVC)
            target_compile_options(test_plyfs_vstream_slab PRIVATE /W4)
        else()
            target_compile_options(test_plyfs_vstream_slab PRIVATE -Wall -Wextra -Wno-unused-parameter)
        endif()
        add_test(NAME test_plyfs_vstream_slab COMMAND test_plyfs_vstream_slab)

        if(PLYFS_BUILD_VSTREAM_FUSE3_TEST AND UNIX AND NOT APPLE)
            find_package(PkgConfig QUIET)
            if(PkgConfig_FOUND)
                pkg_check_modules(FUSE3 QUIET fuse3)
            endif()
            if(FUSE3_FOUND)
                add_executable(test_plyfs_vstream_fuse3
                    "${UNIONFS_ROOT}/tests/test_plyfs_vstream_fuse3.cpp"
                    "${UNIONFS_ROOT}/src/unionfs/slab_backend.cpp"
                )
                target_include_directories(test_plyfs_vstream_fuse3 PRIVATE ${FUSE3_INCLUDE_DIRS})
                target_link_libraries(test_plyfs_vstream_fuse3 PRIVATE plyfs::vstream Threads::Threads ${FUSE3_LIBRARIES})
                target_compile_definitions(test_plyfs_vstream_fuse3 PRIVATE
                    PLYFS_SLAB_STANDALONE=1
                    PLYFS_HAVE_SLAB_BACKEND=1
                )
                if(VSTREAM_SLAB_LZ4_FOUND)
                    target_compile_definitions(test_plyfs_vstream_fuse3 PRIVATE PLYFS_HAVE_LZ4=1)
                    target_link_libraries(test_plyfs_vstream_fuse3 PRIVATE PkgConfig::VSTREAM_SLAB_LZ4)
                endif()
                target_compile_options(test_plyfs_vstream_fuse3 PRIVATE -Wall -Wextra -Wno-unused-parameter)
            endif()
        endif()
    endif()
endif()

option(PLYFS_BUILD_CAS "Build unified pure-MIT Slab/Merkle + CAS io_uring + PLYIDX02 C11 data-plane DSO" ON)
if(PLYFS_BUILD_CAS AND PLYFS_BUILD_SHARED)
    add_library(plyfs-cas-shared SHARED
        "${UNIONFS_ROOT}/src/env/env_common.cpp"
        "${UNIONFS_ROOT}/src/env/env_cas.cpp"
        "${UNIONFS_ROOT}/src/env/env_cas_io.cpp"
        "${UNIONFS_ROOT}/src/env/env_slab_merkle.cpp"
        "${UNIONFS_ROOT}/src/env/env_idx02_c.cpp"
        "${UNIONFS_ROOT}/src/env/env_cas_abi_c.cpp"
    )
    target_compile_definitions(plyfs-cas-shared PRIVATE PLYFS_CAS_BUILD_SHARED=1)
    set_target_properties(plyfs-cas-shared PROPERTIES
        OUTPUT_NAME "plyfs_cas"
        WINDOWS_EXPORT_ALL_SYMBOLS ON
    )
    if(WIN32)
        set_target_properties(plyfs-cas-shared PROPERTIES PREFIX "")
    endif()
    target_include_directories(plyfs-cas-shared PUBLIC
        $<BUILD_INTERFACE:${UNIONFS_ROOT}/include>
        $<BUILD_INTERFACE:${UNIONFS_ROOT}/src/env>
    )
    if(WIN32)
        target_link_libraries(plyfs-cas-shared PUBLIC ws2_32)
    else()
        target_link_libraries(plyfs-cas-shared PUBLIC Threads::Threads)
    endif()
    if(MSVC)
        target_compile_options(plyfs-cas-shared PRIVATE /W4)
    else()
        target_compile_options(plyfs-cas-shared PRIVATE -Wall -Wextra -Wno-unused-parameter)
    endif()
    add_library(plyfs::cas ALIAS plyfs-cas-shared)

    if(PLYFS_INSTALL)
        install(FILES
            "${UNIONFS_ROOT}/include/plyfs/plyfs_cas_abi_c.h"
            "${UNIONFS_ROOT}/include/plyfs/plyfs_slab_merkle_c.h"
            "${UNIONFS_ROOT}/include/plyfs/plyfs_cas_io_c.h"
            "${UNIONFS_ROOT}/include/plyfs/plyidx02_c.h"
            DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs"
        )
        install(TARGETS plyfs-cas-shared
            RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
            LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
            ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        )
        if(EXISTS "${UNIONFS_ROOT}/cmake/generate_cas_manifest.cmake")
            if(WIN32)
                set(_PLYFS_CAS_INSTALL_SUBDIR "${CMAKE_INSTALL_BINDIR}")
            else()
                set(_PLYFS_CAS_INSTALL_SUBDIR "${CMAKE_INSTALL_LIBDIR}")
            endif()
            set(_PLYFS_CAS_VER "${PROJECT_VERSION}")
            if(DEFINED PLYFS_VERSION_OVERRIDE AND NOT "${PLYFS_VERSION_OVERRIDE}" STREQUAL "")
                set(_PLYFS_CAS_VER "${PLYFS_VERSION_OVERRIDE}")
            endif()
            install(CODE "
                set(_cas_prefix \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}\")
                set(_cas_lib \"\${_cas_prefix}/${_PLYFS_CAS_INSTALL_SUBDIR}/$<TARGET_FILE_NAME:plyfs-cas-shared>\")
                set(_cas_out \"\${_cas_prefix}/plugins.d/plyfs-cas.toml\")
                execute_process(
                    COMMAND \"${CMAKE_COMMAND}\"
                        \"-DLIB_PATH=\${_cas_lib}\"
                        \"-DVERSION=${_PLYFS_CAS_VER}\"
                        \"-DOUT_PATH=\${_cas_out}\"
                        -P \"${UNIONFS_ROOT}/cmake/generate_cas_manifest.cmake\"
                    RESULT_VARIABLE _cas_res
                )
                if(NOT _cas_res EQUAL 0)
                    message(FATAL_ERROR \"Failed to generate plyfs-cas.toml (rc=\${_cas_res})\")
                endif()
            ")
        endif()
    endif()

    if(PLYFS_BUILD_TESTS)
        add_executable(test_plyfs_cas_c11
            "${UNIONFS_ROOT}/tests/test_plyfs_cas_c11.c"
        )
        target_link_libraries(test_plyfs_cas_c11 PRIVATE plyfs::cas)
        if(MSVC)
            target_compile_options(test_plyfs_cas_c11 PRIVATE /TC /W4 /WX)
        else()
            target_compile_options(test_plyfs_cas_c11 PRIVATE -Wall -Wextra -Wpedantic -Werror)
        endif()
        set_target_properties(test_plyfs_cas_c11 PROPERTIES
            C_STANDARD 11
            C_STANDARD_REQUIRED ON
            C_EXTENSIONS OFF
        )
        add_test(NAME test_plyfs_cas_c11 COMMAND test_plyfs_cas_c11)

        if(EXISTS "${UNIONFS_ROOT}/cmake/generate_cas_manifest.cmake")
            add_test(
                NAME test_plyfs_cas_manifest_gen
                COMMAND "${CMAKE_COMMAND}"
                    "-DLIB_PATH=$<TARGET_FILE:plyfs-cas-shared>"
                    "-DVERSION=${PROJECT_VERSION}"
                    "-DOUT_PATH=${CMAKE_CURRENT_BINARY_DIR}/test_plugins.d/plyfs-cas.toml"
                    -P "${UNIONFS_ROOT}/cmake/generate_cas_manifest.cmake"
            )
        endif()
    endif()
endif()
