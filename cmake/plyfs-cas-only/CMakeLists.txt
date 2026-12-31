cmake_minimum_required(VERSION 3.16)

project(plyfs_cas
    VERSION 0.7.0
    LANGUAGES C CXX
)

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

get_filename_component(UNIONFS_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)

option(PLYFS_CAS_INSTALL "Install libplyfs_cas DSO and C11 headers" ON)
option(PLYFS_CAS_INSTALL_MANIFEST "Generate plugins.d/plyfs-cas.toml during cmake --install" ON)
option(PLYFS_CAS_STATIC_RUNTIME "Link libgcc/libstdc++ statically into libplyfs_cas DSO" OFF)
set(PLYFS_VERSION_OVERRIDE "" CACHE STRING "Optional release version override for plugins.d manifest")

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
    target_link_libraries(plyfs-cas-shared PRIVATE ws2_32)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(plyfs-cas-shared PRIVATE Threads::Threads)
endif()
if(PLYFS_CAS_STATIC_RUNTIME AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
    target_link_options(plyfs-cas-shared PRIVATE -static-libgcc -static-libstdc++)
endif()
if(MSVC)
    target_compile_options(plyfs-cas-shared PRIVATE /W4)
else()
    target_compile_options(plyfs-cas-shared PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

include(GNUInstallDirs)
if(PLYFS_CAS_INSTALL)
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
    if(PLYFS_CAS_INSTALL_MANIFEST)
        if(WIN32)
            set(_PLYFS_CAS_INSTALL_SUBDIR "${CMAKE_INSTALL_BINDIR}")
        else()
            set(_PLYFS_CAS_INSTALL_SUBDIR "${CMAKE_INSTALL_LIBDIR}")
        endif()
        set(_PLYFS_CAS_VER "${PROJECT_VERSION}")
        if(NOT "${PLYFS_VERSION_OVERRIDE}" STREQUAL "")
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
