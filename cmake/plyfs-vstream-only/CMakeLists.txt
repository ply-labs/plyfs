cmake_minimum_required(VERSION 3.16)

project(plyfs_vstream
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

option(PLYFS_VSTREAM_INSTALL "Install libplyfs_vstream DSO and C11 header" ON)
option(PLYFS_VSTREAM_INSTALL_MANIFEST "Generate plugins.d/plyfs-vstream.toml during cmake --install" ON)
option(PLYFS_VSTREAM_STATIC_RUNTIME "Link libgcc/libstdc++ statically into libplyfs_vstream DSO" OFF)
set(PLYFS_VERSION_OVERRIDE "" CACHE STRING "Optional release version override for plugins.d manifest")

find_package(ZLIB QUIET)
find_package(BZip2 QUIET)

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
    target_link_libraries(plyfs-vstream-shared PRIVATE ZLIB::ZLIB)
    target_compile_definitions(plyfs-vstream-shared PRIVATE PLYFS_VSTREAM_HAS_ZLIB=1)
endif()
if(BZIP2_FOUND)
    target_link_libraries(plyfs-vstream-shared PRIVATE BZip2::BZip2)
    target_compile_definitions(plyfs-vstream-shared PRIVATE PLYFS_VSTREAM_HAS_BZIP2=1)
elseif(UNIX)
    target_link_libraries(plyfs-vstream-shared PRIVATE ${CMAKE_DL_LIBS})
endif()
if(PLYFS_VSTREAM_STATIC_RUNTIME AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
    target_link_options(plyfs-vstream-shared PRIVATE -static-libgcc -static-libstdc++)
endif()
if(MSVC)
    target_compile_options(plyfs-vstream-shared PRIVATE /W4 /WX)
else()
    target_compile_options(plyfs-vstream-shared PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

include(GNUInstallDirs)
if(PLYFS_VSTREAM_INSTALL)
    install(FILES "${UNIONFS_ROOT}/include/plyfs/plyfs_vstream_c.h"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/plyfs")
    install(TARGETS plyfs-vstream-shared
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
        LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    )
    if(PLYFS_VSTREAM_INSTALL_MANIFEST)
        if(WIN32)
            set(_PLYFS_VSTREAM_INSTALL_SUBDIR "${CMAKE_INSTALL_BINDIR}")
        else()
            set(_PLYFS_VSTREAM_INSTALL_SUBDIR "${CMAKE_INSTALL_LIBDIR}")
        endif()
        set(_PLYFS_VSTREAM_VER "${PROJECT_VERSION}")
        if(NOT "${PLYFS_VERSION_OVERRIDE}" STREQUAL "")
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
