#pragma once

#include <cctype>
#include <cstddef>
#include <cstdint>
#include <string_view>

#if defined(__linux__)
#include <cstdio>
#endif

namespace plyfs::security {

/// Remote backend read and scanner-deflection policy (pure MIT, cross-platform).
/// Shared across HTTP-Range, rclone-backend, and torrent-backend mounts to prevent
/// OS background indexers, antivirus scanners, and shell metadata probes from
/// triggering unbounded remote reads or disk-cache hydration storms.
struct RemoteReadPolicy {
    bool deflect_junk_probes = true;
    bool deflect_scanner_processes = true;
    uint32_t read_timeout_ms = 15000;
    double junk_negative_ttl_sec = 60.0;
};

inline constexpr uint32_t kDefaultRemoteReadTimeoutMs = 15000;
inline constexpr uint32_t kMinRemoteReadTimeoutMs = 500;
inline constexpr uint32_t kMaxRemoteReadTimeoutMs = 300000;

inline constexpr uint32_t clamp_remote_read_timeout_ms(uint32_t ms) noexcept
{
    if (ms == 0) return kDefaultRemoteReadTimeoutMs;
    if (ms < kMinRemoteReadTimeoutMs) return kMinRemoteReadTimeoutMs;
    if (ms > kMaxRemoteReadTimeoutMs) return kMaxRemoteReadTimeoutMs;
    return ms;
}

namespace detail {

inline constexpr char ascii_lower(char c) noexcept
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

inline bool equals_ci(std::string_view a, std::string_view b) noexcept
{
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) return false;
    }
    return true;
}

inline bool starts_with_ci(std::string_view text, std::string_view prefix) noexcept
{
    if (text.size() < prefix.size()) return false;
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        if (ascii_lower(text[i]) != ascii_lower(prefix[i])) return false;
    }
    return true;
}

inline std::string_view extract_basename(std::string_view path) noexcept
{
    while (!path.empty() &&
           (path.back() == '\n' || path.back() == '\r' ||
            path.back() == ' ' || path.back() == '\t')) {
        path.remove_suffix(1);
    }
    const std::size_t pos = path.find_last_of("/\\");
    if (pos == std::string_view::npos) return path;
    return path.substr(pos + 1);
}

} // namespace detail

/// Returns true if `name_or_path` is a known OS shell/indexer/thumbnail metadata
/// probe that should be negatively short-circuited on remote read-only mounts.
inline bool is_remote_junk_probe_name(std::string_view name_or_path) noexcept
{
    const std::string_view base = detail::extract_basename(name_or_path);
    if (base.empty()) return false;

    // macOS AppleDouble resource fork probes (e.g. "._movie.mkv")
    if (base.size() > 2 && base[0] == '.' && base[1] == '_') {
        return true;
    }

    static constexpr std::string_view kJunkNames[] = {
        // Windows Explorer / Shell / Thumbnailer
        "desktop.ini",
        "autorun.inf",
        "thumbs.db",
        "ehthumbs.db",
        "ehthumbs_vista.db",
        "folder.jpg",
        "albumartsmall.jpg",
        "iconcache.db",
        // macOS Finder / Spotlight
        ".ds_store",
        ".metadata_never_index",
        ".spotlight-v100",
        ".fseventsd",
        ".trashes",
        ".temporaryitems",
        // Linux Desktop / Indexer markers
        ".directory",
        ".nomedia",
    };

    for (const std::string_view junk : kJunkNames) {
        if (detail::equals_ci(base, junk)) {
            return true;
        }
    }
    return false;
}

/// Returns true if `process_name` matches a known OS background antivirus,
/// desktop search indexer, or thumbnailer process that should be deflected from
/// triggering cold remote data reads.
inline bool is_known_scanner_process_name(std::string_view process_name) noexcept
{
    const std::string_view base = detail::extract_basename(process_name);
    if (base.empty()) return false;

    // Linux /proc/<pid>/comm truncates task names at 15 characters
    // (e.g. "tracker-miner-fs-3" -> "tracker-miner-f").
    if (detail::starts_with_ci(base, "tracker-miner") ||
        detail::starts_with_ci(base, "tracker-extract") ||
        detail::starts_with_ci(base, "baloo_file")) {
        return true;
    }

    static constexpr std::string_view kScannerNames[] = {
        // Windows Defender / Search Indexer / Shell Thumbnail Host
        "msmpeng.exe",
        "mpcmdrun.exe",
        "searchprotocolhost.exe",
        "searchindexer.exe",
        "searchfilterhost.exe",
        "dllhost.exe",
        "tiworker.exe",
        // Linux Desktop / Filesystem Indexers
        "localsearch-3",
        "updatedb",
        "updatedb.mlocate",
        "updatedb.plocate",
        "mlocate",
        "recollindex",
    };

    for (const std::string_view scanner : kScannerNames) {
        if (detail::equals_ci(base, scanner)) {
            return true;
        }
    }
    return false;
}

#if defined(__linux__)
/// Inspects `/proc/<pid>/comm` on Linux to check whether the requesting PID
/// belongs to a known background indexer/scanner process.
inline bool is_scanner_pid_linux(int pid) noexcept
{
    if (pid <= 0) return false;
    char path[64];
    const int n = std::snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    if (n <= 0 || static_cast<std::size_t>(n) >= sizeof(path)) return false;
    std::FILE *fp = std::fopen(path, "rb");
    if (!fp) return false;
    char buf[64];
    const std::size_t got = std::fread(buf, 1, sizeof(buf) - 1, fp);
    std::fclose(fp);
    if (got == 0) return false;
    buf[got] = '\0';
    return is_known_scanner_process_name(std::string_view(buf, got));
}
#else
inline bool is_scanner_pid_linux(int) noexcept
{
    return false;
}
#endif

} // namespace plyfs::security
