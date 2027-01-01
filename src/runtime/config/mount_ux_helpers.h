#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

namespace plyfs::ux {

struct ActiveMountEntry {
    std::string mount_id;
    std::string request_key;
    uint32_t state = 0;
    std::string lifetime;    // "temporary" | "persistent"
    std::string source;
    std::string mount_point;
};

inline std::string trim_ascii_and_quotes(std::string s) {
    auto is_ws = [](unsigned char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    };
    while (!s.empty() && is_ws(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    while (!s.empty() && is_ws(static_cast<unsigned char>(s.back()))) s.pop_back();
    if (s.size() >= 2 &&
        ((s.front() == '"' && s.back() == '"') ||
         (s.front() == '\'' && s.back() == '\''))) {
        s = s.substr(1, s.size() - 2);
        while (!s.empty() && is_ws(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
        while (!s.empty() && is_ws(static_cast<unsigned char>(s.back()))) s.pop_back();
    }
    return s;
}

inline std::string to_ascii_lower(std::string s) {
    for (char &c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

inline bool starts_with_ci(const std::string &s, const char *prefix) {
    size_t i = 0;
    while (prefix[i] != '\0') {
        if (i >= s.size()) return false;
        unsigned char a = static_cast<unsigned char>(s[i]);
        unsigned char b = static_cast<unsigned char>(prefix[i]);
        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b - 'A' + 'a');
        if (a != b) return false;
        ++i;
    }
    return true;
}

inline bool ends_with_ci(const std::string &s, const char *suffix) {
    size_t slen = 0;
    while (suffix[slen] != '\0') ++slen;
    if (s.size() < slen) return false;
    const size_t off = s.size() - slen;
    for (size_t i = 0; i < slen; ++i) {
        unsigned char a = static_cast<unsigned char>(s[off + i]);
        unsigned char b = static_cast<unsigned char>(suffix[i]);
        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

inline bool is_http_url_utf8(const std::string &raw) {
    const std::string s = trim_ascii_and_quotes(raw);
    return starts_with_ci(s, "http://") || starts_with_ci(s, "https://");
}

inline bool is_remote_url_utf8(const std::string &raw) {
    const std::string s = trim_ascii_and_quotes(raw);
    return starts_with_ci(s, "http://") ||
           starts_with_ci(s, "https://") ||
           starts_with_ci(s, "s3://") ||
           starts_with_ci(s, "sftp://") ||
           starts_with_ci(s, "dav://") ||
           starts_with_ci(s, "davs://") ||
           starts_with_ci(s, "webdav://") ||
           starts_with_ci(s, "webdavs://") ||
           starts_with_ci(s, "ftp://") ||
           starts_with_ci(s, "rclone://") ||
           starts_with_ci(s, "torrent://") ||
           starts_with_ci(s, "magnet:") ||
           starts_with_ci(s, "fusewire://");
}

inline bool needs_allow_remote_flag_utf8(const std::string &raw) {
    const std::string s = trim_ascii_and_quotes(raw);
    return starts_with_ci(s, "http://") ||
           starts_with_ci(s, "https://") ||
           starts_with_ci(s, "s3://") ||
           starts_with_ci(s, "dav://") ||
           starts_with_ci(s, "davs://") ||
           starts_with_ci(s, "webdav://") ||
           starts_with_ci(s, "webdavs://") ||
           starts_with_ci(s, "ftp://") ||
           starts_with_ci(s, "rclone://") ||
           starts_with_ci(s, "torrent://") ||
           starts_with_ci(s, "magnet:");
}

inline bool looks_like_local_path_utf8(const std::string &raw) {
    const std::string s = trim_ascii_and_quotes(raw);
    if (s.size() < 3) return false;
    const bool drive_path =
        ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) &&
        s[1] == ':' && (s[2] == '\\' || s[2] == '/');
    const bool unc_path = (s[0] == '\\' && s[1] == '\\' && s.size() >= 5);
    return drive_path || unc_path;
}

inline bool looks_like_mountable_source_utf8(const std::string &raw) {
    const std::string s = trim_ascii_and_quotes(raw);
    if (s.empty() || s.find('\n') != std::string::npos || s.find('\r') != std::string::npos) {
        return false;
    }
    return is_remote_url_utf8(s) || looks_like_local_path_utf8(s);
}

// Redact `scheme://user:secret@host/...` -> `scheme://user:***@host/...`
// so credentials are never echoed in UI lists, error dialogs, or logs.
inline std::string redact_source_credentials_utf8(const std::string &raw) {
    const size_t scheme_pos = raw.find("://");
    if (scheme_pos == std::string::npos) return raw;
    const size_t auth_start = scheme_pos + 3;
    const size_t slash_pos = raw.find_first_of("/?#", auth_start);
    const size_t auth_end = (slash_pos == std::string::npos) ? raw.size() : slash_pos;
    const size_t at_pos = raw.rfind('@', auth_end - 1);
    if (at_pos == std::string::npos || at_pos < auth_start) return raw;
    const size_t colon_pos = raw.find(':', auth_start);
    if (colon_pos == std::string::npos || colon_pos >= at_pos) return raw;
    return raw.substr(0, colon_pos + 1) + "***" + raw.substr(at_pos);
}

// Derive a clean Windows-safe folder name from any URL or local file path.
inline std::string derive_mount_folder_name_utf8(const std::string &raw) {
    std::string s = trim_ascii_and_quotes(raw);
    if (s.empty()) return "plyfs-mount";

    // Strip query string and fragment for URLs; strip #fragment for local paths.
    if (is_remote_url_utf8(s)) {
        const size_t cut = s.find_first_of("?#");
        if (cut != std::string::npos) s.resize(cut);
        while (!s.empty() && s.back() == '/') s.pop_back();
        const size_t scheme_pos = s.find("://");
        const size_t after_scheme = (scheme_pos == std::string::npos) ? 0 : (scheme_pos + 3);
        const size_t last_slash = s.find_last_of('/');
        if (last_slash != std::string::npos && last_slash >= after_scheme && last_slash + 1 < s.size()) {
            s = s.substr(last_slash + 1);
        } else {
            // Host-only URL like sftp://user@devbox:22
            s = s.substr(after_scheme);
            const size_t at = s.rfind('@');
            if (at != std::string::npos) s = s.substr(at + 1);
            const size_t colon = s.find(':');
            if (colon != std::string::npos) s.resize(colon);
        }
    } else {
        const size_t hash = s.find('#');
        if (hash != std::string::npos) s.resize(hash);
        while (s.size() > 3 && (s.back() == '\\' || s.back() == '/')) s.pop_back();
        const size_t sep = s.find_last_of("\\/");
        if (sep != std::string::npos && sep + 1 < s.size()) {
            s = s.substr(sep + 1);
        }
    }

    // Strip known compound & single archive/image extensions.
    static constexpr const char *kCompoundExts[] = {
        ".tar.gz", ".tar.zst", ".tar.xz", ".tar.bz2", ".tar.lz4"
    };
    bool stripped = false;
    for (const char *ext : kCompoundExts) {
        if (ends_with_ci(s, ext) && s.size() > std::string(ext).size()) {
            s.resize(s.size() - std::string(ext).size());
            stripped = true;
            break;
        }
    }
    if (!stripped) {
        static constexpr const char *kSingleExts[] = {
            ".zip", ".tar", ".tgz", ".txz", ".tbz2", ".tzst", ".7z", ".rar",
            ".iso", ".udf", ".wim", ".esd", ".qcow2", ".vhd", ".vhdx", ".dmg",
            ".img", ".raw", ".ext2", ".ext4", ".squashfs", ".erofs", ".asar", ".dwarfs"
        };
        for (const char *ext : kSingleExts) {
            if (ends_with_ci(s, ext) && s.size() > std::string(ext).size()) {
                s.resize(s.size() - std::string(ext).size());
                break;
            }
        }
    }

    // Sanitize Windows-illegal filename characters.
    std::string clean;
    clean.reserve(s.size());
    for (unsigned char c : s) {
        if (c < 32 || c == '<' || c == '>' || c == ':' || c == '"' ||
            c == '/' || c == '\\' || c == '|' || c == '?' || c == '*') {
            clean.push_back('_');
        } else {
            clean.push_back(static_cast<char>(c));
        }
    }
    while (!clean.empty() && (clean.back() == '.' || clean.back() == ' ')) clean.pop_back();
    while (!clean.empty() && clean.front() == ' ') clean.erase(clean.begin());
    if (clean.empty() || clean == "." || clean == "..") return "plyfs-mount";
    if (clean.size() > 80) clean.resize(80);
    return clean;
}

inline std::string normalize_win_path_lower_utf8(std::string p) {
    for (char &c : p) {
        if (c == '/') c = '\\';
        else if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    while (p.size() > 3 && p.back() == '\\') {
        p.pop_back();
    }
    return p;
}

inline std::string strip_source_fragment_utf8(const std::string &src) {
    const size_t hash = src.find('#');
    if (hash == std::string::npos) return src;
    return src.substr(0, hash);
}

inline std::string parent_dir_utf8(const std::string &raw_path) {
    std::string p = normalize_win_path_lower_utf8(raw_path);
    if (p.size() <= 3) return {};
    const size_t sep = p.find_last_of('\\');
    if (sep == std::string::npos || sep == 0) return {};
    if (sep == 2 && p[1] == ':') {
        return p.substr(0, 3);  // Keep drive root like "d:\"
    }
    return p.substr(0, sep);
}

inline std::vector<ActiveMountEntry> parse_active_mounts_tsv(const std::string &content) {
    std::vector<ActiveMountEntry> out;
    size_t pos = 0;
    while (pos < content.size()) {
        size_t eol = content.find('\n', pos);
        if (eol == std::string::npos) eol = content.size();
        std::string line = content.substr(pos, eol - pos);
        pos = (eol < content.size()) ? eol + 1 : content.size();
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
            line.pop_back();
        }
        if (line.empty() || line[0] == '#') continue;

        std::vector<std::string> cols;
        size_t cstart = 0;
        for (;;) {
            const size_t tab = line.find('\t', cstart);
            if (tab == std::string::npos) {
                cols.push_back(line.substr(cstart));
                break;
            }
            cols.push_back(line.substr(cstart, tab - cstart));
            cstart = tab + 1;
        }
        if (cols.size() < 6) continue;
        if (cols[0].empty() || cols[5].empty()) continue;

        ActiveMountEntry e;
        e.mount_id = std::move(cols[0]);
        e.request_key = std::move(cols[1]);
        e.state = static_cast<uint32_t>(std::strtoul(cols[2].c_str(), nullptr, 10));
        e.lifetime = std::move(cols[3]);
        e.source = std::move(cols[4]);
        e.mount_point = std::move(cols[5]);
        out.push_back(std::move(e));
    }
    return out;
}

inline bool source_matches_utf8(const std::string &entry_source,
                                const std::string &query_norm_lower) {
    if (entry_source.empty() || query_norm_lower.empty()) return false;
    if (normalize_win_path_lower_utf8(entry_source) == query_norm_lower) {
        return true;
    }
    const std::string base = strip_source_fragment_utf8(entry_source);
    if (base.size() != entry_source.size() &&
        normalize_win_path_lower_utf8(base) == query_norm_lower) {
        return true;
    }
    return false;
}

// Find an existing active sibling mount for `source_utf8` (i.e. mounted in the
// same parent directory as `source_utf8`). Used by `--mount-adjacent` to keep
// repeated clicks idempotent instead of creating `foo`, `foo (mounted)`, ...
inline std::string find_existing_adjacent_mount(
    const std::vector<ActiveMountEntry> &active,
    const std::string &source_utf8) {
    if (source_utf8.empty()) return {};
    const std::string norm_src = normalize_win_path_lower_utf8(source_utf8);
    const std::string src_parent = parent_dir_utf8(source_utf8);
    if (src_parent.empty()) return {};

    for (const auto &e : active) {
        if (e.mount_point.empty()) continue;
        if (!source_matches_utf8(e.source, norm_src)) continue;
        if (parent_dir_utf8(e.mount_point) == src_parent) {
            return e.mount_point;
        }
    }
    return {};
}

// Find an existing active mount for `source_utf8` inside a specific parent directory.
inline std::string find_existing_mount_in_parent(
    const std::vector<ActiveMountEntry> &active,
    const std::string &source_utf8,
    const std::string &parent_dir) {
    if (source_utf8.empty() || parent_dir.empty()) return {};
    const std::string norm_src = normalize_win_path_lower_utf8(source_utf8);
    const std::string norm_parent = normalize_win_path_lower_utf8(parent_dir);
    for (const auto &e : active) {
        if (e.mount_point.empty()) continue;
        if (!source_matches_utf8(e.source, norm_src)) continue;
        if (parent_dir_utf8(e.mount_point) == norm_parent) {
            return e.mount_point;
        }
    }
    return {};
}

// Find all active mounts whose source (or base path before '#') matches `source_utf8`.
inline std::vector<ActiveMountEntry> find_active_mounts_for_source(
    const std::vector<ActiveMountEntry> &active,
    const std::string &source_utf8) {
    std::vector<ActiveMountEntry> out;
    if (source_utf8.empty()) return out;
    const std::string norm_src = normalize_win_path_lower_utf8(source_utf8);
    for (const auto &e : active) {
        if (source_matches_utf8(e.source, norm_src)) {
            out.push_back(e);
        }
    }
    return out;
}

// Match active mounts by mount point, source path (exact or base before '#'),
// or mount_id hex prefix (6..32 chars).
inline std::vector<ActiveMountEntry> find_matching_mounts(
    const std::vector<ActiveMountEntry> &active,
    const std::string &target_utf8) {
    std::vector<ActiveMountEntry> out;
    if (target_utf8.empty()) return out;
    const std::string target_path_norm = normalize_win_path_lower_utf8(target_utf8);
    const std::string target_lower = to_ascii_lower(target_utf8);

    for (const auto &e : active) {
        const bool mp_hit = !e.mount_point.empty() &&
                            normalize_win_path_lower_utf8(e.mount_point) == target_path_norm;
        const bool src_hit = source_matches_utf8(e.source, target_path_norm);
        const bool prefix_hit = target_lower.size() >= 6 && target_lower.size() <= 32 &&
                                e.mount_id.rfind(target_lower, 0) == 0;
        if (mp_hit || src_hit || prefix_hit) {
            out.push_back(e);
        }
    }
    return out;
}

inline std::string short_mount_id(const std::string &mount_id) {
    return mount_id.size() > 8 ? mount_id.substr(0, 8) : mount_id;
}

inline std::string format_multi_match_cli_error(
    const std::string &cli_name,
    const std::string &command,
    const std::string &target_utf8,
    const std::vector<ActiveMountEntry> &matches,
    bool zh) {
    std::string out;
    if (zh) {
        out += cli_name + ": " + command + " 目标匹配到多个挂载（" +
               std::to_string(matches.size()) + " 个）：\n";
    } else {
        out += cli_name + ": " + command + " target matches multiple mounts (" +
               std::to_string(matches.size()) + "):\n";
    }
    for (size_t i = 0; i < matches.size(); ++i) {
        const auto &m = matches[i];
        const std::string lt = m.lifetime.empty() ? "temporary" : m.lifetime;
        out += "  " + std::to_string(i + 1) + ". [" + short_mount_id(m.mount_id) +
               "] (" + lt + ") " + m.mount_point + "\n";
    }
    if (zh) {
        out += "请指定具体挂载目录或完整 mount-id，或追加 `--all` 一次性卸载全部匹配挂载：\n"
               "  " + cli_name + " " + command + " --all \"" + target_utf8 + "\"\n";
    } else {
        out += "Specify a mount point or full mount-id, or pass `--all` to unmount all matches:\n"
               "  " + cli_name + " " + command + " --all \"" + target_utf8 + "\"\n";
    }
    return out;
}

inline std::string format_multi_mount_dialog_body(
    const std::vector<ActiveMountEntry> &matches,
    bool zh) {
    std::string out;
    constexpr size_t kMaxShown = 12;
    const size_t shown = std::min(matches.size(), kMaxShown);
    for (size_t i = 0; i < shown; ++i) {
        const auto &m = matches[i];
        const bool is_persistent = (m.lifetime == "persistent");
        const char *tag = zh
            ? (is_persistent ? "固定" : "临时")
            : (is_persistent ? "persistent" : "temporary");
        out += std::to_string(i + 1) + ". " + m.mount_point + "  (" + tag + ")\n";
    }
    if (matches.size() > kMaxShown) {
        const size_t more = matches.size() - kMaxShown;
        if (zh) {
            out += "... 以及另外 " + std::to_string(more) + " 个挂载目录\n";
        } else {
            out += "... and " + std::to_string(more) + " more mount(s)\n";
        }
    }
    return out;
}

struct QuickMountOptions {
    std::string source;
    std::string target_mount_point;  // Empty -> service temp mount
    bool persistent = false;
    bool fallback_download = false;
    bool open_in_explorer = true;
};

inline std::string quote_win_arg_utf8(std::string arg) {
    while (arg.size() > 3 && arg.back() == '\\') arg.pop_back();
    if (!arg.empty() && arg.back() == '\\') arg.push_back('\\');
    return "\"" + arg + "\"";
}

// Build the CLI arguments passed to `plyfs.exe` for Universal Quick-Mount.
inline std::string build_quick_mount_cli_args_utf8(const QuickMountOptions &opts) {
    const std::string src = trim_ascii_and_quotes(opts.source);
    std::string args = "mount";
    if (opts.open_in_explorer) {
        args += " --open";
    }
    if (opts.persistent && !opts.target_mount_point.empty()) {
        args += " --persistent";
    }
    if (needs_allow_remote_flag_utf8(src)) {
        args += " --allow-remote";
    }
    if (is_http_url_utf8(src)) {
        args += " --http-cache sparse";
        if (opts.fallback_download) {
            args += " --fallback-download";
        }
    }
    args += " " + quote_win_arg_utf8(src);
    if (!opts.target_mount_point.empty()) {
        args += " " + quote_win_arg_utf8(opts.target_mount_point);
    }
    return args;
}


enum class MountFilterKind : int {
    All = 0,
    Temporary = 1,
    Persistent = 2,
    Remote = 3,
};

inline std::vector<ActiveMountEntry> filter_active_mounts(
    const std::vector<ActiveMountEntry> &entries,
    MountFilterKind filter) {
    if (filter == MountFilterKind::All) return entries;
    std::vector<ActiveMountEntry> out;
    out.reserve(entries.size());
    for (const auto &e : entries) {
        if (filter == MountFilterKind::Persistent) {
            if (e.lifetime == "persistent") out.push_back(e);
        } else if (filter == MountFilterKind::Temporary) {
            if (e.lifetime != "persistent") out.push_back(e);
        } else if (filter == MountFilterKind::Remote) {
            if (is_remote_url_utf8(e.source)) out.push_back(e);
        }
    }
    return out;
}

inline bool has_embedded_credentials_utf8(const std::string &raw) {
    const std::string s = trim_ascii_and_quotes(raw);
    return redact_source_credentials_utf8(s) != s;
}

inline std::vector<std::string> record_mru_history_entry(
    const std::vector<std::string> &existing,
    const std::string &raw_entry,
    size_t max_items = 15) {
    std::vector<std::string> out;
    if (max_items == 0) return out;
    const std::string entry = trim_ascii_and_quotes(raw_entry);
    if (entry.empty() ||
        entry.find('\n') != std::string::npos ||
        entry.find('\r') != std::string::npos ||
        has_embedded_credentials_utf8(entry)) {
        out = existing;
        if (out.size() > max_items) out.resize(max_items);
        return out;
    }

    auto same_key = [](const std::string &a, const std::string &b) {
        if (is_remote_url_utf8(a) || is_remote_url_utf8(b)) {
            return a == b;
        }
        return normalize_win_path_lower_utf8(a) == normalize_win_path_lower_utf8(b);
    };

    out.push_back(entry);
    for (const auto &item : existing) {
        if (out.size() >= max_items) break;
        const std::string clean = trim_ascii_and_quotes(item);
        if (clean.empty() || has_embedded_credentials_utf8(clean)) continue;
        bool dup = false;
        for (const auto &kept : out) {
            if (same_key(kept, clean)) {
                dup = true;
                break;
            }
        }
        if (!dup) out.push_back(clean);
    }
    return out;
}

inline std::vector<std::string> parse_mru_history_lines(
    const std::string &content,
    size_t max_items = 15) {
    std::vector<std::string> out;
    if (max_items == 0) return out;
    auto same_key = [](const std::string &a, const std::string &b) {
        if (is_remote_url_utf8(a) || is_remote_url_utf8(b)) {
            return a == b;
        }
        return normalize_win_path_lower_utf8(a) == normalize_win_path_lower_utf8(b);
    };
    size_t pos = 0;
    while (pos < content.size() && out.size() < max_items) {
        size_t eol = content.find('\n', pos);
        if (eol == std::string::npos) eol = content.size();
        std::string line = trim_ascii_and_quotes(content.substr(pos, eol - pos));
        pos = (eol < content.size()) ? eol + 1 : content.size();
        if (line.empty() || line[0] == '#' || has_embedded_credentials_utf8(line)) continue;
        bool dup = false;
        for (const auto &kept : out) {
            if (same_key(kept, line)) {
                dup = true;
                break;
            }
        }
        if (!dup) out.push_back(std::move(line));
    }
    return out;
}

inline std::string serialize_mru_history_lines(const std::vector<std::string> &entries) {
    std::string out;
    for (const auto &e : entries) {
        const std::string clean = trim_ascii_and_quotes(e);
        if (clean.empty() || has_embedded_credentials_utf8(clean)) continue;
        out += clean;
        out.push_back('\n');
    }
    return out;
}

inline std::string detect_source_protocol_hint_utf8(const std::string &raw, bool zh) {
    const std::string s = trim_ascii_and_quotes(raw);
    if (s.empty()) {
        return zh
            ? "支持 https://, s3://, sftp://, webdav://, ftp://, fusewire:// 以及本地归档/镜像路径"
            : "Supports https://, s3://, sftp://, webdav://, ftp://, fusewire:// and local paths";
    }
    if (is_http_url_utf8(s)) {
        return zh
            ? "已识别：HTTP/HTTPS 远程源（自动启用 --allow-remote 与按需 Range 稀疏缓存）"
            : "Detected: HTTP/HTTPS remote source (auto --allow-remote + sparse Range cache)";
    }
    if (starts_with_ci(s, "s3://")) {
        return zh
            ? "已识别：S3 对象存储源（自动启用 --allow-remote）"
            : "Detected: S3 object storage source (auto --allow-remote)";
    }
    if (starts_with_ci(s, "sftp://")) {
        return zh
            ? "已识别：SFTP 远程目录/归档"
            : "Detected: SFTP remote directory / archive";
    }
    if (starts_with_ci(s, "dav://") || starts_with_ci(s, "davs://") ||
        starts_with_ci(s, "webdav://") || starts_with_ci(s, "webdavs://")) {
        return zh
            ? "已识别：WebDAV 远程目录（自动启用 --allow-remote）"
            : "Detected: WebDAV remote directory (auto --allow-remote)";
    }
    if (starts_with_ci(s, "ftp://")) {
        return zh
            ? "已识别：FTP 远程目录（自动启用 --allow-remote）"
            : "Detected: FTP remote directory (auto --allow-remote)";
    }
    if (starts_with_ci(s, "rclone://")) {
        return zh
            ? "已识别：rclone 云盘远程源（自动启用 --allow-remote 与零落盘按需流式读取）"
            : "Detected: rclone cloud remote source (auto --allow-remote + zero-hydration streaming)";
    }
    if (starts_with_ci(s, "torrent://") || starts_with_ci(s, "magnet:")) {
        return zh
            ? "已识别：BitTorrent / WebSeed 远程源（自动启用 --allow-remote 与内存环形缓存）"
            : "Detected: BitTorrent / WebSeed remote source (auto --allow-remote + RAM piece ring cache)";
    }
    if (starts_with_ci(s, "fusewire://")) {
        return zh
            ? "已识别：FuseWire 远程文件系统"
            : "Detected: FuseWire remote filesystem";
    }
    if (looks_like_local_path_utf8(s)) {
        return zh
            ? "已识别：本地压缩包 / 镜像 / 目录（支持 #slot / #partition 片段）"
            : "Detected: Local archive / disk image / folder (supports #slot / #partition)";
    }
    return zh
        ? "提示：请输入完整协议前缀（如 https://）或本地绝对路径（如 D:\\data.zip）"
        : "Hint: Enter a full URL scheme (e.g. https://) or local absolute path (e.g. D:\\data.zip)";
}

}  // namespace plyfs::ux
