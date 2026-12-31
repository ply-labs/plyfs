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
    std::string target_lower = target_utf8;
    for (char &c : target_lower) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }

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

}  // namespace plyfs::ux
