/**
 * @file plyrun_interop.h
 *
 * ADR-004 Wave 1: Pure-MIT, zero-dependency, out-of-process interop contract
 * between `plyfs` / `cowgit` and `plyrun` (Schema v2 plugin-manifest,
 * StateRef v1 JSON, PLY_HOP_DEPTH <= 2 loop guard, PLY_MOUNT_SESSION guard,
 * PLY_ISOLATION validation, and `plyrun` executable discovery).
 */

#pragma once

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

#ifndef _WIN32
#include <unistd.h>
#endif

namespace plyfs {
namespace interop {

inline constexpr int kPluginManifestSchema = 2;
inline constexpr int kMinCoreAbi = 1;
inline constexpr int kDefaultOssPriority = 10;
inline constexpr int kMaxHopDepth = 2;
inline constexpr int kStateRefFormatMajor = 1;

inline constexpr const char *kEnvHopDepth = "PLY_HOP_DEPTH";
inline constexpr const char *kEnvMountSession = "PLY_MOUNT_SESSION";
inline constexpr const char *kEnvStateRef = "PLY_STATE_REF";
inline constexpr const char *kEnvIsolation = "PLY_ISOLATION";
inline constexpr const char *kEnvPlyrunBin = "PLYRUN_BIN";
inline constexpr const char *kEnvInvokedCmd = "PLYRUN_INVOKED_CMD";

inline std::string escape_toml_basic_string(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(static_cast<char>(c)); break;
        }
    }
    return out;
}

inline std::string escape_json_string(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

/// True when `plyrun` stripped a verb alias (`mount` or `cowgit`) that `plyfs` must restore.
inline bool should_prepend_invoked_subcmd(const char *invoked_cmd) {
    if (!invoked_cmd || invoked_cmd[0] == '\0') return false;
    const std::string s(invoked_cmd);
    return s == "mount" || s == "cowgit";
}

/// Emit flat Schema v2 TOML manifest consumed by `plyrun plugin register`.
inline std::string format_plugin_manifest_toml(const std::string &version_raw) {
    const std::string version = version_raw.empty() ? "0.7.0" : version_raw;
    std::ostringstream os;
    os << "schema = " << kPluginManifestSchema << "\n"
       << "product = \"plyfs\"\n"
       << "version = \"" << escape_toml_basic_string(version) << "\"\n"
       << "tier = \"oss\"\n"
       << "priority = " << kDefaultOssPriority << "\n"
       << "min_core_abi = " << kMinCoreAbi << "\n"
       << "binary = \"plyfs\"\n"
       << "commands = [\"fs\", \"mount\", \"cowgit\"]\n"
       << "description = \"PlyFS cross-platform multi-FS VFS (28+ formats), CowGit & .plyenv storage fabric\"\n";
    return os.str();
}

/// Parse PLY_HOP_DEPTH (unset/empty -> 0; negative or non-numeric -> fail-closed).
inline bool parse_hop_depth(const char *raw_env, int *out_depth, std::string *err_out = nullptr) {
    if (!raw_env || raw_env[0] == '\0') {
        if (out_depth) *out_depth = 0;
        return true;
    }
    std::string s(raw_env);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    if (s.empty()) {
        if (out_depth) *out_depth = 0;
        return true;
    }
    int val = 0;
    for (unsigned char c : s) {
        if (!std::isdigit(c)) {
            if (err_out) {
                *err_out = "invalid PLY_HOP_DEPTH='" + s + "' (expected non-negative integer)";
            }
            return false;
        }
        if (val > 100000) {
            if (err_out) {
                *err_out = "PLY_HOP_DEPTH overflow: '" + s + "'";
            }
            return false;
        }
        val = val * 10 + (c - '0');
    }
    if (out_depth) *out_depth = val;
    return true;
}

/// Compute next PLY_HOP_DEPTH (+1) and fail-closed if it exceeds kMaxHopDepth (2).
inline bool next_hop_depth_or_reject(int current_depth,
                                     int *next_depth_out,
                                     std::string *err_out = nullptr) {
    if (current_depth < 0) {
        if (err_out) *err_out = "invalid negative PLY_HOP_DEPTH";
        return false;
    }
    const int next_depth = current_depth + 1;
    if (next_depth > kMaxHopDepth) {
        if (err_out) {
            std::ostringstream os;
            os << "cross-product delegation blocked: PLY_HOP_DEPTH=" << current_depth
               << " would become " << next_depth << " (hard limit <= " << kMaxHopDepth
               << " to prevent plyfs <-> plyrun recursion loops)";
            *err_out = os.str();
        }
        return false;
    }
    if (next_depth_out) *next_depth_out = next_depth;
    return true;
}

/// Validate --isolation value: empty -> "isolated", otherwise strictly "isolated" or "fused".
inline bool validate_isolation_mode(const std::string &raw,
                                    std::string *normalized_out,
                                    std::string *err_out = nullptr) {
    if (raw.empty() || raw == "isolated") {
        if (normalized_out) *normalized_out = "isolated";
        return true;
    }
    if (raw == "fused") {
        if (normalized_out) *normalized_out = "fused";
        return true;
    }
    if (err_out) {
        *err_out = "invalid --isolation value '" + raw + "' (expected 'isolated' or 'fused')";
    }
    return false;
}

/// Validate --runner <subcmd> identifier (alphanumeric, '.', '_', '-', no leading '-').
inline bool validate_runner_subcmd(const std::string &runner, std::string *err_out = nullptr) {
    if (runner.empty()) {
        if (err_out) *err_out = "--runner requires a non-empty plyrun subcommand (e.g. boost, pod, win)";
        return false;
    }
    if (runner[0] == '-') {
        if (err_out) *err_out = "invalid --runner subcommand '" + runner + "' (cannot start with '-')";
        return false;
    }
    for (unsigned char c : runner) {
        if (!(std::isalnum(c) || c == '-' || c == '_' || c == '.')) {
            if (err_out) {
                *err_out = "invalid --runner subcommand '" + runner + "' (allowed: [a-zA-Z0-9._-])";
            }
            return false;
        }
    }
    return true;
}

/// Deterministic 64-bit FNV-1a hex token for mount session loop detection.
inline std::string compute_session_token(const std::string &mount_root, const std::string &entry_id) {
    uint64_t h = 14695981039346656037ULL;
    auto mix = [&h](const std::string &s) {
        for (unsigned char c : s) {
            h ^= static_cast<uint64_t>(c);
            h *= 1099511628211ULL;
        }
        h ^= 0xffULL;
        h *= 1099511628211ULL;
    };
    mix(mount_root);
    mix(entry_id);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "plymnt-%016llx", static_cast<unsigned long long>(h));
    return std::string(buf);
}

/// Deterministic 64-hex state fingerprint (zero external crypto dependency).
inline std::string compute_state_id(const std::string &mount_root,
                                    const std::string &lower_env_manifest,
                                    const std::string &upper_slab,
                                    const std::string &isolation) {
    uint64_t lanes[4] = {
        0xcbf29ce484222325ULL,
        0x84222325cbf29ce4ULL,
        0xaf63dc4c8601ec8cULL,
        0x100000001b3ULL ^ 0x9e3779b97f4a7c15ULL,
    };
    auto absorb = [&lanes](const std::string &s, uint64_t tag) {
        for (int k = 0; k < 4; ++k) {
            lanes[k] ^= (tag + static_cast<uint64_t>(k) * 0x9e3779b97f4a7c15ULL);
            lanes[k] *= 1099511628211ULL;
            for (unsigned char c : s) {
                lanes[k] ^= static_cast<uint64_t>(c);
                lanes[k] *= 1099511628211ULL;
            }
        }
    };
    absorb(mount_root, 1);
    absorb(lower_env_manifest, 2);
    absorb(upper_slab, 3);
    absorb(isolation, 4);
    char buf[80];
    std::snprintf(buf, sizeof(buf), "state-%016llx%016llx%016llx%016llx",
                  static_cast<unsigned long long>(lanes[0]),
                  static_cast<unsigned long long>(lanes[1]),
                  static_cast<unsigned long long>(lanes[2]),
                  static_cast<unsigned long long>(lanes[3]));
    return std::string(buf);
}

/// Reject duplicate session token in comma-separated PLY_MOUNT_SESSION, otherwise append.
inline bool check_and_append_mount_session(const char *existing_csv,
                                           const std::string &session_token,
                                           std::string *updated_csv_out,
                                           std::string *err_out = nullptr) {
    if (session_token.empty()) {
        if (err_out) *err_out = "empty mount session token";
        return false;
    }
    std::vector<std::string> tokens;
    if (existing_csv && existing_csv[0] != '\0') {
        std::string cur(existing_csv);
        std::size_t start = 0;
        while (start <= cur.size()) {
            const std::size_t comma = cur.find(',', start);
            std::string tok = (comma == std::string::npos)
                ? cur.substr(start)
                : cur.substr(start, comma - start);
            while (!tok.empty() && std::isspace(static_cast<unsigned char>(tok.front()))) tok.erase(tok.begin());
            while (!tok.empty() && std::isspace(static_cast<unsigned char>(tok.back()))) tok.pop_back();
            if (!tok.empty()) {
                if (tok == session_token) {
                    if (err_out) {
                        *err_out = "nested mount loop detected: session '" + session_token +
                                   "' is already active in PLY_MOUNT_SESSION";
                    }
                    return false;
                }
                tokens.push_back(tok);
            }
            if (comma == std::string::npos) break;
            start = comma + 1;
        }
    }
    tokens.push_back(session_token);
    std::ostringstream os;
    for (std::size_t i = 0; i < tokens.size(); ++i) {
        if (i > 0) os << ',';
        os << tokens[i];
    }
    if (updated_csv_out) *updated_csv_out = os.str();
    return true;
}

struct StateRefV1 {
    int format_major = kStateRefFormatMajor;
    std::string state_id;
    std::string mount_root;
    std::string lower_env_manifest;
    std::string upper_slab;
    std::vector<std::string> scratch_dirs;
    std::string isolation = "isolated";
};

inline std::string serialize_state_ref_json(const StateRefV1 &ref) {
    const std::string iso = ref.isolation.empty() ? "isolated" : ref.isolation;
    const std::string sid = ref.state_id.empty()
        ? compute_state_id(ref.mount_root, ref.lower_env_manifest, ref.upper_slab, iso)
        : ref.state_id;
    std::ostringstream os;
    os << "{\n"
       << "  \"format_major\": " << ref.format_major << ",\n"
       << "  \"state_id\": \"" << escape_json_string(sid) << "\",\n"
       << "  \"mount_root\": \"" << escape_json_string(ref.mount_root) << "\",\n"
       << "  \"lower_env_manifest\": \"" << escape_json_string(ref.lower_env_manifest) << "\",\n"
       << "  \"upper_slab\": \"" << escape_json_string(ref.upper_slab) << "\",\n"
       << "  \"scratch_dirs\": [";
    for (std::size_t i = 0; i < ref.scratch_dirs.size(); ++i) {
        if (i > 0) os << ", ";
        os << "\"" << escape_json_string(ref.scratch_dirs[i]) << "\"";
    }
    os << "],\n"
       << "  \"isolation\": \"" << escape_json_string(iso) << "\"\n"
       << "}\n";
    return os.str();
}

inline bool write_state_ref_file(const std::filesystem::path &dest_path,
                                 const StateRefV1 &ref,
                                 std::string *err_out = nullptr) {
    std::error_code ec;
    if (dest_path.has_parent_path()) {
        std::filesystem::create_directories(dest_path.parent_path(), ec);
    }
    std::ofstream ofs(dest_path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        if (err_out) *err_out = "failed to write StateRef file: " + dest_path.string();
        return false;
    }
    const std::string body = serialize_state_ref_json(ref);
    ofs.write(body.data(), static_cast<std::streamsize>(body.size()));
    ofs.flush();
    if (!ofs.good()) {
        if (err_out) *err_out = "failed to flush StateRef file: " + dest_path.string();
        return false;
    }
    return true;
}

inline bool is_executable_file(const std::filesystem::path &p) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(p, ec) || ec) return false;
#ifdef _WIN32
    return true;
#else
    return ::access(p.c_str(), X_OK) == 0;
#endif
}

/// Discover `plyrun` executable out-of-process (PLYRUN_BIN -> PATH -> default install dir).
inline std::string find_plyrun_executable(const std::string &override_path = "") {
    if (!override_path.empty()) {
        const std::filesystem::path p(override_path);
        return is_executable_file(p) ? p.string() : std::string();
    }
    if (const char *env_bin = std::getenv(kEnvPlyrunBin); env_bin && env_bin[0] != '\0') {
        const std::filesystem::path p(env_bin);
        if (is_executable_file(p)) return p.string();
        return std::string();
    }

#ifdef _WIN32
    const char sep = ';';
    const char *exe_name = "plyrun.exe";
#else
    const char sep = ':';
    const char *exe_name = "plyrun";
#endif

    if (const char *path_env = std::getenv("PATH"); path_env && path_env[0] != '\0') {
        std::string path_str(path_env);
        std::size_t start = 0;
        while (start <= path_str.size()) {
            const std::size_t pos = path_str.find(sep, start);
            const std::string dir = (pos == std::string::npos)
                ? path_str.substr(start)
                : path_str.substr(start, pos - start);
            if (!dir.empty()) {
                const std::filesystem::path cand = std::filesystem::path(dir) / exe_name;
                if (is_executable_file(cand)) return cand.string();
            }
            if (pos == std::string::npos) break;
            start = pos + 1;
        }
    }

#ifdef _WIN32
    if (const char *local_app = std::getenv("LOCALAPPDATA"); local_app && local_app[0] != '\0') {
        const std::filesystem::path cand = std::filesystem::path(local_app) / "PlyRun" / "plyrun.exe";
        if (is_executable_file(cand)) return cand.string();
    }
#else
    if (const char *home = std::getenv("HOME"); home && home[0] != '\0') {
        const std::filesystem::path cand = std::filesystem::path(home) / ".local" / "bin" / "plyrun";
        if (is_executable_file(cand)) return cand.string();
    }
#endif
    return std::string();
}

/// Build out-of-process delegated argv: `[plyrun_bin, runner_subcmd, user_argv...]`.
inline std::vector<std::string> build_delegated_argv(const std::string &plyrun_bin,
                                                     const std::string &runner_subcmd,
                                                     const std::vector<std::string> &user_argv) {
    std::vector<std::string> out;
    out.reserve(user_argv.size() + 2);
    out.push_back(plyrun_bin);
    out.push_back(runner_subcmd);
    for (const auto &a : user_argv) out.push_back(a);
    return out;
}

} // namespace interop
} // namespace plyfs
