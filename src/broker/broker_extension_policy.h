#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>

namespace plyfs::broker {

// Pure C++17 opt-in extension loading policy with optional SHA-256 pinning.
// Designed for fail-closed privileged host governance without external dependencies.
struct ExtensionLoadPolicy {
    // When true (default when no policy file or --enable-ext flag is provided),
    // any extension not in `disabled_names` is eligible to load.
    // When false (opt-in mode), ONLY extensions listed in `enabled_names` may load.
    bool allow_all_when_unconfigured = true;

    // When true, every allowed extension MUST have a matching entry in `pinned_sha256`.
    bool require_sha256 = false;

    // Lowercase normalized extension names (stems or filenames, e.g. "my_ext" or "my_ext.dll").
    std::set<std::string> enabled_names;
    std::set<std::string> disabled_names;

    // Lowercase normalized extension name/stem -> 64-char lowercase hex SHA-256 digest.
    std::map<std::string, std::string> pinned_sha256;

    // Returns true if evaluating `filename` requires computing its file SHA-256 digest.
    bool needs_sha256_for(const std::string& filename) const;
};

// Standard FIPS 180-4 SHA-256 helpers (zero external dependencies).
std::string sha256_hex(const uint8_t* data, size_t len);
std::string sha256_hex(const std::string& data);
bool sha256_file_hex(const std::string& path, std::string& out_hex, std::string& out_err);
#ifdef _WIN32
bool sha256_file_hex_wide(const std::wstring& path, std::string& out_hex, std::string& out_err);
#endif

// Normalization & validation helpers.
bool is_valid_extension_token(const std::string& name);
bool is_valid_sha256_hex(const std::string& hex);
std::string normalize_extension_token(const std::string& name);
std::string extension_stem_lower(const std::string& filename);

// Parse line-oriented extension policy config:
//   mode=opt-in | allow-all      (default: opt-in when parsing a config file)
//   require_sha256=true | false  (default: false)
//   enable=<name_or_filename>
//   disable=<name_or_filename>
//   sha256=<name_or_filename>:<64_hex_chars>
// Lines starting with '#' or ';' and blank lines are ignored.
bool parse_extension_policy_text(const std::string& text,
                                 ExtensionLoadPolicy& in_out_policy,
                                 std::string& out_err);

bool load_extension_policy_file(const std::string& path,
                                ExtensionLoadPolicy& in_out_policy,
                                std::string& out_err);
#ifdef _WIN32
bool load_extension_policy_file_wide(const std::wstring& path,
                                     ExtensionLoadPolicy& in_out_policy,
                                     std::string& out_err);
#endif

// Add a single "<name>:<64_hex_chars>" SHA-256 pin into policy.
bool add_extension_sha256_pin(ExtensionLoadPolicy& policy,
                              const std::string& spec,
                              std::string& out_err);

// Fail-closed decision evaluator: returns true iff `filename` is permitted by `policy`.
// When `policy.needs_sha256_for(filename)` is true, `actual_sha256_hex` must contain
// the computed 64-char hex digest of the file.
bool evaluate_extension_policy(const ExtensionLoadPolicy& policy,
                               const std::string& filename,
                               const std::string& actual_sha256_hex,
                               std::string& out_reason);

}  // namespace plyfs::broker
