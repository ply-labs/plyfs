#include "broker_extension_policy.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace plyfs::broker {

namespace {

constexpr std::array<uint32_t, 64> kSha256K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

class Sha256Hasher {
public:
    void update(const uint8_t* data, size_t len) {
        for (size_t i = 0; i < len; ++i) {
            block_[block_len_++] = data[i];
            if (block_len_ == 64) {
                compress(block_.data());
                total_bits_ += 512u;
                block_len_ = 0;
            }
        }
    }

    std::string final_hex() {
        total_bits_ += static_cast<uint64_t>(block_len_) * 8u;
        block_[block_len_++] = 0x80u;
        if (block_len_ > 56) {
            while (block_len_ < 64) block_[block_len_++] = 0u;
            compress(block_.data());
            block_len_ = 0;
        }
        while (block_len_ < 56) block_[block_len_++] = 0u;
        for (int i = 7; i >= 0; --i) {
            block_[block_len_++] = static_cast<uint8_t>((total_bits_ >> (i * 8)) & 0xffu);
        }
        compress(block_.data());

        static constexpr char kHex[] = "0123456789abcdef";
        std::string out(64, '0');
        for (size_t i = 0; i < 8; ++i) {
            uint32_t v = state_[i];
            for (int j = 7; j >= 0; --j) {
                out[i * 8 + static_cast<size_t>(j)] = kHex[v & 0xfu];
                v >>= 4u;
            }
        }
        return out;
    }

private:
    void compress(const uint8_t* blk) {
        uint32_t w[64]{};
        for (size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(blk[i * 4]) << 24u) |
                   (static_cast<uint32_t>(blk[i * 4 + 1]) << 16u) |
                   (static_cast<uint32_t>(blk[i * 4 + 2]) << 8u) |
                   static_cast<uint32_t>(blk[i * 4 + 3]);
        }
        for (size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (size_t i = 0; i < 64; ++i) {
            const uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t t1 = h + s1 + ch + kSha256K[i] + w[i];
            const uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = s0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }

    std::array<uint32_t, 8> state_ = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    std::array<uint8_t, 64> block_{};
    size_t block_len_ = 0;
    uint64_t total_bits_ = 0;
};

std::string trim_ascii(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

std::string to_lower_ascii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool set_matches_name_or_stem(const std::set<std::string>& set,
                              const std::string& lower_name,
                              const std::string& lower_stem) {
    return set.count(lower_name) > 0 || set.count(lower_stem) > 0;
}

const std::string* find_pin(const std::map<std::string, std::string>& pins,
                            const std::string& lower_name,
                            const std::string& lower_stem) {
    auto it = pins.find(lower_name);
    if (it != pins.end()) return &it->second;
    it = pins.find(lower_stem);
    if (it != pins.end()) return &it->second;
    return nullptr;
}

}  // namespace

std::string sha256_hex(const uint8_t* data, size_t len) {
    Sha256Hasher h;
    if (data && len > 0) h.update(data, len);
    return h.final_hex();
}

std::string sha256_hex(const std::string& data) {
    return sha256_hex(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

bool sha256_file_hex(const std::string& path, std::string& out_hex, std::string& out_err) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        out_err = "failed to open file for sha256";
        return false;
    }
    Sha256Hasher h;
    std::array<char, 65536> buf{};
    while (ifs) {
        ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize n = ifs.gcount();
        if (n > 0) h.update(reinterpret_cast<const uint8_t*>(buf.data()), static_cast<size_t>(n));
    }
    if (!ifs.eof()) {
        out_err = "failed while reading file for sha256";
        return false;
    }
    out_hex = h.final_hex();
    return true;
}

#ifdef _WIN32
bool sha256_file_hex_wide(const std::wstring& path, std::string& out_hex, std::string& out_err) {
    HANDLE hfile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hfile == INVALID_HANDLE_VALUE) {
        out_err = "CreateFileW failed for sha256";
        return false;
    }
    Sha256Hasher h;
    std::array<uint8_t, 65536> buf{};
    DWORD nread = 0;
    while (ReadFile(hfile, buf.data(), static_cast<DWORD>(buf.size()), &nread, nullptr)) {
        if (nread == 0) break;
        h.update(buf.data(), static_cast<size_t>(nread));
    }
    const DWORD last_err = GetLastError();
    CloseHandle(hfile);
    if (nread != 0 && last_err != ERROR_SUCCESS) {
        out_err = "ReadFile failed for sha256";
        return false;
    }
    out_hex = h.final_hex();
    return true;
}
#endif

bool is_valid_extension_token(const std::string& name) {
    if (name.empty() || name.size() > 128) return false;
    if (name.find("..") != std::string::npos) return false;
    for (unsigned char c : name) {
        if (c == '/' || c == '\\' || c == ':' || std::isspace(c) || c < 0x20 || c >= 0x7f) {
            return false;
        }
    }
    return true;
}

bool is_valid_sha256_hex(const std::string& hex) {
    if (hex.size() != 64) return false;
    for (unsigned char c : hex) {
        if (!std::isxdigit(c)) return false;
    }
    return true;
}

std::string normalize_extension_token(const std::string& name) {
    return to_lower_ascii(trim_ascii(name));
}

std::string extension_stem_lower(const std::string& filename) {
    std::string low = normalize_extension_token(filename);
    if (low.size() > 4 && low.compare(low.size() - 4, 4, ".dll") == 0) {
        return low.substr(0, low.size() - 4);
    }
    if (low.size() > 3 && low.compare(low.size() - 3, 3, ".so") == 0) {
        return low.substr(0, low.size() - 3);
    }
    return low;
}

bool ExtensionLoadPolicy::needs_sha256_for(const std::string& filename) const {
    if (!is_valid_extension_token(filename)) return false;
    const std::string lower_name = normalize_extension_token(filename);
    const std::string lower_stem = extension_stem_lower(filename);
    if (set_matches_name_or_stem(disabled_names, lower_name, lower_stem)) return false;
    if (!allow_all_when_unconfigured && !set_matches_name_or_stem(enabled_names, lower_name, lower_stem)) {
        return false;
    }
    return require_sha256 || (find_pin(pinned_sha256, lower_name, lower_stem) != nullptr);
}

bool add_extension_sha256_pin(ExtensionLoadPolicy& policy,
                              const std::string& spec,
                              std::string& out_err) {
    const size_t colon = spec.find(':');
    if (colon == std::string::npos) {
        out_err = "sha256 pin must use format <name>:<64-hex>";
        return false;
    }
    const std::string tok = normalize_extension_token(spec.substr(0, colon));
    const std::string hex = to_lower_ascii(trim_ascii(spec.substr(colon + 1)));
    if (!is_valid_extension_token(tok)) {
        out_err = "invalid extension name in sha256 pin";
        return false;
    }
    if (!is_valid_sha256_hex(hex)) {
        out_err = "invalid sha256 hex digest (expected 64 hex chars)";
        return false;
    }
    policy.pinned_sha256[tok] = hex;
    return true;
}

bool parse_extension_policy_text(const std::string& text,
                                 ExtensionLoadPolicy& in_out_policy,
                                 std::string& out_err) {
    // Loading a policy config defaults to opt-in unless explicitly overridden by mode=allow-all.
    bool saw_mode = false;
    std::istringstream iss(text);
    std::string raw_line;
    size_t line_no = 0;
    while (std::getline(iss, raw_line)) {
        ++line_no;
        if (!raw_line.empty() && raw_line.back() == '\r') raw_line.pop_back();
        const std::string line = trim_ascii(raw_line);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;

        const size_t eq = line.find('=');
        if (eq == std::string::npos) {
            out_err = "invalid policy syntax at line " + std::to_string(line_no);
            return false;
        }
        const std::string key = to_lower_ascii(trim_ascii(line.substr(0, eq)));
        const std::string val = trim_ascii(line.substr(eq + 1));

        if (key == "mode") {
            const std::string m = to_lower_ascii(val);
            if (m == "opt-in") {
                in_out_policy.allow_all_when_unconfigured = false;
                saw_mode = true;
            } else if (m == "allow-all") {
                in_out_policy.allow_all_when_unconfigured = true;
                saw_mode = true;
            } else {
                out_err = "invalid mode at line " + std::to_string(line_no);
                return false;
            }
        } else if (key == "require_sha256") {
            const std::string b = to_lower_ascii(val);
            if (b == "1" || b == "true" || b == "yes") {
                in_out_policy.require_sha256 = true;
            } else if (b == "0" || b == "false" || b == "no") {
                in_out_policy.require_sha256 = false;
            } else {
                out_err = "invalid require_sha256 value at line " + std::to_string(line_no);
                return false;
            }
        } else if (key == "enable") {
            const std::string tok = normalize_extension_token(val);
            if (!is_valid_extension_token(tok)) {
                out_err = "invalid extension name in enable at line " + std::to_string(line_no);
                return false;
            }
            in_out_policy.enabled_names.insert(tok);
        } else if (key == "disable") {
            const std::string tok = normalize_extension_token(val);
            if (!is_valid_extension_token(tok)) {
                out_err = "invalid extension name in disable at line " + std::to_string(line_no);
                return false;
            }
            in_out_policy.disabled_names.insert(tok);
        } else if (key == "sha256") {
            std::string perr;
            if (!add_extension_sha256_pin(in_out_policy, val, perr)) {
                out_err = perr + " at line " + std::to_string(line_no);
                return false;
            }
        } else {
            out_err = "unknown policy key '" + key + "' at line " + std::to_string(line_no);
            return false;
        }
    }

    if (!saw_mode) {
        in_out_policy.allow_all_when_unconfigured = false;
    }
    return true;
}

bool load_extension_policy_file(const std::string& path,
                                ExtensionLoadPolicy& in_out_policy,
                                std::string& out_err) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        out_err = "failed to open extension policy file";
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return parse_extension_policy_text(oss.str(), in_out_policy, out_err);
}

#ifdef _WIN32
bool load_extension_policy_file_wide(const std::wstring& path,
                                     ExtensionLoadPolicy& in_out_policy,
                                     std::string& out_err) {
    HANDLE hfile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hfile == INVALID_HANDLE_VALUE) {
        out_err = "failed to open extension policy file";
        return false;
    }
    std::string content;
    std::array<char, 8192> buf{};
    DWORD nread = 0;
    while (ReadFile(hfile, buf.data(), static_cast<DWORD>(buf.size()), &nread, nullptr) && nread > 0) {
        content.append(buf.data(), static_cast<size_t>(nread));
        if (content.size() > 1024u * 1024u) {
            CloseHandle(hfile);
            out_err = "extension policy file exceeds 1 MiB limit";
            return false;
        }
    }
    CloseHandle(hfile);
    return parse_extension_policy_text(content, in_out_policy, out_err);
}
#endif

bool evaluate_extension_policy(const ExtensionLoadPolicy& policy,
                               const std::string& filename,
                               const std::string& actual_sha256_hex,
                               std::string& out_reason) {
    if (!is_valid_extension_token(filename)) {
        out_reason = "unsafe extension filename";
        return false;
    }
    const std::string lower_name = normalize_extension_token(filename);
    const std::string lower_stem = extension_stem_lower(filename);

    if (set_matches_name_or_stem(policy.disabled_names, lower_name, lower_stem)) {
        out_reason = "disabled by policy";
        return false;
    }
    if (!policy.allow_all_when_unconfigured &&
        !set_matches_name_or_stem(policy.enabled_names, lower_name, lower_stem)) {
        out_reason = "not enabled in opt-in policy";
        return false;
    }

    const std::string* expected = find_pin(policy.pinned_sha256, lower_name, lower_stem);
    if (policy.require_sha256 && !expected) {
        out_reason = "missing required sha256 pin";
        return false;
    }
    if (expected) {
        const std::string actual_low = to_lower_ascii(trim_ascii(actual_sha256_hex));
        if (!is_valid_sha256_hex(actual_low) || actual_low != *expected) {
            out_reason = "sha256 mismatch";
            return false;
        }
    }

    out_reason = "allowed";
    return true;
}

}  // namespace plyfs::broker
