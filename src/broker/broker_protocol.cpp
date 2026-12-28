#include "broker_protocol.h"

#include <cctype>
#include <cstdlib>
#include <cstring>

namespace plyfs::broker {

namespace {

std::string escape_val(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '\\') {
            out += "\\\\";
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\r') {
            out += "\\r";
        } else {
            out.push_back(c);
        }
    }
    return out;
}

bool unescape_val(const std::string& s, std::string& out) {
    out.clear();
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\') {
            if (i + 1 >= s.size()) return false;
            char nxt = s[++i];
            if (nxt == '\\') {
                out.push_back('\\');
            } else if (nxt == 'n') {
                out.push_back('\n');
            } else if (nxt == 'r') {
                out.push_back('\r');
            } else {
                return false;
            }
        } else {
            out.push_back(s[i]);
        }
    }
    return true;
}

bool is_valid_key(const std::string& k) {
    if (k.empty() || k.size() > 64) return false;
    for (unsigned char c : k) {
        if (!(std::isalnum(c) || c == '_' || c == '.' || c == '-')) {
            return false;
        }
    }
    return true;
}

bool pack_frame(const std::string& body, std::vector<uint8_t>& out_frame) {
    if (body.size() > kMaxFrameBytes) return false;
    const uint32_t sz = static_cast<uint32_t>(body.size());
    out_frame.resize(4 + body.size());
    out_frame[0] = static_cast<uint8_t>(sz & 0xFFU);
    out_frame[1] = static_cast<uint8_t>((sz >> 8) & 0xFFU);
    out_frame[2] = static_cast<uint8_t>((sz >> 16) & 0xFFU);
    out_frame[3] = static_cast<uint8_t>((sz >> 24) & 0xFFU);
    if (!body.empty()) {
        std::memcpy(out_frame.data() + 4, body.data(), body.size());
    }
    return true;
}

bool unpack_lines(const uint8_t* data, size_t len, const char* expected_kind,
                  std::map<std::string, std::string>& out_kv) {
    out_kv.clear();
    if (!data || len < 4) return false;
    const uint32_t body_len =
        static_cast<uint32_t>(data[0]) |
        (static_cast<uint32_t>(data[1]) << 8) |
        (static_cast<uint32_t>(data[2]) << 16) |
        (static_cast<uint32_t>(data[3]) << 24);
    if (body_len == 0 || body_len > kMaxFrameBytes || static_cast<size_t>(body_len) + 4 != len) {
        return false;
    }

    const std::string body(reinterpret_cast<const char*>(data + 4), body_len);
    size_t pos = 0;
    size_t line_idx = 0;
    while (pos < body.size()) {
        size_t nl = body.find('\n', pos);
        const std::string line = (nl == std::string::npos) ? body.substr(pos) : body.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? body.size() : (nl + 1);
        if (line.empty()) continue;

        if (line_idx == 0) {
            const std::string expected_hdr = std::string(kWireMagic) + " " + expected_kind;
            if (line != expected_hdr) return false;
            ++line_idx;
            continue;
        }
        size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0) return false;
        const std::string key = line.substr(0, eq);
        if (!is_valid_key(key)) return false;
        std::string val;
        if (!unescape_val(line.substr(eq + 1), val)) return false;
        out_kv[key] = std::move(val);
        ++line_idx;
    }
    return line_idx >= 1;
}

}  // namespace

bool is_valid_capability_name(const std::string& cap) {
    if (cap.size() < 3 || cap.size() > 64) return false;
    if (cap.front() == '.' || cap.back() == '.') return false;
    int dots = 0;
    bool prev_dot = false;
    for (unsigned char c : cap) {
        if (c == '.') {
            if (prev_dot) return false;
            prev_dot = true;
            ++dots;
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
            prev_dot = false;
        } else {
            return false;
        }
    }
    return dots >= 1;
}

bool is_loopback_ipv4(const std::string& ip) {
    if (ip.rfind("127.", 0) != 0) return false;
    int parts = 0;
    size_t pos = 0;
    while (pos < ip.size()) {
        size_t dot = ip.find('.', pos);
        const std::string seg = (dot == std::string::npos) ? ip.substr(pos) : ip.substr(pos, dot - pos);
        if (seg.empty() || seg.size() > 3) return false;
        for (unsigned char c : seg) {
            if (!std::isdigit(c)) return false;
        }
        int val = std::atoi(seg.c_str());
        if (val < 0 || val > 255) return false;
        ++parts;
        if (dot == std::string::npos) break;
        pos = dot + 1;
        if (pos == ip.size()) return false;
    }
    return parts == 4;
}

bool is_safe_share_name(const std::string& name) {
    if (name.empty() || name.size() > 64 || name == "." || name == "..") return false;
    for (unsigned char c : name) {
        if (!(std::isalnum(c) || c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    return true;
}

bool is_safe_mount_drive(const std::string& drive) {
    if (drive.size() != 2 || drive[1] != ':') return false;
    const char letter = drive[0];
    // Strictly block A:, B:, C: (legacy/system drives); allow D:..Z:
    return letter >= 'D' && letter <= 'Z';
}

bool encode_request(const BrokerRequest& req, std::vector<uint8_t>& out_frame) {
    if (!is_valid_capability_name(req.cap)) return false;
    std::string body = std::string(kWireMagic) + " REQ\n";
    body += "cap=" + escape_val(req.cap) + "\n";
    if (!req.req_id.empty()) {
        body += "req_id=" + escape_val(req.req_id) + "\n";
    }
    if (req.lease_pid != 0) {
        body += "lease_pid=" + std::to_string(req.lease_pid) + "\n";
    }
    for (const auto& [k, v] : req.fields) {
        if (!is_valid_key(k)) return false;
        if (k == "cap" || k == "req_id" || k == "lease_pid") continue;
        body += k + "=" + escape_val(v) + "\n";
    }
    return pack_frame(body, out_frame);
}

bool decode_request(const uint8_t* data, size_t len, BrokerRequest& out_req) {
    out_req = BrokerRequest{};
    std::map<std::string, std::string> kv;
    if (!unpack_lines(data, len, "REQ", kv)) return false;
    auto cap_it = kv.find("cap");
    if (cap_it == kv.end() || !is_valid_capability_name(cap_it->second)) return false;
    out_req.cap = cap_it->second;
    kv.erase(cap_it);

    auto req_it = kv.find("req_id");
    if (req_it != kv.end()) {
        out_req.req_id = req_it->second;
        kv.erase(req_it);
    }
    auto pid_it = kv.find("lease_pid");
    if (pid_it != kv.end()) {
        if (pid_it->second.empty()) return false;
        for (unsigned char c : pid_it->second) {
            if (!std::isdigit(c)) return false;
        }
        unsigned long long parsed = std::strtoull(pid_it->second.c_str(), nullptr, 10);
        if (parsed > 0xFFFFFFFFULL) return false;
        out_req.lease_pid = static_cast<uint32_t>(parsed);
        kv.erase(pid_it);
    }
    out_req.fields = std::move(kv);
    return true;
}

bool encode_response(const BrokerResponse& resp, std::vector<uint8_t>& out_frame) {
    std::string body = std::string(kWireMagic) + " RESP\n";
    body += std::string("ok=") + (resp.ok ? "1" : "0") + "\n";
    if (!resp.code.empty()) {
        body += "code=" + escape_val(resp.code) + "\n";
    }
    if (!resp.message.empty()) {
        body += "message=" + escape_val(resp.message) + "\n";
    }
    for (const auto& [k, v] : resp.fields) {
        if (!is_valid_key(k)) return false;
        if (k == "ok" || k == "code" || k == "message") continue;
        body += k + "=" + escape_val(v) + "\n";
    }
    return pack_frame(body, out_frame);
}

bool decode_response(const uint8_t* data, size_t len, BrokerResponse& out_resp) {
    out_resp = BrokerResponse{};
    std::map<std::string, std::string> kv;
    if (!unpack_lines(data, len, "RESP", kv)) return false;
    auto ok_it = kv.find("ok");
    if (ok_it == kv.end() || (ok_it->second != "0" && ok_it->second != "1")) return false;
    out_resp.ok = (ok_it->second == "1");
    kv.erase(ok_it);

    auto code_it = kv.find("code");
    if (code_it != kv.end()) {
        out_resp.code = code_it->second;
        kv.erase(code_it);
    }
    auto msg_it = kv.find("message");
    if (msg_it != kv.end()) {
        out_resp.message = msg_it->second;
        kv.erase(msg_it);
    }
    out_resp.fields = std::move(kv);
    return true;
}

}  // namespace plyfs::broker
