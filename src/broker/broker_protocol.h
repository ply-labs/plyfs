#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace plyfs::broker {

constexpr const char* kWireMagic = "PLYBRK01";
constexpr size_t kMaxFrameBytes = 65536;

struct CallerIdentity {
    std::string sid;
    uint32_t pid = 0;
    bool is_admin = false;
};

struct BrokerRequest {
    std::string cap;
    std::string req_id;
    uint32_t lease_pid = 0;
    std::map<std::string, std::string> fields;
};

struct BrokerResponse {
    bool ok = false;
    std::string code;
    std::string message;
    std::map<std::string, std::string> fields;
};

// Fail-closed parameter validators.
bool is_valid_capability_name(const std::string& cap);
bool is_loopback_ipv4(const std::string& ip);
bool is_safe_share_name(const std::string& name);
bool is_safe_mount_drive(const std::string& drive);

// Canonical length-prefixed PLYBRK01 frame codec (4-byte LE uint32 + UTF-8 body).
bool encode_request(const BrokerRequest& req, std::vector<uint8_t>& out_frame);
bool decode_request(const uint8_t* data, size_t len, BrokerRequest& out_req);
bool encode_response(const BrokerResponse& resp, std::vector<uint8_t>& out_frame);
bool decode_response(const uint8_t* data, size_t len, BrokerResponse& out_resp);

}  // namespace plyfs::broker
