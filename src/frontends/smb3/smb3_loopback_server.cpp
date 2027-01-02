#include "smb3_loopback_server.h"
#include "../../runtime/security/scanner_deflection.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <new>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/sendfile.h>
#endif
#endif
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#include <immintrin.h>
#endif

namespace plyfs_smb3 {

namespace {

namespace fs = std::filesystem;

// ---- MS-SMB2 Protocol Constants ----
constexpr uint8_t kSmb2Magic[4] = {0xFE, 'S', 'M', 'B'};
constexpr uint8_t kSmb1Magic[4] = {0xFF, 'S', 'M', 'B'};
constexpr uint32_t kStatusMoreProcessingRequired = 0xC0000016u;

static bool smb3_trace_enabled() {
    static const int enabled = (std::getenv("PLYFS_SMB3_TRACE") != nullptr &&
                                std::getenv("PLYFS_SMB3_TRACE")[0] == '1') ? 1 : 0;
    return enabled != 0;
}

static const uint8_t kSpnegoNegTokenInitNtlm[] = {
    0x60, 0x1c,
      0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02,
      0xa0, 0x12,
        0x30, 0x10,
          0xa0, 0x0e,
            0x30, 0x0c,
              0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a
};

static const uint8_t kSpnegoAcceptCompleted[] = {
    0xa1, 0x07, 0x30, 0x05, 0xa0, 0x03, 0x0a, 0x01, 0x00
};

static void der_push_len(std::vector<uint8_t> &out, size_t len) {
    if (len < 128) {
        out.push_back(static_cast<uint8_t>(len));
    } else if (len < 256) {
        out.push_back(0x81);
        out.push_back(static_cast<uint8_t>(len));
    } else {
        out.push_back(0x82);
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>(len & 0xFFu));
    }
}

static std::vector<uint8_t> der_wrap(uint8_t tag, const std::vector<uint8_t> &inner) {
    std::vector<uint8_t> out;
    out.reserve(inner.size() + 4);
    out.push_back(tag);
    der_push_len(out, inner.size());
    out.insert(out.end(), inner.begin(), inner.end());
    return out;
}

static uint32_t find_ntlm_message_type(const uint8_t *buf, size_t len) {
    if (!buf || len < 12) return 0;
    for (size_t i = 0; i + 12 <= len; ++i) {
        if (std::memcmp(buf + i, "NTLMSSP\0", 8) == 0) {
            return static_cast<uint32_t>(buf[i + 8]) |
                   (static_cast<uint32_t>(buf[i + 9]) << 8) |
                   (static_cast<uint32_t>(buf[i + 10]) << 16) |
                   (static_cast<uint32_t>(buf[i + 11]) << 24);
        }
    }
    return 0;
}

static std::vector<uint8_t> build_spnego_ntlm_challenge() {
    const char *target = "PLYFS";
    std::vector<uint8_t> target_utf16;
    for (const char *c = target; *c; ++c) {
        target_utf16.push_back(static_cast<uint8_t>(*c));
        target_utf16.push_back(0x00);
    }

    std::vector<uint8_t> target_info;
    auto push_av = [&](uint16_t id, const std::vector<uint8_t> &val) {
        target_info.push_back(static_cast<uint8_t>(id & 0xFFu));
        target_info.push_back(static_cast<uint8_t>((id >> 8) & 0xFFu));
        target_info.push_back(static_cast<uint8_t>(val.size() & 0xFFu));
        target_info.push_back(static_cast<uint8_t>((val.size() >> 8) & 0xFFu));
        target_info.insert(target_info.end(), val.begin(), val.end());
    };
    push_av(0x0002, target_utf16);
    push_av(0x0001, target_utf16);
    push_av(0x0000, {});

    std::vector<uint8_t> ntlm(56, 0);
    std::memcpy(ntlm.data(), "NTLMSSP\0", 8);
    ntlm[8] = 0x02;
    const uint16_t tn_len = static_cast<uint16_t>(target_utf16.size());
    const uint32_t tn_off = 56;
    ntlm[12] = static_cast<uint8_t>(tn_len & 0xFFu);
    ntlm[13] = static_cast<uint8_t>((tn_len >> 8) & 0xFFu);
    ntlm[14] = ntlm[12];
    ntlm[15] = ntlm[13];
    ntlm[16] = static_cast<uint8_t>(tn_off & 0xFFu);
    const uint32_t flags = 0x028A8205u;
    ntlm[20] = static_cast<uint8_t>(flags & 0xFFu);
    ntlm[21] = static_cast<uint8_t>((flags >> 8) & 0xFFu);
    ntlm[22] = static_cast<uint8_t>((flags >> 16) & 0xFFu);
    ntlm[23] = static_cast<uint8_t>((flags >> 24) & 0xFFu);
    const uint8_t chal[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    std::memcpy(ntlm.data() + 24, chal, 8);
    const uint16_t ti_len = static_cast<uint16_t>(target_info.size());
    const uint32_t ti_off = tn_off + tn_len;
    ntlm[40] = static_cast<uint8_t>(ti_len & 0xFFu);
    ntlm[41] = static_cast<uint8_t>((ti_len >> 8) & 0xFFu);
    ntlm[42] = ntlm[40];
    ntlm[43] = ntlm[41];
    ntlm[44] = static_cast<uint8_t>(ti_off & 0xFFu);
    ntlm[45] = static_cast<uint8_t>((ti_off >> 8) & 0xFFu);
    ntlm[48] = 10; ntlm[49] = 0; ntlm[50] = 0x65; ntlm[51] = 0x4A; ntlm[55] = 15;

    ntlm.insert(ntlm.end(), target_utf16.begin(), target_utf16.end());
    ntlm.insert(ntlm.end(), target_info.begin(), target_info.end());

    std::vector<uint8_t> seq;
    const uint8_t state_inc[] = {0xa0, 0x03, 0x0a, 0x01, 0x01};
    const uint8_t supp_mech[] = {0xa1, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a};
    seq.insert(seq.end(), state_inc, state_inc + sizeof(state_inc));
    seq.insert(seq.end(), supp_mech, supp_mech + sizeof(supp_mech));
    auto oct = der_wrap(0x04, ntlm);
    auto tok = der_wrap(0xa2, oct);
    seq.insert(seq.end(), tok.begin(), tok.end());
    auto wrapped_seq = der_wrap(0x30, seq);
    return der_wrap(0xa1, wrapped_seq);
}

// --- Minimal RFC-compliant MD4, MD5, SHA-256, HMAC & NTLMv2 SessionBaseKey for SMB 2.1 Signing ---
inline uint32_t rotl32(uint32_t x, uint32_t n) { return (x << n) | (x >> (32u - n)); }
inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

void md4_hash(const uint8_t *data, size_t len, uint8_t out[16]) {
    uint32_t a = 0x67452301u, b = 0xefcdab89u, c = 0x98badcfeu, d = 0x10325476u;
    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80u);
    while ((msg.size() % 64u) != 56u) msg.push_back(0);
    uint64_t bit_len = static_cast<uint64_t>(len) * 8u;
    for (int i = 0; i < 8; ++i) msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFFu));
    for (size_t off = 0; off < msg.size(); off += 64u) {
        uint32_t X[16];
        for (int i = 0; i < 16; ++i) {
            size_t j = off + i * 4u;
            X[i] = uint32_t(msg[j]) | (uint32_t(msg[j+1]) << 8) | (uint32_t(msg[j+2]) << 16) | (uint32_t(msg[j+3]) << 24);
        }
        uint32_t A = a, B = b, C = c, D = d;
        auto F = [](uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); };
        auto G = [](uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (x & z) | (y & z); };
        auto H = [](uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; };
        const uint32_t s1[4] = {3, 7, 11, 19};
        for (int i = 0; i < 16; i += 4) {
            A = rotl32(A + F(B,C,D) + X[i+0], s1[0]);
            D = rotl32(D + F(A,B,C) + X[i+1], s1[1]);
            C = rotl32(C + F(D,A,B) + X[i+2], s1[2]);
            B = rotl32(B + F(C,D,A) + X[i+3], s1[3]);
        }
        const uint32_t s2[4] = {3, 5, 9, 13};
        for (int i = 0; i < 4; ++i) {
            A = rotl32(A + G(B,C,D) + X[i+0]  + 0x5a827999u, s2[0]);
            D = rotl32(D + G(A,B,C) + X[i+4]  + 0x5a827999u, s2[1]);
            C = rotl32(C + G(D,A,B) + X[i+8]  + 0x5a827999u, s2[2]);
            B = rotl32(B + G(C,D,A) + X[i+12] + 0x5a827999u, s2[3]);
        }
        const uint32_t s3[4] = {3, 9, 11, 15};
        const int idx3[4] = {0, 2, 1, 3};
        for (int k = 0; k < 4; ++k) {
            int i = idx3[k];
            A = rotl32(A + H(B,C,D) + X[i+0]  + 0x6ed9eba1u, s3[0]);
            D = rotl32(D + H(A,B,C) + X[i+8]  + 0x6ed9eba1u, s3[1]);
            C = rotl32(C + H(D,A,B) + X[i+4]  + 0x6ed9eba1u, s3[2]);
            B = rotl32(B + H(C,D,A) + X[i+12] + 0x6ed9eba1u, s3[3]);
        }
        a += A; b += B; c += C; d += D;
    }
    uint32_t st[4] = {a, b, c, d};
    for (int i = 0; i < 4; ++i) {
        out[i*4+0] = uint8_t(st[i] & 0xFFu);
        out[i*4+1] = uint8_t((st[i] >> 8) & 0xFFu);
        out[i*4+2] = uint8_t((st[i] >> 16) & 0xFFu);
        out[i*4+3] = uint8_t((st[i] >> 24) & 0xFFu);
    }
}

void md5_hash(const uint8_t *data, size_t len, uint8_t out[16]) {
    static const uint32_t K[64] = {
        0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
        0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
        0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
        0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
        0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
        0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
        0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
        0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u
    };
    static const uint32_t S[64] = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5, 9,14,20,5, 9,14,20,5, 9,14,20,5, 9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
    };
    uint32_t a0 = 0x67452301u, b0 = 0xefcdab89u, c0 = 0x98badcfeu, d0 = 0x10325476u;
    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80u);
    while ((msg.size() % 64u) != 56u) msg.push_back(0);
    uint64_t bit_len = static_cast<uint64_t>(len) * 8u;
    for (int i = 0; i < 8; ++i) msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFFu));
    for (size_t off = 0; off < msg.size(); off += 64u) {
        uint32_t M[16];
        for (int i = 0; i < 16; ++i) {
            size_t j = off + i * 4u;
            M[i] = uint32_t(msg[j]) | (uint32_t(msg[j+1]) << 8) | (uint32_t(msg[j+2]) << 16) | (uint32_t(msg[j+3]) << 24);
        }
        uint32_t A = a0, B = b0, C = c0, D = d0;
        for (uint32_t i = 0; i < 64u; ++i) {
            uint32_t F, g;
            if (i < 16u) { F = (B & C) | ((~B) & D); g = i; }
            else if (i < 32u) { F = (D & B) | ((~D) & C); g = (5u * i + 1u) % 16u; }
            else if (i < 48u) { F = B ^ C ^ D; g = (3u * i + 5u) % 16u; }
            else { F = C ^ (B | (~D)); g = (7u * i) % 16u; }
            F = F + A + K[i] + M[g];
            A = D; D = C; C = B; B = B + rotl32(F, S[i]);
        }
        a0 += A; b0 += B; c0 += C; d0 += D;
    }
    uint32_t st[4] = {a0, b0, c0, d0};
    for (int i = 0; i < 4; ++i) {
        out[i*4+0] = uint8_t(st[i] & 0xFFu);
        out[i*4+1] = uint8_t((st[i] >> 8) & 0xFFu);
        out[i*4+2] = uint8_t((st[i] >> 16) & 0xFFu);
        out[i*4+3] = uint8_t((st[i] >> 24) & 0xFFu);
    }
}

void hmac_md5(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t out[16]) {
    uint8_t k[64]; std::memset(k, 0, 64);
    if (key_len > 64u) md5_hash(key, key_len, k);
    else std::memcpy(k, key, key_len);
    std::vector<uint8_t> inner(64u + data_len);
    for (int i = 0; i < 64; ++i) inner[i] = k[i] ^ 0x36u;
    if (data_len > 0) std::memcpy(inner.data() + 64u, data, data_len);
    uint8_t ihash[16];
    md5_hash(inner.data(), inner.size(), ihash);
    uint8_t outer[64 + 16];
    for (int i = 0; i < 64; ++i) outer[i] = k[i] ^ 0x5cu;
    std::memcpy(outer + 64, ihash, 16);
    md5_hash(outer, sizeof(outer), out);
}

void sha256_hash(const uint8_t *data, size_t len, uint8_t out[32]) {
    static const uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffa,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t H[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80u);
    while ((msg.size() % 64u) != 56u) msg.push_back(0);
    uint64_t bit_len = static_cast<uint64_t>(len) * 8u;
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFFu));
    for (size_t off = 0; off < msg.size(); off += 64u) {
        uint32_t W[64];
        for (int i = 0; i < 16; ++i) {
            size_t j = off + i * 4u;
            W[i] = (uint32_t(msg[j]) << 24) | (uint32_t(msg[j+1]) << 16) | (uint32_t(msg[j+2]) << 8) | uint32_t(msg[j+3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(W[i-15], 7) ^ rotr32(W[i-15], 18) ^ (W[i-15] >> 3);
            uint32_t s1 = rotr32(W[i-2], 17) ^ rotr32(W[i-2], 19) ^ (W[i-2] >> 10);
            W[i] = W[i-16] + s0 + W[i-7] + s1;
        }
        uint32_t a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + K[i] + W[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        H[0]+=a; H[1]+=b; H[2]+=c; H[3]+=d; H[4]+=e; H[5]+=f; H[6]+=g; H[7]+=h;
    }
    for (int i = 0; i < 8; ++i) {
        out[i*4+0] = uint8_t((H[i] >> 24) & 0xFFu);
        out[i*4+1] = uint8_t((H[i] >> 16) & 0xFFu);
        out[i*4+2] = uint8_t((H[i] >> 8) & 0xFFu);
        out[i*4+3] = uint8_t(H[i] & 0xFFu);
    }
}

void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t out[32]) {
    uint8_t k[64]; std::memset(k, 0, 64);
    if (key_len > 64u) sha256_hash(key, key_len, k);
    else std::memcpy(k, key, key_len);
    std::vector<uint8_t> inner(64u + data_len);
    for (int i = 0; i < 64; ++i) inner[i] = k[i] ^ 0x36u;
    if (data_len > 0) std::memcpy(inner.data() + 64u, data, data_len);
    uint8_t ihash[32];
    sha256_hash(inner.data(), inner.size(), ihash);
    uint8_t outer[64 + 32];
    for (int i = 0; i < 64; ++i) outer[i] = k[i] ^ 0x5cu;
    std::memcpy(outer + 64, ihash, 32);
    sha256_hash(outer, sizeof(outer), out);
}

std::mutex g_smb2_sk_mu;
std::unordered_map<uint64_t, std::array<uint8_t, 16>> g_smb2_session_keys;
// Per-handle directory enumeration state now lives on OpenHandle.

bool derive_ntlmv2_session_key_from_secbuf(const uint8_t *sec, size_t sec_len,
                                           const std::string &password,
                                           std::array<uint8_t, 16> *key_out) {
    // Locate "NTLMSSP\0" Type 3 message inside SPNEGO blob
    const uint8_t *ntlm = nullptr;
    size_t nlen = 0;
    for (size_t i = 0; i + 64u <= sec_len; ++i) {
        if (std::memcmp(sec + i, "NTLMSSP\0", 8) == 0 && sec[i + 8] == 0x03) {
            ntlm = sec + i;
            nlen = sec_len - i;
            break;
        }
    }
    if (!ntlm || nlen < 64u) return false;
    auto u16 = [&](size_t o) -> uint16_t { return uint16_t(ntlm[o]) | (uint16_t(ntlm[o+1]) << 8); };
    auto u32 = [&](size_t o) -> uint32_t {
        return uint32_t(ntlm[o]) | (uint32_t(ntlm[o+1]) << 8) | (uint32_t(ntlm[o+2]) << 16) | (uint32_t(ntlm[o+3]) << 24);
    };
    uint16_t nt_resp_len = u16(20); uint32_t nt_resp_off = u32(24);
    uint16_t dom_len     = u16(28); uint32_t dom_off     = u32(32);
    uint16_t usr_len     = u16(36); uint32_t usr_off     = u32(40);
    uint16_t enc_sk_len  = u16(52); uint32_t t3_flags    = u32(60);
    if (smb3_trace_enabled()) {
        std::string u_ascii, d_ascii;
        for (size_t i = 0; i + 1u < usr_len && size_t(usr_off)+i+1u < nlen; i += 2u) u_ascii.push_back(char(ntlm[usr_off+i]));
        for (size_t i = 0; i + 1u < dom_len && size_t(dom_off)+i+1u < nlen; i += 2u) d_ascii.push_back(char(ntlm[dom_off+i]));
        std::fprintf(stderr, "[smb3] NTLM3 user='%s' dom='%s' nt_len=%u enc_sk=%u flags=0x%08x\n",
                     u_ascii.c_str(), d_ascii.c_str(), nt_resp_len, enc_sk_len, t3_flags);
        std::fflush(stderr);
    }
    if (nt_resp_len < 16u || size_t(nt_resp_off) + nt_resp_len > nlen) return false;
    if (size_t(dom_off) + dom_len > nlen || size_t(usr_off) + usr_len > nlen) return false;

    std::vector<uint8_t> pass16;
    pass16.reserve(password.size() * 2u);
    for (unsigned char ch : password) { pass16.push_back(ch); pass16.push_back(0); }
    uint8_t nt_hash[16];
    md4_hash(pass16.data(), pass16.size(), nt_hash);

    std::vector<uint8_t> user_dom;
    user_dom.reserve(usr_len + dom_len);
    for (size_t i = 0; i + 1u < usr_len; i += 2u) {
        uint8_t lo = ntlm[usr_off + i];
        uint8_t hi = ntlm[usr_off + i + 1u];
        if (hi == 0 && lo >= 'a' && lo <= 'z') lo = uint8_t(lo - 'a' + 'A');
        user_dom.push_back(lo);
        user_dom.push_back(hi);
    }
    if (dom_len > 0) {
        user_dom.insert(user_dom.end(), ntlm + dom_off, ntlm + dom_off + dom_len);
    }
    uint8_t resp_key_nt[16];
    hmac_md5(nt_hash, 16, user_dom.data(), user_dom.size(), resp_key_nt);

    uint8_t session_base_key[16];
    hmac_md5(resp_key_nt, 16, ntlm + nt_resp_off, 16, session_base_key);
    std::memcpy(key_out->data(), session_base_key, 16);
    return true;
}

constexpr size_t kSmb2HeaderSize = 64;

constexpr uint16_t kCmdNegotiate = 0x0000;
constexpr uint16_t kCmdSessionSetup = 0x0001;
constexpr uint16_t kCmdLogoff = 0x0002;
constexpr uint16_t kCmdTreeConnect = 0x0003;
constexpr uint16_t kCmdTreeDisconnect = 0x0004;
constexpr uint16_t kCmdCreate = 0x0005;
constexpr uint16_t kCmdClose = 0x0006;
constexpr uint16_t kCmdFlush = 0x0007;
constexpr uint16_t kCmdRead = 0x0008;
constexpr uint16_t kCmdWrite = 0x0009;
constexpr uint16_t kCmdIoctl = 0x000B;
constexpr uint16_t kCmdEcho = 0x000D;
constexpr uint16_t kCmdQueryDirectory = 0x000E;
constexpr uint16_t kCmdQueryInfo = 0x0010;
constexpr uint16_t kCmdSetInfo = 0x0011;

constexpr uint32_t kFlagServerToRedir = 0x00000001u;
constexpr uint32_t kFlagRelatedOperations = 0x00000004u;

constexpr uint64_t kRelatedFileIdSentinel = 0xFFFFFFFFFFFFFFFFULL;
constexpr uint32_t kRelatedTreeIdSentinel = 0xFFFFFFFFu;

// SMB2 Negotiate capabilities
constexpr uint32_t kCapLeasing = 0x00000002u;
constexpr uint32_t kCapLargeMtu = 0x00000004u;
constexpr uint32_t kCapMultiChannel = 0x00000008u;
constexpr uint32_t kCapDirectoryLeasing = 0x00000020u;

// SMB2 Oplock & Lease flags
constexpr uint8_t kOplockLevelNone = 0x00;
constexpr uint8_t kOplockLevelLease = 0xFF;
constexpr uint32_t kLeaseReadCaching = 0x00000001u;
constexpr uint32_t kLeaseHandleCaching = 0x00000002u;
constexpr uint32_t kLeaseWriteCaching = 0x00000004u;

// NTSTATUS codes
constexpr uint32_t kStatusSuccess = 0x00000000u;
constexpr uint32_t kStatusNoMoreFiles = 0x80000006u;
constexpr uint32_t kStatusNotImplemented = 0xC0000002u;
constexpr uint32_t kStatusInvalidParameter = 0xC000000Du;
constexpr uint32_t kStatusEndOfFile = 0xC0000011u;
constexpr uint32_t kStatusAccessDenied = 0xC0000022u;
constexpr uint32_t kStatusObjectNameInvalid = 0xC0000033u;
constexpr uint32_t kStatusObjectNameNotFound = 0xC0000034u;
constexpr uint32_t kStatusObjectPathNotFound = 0xC000003Au;
constexpr uint32_t kStatusNotADirectory = 0xC0000103u;
constexpr uint32_t kStatusObjectNameCollision = 0xC0000035u;
constexpr uint32_t kStatusDiskFull = 0xC000007Fu;
constexpr uint32_t kStatusMediaWriteProtected = 0xC00000A2u;
constexpr uint32_t kStatusNotSupported = 0xC00000BBu;
constexpr uint32_t kStatusFileClosed = 0xC0000128u;
constexpr uint32_t kStatusBadNetworkName = 0xC00000CCu;

// File attributes
constexpr uint32_t kAttrReadonly = 0x00000001u;
constexpr uint32_t kAttrDirectory = 0x00000010u;
constexpr uint32_t kAttrNormal = 0x00000080u;
constexpr uint32_t kAttrOffline = 0x00001000u;
constexpr uint32_t kAttrRecallOnDataAccess = 0x00400000u;

inline uint32_t compute_smb3_file_attrs(bool is_dir, bool read_only, bool remote_cold) noexcept {
    if (is_dir) return kAttrDirectory;
    uint32_t attrs = read_only ? kAttrReadonly : kAttrNormal;
    if (remote_cold) {
        attrs = (attrs & ~kAttrNormal) | kAttrOffline | kAttrRecallOnDataAccess;
    }
    return attrs;
}

// Create dispositions
constexpr uint32_t kFileSupersede = 0;
constexpr uint32_t kFileOpen = 1;
constexpr uint32_t kFileCreate = 2;
constexpr uint32_t kFileOpenIf = 3;
constexpr uint32_t kFileOverwrite = 4;
constexpr uint32_t kFileOverwriteIf = 5;

// Create options
constexpr uint32_t kFileDirectoryFile = 0x00000001u;
constexpr uint32_t kFileDeleteOnClose = 0x00001000u;

// SHM Portal & Ring Header Magics (8 bytes)
constexpr char kPortalMagic[8] = {'P', 'L', 'Y', 'S', 'H', 'M', '0', '1'};
constexpr char kDirectPortalMagic[8] = {'P', 'L', 'Y', 'D', 'I', 'R', '0', '1'};
constexpr char kRingMagic[8] = {'P', 'L', 'Y', 'R', 'N', 'G', '0', '1'};

inline void cpu_relax() {
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
    _mm_pause();
#else
    std::this_thread::yield();
#endif
}

// Little-endian helpers
uint16_t rd16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}
uint32_t rd32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t rd64(const uint8_t *p) {
    return static_cast<uint64_t>(rd32(p)) | (static_cast<uint64_t>(rd32(p + 4)) << 32);
}
void wr16(std::vector<uint8_t> &v, size_t off, uint16_t val) {
    v[off] = static_cast<uint8_t>(val & 0xFFu);
    v[off + 1] = static_cast<uint8_t>((val >> 8) & 0xFFu);
}
void wr32(std::vector<uint8_t> &v, size_t off, uint32_t val) {
    v[off] = static_cast<uint8_t>(val & 0xFFu);
    v[off + 1] = static_cast<uint8_t>((val >> 8) & 0xFFu);
    v[off + 2] = static_cast<uint8_t>((val >> 16) & 0xFFu);
    v[off + 3] = static_cast<uint8_t>((val >> 24) & 0xFFu);
}
void wr64(std::vector<uint8_t> &v, size_t off, uint64_t val) {
    wr32(v, off, static_cast<uint32_t>(val & 0xFFFFFFFFu));
    wr32(v, off + 4, static_cast<uint32_t>(val >> 32));
}
void wr32_raw(uint8_t *p, uint32_t val) {
    p[0] = static_cast<uint8_t>(val & 0xFFu);
    p[1] = static_cast<uint8_t>((val >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((val >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((val >> 24) & 0xFFu);
}
void wr64_raw(uint8_t *p, uint64_t val) {
    wr32_raw(p, static_cast<uint32_t>(val & 0xFFFFFFFFu));
    wr32_raw(p + 4, static_cast<uint32_t>(val >> 32));
}
void push16(std::vector<uint8_t> &v, uint16_t val) {
    size_t off = v.size();
    v.resize(off + 2);
    wr16(v, off, val);
}
void push32(std::vector<uint8_t> &v, uint32_t val) {
    size_t off = v.size();
    v.resize(off + 4);
    wr32(v, off, val);
}

uint64_t fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(data[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

uint64_t unix_to_filetime(uint64_t unix_sec) {
    if (unix_sec == 0) unix_sec = static_cast<uint64_t>(std::time(nullptr));
    return (unix_sec + 11644473600ULL) * 10000000ULL;
}

std::string utf16le_to_utf8(const uint8_t *data, size_t byte_len) {
    std::string out;
    size_t n = byte_len / 2;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        uint16_t cu = rd16(data + i * 2);
        if (cu == 0) break;
        if (cu < 0x80) {
            out.push_back(static_cast<char>(cu));
        } else if (cu < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cu >> 6)));
            out.push_back(static_cast<char>(0x80 | (cu & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xE0 | (cu >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cu >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cu & 0x3F)));
        }
    }
    return out;
}

std::vector<uint8_t> utf8_to_utf16le(const std::string &s) {
    std::vector<uint8_t> out;
    out.reserve(s.size() * 2);
    for (unsigned char c : s) {
        push16(out, static_cast<uint16_t>(c));
    }
    return out;
}

std::string parent_rel(const std::string &rel) {
    size_t pos = rel.rfind('/');
    return (pos == std::string::npos) ? std::string() : rel.substr(0, pos);
}

std::string base_rel(const std::string &rel) {
    size_t pos = rel.rfind('/');
    return (pos == std::string::npos) ? rel : rel.substr(pos + 1);
}

uint64_t current_pid() {
#ifdef _WIN32
    return static_cast<uint64_t>(::GetCurrentProcessId());
#else
    return static_cast<uint64_t>(::getpid());
#endif
}

void tune_loopback_socket(int64_t s, bool is_listener) {
    int buf_sz = 4 * 1024 * 1024;  // 4 MiB socket buffers
#ifdef _WIN32
    SOCKET ws = static_cast<SOCKET>(s);
    ::setsockopt(ws, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char *>(&buf_sz), sizeof(buf_sz));
    ::setsockopt(ws, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char *>(&buf_sz), sizeof(buf_sz));
    if (!is_listener) {
        int nodelay = 1;
        ::setsockopt(ws, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&nodelay), sizeof(nodelay));
    }
    constexpr DWORD kSioLoopbackFastPath = 0x98000010u;
    int fast_path = 1;
    DWORD bytes_ret = 0;
    ::WSAIoctl(ws, kSioLoopbackFastPath, &fast_path, sizeof(fast_path),
               nullptr, 0, &bytes_ret, nullptr, nullptr);
#else
    int fd = static_cast<int>(s);
    ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    if (!is_listener) {
        int nodelay = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    }
#endif
}

#ifdef _WIN32
void ensure_winsock() {
    static std::once_flag once;
    std::call_once(once, []() {
        WSADATA wsa{};
        ::WSAStartup(MAKEWORD(2, 2), &wsa);
    });
}
void close_sock(int64_t s) {
    if (s >= 0) {
        ::shutdown(static_cast<SOCKET>(s), SD_BOTH);
        ::closesocket(static_cast<SOCKET>(s));
    }
}
bool send_all(int64_t s, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int chunk = static_cast<int>(std::min<size_t>(len - sent, 4u * 1024u * 1024u));
        int n = ::send(static_cast<SOCKET>(s), reinterpret_cast<const char *>(buf + sent), chunk, 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
bool recv_all(int64_t s, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int chunk = static_cast<int>(std::min<size_t>(len - got, 4u * 1024u * 1024u));
        int n = ::recv(static_cast<SOCKET>(s), reinterpret_cast<char *>(buf + got), chunk, 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}
#else
void close_sock(int64_t s) {
    if (s >= 0) {
        ::shutdown(static_cast<int>(s), SHUT_RDWR);
        ::close(static_cast<int>(s));
    }
}
bool send_all(int64_t s, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
#ifdef MSG_NOSIGNAL
        ssize_t n = ::send(static_cast<int>(s), buf + sent, len - sent, MSG_NOSIGNAL);
#else
        ssize_t n = ::send(static_cast<int>(s), buf + sent, len - sent, 0);
#endif
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
bool recv_all(int64_t s, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = ::recv(static_cast<int>(s), buf + got, len - got, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}
#endif

void init_smb2_reply_header(std::vector<uint8_t> &reply,
                            uint16_t cmd,
                            uint32_t status,
                            uint64_t msg_id,
                            uint32_t tree_id,
                            uint64_t session_id,
                            uint16_t credits = 1,
                            bool is_related = false) {
    reply.assign(kSmb2HeaderSize, 0);
    std::memcpy(reply.data(), kSmb2Magic, 4);
    wr16(reply, 4, static_cast<uint16_t>(kSmb2HeaderSize));
    wr16(reply, 6, 1);
    wr32(reply, 8, status);
    wr16(reply, 12, cmd);
    wr16(reply, 14, credits);
    wr32(reply, 16, kFlagServerToRedir | (is_related ? kFlagRelatedOperations : 0u));
    wr32(reply, 20, 0);
    wr64(reply, 24, msg_id);
    wr32(reply, 36, tree_id);
    wr64(reply, 40, session_id);
}

void append_smb2_error_body(std::vector<uint8_t> &reply) {
    push16(reply, 9);
    reply.push_back(0);
    reply.push_back(0);
    push32(reply, 0);
    reply.push_back(0);
}

struct ParsedLeaseRequest {
    bool present = false;
    bool is_v2 = false;
    uint8_t lease_key[16]{};
    uint32_t requested_state = 0;
    uint8_t parent_lease_key[16]{};
    uint32_t flags = 0;
};

ParsedLeaseRequest parse_create_lease_context(const uint8_t *pdu,
                                              size_t pdu_len,
                                              uint32_t ctx_off,
                                              uint32_t ctx_len) {
    ParsedLeaseRequest res{};
    if (ctx_off < kSmb2HeaderSize || ctx_len == 0 ||
        static_cast<size_t>(ctx_off) + static_cast<size_t>(ctx_len) > pdu_len) {
        return res;
    }
    size_t pos = ctx_off;
    size_t end = static_cast<size_t>(ctx_off) + static_cast<size_t>(ctx_len);
    for (int guard = 0; guard < 16 && pos + 16 <= end; ++guard) {
        uint32_t next = rd32(pdu + pos + 0);
        uint16_t name_off = rd16(pdu + pos + 4);
        uint16_t name_len = rd16(pdu + pos + 6);
        uint16_t data_off = rd16(pdu + pos + 10);
        uint32_t data_len = rd32(pdu + pos + 12);
        if (name_len == 4 &&
            pos + name_off + 4 <= end &&
            std::memcmp(pdu + pos + name_off, "RqLs", 4) == 0) {
            if (pos + data_off + 32 <= end && data_len >= 32) {
                const uint8_t *d = pdu + pos + data_off;
                res.present = true;
                std::memcpy(res.lease_key, d + 0, 16);
                res.requested_state = rd32(d + 16);
                res.flags = rd32(d + 20);
                if (data_len >= 52 && pos + data_off + 52 <= end) {
                    res.is_v2 = true;
                    std::memcpy(res.parent_lease_key, d + 32, 16);
                }
                return res;
            }
        }
        if (next == 0 || pos + next > end) break;
        pos += next;
    }
    return res;
}

void append_lease_response_context(std::vector<uint8_t> &reply,
                                   size_t create_body_base,
                                   const ParsedLeaseRequest &req,
                                   uint32_t granted_state) {
    while ((reply.size() & 7u) != 0) reply.push_back(0);
    uint32_t ctx_off = static_cast<uint32_t>(reply.size());
    const uint32_t data_len = req.is_v2 ? 52u : 32u;
    const size_t ctx_size = 24u + data_len;
    reply.resize(ctx_off + ctx_size, 0);

    wr32(reply, ctx_off + 0, 0);
    wr16(reply, ctx_off + 4, 16);
    wr16(reply, ctx_off + 6, 4);
    wr16(reply, ctx_off + 10, 24);
    wr32(reply, ctx_off + 12, data_len);
    std::memcpy(reply.data() + ctx_off + 16, "RqLs", 4);

    size_t d = ctx_off + 24;
    std::memcpy(reply.data() + d + 0, req.lease_key, 16);
    wr32(reply, d + 16, granted_state);
    wr32(reply, d + 20, req.flags & 0x00000004u);
    wr64(reply, d + 24, 0);
    if (req.is_v2) {
        std::memcpy(reply.data() + d + 32, req.parent_lease_key, 16);
        wr16(reply, d + 48, 1);
        wr16(reply, d + 50, 0);
    }

    reply[create_body_base + 2] = kOplockLevelLease;
    wr32(reply, create_body_base + 80, ctx_off);
    wr32(reply, create_body_base + 84, static_cast<uint32_t>(ctx_size));
}

}  // namespace

// ---- HostDirReadonlySource (Lock-Free POSIX / Thread-Safe Win32 LRU Handle Pool) ----

HostDirReadonlySource::OpenFd::~OpenFd() {
    if (raw_handle < 0) return;
#ifdef _WIN32
    HANDLE wh = reinterpret_cast<HANDLE>(static_cast<intptr_t>(raw_handle));
    if (wh != INVALID_HANDLE_VALUE && wh != nullptr) {
        ::CloseHandle(wh);
    }
#else
    ::close(static_cast<int>(raw_handle));
#endif
}

HostDirReadonlySource::HostDirReadonlySource(std::string root_dir, size_t max_open_handles)
    : root_dir_(std::move(root_dir)),
      max_open_handles_(std::max<size_t>(1, max_open_handles)) {}

HostDirReadonlySource::~HostDirReadonlySource() {
    std::lock_guard<std::mutex> lk(pool_mu_);
    pool_.clear();
    lru_order_.clear();
}

std::shared_ptr<HostDirReadonlySource::OpenFd>
HostDirReadonlySource::acquire_handle(const std::string &rel_path) const {
    {
        std::lock_guard<std::mutex> lk(pool_mu_);
        auto it = pool_.find(rel_path);
        if (it != pool_.end()) {
            lru_order_.splice(lru_order_.begin(), lru_order_, it->second.second);
            return it->second.first;
        }
    }

    // Open outside pool_mu_ to avoid blocking concurrent threads on open()
    fs::path p = fs::path(root_dir_) / rel_path;
    int64_t raw = -1;
#ifdef _WIN32
    HANDLE wh = ::CreateFileW(
        p.wstring().c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (wh == INVALID_HANDLE_VALUE) return nullptr;
    raw = static_cast<int64_t>(reinterpret_cast<intptr_t>(wh));
#else
    int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return nullptr;
    raw = static_cast<int64_t>(fd);
#endif
    auto guard = std::make_shared<OpenFd>(raw);

    std::lock_guard<std::mutex> lk(pool_mu_);
    auto it = pool_.find(rel_path);
    if (it != pool_.end()) {
        lru_order_.splice(lru_order_.begin(), lru_order_, it->second.second);
        return it->second.first;  // guard closes duplicate handle on scope exit
    }
    if (pool_.size() >= max_open_handles_ && !lru_order_.empty()) {
        const std::string &victim = lru_order_.back();
        pool_.erase(victim);
        lru_order_.pop_back();
    }
    lru_order_.push_front(rel_path);
    pool_.emplace(rel_path, std::make_pair(guard, lru_order_.begin()));
    return guard;
}

namespace {
#ifdef _WIN32
inline uint64_t win_filetime_to_unix_sec(const FILETIME &ft_in) {
    uint64_t ft = (static_cast<uint64_t>(ft_in.dwHighDateTime) << 32) |
                  static_cast<uint64_t>(ft_in.dwLowDateTime);
    if (ft >= 116444736000000000ULL) {
        return (ft - 116444736000000000ULL) / 10000000ULL;
    }
    return 1700000000ULL;
}

inline std::string wide_to_utf8_fast(const wchar_t *wstr) {
    if (!wstr || !wstr[0]) return {};
    int needed = ::WideCharToMultiByte(CP_UTF8, 0, wstr, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return {};
    std::string out(static_cast<size_t>(needed - 1), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, wstr, -1, &out[0], needed, nullptr, nullptr);
    return out;
}
#endif

inline uint64_t steady_now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}
} // namespace

bool HostDirReadonlySource::stat_entry(const std::string &rel_path, Smb3EntryMeta *out) const {
    if (!out) return false;
    fs::path p = rel_path.empty() ? fs::path(root_dir_) : (fs::path(root_dir_) / rel_path);
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!::GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &fad)) {
        return false;
    }
    out->name = base_rel(rel_path);
    out->is_dir = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    out->size = out->is_dir
        ? 0ULL
        : ((static_cast<uint64_t>(fad.nFileSizeHigh) << 32) |
           static_cast<uint64_t>(fad.nFileSizeLow));
    out->mtime_unix_sec = win_filetime_to_unix_sec(fad.ftLastWriteTime);
    return true;
#else
    struct stat st{};
    if (::stat(p.c_str(), &st) != 0) {
        return false;
    }
    out->name = base_rel(rel_path);
    out->is_dir = S_ISDIR(st.st_mode);
    out->size = out->is_dir ? 0ULL : static_cast<uint64_t>(st.st_size);
    out->mtime_unix_sec = (st.st_mtime > 0) ? static_cast<uint64_t>(st.st_mtime) : 1700000000ULL;
    return true;
#endif
}

bool HostDirReadonlySource::list_dir(const std::string &rel_path, std::vector<Smb3EntryMeta> *out) const {
    if (!out) return false;
    out->clear();
    fs::path p = rel_path.empty() ? fs::path(root_dir_) : (fs::path(root_dir_) / rel_path);
#ifdef _WIN32
    std::wstring pattern = p.wstring();
    if (!pattern.empty() && pattern.back() != L'\\' && pattern.back() != L'/') {
        pattern.push_back(L'\\');
    }
    pattern.push_back(L'*');
    WIN32_FIND_DATAW ffd{};
    HANDLE h = ::FindFirstFileExW(pattern.c_str(),
                                  FindExInfoBasic,
                                  &ffd,
                                  FindExSearchNameMatch,
                                  nullptr,
                                  FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = ::GetLastError();
        if (err == ERROR_FILE_NOT_FOUND) {
            DWORD attrs = ::GetFileAttributesW(p.c_str());
            return (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0);
        }
        return false;
    }
    do {
        const wchar_t *fn = ffd.cFileName;
        if (fn[0] == L'.' && (fn[1] == L'\0' || (fn[1] == L'.' && fn[2] == L'\0'))) {
            continue;
        }
        Smb3EntryMeta m;
        m.name = wide_to_utf8_fast(fn);
        m.is_dir = (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        m.size = m.is_dir
            ? 0ULL
            : ((static_cast<uint64_t>(ffd.nFileSizeHigh) << 32) |
               static_cast<uint64_t>(ffd.nFileSizeLow));
        m.mtime_unix_sec = win_filetime_to_unix_sec(ffd.ftLastWriteTime);
        out->push_back(std::move(m));
    } while (::FindNextFileW(h, &ffd));
    ::FindClose(h);
    return true;
#else
    DIR *dir = ::opendir(p.c_str());
    if (!dir) return false;
    int dfd = ::dirfd(dir);
    struct dirent *ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
        const char *fn = ent->d_name;
        if (fn[0] == '.' && (fn[1] == '\0' || (fn[1] == '.' && fn[2] == '\0'))) {
            continue;
        }
        struct stat st{};
        if (dfd >= 0) {
            if (::fstatat(dfd, fn, &st, 0) != 0) continue;
        } else {
            fs::path child = p / fn;
            if (::stat(child.c_str(), &st) != 0) continue;
        }
        Smb3EntryMeta m;
        m.name = fn;
        m.is_dir = S_ISDIR(st.st_mode);
        m.size = m.is_dir ? 0ULL : static_cast<uint64_t>(st.st_size);
        m.mtime_unix_sec = (st.st_mtime > 0) ? static_cast<uint64_t>(st.st_mtime) : 1700000000ULL;
        out->push_back(std::move(m));
    }
    ::closedir(dir);
    return true;
#endif
}

int64_t HostDirReadonlySource::read_at(const std::string &rel_path,
                                       uint64_t offset,
                                       uint8_t *buf,
                                       size_t len) const {
    if (!buf) return -1;
    auto handle = acquire_handle(rel_path);
    if (!handle) return -1;

#ifndef _WIN32
    // Lock-free atomic positioned read across all Multichannel threads!
    ssize_t n = ::pread(static_cast<int>(handle->raw_handle), buf, len, static_cast<off_t>(offset));
    return (n < 0) ? -1 : static_cast<int64_t>(n);
#else
    std::lock_guard<std::mutex> iolk(handle->io_mu);
    HANDLE wh = reinterpret_cast<HANDLE>(static_cast<intptr_t>(handle->raw_handle));
    size_t total = 0;
    while (total < len) {
        OVERLAPPED ov{};
        uint64_t pos = offset + total;
        ov.Offset = static_cast<DWORD>(pos & 0xFFFFFFFFULL);
        ov.OffsetHigh = static_cast<DWORD>(pos >> 32);
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - total, 0x7FFFFFFFu));
        DWORD got = 0;
        BOOL ok = ::ReadFile(wh, buf + total, chunk, &got, &ov);
        if (!ok) {
            DWORD err = ::GetLastError();
            if (err == ERROR_HANDLE_EOF) break;
            return (total > 0) ? static_cast<int64_t>(total) : -1;
        }
        if (got == 0) break;
        total += static_cast<size_t>(got);
        if (got < chunk) break;
    }
    return static_cast<int64_t>(total);
#endif
}

uint64_t HostDirReadonlySource::total_virtual_bytes() const {
    std::call_once(total_bytes_once_, [this]() {
        uint64_t total = 0;
        std::error_code ec;
        for (const auto &ent : fs::recursive_directory_iterator(root_dir_, ec)) {
            if (ec) break;
            std::error_code fec;
            if (ent.is_regular_file(fec)) total += ent.file_size(fec);
        }
        cached_total_bytes_ = total;
    });
    return cached_total_bytes_;
}

bool HostDirReadonlySource::resolve_direct_backing(const std::string &rel_path,
                                                   Smb3DirectBacking *out) const {
    if (!out || rel_path.empty()) return false;
    fs::path p = fs::path(root_dir_) / rel_path;
#ifdef _WIN32
    auto handle = acquire_handle(rel_path);
    if (!handle) return false;
    HANDLE wh = reinterpret_cast<HANDLE>(static_cast<intptr_t>(handle->raw_handle));
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(wh, &info)) return false;
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return false;
    uint64_t sz = (static_cast<uint64_t>(info.nFileSizeHigh) << 32) |
                  static_cast<uint64_t>(info.nFileSizeLow);
    if (sz == 0) return false;
    out->host_path = p.string();
    out->byte_offset = 0;
    out->byte_length = sz;
    out->file_seal = (static_cast<uint64_t>(info.dwVolumeSerialNumber) << 32) ^
                     ((static_cast<uint64_t>(info.nFileIndexHigh) << 32) |
                      static_cast<uint64_t>(info.nFileIndexLow));
    out->mtime_ns = ((static_cast<uint64_t>(info.ftLastWriteTime.dwHighDateTime) << 32) |
                     static_cast<uint64_t>(info.ftLastWriteTime.dwLowDateTime)) * 100ULL;
    return true;
#else
    struct stat st{};
    if (::stat(p.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) return false;
    out->host_path = p.string();
    out->byte_offset = 0;
    out->byte_length = static_cast<uint64_t>(st.st_size);
    out->file_seal = (static_cast<uint64_t>(st.st_dev) << 32) ^ static_cast<uint64_t>(st.st_ino);
#ifdef __APPLE__
    out->mtime_ns = static_cast<uint64_t>(st.st_mtimespec.tv_sec) * 1000000000ULL +
                    static_cast<uint64_t>(st.st_mtimespec.tv_nsec);
#else
    out->mtime_ns = static_cast<uint64_t>(st.st_mtim.tv_sec) * 1000000000ULL +
                    static_cast<uint64_t>(st.st_mtim.tv_nsec);
#endif
    return true;
#endif
}

bool HostDirReadonlySource::advise_read(const std::string &rel_path,
                                        uint64_t offset,
                                        size_t len,
                                        uint32_t /*flags*/) const {
    if (len == 0) return false;
    auto handle = acquire_handle(rel_path);
    if (!handle) return false;
#ifdef __linux__
    return ::posix_fadvise(static_cast<int>(handle->raw_handle),
                           static_cast<off_t>(offset),
                           static_cast<off_t>(len),
                           POSIX_FADV_WILLNEED) == 0;
#else
    (void)offset;
    return true;
#endif
}

bool HostDirReadonlySource::supports_zero_copy_sendfile() const {
#if defined(__linux__) || defined(_WIN32)
    return true;
#else
    return false;
#endif
}

bool HostDirReadonlySource::sendfile_to_socket(const std::string &rel_path,
                                               uint64_t offset,
                                               size_t len,
                                               int64_t client_sock,
                                               const uint8_t *hdr,
                                               size_t hdr_len) const {
    auto handle = acquire_handle(rel_path);
    if (!handle) return false;
#ifdef __linux__
    // Send NetBIOS + SMB2 READ header with MSG_MORE so kernel coalesces with sendfile()
    size_t hsent = 0;
    while (hsent < hdr_len) {
        int sflags = MSG_NOSIGNAL;
        if (len > 0) sflags |= MSG_MORE;
        ssize_t n = ::send(static_cast<int>(client_sock), hdr + hsent, hdr_len - hsent, sflags);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        hsent += static_cast<size_t>(n);
    }
    off_t sf_off = static_cast<off_t>(offset);
    size_t rem = len;
    int fd = static_cast<int>(handle->raw_handle);
    int sfd = static_cast<int>(client_sock);
    while (rem > 0) {
        ssize_t n = ::sendfile(sfd, fd, &sf_off, rem);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        rem -= static_cast<size_t>(n);
    }
    return true;
#elif defined(_WIN32)
    SOCKET ws = static_cast<SOCKET>(client_sock);
    static std::atomic<LPFN_TRANSMITFILE> cached_tx{nullptr};
    LPFN_TRANSMITFILE fn_tx = cached_tx.load(std::memory_order_acquire);
    if (!fn_tx) {
        GUID guid = WSAID_TRANSMITFILE;
        DWORD bytes_ret = 0;
        if (::WSAIoctl(ws, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof(guid),
                       &fn_tx, sizeof(fn_tx), &bytes_ret, nullptr, nullptr) == 0 && fn_tx) {
            cached_tx.store(fn_tx, std::memory_order_release);
        }
    }
    if (!fn_tx || len > 0x7FFFFFFEu) return false;
    std::lock_guard<std::mutex> iolk(handle->io_mu);
    HANDLE wh = reinterpret_cast<HANDLE>(static_cast<intptr_t>(handle->raw_handle));
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(offset);
    if (!::SetFilePointerEx(wh, li, nullptr, FILE_BEGIN)) return false;
    TRANSMIT_FILE_BUFFERS tfb{};
    tfb.Head = const_cast<uint8_t *>(hdr);
    tfb.HeadLength = static_cast<DWORD>(hdr_len);
    return fn_tx(ws, wh, static_cast<DWORD>(len), 0, nullptr, &tfb, 0) != FALSE;
#else
    (void)offset;
    (void)len;
    (void)client_sock;
    (void)hdr;
    (void)hdr_len;
    return false;
#endif
}

// ---- ShmPortalRegion RAII ----

Smb3LoopbackServer::ShmPortalRegion::~ShmPortalRegion() {
#ifdef _WIN32
    if (mapped_ptr) {
        ::UnmapViewOfFile(mapped_ptr);
        mapped_ptr = nullptr;
    }
    if (os_handle >= 0) {
        HANDLE h = reinterpret_cast<HANDLE>(static_cast<intptr_t>(os_handle));
        if (h != nullptr && h != INVALID_HANDLE_VALUE) ::CloseHandle(h);
        os_handle = -1;
    }
#else
    if (mapped_ptr && mapped_ptr != MAP_FAILED && total_size > 0) {
        ::munmap(mapped_ptr, static_cast<size_t>(total_size));
        mapped_ptr = nullptr;
    }
    if (os_handle >= 0) {
        ::close(static_cast<int>(os_handle));
        os_handle = -1;
    }
    if (!shm_name.empty()) {
        ::shm_unlink(shm_name.c_str());
    }
#endif
}

Smb3LoopbackServer::ShmRingRegion::~ShmRingRegion() {
    stop_flag.store(true, std::memory_order_release);
    if (worker.joinable()) {
        worker.join();
    }
#ifdef _WIN32
    if (mapped_ptr) {
        ::UnmapViewOfFile(mapped_ptr);
        mapped_ptr = nullptr;
    }
    if (os_handle >= 0) {
        HANDLE h = reinterpret_cast<HANDLE>(static_cast<intptr_t>(os_handle));
        if (h != nullptr && h != INVALID_HANDLE_VALUE) ::CloseHandle(h);
        os_handle = -1;
    }
#else
    if (mapped_ptr && mapped_ptr != MAP_FAILED && total_size > 0) {
        ::munmap(mapped_ptr, static_cast<size_t>(total_size));
        mapped_ptr = nullptr;
    }
    if (os_handle >= 0) {
        ::close(static_cast<int>(os_handle));
        os_handle = -1;
    }
    if (!shm_name.empty()) {
        ::shm_unlink(shm_name.c_str());
    }
#endif
}

// ---- Smb3LoopbackServer ----

Smb3LoopbackServer::Smb3LoopbackServer(std::shared_ptr<ISmb3ReadonlySource> source,
                                       Smb3ServerOptions opts)
    : source_(std::move(source)), opts_(std::move(opts)) {
    const uint8_t guid[16] = {
        0x50, 0x4C, 0x59, 0x46, 0x53, 0x33, 0x4C, 0x42,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };
    std::memcpy(server_guid_, guid, 16);
}

Smb3LoopbackServer::~Smb3LoopbackServer() {
    stop();
}

bool Smb3LoopbackServer::normalize_rel_path(const std::string &raw, std::string *out) {
    if (!out) return false;
    std::string s = raw;
    std::replace(s.begin(), s.end(), '\\', '/');
    std::vector<std::string> parts;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && s[i] == '/') ++i;
        if (i >= s.size()) break;
        size_t j = s.find('/', i);
        std::string seg = (j == std::string::npos) ? s.substr(i) : s.substr(i, j - i);
        if (seg == "..") return false;
        if (seg != "." && !seg.empty()) {
            parts.push_back(std::move(seg));
        }
        if (j == std::string::npos) break;
        i = j + 1;
    }
    std::string res;
    for (size_t k = 0; k < parts.size(); ++k) {
        if (k > 0) res.push_back('/');
        res.append(parts[k]);
    }
    *out = std::move(res);
    return true;
}

bool Smb3LoopbackServer::start() {
    if (running_.load(std::memory_order_acquire)) return true;
#ifdef _WIN32
    ensure_winsock();
#endif
    int64_t sock = static_cast<int64_t>(::socket(AF_INET, SOCK_STREAM, 0));
    if (sock < 0) {
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "socket() failed";
        return false;
    }

    int opt = 1;
    ::setsockopt(static_cast<int>(sock), SOL_SOCKET, SO_REUSEADDR,
                 reinterpret_cast<const char *>(&opt), sizeof(opt));
    tune_loopback_socket(sock, /*is_listener=*/true);

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(opts_.port);
    if (::inet_pton(AF_INET, opts_.bind_address.c_str(), &addr.sin_addr) != 1) {
        close_sock(sock);
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "invalid bind_address: " + opts_.bind_address;
        return false;
    }

    if (::bind(static_cast<int>(sock), reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        close_sock(sock);
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "bind() failed on " + opts_.bind_address;
        return false;
    }

    if (::listen(static_cast<int>(sock), 64) != 0) {
        close_sock(sock);
        std::lock_guard<std::mutex> lk(err_mu_);
        last_error_ = "listen() failed";
        return false;
    }

    struct sockaddr_in bound{};
    socklen_t blen = sizeof(bound);
    if (::getsockname(static_cast<int>(sock), reinterpret_cast<struct sockaddr *>(&bound), &blen) == 0) {
        bound_port_ = ntohs(bound.sin_port);
    }

    listen_sock_ = sock;
    stop_requested_.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);
    accept_thread_ = std::thread(&Smb3LoopbackServer::accept_loop, this);
    return true;
}

void Smb3LoopbackServer::stop() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        stop_shm_rings();
        clear_shm_portals();
        return;
    }
    stop_requested_.store(true, std::memory_order_release);
    if (listen_sock_ >= 0) {
        close_sock(listen_sock_);
        listen_sock_ = -1;
    }
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    std::vector<int64_t> clients;
    std::vector<std::thread> threads;
    {
        std::lock_guard<std::mutex> lk(clients_mu_);
        clients.swap(active_clients_);
        threads.swap(client_threads_);
    }
    for (int64_t s : clients) close_sock(s);
    for (auto &t : threads) {
        if (t.joinable()) t.join();
    }
    stop_shm_rings();
    clear_shm_portals();
}

std::string Smb3LoopbackServer::last_error() const {
    std::lock_guard<std::mutex> lk(err_mu_);
    return last_error_;
}

void Smb3LoopbackServer::clear_shm_portals() {
    std::lock_guard<std::mutex> lk(portal_mu_);
    shm_portals_.clear();
    ++portal_generation_;
}

void Smb3LoopbackServer::stop_shm_rings() {
    std::vector<std::unique_ptr<ShmRingRegion>> rings;
    {
        std::lock_guard<std::mutex> lk(portal_mu_);
        rings.swap(shm_rings_);
    }
    for (auto &r : rings) {
        if (!r) continue;
        r->stop_flag.store(true, std::memory_order_release);
        if (r->mapped_ptr) {
            auto *hdr = reinterpret_cast<ShmRingHeader *>(r->mapped_ptr);
            hdr->flags |= 1u;
        }
        if (r->worker.joinable()) {
            r->worker.join();
        }
    }
    // Destruction of `rings` unmaps and unlinks each SHM object safely after worker join.
}

void Smb3LoopbackServer::rollback_cow() {
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        cow_files_.clear();
        cow_dirs_.clear();
        cow_whiteouts_.clear();
        cow_mtimes_.clear();
        cow_bytes_used_ = 0;
        has_cow_state_.store(false, std::memory_order_release);
    }
    invalidate_metadata_cache();
    clear_shm_portals();
}

void Smb3LoopbackServer::invalidate_metadata_cache() {
    std::lock_guard<std::mutex> lk(meta_cache_mu_);
    stat_cache_.clear();
    stat_cache_fifo_.clear();
    dir_cache_.clear();
    dir_cache_fifo_.clear();
}

Smb3ServerStats Smb3LoopbackServer::stats() const {
    Smb3ServerStats s{};
    s.requests_served = requests_served_.load(std::memory_order_relaxed);
    s.compound_chains_served = compound_chains_served_.load(std::memory_order_relaxed);
    s.leases_granted = leases_granted_.load(std::memory_order_relaxed);
    s.reflink_bytes_cloned = reflink_bytes_cloned_.load(std::memory_order_relaxed);
    s.portal_grants = portal_grants_.load(std::memory_order_relaxed);
    s.direct_portal_grants = direct_portal_grants_.load(std::memory_order_relaxed);
    s.zero_copy_wire_bytes = zero_copy_wire_bytes_.load(std::memory_order_relaxed);
    s.shm_ring_ops_served = shm_ring_ops_served_.load(std::memory_order_relaxed);
    s.prefetch_hints_accepted = prefetch_hints_accepted_.load(std::memory_order_relaxed);
    s.bytes_read = bytes_read_.load(std::memory_order_relaxed);
    s.bytes_written = bytes_written_.load(std::memory_order_relaxed);
    s.meta_cache_hits = meta_cache_hits_.load(std::memory_order_relaxed);
    s.meta_cache_misses = meta_cache_misses_.load(std::memory_order_relaxed);
    s.dir_cache_hits = dir_cache_hits_.load(std::memory_order_relaxed);
    s.dir_cache_misses = dir_cache_misses_.load(std::memory_order_relaxed);
    s.dir_prefetch_entries = dir_prefetch_entries_.load(std::memory_order_relaxed);
    s.junk_probes_deflected = junk_probes_deflected_.load(std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(state_mu_);
    s.cow_bytes_used = cow_bytes_used_;
    s.cow_files_modified = cow_files_.size();
    s.cow_whiteouts = cow_whiteouts_.size();
    return s;
}

std::string Smb3LoopbackServer::build_virtual_portal_manifest() const {
    return "protocol=plyfs-smb3-portal/1\n"
           "ioctl_query_portal=0x0009C003\n"
           "ioctl_open_ring=0x0009C004\n"
           "ioctl_prefetch_hints=0x0009C005\n"
           "ioctl_cow_rollback=0x0009C001\n"
           "ioctl_query_stats=0x0009C002\n"
           "direct_portal=1\n"
           "alignment=65536\n"
           "data_offset=65536\n"
           "multichannel=" + std::to_string(opts_.multichannel_count) + "\n";
}

bool Smb3LoopbackServer::is_cow_untouched(const std::string &rel_path) const {
    if (rel_path.empty() || rel_path == ".plyfs" || rel_path == ".plyfs/portal") return false;
    std::lock_guard<std::mutex> lk(state_mu_);
    return cow_files_.find(rel_path) == cow_files_.end() &&
           cow_whiteouts_.find(rel_path) == cow_whiteouts_.end();
}

uint32_t Smb3LoopbackServer::publish_shm_portal(const std::string &rel_path,
                                                uint32_t req_flags,
                                                std::vector<uint8_t> *descriptor_out) {
    if (!opts_.enable_shm_portal || !descriptor_out) return kStatusNotSupported;
    Smb3EntryMeta meta{};
    if (!merged_stat(rel_path, &meta) || meta.is_dir) return kStatusObjectNameNotFound;
    if (meta.size > opts_.max_portal_bytes) return kStatusDiskFull;

    // Tech 1: Zero-Copy Direct Backing Portal (PLYDIR01) when caller opts in and file is RO & untouched
    if ((req_flags & kPortalReqDirectBacking) != 0 && source_ && is_cow_untouched(rel_path)) {
        Smb3DirectBacking db{};
        if (source_->resolve_direct_backing(rel_path, &db) &&
            db.byte_length > 0 && db.byte_length <= opts_.max_portal_bytes &&
            !db.host_path.empty()) {
            uint64_t gen = 1;
            {
                std::lock_guard<std::mutex> plk(portal_mu_);
                gen = portal_generation_;
            }
            descriptor_out->assign(56u + db.host_path.size(), 0);
            std::memcpy(descriptor_out->data(), kDirectPortalMagic, 8);
            wr32(*descriptor_out, 8, kSmb3PortalVersion);
            wr32(*descriptor_out, 12, kSmb3PortalAlignment);
            wr64(*descriptor_out, 16, db.byte_offset);
            wr64(*descriptor_out, 24, db.byte_length);
            wr64(*descriptor_out, 32, gen);
            wr64(*descriptor_out, 40, db.file_seal);
            wr32(*descriptor_out, 48, kPortalReqDirectBacking);
            wr32(*descriptor_out, 52, static_cast<uint32_t>(db.host_path.size()));
            std::memcpy(descriptor_out->data() + 56u, db.host_path.data(), db.host_path.size());
            direct_portal_grants_.fetch_add(1, std::memory_order_relaxed);
            portal_grants_.fetch_add(1, std::memory_order_relaxed);
            return kStatusSuccess;
        }
    }

    auto encode_desc = [&](const ShmPortalRegion &reg) {
        descriptor_out->assign(44u + reg.shm_name.size(), 0);
        std::memcpy(descriptor_out->data(), kPortalMagic, 8);
        wr32(*descriptor_out, 8, kSmb3PortalVersion);
        wr32(*descriptor_out, 12, kSmb3PortalAlignment);
        wr64(*descriptor_out, 16, kSmb3PortalDataOffset);
        wr64(*descriptor_out, 24, reg.data_size);
        wr64(*descriptor_out, 32, reg.generation);
        wr32(*descriptor_out, 40, static_cast<uint32_t>(reg.shm_name.size()));
        if (!reg.shm_name.empty()) {
            std::memcpy(descriptor_out->data() + 44u, reg.shm_name.data(), reg.shm_name.size());
        }
    };

    std::lock_guard<std::mutex> plk(portal_mu_);
    auto existing = shm_portals_.find(rel_path);
    if (existing != shm_portals_.end() && existing->second &&
        existing->second->data_size == meta.size) {
        encode_desc(*existing->second);
        portal_grants_.fetch_add(1, std::memory_order_relaxed);
        return kStatusSuccess;
    }

    uint64_t total_size = kSmb3PortalDataOffset + ((meta.size + 65535ULL) & ~65535ULL);
    if (total_size < kSmb3PortalDataOffset + 65536ULL) {
        total_size = kSmb3PortalDataOffset + 65536ULL;
    }

    auto reg = std::make_unique<ShmPortalRegion>();
    reg->data_size = meta.size;
    reg->total_size = total_size;
    reg->generation = portal_generation_;
    uint64_t seq = next_portal_seq_++;

#ifdef _WIN32
    reg->shm_name = "Local\\plyfs_smb3_p_" + std::to_string(current_pid()) + "_" + std::to_string(seq);
    std::wstring wname(reg->shm_name.begin(), reg->shm_name.end());
    DWORD hi = static_cast<DWORD>(total_size >> 32);
    DWORD lo = static_cast<DWORD>(total_size & 0xFFFFFFFFULL);
    HANDLE hmap = ::CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, hi, lo, wname.c_str());
    if (!hmap) return kStatusAccessDenied;
    void *ptr = ::MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, static_cast<SIZE_T>(total_size));
    if (!ptr) {
        ::CloseHandle(hmap);
        return kStatusAccessDenied;
    }
    reg->os_handle = static_cast<int64_t>(reinterpret_cast<intptr_t>(hmap));
    reg->mapped_ptr = ptr;
#else
    reg->shm_name = "/plyfs_smb3_p_" + std::to_string(current_pid()) + "_" + std::to_string(seq);
    ::shm_unlink(reg->shm_name.c_str());
    int fd = ::shm_open(reg->shm_name.c_str(), O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) return kStatusAccessDenied;
    if (::ftruncate(fd, static_cast<off_t>(total_size)) != 0) {
        ::close(fd);
        ::shm_unlink(reg->shm_name.c_str());
        return kStatusDiskFull;
    }
    void *ptr = ::mmap(nullptr, static_cast<size_t>(total_size), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        ::close(fd);
        ::shm_unlink(reg->shm_name.c_str());
        return kStatusAccessDenied;
    }
    reg->os_handle = static_cast<int64_t>(fd);
    reg->mapped_ptr = ptr;
#endif

    // Populate 64 KiB-aligned payload directly into SHM
    uint8_t *base = static_cast<uint8_t *>(reg->mapped_ptr);
    std::memset(base, 0, 64);
    uint8_t *data_dst = base + kSmb3PortalDataOffset;
    uint64_t copied = 0;
    while (copied < meta.size) {
        size_t chunk = static_cast<size_t>(std::min<uint64_t>(meta.size - copied, 4ULL * 1024ULL * 1024ULL));
        int64_t n = merged_read_at(rel_path, copied, data_dst + copied, chunk);
        if (n <= 0) break;
        copied += static_cast<uint64_t>(n);
    }
    reg->data_size = copied;

    // Write 64-byte portal header
    std::memcpy(base + 0, kPortalMagic, 8);
    wr32_raw(base + 8, kSmb3PortalVersion);
    wr32_raw(base + 12, kSmb3PortalAlignment);
    wr64_raw(base + 16, kSmb3PortalDataOffset);
    wr64_raw(base + 24, copied);
    wr64_raw(base + 32, reg->generation);
    wr64_raw(base + 40, fnv1a_64(data_dst, static_cast<size_t>(std::min<uint64_t>(copied, 65536ULL))));

    encode_desc(*reg);
    shm_portals_[rel_path] = std::move(reg);
    portal_grants_.fetch_add(1, std::memory_order_relaxed);
    return kStatusSuccess;
}

uint32_t Smb3LoopbackServer::open_shm_ring(std::vector<uint8_t> *descriptor_out) {
    if (!opts_.enable_shm_portal || !descriptor_out) return kStatusNotSupported;
    std::lock_guard<std::mutex> plk(portal_mu_);
    if (shm_rings_.size() >= opts_.max_shm_rings) return kStatusDiskFull;

    uint32_t entries = opts_.shm_ring_entries;
    if (entries < 16u) entries = 16u;
    if (entries > 256u) entries = 256u;
    // Round down to power of two
    uint32_t pow2 = 16u;
    while ((pow2 << 1) <= entries) pow2 <<= 1;
    entries = pow2;

    uint64_t arena_cap = std::max<uint64_t>(opts_.shm_ring_arena_bytes, 256ULL * 1024ULL);
    arena_cap = (arena_cap + 65535ULL) & ~65535ULL;
    uint64_t total_size = kSmb3RingDataOffset + arena_cap;

    auto reg = std::make_unique<ShmRingRegion>();
    reg->total_size = total_size;
    reg->generation = portal_generation_;
    reg->entries = entries;
    reg->data_capacity = arena_cap;
    uint64_t seq = next_portal_seq_++;

#ifdef _WIN32
    reg->shm_name = "Local\\plyfs_smb3_r_" + std::to_string(current_pid()) + "_" + std::to_string(seq);
    std::wstring wname(reg->shm_name.begin(), reg->shm_name.end());
    DWORD hi = static_cast<DWORD>(total_size >> 32);
    DWORD lo = static_cast<DWORD>(total_size & 0xFFFFFFFFULL);
    HANDLE hmap = ::CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, hi, lo, wname.c_str());
    if (!hmap) return kStatusAccessDenied;
    void *ptr = ::MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, static_cast<SIZE_T>(total_size));
    if (!ptr) {
        ::CloseHandle(hmap);
        return kStatusAccessDenied;
    }
    reg->os_handle = static_cast<int64_t>(reinterpret_cast<intptr_t>(hmap));
    reg->mapped_ptr = ptr;
#else
    reg->shm_name = "/plyfs_smb3_r_" + std::to_string(current_pid()) + "_" + std::to_string(seq);
    ::shm_unlink(reg->shm_name.c_str());
    int fd = ::shm_open(reg->shm_name.c_str(), O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) return kStatusAccessDenied;
    if (::ftruncate(fd, static_cast<off_t>(total_size)) != 0) {
        ::close(fd);
        ::shm_unlink(reg->shm_name.c_str());
        return kStatusDiskFull;
    }
    void *ptr = ::mmap(nullptr, static_cast<size_t>(total_size), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        ::close(fd);
        ::shm_unlink(reg->shm_name.c_str());
        return kStatusAccessDenied;
    }
    reg->os_handle = static_cast<int64_t>(fd);
    reg->mapped_ptr = ptr;
#endif

    auto *hdr = new (reg->mapped_ptr) ShmRingHeader();
    std::memcpy(hdr->magic, kRingMagic, 8);
    hdr->version = kSmb3RingVersion;
    hdr->ring_entries = entries;
    hdr->generation = reg->generation;
    hdr->data_offset = kSmb3RingDataOffset;
    hdr->data_capacity = arena_cap;
    hdr->flags = 0;
    hdr->reserved0 = 0;
    hdr->sq_head.store(0, std::memory_order_relaxed);
    hdr->sq_tail.store(0, std::memory_order_relaxed);
    hdr->cq_head.store(0, std::memory_order_relaxed);
    hdr->cq_tail.store(0, std::memory_order_relaxed);
    hdr->srv_sleeping.store(0, std::memory_order_relaxed);
    hdr->sq_doorbell.store(0, std::memory_order_relaxed);
    hdr->last_active_ns.store(0, std::memory_order_relaxed);

    descriptor_out->assign(44u + reg->shm_name.size(), 0);
    std::memcpy(descriptor_out->data(), kRingMagic, 8);
    wr32(*descriptor_out, 8, kSmb3RingVersion);
    wr32(*descriptor_out, 12, entries);
    wr64(*descriptor_out, 16, kSmb3RingDataOffset);
    wr64(*descriptor_out, 24, arena_cap);
    wr64(*descriptor_out, 32, reg->generation);
    wr32(*descriptor_out, 40, static_cast<uint32_t>(reg->shm_name.size()));
    std::memcpy(descriptor_out->data() + 44u, reg->shm_name.data(), reg->shm_name.size());

    ShmRingRegion *raw_reg = reg.get();
    reg->worker = std::thread(&Smb3LoopbackServer::ring_worker_loop, this, raw_reg);
    shm_rings_.push_back(std::move(reg));
    return kStatusSuccess;
}

void Smb3LoopbackServer::ring_worker_loop(ShmRingRegion *reg) {
    auto *base = static_cast<uint8_t *>(reg->mapped_ptr);
    auto *hdr = reinterpret_cast<ShmRingHeader *>(base);
    const uint32_t mask = reg->entries - 1u;
    auto *sqes = reinterpret_cast<ShmRingSqe *>(base + kSmb3RingSqOffset);
    auto *cqes = reinterpret_cast<ShmRingCqe *>(base + kSmb3RingSqOffset + static_cast<size_t>(reg->entries) * sizeof(ShmRingSqe));
    uint8_t *arena = base + kSmb3RingDataOffset;

    uint32_t idle_spins = 0;
    while (!reg->stop_flag.load(std::memory_order_acquire) &&
           !stop_requested_.load(std::memory_order_acquire)) {
        uint32_t h = hdr->sq_head.load(std::memory_order_relaxed);
        uint32_t t = hdr->sq_tail.load(std::memory_order_acquire);
        if (h == t) {
            if (idle_spins < 4000u) {
                ++idle_spins;
                cpu_relax();
                continue;
            }
            hdr->srv_sleeping.store(1u, std::memory_order_seq_cst);
            if (hdr->sq_tail.load(std::memory_order_seq_cst) == h &&
                !reg->stop_flag.load(std::memory_order_acquire) &&
                !stop_requested_.load(std::memory_order_acquire)) {
                std::this_thread::sleep_for(std::chrono::microseconds(50));
            }
            hdr->srv_sleeping.store(0u, std::memory_order_release);
            idle_spins = 0;
            continue;
        }
        idle_spins = 0;

        ShmRingSqe sqe = sqes[h & mask];
        ShmRingCqe cqe{};
        cqe.user_data = sqe.user_data;
        cqe.status = kStatusSuccess;
        cqe.generation = static_cast<uint32_t>(reg->generation & 0xFFFFFFFFULL);

        auto extract_path = [&](std::string *rel_out) -> bool {
            if (sqe.path_len == 0) {
                rel_out->clear();
                return true;
            }
            if (static_cast<uint64_t>(sqe.shm_path_off) + sqe.path_len > reg->data_capacity) {
                return false;
            }
            std::string raw(reinterpret_cast<const char *>(arena + sqe.shm_path_off), sqe.path_len);
            return normalize_rel_path(raw, rel_out);
        };

        switch (sqe.opcode) {
        case kRingOpPing:
            cqe.status = kStatusSuccess;
            break;
        case kRingOpStat: {
            std::string rel;
            Smb3EntryMeta meta{};
            if (!extract_path(&rel)) {
                cqe.status = kStatusObjectNameInvalid;
            } else if (!merged_stat(rel, &meta)) {
                cqe.status = kStatusObjectNameNotFound;
            } else {
                cqe.file_size = meta.size;
                cqe.attrs = compute_smb3_file_attrs(meta.is_dir, opts_.read_only, opts_.remote_cold);
            }
            break;
        }
        case kRingOpReadIntoShm: {
            std::string rel;
            if (!extract_path(&rel)) {
                cqe.status = kStatusObjectNameInvalid;
            } else if (sqe.shm_data_off > reg->data_capacity ||
                       sqe.length > reg->data_capacity - sqe.shm_data_off) {
                cqe.status = kStatusInvalidParameter;
            } else {
                int64_t n = merged_read_at(rel, sqe.file_offset, arena + sqe.shm_data_off, sqe.length);
                if (n < 0) {
                    cqe.status = kStatusObjectNameNotFound;
                } else {
                    cqe.bytes_xfer = static_cast<uint32_t>(n);
                    bytes_read_.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
                }
            }
            break;
        }
        case kRingOpCowWrite: {
            std::string rel;
            if (!extract_path(&rel)) {
                cqe.status = kStatusObjectNameInvalid;
            } else if (sqe.shm_data_off > reg->data_capacity ||
                       sqe.length > reg->data_capacity - sqe.shm_data_off) {
                cqe.status = kStatusInvalidParameter;
            } else {
                cqe.status = cow_write_at(rel, sqe.file_offset, arena + sqe.shm_data_off, sqe.length);
                if (cqe.status == kStatusSuccess) {
                    cqe.bytes_xfer = sqe.length;
                    bytes_written_.fetch_add(sqe.length, std::memory_order_relaxed);
                }
            }
            break;
        }
        case kRingOpCowRollback:
            rollback_cow();
            cqe.status = kStatusSuccess;
            break;
        default:
            cqe.status = kStatusNotSupported;
            break;
        }

        uint32_t ct = hdr->cq_tail.load(std::memory_order_relaxed);
        cqes[ct & mask] = cqe;
        hdr->sq_head.store(h + 1u, std::memory_order_release);
        hdr->cq_tail.store(ct + 1u, std::memory_order_release);
        shm_ring_ops_served_.fetch_add(1, std::memory_order_relaxed);
    }
}

void Smb3LoopbackServer::accept_loop() {
    while (!stop_requested_.load(std::memory_order_acquire)) {
        struct sockaddr_in peer{};
        socklen_t plen = sizeof(peer);
        int64_t c = static_cast<int64_t>(
            ::accept(static_cast<int>(listen_sock_), reinterpret_cast<struct sockaddr *>(&peer), &plen));
        if (c < 0) {
            if (stop_requested_.load(std::memory_order_acquire)) break;
            continue;
        }
        tune_loopback_socket(c, /*is_listener=*/false);
        std::lock_guard<std::mutex> lk(clients_mu_);
        active_clients_.push_back(c);
        client_threads_.emplace_back(&Smb3LoopbackServer::handle_client, this, c);
    }
}

void Smb3LoopbackServer::handle_client(int64_t client_sock) {
    uint64_t conn_session_id = 0;
    uint32_t conn_tree_id = 0;

    std::vector<uint8_t> req_buf;
    std::vector<uint8_t> wire_reply;
    req_buf.reserve(64u * 1024u);
    wire_reply.reserve(64u * 1024u);

    while (!stop_requested_.load(std::memory_order_acquire)) {
        uint8_t nb_hdr[4]{};
        if (!recv_all(client_sock, nb_hdr, 4)) break;
        uint32_t frame_len = (static_cast<uint32_t>(nb_hdr[1]) << 16) |
                             (static_cast<uint32_t>(nb_hdr[2]) << 8) |
                             static_cast<uint32_t>(nb_hdr[3]);
        if (frame_len < 32u || frame_len > 16u * 1024u * 1024u) break;

        req_buf.resize(frame_len);
        if (!recv_all(client_sock, req_buf.data(), frame_len)) break;

        wire_reply.resize(4);
        ZeroCopyReadSpan zc{};
        if (!dispatch_smb2_frame(req_buf.data(), req_buf.size(), &wire_reply,
                                 &conn_session_id, &conn_tree_id, &zc)) {
            break;
        }

        uint32_t rlen = static_cast<uint32_t>(wire_reply.size() - 4u) + (zc.active ? zc.length : 0u);
        wire_reply[0] = 0x00;
        wire_reply[1] = static_cast<uint8_t>((rlen >> 16) & 0xFFu);
        wire_reply[2] = static_cast<uint8_t>((rlen >> 8) & 0xFFu);
        wire_reply[3] = static_cast<uint8_t>(rlen & 0xFFu);

        if (zc.active) {
            if (!source_->sendfile_to_socket(zc.rel_path, zc.offset, zc.length,
                                             client_sock, wire_reply.data(), wire_reply.size())) {
                break;  // Prevent stream desync if zero-copy send fails mid-frame
            }
            zero_copy_wire_bytes_.fetch_add(zc.length, std::memory_order_relaxed);
        } else {
            if (!send_all(client_sock, wire_reply.data(), wire_reply.size())) {
                break;
            }
        }
    }
    close_sock(client_sock);
}

static bool ascii_iequals(const std::string &a, const std::string &b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) return false;
    }
    return true;
}

std::string Smb3LoopbackServer::resolve_cow_key_locked(const std::string &rel_path) const {
    if (rel_path.empty()) return rel_path;
    if (cow_files_.find(rel_path) != cow_files_.end() ||
        cow_dirs_.count(rel_path) > 0 ||
        cow_whiteouts_.count(rel_path) > 0 ||
        cow_mtimes_.find(rel_path) != cow_mtimes_.end()) {
        return rel_path;
    }
    for (const auto &kv : cow_files_) {
        if (ascii_iequals(kv.first, rel_path)) return kv.first;
    }
    for (const auto &d : cow_dirs_) {
        if (ascii_iequals(d, rel_path)) return d;
    }
    for (const auto &w : cow_whiteouts_) {
        if (ascii_iequals(w, rel_path)) return w;
    }
    for (const auto &kv : cow_mtimes_) {
        if (ascii_iequals(kv.first, rel_path)) return kv.first;
    }
    return rel_path;
}

bool Smb3LoopbackServer::lookup_lower_stat(const std::string &rel_path, Smb3EntryMeta *out) const {
    if (!source_ || !out) return false;
    const bool use_cache = (opts_.enable_metadata_cache && opts_.metadata_cache_max_entries > 0);
    if (use_cache) {
        const uint64_t now = steady_now_ms();
        std::lock_guard<std::mutex> lk(meta_cache_mu_);
        auto it = stat_cache_.find(rel_path);
        if (it != stat_cache_.end()) {
            if (it->second.expires_ms == 0 || now < it->second.expires_ms) {
                meta_cache_hits_.fetch_add(1, std::memory_order_relaxed);
                if (it->second.exists) {
                    *out = it->second.meta;
                    return true;
                }
                return false;
            }
            stat_cache_.erase(it);
        }
    }

    meta_cache_misses_.fetch_add(1, std::memory_order_relaxed);
    Smb3EntryMeta fetched{};
    const bool ok = source_->stat_entry(rel_path, &fetched);

    if (use_cache) {
        const uint64_t exp = (opts_.metadata_cache_ttl_ms == 0)
            ? 0ULL
            : (steady_now_ms() + opts_.metadata_cache_ttl_ms);
        std::lock_guard<std::mutex> lk(meta_cache_mu_);
        if (stat_cache_.find(rel_path) == stat_cache_.end()) {
            while (stat_cache_.size() >= opts_.metadata_cache_max_entries && !stat_cache_fifo_.empty()) {
                stat_cache_.erase(stat_cache_fifo_.front());
                stat_cache_fifo_.pop_front();
            }
            stat_cache_fifo_.push_back(rel_path);
        }
        CachedStatEntry entry{};
        entry.exists = ok;
        if (ok) entry.meta = fetched;
        entry.expires_ms = exp;
        stat_cache_[rel_path] = std::move(entry);
    }

    if (ok) *out = std::move(fetched);
    return ok;
}

bool Smb3LoopbackServer::lookup_lower_list_dir(
    const std::string &rel_path,
    std::shared_ptr<const std::vector<Smb3EntryMeta>> *out) const {
    if (!source_ || !out) return false;
    const bool use_cache = (opts_.enable_metadata_cache && opts_.dir_cache_max_entries > 0);
    if (use_cache) {
        const uint64_t now = steady_now_ms();
        std::lock_guard<std::mutex> lk(meta_cache_mu_);
        auto it = dir_cache_.find(rel_path);
        if (it != dir_cache_.end()) {
            if (it->second.expires_ms == 0 || now < it->second.expires_ms) {
                dir_cache_hits_.fetch_add(1, std::memory_order_relaxed);
                if (it->second.exists && it->second.entries) {
                    *out = it->second.entries;
                    return true;
                }
                return false;
            }
            dir_cache_.erase(it);
        }
    }

    dir_cache_misses_.fetch_add(1, std::memory_order_relaxed);
    auto vec = std::make_shared<std::vector<Smb3EntryMeta>>();
    const bool ok = source_->list_dir(rel_path, vec.get());
    if (ok && vec->size() > 1) {
        std::sort(vec->begin(), vec->end(), [](const Smb3EntryMeta &a, const Smb3EntryMeta &b) {
            return a.name < b.name;
        });
    }

    if (opts_.enable_metadata_cache) {
        const uint64_t exp = (opts_.metadata_cache_ttl_ms == 0)
            ? 0ULL
            : (steady_now_ms() + opts_.metadata_cache_ttl_ms);
        std::lock_guard<std::mutex> lk(meta_cache_mu_);
        if (opts_.dir_cache_max_entries > 0) {
            if (dir_cache_.find(rel_path) == dir_cache_.end()) {
                while (dir_cache_.size() >= opts_.dir_cache_max_entries && !dir_cache_fifo_.empty()) {
                    dir_cache_.erase(dir_cache_fifo_.front());
                    dir_cache_fifo_.pop_front();
                }
                dir_cache_fifo_.push_back(rel_path);
            }
            CachedDirEntry dentry{};
            dentry.exists = ok;
            dentry.entries = ok ? vec : nullptr;
            dentry.expires_ms = exp;
            dir_cache_[rel_path] = std::move(dentry);
        }
        // Batch-prefetch child stat entries so follow-up CREATE / QUERY_DIRECTORY / QUERY_INFO hit RAM!
        if (ok && opts_.enable_dir_prefetch && opts_.metadata_cache_max_entries > 0 && !vec->empty()) {
            uint64_t prefetched = 0;
            for (const auto &e : *vec) {
                if (e.name.empty() || e.name == "." || e.name == "..") continue;
                std::string child = rel_path.empty() ? e.name : (rel_path + "/" + e.name);
                if (stat_cache_.find(child) == stat_cache_.end()) {
                    while (stat_cache_.size() >= opts_.metadata_cache_max_entries && !stat_cache_fifo_.empty()) {
                        stat_cache_.erase(stat_cache_fifo_.front());
                        stat_cache_fifo_.pop_front();
                    }
                    stat_cache_fifo_.push_back(child);
                }
                CachedStatEntry sentry{};
                sentry.exists = true;
                sentry.meta = e;
                sentry.expires_ms = exp;
                stat_cache_[std::move(child)] = std::move(sentry);
                ++prefetched;
            }
            if (prefetched > 0) {
                dir_prefetch_entries_.fetch_add(prefetched, std::memory_order_relaxed);
            }
        }
    }

    if (ok) {
        *out = std::move(vec);
        return true;
    }
    return false;
}

bool Smb3LoopbackServer::merged_stat(const std::string &rel_path, Smb3EntryMeta *out) const {
    if (!out) return false;
    if (opts_.enable_shm_portal) {
        if (rel_path == ".plyfs") {
            out->name = ".plyfs";
            out->is_dir = true;
            out->size = 0;
            out->mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
            return true;
        }
        if (rel_path == ".plyfs/portal") {
            out->name = "portal";
            out->is_dir = false;
            out->size = build_virtual_portal_manifest().size();
            out->mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
            return true;
        }
    }
    if (rel_path.empty()) {
        out->name = "";
        out->is_dir = true;
        out->size = 0;
        out->mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
        return true;
    }
    const bool cow_active = has_cow_state_.load(std::memory_order_acquire);
    if (cow_active) {
        std::lock_guard<std::mutex> lk(state_mu_);
        std::string key = resolve_cow_key_locked(rel_path);
        if (cow_whiteouts_.count(key) > 0) return false;
        auto mit = cow_mtimes_.find(key);
        auto fit = cow_files_.find(key);
        if (fit != cow_files_.end()) {
            out->name = base_rel(key);
            out->is_dir = false;
            out->size = fit->second.size();
            out->mtime_unix_sec = (mit != cow_mtimes_.end()) ? mit->second : static_cast<uint64_t>(std::time(nullptr));
            return true;
        }
        if (cow_dirs_.count(key) > 0) {
            out->name = base_rel(key);
            out->is_dir = true;
            out->size = 0;
            out->mtime_unix_sec = (mit != cow_mtimes_.end()) ? mit->second : static_cast<uint64_t>(std::time(nullptr));
            return true;
        }
    }
    if (lookup_lower_stat(rel_path, out)) {
        if (cow_active) {
            std::lock_guard<std::mutex> lk(state_mu_);
            std::string key = resolve_cow_key_locked(rel_path);
            auto mit = cow_mtimes_.find(key);
            if (mit != cow_mtimes_.end()) out->mtime_unix_sec = mit->second;
        }
        return true;
    }
    return false;
}

bool Smb3LoopbackServer::merged_list_dir(const std::string &rel_path,
                                         std::vector<Smb3EntryMeta> *out) const {
    if (!out) return false;
    out->clear();
    if (opts_.enable_shm_portal && rel_path == ".plyfs") {
        Smb3EntryMeta m;
        m.name = "portal";
        m.is_dir = false;
        m.size = build_virtual_portal_manifest().size();
        m.mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
        out->push_back(std::move(m));
        return true;
    }

    // Fetch lower-layer directory outside state_mu_ so Multichannel threads run concurrently.
    std::shared_ptr<const std::vector<Smb3EntryMeta>> base_entries;
    if (source_) {
        lookup_lower_list_dir(rel_path, &base_entries);
    }

    if (!has_cow_state_.load(std::memory_order_acquire)) {
        if (base_entries) {
            *out = *base_entries;
        }
        return true;
    }

    std::lock_guard<std::mutex> lk(state_mu_);
    std::unordered_map<std::string, Smb3EntryMeta> merged;

    if (base_entries) {
        merged.reserve(base_entries->size());
        for (const auto &e : *base_entries) {
            std::string child = rel_path.empty() ? e.name : (rel_path + "/" + e.name);
            if (cow_whiteouts_.count(child) == 0) {
                merged[e.name] = e;
            }
        }
    }
    for (const auto &kv : cow_files_) {
        if (parent_rel(kv.first) == rel_path) {
            Smb3EntryMeta m;
            m.name = base_rel(kv.first);
            m.is_dir = false;
            m.size = kv.second.size();
            auto mit = cow_mtimes_.find(kv.first);
            m.mtime_unix_sec = (mit != cow_mtimes_.end()) ? mit->second : static_cast<uint64_t>(std::time(nullptr));
            merged[m.name] = std::move(m);
        }
    }
    for (const auto &d : cow_dirs_) {
        if (parent_rel(d) == rel_path) {
            Smb3EntryMeta m;
            m.name = base_rel(d);
            m.is_dir = true;
            m.size = 0;
            m.mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
            merged[m.name] = std::move(m);
        }
    }
    out->reserve(merged.size());
    for (auto &kv : merged) out->push_back(std::move(kv.second));
    std::sort(out->begin(), out->end(), [](const Smb3EntryMeta &a, const Smb3EntryMeta &b) {
        return a.name < b.name;
    });
    return true;
}

int64_t Smb3LoopbackServer::merged_read_at(const std::string &rel_path,
                                           uint64_t offset,
                                           uint8_t *buf,
                                           size_t len) const {
    if (opts_.enable_shm_portal && rel_path == ".plyfs/portal") {
        std::string manifest = build_virtual_portal_manifest();
        if (offset >= manifest.size()) return 0;
        size_t avail = static_cast<size_t>(std::min<uint64_t>(len, manifest.size() - offset));
        if (avail > 0) std::memcpy(buf, manifest.data() + offset, avail);
        return static_cast<int64_t>(avail);
    }
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        std::string key = resolve_cow_key_locked(rel_path);
        if (cow_whiteouts_.count(key) > 0) return -1;
        auto fit = cow_files_.find(key);
        if (fit != cow_files_.end()) {
            const auto &vec = fit->second;
            if (offset >= vec.size()) return 0;
            size_t avail = static_cast<size_t>(std::min<uint64_t>(len, vec.size() - offset));
            if (avail > 0) std::memcpy(buf, vec.data() + offset, avail);
            return static_cast<int64_t>(avail);
        }
    }
    return source_ ? source_->read_at(rel_path, offset, buf, len) : -1;
}

uint32_t Smb3LoopbackServer::cow_create_entry(const std::string &rel_path, bool is_dir, bool truncate) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    has_cow_state_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        std::string key = resolve_cow_key_locked(rel_path);
        cow_whiteouts_.erase(key);
        const uint64_t now_sec = static_cast<uint64_t>(std::time(nullptr));
        if (is_dir) {
            cow_dirs_.insert(key);
            if (cow_mtimes_.find(key) == cow_mtimes_.end()) {
                cow_mtimes_[key] = now_sec;
            }
            return kStatusSuccess;
        }
        auto it = cow_files_.find(key);
        if (it != cow_files_.end()) {
            if (truncate) {
                cow_bytes_used_ -= it->second.size();
                it->second.clear();
                cow_mtimes_[key] = now_sec;
            }
            return kStatusSuccess;
        }
        std::vector<uint8_t> data;
        Smb3EntryMeta meta{};
        bool from_lower = false;
        if (!truncate && source_ && source_->stat_entry(rel_path, &meta) && !meta.is_dir && meta.size > 0) {
            if (cow_bytes_used_ + meta.size > opts_.cow_budget_bytes) {
                return kStatusDiskFull;
            }
            data.resize(static_cast<size_t>(meta.size));
            int64_t n = source_->read_at(rel_path, 0, data.data(), data.size());
            if (n < 0) return kStatusAccessDenied;
            data.resize(static_cast<size_t>(n));
            from_lower = true;
        }
        cow_bytes_used_ += data.size();
        cow_files_.emplace(rel_path, std::move(data));
        cow_mtimes_[rel_path] = (from_lower && meta.mtime_unix_sec > 0) ? meta.mtime_unix_sec : now_sec;
    }
    {
        std::lock_guard<std::mutex> plk(portal_mu_);
        shm_portals_.erase(rel_path);
    }
    return kStatusSuccess;
}

uint32_t Smb3LoopbackServer::cow_write_at(const std::string &rel_path,
                                          uint64_t offset,
                                          const uint8_t *data,
                                          size_t len) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    has_cow_state_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        std::string key = resolve_cow_key_locked(rel_path);
        auto it = cow_files_.find(key);
        if (it == cow_files_.end()) {
            std::vector<uint8_t> base;
            Smb3EntryMeta meta;
            if (cow_whiteouts_.count(rel_path) == 0 && source_ &&
                source_->stat_entry(rel_path, &meta) && !meta.is_dir && meta.size > 0) {
                if (cow_bytes_used_ + meta.size > opts_.cow_budget_bytes) return kStatusDiskFull;
                base.resize(static_cast<size_t>(meta.size));
                int64_t n = source_->read_at(rel_path, 0, base.data(), base.size());
                if (n > 0) base.resize(static_cast<size_t>(n));
                else base.clear();
            }
            cow_bytes_used_ += base.size();
            cow_whiteouts_.erase(rel_path);
            it = cow_files_.emplace(rel_path, std::move(base)).first;
        }

        uint64_t end_pos = offset + len;
        if (end_pos > it->second.size()) {
            uint64_t growth = end_pos - it->second.size();
            if (cow_bytes_used_ + growth > opts_.cow_budget_bytes) return kStatusDiskFull;
            it->second.resize(static_cast<size_t>(end_pos), 0);
            cow_bytes_used_ += growth;
        }
        if (len > 0) {
            std::memcpy(it->second.data() + offset, data, len);
        }
        if (len > 0 || cow_mtimes_.find(it->first) == cow_mtimes_.end()) {
            cow_mtimes_[it->first] = static_cast<uint64_t>(std::time(nullptr));
        }
    }
    {
        std::lock_guard<std::mutex> plk(portal_mu_);
        shm_portals_.erase(rel_path);
    }
    return kStatusSuccess;
}

uint32_t Smb3LoopbackServer::cow_delete_entry(const std::string &rel_path) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    has_cow_state_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        std::string key = resolve_cow_key_locked(rel_path);
        auto it = cow_files_.find(key);
        if (it != cow_files_.end()) {
            cow_bytes_used_ -= it->second.size();
            cow_files_.erase(it);
        }
        cow_dirs_.erase(key);
        cow_mtimes_.erase(key);
        cow_whiteouts_.insert(key);
    }
    {
        std::lock_guard<std::mutex> plk(portal_mu_);
        shm_portals_.erase(rel_path);
    }
    return kStatusSuccess;
}

uint32_t Smb3LoopbackServer::cow_rename_entry(const std::string &src_rel,
                                              const std::string &dst_rel,
                                              bool replace_if_exists) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    has_cow_state_.store(true, std::memory_order_release);
    if (src_rel.empty() || dst_rel.empty()) return kStatusInvalidParameter;
    if (src_rel == dst_rel) return kStatusSuccess;

    Smb3EntryMeta dst_meta{};
    if (!replace_if_exists && merged_stat(dst_rel, &dst_meta)) {
        return kStatusObjectNameCollision;
    }

    std::lock_guard<std::mutex> lk(state_mu_);
    auto fit = cow_files_.find(src_rel);
    if (fit != cow_files_.end()) {
        auto dfit = cow_files_.find(dst_rel);
        if (dfit != cow_files_.end()) {
            cow_bytes_used_ -= dfit->second.size();
            dfit->second = std::move(fit->second);
        } else {
            cow_files_[dst_rel] = std::move(fit->second);
        }
        cow_files_.erase(fit);
        cow_whiteouts_.erase(dst_rel);
        auto mit = cow_mtimes_.find(src_rel);
        if (mit != cow_mtimes_.end()) {
            uint64_t mt = mit->second;
            cow_mtimes_.erase(mit);
            cow_mtimes_[dst_rel] = mt;
        } else {
            cow_mtimes_[dst_rel] = static_cast<uint64_t>(std::time(nullptr));
        }
        Smb3EntryMeta lower_src{};
        if (source_ && source_->stat_entry(src_rel, &lower_src)) {
            cow_whiteouts_.insert(src_rel);
        }
        return kStatusSuccess;
    }

    if (cow_dirs_.count(src_rel) > 0) {
        cow_dirs_.erase(src_rel);
        cow_dirs_.insert(dst_rel);
        cow_whiteouts_.erase(dst_rel);
        std::string prefix = src_rel + "/";
        std::vector<std::pair<std::string, std::vector<uint8_t>>> moved_files;
        for (auto it = cow_files_.begin(); it != cow_files_.end(); ) {
            if (it->first.rfind(prefix, 0) == 0) {
                moved_files.emplace_back(dst_rel + it->first.substr(src_rel.size()), std::move(it->second));
                it = cow_files_.erase(it);
            } else {
                ++it;
            }
        }
        for (auto &kv : moved_files) {
            cow_files_[kv.first] = std::move(kv.second);
            cow_whiteouts_.erase(kv.first);
        }
        std::vector<std::string> moved_dirs;
        for (auto it = cow_dirs_.begin(); it != cow_dirs_.end(); ) {
            if (it->rfind(prefix, 0) == 0) {
                moved_dirs.push_back(dst_rel + it->substr(src_rel.size()));
                it = cow_dirs_.erase(it);
            } else {
                ++it;
            }
        }
        for (const auto &d : moved_dirs) {
            cow_dirs_.insert(d);
            cow_whiteouts_.erase(d);
        }
        std::vector<std::pair<std::string, uint64_t>> moved_mtimes;
        for (auto it = cow_mtimes_.begin(); it != cow_mtimes_.end(); ) {
            if (it->first == src_rel) {
                moved_mtimes.emplace_back(dst_rel, it->second);
                it = cow_mtimes_.erase(it);
            } else if (it->first.rfind(prefix, 0) == 0) {
                moved_mtimes.emplace_back(dst_rel + it->first.substr(src_rel.size()), it->second);
                it = cow_mtimes_.erase(it);
            } else {
                ++it;
            }
        }
        for (const auto &kv : moved_mtimes) {
            cow_mtimes_[kv.first] = kv.second;
        }
        Smb3EntryMeta lower_src{};
        if (source_ && source_->stat_entry(src_rel, &lower_src)) {
            cow_whiteouts_.insert(src_rel);
        }
        return kStatusSuccess;
    }

    // Lower read-only file rename: copy into CoW dst_rel and whiteout src_rel
    Smb3EntryMeta lower_meta{};
    if (source_ && cow_whiteouts_.count(src_rel) == 0 && source_->stat_entry(src_rel, &lower_meta)) {
        if (lower_meta.is_dir) {
            cow_dirs_.insert(dst_rel);
            cow_whiteouts_.erase(dst_rel);
            cow_whiteouts_.insert(src_rel);
            return kStatusSuccess;
        }
        if (cow_bytes_used_ + lower_meta.size > opts_.cow_budget_bytes) {
            return kStatusDiskFull;
        }
        std::vector<uint8_t> data(static_cast<size_t>(lower_meta.size));
        if (!data.empty()) {
            int64_t n = source_->read_at(src_rel, 0, data.data(), data.size());
            if (n < 0) return kStatusAccessDenied;
            data.resize(static_cast<size_t>(n));
        }
        auto dfit = cow_files_.find(dst_rel);
        if (dfit != cow_files_.end()) {
            cow_bytes_used_ -= dfit->second.size();
        }
        cow_bytes_used_ += data.size();
        cow_files_[dst_rel] = std::move(data);
        cow_mtimes_[dst_rel] = lower_meta.mtime_unix_sec > 0 ? lower_meta.mtime_unix_sec : static_cast<uint64_t>(std::time(nullptr));
        cow_whiteouts_.erase(dst_rel);
        cow_whiteouts_.insert(src_rel);
        return kStatusSuccess;
    }
    return kStatusObjectNameNotFound;
}

uint32_t Smb3LoopbackServer::cow_link_entry(const std::string &src_rel,
                                            const std::string &dst_rel,
                                            bool replace_if_exists) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    has_cow_state_.store(true, std::memory_order_release);
    if (src_rel.empty() || dst_rel.empty()) return kStatusInvalidParameter;
    if (ascii_iequals(src_rel, dst_rel)) return kStatusSuccess;

    Smb3EntryMeta src_meta{};
    if (!merged_stat(src_rel, &src_meta)) return kStatusObjectNameNotFound;
    if (src_meta.is_dir) return 0xC00000BAu; // STATUS_FILE_IS_A_DIRECTORY

    Smb3EntryMeta dst_meta{};
    if (!replace_if_exists && merged_stat(dst_rel, &dst_meta)) {
        return kStatusObjectNameCollision;
    }

    std::vector<uint8_t> data(static_cast<size_t>(src_meta.size));
    if (!data.empty()) {
        int64_t n = merged_read_at(src_rel, 0, data.data(), data.size());
        if (n < 0) return kStatusObjectNameNotFound;
        data.resize(static_cast<size_t>(n));
    }

    std::lock_guard<std::mutex> lk(state_mu_);
    std::string dst_key = resolve_cow_key_locked(dst_rel);
    auto dfit = cow_files_.find(dst_key);
    uint64_t prev_sz = (dfit != cow_files_.end()) ? dfit->second.size() : 0;
    if (cow_bytes_used_ - prev_sz + data.size() > opts_.cow_budget_bytes) {
        return kStatusDiskFull;
    }
    cow_bytes_used_ = cow_bytes_used_ - prev_sz + data.size();
    cow_files_[dst_key] = std::move(data);
    cow_whiteouts_.erase(dst_key);
    cow_mtimes_[dst_key] = src_meta.mtime_unix_sec;
    return kStatusSuccess;
}

uint32_t Smb3LoopbackServer::cow_set_eof(const std::string &rel_path, uint64_t new_size) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    has_cow_state_.store(true, std::memory_order_release);
    uint32_t st = cow_write_at(rel_path, 0, nullptr, 0);
    if (st != kStatusSuccess) return st;
    std::lock_guard<std::mutex> lk(state_mu_);
    std::string key = resolve_cow_key_locked(rel_path);
    auto it = cow_files_.find(key);
    if (it == cow_files_.end()) return kStatusObjectNameNotFound;
    if (new_size > it->second.size()) {
        uint64_t growth = new_size - it->second.size();
        if (cow_bytes_used_ + growth > opts_.cow_budget_bytes) return kStatusDiskFull;
        cow_bytes_used_ += growth;
        it->second.resize(static_cast<size_t>(new_size), 0);
    } else if (new_size < it->second.size()) {
        cow_bytes_used_ -= (it->second.size() - new_size);
        it->second.resize(static_cast<size_t>(new_size));
    }
    cow_mtimes_[key] = static_cast<uint64_t>(std::time(nullptr));
    return kStatusSuccess;
}

uint32_t Smb3LoopbackServer::cow_duplicate_extents(const std::string &src_path,
                                                   uint64_t src_off,
                                                   const std::string &dst_path,
                                                   uint64_t dst_off,
                                                   uint64_t byte_count) {
    if (opts_.read_only) return kStatusMediaWriteProtected;
    has_cow_state_.store(true, std::memory_order_release);
    if (byte_count == 0) return kStatusSuccess;
    if (byte_count > opts_.cow_budget_bytes) return kStatusDiskFull;
    std::vector<uint8_t> tmp(static_cast<size_t>(byte_count));
    int64_t n = merged_read_at(src_path, src_off, tmp.data(), tmp.size());
    if (n < 0) return kStatusObjectNameNotFound;
    if (static_cast<uint64_t>(n) < byte_count) {
        std::memset(tmp.data() + n, 0, static_cast<size_t>(byte_count - static_cast<uint64_t>(n)));
    }
    uint32_t st = cow_write_at(dst_path, dst_off, tmp.data(), tmp.size());
    if (st == kStatusSuccess) {
        reflink_bytes_cloned_.fetch_add(byte_count, std::memory_order_relaxed);
    }
    return st;
}

bool Smb3LoopbackServer::process_wire_frame(const uint8_t *req_data,
                                            size_t req_len,
                                            std::vector<uint8_t> *reply,
                                            uint64_t *conn_session_id,
                                            uint32_t *conn_tree_id) {
    return dispatch_smb2_frame(req_data, req_len, reply, conn_session_id, conn_tree_id, nullptr);
}

bool Smb3LoopbackServer::dispatch_smb2_frame(const uint8_t *req_data,
                                             size_t req_len,
                                             std::vector<uint8_t> *reply,
                                             uint64_t *conn_session_id,
                                             uint32_t *conn_tree_id,
                                             ZeroCopyReadSpan *zc_out) {
    if (!req_data) return false;
    if (req_len >= 32u && std::memcmp(req_data, kSmb1Magic, 4) == 0 && req_data[4] == 0x72) {
        if (smb3_trace_enabled()) {
            std::fprintf(stderr, "[smb3] SMB1 NEGOTIATE -> upgrading to SMB2 0x02FF\n");
            std::fflush(stderr);
        }
        std::vector<uint8_t> sub_reply;
        init_smb2_reply_header(sub_reply, kCmdNegotiate, kStatusSuccess, 0, 0, 0, 1, false);
        wr16(sub_reply, 6, 0); // CreditCharge = 0 for SMB1->SMB2 wildcard upgrade
        size_t base = sub_reply.size();
        sub_reply.resize(base + 64, 0);
        wr16(sub_reply, base + 0, 65);
        wr16(sub_reply, base + 2, 0x0001);
        wr16(sub_reply, base + 4, 0x02FF);
        std::memcpy(sub_reply.data() + base + 8, server_guid_, 16);
        wr32(sub_reply, base + 24, 0); // Capabilities = 0 for 0x02FF wildcard
        wr32(sub_reply, base + 28, 65536u);
        wr32(sub_reply, base + 32, 65536u);
        wr32(sub_reply, base + 36, 65536u);
        uint64_t now_ft = unix_to_filetime(static_cast<uint64_t>(std::time(nullptr)));
        wr64(sub_reply, base + 40, now_ft);
        wr64(sub_reply, base + 48, now_ft);
        wr16(sub_reply, base + 56, static_cast<uint16_t>(kSmb2HeaderSize + 64));
        wr16(sub_reply, base + 58, static_cast<uint16_t>(sizeof(kSpnegoNegTokenInitNtlm)));
        sub_reply.insert(sub_reply.end(), kSpnegoNegTokenInitNtlm,
                         kSpnegoNegTokenInitNtlm + sizeof(kSpnegoNegTokenInitNtlm));
        reply->insert(reply->end(), sub_reply.begin(), sub_reply.end());
        return true;
    }
    if (req_len < kSmb2HeaderSize || std::memcmp(req_data, kSmb2Magic, 4) != 0) {
        if (smb3_trace_enabled()) {
            std::fprintf(stderr, "[smb3] non-SMB2 frame len=%zu magic=%02x %02x %02x %02x\n",
                         req_len, req_data[0], req_data[1], req_data[2], req_data[3]);
            std::fflush(stderr);
        }
        return false;
    }

    CompoundState cstate{};
    cstate.session_id = *conn_session_id;
    cstate.tree_id = *conn_tree_id;

    size_t off = 0;
    size_t pdu_count = 0;
    std::vector<uint8_t> sub_reply;

    while (off + kSmb2HeaderSize <= req_len) {
        const uint8_t *pdu = req_data + off;
        if (std::memcmp(pdu, kSmb2Magic, 4) != 0) return false;
        uint32_t next_cmd = rd32(pdu + 20);
        size_t pdu_len = (next_cmd == 0) ? (req_len - off) : static_cast<size_t>(next_cmd);
        if (pdu_len < kSmb2HeaderSize || off + pdu_len > req_len) return false;

        bool is_related = (pdu_count > 0) && ((rd32(pdu + 16) & kFlagRelatedOperations) != 0);
        bool is_tail = (next_cmd == 0);
        sub_reply.clear();
        if (!dispatch_single_pdu(pdu, pdu_len, is_related, is_tail, &sub_reply,
                                 conn_session_id, conn_tree_id, &cstate, zc_out)) {
            return false;
        }

        size_t sub_start = reply->size();
        reply->insert(reply->end(), sub_reply.begin(), sub_reply.end());

        if (next_cmd != 0) {
            size_t smb_payload_len = reply->size() - 4u;
            size_t pad = (8u - (smb_payload_len & 7u)) & 7u;
            if (pad > 0) reply->resize(reply->size() + pad, 0);
            uint32_t reply_next = static_cast<uint32_t>(reply->size() - sub_start);
            wr32(*reply, sub_start + 20, reply_next);
        }

        // SMB 2.1 HMAC-SHA256 signing when client signed the request
        {
            uint32_t req_flags = rd32(pdu + 16);
            uint64_t rep_sid = rd64(reply->data() + sub_start + 40);
            bool need_sign = ((req_flags & 0x00000008u) != 0);
            if (need_sign && rep_sid != 0 && reply->size() - sub_start >= kSmb2HeaderSize) {
                std::array<uint8_t, 16> sk{};
                bool has_sk = false;
                {
                    std::lock_guard<std::mutex> lk(g_smb2_sk_mu);
                    auto sit = g_smb2_session_keys.find(rep_sid);
                    if (sit != g_smb2_session_keys.end()) { sk = sit->second; has_sk = true; }
                }
                if (has_sk) {
                    if (smb3_trace_enabled()) {
                        std::vector<uint8_t> req_copy(pdu, pdu + pdu_len);
                        std::memset(req_copy.data() + 48, 0, 16);
                        uint8_t req_mac[32];
                        hmac_sha256(sk.data(), 16, req_copy.data(), req_copy.size(), req_mac);
                        bool match = (std::memcmp(req_mac, pdu + 48, 16) == 0);
                        std::fprintf(stderr, "[smb3] SIGN_CHECK cmd=0x%04x req_flags=0x%x req_sig_match=%d calc=%02x%02x%02x%02x wire=%02x%02x%02x%02x\n",
                                     rd16(pdu + 12), req_flags, match ? 1 : 0,
                                     req_mac[0], req_mac[1], req_mac[2], req_mac[3],
                                     pdu[48], pdu[49], pdu[50], pdu[51]);
                        std::fflush(stderr);
                    }
                    uint32_t rflags = rd32(reply->data() + sub_start + 16) | 0x00000008u;
                    wr32(*reply, sub_start + 16, rflags);
                    std::memset(reply->data() + sub_start + 48, 0, 16);
                    uint8_t mac[32];
                    hmac_sha256(sk.data(), 16, reply->data() + sub_start, reply->size() - sub_start, mac);
                    std::memcpy(reply->data() + sub_start + 48, mac, 16);
                }
            }
        }

        if (next_cmd != 0) {
            off += pdu_len;
            ++pdu_count;
        } else {
            ++pdu_count;
            break;
        }
    }

    if (pdu_count > 1) {
        compound_chains_served_.fetch_add(1, std::memory_order_relaxed);
    }
    return pdu_count > 0;
}

bool Smb3LoopbackServer::dispatch_single_pdu(const uint8_t *pdu,
                                             size_t pdu_len,
                                             bool is_related,
                                             bool is_tail_pdu,
                                             std::vector<uint8_t> *reply,
                                             uint64_t *conn_session_id,
                                             uint32_t *conn_tree_id,
                                             CompoundState *cstate,
                                             ZeroCopyReadSpan *zc_out) {
    requests_served_.fetch_add(1, std::memory_order_relaxed);

    const uint16_t cmd = rd16(pdu + 12);
    const uint16_t credit_req = std::max<uint16_t>(1, rd16(pdu + 14));
    const uint16_t credit_grant = std::min<uint16_t>(std::max<uint16_t>(credit_req, 32), opts_.max_credits);
    const uint64_t msg_id = rd64(pdu + 24);
    uint32_t req_tree_id = rd32(pdu + 36);
    uint64_t req_session_id = rd64(pdu + 40);
    if (is_related) {
        if (req_session_id == kRelatedFileIdSentinel) req_session_id = cstate->session_id;
        if (req_tree_id == kRelatedTreeIdSentinel) req_tree_id = cstate->tree_id;
    }

    const uint8_t *body = pdu + kSmb2HeaderSize;
    const size_t body_len = pdu_len - kSmb2HeaderSize;

    auto fail = [&](uint32_t status) {
        cstate->last_status = status;
        init_smb2_reply_header(*reply, cmd, status, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        append_smb2_error_body(*reply);
        return true;
    };

    auto resolve_fid = [&](uint64_t raw_fid) -> uint64_t {
        if (is_related && raw_fid == kRelatedFileIdSentinel && cstate->has_file_id) {
            return cstate->file_id;
        }
        return raw_fid;
    };

    if (is_related && cstate->last_status != kStatusSuccess && cmd != kCmdCreate) {
        return fail(cstate->last_status);
    }

    if (smb3_trace_enabled() && cmd != kCmdNegotiate && cmd != kCmdSessionSetup) {
        std::fprintf(stderr, "[smb3] CMD=0x%04x msg=%llu sid=0x%llx tid=0x%x\n",
                     cmd, (unsigned long long)msg_id, (unsigned long long)req_session_id, req_tree_id);
        std::fflush(stderr);
    }
    switch (cmd) {
    case kCmdNegotiate: {
        uint16_t chosen = 0x0302;
        if (body_len >= 36) {
            uint16_t dcount = rd16(body + 2);
            uint16_t best = 0;
            for (uint16_t i = 0; i < dcount && static_cast<size_t>(36) + static_cast<size_t>(i + 1) * 2u <= body_len; ++i) {
                uint16_t d = rd16(body + 36 + i * 2);
                if ((d == 0x0311 || d == 0x0302 || d == 0x0300 || d == 0x0210 || d == 0x0202) &&
                    d <= opts_.max_dialect) {
                    if (d > best) best = d;
                }
            }
            if (best != 0) chosen = best;
        }
        if (smb3_trace_enabled()) {
            std::fprintf(stderr, "[smb3] NEGOTIATE -> chosen=0x%04x msg=%llu\n", chosen, (unsigned long long)msg_id);
            std::fflush(stderr);
        }
        uint32_t caps = kCapLargeMtu;
        if (opts_.enable_leases) {
            caps |= kCapLeasing;
            if (chosen >= 0x0300) caps |= kCapDirectoryLeasing;
        }
        if ((opts_.multichannel_count > 1 || opts_.multichannel_ipv4_addrs.size() > 1) &&
            chosen >= 0x0300) {
            caps |= kCapMultiChannel;
        }
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, 0, 0, credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 64, 0);
        wr16(*reply, base + 0, 65);
        wr16(*reply, base + 2, 0x0001);
        wr16(*reply, base + 4, chosen);
        std::memcpy(reply->data() + base + 8, server_guid_, 16);
        wr32(*reply, base + 24, caps);
        wr32(*reply, base + 28, opts_.max_io_bytes);
        wr32(*reply, base + 32, opts_.max_io_bytes);
        wr32(*reply, base + 36, opts_.max_io_bytes);
        uint64_t now_ft = unix_to_filetime(static_cast<uint64_t>(std::time(nullptr)));
        wr64(*reply, base + 40, now_ft);
        wr64(*reply, base + 48, now_ft);
        wr16(*reply, base + 56, static_cast<uint16_t>(kSmb2HeaderSize + 64));
        wr16(*reply, base + 58, static_cast<uint16_t>(sizeof(kSpnegoNegTokenInitNtlm)));
        reply->insert(reply->end(), kSpnegoNegTokenInitNtlm,
                      kSpnegoNegTokenInitNtlm + sizeof(kSpnegoNegTokenInitNtlm));
        return true;
    }

    case kCmdSessionSetup: {
        uint64_t sid = req_session_id;
        if (sid == 0) {
            std::lock_guard<std::mutex> lk(state_mu_);
            sid = next_session_id_++;
        }
        *conn_session_id = sid;
        cstate->session_id = sid;

        uint32_t ntlm_type = 0;
        if (body_len >= 16) {
            uint16_t sec_off = rd16(body + 12);
            uint16_t sec_len = rd16(body + 14);
            if (sec_off >= kSmb2HeaderSize && static_cast<size_t>(sec_off) + sec_len <= pdu_len) {
                ntlm_type = find_ntlm_message_type(pdu + sec_off, sec_len);
            }
        }
        if (smb3_trace_enabled()) {
            std::fprintf(stderr, "[smb3] SESSION_SETUP sid=0x%llx ntlm_type=%u msg=%llu\n",
                         (unsigned long long)sid, ntlm_type, (unsigned long long)msg_id);
            std::fflush(stderr);
        }

        if (ntlm_type == 1) {
            auto resp_blob = build_spnego_ntlm_challenge();
            cstate->last_status = kStatusMoreProcessingRequired;
            init_smb2_reply_header(*reply, cmd, kStatusMoreProcessingRequired, msg_id, 0, sid, credit_grant, is_related);
            push16(*reply, 9);
            push16(*reply, 0x0000);
            push16(*reply, static_cast<uint16_t>(kSmb2HeaderSize + 8));
            push16(*reply, static_cast<uint16_t>(resp_blob.size()));
            reply->insert(reply->end(), resp_blob.begin(), resp_blob.end());
            return true;
        }

        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, 0, sid, credit_grant, is_related);
        push16(*reply, 9);
        if (ntlm_type == 3) {
            if (body_len >= 16) {
                uint16_t sec_off = rd16(body + 12);
                uint16_t sec_len = rd16(body + 14);
                if (sec_off >= kSmb2HeaderSize && static_cast<size_t>(sec_off) + sec_len <= pdu_len) {
                    const char *pw_env = std::getenv("PLYFS_SMB3_PASSWORD");
                    std::string pw = (pw_env && *pw_env) ? std::string(pw_env) : std::string("plyfs");
                    std::array<uint8_t, 16> sk{};
                    if (derive_ntlmv2_session_key_from_secbuf(pdu + sec_off, sec_len, pw, &sk)) {
                        std::lock_guard<std::mutex> lk(g_smb2_sk_mu);
                        g_smb2_session_keys[sid] = sk;
                        if (smb3_trace_enabled()) {
                            std::fprintf(stderr, "[smb3] NTLMv2 SessionBaseKey derived for sid=0x%llx (%02x%02x%02x%02x...)\n",
                                         (unsigned long long)sid, sk[0], sk[1], sk[2], sk[3]);
                            std::fflush(stderr);
                        }
                    }
                }
            }
            push16(*reply, 0x0000);
            push16(*reply, static_cast<uint16_t>(kSmb2HeaderSize + 8));
            push16(*reply, static_cast<uint16_t>(sizeof(kSpnegoAcceptCompleted)));
            reply->insert(reply->end(), kSpnegoAcceptCompleted,
                          kSpnegoAcceptCompleted + sizeof(kSpnegoAcceptCompleted));
        } else {
            push16(*reply, 0x0001);
            push16(*reply, static_cast<uint16_t>(kSmb2HeaderSize + 8));
            push16(*reply, 0);
        }
        return true;
    }

    case kCmdLogoff: {
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, 0, req_session_id,
                               credit_grant, is_related);
        push16(*reply, 4);
        push16(*reply, 0);
        return true;
    }

    case kCmdTreeConnect: {
        if (body_len < 8) return fail(kStatusInvalidParameter);
        uint16_t path_off = rd16(body + 4);
        uint16_t path_len = rd16(body + 6);
        if (path_off < kSmb2HeaderSize || static_cast<size_t>(path_off) + path_len > pdu_len) {
            return fail(kStatusInvalidParameter);
        }
        std::string unc = utf16le_to_utf8(pdu + path_off, path_len);
        size_t last_sep = unc.find_last_of("\\/");
        std::string share = (last_sep == std::string::npos) ? unc : unc.substr(last_sep + 1);
        auto eq_icase = [](const std::string &a, const std::string &b) {
            if (a.size() != b.size()) return false;
            for (size_t i = 0; i < a.size(); ++i) {
                if (std::tolower(static_cast<unsigned char>(a[i])) !=
                    std::tolower(static_cast<unsigned char>(b[i]))) return false;
            }
            return true;
        };
        if (smb3_trace_enabled()) {
            std::fprintf(stderr, "[smb3] TREE_CONNECT unc='%s' share='%s'\n", unc.c_str(), share.c_str());
            std::fflush(stderr);
        }
        if (!eq_icase(share, opts_.share_name) && !eq_icase(share, "IPC$")) {
            return fail(kStatusBadNetworkName);
        }
        uint32_t tid = 0;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            tid = next_tree_id_++;
        }
        *conn_tree_id = tid;
        cstate->tree_id = tid;
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, tid, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 16, 0);
        wr16(*reply, base + 0, 16);
        (*reply)[base + 2] = (share == "IPC$") ? 0x02 : 0x01;
        wr32(*reply, base + 4, opts_.enable_leases ? 0x00000000u : 0x00000030u);
        wr32(*reply, base + 12, 0x001F01FFu);
        return true;
    }

    case kCmdTreeDisconnect: {
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        push16(*reply, 4);
        push16(*reply, 0);
        return true;
    }

    case kCmdCreate: {
        if (body_len < 56) return fail(kStatusInvalidParameter);
        uint32_t disposition = rd32(body + 36);
        uint32_t create_opts = rd32(body + 40);
        uint16_t name_off = rd16(body + 44);
        uint16_t name_len = rd16(body + 46);
        uint32_t ctx_off = rd32(body + 48);
        uint32_t ctx_len = rd32(body + 52);

        std::string raw_name;
        if (name_len > 0) {
            if (name_off < kSmb2HeaderSize || static_cast<size_t>(name_off) + name_len > pdu_len) {
                return fail(kStatusInvalidParameter);
            }
            raw_name = utf16le_to_utf8(pdu + name_off, name_len);
        }
        std::string rel;
        if (!normalize_rel_path(raw_name, &rel)) {
            return fail(kStatusObjectNameInvalid);
        }
        if (opts_.remote_cold && !rel.empty() &&
            plyfs::security::is_remote_junk_probe_name(rel)) {
            junk_probes_deflected_.fetch_add(1, std::memory_order_relaxed);
            return fail(kStatusObjectNameNotFound);
        }

        Smb3EntryMeta meta{};
        bool exists = merged_stat(rel, &meta);
        uint32_t create_action = 1;

        if (!exists && !rel.empty()) {
            std::string parent = parent_rel(rel);
            if (!parent.empty()) {
                Smb3EntryMeta pmeta{};
                if (!merged_stat(parent, &pmeta)) {
                    return fail(kStatusObjectPathNotFound);
                }
                if (!pmeta.is_dir) {
                    return fail(kStatusNotADirectory);
                }
            }
        }

        if (disposition == kFileOpen) {
            if (!exists) return fail(kStatusObjectNameNotFound);
        } else if (disposition == kFileCreate) {
            if (exists) return fail(kStatusObjectNameCollision);
            uint32_t st = cow_create_entry(rel, (create_opts & kFileDirectoryFile) != 0, true);
            if (st != kStatusSuccess) return fail(st);
            merged_stat(rel, &meta);
            create_action = 2;
        } else if (disposition == kFileOpenIf || disposition == kFileOverwriteIf || disposition == kFileSupersede) {
            bool trunc = (disposition == kFileOverwriteIf || disposition == kFileSupersede);
            if (!exists || trunc) {
                uint32_t st = cow_create_entry(rel, (create_opts & kFileDirectoryFile) != 0, trunc);
                if (st != kStatusSuccess) return fail(st);
                merged_stat(rel, &meta);
                create_action = exists ? 3 : 2;
            }
        } else if (disposition == kFileOverwrite) {
            if (!exists) return fail(kStatusObjectNameNotFound);
            uint32_t st = cow_create_entry(rel, false, true);
            if (st != kStatusSuccess) return fail(st);
            merged_stat(rel, &meta);
            create_action = 3;
        }

        uint64_t fid = 0;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            fid = next_file_id_++;
            OpenHandle h{};
            h.persistent_id = fid;
            h.volatile_id = fid;
            h.rel_path = rel;
            h.is_dir = meta.is_dir;
            h.delete_on_close = (create_opts & kFileDeleteOnClose) != 0;
            handles_[fid] = std::move(h);
        }

        cstate->file_id = fid;
        cstate->has_file_id = true;
        cstate->last_status = kStatusSuccess;

        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 88, 0);
        wr16(*reply, base + 0, 89);
        (*reply)[base + 2] = kOplockLevelNone;
        wr32(*reply, base + 4, create_action);
        uint64_t ft = unix_to_filetime(meta.mtime_unix_sec);
        wr64(*reply, base + 8, ft);
        wr64(*reply, base + 16, ft);
        wr64(*reply, base + 24, ft);
        wr64(*reply, base + 32, ft);
        wr64(*reply, base + 40, (meta.size + 4095ULL) & ~4095ULL);
        wr64(*reply, base + 48, meta.size);
        uint32_t attrs = compute_smb3_file_attrs(meta.is_dir, opts_.read_only, opts_.remote_cold);
        wr32(*reply, base + 56, attrs);
        wr64(*reply, base + 64, fid);
        wr64(*reply, base + 72, fid);

        if (opts_.enable_leases && ctx_len > 0) {
            ParsedLeaseRequest lreq = parse_create_lease_context(pdu, pdu_len, ctx_off, ctx_len);
            if (lreq.present) {
                uint32_t max_state = meta.is_dir
                    ? (kLeaseReadCaching | kLeaseHandleCaching)
                    : (kLeaseReadCaching | kLeaseHandleCaching | kLeaseWriteCaching);
                uint32_t granted = (lreq.requested_state & max_state);
                if (granted == 0) granted = kLeaseReadCaching;
                append_lease_response_context(*reply, base, lreq, granted);
                leases_granted_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        return true;
    }

    case kCmdClose: {
        if (body_len < 24) return fail(kStatusInvalidParameter);
        uint64_t fid = resolve_fid(rd64(body + 8));
        std::string del_path;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            if (it->second.delete_on_close) del_path = it->second.rel_path;
            handles_.erase(it);
        }
        if (!del_path.empty()) {
            cow_delete_entry(del_path);
        }
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 60, 0);
        wr16(*reply, base + 0, 60);
        return true;
    }

    case kCmdFlush: {
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        push16(*reply, 4);
        push16(*reply, 0);
        return true;
    }

    case kCmdRead: {
        if (body_len < 48) return fail(kStatusInvalidParameter);
        uint32_t length = rd32(body + 4);
        uint64_t offset = rd64(body + 8);
        uint64_t fid = resolve_fid(rd64(body + 16));
        uint32_t capped = std::min(length, opts_.max_io_bytes);

        std::string rel;
        bool trigger_prefetch = false;
        uint64_t pf_off = 0;
        size_t pf_len = 0;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            rel = it->second.rel_path;
            if (opts_.enable_auto_prefetch && capped > 0 &&
                cow_files_.find(rel) == cow_files_.end() && rel != ".plyfs/portal") {
                if (offset == it->second.seq_expected_off) {
                    ++it->second.seq_streak;
                } else {
                    it->second.seq_streak = 1;
                }
                it->second.seq_expected_off = offset + capped;
                if (it->second.seq_streak >= 3u && it->second.seq_expected_off >= it->second.seq_prefetched_end) {
                    pf_off = it->second.seq_expected_off;
                    pf_len = std::min<size_t>(static_cast<size_t>(capped) * 2u, opts_.max_io_bytes);
                    it->second.seq_prefetched_end = pf_off + pf_len;
                    trigger_prefetch = true;
                }
            }
        }
        if (trigger_prefetch && source_) {
            source_->advise_read(rel, pf_off, pf_len, 0u);
        }

        // Tech 2: Kernel zero-copy sendfile() / TransmitFile() on large tail-of-chain RO reads
        if (opts_.enable_zero_copy_wire && is_tail_pdu && zc_out &&
            capped >= opts_.zero_copy_wire_threshold && source_ &&
            source_->supports_zero_copy_sendfile() && is_cow_untouched(rel)) {
            Smb3EntryMeta meta{};
            if (source_->stat_entry(rel, &meta) && !meta.is_dir) {
                if (offset >= meta.size) return fail(kStatusEndOfFile);
                uint32_t actual = static_cast<uint32_t>(
                    std::min<uint64_t>(capped, meta.size - offset));
                init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                                       credit_grant, is_related);
                size_t base = reply->size();
                reply->resize(base + 16u, 0);
                wr16(*reply, base + 0, 17);
                (*reply)[base + 2] = static_cast<uint8_t>(kSmb2HeaderSize + 16);
                wr32(*reply, base + 4, actual);
                zc_out->active = true;
                zc_out->rel_path = std::move(rel);
                zc_out->offset = offset;
                zc_out->length = actual;
                bytes_read_.fetch_add(actual, std::memory_order_relaxed);
                cstate->last_status = kStatusSuccess;
                return true;
            }
        }

        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 16u + static_cast<size_t>(capped));
        wr16(*reply, base + 0, 17);
        (*reply)[base + 2] = static_cast<uint8_t>(kSmb2HeaderSize + 16);
        (*reply)[base + 3] = 0;
        wr32(*reply, base + 8, 0);
        wr32(*reply, base + 12, 0);

        int64_t n = (capped > 0) ? merged_read_at(rel, offset, reply->data() + base + 16u, capped) : 0;
        if (n < 0) return fail(kStatusObjectNameNotFound);
        if (n == 0 && capped > 0) return fail(kStatusEndOfFile);
        reply->resize(base + 16u + static_cast<size_t>(n));
        wr32(*reply, base + 4, static_cast<uint32_t>(n));
        bytes_read_.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
        cstate->last_status = kStatusSuccess;
        return true;
    }

    case kCmdWrite: {
        if (body_len < 48) return fail(kStatusInvalidParameter);
        uint16_t data_off = rd16(body + 2);
        uint32_t length = rd32(body + 4);
        uint64_t offset = rd64(body + 8);
        uint64_t fid = resolve_fid(rd64(body + 16));
        if (data_off < kSmb2HeaderSize || static_cast<size_t>(data_off) + length > pdu_len) {
            return fail(kStatusInvalidParameter);
        }
        std::string rel;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            rel = it->second.rel_path;
        }
        uint32_t st = cow_write_at(rel, offset, pdu + data_off, length);
        if (st != kStatusSuccess) return fail(st);
        bytes_written_.fetch_add(length, std::memory_order_relaxed);
        cstate->last_status = kStatusSuccess;

        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 16, 0);
        wr16(*reply, base + 0, 17);
        wr32(*reply, base + 4, length);
        return true;
    }

    case kCmdIoctl: {
        if (body_len < 56) return fail(kStatusInvalidParameter);
        uint32_t ctl_code = rd32(body + 4);
        if (smb3_trace_enabled()) {
            std::fprintf(stderr, "[smb3] IOCTL ctl=0x%08x\n", ctl_code);
            std::fflush(stderr);
        }
        if (ctl_code == 0x00060194u) { // FSCTL_DFS_GET_REFERRALS
            return fail(0xC000019Cu); // STATUS_FS_DRIVER_REQUIRED
        }
        if (ctl_code == 0x00140204u) { // FSCTL_VALIDATE_NEGOTIATE_INFO
            uint32_t caps = kCapLargeMtu;
            if (opts_.enable_leases) caps |= kCapLeasing;
            std::vector<uint8_t> vni(24, 0);
            wr32(vni, 0, caps);
            std::memcpy(vni.data() + 4, server_guid_, 16);
            wr16(vni, 20, 0x0001); // SecurityMode matching NEGOTIATE
            wr16(vni, 22, 0x0210); // Dialect matching NEGOTIATE
            cstate->last_status = kStatusSuccess;
            init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                                   credit_grant, is_related);
            size_t base = reply->size();
            reply->resize(base + 48u + vni.size(), 0);
            wr16(*reply, base + 0, 49);
            wr32(*reply, base + 4, ctl_code);
            wr64(*reply, base + 8, rd64(body + 8));
            wr64(*reply, base + 16, rd64(body + 16));
            wr32(*reply, base + 24, 0);
            wr32(*reply, base + 28, 0);
            wr32(*reply, base + 32, static_cast<uint32_t>(kSmb2HeaderSize + 48u));
            wr32(*reply, base + 36, static_cast<uint32_t>(vni.size()));
            std::memcpy(reply->data() + base + 48u, vni.data(), vni.size());
            return true;
        }
        uint64_t fid = resolve_fid(rd64(body + 8));
        uint32_t in_off = rd32(body + 24);
        uint32_t in_len = rd32(body + 28);
        if (in_len > 0 && (in_off < kSmb2HeaderSize || static_cast<size_t>(in_off) + in_len > pdu_len)) {
            return fail(kStatusInvalidParameter);
        }

        std::vector<uint8_t> out_payload;
        if (ctl_code == kFsctlDuplicateExtentsToFile) {
            if (in_len < 40) return fail(kStatusInvalidParameter);
            const uint8_t *in_p = pdu + in_off;
            uint64_t src_fid = rd64(in_p + 0);
            uint64_t src_off = rd64(in_p + 16);
            uint64_t dst_off = rd64(in_p + 24);
            uint64_t byte_cnt = rd64(in_p + 32);
            std::string src_rel, dst_rel;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                auto sit = handles_.find(src_fid);
                auto dit = handles_.find(fid);
                if (sit == handles_.end() || dit == handles_.end()) return fail(kStatusFileClosed);
                src_rel = sit->second.rel_path;
                dst_rel = dit->second.rel_path;
            }
            uint32_t st = cow_duplicate_extents(src_rel, src_off, dst_rel, dst_off, byte_cnt);
            if (st != kStatusSuccess) return fail(st);
        } else if (ctl_code == kFsctlQueryNetworkInterfaceInfo) {
            const bool use_explicit_addrs = !opts_.multichannel_ipv4_addrs.empty();
            const uint32_t raw_count = use_explicit_addrs
                                           ? static_cast<uint32_t>(opts_.multichannel_ipv4_addrs.size())
                                           : opts_.multichannel_count;
            const uint32_t n_if = std::max<uint32_t>(1u, std::min<uint32_t>(raw_count, 8u));
            const uint16_t adv_port =
                (bound_port_ != 0) ? bound_port_ : ((opts_.port != 0) ? opts_.port : 445u);
            struct in_addr default_ipv4{};
            ::inet_pton(AF_INET, opts_.bind_address.c_str(), &default_ipv4);
            constexpr size_t kEntrySz = 152u;
            out_payload.assign(n_if * kEntrySz, 0);
            for (uint32_t i = 0; i < n_if; ++i) {
                struct in_addr entry_ipv4 = default_ipv4;
                if (use_explicit_addrs && i < opts_.multichannel_ipv4_addrs.size()) {
                    struct in_addr parsed{};
                    if (::inet_pton(AF_INET, opts_.multichannel_ipv4_addrs[i].c_str(), &parsed) == 1) {
                        entry_ipv4 = parsed;
                    }
                }
                size_t e = static_cast<size_t>(i) * kEntrySz;
                wr32(out_payload, e + 0, (i + 1u < n_if) ? static_cast<uint32_t>(kEntrySz) : 0u);
                wr32(out_payload, e + 4, i + 1u);
                wr32(out_payload, e + 8, 0x00000001u);
                wr64(out_payload, e + 16, 10000000000ULL);
                wr16(out_payload, e + 24, 2u);
                out_payload[e + 26] = static_cast<uint8_t>((adv_port >> 8) & 0xFFu);
                out_payload[e + 27] = static_cast<uint8_t>(adv_port & 0xFFu);
                std::memcpy(out_payload.data() + e + 28, &entry_ipv4, 4);
            }
        } else if (ctl_code == kFsctlPlyfsCowRollback) {
            Smb3ServerStats prev = stats();
            rollback_cow();
            out_payload.assign(16, 0);
            wr64(out_payload, 0, prev.cow_bytes_used);
            wr64(out_payload, 8, prev.cow_files_modified);
        } else if (ctl_code == kFsctlPlyfsQueryStats) {
            Smb3ServerStats st = stats();
            out_payload.assign(48, 0);
            wr64(out_payload, 0, st.requests_served);
            wr64(out_payload, 8, st.bytes_read);
            wr64(out_payload, 16, st.bytes_written);
            wr64(out_payload, 24, st.cow_bytes_used);
            wr64(out_payload, 32, st.cow_files_modified);
            wr64(out_payload, 40, st.compound_chains_served);
        } else if (ctl_code == kFsctlPlyfsQueryPortal) {
            std::string rel;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                auto it = handles_.find(fid);
                if (it == handles_.end()) return fail(kStatusFileClosed);
                rel = it->second.rel_path;
            }
            uint32_t req_flags = (in_len >= 4u) ? rd32(pdu + in_off) : 0u;
            uint32_t st = publish_shm_portal(rel, req_flags, &out_payload);
            if (st != kStatusSuccess) return fail(st);
        } else if (ctl_code == kFsctlPlyfsOpenRing) {
            uint32_t st = open_shm_ring(&out_payload);
            if (st != kStatusSuccess) return fail(st);
        } else if (ctl_code == kFsctlPlyfsPrefetchHints) {
            if (in_len < 8u) return fail(kStatusInvalidParameter);
            uint32_t count = rd32(pdu + in_off);
            if (count > 64u || in_len < 8u + static_cast<size_t>(count) * 16u) {
                return fail(kStatusInvalidParameter);
            }
            std::string rel;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                auto it = handles_.find(fid);
                if (it == handles_.end()) return fail(kStatusFileClosed);
                rel = it->second.rel_path;
            }
            uint32_t accepted = 0;
            uint64_t bytes_hinted = 0;
            if (source_ && is_cow_untouched(rel)) {
                for (uint32_t i = 0; i < count; ++i) {
                    const uint8_t *hp = pdu + in_off + 8u + static_cast<size_t>(i) * 16u;
                    uint64_t hoff = rd64(hp + 0);
                    uint32_t hlen = std::min(rd32(hp + 8), opts_.max_io_bytes);
                    uint32_t hflg = rd32(hp + 12);
                    if (hlen > 0 && source_->advise_read(rel, hoff, hlen, hflg)) {
                        ++accepted;
                        bytes_hinted += hlen;
                    }
                }
            }
            prefetch_hints_accepted_.fetch_add(accepted, std::memory_order_relaxed);
            out_payload.assign(16, 0);
            wr32(out_payload, 0, accepted);
#ifdef __linux__
            wr32(out_payload, 4, accepted > 0 ? 1u : 0u);
#elif defined(_WIN32)
            wr32(out_payload, 4, accepted > 0 ? 2u : 0u);
#else
            wr32(out_payload, 4, 0u);
#endif
            wr64(out_payload, 8, bytes_hinted);
        } else {
            return fail(kStatusNotSupported);
        }

        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 48u + out_payload.size(), 0);
        wr16(*reply, base + 0, 49);
        wr32(*reply, base + 4, ctl_code);
        wr64(*reply, base + 8, fid);
        wr64(*reply, base + 16, fid);
        wr32(*reply, base + 24, static_cast<uint32_t>(kSmb2HeaderSize + 48u));
        wr32(*reply, base + 28, 0);
        wr32(*reply, base + 32, static_cast<uint32_t>(kSmb2HeaderSize + 48u));
        wr32(*reply, base + 36, static_cast<uint32_t>(out_payload.size()));
        if (!out_payload.empty()) {
            std::memcpy(reply->data() + base + 48u, out_payload.data(), out_payload.size());
        }
        return true;
    }

    case kCmdQueryDirectory: {
        if (body_len < 32) return fail(kStatusInvalidParameter);
        uint8_t qd_class = body[2];
        uint8_t flags = body[3];
        uint64_t fid = resolve_fid(rd64(body + 8));
        uint16_t pat_off = rd16(body + 24);
        uint16_t pat_len = rd16(body + 26);
        uint32_t max_out = rd32(body + 28);
        if (max_out == 0) max_out = 65536u;
        std::string pattern = "*";
        if (pat_len > 0 && pat_off >= kSmb2HeaderSize && static_cast<size_t>(pat_off) + pat_len <= pdu_len) {
            pattern = utf16le_to_utf8(pdu + pat_off, pat_len);
        }
        std::string rel;
        size_t start_idx = 0;
        bool need_build_cache = false;
        std::shared_ptr<const std::vector<Smb3EntryMeta>> entries_ptr;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            if ((flags & 0x01u) != 0 || (flags & 0x10u) != 0) {
                it->second.enum_done = false;
                it->second.dir_enum_idx = 0;
                it->second.dir_enum_cache.reset();
            }
            if (it->second.enum_done) return fail(kStatusNoMoreFiles);
            rel = it->second.rel_path;
            start_idx = it->second.dir_enum_idx;
            if (it->second.dir_enum_cache) {
                entries_ptr = it->second.dir_enum_cache;
            } else {
                need_build_cache = true;
            }
        }

        if (need_build_cache) {
            auto built = std::make_shared<std::vector<Smb3EntryMeta>>();
            bool has_wildcard = (pattern.empty() ||
                                 pattern.find('*') != std::string::npos ||
                                 pattern.find('?') != std::string::npos);
            if (!has_wildcard) {
                // O(1) exact-name stat fast path (hits prefetched stat_cache_ when parent was enumerated!)
                std::string child = rel.empty() ? pattern : (rel + "/" + pattern);
                Smb3EntryMeta m{};
                if (merged_stat(child, &m)) {
                    if (m.name.empty()) m.name = pattern;
                    built->push_back(std::move(m));
                }
            } else {
                const bool match_all = (pattern.empty() || pattern == "*" || pattern == "*.*");
                std::vector<Smb3EntryMeta> real_entries;
                merged_list_dir(rel, &real_entries);
                built->reserve(real_entries.size() + (rel.empty() ? 0u : 2u));
                if (!rel.empty()) {
                    Smb3EntryMeta dot{};
                    dot.name = ".";
                    dot.is_dir = true;
                    dot.mtime_unix_sec = static_cast<uint64_t>(std::time(nullptr));
                    Smb3EntryMeta dotdot = dot;
                    dotdot.name = "..";
                    if (match_all) {
                        built->push_back(std::move(dot));
                        built->push_back(std::move(dotdot));
                    } else {
                        real_entries.insert(real_entries.begin(), std::move(dotdot));
                        real_entries.insert(real_entries.begin(), std::move(dot));
                    }
                }
                if (match_all) {
                    built->insert(built->end(),
                                  std::make_move_iterator(real_entries.begin()),
                                  std::make_move_iterator(real_entries.end()));
                } else {
                    auto wildcard_match = [](const std::string &pat, const std::string &str) -> bool {
                        size_t pi = 0, si = 0, star = std::string::npos, match_si = 0;
                        while (si < str.size()) {
                            if (pi < pat.size() && (pat[pi] == '?' ||
                                std::tolower(static_cast<unsigned char>(pat[pi])) == std::tolower(static_cast<unsigned char>(str[si])))) {
                                ++pi; ++si;
                            } else if (pi < pat.size() && pat[pi] == '*') {
                                star = pi++; match_si = si;
                            } else if (star != std::string::npos) {
                                pi = star + 1; si = ++match_si;
                            } else {
                                return false;
                            }
                        }
                        while (pi < pat.size() && pat[pi] == '*') ++pi;
                        return pi == pat.size();
                    };
                    for (auto &e : real_entries) {
                        if (wildcard_match(pattern, e.name)) {
                            built->push_back(std::move(e));
                        }
                    }
                }
            }
            entries_ptr = built;
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it != handles_.end()) {
                it->second.dir_enum_cache = entries_ptr;
            }
        }
        const auto &entries = *entries_ptr;
        if (start_idx >= entries.size()) {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it != handles_.end()) it->second.enum_done = true;
            return fail(entries.empty() ? 0xC000000Fu : kStatusNoMoreFiles);
        }

        size_t name_off_in_rec = 104u;
        if (qd_class == 1) name_off_in_rec = 64u;       // FileDirectoryInformation
        else if (qd_class == 2) name_off_in_rec = 68u;  // FileFullDirectoryInformation
        else if (qd_class == 3) name_off_in_rec = 94u;  // FileBothDirectoryInformation
        else if (qd_class == 12) name_off_in_rec = 12u; // FileNamesInformation
        else if (qd_class == 38) name_off_in_rec = 80u; // FileIdFullDirectoryInformation
        else if (qd_class == 60) name_off_in_rec = 88u; // FileIdExtdDirectoryInformation
        else if (qd_class == 63) name_off_in_rec = 114u;// FileIdExtdBothDirectoryInformation
        else name_off_in_rec = 104u;                    // FileIdBothDirectoryInformation (37)

        std::vector<uint8_t> dir_buf;
        size_t next_idx = start_idx;
        size_t prev_rec_start = 0;
        size_t prev_raw_end = 0;
        bool has_prev = false;
        const bool single_entry = ((flags & 0x02u) != 0);

        for (size_t i = start_idx; i < entries.size(); ++i) {
            const auto &e = entries[i];
            std::vector<uint8_t> name16 = utf8_to_utf16le(e.name);
            size_t raw_size = name_off_in_rec + name16.size();
            size_t aligned_size = (raw_size + 7u) & ~size_t(7u);

            size_t rec_start = dir_buf.size();
            if (rec_start + raw_size > max_out) {
                if (!has_prev) {
                    return fail(0x80000005u); // STATUS_BUFFER_OVERFLOW
                }
                break;
            }
            if (has_prev) {
                // Link previous entry to this one
                wr32(dir_buf, prev_rec_start + 0, static_cast<uint32_t>(rec_start - prev_rec_start));
            }
            dir_buf.resize(rec_start + aligned_size, 0);
            wr32(dir_buf, rec_start + 0, 0u);
            if (qd_class == 12) {
                wr32(dir_buf, rec_start + 8, static_cast<uint32_t>(name16.size()));
            } else {
                uint64_t ft = unix_to_filetime(e.mtime_unix_sec);
                wr64(dir_buf, rec_start + 8, ft);
                wr64(dir_buf, rec_start + 16, ft);
                wr64(dir_buf, rec_start + 24, ft);
                wr64(dir_buf, rec_start + 32, ft);
                wr64(dir_buf, rec_start + 40, e.size);
                wr64(dir_buf, rec_start + 48, (e.size + 4095ULL) & ~4095ULL);
                wr32(dir_buf, rec_start + 56, compute_smb3_file_attrs(e.is_dir, opts_.read_only, opts_.remote_cold));
                wr32(dir_buf, rec_start + 60, static_cast<uint32_t>(name16.size()));
            }
            if (!name16.empty()) {
                std::memcpy(dir_buf.data() + rec_start + name_off_in_rec, name16.data(), name16.size());
            }
            prev_rec_start = rec_start;
            prev_raw_end = rec_start + raw_size;
            has_prev = true;
            next_idx = i + 1;
            if (single_entry) break;
        }
        if (has_prev) {
            dir_buf.resize(prev_raw_end);
        }

        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it != handles_.end()) {
                it->second.dir_enum_idx = next_idx;
                if (next_idx >= entries.size()) {
                    it->second.enum_done = true;
                }
            }
        }

        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 8 + dir_buf.size(), 0);
        wr16(*reply, base + 0, 9);
        wr16(*reply, base + 2, static_cast<uint16_t>(kSmb2HeaderSize + 8));
        wr32(*reply, base + 4, static_cast<uint32_t>(dir_buf.size()));
        std::memcpy(reply->data() + base + 8, dir_buf.data(), dir_buf.size());
        return true;
    }

    case kCmdQueryInfo: {
        if (body_len < 40) return fail(kStatusInvalidParameter);
        uint8_t info_type = body[2];
        uint8_t info_class = body[3];
        uint64_t fid = resolve_fid(rd64(body + 24));
        std::string rel;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            rel = it->second.rel_path;
        }
        std::vector<uint8_t> out_buf;
        if (info_type == 1) {
            Smb3EntryMeta meta{};
            if (!merged_stat(rel, &meta)) return fail(kStatusObjectNameNotFound);
            uint64_t ft = unix_to_filetime(meta.mtime_unix_sec);
            uint32_t attrs = compute_smb3_file_attrs(meta.is_dir, opts_.read_only, opts_.remote_cold);
            uint64_t alloc_sz = (meta.size + 4095ULL) & ~4095ULL;
            if (info_class == 4) { // FileBasicInformation
                out_buf.assign(40, 0);
                wr64(out_buf, 0, ft); wr64(out_buf, 8, ft); wr64(out_buf, 16, ft); wr64(out_buf, 24, ft);
                wr32(out_buf, 32, attrs);
            } else if (info_class == 6) { // FileInternalInformation
                out_buf.assign(8, 0);
                wr64(out_buf, 0, fid);
            } else if (info_class == 7) { // FileEaInformation
                out_buf.assign(4, 0);
            } else if (info_class == 18) { // FileAllInformation
                std::string win_rel = "\\" + rel;
                for (char &ch : win_rel) if (ch == '/') ch = '\\';
                std::vector<uint8_t> n16 = utf8_to_utf16le(win_rel);
                out_buf.assign(100u + n16.size(), 0);
                wr64(out_buf, 0, ft); wr64(out_buf, 8, ft); wr64(out_buf, 16, ft); wr64(out_buf, 24, ft);
                wr32(out_buf, 32, attrs);
                wr64(out_buf, 40, alloc_sz);
                wr64(out_buf, 48, meta.size);
                wr32(out_buf, 56, 1);
                out_buf[61] = meta.is_dir ? 1 : 0;
                wr64(out_buf, 64, fid); // Internal
                wr32(out_buf, 76, 0x001F01FFu); // Access
                wr32(out_buf, 96, static_cast<uint32_t>(n16.size()));
                if (!n16.empty()) std::memcpy(out_buf.data() + 100u, n16.data(), n16.size());
            } else if (info_class == 34) { // FileNetworkOpenInformation
                out_buf.assign(56, 0);
                wr64(out_buf, 0, ft); wr64(out_buf, 8, ft); wr64(out_buf, 16, ft); wr64(out_buf, 24, ft);
                wr64(out_buf, 32, alloc_sz);
                wr64(out_buf, 40, meta.size);
                wr32(out_buf, 48, attrs);
            } else if (info_class == 35) { // FileAttributeTagInformation
                out_buf.assign(8, 0);
                wr32(out_buf, 0, attrs);
            } else if (info_class == 9 || info_class == 48) {
                // FileNameInformation (9) / FileNormalizedNameInformation (48)
                std::string win_rel = "\\" + rel;
                for (char &ch : win_rel) if (ch == '/') ch = '\\';
                std::vector<uint8_t> n16 = utf8_to_utf16le(win_rel);
                out_buf.assign(4u + n16.size(), 0);
                wr32(out_buf, 0, static_cast<uint32_t>(n16.size()));
                if (!n16.empty()) std::memcpy(out_buf.data() + 4u, n16.data(), n16.size());
            } else if (info_class == 55) { // FileStatInformation (72 bytes)
                out_buf.assign(72, 0);
                wr64(out_buf, 0, fid);        // FileId
                wr64(out_buf, 8, ft);         // CreationTime
                wr64(out_buf, 16, ft);        // LastAccessTime
                wr64(out_buf, 24, ft);        // LastWriteTime
                wr64(out_buf, 32, ft);        // ChangeTime
                wr64(out_buf, 40, alloc_sz);  // AllocationSize
                wr64(out_buf, 48, meta.size); // EndOfFile
                wr32(out_buf, 56, attrs);     // FileAttributes
                wr32(out_buf, 60, 0u);        // ReparseTag
                wr32(out_buf, 64, 1u);        // NumberOfLinks
                wr32(out_buf, 68, 0x001F01FFu); // EffectiveAccess
            } else if (info_class == 59) { // FileIdInformation (24 bytes)
                out_buf.assign(24, 0);
                wr64(out_buf, 0, 0x504C5931ULL); // VolumeSerialNumber
                wr64(out_buf, 8, fid);           // 128-bit FileId (low 64)
                wr64(out_buf, 16, 0ULL);         // 128-bit FileId (high 64)
            } else if (info_class == 22) { // FileStreamInformation
                return fail(kStatusNotSupported);
            } else { // FileStandardInformation (5)
                out_buf.assign(24, 0);
                wr64(out_buf, 0, alloc_sz);
                wr64(out_buf, 8, meta.size);
                wr32(out_buf, 16, 1);
                out_buf[21] = meta.is_dir ? 1 : 0;
            }
        } else if (info_type == 2) {
            auto compute_size_units = [&]() -> std::pair<uint64_t, uint64_t> {
                uint64_t vbytes = source_ ? source_->total_virtual_bytes() : 0;
                uint64_t total_units = std::max<uint64_t>((vbytes + 4095ULL) / 4096ULL, 2621440ULL);
                uint64_t avail_units = opts_.read_only ? 0ULL : std::max<uint64_t>(opts_.cow_budget_bytes / 4096ULL, 262144ULL);
                return {total_units, avail_units};
            };
            if (info_class == 1) {
                // FileFsVolumeInformation
                std::vector<uint8_t> lbl = utf8_to_utf16le("PlyFS");
                out_buf.assign(18 + lbl.size(), 0);
                wr64(out_buf, 0, unix_to_filetime(static_cast<uint64_t>(std::time(nullptr))));
                wr32(out_buf, 8, 0x504C5931u); // VolumeSerialNumber
                wr32(out_buf, 12, static_cast<uint32_t>(lbl.size()));
                out_buf[16] = 0; // SupportsObjects
                std::memcpy(out_buf.data() + 18, lbl.data(), lbl.size());
            } else if (info_class == 4) {
                // FileFsDeviceInformation
                out_buf.assign(8, 0);
                wr32(out_buf, 0, 0x00000007u); // FILE_DEVICE_DISK
                wr32(out_buf, 4, 0x00000010u); // FILE_REMOTE_DEVICE
            } else if (info_class == 5) {
                // FileFsAttributeInformation
                std::vector<uint8_t> fsn = utf8_to_utf16le("NTFS");
                out_buf.assign(12 + fsn.size(), 0);
                wr32(out_buf, 0, 0x00000003u); // CASE_SENSITIVE_SEARCH | CASE_PRESERVED_NAMES
                wr32(out_buf, 4, 255u);        // MaxComponentNameLength
                wr32(out_buf, 8, static_cast<uint32_t>(fsn.size()));
                std::memcpy(out_buf.data() + 12, fsn.data(), fsn.size());
            } else if (info_class == 7) {
                // FileFsFullSizeInformation
                auto [total_units, avail_units] = compute_size_units();
                out_buf.assign(32, 0);
                wr64(out_buf, 0, total_units);
                wr64(out_buf, 8, avail_units);
                wr64(out_buf, 16, avail_units);
                wr32(out_buf, 24, 8);
                wr32(out_buf, 28, 512);
            } else {
                // FileFsSizeInformation (class 3) default
                auto [total_units, avail_units] = compute_size_units();
                out_buf.assign(24, 0);
                wr64(out_buf, 0, total_units);
                wr64(out_buf, 8, avail_units);
                wr32(out_buf, 16, 8);
                wr32(out_buf, 20, 512);
            }
        } else if (info_type == 3) {
            // SMB2_0_INFO_SECURITY: minimal valid 72-byte self-relative SECURITY_DESCRIPTOR
            // Owner=Everyone (S-1-1-0), Group=Everyone (S-1-1-0), DACL=Everyone:FILE_ALL_ACCESS
            static const uint8_t kEveryoneSd[72] = {
                // Header (20B): Revision=1, Sbz1=0, Control=0x8004 (SE_SELF_RELATIVE|SE_DACL_PRESENT)
                0x01, 0x00, 0x04, 0x80,
                20, 0, 0, 0,  // OffsetOwner = 20
                32, 0, 0, 0,  // OffsetGroup = 32
                 0, 0, 0, 0,  // OffsetSacl = 0
                44, 0, 0, 0,  // OffsetDacl = 44
                // Owner SID S-1-1-0 (12B)
                0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                // Group SID S-1-1-0 (12B)
                0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                // DACL header (8B): Revision=2, Sbz1=0, AclSize=28, AceCount=1, Sbz2=0
                0x02, 0x00, 28, 0, 1, 0, 0, 0,
                // ACCESS_ALLOWED_ACE (20B): Type=0, Flags=0, Size=20, Mask=0x001F01FF, SID=S-1-1-0
                0x00, 0x00, 20, 0,
                0xFF, 0x01, 0x1F, 0x00,
                0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            };
            uint32_t req_max = rd32(body + 4);
            if (req_max > 0 && req_max < sizeof(kEveryoneSd)) {
                // MS-SMB2 3.3.5.20.3: STATUS_BUFFER_TOO_SMALL + 4-byte required size in ErrorData
                cstate->last_status = 0xC0000023u;
                init_smb2_reply_header(*reply, cmd, 0xC0000023u, msg_id, req_tree_id, req_session_id,
                                       credit_grant, is_related);
                push16(*reply, 9);
                reply->push_back(0);
                reply->push_back(0);
                push32(*reply, 4u);
                push32(*reply, static_cast<uint32_t>(sizeof(kEveryoneSd)));
                return true;
            }
            out_buf.assign(kEveryoneSd, kEveryoneSd + sizeof(kEveryoneSd));
        } else {
            return fail(kStatusNotImplemented);
        }

        uint32_t max_out = rd32(body + 4);
        uint32_t reply_status = kStatusSuccess;
        if (max_out > 0 && out_buf.size() > max_out) {
            out_buf.resize(max_out);
            reply_status = 0x80000005u; // STATUS_BUFFER_OVERFLOW
        }

        cstate->last_status = reply_status;
        init_smb2_reply_header(*reply, cmd, reply_status, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        size_t base = reply->size();
        reply->resize(base + 8 + out_buf.size(), 0);
        wr16(*reply, base + 0, 9);
        wr16(*reply, base + 2, static_cast<uint16_t>(kSmb2HeaderSize + 8));
        wr32(*reply, base + 4, static_cast<uint32_t>(out_buf.size()));
        if (!out_buf.empty()) {
            std::memcpy(reply->data() + base + 8, out_buf.data(), out_buf.size());
        }
        return true;
    }

    case kCmdSetInfo: {
        if (body_len < 32) return fail(kStatusInvalidParameter);
        uint8_t info_type = body[2];
        uint8_t info_class = body[3];
        uint32_t buf_len = rd32(body + 4);
        uint16_t buf_off = rd16(body + 8);
        uint64_t fid = resolve_fid(rd64(body + 16));
        if (buf_off < kSmb2HeaderSize || static_cast<size_t>(buf_off) + buf_len > pdu_len) {
            return fail(kStatusInvalidParameter);
        }
        std::string rel;
        {
            std::lock_guard<std::mutex> lk(state_mu_);
            auto it = handles_.find(fid);
            if (it == handles_.end()) return fail(kStatusFileClosed);
            rel = it->second.rel_path;
        }
        if (info_type == 1 && info_class == 4 && buf_len >= 40) {
            uint64_t lwt = rd64(pdu + buf_off + 16);
            if (lwt > 116444736000000000ULL && lwt != 0xFFFFFFFFFFFFFFFFULL) {
                uint64_t unix_sec = (lwt - 116444736000000000ULL) / 10000000ULL;
                std::lock_guard<std::mutex> lk(state_mu_);
                std::string key = resolve_cow_key_locked(rel);
                cow_mtimes_[key] = unix_sec;
                        has_cow_state_.store(true, std::memory_order_release);
            }
        } else if (info_type == 1 && (info_class == 10 || info_class == 65) && buf_len >= 20) {
            // FileRenameInformation (10) / FileRenameInformationEx (65)
            bool replace_if_exists = (info_class == 65) ? ((rd32(pdu + buf_off) & 0x00000001u) != 0) : (pdu[buf_off] != 0);
            uint32_t name_len = rd32(pdu + buf_off + 16);
            if (20u + name_len > buf_len) return fail(kStatusInvalidParameter);
            std::string raw_dst = utf16le_to_utf8(pdu + buf_off + 20, name_len);
            std::string dst_rel;
            if (!normalize_rel_path(raw_dst, &dst_rel) || dst_rel.empty()) {
                return fail(kStatusObjectNameInvalid);
            }
            uint32_t st = cow_rename_entry(rel, dst_rel, replace_if_exists);
            if (st != kStatusSuccess) return fail(st);
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                auto it = handles_.find(fid);
                if (it != handles_.end()) it->second.rel_path = dst_rel;
            }
        } else if (info_type == 1 && (info_class == 11 || info_class == 72) && buf_len >= 20) {
            // FileLinkInformation (11) / FileLinkInformationEx (72)
            bool replace_if_exists = (info_class == 72) ? ((rd32(pdu + buf_off) & 0x00000001u) != 0) : (pdu[buf_off] != 0);
            uint32_t name_len = rd32(pdu + buf_off + 16);
            if (20u + name_len > buf_len) return fail(kStatusInvalidParameter);
            std::string raw_dst = utf16le_to_utf8(pdu + buf_off + 20, name_len);
            std::string dst_rel;
            if (!normalize_rel_path(raw_dst, &dst_rel) || dst_rel.empty()) {
                return fail(kStatusObjectNameInvalid);
            }
            uint32_t st = cow_link_entry(rel, dst_rel, replace_if_exists);
            if (st != kStatusSuccess) return fail(st);
        } else if (info_type == 1 && info_class == 13 && buf_len >= 1) {
            if (pdu[buf_off] != 0) {
                uint32_t st = cow_delete_entry(rel);
                if (st != kStatusSuccess) return fail(st);
            }
        } else if (info_type == 1 && info_class == 64 && buf_len >= 4) {
            // FileDispositionInformationEx (64): bit 0 = FILE_DISPOSITION_DELETE
            if ((rd32(pdu + buf_off) & 0x00000001u) != 0) {
                uint32_t st = cow_delete_entry(rel);
                if (st != kStatusSuccess) return fail(st);
            }
        } else if (info_type == 1 && info_class == 20 && buf_len >= 8) {
            uint64_t new_eof = rd64(pdu + buf_off);
            uint32_t st = cow_set_eof(rel, new_eof);
            if (st != kStatusSuccess) return fail(st);
        }
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        push16(*reply, 2);
        return true;
    }

    case kCmdEcho: {
        cstate->last_status = kStatusSuccess;
        init_smb2_reply_header(*reply, cmd, kStatusSuccess, msg_id, req_tree_id, req_session_id,
                               credit_grant, is_related);
        push16(*reply, 4);
        push16(*reply, 0);
        return true;
    }

    default:
        return fail(kStatusNotImplemented);
    }
}

}  // namespace plyfs_smb3
