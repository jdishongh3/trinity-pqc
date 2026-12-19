#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#if defined(__linux__)
#include <sys/random.h>
#endif

namespace trinity {

// Constant-time memory zeroization that compilers cannot optimize away.
inline void secure_zero(void* ptr, size_t len) noexcept {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) {
        *p++ = 0;
    }
}

template <size_t N>
inline void secure_zero(std::array<uint8_t, N>& arr) noexcept {
    secure_zero(arr.data(), arr.size());
}

// Constant-time byte slice equality (returns 1 if equal, 0 otherwise).
inline uint8_t ct_equal(const uint8_t* a, const uint8_t* b, size_t len) noexcept {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    uint32_t d = diff;
    return static_cast<uint8_t>((d - 1u) >> 31);
}

// Constant-time conditional copy: if cond == 1, dst = src; if cond == 0, dst unchanged.
inline void ct_cmov(uint8_t* dst, const uint8_t* src, size_t len, uint8_t cond) noexcept {
    uint8_t mask = static_cast<uint8_t>(-static_cast<int8_t>(cond & 1u));
    for (size_t i = 0; i < len; ++i) {
        dst[i] ^= static_cast<uint8_t>(mask & (dst[i] ^ src[i]));
    }
}

// OS CSPRNG using Linux getrandom(2) with /dev/urandom fallback.
inline void os_random(uint8_t* out, size_t len) {
    size_t off = 0;
#if defined(__linux__)
    while (off < len) {
        ssize_t n = ::getrandom(out + off, len - off, 0);
        if (n > 0) {
            off += static_cast<size_t>(n);
        } else if (errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
#endif
    if (off < len) {
        std::ifstream ur("/dev/urandom", std::ios::binary);
        if (!ur) {
            throw std::runtime_error("trinity: failed to open /dev/urandom");
        }
        ur.read(reinterpret_cast<char*>(out + off), static_cast<std::streamsize>(len - off));
        if (!ur) {
            throw std::runtime_error("trinity: failed to read random bytes");
        }
    }
}

template <size_t N>
inline std::array<uint8_t, N> os_random_array() {
    std::array<uint8_t, N> out{};
    os_random(out.data(), N);
    return out;
}

inline std::string to_hex(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[data[i] >> 4]);
        out.push_back(kHex[data[i] & 0x0Fu]);
    }
    return out;
}

inline std::vector<uint8_t> from_hex(std::string_view hex) {
    if (hex.size() % 2 != 0) {
        throw std::invalid_argument("odd hex length");
    }
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
        throw std::invalid_argument("invalid hex character");
    };
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        out.push_back(static_cast<uint8_t>((nib(hex[i]) << 4) | nib(hex[i + 1])));
    }
    return out;
}

inline std::string base64_encode(const uint8_t* data, size_t len, bool wrap64 = true) {
    static constexpr char kTab[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4 + (wrap64 ? len / 48 + 4 : 0));
    size_t col = 0;
    auto push = [&](char c) {
        out.push_back(c);
        if (wrap64 && ++col == 64) {
            out.push_back('\n');
            col = 0;
        }
    };
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
        push(kTab[(v >> 18) & 63u]);
        push(kTab[(v >> 12) & 63u]);
        push(i + 1 < len ? kTab[(v >> 6) & 63u] : '=');
        push(i + 2 < len ? kTab[v & 63u] : '=');
    }
    if (wrap64 && col != 0) out.push_back('\n');
    return out;
}

inline std::vector<uint8_t> base64_decode(std::string_view in) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<uint8_t> out;
    uint32_t acc = 0;
    int bits = 0;
    for (char c : in) {
        if (c == '=' || c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        int v = val(c);
        if (v < 0) throw std::invalid_argument("invalid base64 character");
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFFu));
        }
    }
    return out;
}

inline std::string encode_pem(std::string_view label, const std::vector<uint8_t>& der) {
    std::string out = "-----BEGIN ";
    out.append(label);
    out.append("-----\n");
    out.append(base64_encode(der.data(), der.size(), true));
    out.append("-----END ");
    out.append(label);
    out.append("-----\n");
    return out;
}

inline std::vector<uint8_t> decode_pem(std::string_view pem, std::string_view expected_label) {
    std::string hdr = "-----BEGIN " + std::string(expected_label) + "-----";
    std::string ftr = "-----END " + std::string(expected_label) + "-----";
    auto p1 = pem.find(hdr);
    if (p1 == std::string_view::npos) throw std::invalid_argument("missing PEM header");
    p1 += hdr.size();
    auto p2 = pem.find(ftr, p1);
    if (p2 == std::string_view::npos) throw std::invalid_argument("missing PEM footer");
    return base64_decode(pem.substr(p1, p2 - p1));
}

inline uint16_t load_le16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t load_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t load_le64(const uint8_t* p) noexcept {
    return static_cast<uint64_t>(load_le32(p)) |
           (static_cast<uint64_t>(load_le32(p + 4)) << 32);
}

inline void store_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

inline void store_le64(uint8_t* p, uint64_t v) noexcept {
    store_le32(p, static_cast<uint32_t>(v));
    store_le32(p + 4, static_cast<uint32_t>(v >> 32));
}

inline void store_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

inline uint32_t load_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

}  // namespace trinity
