#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

#include "trinity/ct_utils.hpp"

namespace trinity::aead {

// Clean-room RFC 8439 ChaCha20-Poly1305 AEAD.
namespace detail {

inline constexpr uint32_t rotl32(uint32_t v, unsigned n) noexcept {
    return (v << n) | (v >> (32u - n));
}

inline void quarter_round(uint32_t s[16], size_t a, size_t b, size_t c, size_t d) noexcept {
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 7);
}

inline void chacha20_block(const uint8_t key[32], uint32_t counter,
                           const uint8_t nonce[12], uint8_t out[64]) noexcept {
    uint32_t st[16] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
        load_le32(key + 0), load_le32(key + 4), load_le32(key + 8), load_le32(key + 12),
        load_le32(key + 16), load_le32(key + 20), load_le32(key + 24), load_le32(key + 28),
        counter, load_le32(nonce + 0), load_le32(nonce + 4), load_le32(nonce + 8)
    };
    uint32_t x[16];
    std::memcpy(x, st, sizeof(st));
    for (int i = 0; i < 10; ++i) {
        quarter_round(x, 0, 4, 8, 12);
        quarter_round(x, 1, 5, 9, 13);
        quarter_round(x, 2, 6, 10, 14);
        quarter_round(x, 3, 7, 11, 15);
        quarter_round(x, 0, 5, 10, 15);
        quarter_round(x, 1, 6, 11, 12);
        quarter_round(x, 2, 7, 8, 13);
        quarter_round(x, 3, 4, 9, 14);
    }
    for (size_t i = 0; i < 16; ++i) store_le32(out + i * 4, x[i] + st[i]);
    secure_zero(st, sizeof(st));
    secure_zero(x, sizeof(x));
}

inline void chacha20_xor(const uint8_t key[32], uint32_t counter,
                         const uint8_t nonce[12], const uint8_t* in,
                         uint8_t* out, size_t len) noexcept {
    uint8_t block[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(key, counter++, nonce, block);
        size_t take = len - off > 64 ? 64 : len - off;
        for (size_t i = 0; i < take; ++i) out[off + i] = static_cast<uint8_t>(in[off + i] ^ block[i]);
        off += take;
    }
    secure_zero(block, sizeof(block));
}

class Poly1305 {
public:
    explicit Poly1305(const uint8_t key[32]) noexcept {
        uint32_t t0 = load_le32(key + 0) & 0x0fffffffu;
        uint32_t t1 = load_le32(key + 4) & 0x0ffffffcu;
        uint32_t t2 = load_le32(key + 8) & 0x0ffffffcu;
        uint32_t t3 = load_le32(key + 12) & 0x0ffffffcu;
        r_[0] = t0 & 0x3ffffffu;
        r_[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffffffu;
        r_[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffffffu;
        r_[3] = ((t2 >> 14) | (t3 << 18)) & 0x3ffffffu;
        r_[4] = (t3 >> 8);
        pad_[0] = load_le32(key + 16);
        pad_[1] = load_le32(key + 20);
        pad_[2] = load_le32(key + 24);
        pad_[3] = load_le32(key + 28);
    }

    void update(const uint8_t* data, size_t len) noexcept {
        size_t off = 0;
        while (off < len) {
            size_t take = 16 - buf_len_;
            if (take > len - off) take = len - off;
            std::memcpy(buf_ + buf_len_, data + off, take);
            buf_len_ += take;
            off += take;
            if (buf_len_ == 16) {
                block(buf_, false);
                buf_len_ = 0;
            }
        }
    }

    void finish(uint8_t tag[16]) noexcept {
        if (buf_len_ > 0) {
            buf_[buf_len_] = 1;
            for (size_t i = buf_len_ + 1; i < 16; ++i) buf_[i] = 0;
            block(buf_, true);
        }
        uint32_t h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4];
        uint32_t c;
        c = h1 >> 26; h1 &= 0x3ffffffu; h2 += c;
        c = h2 >> 26; h2 &= 0x3ffffffu; h3 += c;
        c = h3 >> 26; h3 &= 0x3ffffffu; h4 += c;
        c = h4 >> 26; h4 &= 0x3ffffffu; h0 += c * 5u;
        c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

        uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
        uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffu;
        uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffu;
        uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffu;
        uint32_t g4 = h4 + c - (1u << 26);

        uint32_t mask = (g4 >> 31) - 1u;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4;

        uint64_t f;
        h0 = (h0) | (h1 << 26);
        h1 = (h1 >> 6) | (h2 << 20);
        h2 = (h2 >> 12) | (h3 << 14);
        h3 = (h3 >> 18) | (h4 << 8);

        f = static_cast<uint64_t>(h0) + pad_[0]; h0 = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h1) + pad_[1] + (f >> 32); h1 = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h2) + pad_[2] + (f >> 32); h2 = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h3) + pad_[3] + (f >> 32); h3 = static_cast<uint32_t>(f);

        store_le32(tag + 0, h0);
        store_le32(tag + 4, h1);
        store_le32(tag + 8, h2);
        store_le32(tag + 12, h3);
    }

private:
    void block(const uint8_t m[16], bool is_final) noexcept {
        uint32_t hibit = is_final ? 0u : (1u << 24);
        uint32_t t0 = load_le32(m + 0);
        uint32_t t1 = load_le32(m + 4);
        uint32_t t2 = load_le32(m + 8);
        uint32_t t3 = load_le32(m + 12);

        h_[0] += t0 & 0x3ffffffu;
        h_[1] += ((t0 >> 26) | (t1 << 6)) & 0x3ffffffu;
        h_[2] += ((t1 >> 20) | (t2 << 12)) & 0x3ffffffu;
        h_[3] += ((t2 >> 14) | (t3 << 18)) & 0x3ffffffu;
        h_[4] += (t3 >> 8) | hibit;

        uint64_t r0 = r_[0], r1 = r_[1], r2 = r_[2], r3 = r_[3], r4 = r_[4];
        uint64_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
        uint64_t h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4];

        uint64_t d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        uint64_t d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        uint64_t d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        uint64_t d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        uint64_t d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        uint64_t c;
        c = d0 >> 26; h_[0] = static_cast<uint32_t>(d0 & 0x3ffffffu); d1 += c;
        c = d1 >> 26; h_[1] = static_cast<uint32_t>(d1 & 0x3ffffffu); d2 += c;
        c = d2 >> 26; h_[2] = static_cast<uint32_t>(d2 & 0x3ffffffu); d3 += c;
        c = d3 >> 26; h_[3] = static_cast<uint32_t>(d3 & 0x3ffffffu); d4 += c;
        c = d4 >> 26; h_[4] = static_cast<uint32_t>(d4 & 0x3ffffffu); h_[0] += static_cast<uint32_t>(c * 5u);
        c = h_[0] >> 26; h_[0] &= 0x3ffffffu; h_[1] += static_cast<uint32_t>(c);
    }

    uint32_t r_[5]{};
    uint32_t h_[5]{};
    uint32_t pad_[4]{};
    uint8_t buf_[16]{};
    size_t buf_len_ = 0;
};

inline void compute_tag(const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t* aad, size_t aad_len,
                        const uint8_t* ct, size_t ct_len,
                        uint8_t tag_out[16]) noexcept {
    uint8_t otk[64];
    chacha20_block(key, 0, nonce, otk);
    Poly1305 poly(otk);
    static constexpr uint8_t kZeros[16]{};

    if (aad_len > 0) poly.update(aad, aad_len);
    if (aad_len % 16 != 0) poly.update(kZeros, 16 - (aad_len % 16));
    if (ct_len > 0) poly.update(ct, ct_len);
    if (ct_len % 16 != 0) poly.update(kZeros, 16 - (ct_len % 16));

    uint8_t lens[16];
    store_le64(lens, static_cast<uint64_t>(aad_len));
    store_le64(lens + 8, static_cast<uint64_t>(ct_len));
    poly.update(lens, 16);
    poly.finish(tag_out);
    secure_zero(otk, sizeof(otk));
}

}  // namespace detail

inline std::vector<uint8_t> seal(const std::array<uint8_t, 32>& key,
                                 const std::array<uint8_t, 12>& nonce,
                                 const uint8_t* aad, size_t aad_len,
                                 const uint8_t* pt, size_t pt_len) {
    std::vector<uint8_t> out(pt_len + 16);
    if (pt_len > 0) {
        detail::chacha20_xor(key.data(), 1, nonce.data(), pt, out.data(), pt_len);
    }
    detail::compute_tag(key.data(), nonce.data(), aad, aad_len, out.data(), pt_len, out.data() + pt_len);
    return out;
}

inline bool open(const std::array<uint8_t, 32>& key,
                 const std::array<uint8_t, 12>& nonce,
                 const uint8_t* aad, size_t aad_len,
                 const uint8_t* ct_and_tag, size_t total_len,
                 std::vector<uint8_t>& pt_out) {
    if (total_len < 16) return false;
    size_t ct_len = total_len - 16;
    uint8_t expected_tag[16];
    detail::compute_tag(key.data(), nonce.data(), aad, aad_len, ct_and_tag, ct_len, expected_tag);
    if (ct_equal(expected_tag, ct_and_tag + ct_len, 16) != 1u) {
        secure_zero(expected_tag, sizeof(expected_tag));
        return false;
    }
    pt_out.resize(ct_len);
    if (ct_len > 0) {
        detail::chacha20_xor(key.data(), 1, nonce.data(), ct_and_tag, pt_out.data(), ct_len);
    }
    secure_zero(expected_tag, sizeof(expected_tag));
    return true;
}

}  // namespace trinity::aead
