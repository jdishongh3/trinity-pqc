#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "trinity/ct_utils.hpp"
#include "trinity/keccak.hpp"

namespace trinity::mldsa65 {

// NIST FIPS 204 ML-DSA-65 (NIST Security Category 3) exact parameters.
inline constexpr int32_t kQ = 8380417;
inline constexpr size_t kN = 256;
inline constexpr size_t kD = 13;
inline constexpr size_t kTau = 49;
inline constexpr size_t kCTildeBytes = 48;  // lambda / 4 = 192 / 4
inline constexpr int32_t kGamma1 = 1 << 19;  // 524288
inline constexpr int32_t kGamma2 = (kQ - 1) / 32;  // 261888
inline constexpr size_t kK = 6;
inline constexpr size_t kL = 5;
inline constexpr int32_t kEta = 4;
inline constexpr int32_t kBeta = static_cast<int32_t>(kTau) * kEta;  // 196
inline constexpr size_t kOmega = 55;

inline constexpr size_t kSeedBytes = 32;
inline constexpr size_t kPKBytes = 32 + kK * 320;  // 1952
inline constexpr size_t kSKBytes = 32 + 32 + 64 + kL * 128 + kK * 128 + kK * 416;  // 4032
inline constexpr size_t kSigBytes = kCTildeBytes + kL * 640 + kOmega + kK;  // 3309

// OpenSSL 3.5+/3.6+ SPKI DER prefix for ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18).
inline constexpr std::array<uint8_t, 22> kSPKIPrefix = {
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09,
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00
};

using Poly = std::array<int32_t, kN>;

namespace detail {

inline constexpr int32_t mod_q(int64_t a) noexcept {
    int64_t r = a % kQ;
    return static_cast<int32_t>(r < 0 ? r + kQ : r);
}

inline constexpr int32_t add_q(int32_t a, int32_t b) noexcept {
    int32_t s = a + b;
    return s >= kQ ? s - kQ : s;
}

inline constexpr int32_t sub_q(int32_t a, int32_t b) noexcept {
    int32_t d = a - b;
    return d < 0 ? d + kQ : d;
}

inline constexpr int32_t mul_q(int32_t a, int32_t b) noexcept {
    return static_cast<int32_t>((static_cast<int64_t>(a) * static_cast<int64_t>(b)) % kQ);
}

inline constexpr int32_t pow_mod_q(int32_t base, uint32_t exp) noexcept {
    int64_t res = 1;
    int64_t b = base;
    while (exp > 0) {
        if (exp & 1u) res = (res * b) % kQ;
        b = (b * b) % kQ;
        exp >>= 1;
    }
    return static_cast<int32_t>(res);
}

inline constexpr uint32_t bitrev8(uint32_t x) noexcept {
    uint32_t r = 0;
    for (int i = 0; i < 8; ++i) {
        r = (r << 1) | (x & 1u);
        x >>= 1;
    }
    return r;
}

inline constexpr std::array<int32_t, 256> make_zetas() noexcept {
    std::array<int32_t, 256> z{};
    for (uint32_t i = 0; i < 256; ++i) {
        z[i] = pow_mod_q(1753, bitrev8(i));
    }
    return z;
}

inline constexpr auto kZetas = make_zetas();
inline constexpr int32_t kInv256 = 8347681;  // 256^-1 mod 8380417

inline Poly ntt(Poly w) noexcept {
    size_t m = 0;
    for (size_t len = 128; len >= 1; len >>= 1) {
        for (size_t start = 0; start < kN; start += 2 * len) {
            int32_t z = kZetas[++m];
            for (size_t j = start; j < start + len; ++j) {
                int32_t t = mul_q(z, w[j + len]);
                w[j + len] = sub_q(w[j], t);
                w[j] = add_q(w[j], t);
            }
        }
    }
    return w;
}

inline Poly inv_ntt(Poly w) noexcept {
    size_t m = 256;
    for (size_t len = 1; len < kN; len <<= 1) {
        for (size_t start = 0; start < kN; start += 2 * len) {
            int32_t z = kQ - kZetas[--m];
            for (size_t j = start; j < start + len; ++j) {
                int32_t t = w[j];
                w[j] = add_q(t, w[j + len]);
                w[j + len] = mul_q(z, sub_q(t, w[j + len]));
            }
        }
    }
    for (size_t j = 0; j < kN; ++j) {
        w[j] = mul_q(w[j], kInv256);
    }
    return w;
}

inline Poly poly_add(const Poly& a, const Poly& b) noexcept {
    Poly r{};
    for (size_t i = 0; i < kN; ++i) r[i] = add_q(a[i], b[i]);
    return r;
}

inline Poly poly_sub(const Poly& a, const Poly& b) noexcept {
    Poly r{};
    for (size_t i = 0; i < kN; ++i) r[i] = sub_q(a[i], b[i]);
    return r;
}

inline Poly poly_mul_ntt(const Poly& a, const Poly& b) noexcept {
    Poly r{};
    for (size_t i = 0; i < kN; ++i) r[i] = mul_q(a[i], b[i]);
    return r;
}

inline int32_t centered(int32_t a) noexcept {
    return a > (kQ - 1) / 2 ? a - kQ : a;
}

inline int32_t inf_norm(const Poly& p) noexcept {
    int32_t mx = 0;
    for (size_t i = 0; i < kN; ++i) {
        int32_t v = centered(p[i]);
        if (v < 0) v = -v;
        if (v > mx) mx = v;
    }
    return mx;
}

inline void power2round(int32_t r, int32_t& r1, int32_t& r0) noexcept {
    int32_t rem = r & ((1 << kD) - 1);
    if (rem > (1 << (kD - 1))) rem -= (1 << kD);
    r0 = rem;
    r1 = (r - r0) >> kD;
}

inline void decompose(int32_t r, int32_t& r1, int32_t& r0) noexcept {
    constexpr int32_t two_g2 = 2 * kGamma2;  // 523776
    int32_t rem = r % two_g2;
    if (rem > kGamma2) rem -= two_g2;
    if (r - rem == kQ - 1) {
        r1 = 0;
        r0 = rem - 1;
    } else {
        r1 = (r - rem) / two_g2;
        r0 = rem;
    }
}

inline int32_t high_bits(int32_t r) noexcept {
    int32_t r1 = 0, r0 = 0;
    decompose(r, r1, r0);
    return r1;
}

inline int32_t low_bits(int32_t r) noexcept {
    int32_t r1 = 0, r0 = 0;
    decompose(r, r1, r0);
    return r0;
}

inline uint8_t make_hint(int32_t z, int32_t r) noexcept {
    int32_t r1 = high_bits(r);
    int32_t v1 = high_bits(add_q(r, z));
    return r1 != v1 ? 1u : 0u;
}

inline int32_t use_hint(uint8_t h, int32_t r) noexcept {
    constexpr int32_t m = (kQ - 1) / (2 * kGamma2);  // 16
    int32_t r1 = 0, r0 = 0;
    decompose(r, r1, r0);
    if (h == 1u) {
        if (r0 > 0) return (r1 + 1) % m;
        return (r1 + m - 1) % m;
    }
    return r1;
}

// Packing helpers
inline void pack_t1(const Poly& t1, uint8_t out[320]) noexcept {
    for (size_t i = 0; i < 64; ++i) {
        uint32_t c0 = static_cast<uint32_t>(t1[4 * i]);
        uint32_t c1 = static_cast<uint32_t>(t1[4 * i + 1]);
        uint32_t c2 = static_cast<uint32_t>(t1[4 * i + 2]);
        uint32_t c3 = static_cast<uint32_t>(t1[4 * i + 3]);
        out[5 * i + 0] = static_cast<uint8_t>(c0);
        out[5 * i + 1] = static_cast<uint8_t>((c0 >> 8) | (c1 << 2));
        out[5 * i + 2] = static_cast<uint8_t>((c1 >> 6) | (c2 << 4));
        out[5 * i + 3] = static_cast<uint8_t>((c2 >> 4) | (c3 << 6));
        out[5 * i + 4] = static_cast<uint8_t>(c3 >> 2);
    }
}

inline Poly unpack_t1(const uint8_t in[320]) noexcept {
    Poly t1{};
    for (size_t i = 0; i < 64; ++i) {
        t1[4 * i + 0] = static_cast<int32_t>((uint32_t(in[5 * i + 0]) | (uint32_t(in[5 * i + 1]) << 8)) & 0x3FFu);
        t1[4 * i + 1] = static_cast<int32_t>(((uint32_t(in[5 * i + 1]) >> 2) | (uint32_t(in[5 * i + 2]) << 6)) & 0x3FFu);
        t1[4 * i + 2] = static_cast<int32_t>(((uint32_t(in[5 * i + 2]) >> 4) | (uint32_t(in[5 * i + 3]) << 4)) & 0x3FFu);
        t1[4 * i + 3] = static_cast<int32_t>(((uint32_t(in[5 * i + 3]) >> 6) | (uint32_t(in[5 * i + 4]) << 2)) & 0x3FFu);
    }
    return t1;
}

inline void pack_t0(const Poly& t0, uint8_t out[416]) noexcept {
    constexpr int32_t half = 1 << (kD - 1);  // 4096
    for (size_t i = 0; i < 32; ++i) {
        uint32_t t[8];
        for (size_t j = 0; j < 8; ++j) t[j] = static_cast<uint32_t>(half - t0[8 * i + j]);
        out[13 * i + 0] = static_cast<uint8_t>(t[0]);
        out[13 * i + 1] = static_cast<uint8_t>((t[0] >> 8) | (t[1] << 5));
        out[13 * i + 2] = static_cast<uint8_t>(t[1] >> 3);
        out[13 * i + 3] = static_cast<uint8_t>((t[1] >> 11) | (t[2] << 2));
        out[13 * i + 4] = static_cast<uint8_t>((t[2] >> 6) | (t[3] << 7));
        out[13 * i + 5] = static_cast<uint8_t>(t[3] >> 1);
        out[13 * i + 6] = static_cast<uint8_t>((t[3] >> 9) | (t[4] << 4));
        out[13 * i + 7] = static_cast<uint8_t>(t[4] >> 4);
        out[13 * i + 8] = static_cast<uint8_t>((t[4] >> 12) | (t[5] << 1));
        out[13 * i + 9] = static_cast<uint8_t>((t[5] >> 7) | (t[6] << 6));
        out[13 * i + 10] = static_cast<uint8_t>(t[6] >> 2);
        out[13 * i + 11] = static_cast<uint8_t>((t[6] >> 10) | (t[7] << 3));
        out[13 * i + 12] = static_cast<uint8_t>(t[7] >> 5);
    }
}

inline Poly unpack_t0(const uint8_t in[416]) noexcept {
    constexpr int32_t half = 1 << (kD - 1);
    Poly t0{};
    for (size_t i = 0; i < 32; ++i) {
        const uint8_t* a = in + 13 * i;
        uint32_t t[8];
        t[0] = (uint32_t(a[0]) | (uint32_t(a[1]) << 8)) & 0x1FFFu;
        t[1] = ((uint32_t(a[1]) >> 5) | (uint32_t(a[2]) << 3) | (uint32_t(a[3]) << 11)) & 0x1FFFu;
        t[2] = ((uint32_t(a[3]) >> 2) | (uint32_t(a[4]) << 6)) & 0x1FFFu;
        t[3] = ((uint32_t(a[4]) >> 7) | (uint32_t(a[5]) << 1) | (uint32_t(a[6]) << 9)) & 0x1FFFu;
        t[4] = ((uint32_t(a[6]) >> 4) | (uint32_t(a[7]) << 4) | (uint32_t(a[8]) << 12)) & 0x1FFFu;
        t[5] = ((uint32_t(a[8]) >> 1) | (uint32_t(a[9]) << 7)) & 0x1FFFu;
        t[6] = ((uint32_t(a[9]) >> 6) | (uint32_t(a[10]) << 2) | (uint32_t(a[11]) << 10)) & 0x1FFFu;
        t[7] = ((uint32_t(a[11]) >> 3) | (uint32_t(a[12]) << 5)) & 0x1FFFu;
        for (size_t j = 0; j < 8; ++j) t0[8 * i + j] = mod_q(half - static_cast<int32_t>(t[j]));
    }
    return t0;
}

inline void pack_eta4(const Poly& s, uint8_t out[128]) noexcept {
    for (size_t i = 0; i < 128; ++i) {
        uint8_t t0 = static_cast<uint8_t>(kEta - centered(s[2 * i]));
        uint8_t t1 = static_cast<uint8_t>(kEta - centered(s[2 * i + 1]));
        out[i] = static_cast<uint8_t>(t0 | (t1 << 4));
    }
}

inline bool unpack_eta4(const uint8_t in[128], Poly& s) noexcept {
    for (size_t i = 0; i < 128; ++i) {
        uint8_t t0 = in[i] & 0x0Fu;
        uint8_t t1 = in[i] >> 4;
        if (t0 > 8 || t1 > 8) return false;
        s[2 * i] = mod_q(kEta - static_cast<int32_t>(t0));
        s[2 * i + 1] = mod_q(kEta - static_cast<int32_t>(t1));
    }
    return true;
}

inline void pack_z(const Poly& z, uint8_t out[640]) noexcept {
    for (size_t i = 0; i < 128; ++i) {
        uint32_t t0 = static_cast<uint32_t>(kGamma1 - centered(z[2 * i]));
        uint32_t t1 = static_cast<uint32_t>(kGamma1 - centered(z[2 * i + 1]));
        out[5 * i + 0] = static_cast<uint8_t>(t0);
        out[5 * i + 1] = static_cast<uint8_t>(t0 >> 8);
        out[5 * i + 2] = static_cast<uint8_t>((t0 >> 16) | ((t1 & 0x0Fu) << 4));
        out[5 * i + 3] = static_cast<uint8_t>(t1 >> 4);
        out[5 * i + 4] = static_cast<uint8_t>(t1 >> 12);
    }
}

inline Poly unpack_z(const uint8_t in[640]) noexcept {
    Poly z{};
    for (size_t i = 0; i < 128; ++i) {
        uint32_t t0 = uint32_t(in[5 * i + 0]) | (uint32_t(in[5 * i + 1]) << 8) | ((uint32_t(in[5 * i + 2]) & 0x0Fu) << 16);
        uint32_t t1 = (uint32_t(in[5 * i + 2]) >> 4) | (uint32_t(in[5 * i + 3]) << 4) | (uint32_t(in[5 * i + 4]) << 12);
        z[2 * i] = mod_q(kGamma1 - static_cast<int32_t>(t0));
        z[2 * i + 1] = mod_q(kGamma1 - static_cast<int32_t>(t1));
    }
    return z;
}

inline void pack_w1(const std::array<Poly, kK>& w1, uint8_t out[kK * 128]) noexcept {
    for (size_t r = 0; r < kK; ++r) {
        for (size_t i = 0; i < 128; ++i) {
            out[r * 128 + i] = static_cast<uint8_t>(w1[r][2 * i] | (w1[r][2 * i + 1] << 4));
        }
    }
}

inline Poly rej_ntt_poly(const uint8_t rho[32], uint8_t col_s, uint8_t row_r) noexcept {
    auto xof = keccak::make_shake128();
    xof.absorb(rho, 32);
    uint8_t idx[2] = {col_s, row_r};
    xof.absorb(idx, 2);
    Poly a{};
    size_t j = 0;
    uint8_t b[3];
    while (j < kN) {
        xof.squeeze(b, 3);
        int32_t v = static_cast<int32_t>(uint32_t(b[0]) | (uint32_t(b[1]) << 8) | ((uint32_t(b[2]) & 0x7Fu) << 16));
        if (v < kQ) a[j++] = v;
    }
    return a;
}

inline Poly rej_bounded_poly(const uint8_t rho_p[64], uint16_t nonce) noexcept {
    auto xof = keccak::make_shake256();
    xof.absorb(rho_p, 64);
    uint8_t le[2] = {static_cast<uint8_t>(nonce & 0xFFu), static_cast<uint8_t>(nonce >> 8)};
    xof.absorb(le, 2);
    Poly a{};
    size_t j = 0;
    uint8_t z = 0;
    while (j < kN) {
        xof.squeeze(&z, 1);
        uint8_t z0 = z & 0x0Fu;
        uint8_t z1 = z >> 4;
        if (z0 < 9) a[j++] = mod_q(kEta - static_cast<int32_t>(z0));
        if (z1 < 9 && j < kN) a[j++] = mod_q(kEta - static_cast<int32_t>(z1));
    }
    return a;
}

inline Poly expand_mask_poly(const uint8_t rho_pp[64], uint16_t nonce) noexcept {
    auto xof = keccak::make_shake256();
    xof.absorb(rho_pp, 64);
    uint8_t le[2] = {static_cast<uint8_t>(nonce & 0xFFu), static_cast<uint8_t>(nonce >> 8)};
    xof.absorb(le, 2);
    uint8_t buf[640];
    xof.squeeze(buf, 640);
    Poly y = unpack_z(buf);
    secure_zero(buf, sizeof(buf));
    return y;
}

inline Poly sample_in_ball(const uint8_t c_tilde[kCTildeBytes]) noexcept {
    auto xof = keccak::make_shake256();
    xof.absorb(c_tilde, kCTildeBytes);
    uint8_t sign_bytes[8];
    xof.squeeze(sign_bytes, 8);
    uint64_t signs = load_le64(sign_bytes);
    Poly c{};
    for (size_t i = kN - kTau; i < kN; ++i) {
        uint8_t j = 0;
        do {
            xof.squeeze(&j, 1);
        } while (j > i);
        c[i] = c[j];
        int32_t bit = static_cast<int32_t>(signs & 1u);
        signs >>= 1;
        c[j] = bit ? (kQ - 1) : 1;
    }
    return c;
}

inline void expand_a(const uint8_t rho[32], std::array<std::array<Poly, kL>, kK>& a_hat) noexcept {
    for (size_t r = 0; r < kK; ++r) {
        for (size_t s = 0; s < kL; ++s) {
            a_hat[r][s] = rej_ntt_poly(rho, static_cast<uint8_t>(s), static_cast<uint8_t>(r));
        }
    }
}

inline bool unpack_hints(const uint8_t y[kOmega + kK],
                         std::array<std::array<uint8_t, kN>, kK>& h) noexcept {
    for (auto& p : h) p.fill(0);
    size_t idx = 0;
    for (size_t i = 0; i < kK; ++i) {
        size_t limit = y[kOmega + i];
        if (limit < idx || limit > kOmega) return false;
        size_t first = idx;
        while (idx < limit) {
            if (idx > first && y[idx] <= y[idx - 1]) return false;
            h[i][y[idx]] = 1u;
            ++idx;
        }
    }
    for (size_t i = idx; i < kOmega; ++i) {
        if (y[i] != 0) return false;
    }
    return true;
}

}  // namespace detail

struct KeyPair {
    std::array<uint8_t, kPKBytes> pk{};
    std::array<uint8_t, kSKBytes> sk{};
    std::array<uint8_t, kSeedBytes> seed{};

    ~KeyPair() {
        secure_zero(sk);
        secure_zero(seed);
    }
};

inline KeyPair keygen_from_seed(const std::array<uint8_t, kSeedBytes>& xi) noexcept {
    KeyPair kp;
    kp.seed = xi;

    auto xof = keccak::make_shake256();
    xof.absorb(xi.data(), kSeedBytes);
    uint8_t dom[2] = {static_cast<uint8_t>(kK), static_cast<uint8_t>(kL)};
    xof.absorb(dom, 2);
    uint8_t expanded[128];
    xof.squeeze(expanded, 128);
    const uint8_t* rho = expanded;
    const uint8_t* rho_p = expanded + 32;
    const uint8_t* cap_k = expanded + 96;

    std::array<std::array<Poly, kL>, kK> a_hat{};
    detail::expand_a(rho, a_hat);

    std::array<Poly, kL> s1{}, s1_hat{};
    for (size_t i = 0; i < kL; ++i) {
        s1[i] = detail::rej_bounded_poly(rho_p, static_cast<uint16_t>(i));
        s1_hat[i] = detail::ntt(s1[i]);
    }
    std::array<Poly, kK> s2{};
    for (size_t i = 0; i < kK; ++i) {
        s2[i] = detail::rej_bounded_poly(rho_p, static_cast<uint16_t>(kL + i));
    }

    std::array<Poly, kK> t1{}, t0{};
    for (size_t r = 0; r < kK; ++r) {
        Poly acc{};
        for (size_t s = 0; s < kL; ++s) {
            acc = detail::poly_add(acc, detail::poly_mul_ntt(a_hat[r][s], s1_hat[s]));
        }
        Poly t = detail::poly_add(detail::inv_ntt(acc), s2[r]);
        for (size_t j = 0; j < kN; ++j) {
            detail::power2round(t[j], t1[r][j], t0[r][j]);
        }
    }

    // Encode PK = rho || t1
    std::memcpy(kp.pk.data(), rho, 32);
    for (size_t r = 0; r < kK; ++r) {
        detail::pack_t1(t1[r], kp.pk.data() + 32 + r * 320);
    }

    // tr = SHAKE256(pk, 64)
    uint8_t tr[64];
    keccak::shake256_once(kp.pk.data(), kPKBytes, tr, 64);

    // Encode SK = rho || K || tr || s1 || s2 || t0
    size_t off = 0;
    std::memcpy(kp.sk.data() + off, rho, 32); off += 32;
    std::memcpy(kp.sk.data() + off, cap_k, 32); off += 32;
    std::memcpy(kp.sk.data() + off, tr, 64); off += 64;
    for (size_t i = 0; i < kL; ++i) { detail::pack_eta4(s1[i], kp.sk.data() + off); off += 128; }
    for (size_t i = 0; i < kK; ++i) { detail::pack_eta4(s2[i], kp.sk.data() + off); off += 128; }
    for (size_t i = 0; i < kK; ++i) { detail::pack_t0(t0[i], kp.sk.data() + off); off += 416; }

    secure_zero(expanded, sizeof(expanded));
    return kp;
}

inline KeyPair keygen() {
    return keygen_from_seed(os_random_array<kSeedBytes>());
}

inline bool sign_internal(const std::array<uint8_t, kSKBytes>& sk,
                          const uint8_t* msg, size_t msg_len,
                          const uint8_t* ctx, size_t ctx_len,
                          const std::array<uint8_t, 32>& rnd,
                          std::array<uint8_t, kSigBytes>& sig_out) noexcept {
    if (ctx_len > 255) return false;
    const uint8_t* rho = sk.data();
    const uint8_t* cap_k = sk.data() + 32;
    const uint8_t* tr = sk.data() + 64;

    std::array<Poly, kL> s1{}, s1_hat{};
    std::array<Poly, kK> s2{}, s2_hat{}, t0{}, t0_hat{};
    size_t off = 128;
    for (size_t i = 0; i < kL; ++i) {
        if (!detail::unpack_eta4(sk.data() + off, s1[i])) return false;
        s1_hat[i] = detail::ntt(s1[i]);
        off += 128;
    }
    for (size_t i = 0; i < kK; ++i) {
        if (!detail::unpack_eta4(sk.data() + off, s2[i])) return false;
        s2_hat[i] = detail::ntt(s2[i]);
        off += 128;
    }
    for (size_t i = 0; i < kK; ++i) {
        t0[i] = detail::unpack_t0(sk.data() + off);
        t0_hat[i] = detail::ntt(t0[i]);
        off += 416;
    }

    std::array<std::array<Poly, kL>, kK> a_hat{};
    detail::expand_a(rho, a_hat);

    // mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)
    auto mu_xof = keccak::make_shake256();
    mu_xof.absorb(tr, 64);
    uint8_t prefix[2] = {0x00u, static_cast<uint8_t>(ctx_len)};
    mu_xof.absorb(prefix, 2);
    if (ctx_len > 0) mu_xof.absorb(ctx, ctx_len);
    if (msg_len > 0) mu_xof.absorb(msg, msg_len);
    uint8_t mu[64];
    mu_xof.squeeze(mu, 64);

    // rho'' = SHAKE256(K || rnd || mu, 64)
    auto rpp_xof = keccak::make_shake256();
    rpp_xof.absorb(cap_k, 32);
    rpp_xof.absorb(rnd.data(), 32);
    rpp_xof.absorb(mu, 64);
    uint8_t rho_pp[64];
    rpp_xof.squeeze(rho_pp, 64);

    uint16_t kappa = 0;
    for (int attempt = 0; attempt < 4096; ++attempt) {
        std::array<Poly, kL> y{}, y_hat{};
        for (size_t i = 0; i < kL; ++i) {
            y[i] = detail::expand_mask_poly(rho_pp, static_cast<uint16_t>(kappa + i));
            y_hat[i] = detail::ntt(y[i]);
        }
        kappa = static_cast<uint16_t>(kappa + kL);

        std::array<Poly, kK> w{}, w1{};
        for (size_t r = 0; r < kK; ++r) {
            Poly acc{};
            for (size_t s = 0; s < kL; ++s) {
                acc = detail::poly_add(acc, detail::poly_mul_ntt(a_hat[r][s], y_hat[s]));
            }
            w[r] = detail::inv_ntt(acc);
            for (size_t j = 0; j < kN; ++j) w1[r][j] = detail::high_bits(w[r][j]);
        }

        uint8_t w1_packed[kK * 128];
        detail::pack_w1(w1, w1_packed);

        auto c_xof = keccak::make_shake256();
        c_xof.absorb(mu, 64);
        c_xof.absorb(w1_packed, sizeof(w1_packed));
        uint8_t c_tilde[kCTildeBytes];
        c_xof.squeeze(c_tilde, kCTildeBytes);

        Poly c = detail::sample_in_ball(c_tilde);
        Poly c_hat = detail::ntt(c);

        // z = y + c*s1; reject if ||z||_inf >= gamma1 - beta
        std::array<Poly, kL> z{};
        bool reject = false;
        for (size_t i = 0; i < kL; ++i) {
            Poly cs1 = detail::inv_ntt(detail::poly_mul_ntt(c_hat, s1_hat[i]));
            z[i] = detail::poly_add(y[i], cs1);
            if (detail::inf_norm(z[i]) >= kGamma1 - kBeta) {
                reject = true;
                break;
            }
        }
        if (reject) continue;

        // r0 = LowBits(w - c*s2); reject if ||r0||_inf >= gamma2 - beta
        std::array<Poly, kK> w_cs2{};
        for (size_t r = 0; r < kK; ++r) {
            Poly cs2 = detail::inv_ntt(detail::poly_mul_ntt(c_hat, s2_hat[r]));
            w_cs2[r] = detail::poly_sub(w[r], cs2);
            for (size_t j = 0; j < kN; ++j) {
                int32_t lb = detail::low_bits(w_cs2[r][j]);
                if (lb < 0) lb = -lb;
                if (lb >= kGamma2 - kBeta) {
                    reject = true;
                    break;
                }
            }
            if (reject) break;
        }
        if (reject) continue;

        // ct0 = c*t0; reject if ||ct0||_inf >= gamma2 or hint count > omega
        std::array<std::array<uint8_t, kN>, kK> h{};
        size_t h_count = 0;
        for (size_t r = 0; r < kK; ++r) {
            Poly ct0 = detail::inv_ntt(detail::poly_mul_ntt(c_hat, t0_hat[r]));
            if (detail::inf_norm(ct0) >= kGamma2) {
                reject = true;
                break;
            }
            Poly neg_ct0{};
            Poly r_plus_ct0{};
            for (size_t j = 0; j < kN; ++j) {
                neg_ct0[j] = detail::sub_q(0, ct0[j]);
                r_plus_ct0[j] = detail::add_q(w_cs2[r][j], ct0[j]);
                uint8_t hb = detail::make_hint(neg_ct0[j], r_plus_ct0[j]);
                h[r][j] = hb;
                h_count += hb;
            }
            if (h_count > kOmega) {
                reject = true;
                break;
            }
        }
        if (reject) continue;

        // Pack signature = c_tilde || z || h
        std::memcpy(sig_out.data(), c_tilde, kCTildeBytes);
        for (size_t i = 0; i < kL; ++i) {
            detail::pack_z(z[i], sig_out.data() + kCTildeBytes + i * 640);
        }
        uint8_t* h_out = sig_out.data() + kCTildeBytes + kL * 640;
        std::memset(h_out, 0, kOmega + kK);
        size_t idx = 0;
        for (size_t r = 0; r < kK; ++r) {
            for (size_t j = 0; j < kN; ++j) {
                if (h[r][j] != 0) h_out[idx++] = static_cast<uint8_t>(j);
            }
            h_out[kOmega + r] = static_cast<uint8_t>(idx);
        }
        secure_zero(rho_pp, sizeof(rho_pp));
        secure_zero(mu, sizeof(mu));
        return true;
    }
    secure_zero(rho_pp, sizeof(rho_pp));
    secure_zero(mu, sizeof(mu));
    return false;
}

inline bool sign_deterministic(const std::array<uint8_t, kSKBytes>& sk,
                               const uint8_t* msg, size_t msg_len,
                               std::array<uint8_t, kSigBytes>& sig_out,
                               const uint8_t* ctx = nullptr, size_t ctx_len = 0) noexcept {
    std::array<uint8_t, 32> zero_rnd{};
    return sign_internal(sk, msg, msg_len, ctx, ctx_len, zero_rnd, sig_out);
}

inline bool sign(const std::array<uint8_t, kSKBytes>& sk,
                 const uint8_t* msg, size_t msg_len,
                 std::array<uint8_t, kSigBytes>& sig_out,
                 const uint8_t* ctx = nullptr, size_t ctx_len = 0) {
    auto rnd = os_random_array<32>();
    bool ok = sign_internal(sk, msg, msg_len, ctx, ctx_len, rnd, sig_out);
    secure_zero(rnd);
    return ok;
}

inline bool verify(const std::array<uint8_t, kPKBytes>& pk,
                   const uint8_t* msg, size_t msg_len,
                   const std::array<uint8_t, kSigBytes>& sig,
                   const uint8_t* ctx = nullptr, size_t ctx_len = 0) noexcept {
    if (ctx_len > 255) return false;
    const uint8_t* rho = pk.data();
    const uint8_t* c_tilde = sig.data();

    // Unpack z and enforce FIPS 204 ||z||_inf < gamma1 - beta
    std::array<Poly, kL> z_hat{};
    for (size_t i = 0; i < kL; ++i) {
        Poly z = detail::unpack_z(sig.data() + kCTildeBytes + i * 640);
        if (detail::inf_norm(z) >= kGamma1 - kBeta) return false;
        z_hat[i] = detail::ntt(z);
    }

    // Unpack hints with strict FIPS 204 §7.2 canonical checks
    std::array<std::array<uint8_t, kN>, kK> h{};
    if (!detail::unpack_hints(sig.data() + kCTildeBytes + kL * 640, h)) return false;

    // tr = SHAKE256(pk, 64)
    uint8_t tr[64];
    keccak::shake256_once(pk.data(), kPKBytes, tr, 64);

    // mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)
    auto mu_xof = keccak::make_shake256();
    mu_xof.absorb(tr, 64);
    uint8_t prefix[2] = {0x00u, static_cast<uint8_t>(ctx_len)};
    mu_xof.absorb(prefix, 2);
    if (ctx_len > 0) mu_xof.absorb(ctx, ctx_len);
    if (msg_len > 0) mu_xof.absorb(msg, msg_len);
    uint8_t mu[64];
    mu_xof.squeeze(mu, 64);

    std::array<std::array<Poly, kL>, kK> a_hat{};
    detail::expand_a(rho, a_hat);
    Poly c_hat = detail::ntt(detail::sample_in_ball(c_tilde));

    std::array<Poly, kK> w1_prime{};
    for (size_t r = 0; r < kK; ++r) {
        Poly t1 = detail::unpack_t1(pk.data() + 32 + r * 320);
        for (size_t j = 0; j < kN; ++j) t1[j] <<= kD;
        Poly t1_hat = detail::ntt(t1);

        Poly acc{};
        for (size_t s = 0; s < kL; ++s) {
            acc = detail::poly_add(acc, detail::poly_mul_ntt(a_hat[r][s], z_hat[s]));
        }
        Poly w_approx = detail::inv_ntt(detail::poly_sub(acc, detail::poly_mul_ntt(c_hat, t1_hat)));
        for (size_t j = 0; j < kN; ++j) {
            w1_prime[r][j] = detail::use_hint(h[r][j], w_approx[j]);
        }
    }

    uint8_t w1_packed[kK * 128];
    detail::pack_w1(w1_prime, w1_packed);

    auto c_xof = keccak::make_shake256();
    c_xof.absorb(mu, 64);
    c_xof.absorb(w1_packed, sizeof(w1_packed));
    uint8_t c_check[kCTildeBytes];
    c_xof.squeeze(c_check, kCTildeBytes);
    return ct_equal(c_tilde, c_check, kCTildeBytes) == 1u;
}

inline std::vector<uint8_t> encode_spki_der(const std::array<uint8_t, kPKBytes>& pk) {
    std::vector<uint8_t> der;
    der.reserve(kSPKIPrefix.size() + kPKBytes);
    der.insert(der.end(), kSPKIPrefix.begin(), kSPKIPrefix.end());
    der.insert(der.end(), pk.begin(), pk.end());
    return der;
}

inline bool decode_spki_der(const std::vector<uint8_t>& der,
                            std::array<uint8_t, kPKBytes>& pk_out) noexcept {
    if (der.size() != kSPKIPrefix.size() + kPKBytes) return false;
    if (std::memcmp(der.data(), kSPKIPrefix.data(), kSPKIPrefix.size()) != 0) return false;
    std::memcpy(pk_out.data(), der.data() + kSPKIPrefix.size(), kPKBytes);
    return true;
}

inline std::string encode_spki_pem(const std::array<uint8_t, kPKBytes>& pk) {
    return encode_pem("PUBLIC KEY", encode_spki_der(pk));
}

}  // namespace trinity::mldsa65
