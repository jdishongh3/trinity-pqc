#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "trinity/ct_utils.hpp"
#include "trinity/keccak.hpp"

namespace trinity::mlkem768 {

inline constexpr uint32_t kQ = 3329;
inline constexpr size_t kN = 256;
inline constexpr size_t kK = 3;
inline constexpr size_t kSeedBytes = 64;
inline constexpr size_t kEKBytes = 1184;
inline constexpr size_t kDKBytes = 2400;
inline constexpr size_t kCTBytes = 1088;
inline constexpr size_t kSSBytes = 32;

// OpenSSL 3.5+/3.6+ SPKI DER prefix for ML-KEM-768 (OID 2.16.840.1.101.3.4.4.2).
inline constexpr std::array<uint8_t, 22> kSPKIPrefix = {
    0x30, 0x82, 0x04, 0xb2, 0x30, 0x0b, 0x06, 0x09,
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04,
    0x02, 0x03, 0x82, 0x04, 0xa1, 0x00
};

using Poly = std::array<uint16_t, kN>;
using PolyVec = std::array<Poly, kK>;

namespace detail {

inline constexpr uint16_t add_q(uint16_t a, uint16_t b) noexcept {
    uint32_t s = static_cast<uint32_t>(a) + static_cast<uint32_t>(b);
    uint32_t mask = -((kQ - 1u - s) >> 31);
    return static_cast<uint16_t>(s - (kQ & mask));
}

inline constexpr uint16_t sub_q(uint16_t a, uint16_t b) noexcept {
    uint32_t d = static_cast<uint32_t>(a) - static_cast<uint32_t>(b);
    uint32_t mask = -(d >> 31);
    return static_cast<uint16_t>(d + (kQ & mask));
}

inline constexpr uint16_t mul_q(uint16_t a, uint16_t b) noexcept {
    return static_cast<uint16_t>((static_cast<uint32_t>(a) * static_cast<uint32_t>(b)) % kQ);
}

inline constexpr uint16_t pow_mod_q(uint16_t base, uint32_t exp) noexcept {
    uint32_t res = 1;
    uint32_t b = base;
    while (exp > 0) {
        if (exp & 1u) res = (res * b) % kQ;
        b = (b * b) % kQ;
        exp >>= 1;
    }
    return static_cast<uint16_t>(res);
}

inline constexpr uint32_t bitrev7(uint32_t x) noexcept {
    uint32_t r = 0;
    for (int i = 0; i < 7; ++i) {
        r = (r << 1) | (x & 1u);
        x >>= 1;
    }
    return r;
}

inline constexpr std::array<uint16_t, 128> make_zetas() noexcept {
    std::array<uint16_t, 128> z{};
    for (uint32_t i = 0; i < 128; ++i) {
        z[i] = pow_mod_q(17, bitrev7(i));
    }
    return z;
}

inline constexpr std::array<uint16_t, 128> make_gammas() noexcept {
    std::array<uint16_t, 128> g{};
    for (uint32_t i = 0; i < 128; ++i) {
        g[i] = pow_mod_q(17, 2u * bitrev7(i) + 1u);
    }
    return g;
}

inline constexpr auto kZetas = make_zetas();
inline constexpr auto kGammas = make_gammas();

inline Poly ntt(Poly f) noexcept {
    size_t i = 1;
    for (size_t len = 128; len >= 2; len >>= 1) {
        for (size_t start = 0; start < kN; start += 2 * len) {
            uint16_t zeta = kZetas[i++];
            for (size_t j = start; j < start + len; ++j) {
                uint16_t t = mul_q(zeta, f[j + len]);
                f[j + len] = sub_q(f[j], t);
                f[j] = add_q(f[j], t);
            }
        }
    }
    return f;
}

inline Poly inv_ntt(Poly f) noexcept {
    size_t i = 127;
    for (size_t len = 2; len <= 128; len <<= 1) {
        for (size_t start = 0; start < kN; start += 2 * len) {
            uint16_t zeta = kZetas[i--];
            for (size_t j = start; j < start + len; ++j) {
                uint16_t t = f[j];
                f[j] = add_q(t, f[j + len]);
                f[j + len] = mul_q(zeta, sub_q(f[j + len], t));
            }
        }
    }
    for (size_t j = 0; j < kN; ++j) {
        f[j] = mul_q(f[j], 3303);  // 128^-1 mod 3329
    }
    return f;
}

inline Poly mul_ntts(const Poly& f, const Poly& g) noexcept {
    Poly h{};
    for (size_t i = 0; i < 128; ++i) {
        uint16_t a0 = f[2 * i], a1 = f[2 * i + 1];
        uint16_t b0 = g[2 * i], b1 = g[2 * i + 1];
        uint16_t gam = kGammas[i];
        h[2 * i] = add_q(mul_q(a0, b0), mul_q(mul_q(a1, b1), gam));
        h[2 * i + 1] = add_q(mul_q(a0, b1), mul_q(a1, b0));
    }
    return h;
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

inline uint16_t compress(uint16_t x, unsigned d) noexcept {
    uint64_t num = (static_cast<uint64_t>(x) << d) + (kQ / 2u);
    return static_cast<uint16_t>((num / kQ) & ((1ULL << d) - 1ULL));
}

inline uint16_t decompress(uint16_t y, unsigned d) noexcept {
    uint64_t num = static_cast<uint64_t>(y) * kQ + (1ULL << (d - 1u));
    return static_cast<uint16_t>(num >> d);
}

inline void byte_encode(const Poly& f, unsigned d, uint8_t* out) noexcept {
    std::memset(out, 0, 32u * d);
    uint64_t buf = 0;
    unsigned bits = 0;
    size_t idx = 0;
    uint32_t mask = (1u << d) - 1u;
    for (size_t i = 0; i < kN; ++i) {
        buf |= static_cast<uint64_t>(f[i] & mask) << bits;
        bits += d;
        while (bits >= 8) {
            out[idx++] = static_cast<uint8_t>(buf);
            buf >>= 8;
            bits -= 8;
        }
    }
}

inline bool byte_decode(const uint8_t* in, unsigned d, Poly& out, bool check_mod_q) noexcept {
    uint64_t buf = 0;
    unsigned bits = 0;
    size_t idx = 0;
    uint32_t mask = (1u << d) - 1u;
    for (size_t i = 0; i < kN; ++i) {
        while (bits < d) {
            buf |= static_cast<uint64_t>(in[idx++]) << bits;
            bits += 8;
        }
        uint16_t v = static_cast<uint16_t>(buf & mask);
        buf >>= d;
        bits -= d;
        if (check_mod_q && v >= kQ) return false;
        out[i] = v;
    }
    return true;
}

inline Poly sample_ntt(const uint8_t rho[32], uint8_t i_idx, uint8_t j_idx) noexcept {
    auto xof = keccak::make_shake128();
    xof.absorb(rho, 32);
    uint8_t coords[2] = {i_idx, j_idx};
    xof.absorb(coords, 2);
    Poly a{};
    size_t n = 0;
    uint8_t b[3];
    while (n < kN) {
        xof.squeeze(b, 3);
        uint16_t d1 = static_cast<uint16_t>(b[0]) | (static_cast<uint16_t>(b[1] & 0x0Fu) << 8);
        uint16_t d2 = static_cast<uint16_t>(b[1] >> 4) | (static_cast<uint16_t>(b[2]) << 4);
        if (d1 < kQ) a[n++] = d1;
        if (d2 < kQ && n < kN) a[n++] = d2;
    }
    return a;
}

inline Poly sample_poly_cbd2(const uint8_t sigma[32], uint8_t nonce) noexcept {
    auto xof = keccak::make_shake256();
    xof.absorb(sigma, 32);
    xof.absorb_byte(nonce);
    uint8_t buf[128];
    xof.squeeze(buf, 128);
    Poly f{};
    for (size_t i = 0; i < kN; ++i) {
        size_t bit_pos = 4u * i;
        uint8_t nibble = static_cast<uint8_t>((buf[bit_pos >> 3] >> (bit_pos & 7u)) & 0x0Fu);
        uint16_t x = static_cast<uint16_t>((nibble & 1u) + ((nibble >> 1) & 1u));
        uint16_t y = static_cast<uint16_t>(((nibble >> 2) & 1u) + ((nibble >> 3) & 1u));
        f[i] = sub_q(x, y);
    }
    secure_zero(buf, sizeof(buf));
    return f;
}

inline bool kpke_encrypt(const uint8_t ek[kEKBytes], const uint8_t m[32],
                         const uint8_t r[32], uint8_t ct[kCTBytes]) noexcept {
    PolyVec t_hat{};
    for (size_t i = 0; i < kK; ++i) {
        if (!byte_decode(ek + i * 384, 12, t_hat[i], true)) return false;
    }
    const uint8_t* rho = ek + 1152;
    std::array<PolyVec, kK> a_hat{};
    for (size_t i = 0; i < kK; ++i) {
        for (size_t j = 0; j < kK; ++j) {
            a_hat[i][j] = sample_ntt(rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i));
        }
    }
    uint8_t n_ctr = 0;
    PolyVec y{}, e1{};
    for (size_t i = 0; i < kK; ++i) y[i] = ntt(sample_poly_cbd2(r, n_ctr++));
    for (size_t i = 0; i < kK; ++i) e1[i] = sample_poly_cbd2(r, n_ctr++);
    Poly e2 = sample_poly_cbd2(r, n_ctr);

    PolyVec u{};
    for (size_t i = 0; i < kK; ++i) {
        Poly acc{};
        for (size_t j = 0; j < kK; ++j) {
            acc = poly_add(acc, mul_ntts(a_hat[j][i], y[j]));
        }
        u[i] = poly_add(inv_ntt(acc), e1[i]);
    }
    Poly mu{};
    byte_decode(m, 1, mu, false);
    for (size_t i = 0; i < kN; ++i) mu[i] = decompress(mu[i], 1);

    Poly v_acc{};
    for (size_t i = 0; i < kK; ++i) v_acc = poly_add(v_acc, mul_ntts(t_hat[i], y[i]));
    Poly v = poly_add(poly_add(inv_ntt(v_acc), e2), mu);

    for (size_t i = 0; i < kK; ++i) {
        Poly cu{};
        for (size_t j = 0; j < kN; ++j) cu[j] = compress(u[i][j], 10);
        byte_encode(cu, 10, ct + i * 320);
    }
    Poly cv{};
    for (size_t j = 0; j < kN; ++j) cv[j] = compress(v[j], 4);
    byte_encode(cv, 4, ct + 960);
    return true;
}

inline void kpke_decrypt(const uint8_t dk_pke[1152], const uint8_t ct[kCTBytes],
                         uint8_t out_m[32]) noexcept {
    PolyVec u{}, s_hat{};
    for (size_t i = 0; i < kK; ++i) {
        byte_decode(ct + i * 320, 10, u[i], false);
        for (size_t j = 0; j < kN; ++j) u[i][j] = decompress(u[i][j], 10);
        byte_decode(dk_pke + i * 384, 12, s_hat[i], false);
    }
    Poly v{};
    byte_decode(ct + 960, 4, v, false);
    for (size_t j = 0; j < kN; ++j) v[j] = decompress(v[j], 4);

    Poly acc{};
    for (size_t i = 0; i < kK; ++i) acc = poly_add(acc, mul_ntts(s_hat[i], ntt(u[i])));
    Poly w = poly_sub(v, inv_ntt(acc));
    Poly m_poly{};
    for (size_t i = 0; i < kN; ++i) m_poly[i] = compress(w[i], 1);
    byte_encode(m_poly, 1, out_m);
}

}  // namespace detail

struct KeyPair {
    std::array<uint8_t, kEKBytes> ek{};
    std::array<uint8_t, kDKBytes> dk{};
    std::array<uint8_t, kSeedBytes> seed{};

    ~KeyPair() {
        secure_zero(dk);
        secure_zero(seed);
    }
};

inline bool validate_ek(const std::array<uint8_t, kEKBytes>& ek) noexcept {
    Poly tmp{};
    for (size_t i = 0; i < kK; ++i) {
        if (!detail::byte_decode(ek.data() + i * 384, 12, tmp, true)) return false;
    }
    return true;
}

inline KeyPair keygen_from_seed(const std::array<uint8_t, kSeedBytes>& seed) noexcept {
    KeyPair kp;
    kp.seed = seed;
    uint8_t d_k[33];
    std::memcpy(d_k, seed.data(), 32);
    d_k[32] = static_cast<uint8_t>(kK);
    auto g = keccak::sha3_512(d_k, 33);
    const uint8_t* rho = g.data();
    const uint8_t* sigma = g.data() + 32;

    std::array<PolyVec, kK> a_hat{};
    for (size_t i = 0; i < kK; ++i) {
        for (size_t j = 0; j < kK; ++j) {
            a_hat[i][j] = detail::sample_ntt(rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i));
        }
    }
    uint8_t n_ctr = 0;
    PolyVec s_hat{}, e_hat{};
    for (size_t i = 0; i < kK; ++i) s_hat[i] = detail::ntt(detail::sample_poly_cbd2(sigma, n_ctr++));
    for (size_t i = 0; i < kK; ++i) e_hat[i] = detail::ntt(detail::sample_poly_cbd2(sigma, n_ctr++));

    PolyVec t_hat{};
    for (size_t i = 0; i < kK; ++i) {
        Poly acc{};
        for (size_t j = 0; j < kK; ++j) {
            acc = detail::poly_add(acc, detail::mul_ntts(a_hat[i][j], s_hat[j]));
        }
        t_hat[i] = detail::poly_add(acc, e_hat[i]);
    }
    for (size_t i = 0; i < kK; ++i) {
        detail::byte_encode(t_hat[i], 12, kp.ek.data() + i * 384);
        detail::byte_encode(s_hat[i], 12, kp.dk.data() + i * 384);
    }
    std::memcpy(kp.ek.data() + 1152, rho, 32);
    std::memcpy(kp.dk.data() + 1152, kp.ek.data(), kEKBytes);
    auto h_ek = keccak::sha3_256(kp.ek.data(), kEKBytes);
    std::memcpy(kp.dk.data() + 2336, h_ek.data(), 32);
    std::memcpy(kp.dk.data() + 2368, seed.data() + 32, 32);
    secure_zero(d_k, sizeof(d_k));
    secure_zero(g);
    return kp;
}

inline KeyPair keygen() {
    return keygen_from_seed(os_random_array<kSeedBytes>());
}

struct EncapsResult {
    std::array<uint8_t, kCTBytes> ct{};
    std::array<uint8_t, kSSBytes> ss{};
};

inline bool encaps_from_rand(const std::array<uint8_t, kEKBytes>& ek,
                             const std::array<uint8_t, 32>& m,
                             EncapsResult& out) noexcept {
    if (!validate_ek(ek)) return false;
    auto h_ek = keccak::sha3_256(ek.data(), kEKBytes);
    uint8_t mh[64];
    std::memcpy(mh, m.data(), 32);
    std::memcpy(mh + 32, h_ek.data(), 32);
    auto kr = keccak::sha3_512(mh, 64);
    std::memcpy(out.ss.data(), kr.data(), 32);
    bool ok = detail::kpke_encrypt(ek.data(), m.data(), kr.data() + 32, out.ct.data());
    secure_zero(mh, sizeof(mh));
    secure_zero(kr);
    return ok;
}

inline bool encaps(const std::array<uint8_t, kEKBytes>& ek, EncapsResult& out) {
    auto m = os_random_array<32>();
    bool ok = encaps_from_rand(ek, m, out);
    secure_zero(m);
    return ok;
}

inline std::array<uint8_t, kSSBytes> decaps(const std::array<uint8_t, kDKBytes>& dk,
                                            const std::array<uint8_t, kCTBytes>& ct) noexcept {
    const uint8_t* ek = dk.data() + 1152;
    const uint8_t* h_ek = dk.data() + 2336;
    const uint8_t* z = dk.data() + 2368;

    uint8_t m_prime[32];
    detail::kpke_decrypt(dk.data(), ct.data(), m_prime);

    uint8_t mh[64];
    std::memcpy(mh, m_prime, 32);
    std::memcpy(mh + 32, h_ek, 32);
    auto kr = keccak::sha3_512(mh, 64);

    // Constant-time implicit rejection key K_bar = SHAKE256(z || ct, 32)
    auto xof = keccak::make_shake256();
    xof.absorb(z, 32);
    xof.absorb(ct.data(), kCTBytes);
    std::array<uint8_t, 32> k_bar{};
    xof.squeeze(k_bar.data(), 32);

    uint8_t c_prime[kCTBytes];
    detail::kpke_encrypt(ek, m_prime, kr.data() + 32, c_prime);

    uint8_t eq = ct_equal(ct.data(), c_prime, kCTBytes);
    std::array<uint8_t, kSSBytes> out = k_bar;
    ct_cmov(out.data(), kr.data(), 32, eq);

    secure_zero(m_prime, sizeof(m_prime));
    secure_zero(mh, sizeof(mh));
    secure_zero(kr);
    secure_zero(k_bar);
    secure_zero(c_prime, sizeof(c_prime));
    return out;
}

inline std::vector<uint8_t> encode_spki_der(const std::array<uint8_t, kEKBytes>& ek) {
    std::vector<uint8_t> der;
    der.reserve(kSPKIPrefix.size() + kEKBytes);
    der.insert(der.end(), kSPKIPrefix.begin(), kSPKIPrefix.end());
    der.insert(der.end(), ek.begin(), ek.end());
    return der;
}

inline bool decode_spki_der(const std::vector<uint8_t>& der,
                            std::array<uint8_t, kEKBytes>& ek_out) noexcept {
    if (der.size() != kSPKIPrefix.size() + kEKBytes) return false;
    if (std::memcmp(der.data(), kSPKIPrefix.data(), kSPKIPrefix.size()) != 0) return false;
    std::memcpy(ek_out.data(), der.data() + kSPKIPrefix.size(), kEKBytes);
    return validate_ek(ek_out);
}

inline std::string encode_spki_pem(const std::array<uint8_t, kEKBytes>& ek) {
    return encode_pem("PUBLIC KEY", encode_spki_der(ek));
}

}  // namespace trinity::mlkem768
