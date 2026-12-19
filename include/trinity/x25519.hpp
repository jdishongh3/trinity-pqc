#pragma once

#include <array>
#include <cstdint>
#include <cstring>

#include "trinity/ct_utils.hpp"
#include "trinity/keccak.hpp"
#include "trinity/mlkem768.hpp"

namespace trinity::x25519 {

inline constexpr size_t kKeyBytes = 32;

namespace detail {

// Field element mod p = 2^255 - 19 using 16 signed 64-bit limbs (16 bits per limb, TweetNaCl-style).
using Fe = std::array<int64_t, 16>;

inline void car25519(Fe& o) noexcept {
    for (int i = 0; i < 16; ++i) {
        o[i] += 1LL << 16;
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

inline void sel25519(Fe& p, Fe& q, int64_t b) noexcept {
    int64_t c = ~(b - 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

inline void fe_unpack(Fe& o, const uint8_t n[32]) noexcept {
    for (int i = 0; i < 16; ++i) {
        o[i] = static_cast<int64_t>(n[2 * i]) + (static_cast<int64_t>(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7FFF;
}

inline void fe_pack(uint8_t o[32], const Fe& n) noexcept {
    Fe t = n;
    car25519(t);
    car25519(t);
    car25519(t);
    Fe m{};
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int64_t b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = static_cast<uint8_t>(t[i] & 0xff);
        o[2 * i + 1] = static_cast<uint8_t>((t[i] >> 8) & 0xff);
    }
}

inline Fe fe_add(const Fe& a, const Fe& b) noexcept {
    Fe o{};
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
    return o;
}

inline Fe fe_sub(const Fe& a, const Fe& b) noexcept {
    Fe o{};
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
    return o;
}

inline Fe fe_mul(const Fe& a, const Fe& b) noexcept {
    std::array<int64_t, 31> t{};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
    Fe o{};
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    car25519(o);
    car25519(o);
    return o;
}

inline Fe fe_sq(const Fe& a) noexcept { return fe_mul(a, a); }

inline Fe fe_inv(const Fe& i) noexcept {
    Fe c = i;
    for (int a = 253; a >= 0; --a) {
        c = fe_sq(c);
        if (a != 2 && a != 4) c = fe_mul(c, i);
    }
    return c;
}

}  // namespace detail

inline bool scalarmult(const std::array<uint8_t, 32>& scalar,
                       const std::array<uint8_t, 32>& point,
                       std::array<uint8_t, 32>& out) noexcept {
    std::array<uint8_t, 32> z = scalar;
    z[0] &= 248u;
    z[31] = static_cast<uint8_t>((z[31] & 127u) | 64u);

    detail::Fe x{};
    detail::fe_unpack(x, point.data());

    detail::Fe a{}, b = x, c{}, d{};
    a[0] = 1;
    d[0] = 1;
    detail::Fe k121665{};
    k121665[0] = 0xdb41;
    k121665[1] = 1;

    for (int i = 254; i >= 0; --i) {
        int64_t r = (z[static_cast<size_t>(i >> 3)] >> (i & 7)) & 1;
        detail::sel25519(a, b, r);
        detail::sel25519(c, d, r);
        auto e = detail::fe_add(a, c);
        a = detail::fe_sub(a, c);
        c = detail::fe_add(b, d);
        b = detail::fe_sub(b, d);
        d = detail::fe_sq(e);
        auto f = detail::fe_sq(a);
        a = detail::fe_mul(c, a);
        c = detail::fe_mul(b, e);
        e = detail::fe_add(a, c);
        a = detail::fe_sub(a, c);
        b = detail::fe_sq(a);
        c = detail::fe_sub(d, f);
        a = detail::fe_mul(c, k121665);
        a = detail::fe_add(a, d);
        c = detail::fe_mul(c, a);
        a = detail::fe_mul(d, f);
        d = detail::fe_mul(b, x);
        b = detail::fe_sq(e);
        detail::sel25519(a, b, r);
        detail::sel25519(c, d, r);
    }

    auto res = detail::fe_mul(a, detail::fe_inv(c));
    detail::fe_pack(out.data(), res);
    secure_zero(z);

    // Reject all-zero low-order shared secret per RFC 7748 §6.1.
    std::array<uint8_t, 32> zeros{};
    return ct_equal(out.data(), zeros.data(), 32) == 0u;
}

inline std::array<uint8_t, 32> basepoint_mult(const std::array<uint8_t, 32>& scalar) noexcept {
    std::array<uint8_t, 32> base{};
    base[0] = 9;
    std::array<uint8_t, 32> pub{};
    (void)scalarmult(scalar, base, pub);
    return pub;
}

struct KeyPair {
    std::array<uint8_t, 32> sk{};
    std::array<uint8_t, 32> pk{};
    ~KeyPair() { secure_zero(sk); }
};

inline KeyPair keygen() {
    KeyPair kp;
    kp.sk = os_random_array<32>();
    kp.pk = basepoint_mult(kp.sk);
    return kp;
}

}  // namespace trinity::x25519

// IETF X25519MLKEM768 Hybrid Post-Quantum Key Exchange (TLS 1.3 draft-ietf-tls-ecdhe-mlkem).
namespace trinity::hybrid_kem {

inline constexpr size_t kClientShareBytes = mlkem768::kEKBytes + x25519::kKeyBytes;  // 1216
inline constexpr size_t kServerShareBytes = mlkem768::kCTBytes + x25519::kKeyBytes;  // 1120

struct ClientKeyPair {
    mlkem768::KeyPair mlkem{};
    x25519::KeyPair x25519_kp{};

    std::array<uint8_t, kClientShareBytes> public_share() const noexcept {
        std::array<uint8_t, kClientShareBytes> s{};
        std::memcpy(s.data(), mlkem.ek.data(), mlkem768::kEKBytes);
        std::memcpy(s.data() + mlkem768::kEKBytes, x25519_kp.pk.data(), 32);
        return s;
    }
};

inline ClientKeyPair client_keygen() {
    ClientKeyPair c;
    c.mlkem = mlkem768::keygen();
    c.x25519_kp = x25519::keygen();
    return c;
}

inline std::array<uint8_t, 32> combine_secrets(
    const std::array<uint8_t, 32>& ss_mlkem,
    const std::array<uint8_t, 32>& ss_x25519,
    const std::array<uint8_t, 32>& client_xpk,
    const std::array<uint8_t, 32>& server_xpk) noexcept {
    static constexpr char kLabel[] = "X25519MLKEM768-TRINITY-V1";
    auto sp = keccak::make_sha3_256();
    sp.absorb(reinterpret_cast<const uint8_t*>(kLabel), sizeof(kLabel) - 1);
    sp.absorb(ss_mlkem.data(), 32);
    sp.absorb(ss_x25519.data(), 32);
    sp.absorb(client_xpk.data(), 32);
    sp.absorb(server_xpk.data(), 32);
    std::array<uint8_t, 32> out{};
    sp.squeeze(out.data(), 32);
    return out;
}

inline bool server_encaps(const std::array<uint8_t, kClientShareBytes>& client_share,
                          std::array<uint8_t, kServerShareBytes>& server_share_out,
                          std::array<uint8_t, 32>& shared_secret_out) {
    std::array<uint8_t, mlkem768::kEKBytes> ek{};
    std::array<uint8_t, 32> c_xpk{};
    std::memcpy(ek.data(), client_share.data(), mlkem768::kEKBytes);
    std::memcpy(c_xpk.data(), client_share.data() + mlkem768::kEKBytes, 32);

    mlkem768::EncapsResult mres{};
    if (!mlkem768::encaps(ek, mres)) return false;

    auto s_xkp = x25519::keygen();
    std::array<uint8_t, 32> ss_x{};
    if (!x25519::scalarmult(s_xkp.sk, c_xpk, ss_x)) return false;

    std::memcpy(server_share_out.data(), mres.ct.data(), mlkem768::kCTBytes);
    std::memcpy(server_share_out.data() + mlkem768::kCTBytes, s_xkp.pk.data(), 32);
    shared_secret_out = combine_secrets(mres.ss, ss_x, c_xpk, s_xkp.pk);
    secure_zero(mres.ss);
    secure_zero(ss_x);
    return true;
}

inline bool client_decaps(const ClientKeyPair& client_kp,
                          const std::array<uint8_t, kServerShareBytes>& server_share,
                          std::array<uint8_t, 32>& shared_secret_out) noexcept {
    std::array<uint8_t, mlkem768::kCTBytes> ct{};
    std::array<uint8_t, 32> s_xpk{};
    std::memcpy(ct.data(), server_share.data(), mlkem768::kCTBytes);
    std::memcpy(s_xpk.data(), server_share.data() + mlkem768::kCTBytes, 32);

    auto ss_m = mlkem768::decaps(client_kp.mlkem.dk, ct);
    std::array<uint8_t, 32> ss_x{};
    if (!x25519::scalarmult(client_kp.x25519_kp.sk, s_xpk, ss_x)) {
        secure_zero(ss_m);
        return false;
    }
    shared_secret_out = combine_secrets(ss_m, ss_x, client_kp.x25519_kp.pk, s_xpk);
    secure_zero(ss_m);
    secure_zero(ss_x);
    return true;
}

}  // namespace trinity::hybrid_kem
