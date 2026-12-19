#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "trinity/ct_utils.hpp"
#include "trinity/keccak.hpp"

namespace trinity::slhdsa128f {

// NIST FIPS 205 SLH-DSA-SHAKE-128f exact parameter set (Table 2).
inline constexpr size_t kN = 16;
inline constexpr size_t kH = 66;
inline constexpr size_t kD = 22;
inline constexpr size_t kHPrime = 3;      // h / d
inline constexpr size_t kA = 6;           // FORS tree height (2^6 = 64 leaves)
inline constexpr size_t kK = 33;          // FORS trees
inline constexpr size_t kW = 16;          // Winternitz parameter
inline constexpr size_t kWotsLen1 = 32;   // 2 * n
inline constexpr size_t kWotsLen2 = 3;
inline constexpr size_t kWotsLen = 35;
inline constexpr size_t kDigestBytes = 34;  // 25 (FORS) + 8 (idx_tree) + 1 (idx_leaf)

inline constexpr size_t kPKBytes = 2 * kN;       // 32
inline constexpr size_t kSKBytes = 4 * kN;       // 64 (SK.seed || SK.prf || PK.seed || PK.root)
inline constexpr size_t kSigBytes = kN + kK * (1 + kA) * kN + (kH + kD * kWotsLen) * kN;  // 17088

// OpenSSL 3.5+/3.6+ SPKI DER prefix for SLH-DSA-SHAKE-128f (OID 2.16.840.1.101.3.4.3.27).
inline constexpr std::array<uint8_t, 18> kSPKIPrefix = {
    0x30, 0x30, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
    0x01, 0x65, 0x03, 0x04, 0x03, 0x1b, 0x03, 0x21, 0x00
};

using Node = std::array<uint8_t, kN>;

namespace detail {

enum AdrsType : uint32_t {
    kWotsHash = 0,
    kWotsPK = 1,
    kTree = 2,
    kForsTree = 3,
    kForsRoots = 4,
    kWotsPRF = 5,
    kForsPRF = 6
};

struct ADRS {
    std::array<uint8_t, 32> b{};

    void set_layer(uint32_t l) noexcept { store_be32(b.data(), l); }
    void set_tree(uint64_t t) noexcept {
        b[4] = b[5] = b[6] = b[7] = 0;
        store_be32(b.data() + 8, static_cast<uint32_t>(t >> 32));
        store_be32(b.data() + 12, static_cast<uint32_t>(t & 0xFFFFFFFFu));
    }
    void set_type_and_clear(AdrsType t) noexcept {
        store_be32(b.data() + 16, static_cast<uint32_t>(t));
        std::memset(b.data() + 20, 0, 12);
    }
    void set_keypair(uint32_t kp) noexcept { store_be32(b.data() + 20, kp); }
    uint32_t get_keypair() const noexcept { return load_be32(b.data() + 20); }
    void set_chain(uint32_t c) noexcept { store_be32(b.data() + 24, c); }
    void set_tree_height(uint32_t h) noexcept { store_be32(b.data() + 24, h); }
    void set_hash(uint32_t h) noexcept { store_be32(b.data() + 28, h); }
    void set_tree_index(uint32_t idx) noexcept { store_be32(b.data() + 28, idx); }
};

inline Node shake_t(const uint8_t* pk_seed, const ADRS& adrs, const uint8_t* in, size_t in_len) noexcept {
    auto xof = keccak::make_shake256();
    xof.absorb(pk_seed, kN);
    xof.absorb(adrs.b.data(), 32);
    xof.absorb(in, in_len);
    Node out{};
    xof.squeeze(out.data(), kN);
    return out;
}

inline Node prf(const uint8_t* pk_seed, const uint8_t* sk_seed, const ADRS& adrs) noexcept {
    return shake_t(pk_seed, adrs, sk_seed, kN);
}

inline Node hash_f(const uint8_t* pk_seed, const ADRS& adrs, const Node& m1) noexcept {
    return shake_t(pk_seed, adrs, m1.data(), kN);
}

inline Node hash_h(const uint8_t* pk_seed, const ADRS& adrs, const Node& left, const Node& right) noexcept {
    uint8_t buf[2 * kN];
    std::memcpy(buf, left.data(), kN);
    std::memcpy(buf + kN, right.data(), kN);
    return shake_t(pk_seed, adrs, buf, sizeof(buf));
}

inline Node chain(Node x, uint32_t start, uint32_t steps, const uint8_t* pk_seed, ADRS adrs) noexcept {
    for (uint32_t j = start; j < start + steps; ++j) {
        adrs.set_hash(j);
        x = hash_f(pk_seed, adrs, x);
    }
    return x;
}

inline void wots_msg_base16(const uint8_t msg[kN], uint8_t out[kWotsLen]) noexcept {
    uint32_t csum = 0;
    for (size_t i = 0; i < kN; ++i) {
        uint8_t hi = msg[i] >> 4;
        uint8_t lo = msg[i] & 0x0Fu;
        out[2 * i] = hi;
        out[2 * i + 1] = lo;
        csum += (15u - hi) + (15u - lo);
    }
    out[32] = static_cast<uint8_t>((csum >> 8) & 0x0Fu);
    out[33] = static_cast<uint8_t>((csum >> 4) & 0x0Fu);
    out[34] = static_cast<uint8_t>(csum & 0x0Fu);
}

inline Node wots_pk_gen(const uint8_t* sk_seed, const uint8_t* pk_seed, ADRS adrs) noexcept {
    ADRS sk_adrs = adrs;
    sk_adrs.set_type_and_clear(kWotsPRF);
    sk_adrs.set_keypair(adrs.get_keypair());

    uint8_t tmp[kWotsLen * kN];
    for (uint32_t i = 0; i < kWotsLen; ++i) {
        sk_adrs.set_chain(i);
        Node sk = prf(pk_seed, sk_seed, sk_adrs);
        adrs.set_chain(i);
        Node pk_i = chain(sk, 0, kW - 1, pk_seed, adrs);
        std::memcpy(tmp + i * kN, pk_i.data(), kN);
    }
    ADRS pk_adrs = adrs;
    pk_adrs.set_type_and_clear(kWotsPK);
    pk_adrs.set_keypair(adrs.get_keypair());
    return shake_t(pk_seed, pk_adrs, tmp, sizeof(tmp));
}

inline void wots_sign(const uint8_t msg[kN], const uint8_t* sk_seed,
                      const uint8_t* pk_seed, ADRS adrs, uint8_t* sig_out) noexcept {
    uint8_t base[kWotsLen];
    wots_msg_base16(msg, base);

    ADRS sk_adrs = adrs;
    sk_adrs.set_type_and_clear(kWotsPRF);
    sk_adrs.set_keypair(adrs.get_keypair());

    for (uint32_t i = 0; i < kWotsLen; ++i) {
        sk_adrs.set_chain(i);
        Node sk = prf(pk_seed, sk_seed, sk_adrs);
        adrs.set_chain(i);
        Node s = chain(sk, 0, base[i], pk_seed, adrs);
        std::memcpy(sig_out + i * kN, s.data(), kN);
    }
}

inline Node wots_pk_from_sig(const uint8_t* sig, const uint8_t msg[kN],
                             const uint8_t* pk_seed, ADRS adrs) noexcept {
    uint8_t base[kWotsLen];
    wots_msg_base16(msg, base);

    uint8_t tmp[kWotsLen * kN];
    for (uint32_t i = 0; i < kWotsLen; ++i) {
        Node s{};
        std::memcpy(s.data(), sig + i * kN, kN);
        adrs.set_chain(i);
        Node pk_i = chain(s, base[i], (kW - 1) - base[i], pk_seed, adrs);
        std::memcpy(tmp + i * kN, pk_i.data(), kN);
    }
    ADRS pk_adrs = adrs;
    pk_adrs.set_type_and_clear(kWotsPK);
    pk_adrs.set_keypair(adrs.get_keypair());
    return shake_t(pk_seed, pk_adrs, tmp, sizeof(tmp));
}

inline Node xmss_node(const uint8_t* sk_seed, uint32_t i, uint32_t z,
                      const uint8_t* pk_seed, ADRS adrs) noexcept {
    if (z == 0) {
        adrs.set_type_and_clear(kWotsHash);
        adrs.set_keypair(i);
        return wots_pk_gen(sk_seed, pk_seed, adrs);
    }
    Node lnode = xmss_node(sk_seed, 2u * i, z - 1u, pk_seed, adrs);
    Node rnode = xmss_node(sk_seed, 2u * i + 1u, z - 1u, pk_seed, adrs);
    adrs.set_type_and_clear(kTree);
    adrs.set_tree_height(z);
    adrs.set_tree_index(i);
    return hash_h(pk_seed, adrs, lnode, rnode);
}

inline Node xmss_sign(const uint8_t msg[kN], const uint8_t* sk_seed, uint32_t idx,
                      const uint8_t* pk_seed, ADRS adrs, uint8_t* sig_out) noexcept {
    // Compute all 2^h' = 8 leaves once (fast & clean for h'=3!)
    std::array<Node, 1u << kHPrime> leaves{};
    for (uint32_t leaf = 0; leaf < (1u << kHPrime); ++leaf) {
        ADRS la = adrs;
        la.set_type_and_clear(kWotsHash);
        la.set_keypair(leaf);
        leaves[leaf] = wots_pk_gen(sk_seed, pk_seed, la);
    }

    // WOTS+ signature at leaf idx
    ADRS wa = adrs;
    wa.set_type_and_clear(kWotsHash);
    wa.set_keypair(idx);
    wots_sign(msg, sk_seed, pk_seed, wa, sig_out);

    // Build authentication path & root bottom-up
    uint8_t* auth_out = sig_out + kWotsLen * kN;
    std::array<Node, 1u << kHPrime> level = leaves;
    uint32_t cur = idx;
    size_t count = 1u << kHPrime;
    for (uint32_t h = 0; h < kHPrime; ++h) {
        uint32_t sib = cur ^ 1u;
        std::memcpy(auth_out + h * kN, level[sib].data(), kN);
        std::array<Node, 1u << kHPrime> next{};
        ADRS ta = adrs;
        ta.set_type_and_clear(kTree);
        ta.set_tree_height(h + 1u);
        for (uint32_t j = 0; j < count / 2; ++j) {
            ta.set_tree_index(j);
            next[j] = hash_h(pk_seed, ta, level[2 * j], level[2 * j + 1]);
        }
        level = next;
        count /= 2;
        cur >>= 1;
    }
    return level[0];
}

inline Node xmss_pk_from_sig(uint32_t idx, const uint8_t* sig, const uint8_t msg[kN],
                             const uint8_t* pk_seed, ADRS adrs) noexcept {
    ADRS wa = adrs;
    wa.set_type_and_clear(kWotsHash);
    wa.set_keypair(idx);
    Node node = wots_pk_from_sig(sig, msg, pk_seed, wa);

    ADRS ta = adrs;
    ta.set_type_and_clear(kTree);
    const uint8_t* auth = sig + kWotsLen * kN;
    uint32_t cur = idx;
    for (uint32_t k = 0; k < kHPrime; ++k) {
        Node sib{};
        std::memcpy(sib.data(), auth + k * kN, kN);
        ta.set_tree_height(k + 1u);
        if ((cur & 1u) == 0u) {
            cur >>= 1;
            ta.set_tree_index(cur);
            node = hash_h(pk_seed, ta, node, sib);
        } else {
            cur >>= 1;
            ta.set_tree_index(cur);
            node = hash_h(pk_seed, ta, sib, node);
        }
    }
    return node;
}

inline void fors_extract_indices(const uint8_t md[25], uint32_t indices[kK]) noexcept {
    // base_2^b(md, b=6, out_len=33): MSB-first 6-bit integers.
    uint32_t bits = 0;
    uint32_t acc = 0;
    size_t in_idx = 0;
    for (size_t i = 0; i < kK; ++i) {
        while (bits < kA) {
            acc = (acc << 8) | md[in_idx++];
            bits += 8;
        }
        bits -= kA;
        indices[i] = (acc >> bits) & ((1u << kA) - 1u);
    }
}

inline Node fors_sk_gen(const uint8_t* sk_seed, const uint8_t* pk_seed,
                        const ADRS& adrs, uint32_t idx) noexcept {
    ADRS sk_adrs = adrs;
    sk_adrs.set_type_and_clear(kForsPRF);
    sk_adrs.set_keypair(adrs.get_keypair());
    sk_adrs.set_tree_height(0);
    sk_adrs.set_tree_index(idx);
    return prf(pk_seed, sk_seed, sk_adrs);
}

inline Node fors_sign(const uint8_t md[25], const uint8_t* sk_seed,
                      const uint8_t* pk_seed, ADRS adrs, uint8_t* sig_out) noexcept {
    uint32_t indices[kK];
    fors_extract_indices(md, indices);
    uint8_t roots[kK * kN];

    for (uint32_t i = 0; i < kK; ++i) {
        uint32_t base_idx = i * (1u << kA);
        uint32_t target = indices[i];

        // Emit FORS secret leaf
        Node sk = fors_sk_gen(sk_seed, pk_seed, adrs, base_idx + target);
        std::memcpy(sig_out, sk.data(), kN);
        sig_out += kN;

        // Compute all 64 leaves of FORS tree i and build auth path + root bottom-up
        std::array<Node, 1u << kA> level{};
        for (uint32_t j = 0; j < (1u << kA); ++j) {
            Node leaf_sk = (j == target) ? sk : fors_sk_gen(sk_seed, pk_seed, adrs, base_idx + j);
            ADRS la = adrs;
            la.set_tree_height(0);
            la.set_tree_index(base_idx + j);
            level[j] = hash_f(pk_seed, la, leaf_sk);
        }
        uint32_t cur = target;
        uint32_t offset = base_idx;
        size_t count = 1u << kA;
        for (uint32_t h = 0; h < kA; ++h) {
            std::memcpy(sig_out + h * kN, level[cur ^ 1u].data(), kN);
            offset >>= 1;
            std::array<Node, 1u << kA> next{};
            ADRS ha = adrs;
            ha.set_tree_height(h + 1u);
            for (uint32_t j = 0; j < count / 2; ++j) {
                ha.set_tree_index(offset + j);
                next[j] = hash_h(pk_seed, ha, level[2 * j], level[2 * j + 1]);
            }
            level = next;
            count /= 2;
            cur >>= 1;
        }
        sig_out += kA * kN;
        std::memcpy(roots + i * kN, level[0].data(), kN);
    }

    ADRS pk_adrs = adrs;
    pk_adrs.set_type_and_clear(kForsRoots);
    pk_adrs.set_keypair(adrs.get_keypair());
    return shake_t(pk_seed, pk_adrs, roots, sizeof(roots));
}

inline Node fors_pk_from_sig(const uint8_t* sig, const uint8_t md[25],
                             const uint8_t* pk_seed, ADRS adrs) noexcept {
    uint32_t indices[kK];
    fors_extract_indices(md, indices);
    uint8_t roots[kK * kN];

    for (uint32_t i = 0; i < kK; ++i) {
        Node sk{};
        std::memcpy(sk.data(), sig, kN);
        sig += kN;
        uint32_t idx = i * (1u << kA) + indices[i];
        adrs.set_tree_height(0);
        adrs.set_tree_index(idx);
        Node node = hash_f(pk_seed, adrs, sk);

        for (uint32_t j = 0; j < kA; ++j) {
            Node sib{};
            std::memcpy(sib.data(), sig + j * kN, kN);
            adrs.set_tree_height(j + 1u);
            if (((indices[i] >> j) & 1u) == 0u) {
                idx >>= 1;
                adrs.set_tree_index(idx);
                node = hash_h(pk_seed, adrs, node, sib);
            } else {
                idx >>= 1;
                adrs.set_tree_index(idx);
                node = hash_h(pk_seed, adrs, sib, node);
            }
        }
        sig += kA * kN;
        std::memcpy(roots + i * kN, node.data(), kN);
    }

    ADRS pk_adrs = adrs;
    pk_adrs.set_type_and_clear(kForsRoots);
    pk_adrs.set_keypair(adrs.get_keypair());
    return shake_t(pk_seed, pk_adrs, roots, sizeof(roots));
}

inline void parse_digest(const uint8_t digest[kDigestBytes],
                         uint64_t& idx_tree, uint32_t& idx_leaf) noexcept {
    // digest[0..24] = md (25B), digest[25..32] = idx_tree (8B BE mod 2^63), digest[33] = idx_leaf (mod 8)
    uint64_t t = 0;
    for (size_t i = 0; i < 8; ++i) {
        t = (t << 8) | digest[25 + i];
    }
    idx_tree = t & ((1ULL << 63) - 1ULL);
    idx_leaf = digest[33] & ((1u << kHPrime) - 1u);
}

}  // namespace detail

struct KeyPair {
    std::array<uint8_t, kPKBytes> pk{};
    std::array<uint8_t, kSKBytes> sk{};

    ~KeyPair() { secure_zero(sk); }
};

inline KeyPair keygen_from_seed(const std::array<uint8_t, 3 * kN>& seed) noexcept {
    KeyPair kp;
    const uint8_t* sk_seed = seed.data();
    const uint8_t* sk_prf = seed.data() + kN;
    const uint8_t* pk_seed = seed.data() + 2 * kN;

    detail::ADRS adrs{};
    adrs.set_layer(static_cast<uint32_t>(kD - 1));
    Node root = detail::xmss_node(sk_seed, 0, static_cast<uint32_t>(kHPrime), pk_seed, adrs);

    std::memcpy(kp.pk.data(), pk_seed, kN);
    std::memcpy(kp.pk.data() + kN, root.data(), kN);
    std::memcpy(kp.sk.data(), sk_seed, kN);
    std::memcpy(kp.sk.data() + kN, sk_prf, kN);
    std::memcpy(kp.sk.data() + 2 * kN, pk_seed, kN);
    std::memcpy(kp.sk.data() + 3 * kN, root.data(), kN);
    return kp;
}

inline KeyPair keygen() {
    return keygen_from_seed(os_random_array<3 * kN>());
}

inline bool sign_internal(const std::array<uint8_t, kSKBytes>& sk,
                          const uint8_t* msg, size_t msg_len,
                          const uint8_t* ctx, size_t ctx_len,
                          const uint8_t opt_rand[kN],
                          std::vector<uint8_t>& sig_out) {
    if (ctx_len > 255) return false;
    sig_out.assign(kSigBytes, 0);
    const uint8_t* sk_seed = sk.data();
    const uint8_t* sk_prf = sk.data() + kN;
    const uint8_t* pk_seed = sk.data() + 2 * kN;
    const uint8_t* pk_root = sk.data() + 3 * kN;

    uint8_t prefix[2] = {0x00u, static_cast<uint8_t>(ctx_len)};

    // R = PRF_msg(SK.prf, opt_rand, M') = SHAKE256(SK.prf || opt_rand || 0x00 || len(ctx) || ctx || msg, n)
    auto r_xof = keccak::make_shake256();
    r_xof.absorb(sk_prf, kN);
    r_xof.absorb(opt_rand, kN);
    r_xof.absorb(prefix, 2);
    if (ctx_len > 0) r_xof.absorb(ctx, ctx_len);
    if (msg_len > 0) r_xof.absorb(msg, msg_len);
    uint8_t r_val[kN];
    r_xof.squeeze(r_val, kN);
    std::memcpy(sig_out.data(), r_val, kN);

    // digest = H_msg(R, PK.seed, PK.root, M')
    auto h_xof = keccak::make_shake256();
    h_xof.absorb(r_val, kN);
    h_xof.absorb(pk_seed, kN);
    h_xof.absorb(pk_root, kN);
    h_xof.absorb(prefix, 2);
    if (ctx_len > 0) h_xof.absorb(ctx, ctx_len);
    if (msg_len > 0) h_xof.absorb(msg, msg_len);
    uint8_t digest[kDigestBytes];
    h_xof.squeeze(digest, kDigestBytes);

    uint64_t idx_tree = 0;
    uint32_t idx_leaf = 0;
    detail::parse_digest(digest, idx_tree, idx_leaf);

    // FORS signature
    detail::ADRS adrs{};
    adrs.set_tree(idx_tree);
    adrs.set_type_and_clear(detail::kForsTree);
    adrs.set_keypair(idx_leaf);
    Node cur_root = detail::fors_sign(digest, sk_seed, pk_seed, adrs, sig_out.data() + kN);

    // Hypertree signatures (d = 22 layers)
    uint8_t* ht_out = sig_out.data() + kN + kK * (1 + kA) * kN;
    constexpr size_t kXmssSigBytes = (kWotsLen + kHPrime) * kN;
    for (uint32_t layer = 0; layer < kD; ++layer) {
        detail::ADRS la{};
        la.set_layer(layer);
        la.set_tree(idx_tree);
        cur_root = detail::xmss_sign(cur_root.data(), sk_seed, idx_leaf, pk_seed,
                                     la, ht_out + layer * kXmssSigBytes);
        idx_leaf = static_cast<uint32_t>(idx_tree & ((1ULL << kHPrime) - 1ULL));
        idx_tree >>= kHPrime;
    }
    return true;
}

inline bool sign_deterministic(const std::array<uint8_t, kSKBytes>& sk,
                               const uint8_t* msg, size_t msg_len,
                               std::vector<uint8_t>& sig_out,
                               const uint8_t* ctx = nullptr, size_t ctx_len = 0) {
    // FIPS 205 deterministic mode: opt_rand = PK.seed
    return sign_internal(sk, msg, msg_len, ctx, ctx_len, sk.data() + 2 * kN, sig_out);
}

inline bool sign(const std::array<uint8_t, kSKBytes>& sk,
                 const uint8_t* msg, size_t msg_len,
                 std::vector<uint8_t>& sig_out,
                 const uint8_t* ctx = nullptr, size_t ctx_len = 0) {
    auto opt_rand = os_random_array<kN>();
    bool ok = sign_internal(sk, msg, msg_len, ctx, ctx_len, opt_rand.data(), sig_out);
    secure_zero(opt_rand);
    return ok;
}

inline bool verify(const std::array<uint8_t, kPKBytes>& pk,
                   const uint8_t* msg, size_t msg_len,
                   const std::vector<uint8_t>& sig,
                   const uint8_t* ctx = nullptr, size_t ctx_len = 0) noexcept {
    if (ctx_len > 255 || sig.size() != kSigBytes) return false;
    const uint8_t* pk_seed = pk.data();
    const uint8_t* pk_root = pk.data() + kN;
    const uint8_t* r_val = sig.data();

    uint8_t prefix[2] = {0x00u, static_cast<uint8_t>(ctx_len)};
    auto h_xof = keccak::make_shake256();
    h_xof.absorb(r_val, kN);
    h_xof.absorb(pk_seed, kN);
    h_xof.absorb(pk_root, kN);
    h_xof.absorb(prefix, 2);
    if (ctx_len > 0) h_xof.absorb(ctx, ctx_len);
    if (msg_len > 0) h_xof.absorb(msg, msg_len);
    uint8_t digest[kDigestBytes];
    h_xof.squeeze(digest, kDigestBytes);

    uint64_t idx_tree = 0;
    uint32_t idx_leaf = 0;
    detail::parse_digest(digest, idx_tree, idx_leaf);

    detail::ADRS adrs{};
    adrs.set_tree(idx_tree);
    adrs.set_type_and_clear(detail::kForsTree);
    adrs.set_keypair(idx_leaf);
    Node cur_root = detail::fors_pk_from_sig(sig.data() + kN, digest, pk_seed, adrs);

    const uint8_t* ht_sig = sig.data() + kN + kK * (1 + kA) * kN;
    constexpr size_t kXmssSigBytes = (kWotsLen + kHPrime) * kN;
    for (uint32_t layer = 0; layer < kD; ++layer) {
        detail::ADRS la{};
        la.set_layer(layer);
        la.set_tree(idx_tree);
        cur_root = detail::xmss_pk_from_sig(idx_leaf, ht_sig + layer * kXmssSigBytes,
                                            cur_root.data(), pk_seed, la);
        idx_leaf = static_cast<uint32_t>(idx_tree & ((1ULL << kHPrime) - 1ULL));
        idx_tree >>= kHPrime;
    }

    return ct_equal(cur_root.data(), pk_root, kN) == 1u;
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

}  // namespace trinity::slhdsa128f
