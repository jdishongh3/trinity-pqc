#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "trinity/ct_utils.hpp"
#include "trinity/keccak.hpp"
#include "trinity/mldsa65.hpp"
#include "trinity/slhdsa128f.hpp"

namespace trinity::x509pq {

// Official NIST / IETF LAMPS Post-Quantum OIDs (DER value bytes only):
// ML-DSA-65:         2.16.840.1.101.3.4.3.18 -> 60 86 48 01 65 03 04 03 12
// SLH-DSA-SHAKE-128f: 2.16.840.1.101.3.4.3.27 -> 60 86 48 01 65 03 04 03 1b
inline constexpr std::array<uint8_t, 9> kOidMLDSA65 = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12
};
inline constexpr std::array<uint8_t, 9> kOidSLHDSA128f = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1b
};

enum class PQAlg {
    Unknown,
    ML_DSA_65,
    SLH_DSA_SHAKE_128f
};

namespace der {

inline std::vector<uint8_t> tlv(uint8_t tag, const std::vector<uint8_t>& content) {
    std::vector<uint8_t> out;
    out.push_back(tag);
    size_t n = content.size();
    if (n < 128) {
        out.push_back(static_cast<uint8_t>(n));
    } else if (n < 256) {
        out.push_back(0x81u);
        out.push_back(static_cast<uint8_t>(n));
    } else if (n < 65536) {
        out.push_back(0x82u);
        out.push_back(static_cast<uint8_t>(n >> 8));
        out.push_back(static_cast<uint8_t>(n & 0xFFu));
    } else {
        out.push_back(0x83u);
        out.push_back(static_cast<uint8_t>((n >> 16) & 0xFFu));
        out.push_back(static_cast<uint8_t>((n >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>(n & 0xFFu));
    }
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

inline std::vector<uint8_t> concat(const std::vector<std::vector<uint8_t>>& parts) {
    size_t total = 0;
    for (const auto& p : parts) total += p.size();
    std::vector<uint8_t> out;
    out.reserve(total);
    for (const auto& p : parts) out.insert(out.end(), p.begin(), p.end());
    return out;
}

inline std::vector<uint8_t> seq(const std::vector<std::vector<uint8_t>>& parts) {
    return tlv(0x30u, concat(parts));
}

inline std::vector<uint8_t> set_of(const std::vector<uint8_t>& inner) {
    return tlv(0x31u, inner);
}

inline std::vector<uint8_t> oid(const std::vector<uint8_t>& bytes) {
    return tlv(0x06u, bytes);
}

inline std::vector<uint8_t> integer_u64(uint64_t v) {
    std::vector<uint8_t> b;
    if (v == 0) {
        b.push_back(0);
    } else {
        while (v > 0) {
            b.insert(b.begin(), static_cast<uint8_t>(v & 0xFFu));
            v >>= 8;
        }
        if (b[0] & 0x80u) b.insert(b.begin(), 0x00u);
    }
    return tlv(0x02u, b);
}

inline std::vector<uint8_t> bit_string(const uint8_t* data, size_t len) {
    std::vector<uint8_t> b;
    b.reserve(len + 1);
    b.push_back(0x00u);  // 0 unused bits
    b.insert(b.end(), data, data + len);
    return tlv(0x03u, b);
}

inline std::vector<uint8_t> octet_string(const std::vector<uint8_t>& data) {
    return tlv(0x04u, data);
}

inline std::vector<uint8_t> utf8_string(std::string_view s) {
    return tlv(0x0Cu, std::vector<uint8_t>(s.begin(), s.end()));
}

inline std::vector<uint8_t> utc_time(std::string_view yymmddhhmmssz) {
    return tlv(0x17u, std::vector<uint8_t>(yymmddhhmmssz.begin(), yymmddhhmmssz.end()));
}

inline std::vector<uint8_t> alg_id(PQAlg alg) {
    if (alg == PQAlg::ML_DSA_65) {
        return seq({oid(std::vector<uint8_t>(kOidMLDSA65.begin(), kOidMLDSA65.end()))});
    }
    return seq({oid(std::vector<uint8_t>(kOidSLHDSA128f.begin(), kOidSLHDSA128f.end()))});
}

inline std::vector<uint8_t> dn_cn_org(std::string_view cn, std::string_view org) {
    // OID 2.5.4.3 (CN) = 55 04 03; OID 2.5.4.10 (O) = 55 04 0a
    auto atv_o = set_of(seq({oid({0x55, 0x04, 0x0a}), utf8_string(org)}));
    auto atv_cn = set_of(seq({oid({0x55, 0x04, 0x03}), utf8_string(cn)}));
    return seq({atv_o, atv_cn});
}

inline std::vector<uint8_t> ext_basic_constraints(bool is_ca) {
    // OID 2.5.29.19 = 55 1d 13
    std::vector<uint8_t> val = is_ca ? seq({tlv(0x01u, {0xFFu})}) : seq({});
    return seq({oid({0x55, 0x1d, 0x13}), tlv(0x01u, {0xFFu}), octet_string(val)});
}

inline std::vector<uint8_t> ext_key_usage(bool is_ca) {
    // OID 2.5.29.15 = 55 1d 0f
    // KeyUsage BIT STRING: digitalSignature=bit 0 (0x80), keyCertSign=bit 5 (0x04), cRLSign=bit 6 (0x02)
    std::vector<uint8_t> ku_bits = is_ca
        ? tlv(0x03u, {0x01u, 0x06u})  // 1 unused bit, bits 5 & 6 set
        : tlv(0x03u, {0x07u, 0x80u}); // 7 unused bits, bit 0 set
    return seq({oid({0x55, 0x1d, 0x0f}), tlv(0x01u, {0xFFu}), octet_string(ku_bits)});
}

inline std::vector<uint8_t> ext_san_dns(std::string_view dns) {
    // OID 2.5.29.17 = 55 1d 11; GeneralName dNSName [2] IMPLICIT IA5String (tag 0x82)
    auto gn = tlv(0x82u, std::vector<uint8_t>(dns.begin(), dns.end()));
    return seq({oid({0x55, 0x1d, 0x11}), octet_string(seq({gn}))});
}

// Strict DER TLV reader
struct TLVView {
    uint8_t tag = 0;
    size_t header_len = 0;
    size_t content_off = 0;
    size_t content_len = 0;
    size_t total_len = 0;
};

inline bool read_tlv(const uint8_t* buf, size_t len, size_t off, TLVView& out) noexcept {
    if (off + 2 > len) return false;
    out.tag = buf[off];
    uint8_t l0 = buf[off + 1];
    size_t hdr = 2;
    size_t clen = 0;
    if ((l0 & 0x80u) == 0u) {
        clen = l0;
    } else {
        size_t nbytes = l0 & 0x7Fu;
        if (nbytes == 0 || nbytes > 3 || off + 2 + nbytes > len) return false;
        for (size_t i = 0; i < nbytes; ++i) {
            clen = (clen << 8) | buf[off + 2 + i];
        }
        hdr = 2 + nbytes;
    }
    if (off + hdr + clen > len) return false;
    out.header_len = hdr;
    out.content_off = off + hdr;
    out.content_len = clen;
    out.total_len = hdr + clen;
    return true;
}

inline PQAlg identify_alg_id(const uint8_t* buf, size_t len, const TLVView& seq_v) noexcept {
    if (seq_v.tag != 0x30u) return PQAlg::Unknown;
    TLVView oid_v{};
    if (!read_tlv(buf, len, seq_v.content_off, oid_v) || oid_v.tag != 0x06u) return PQAlg::Unknown;
    if (oid_v.content_len == 9) {
        if (std::memcmp(buf + oid_v.content_off, kOidMLDSA65.data(), 9) == 0) return PQAlg::ML_DSA_65;
        if (std::memcmp(buf + oid_v.content_off, kOidSLHDSA128f.data(), 9) == 0) return PQAlg::SLH_DSA_SHAKE_128f;
    }
    return PQAlg::Unknown;
}

}  // namespace der

struct ParsedCert {
    std::vector<uint8_t> tbs_der;
    PQAlg sig_alg = PQAlg::Unknown;
    PQAlg spki_alg = PQAlg::Unknown;
    std::vector<uint8_t> spki_raw_key;
    std::vector<uint8_t> signature;
    std::vector<uint8_t> issuer_der;
    std::vector<uint8_t> subject_der;
    std::string not_before;
    std::string not_after;
    bool is_ca = false;
    bool valid_structure = false;
};

// Build RFC 5280 X.509v3 TBS Certificate DER.
inline std::vector<uint8_t> build_tbs(uint64_t serial, PQAlg sig_alg,
                                      std::string_view issuer_cn, std::string_view subject_cn,
                                      std::string_view org,
                                      std::string_view not_before_utc, std::string_view not_after_utc,
                                      PQAlg pub_alg, const uint8_t* pub_bytes, size_t pub_len,
                                      bool is_ca, std::string_view san_dns = "") {
    auto version = der::tlv(0xA0u, der::integer_u64(2));  // v3 = 2
    auto ser = der::integer_u64(serial);
    auto sig_aid = der::alg_id(sig_alg);
    auto issuer = der::dn_cn_org(issuer_cn, org);
    auto validity = der::seq({der::utc_time(not_before_utc), der::utc_time(not_after_utc)});
    auto subject = der::dn_cn_org(subject_cn, org);
    auto spki = der::seq({der::alg_id(pub_alg), der::bit_string(pub_bytes, pub_len)});

    std::vector<std::vector<uint8_t>> exts;
    exts.push_back(der::ext_basic_constraints(is_ca));
    exts.push_back(der::ext_key_usage(is_ca));
    if (!san_dns.empty()) exts.push_back(der::ext_san_dns(san_dns));
    auto ext_field = der::tlv(0xA3u, der::seq(exts));

    return der::seq({version, ser, sig_aid, issuer, validity, subject, spki, ext_field});
}

// Mint a self-signed SLH-DSA-SHAKE-128f Root CA X.509v3 certificate (DER).
inline std::vector<uint8_t> mint_slhdsa_root_ca(const slhdsa128f::KeyPair& root_kp,
                                                std::string_view cn = "Trinity-PQ Root CA",
                                                std::string_view not_before = "250101000000Z",
                                                std::string_view not_after = "350101000000Z") {
    auto tbs = build_tbs(0x1001, PQAlg::SLH_DSA_SHAKE_128f,
                         cn, cn, "Trinity-PQC PKI", not_before, not_after,
                         PQAlg::SLH_DSA_SHAKE_128f, root_kp.pk.data(), root_kp.pk.size(), true);
    std::vector<uint8_t> sig;
    (void)slhdsa128f::sign_deterministic(root_kp.sk, tbs.data(), tbs.size(), sig);
    return der::seq({tbs, der::alg_id(PQAlg::SLH_DSA_SHAKE_128f),
                     der::bit_string(sig.data(), sig.size())});
}

// Mint an ML-DSA-65 Leaf X.509v3 certificate signed by the SLH-DSA-SHAKE-128f Root CA (DER).
inline std::vector<uint8_t> mint_mldsa_leaf_cert(const slhdsa128f::KeyPair& root_kp,
                                                 const mldsa65::KeyPair& leaf_kp,
                                                 std::string_view subject_cn,
                                                 std::string_view root_cn = "Trinity-PQ Root CA",
                                                 std::string_view not_before = "250101000000Z",
                                                 std::string_view not_after = "300101000000Z",
                                                 uint64_t serial = 0x2002) {
    auto tbs = build_tbs(serial, PQAlg::SLH_DSA_SHAKE_128f,
                         root_cn, subject_cn, "Trinity-PQC PKI", not_before, not_after,
                         PQAlg::ML_DSA_65, leaf_kp.pk.data(), leaf_kp.pk.size(), false, subject_cn);
    std::vector<uint8_t> sig;
    (void)slhdsa128f::sign_deterministic(root_kp.sk, tbs.data(), tbs.size(), sig);
    return der::seq({tbs, der::alg_id(PQAlg::SLH_DSA_SHAKE_128f),
                     der::bit_string(sig.data(), sig.size())});
}

// Parse an X.509v3 DER certificate strictly, enforcing zero trailing bytes.
inline ParsedCert parse_cert_der(const std::vector<uint8_t>& cert_der) {
    ParsedCert pc;
    const uint8_t* b = cert_der.data();
    size_t n = cert_der.size();

    der::TLVView outer{};
    if (!der::read_tlv(b, n, 0, outer) || outer.tag != 0x30u || outer.total_len != n) return pc;

    size_t pos = outer.content_off;
    size_t end = outer.content_off + outer.content_len;

    der::TLVView tbs_v{}, sig_alg_v{}, sig_bits_v{};
    if (!der::read_tlv(b, end, pos, tbs_v) || tbs_v.tag != 0x30u) return pc;
    pc.tbs_der.assign(b + pos, b + pos + tbs_v.total_len);
    pos += tbs_v.total_len;

    if (!der::read_tlv(b, end, pos, sig_alg_v) || sig_alg_v.tag != 0x30u) return pc;
    pc.sig_alg = der::identify_alg_id(b, end, sig_alg_v);
    pos += sig_alg_v.total_len;

    if (!der::read_tlv(b, end, pos, sig_bits_v) || sig_bits_v.tag != 0x03u || sig_bits_v.content_len < 2) return pc;
    if (b[sig_bits_v.content_off] != 0x00u) return pc;
    pc.signature.assign(b + sig_bits_v.content_off + 1, b + sig_bits_v.content_off + sig_bits_v.content_len);
    pos += sig_bits_v.total_len;
    if (pos != end) return pc;

    // Walk TBSCertificate fields
    size_t tp = tbs_v.content_off;
    size_t tend = tbs_v.content_off + tbs_v.content_len;
    der::TLVView f{};
    if (!der::read_tlv(b, tend, tp, f)) return pc;
    if (f.tag == 0xA0u) { tp += f.total_len; if (!der::read_tlv(b, tend, tp, f)) return pc; }  // version
    if (f.tag != 0x02u) return pc;
    tp += f.total_len;  // serial
    if (!der::read_tlv(b, tend, tp, f) || der::identify_alg_id(b, tend, f) != pc.sig_alg) return pc;
    tp += f.total_len;  // inner alg must match outer!
    if (!der::read_tlv(b, tend, tp, f) || f.tag != 0x30u) return pc;
    pc.issuer_der.assign(b + tp, b + tp + f.total_len); tp += f.total_len;

    // Validity SEQUENCE { UTCTime, UTCTime }
    if (!der::read_tlv(b, tend, tp, f) || f.tag != 0x30u) return pc;
    {
        der::TLVView nb{}, na{};
        if (!der::read_tlv(b, f.content_off + f.content_len, f.content_off, nb) || nb.tag != 0x17u) return pc;
        if (!der::read_tlv(b, f.content_off + f.content_len, f.content_off + nb.total_len, na) || na.tag != 0x17u) return pc;
        pc.not_before.assign(reinterpret_cast<const char*>(b + nb.content_off), nb.content_len);
        pc.not_after.assign(reinterpret_cast<const char*>(b + na.content_off), na.content_len);
    }
    tp += f.total_len;

    // Subject
    if (!der::read_tlv(b, tend, tp, f) || f.tag != 0x30u) return pc;
    pc.subject_der.assign(b + tp, b + tp + f.total_len); tp += f.total_len;

    // SubjectPublicKeyInfo
    if (!der::read_tlv(b, tend, tp, f) || f.tag != 0x30u) return pc;
    {
        der::TLVView alg_v{}, key_v{};
        size_t send = f.content_off + f.content_len;
        if (!der::read_tlv(b, send, f.content_off, alg_v)) return pc;
        pc.spki_alg = der::identify_alg_id(b, send, alg_v);
        if (!der::read_tlv(b, send, f.content_off + alg_v.total_len, key_v) || key_v.tag != 0x03u || key_v.content_len < 2) return pc;
        if (b[key_v.content_off] != 0x00u) return pc;
        pc.spki_raw_key.assign(b + key_v.content_off + 1, b + key_v.content_off + key_v.content_len);
    }
    tp += f.total_len;

    // Parse Extensions [3] EXPLICIT SEQUENCE OF Extension (check BasicConstraints CA:TRUE)
    if (tp < tend && der::read_tlv(b, tend, tp, f) && f.tag == 0xA3u) {
        der::TLVView exts_seq{};
        if (der::read_tlv(b, f.content_off + f.content_len, f.content_off, exts_seq) && exts_seq.tag == 0x30u) {
            size_t ep = exts_seq.content_off;
            size_t eend = exts_seq.content_off + exts_seq.content_len;
            while (ep < eend) {
                der::TLVView ext{};
                if (!der::read_tlv(b, eend, ep, ext) || ext.tag != 0x30u) break;
                der::TLVView eoid{};
                if (der::read_tlv(b, ext.content_off + ext.content_len, ext.content_off, eoid) &&
                    eoid.tag == 0x06u && eoid.content_len == 3 &&
                    b[eoid.content_off] == 0x55 && b[eoid.content_off + 1] == 0x1d && b[eoid.content_off + 2] == 0x13) {
                    // Find OCTET STRING value of BasicConstraints
                    size_t xp = ext.content_off + eoid.total_len;
                    der::TLVView x{};
                    while (xp < ext.content_off + ext.content_len && der::read_tlv(b, ext.content_off + ext.content_len, xp, x)) {
                        if (x.tag == 0x04u) {
                            der::TLVView bc_seq{}, bc_bool{};
                            if (der::read_tlv(b, x.content_off + x.content_len, x.content_off, bc_seq) &&
                                bc_seq.tag == 0x30u && bc_seq.content_len >= 3 &&
                                der::read_tlv(b, bc_seq.content_off + bc_seq.content_len, bc_seq.content_off, bc_bool) &&
                                bc_bool.tag == 0x01u && bc_bool.content_len == 1 && b[bc_bool.content_off] != 0) {
                                pc.is_ca = true;
                            }
                        }
                        xp += x.total_len;
                    }
                }
                ep += ext.total_len;
            }
        }
    }

    pc.valid_structure = (pc.sig_alg != PQAlg::Unknown && pc.spki_alg != PQAlg::Unknown);
    return pc;
}

inline bool verify_cert_signature(const ParsedCert& cert, const ParsedCert& issuer) noexcept {
    if (!cert.valid_structure || !issuer.valid_structure) return false;
    if (cert.sig_alg != issuer.spki_alg) return false;
    if (cert.sig_alg == PQAlg::SLH_DSA_SHAKE_128f) {
        if (issuer.spki_raw_key.size() != slhdsa128f::kPKBytes) return false;
        std::array<uint8_t, slhdsa128f::kPKBytes> pk{};
        std::memcpy(pk.data(), issuer.spki_raw_key.data(), pk.size());
        return slhdsa128f::verify(pk, cert.tbs_der.data(), cert.tbs_der.size(), cert.signature);
    }
    if (cert.sig_alg == PQAlg::ML_DSA_65) {
        if (issuer.spki_raw_key.size() != mldsa65::kPKBytes || cert.signature.size() != mldsa65::kSigBytes) return false;
        std::array<uint8_t, mldsa65::kPKBytes> pk{};
        std::array<uint8_t, mldsa65::kSigBytes> sig{};
        std::memcpy(pk.data(), issuer.spki_raw_key.data(), pk.size());
        std::memcpy(sig.data(), cert.signature.data(), sig.size());
        return mldsa65::verify(pk, cert.tbs_der.data(), cert.tbs_der.size(), sig);
    }
    return false;
}

// Verify a leaf cert against a pinned PQ Root CA at UTC timestamp (format YYMMDDHHMMSSZ).
inline bool verify_chain(const std::vector<uint8_t>& leaf_der,
                         const std::vector<uint8_t>& root_der,
                         std::string_view now_utc,
                         ParsedCert& leaf_out,
                         std::string& err_out) {
    ParsedCert root = parse_cert_der(root_der);
    if (!root.valid_structure) { err_out = "root cert invalid or non-PQ OID"; return false; }
    if (!root.is_ca) { err_out = "root BasicConstraints CA:TRUE missing"; return false; }
    if (!verify_cert_signature(root, root)) { err_out = "root self-signature invalid"; return false; }
    if (now_utc < root.not_before || now_utc > root.not_after) { err_out = "root cert expired or not yet valid"; return false; }

    leaf_out = parse_cert_der(leaf_der);
    if (!leaf_out.valid_structure) { err_out = "leaf cert invalid or classical downgrade OID"; return false; }
    if (leaf_out.issuer_der != root.subject_der) { err_out = "leaf issuer DN mismatch"; return false; }
    if (now_utc < leaf_out.not_before || now_utc > leaf_out.not_after) { err_out = "leaf cert expired or not yet valid"; return false; }
    if (!verify_cert_signature(leaf_out, root)) { err_out = "leaf PQ signature verification failed"; return false; }
    return true;
}

}  // namespace trinity::x509pq
