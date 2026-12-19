#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "trinity/aead.hpp"
#include "trinity/ct_utils.hpp"
#include "trinity/keccak.hpp"
#include "trinity/mldsa65.hpp"
#include "trinity/slhdsa128f.hpp"
#include "trinity/x25519.hpp"
#include "trinity/x509_pq.hpp"

namespace trinity::pqtls {

// Wire framing: [1B record_type][4B big-endian length][payload]
enum RecordType : uint8_t {
    kRecClientHello = 0x01,
    kRecServerHello = 0x02,
    kRecClientAuth  = 0x03,
    kRecAppData     = 0x17,
    kRecAlert       = 0x15
};

inline constexpr uint16_t kCipherSuitePQ = 0x9A01u;
inline constexpr uint16_t kCipherSuiteLegacyDowngrade = 0x002Fu;  // RSA-AES128-CBC (forbidden!)

enum class WireAttack {
    None,
    DowngradeCipherSuite,
    MITMServerKeyShare,
    ForgedServerTranscriptSig,
    TamperEncryptedRecord,
    ReplayEncryptedRecord
};

struct HandshakeOutcome {
    bool ok = false;
    std::string client_received;
    std::string server_received;
    std::string error_detail;
    std::array<uint8_t, 32> transcript_hash{};
};

namespace detail {

inline bool write_all(int fd, const uint8_t* buf, size_t len) noexcept {
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

inline bool read_all(int fd, uint8_t* buf, size_t len) noexcept {
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::recv(fd, buf + off, len - off, 0);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

inline bool send_frame(int fd, uint8_t type, const std::vector<uint8_t>& payload) noexcept {
    uint8_t hdr[5];
    hdr[0] = type;
    store_be32(hdr + 1, static_cast<uint32_t>(payload.size()));
    if (!write_all(fd, hdr, 5)) return false;
    if (!payload.empty() && !write_all(fd, payload.data(), payload.size())) return false;
    return true;
}

inline bool recv_frame(int fd, uint8_t& type_out, std::vector<uint8_t>& payload_out,
                       size_t max_len = 131072) {
    uint8_t hdr[5];
    if (!read_all(fd, hdr, 5)) return false;
    type_out = hdr[0];
    uint32_t len = load_be32(hdr + 1);
    if (len > max_len) return false;
    payload_out.resize(len);
    if (len > 0 && !read_all(fd, payload_out.data(), len)) return false;
    return true;
}

inline std::array<uint8_t, 32> derive_key(const std::array<uint8_t, 32>& master,
                                          const std::array<uint8_t, 32>& thash,
                                          const char* label) noexcept {
    auto sp = keccak::make_sha3_256();
    sp.absorb(reinterpret_cast<const uint8_t*>(label), std::strlen(label));
    sp.absorb(master.data(), 32);
    sp.absorb(thash.data(), 32);
    std::array<uint8_t, 32> out{};
    sp.squeeze(out.data(), 32);
    return out;
}

inline std::array<uint8_t, 12> make_nonce(const std::array<uint8_t, 32>& iv_seed,
                                          uint64_t seq) noexcept {
    std::array<uint8_t, 12> n{};
    std::memcpy(n.data(), iv_seed.data(), 12);
    for (size_t i = 0; i < 8; ++i) {
        n[11 - i] ^= static_cast<uint8_t>((seq >> (8u * i)) & 0xFFu);
    }
    return n;
}

inline std::vector<uint8_t> seal_record(const std::array<uint8_t, 32>& key,
                                        const std::array<uint8_t, 32>& iv_seed,
                                        uint64_t seq, const std::string& msg) {
    uint8_t aad[8];
    store_le64(aad, seq);
    auto nonce = make_nonce(iv_seed, seq);
    auto ct = aead::seal(key, nonce, aad, 8,
                         reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
    std::vector<uint8_t> rec(8 + ct.size());
    std::memcpy(rec.data(), aad, 8);
    std::memcpy(rec.data() + 8, ct.data(), ct.size());
    return rec;
}

inline bool open_record(const std::array<uint8_t, 32>& key,
                        const std::array<uint8_t, 32>& iv_seed,
                        uint64_t expected_seq,
                        const std::vector<uint8_t>& rec,
                        std::string& pt_out) {
    if (rec.size() < 8 + 16) return false;
    uint64_t wire_seq = load_le64(rec.data());
    if (wire_seq != expected_seq) return false;  // strict monotonic anti-replay!
    auto nonce = make_nonce(iv_seed, expected_seq);
    std::vector<uint8_t> pt;
    if (!aead::open(key, nonce, rec.data(), 8, rec.data() + 8, rec.size() - 8, pt)) return false;
    pt_out.assign(reinterpret_cast<const char*>(pt.data()), pt.size());
    return true;
}

}  // namespace detail

struct PKIBundle {
    slhdsa128f::KeyPair root_kp{};
    std::vector<uint8_t> root_cert_der;

    mldsa65::KeyPair server_kp{};
    std::vector<uint8_t> server_cert_der;

    mldsa65::KeyPair client_kp{};
    std::vector<uint8_t> client_cert_der;
};

inline PKIBundle create_pq_pki() {
    PKIBundle b;
    b.root_kp = slhdsa128f::keygen();
    b.root_cert_der = x509pq::mint_slhdsa_root_ca(b.root_kp);
    b.server_kp = mldsa65::keygen();
    b.server_cert_der = x509pq::mint_mldsa_leaf_cert(b.root_kp, b.server_kp, "server.trinity-pq.local",
                                                     "Trinity-PQ Root CA", "250101000000Z", "300101000000Z", 0x2002);
    b.client_kp = mldsa65::keygen();
    b.client_cert_der = x509pq::mint_mldsa_leaf_cert(b.root_kp, b.client_kp, "agent-client.trinity-pq.local",
                                                     "Trinity-PQ Root CA", "250101000000Z", "300101000000Z", 0x2003);
    return b;
}

// Run a complete live loopback POSIX TCP PQ-TLS 1.3 mutual-auth handshake + encrypted app exchange.
inline HandshakeOutcome run_loopback_session(const PKIBundle& pki,
                                             const std::string& client_msg,
                                             const std::string& server_reply,
                                             WireAttack attack = WireAttack::None) {
    HandshakeOutcome out;

    int srv_listen = ::socket(AF_INET, SOCK_STREAM, 0);
    if (srv_listen < 0) { out.error_detail = "socket failed"; return out; }
    int opt = 1;
    ::setsockopt(srv_listen, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;  // ephemeral OS port
    if (::bind(srv_listen, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(srv_listen, 1) != 0) {
        ::close(srv_listen);
        out.error_detail = "bind/listen failed";
        return out;
    }
    socklen_t alen = sizeof(addr);
    ::getsockname(srv_listen, reinterpret_cast<sockaddr*>(&addr), &alen);
    uint16_t port = ntohs(addr.sin_port);

    std::string server_err;
    std::string srv_got;

    std::thread server_thread([&]() {
        int cfd = ::accept(srv_listen, nullptr, nullptr);
        ::close(srv_listen);
        if (cfd < 0) { server_err = "accept failed"; return; }

        uint8_t rtype = 0;
        std::vector<uint8_t> ch;
        if (!detail::recv_frame(cfd, rtype, ch) || rtype != kRecClientHello ||
            ch.size() != 2 + 32 + hybrid_kem::kClientShareBytes) {
            server_err = "malformed ClientHello";
            ::close(cfd);
            return;
        }
        uint16_t suite = static_cast<uint16_t>((uint16_t(ch[0]) << 8) | ch[1]);
        if (suite != kCipherSuitePQ) {
            server_err = "forbidden classical cipher suite rejected by server";
            ::close(cfd);
            return;
        }

        std::array<uint8_t, hybrid_kem::kClientShareBytes> cshare{};
        std::memcpy(cshare.data(), ch.data() + 34, cshare.size());

        std::array<uint8_t, hybrid_kem::kServerShareBytes> sshare{};
        std::array<uint8_t, 32> master_secret{};
        if (!hybrid_kem::server_encaps(cshare, sshare, master_secret)) {
            server_err = "server hybrid_kem encaps rejected invalid client share";
            ::close(cfd);
            return;
        }

        auto srv_rand = os_random_array<32>();

        // ServerHello payload before signature: [2B suite][32B srv_rand][1120B sshare][4B cert_len][cert]
        std::vector<uint8_t> sh_body;
        sh_body.reserve(2 + 32 + sshare.size() + 4 + pki.server_cert_der.size() + mldsa65::kSigBytes);
        sh_body.push_back(static_cast<uint8_t>(kCipherSuitePQ >> 8));
        sh_body.push_back(static_cast<uint8_t>(kCipherSuitePQ & 0xFFu));
        sh_body.insert(sh_body.end(), srv_rand.begin(), srv_rand.end());
        sh_body.insert(sh_body.end(), sshare.begin(), sshare.end());
        uint8_t clen_b[4];
        store_be32(clen_b, static_cast<uint32_t>(pki.server_cert_der.size()));
        sh_body.insert(sh_body.end(), clen_b, clen_b + 4);
        sh_body.insert(sh_body.end(), pki.server_cert_der.begin(), pki.server_cert_der.end());

        // Transcript hash #1 = SHA3-256(ClientHello || ServerHello_body)
        auto th_sp = keccak::make_sha3_256();
        th_sp.absorb(ch.data(), ch.size());
        th_sp.absorb(sh_body.data(), sh_body.size());
        std::array<uint8_t, 32> th1{};
        th_sp.squeeze(th1.data(), 32);

        static constexpr char kSrvCtx[] = "PQ-TLS-1.3-Server-CertificateVerify";
        std::array<uint8_t, mldsa65::kSigBytes> srv_sig{};
        (void)mldsa65::sign(pki.server_kp.sk, th1.data(), 32, srv_sig,
                            reinterpret_cast<const uint8_t*>(kSrvCtx), sizeof(kSrvCtx) - 1);

        if (attack == WireAttack::MITMServerKeyShare) {
            // Active MITM modifies a byte of server's ML-KEM-768 ciphertext after signing
            sh_body[34] ^= 0x01u;
        }
        if (attack == WireAttack::ForgedServerTranscriptSig) {
            srv_sig[60] ^= 0x80u;
        }

        sh_body.insert(sh_body.end(), srv_sig.begin(), srv_sig.end());
        if (!detail::send_frame(cfd, kRecServerHello, sh_body)) {
            server_err = "send ServerHello failed";
            ::close(cfd);
            return;
        }

        // Receive ClientAuth: [4B client_cert_len][client_cert][3309B ML-DSA-65 sig]
        std::vector<uint8_t> ca;
        if (!detail::recv_frame(cfd, rtype, ca) || rtype != kRecClientAuth || ca.size() < 4 + mldsa65::kSigBytes) {
            server_err = "client aborted or malformed ClientAuth";
            ::close(cfd);
            return;
        }
        uint32_t cc_len = load_be32(ca.data());
        if (4u + cc_len + mldsa65::kSigBytes != ca.size()) {
            server_err = "bad ClientAuth framing";
            ::close(cfd);
            return;
        }
        std::vector<uint8_t> client_cert(ca.begin() + 4, ca.begin() + 4 + cc_len);
        x509pq::ParsedCert parsed_cc;
        std::string cerr;
        if (!x509pq::verify_chain(client_cert, pki.root_cert_der, "261219120000Z", parsed_cc, cerr)) {
            server_err = "client PQ cert rejected: " + cerr;
            ::close(cfd);
            return;
        }

        // Transcript hash #2 = SHA3-256(ClientHello || ServerHello || client_cert)
        auto th2_sp = keccak::make_sha3_256();
        th2_sp.absorb(ch.data(), ch.size());
        th2_sp.absorb(sh_body.data(), sh_body.size());
        th2_sp.absorb(client_cert.data(), client_cert.size());
        std::array<uint8_t, 32> th2{};
        th2_sp.squeeze(th2.data(), 32);

        std::array<uint8_t, mldsa65::kPKBytes> cli_pk{};
        std::memcpy(cli_pk.data(), parsed_cc.spki_raw_key.data(), cli_pk.size());
        std::array<uint8_t, mldsa65::kSigBytes> cli_sig{};
        std::memcpy(cli_sig.data(), ca.data() + 4 + cc_len, cli_sig.size());

        static constexpr char kCliCtx[] = "PQ-TLS-1.3-Client-CertificateVerify";
        if (!mldsa65::verify(cli_pk, th2.data(), 32, cli_sig,
                             reinterpret_cast<const uint8_t*>(kCliCtx), sizeof(kCliCtx) - 1)) {
            server_err = "client ML-DSA-65 CertificateVerify failed";
            ::close(cfd);
            return;
        }

        auto c2s_key = detail::derive_key(master_secret, th2, "c2s-key");
        auto c2s_iv  = detail::derive_key(master_secret, th2, "c2s-iv");
        auto s2c_key = detail::derive_key(master_secret, th2, "s2c-key");
        auto s2c_iv  = detail::derive_key(master_secret, th2, "s2c-iv");

        // Receive encrypted application record seq=0 from client
        std::vector<uint8_t> app_in;
        if (!detail::recv_frame(cfd, rtype, app_in) || rtype != kRecAppData ||
            !detail::open_record(c2s_key, c2s_iv, 0, app_in, srv_got)) {
            server_err = "server AEAD decrypt failed (record tampered or key mismatch)";
            ::close(cfd);
            return;
        }

        // If testing replay attack, expect a 2nd record (seq=1) and reject a replayed seq=0!
        if (attack == WireAttack::ReplayEncryptedRecord) {
            std::vector<uint8_t> app_in2;
            std::string dummy;
            if (!detail::recv_frame(cfd, rtype, app_in2) || rtype != kRecAppData ||
                !detail::open_record(c2s_key, c2s_iv, 1, app_in2, dummy)) {
                server_err = "server anti-replay rejected replayed sequence number seq=0 (expected seq=1)";
                ::close(cfd);
                return;
            }
        }

        // Send encrypted reply seq=0
        auto reply_rec = detail::seal_record(s2c_key, s2c_iv, 0, server_reply);
        if (attack == WireAttack::TamperEncryptedRecord) {
            reply_rec[reply_rec.size() - 1] ^= 0x01u;  // flip 1 bit in Poly1305 tag!
        }
        (void)detail::send_frame(cfd, kRecAppData, reply_rec);
        ::close(cfd);
    });

    // Client connects over TCP loopback
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) != 0) {
        ::close(fd);
        server_thread.join();
        out.error_detail = "TCP connect failed";
        return out;
    }

    auto cli_kex = hybrid_kem::client_keygen();
    auto cli_share = cli_kex.public_share();
    auto cli_rand = os_random_array<32>();
    uint16_t offered_suite = (attack == WireAttack::DowngradeCipherSuite)
        ? kCipherSuiteLegacyDowngrade : kCipherSuitePQ;

    std::vector<uint8_t> ch;
    ch.reserve(2 + 32 + cli_share.size());
    ch.push_back(static_cast<uint8_t>(offered_suite >> 8));
    ch.push_back(static_cast<uint8_t>(offered_suite & 0xFFu));
    ch.insert(ch.end(), cli_rand.begin(), cli_rand.end());
    ch.insert(ch.end(), cli_share.begin(), cli_share.end());

    if (!detail::send_frame(fd, kRecClientHello, ch)) {
        ::close(fd);
        server_thread.join();
        out.error_detail = "send ClientHello failed";
        return out;
    }

    uint8_t rtype = 0;
    std::vector<uint8_t> sh;
    if (!detail::recv_frame(fd, rtype, sh) || rtype != kRecServerHello) {
        ::close(fd);
        server_thread.join();
        out.error_detail = server_err.empty() ? "server closed connection on ClientHello" : server_err;
        return out;
    }

    size_t min_sh = 2 + 32 + hybrid_kem::kServerShareBytes + 4 + mldsa65::kSigBytes;
    if (sh.size() < min_sh) {
        ::close(fd);
        server_thread.join();
        out.error_detail = "truncated ServerHello";
        return out;
    }

    uint32_t sc_len = load_be32(sh.data() + 34 + hybrid_kem::kServerShareBytes);
    size_t body_len = 34 + hybrid_kem::kServerShareBytes + 4 + sc_len;
    if (body_len + mldsa65::kSigBytes != sh.size()) {
        ::close(fd);
        server_thread.join();
        out.error_detail = "malformed ServerHello cert length";
        return out;
    }

    std::vector<uint8_t> srv_cert(sh.begin() + 38 + hybrid_kem::kServerShareBytes, sh.begin() + body_len);
    x509pq::ParsedCert parsed_sc;
    std::string sc_err;
    if (!x509pq::verify_chain(srv_cert, pki.root_cert_der, "261219120000Z", parsed_sc, sc_err)) {
        ::close(fd);
        server_thread.join();
        out.error_detail = "server PQ cert chain invalid: " + sc_err;
        return out;
    }

    auto th1_sp = keccak::make_sha3_256();
    th1_sp.absorb(ch.data(), ch.size());
    th1_sp.absorb(sh.data(), body_len);
    std::array<uint8_t, 32> th1{};
    th1_sp.squeeze(th1.data(), 32);

    std::array<uint8_t, mldsa65::kPKBytes> srv_pk{};
    std::memcpy(srv_pk.data(), parsed_sc.spki_raw_key.data(), srv_pk.size());
    std::array<uint8_t, mldsa65::kSigBytes> srv_sig{};
    std::memcpy(srv_sig.data(), sh.data() + body_len, srv_sig.size());

    static constexpr char kSrvCtx[] = "PQ-TLS-1.3-Server-CertificateVerify";
    if (!mldsa65::verify(srv_pk, th1.data(), 32, srv_sig,
                         reinterpret_cast<const uint8_t*>(kSrvCtx), sizeof(kSrvCtx) - 1)) {
        ::close(fd);
        server_thread.join();
        out.error_detail = "ML-DSA-65 Server CertificateVerify FAILED (MITM or forged transcript)";
        return out;
    }

    std::array<uint8_t, hybrid_kem::kServerShareBytes> sshare{};
    std::memcpy(sshare.data(), sh.data() + 34, sshare.size());
    std::array<uint8_t, 32> master_secret{};
    if (!hybrid_kem::client_decaps(cli_kex, sshare, master_secret)) {
        ::close(fd);
        server_thread.join();
        out.error_detail = "client X25519MLKEM768 decaps failed";
        return out;
    }

    // Build ClientAuth
    auto th2_sp = keccak::make_sha3_256();
    th2_sp.absorb(ch.data(), ch.size());
    th2_sp.absorb(sh.data(), sh.size());
    th2_sp.absorb(pki.client_cert_der.data(), pki.client_cert_der.size());
    std::array<uint8_t, 32> th2{};
    th2_sp.squeeze(th2.data(), 32);
    out.transcript_hash = th2;

    static constexpr char kCliCtx[] = "PQ-TLS-1.3-Client-CertificateVerify";
    std::array<uint8_t, mldsa65::kSigBytes> cli_sig{};
    (void)mldsa65::sign(pki.client_kp.sk, th2.data(), 32, cli_sig,
                        reinterpret_cast<const uint8_t*>(kCliCtx), sizeof(kCliCtx) - 1);

    std::vector<uint8_t> ca;
    uint8_t cclen[4];
    store_be32(cclen, static_cast<uint32_t>(pki.client_cert_der.size()));
    ca.insert(ca.end(), cclen, cclen + 4);
    ca.insert(ca.end(), pki.client_cert_der.begin(), pki.client_cert_der.end());
    ca.insert(ca.end(), cli_sig.begin(), cli_sig.end());
    if (!detail::send_frame(fd, kRecClientAuth, ca)) {
        ::close(fd);
        server_thread.join();
        out.error_detail = "send ClientAuth failed";
        return out;
    }

    auto c2s_key = detail::derive_key(master_secret, th2, "c2s-key");
    auto c2s_iv  = detail::derive_key(master_secret, th2, "c2s-iv");
    auto s2c_key = detail::derive_key(master_secret, th2, "s2c-key");
    auto s2c_iv  = detail::derive_key(master_secret, th2, "s2c-iv");

    auto app_rec = detail::seal_record(c2s_key, c2s_iv, 0, client_msg);
    (void)detail::send_frame(fd, kRecAppData, app_rec);
    if (attack == WireAttack::ReplayEncryptedRecord) {
        // Replay exact captured record seq=0 when server expects seq=1
        (void)detail::send_frame(fd, kRecAppData, app_rec);
    }

    std::vector<uint8_t> reply_rec;
    if (!detail::recv_frame(fd, rtype, reply_rec) || rtype != kRecAppData) {
        ::close(fd);
        server_thread.join();
        out.error_detail = server_err.empty() ? "server terminated tunnel before reply" : server_err;
        return out;
    }

    if (!detail::open_record(s2c_key, s2c_iv, 0, reply_rec, out.client_received)) {
        ::close(fd);
        server_thread.join();
        out.error_detail = "ChaCha20-Poly1305 AEAD tag verification FAILED on encrypted wire record";
        return out;
    }

    ::close(fd);
    server_thread.join();
    out.server_received = srv_got;
    out.ok = server_err.empty() && (out.server_received == client_msg) && (out.client_received == server_reply);
    if (!server_err.empty()) out.error_detail = server_err;
    return out;
}

}  // namespace trinity::pqtls
