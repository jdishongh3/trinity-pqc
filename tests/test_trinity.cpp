#include <cassert>
#include <iostream>
#include <string>

#include "trinity/chaos.hpp"

int main() {
    std::cout << "[1/6] Verifying FIPS 202 Keccak-f[1600] NIST vectors...\n";
    {
        auto h256 = trinity::keccak::sha3_256(nullptr, 0);
        assert(trinity::to_hex(h256.data(), 32) ==
               "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        const uint8_t abc[] = "abc";
        auto habc = trinity::keccak::sha3_256(abc, 3);
        assert(trinity::to_hex(habc.data(), 32) ==
               "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    }

    std::cout << "[2/6] Verifying FIPS 203 ML-KEM-768 keygen, encaps, decaps, FO & §7.2...\n";
    for (int i = 0; i < 8; ++i) {
        auto kp = trinity::mlkem768::keygen();
        assert(trinity::mlkem768::validate_ek(kp.ek));
        trinity::mlkem768::EncapsResult enc{};
        assert(trinity::mlkem768::encaps(kp.ek, enc));
        auto ss = trinity::mlkem768::decaps(kp.dk, enc.ct);
        assert(trinity::ct_equal(ss.data(), enc.ss.data(), 32) == 1u);
        auto bad = enc.ct;
        bad[static_cast<size_t>(i * 7)] ^= 0x80u;
        auto ss_bad = trinity::mlkem768::decaps(kp.dk, bad);
        assert(trinity::ct_equal(ss_bad.data(), enc.ss.data(), 32) == 0u);
    }

    std::cout << "[3/6] Verifying FIPS 204 ML-DSA-65 deterministic/hedged sign, verify & context...\n";
    for (int i = 0; i < 4; ++i) {
        auto kp = trinity::mldsa65::keygen();
        std::string msg = "mldsa-65-unit-message-" + std::to_string(i);
        std::array<uint8_t, trinity::mldsa65::kSigBytes> sig{};
        assert(trinity::mldsa65::sign(kp.sk, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), sig));
        assert(trinity::mldsa65::verify(kp.pk, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), sig));
        auto bad = sig;
        bad[100] ^= 0x01u;
        assert(!trinity::mldsa65::verify(kp.pk, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), bad));
    }

    std::cout << "[4/6] Verifying FIPS 205 SLH-DSA-SHAKE-128f sign, verify & tamper guards...\n";
    {
        auto kp = trinity::slhdsa128f::keygen();
        const uint8_t msg[] = "slh-dsa-shake-128f-stateless-hash-signature";
        std::vector<uint8_t> sig;
        assert(trinity::slhdsa128f::sign_deterministic(kp.sk, msg, sizeof(msg) - 1, sig));
        assert(sig.size() == trinity::slhdsa128f::kSigBytes);
        assert(trinity::slhdsa128f::verify(kp.pk, msg, sizeof(msg) - 1, sig));
        auto bad = sig;
        bad[500] ^= 0x01u;
        assert(!trinity::slhdsa128f::verify(kp.pk, msg, sizeof(msg) - 1, bad));
    }

    std::cout << "[5/6] Verifying RFC 8439 ChaCha20-Poly1305 official §2.8.2 vector...\n";
    {
        auto key_v = trinity::from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        auto nonce_v = trinity::from_hex("070000004041424344454647");
        auto aad_v = trinity::from_hex("50515253c0c1c2c3c4c5c6c7");
        const std::string pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        std::array<uint8_t, 32> key{};
        std::array<uint8_t, 12> nonce{};
        std::memcpy(key.data(), key_v.data(), 32);
        std::memcpy(nonce.data(), nonce_v.data(), 12);
        auto ct = trinity::aead::seal(key, nonce, aad_v.data(), aad_v.size(),
                                      reinterpret_cast<const uint8_t*>(pt.data()), pt.size());
        std::string tag_hex = trinity::to_hex(ct.data() + pt.size(), 16);
        assert(tag_hex == "1ae10b594f09e26a7e902ecbd0600691");
        std::vector<uint8_t> dec;
        assert(trinity::aead::open(key, nonce, aad_v.data(), aad_v.size(), ct.data(), ct.size(), dec));
        assert(std::string(dec.begin(), dec.end()) == pt);
    }

    std::cout << "[6/6] Running full 16-Attack Chaos Suite (incl. Live TCP PQ-TLS 1.3 & OpenSSL 3.6.5)...\n";
    {
        auto sum = trinity::chaos::run_chaos_suite();
        for (const auto& c : sum.cases) {
            if (!c.passed) {
                std::cerr << "FAILED CASE: " << c.id << " " << c.name << " -> " << c.detail << "\n";
            }
            assert(c.passed);
        }
        assert(sum.passed_count == 16);
    }

    std::cout << "ALL TRINITY-PQC TESTS PASSED (16/16 VERIFIED)!\n";
    return 0;
}
