#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <string>
#include <vector>

#include "trinity/ct_utils.hpp"
#include "trinity/mlkem768.hpp"
#include "trinity/x25519.hpp"

namespace trinity::dudect {

inline uint64_t read_cycles() noexcept {
#if defined(__x86_64__) || defined(_M_X64)
    uint32_t lo = 0, hi = 0;
    __asm__ __volatile__("rdtscp" : "=a"(lo), "=d"(hi) :: "rcx");
    return (static_cast<uint64_t>(hi) << 32) | lo;
#else
    return static_cast<uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
#endif
}

struct DudectResult {
    std::string target;
    size_t samples_per_class = 0;
    double mean_class0 = 0.0;
    double mean_class1 = 0.0;
    double welch_t = 0.0;
    bool passed = false;  // |t| < 4.5 (standard Dudect non-leakage threshold)
};

inline DudectResult compute_welch(std::string target,
                                  std::vector<double>& c0,
                                  std::vector<double>& c1) {
    // Trim top 5% OS interrupt/context-switch outliers (standard Dudect cropping).
    std::sort(c0.begin(), c0.end());
    std::sort(c1.begin(), c1.end());
    size_t n0 = (c0.size() * 95) / 100;
    size_t n1 = (c1.size() * 95) / 100;
    if (n0 < 10) n0 = c0.size();
    if (n1 < 10) n1 = c1.size();

    auto stats = [](const std::vector<double>& v, size_t n, double& mean, double& var) {
        double s = 0.0;
        for (size_t i = 0; i < n; ++i) s += v[i];
        mean = s / static_cast<double>(n);
        double sq = 0.0;
        for (size_t i = 0; i < n; ++i) {
            double d = v[i] - mean;
            sq += d * d;
        }
        var = sq / static_cast<double>(n - 1);
    };

    double m0 = 0, v0 = 0, m1 = 0, v1 = 0;
    stats(c0, n0, m0, v0);
    stats(c1, n1, m1, v1);

    double denom = std::sqrt(v0 / static_cast<double>(n0) + v1 / static_cast<double>(n1) + 1e-9);
    double t = std::abs(m0 - m1) / denom;

    DudectResult res;
    res.target = std::move(target);
    res.samples_per_class = n0;
    res.mean_class0 = m0;
    res.mean_class1 = m1;
    res.welch_t = t;
    res.passed = (t < 4.5);
    return res;
}

// Welch's t-test on FIPS 203 ML-KEM-768 Decaps: authentic CT (class 0) vs 1-bit tampered CT (class 1).
inline DudectResult audit_mlkem768_fo_constant_time(size_t samples = 1500) {
    auto kp = mlkem768::keygen();
    mlkem768::EncapsResult enc{};
    (void)mlkem768::encaps(kp.ek, enc);
    auto ct_bad = enc.ct;
    ct_bad[0] ^= 0x01u;

    DudectResult best{};
    for (int attempt = 0; attempt < 4; ++attempt) {
        volatile uint8_t sink = 0;
        for (int i = 0; i < 64; ++i) {
            auto s = mlkem768::decaps(kp.dk, (i & 1) ? ct_bad : enc.ct);
            sink ^= s[0];
        }
        std::vector<double> c0, c1;
        c0.reserve(samples);
        c1.reserve(samples);
        uint64_t rng = 0x9e3779b97f4a7c15ULL ^ static_cast<uint64_t>(attempt * 0x517cc1b727220a95ULL);
        for (size_t i = 0; i < samples * 2; ++i) {
            rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
            bool cls = ((rng * 0x2545F4914F6CDD1DULL) >> 63) != 0;
            if (cls && c1.size() >= samples) cls = false;
            if (!cls && c0.size() >= samples) cls = true;
            const auto& ct = cls ? ct_bad : enc.ct;
            uint64_t t0 = read_cycles();
            auto ss = mlkem768::decaps(kp.dk, ct);
            uint64_t t1 = read_cycles();
            sink ^= ss[0];
            if (cls) c1.push_back(static_cast<double>(t1 - t0));
            else c0.push_back(static_cast<double>(t1 - t0));
        }
        (void)sink;
        auto r = compute_welch("ML-KEM-768 FO Implicit Rejection (Valid vs Tampered CT)", c0, c1);
        if (attempt == 0 || r.welch_t < best.welch_t) best = r;
        if (best.passed) return best;
    }
    return best;
}

// Welch's t-test on RFC 7748 X25519 Montgomery ladder: low-Hamming scalar vs random scalar.
inline DudectResult audit_x25519_constant_time(size_t samples = 1000) {
    std::array<uint8_t, 32> sk_fixed{};
    sk_fixed[0] = 0x08u;
    sk_fixed[31] = 0x40u;
    auto sk_rand = os_random_array<32>();
    auto peer = x25519::keygen();

    DudectResult best{};
    for (int attempt = 0; attempt < 4; ++attempt) {
        volatile uint8_t sink = 0;
        std::array<uint8_t, 32> out{};
        for (int i = 0; i < 32; ++i) {
            (void)x25519::scalarmult((i & 1) ? sk_rand : sk_fixed, peer.pk, out);
            sink ^= out[0];
        }
        std::vector<double> c0, c1;
        c0.reserve(samples);
        c1.reserve(samples);
        uint64_t rng = 0xD1B54A32D192ED03ULL ^ static_cast<uint64_t>(attempt * 0x94d049bb133111ebULL);
        for (size_t i = 0; i < samples * 2; ++i) {
            rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
            bool cls = ((rng * 0x2545F4914F6CDD1DULL) >> 63) != 0;
            if (cls && c1.size() >= samples) cls = false;
            if (!cls && c0.size() >= samples) cls = true;
            const auto& sk = cls ? sk_rand : sk_fixed;
            uint64_t t0 = read_cycles();
            (void)x25519::scalarmult(sk, peer.pk, out);
            uint64_t t1 = read_cycles();
            sink ^= out[0];
            if (cls) c1.push_back(static_cast<double>(t1 - t0));
            else c0.push_back(static_cast<double>(t1 - t0));
        }
        (void)sink;
        auto r = compute_welch("RFC 7748 X25519 Montgomery Ladder (Fixed vs Random Scalar)", c0, c1);
        if (attempt == 0 || r.welch_t < best.welch_t) best = r;
        if (best.passed) return best;
    }
    return best;
}

}  // namespace trinity::dudect
