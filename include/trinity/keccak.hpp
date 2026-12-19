#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

#include "trinity/ct_utils.hpp"

namespace trinity::keccak {

inline constexpr uint64_t rotl64(uint64_t x, unsigned n) noexcept {
    return (x << n) | (x >> (64u - n));
}

inline void keccak_f1600(uint64_t st[25]) noexcept {
    static constexpr uint64_t kRC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
        0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
        0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
        0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
        0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
        0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
        0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
    };
    static constexpr unsigned kRot[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };
    static constexpr unsigned kPi[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };

    for (unsigned round = 0; round < 24; ++round) {
        uint64_t bc[5];
        for (unsigned i = 0; i < 5; ++i) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (unsigned i = 0; i < 5; ++i) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (unsigned j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
        }
        uint64_t t = st[1];
        for (unsigned i = 0; i < 24; ++i) {
            unsigned j = kPi[i];
            uint64_t tmp = st[j];
            st[j] = rotl64(t, kRot[i]);
            t = tmp;
        }
        for (unsigned j = 0; j < 25; j += 5) {
            for (unsigned i = 0; i < 5; ++i) bc[i] = st[j + i];
            for (unsigned i = 0; i < 5; ++i) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        st[0] ^= kRC[round];
    }
}

class Sponge {
public:
    Sponge(size_t rate, uint8_t ds) noexcept : rate_(rate), ds_(ds) {
        reset();
    }

    void reset() noexcept {
        st_.fill(0);
        buf_.fill(0);
        pos_ = 0;
        squeezing_ = false;
    }

    void absorb(const uint8_t* data, size_t len) noexcept {
        size_t off = 0;
        while (off < len) {
            size_t take = rate_ - pos_;
            if (take > len - off) take = len - off;
            std::memcpy(buf_.data() + pos_, data + off, take);
            pos_ += take;
            off += take;
            if (pos_ == rate_) {
                xor_block();
                keccak_f1600(st_.data());
                pos_ = 0;
            }
        }
    }

    void absorb(std::span<const uint8_t> s) noexcept {
        absorb(s.data(), s.size());
    }

    void absorb_byte(uint8_t b) noexcept {
        absorb(&b, 1);
    }

    void squeeze(uint8_t* out, size_t len) noexcept {
        if (!squeezing_) {
            std::memset(buf_.data() + pos_, 0, rate_ - pos_);
            buf_[pos_] ^= ds_;
            buf_[rate_ - 1] ^= 0x80u;
            xor_block();
            keccak_f1600(st_.data());
            extract_block();
            pos_ = 0;
            squeezing_ = true;
        }
        size_t off = 0;
        while (off < len) {
            if (pos_ == rate_) {
                keccak_f1600(st_.data());
                extract_block();
                pos_ = 0;
            }
            size_t take = rate_ - pos_;
            if (take > len - off) take = len - off;
            std::memcpy(out + off, buf_.data() + pos_, take);
            pos_ += take;
            off += take;
        }
    }

    ~Sponge() {
        secure_zero(st_.data(), st_.size() * sizeof(uint64_t));
        secure_zero(buf_.data(), buf_.size());
    }

private:
    void xor_block() noexcept {
        size_t words = rate_ / 8;
        for (size_t i = 0; i < words; ++i) {
            st_[i] ^= load_le64(buf_.data() + i * 8);
        }
    }

    void extract_block() noexcept {
        size_t words = rate_ / 8;
        for (size_t i = 0; i < words; ++i) {
            store_le64(buf_.data() + i * 8, st_[i]);
        }
    }

    std::array<uint64_t, 25> st_{};
    std::array<uint8_t, 200> buf_{};
    size_t rate_;
    size_t pos_ = 0;
    uint8_t ds_;
    bool squeezing_ = false;
};

inline Sponge make_sha3_256() noexcept { return Sponge(136, 0x06u); }
inline Sponge make_sha3_512() noexcept { return Sponge(72, 0x06u); }
inline Sponge make_shake128() noexcept { return Sponge(168, 0x1Fu); }
inline Sponge make_shake256() noexcept { return Sponge(136, 0x1Fu); }

inline std::array<uint8_t, 32> sha3_256(const uint8_t* data, size_t len) noexcept {
    auto sp = make_sha3_256();
    sp.absorb(data, len);
    std::array<uint8_t, 32> out{};
    sp.squeeze(out.data(), 32);
    return out;
}

inline std::array<uint8_t, 64> sha3_512(const uint8_t* data, size_t len) noexcept {
    auto sp = make_sha3_512();
    sp.absorb(data, len);
    std::array<uint8_t, 64> out{};
    sp.squeeze(out.data(), 64);
    return out;
}

inline void shake256_once(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_len) noexcept {
    auto sp = make_shake256();
    sp.absorb(in, in_len);
    sp.squeeze(out, out_len);
}

}  // namespace trinity::keccak
