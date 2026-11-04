#include "Camellia.h"

#include <array>
#include <bit>
#include <cstdint>
#include <stdexcept>

namespace {

using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

struct U128 {
    u64 hi = 0;
    u64 lo = 0;
};

constexpr U128 xor_128(U128 a, U128 b) noexcept {
    return {a.hi ^ b.hi, a.lo ^ b.lo};
}

// Rotate a 128-bit pair in big-endian bit order. Avoid shifting by 64.
constexpr U128 rotl_128(U128 v, unsigned n) noexcept {
    n %= 128;
    if (n == 0) return v;
    if (n == 64) return {v.lo, v.hi};
    if (n < 64) {
        return {(v.hi << n) | (v.lo >> (64 - n)),
                (v.lo << n) | (v.hi >> (64 - n))};
    }
    n -= 64;
    return {(v.lo << n) | (v.hi >> (64 - n)),
            (v.hi << n) | (v.lo >> (64 - n))};
}

u64 read64(INFO_SPAN bytes, std::size_t pos) {
    u64 result = 0;
    for (std::size_t i = 0; i != 8; ++i) {
        result = (result << 8) | bytes[pos + i];
    }
    return result;
}

void write64(INFO& bytes, std::size_t pos, u64 v) {
    for (unsigned i = 0; i < 8; ++i) {
        bytes[pos + 7 - i] = static_cast<BYTE>(v);
        v >>= 8;
    }
}

constexpr std::array<u8, 256> SBOX1 = {
    112,130,44,236,179,39,192,229,228,133,87,53,234,12,174,65,
    35,239,107,147,69,25,165,33,237,14,79,78,29,101,146,189,
    134,184,175,143,124,235,31,206,62,48,220,95,94,197,11,26,
    166,225,57,202,213,71,93,61,217,1,90,214,81,86,108,77,
    139,13,154,102,251,204,176,45,116,18,43,32,240,177,132,153,
    223,76,203,194,52,126,118,5,109,183,169,49,209,23,4,215,
    20,88,58,97,222,27,17,28,50,15,156,22,83,24,242,34,
    254,68,207,178,195,181,122,145,36,8,232,168,96,252,105,80,
    170,208,160,125,161,137,98,151,84,91,30,149,224,255,100,210,
    16,196,0,72,163,247,117,219,138,3,230,218,9,63,221,148,
    135,92,131,2,205,74,144,51,115,103,246,243,157,127,191,226,
    82,155,216,38,200,55,198,59,129,150,111,75,19,190,99,46,
    233,121,167,140,159,110,188,142,41,245,249,182,47,253,180,89,
    120,152,6,106,231,70,113,186,212,37,171,66,136,162,141,250,
    114,7,185,85,248,238,172,10,54,73,42,104,60,56,241,164,
    64,40,211,123,187,201,67,193,21,227,173,244,119,199,128,158
};

constexpr u8 rotl8(u8 value, unsigned n) noexcept {
    return static_cast<u8>((static_cast<unsigned>(value) << n) |
                           (static_cast<unsigned>(value) >> (8 - n)));
}

// RFC 3713, 2.4.1: substitution SBOX1..4 followed by P diffusion.
u64 camellia_f(u64 input, u64 subkey) noexcept {
    const u64 x = input ^ subkey;
    const u8 a = static_cast<u8>(x >> 56);
    const u8 b = static_cast<u8>(x >> 48);
    const u8 c = static_cast<u8>(x >> 40);
    const u8 d = static_cast<u8>(x >> 32);
    const u8 e = static_cast<u8>(x >> 24);
    const u8 f = static_cast<u8>(x >> 16);
    const u8 g = static_cast<u8>(x >> 8);
    const u8 h = static_cast<u8>(x);

    const u8 t1 = SBOX1[a];
    const u8 t2 = rotl8(SBOX1[b], 1);
    const u8 t3 = rotl8(SBOX1[c], 7);
    const u8 t4 = SBOX1[rotl8(d, 1)];
    const u8 t5 = rotl8(SBOX1[e], 1);
    const u8 t6 = rotl8(SBOX1[f], 7);
    const u8 t7 = SBOX1[rotl8(g, 1)];
    const u8 t8 = SBOX1[h];

    const u8 y1 = t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8;
    const u8 y2 = t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8;
    const u8 y3 = t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8;
    const u8 y4 = t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7;
    const u8 y5 = t1 ^ t2 ^ t6 ^ t7 ^ t8;
    const u8 y6 = t2 ^ t3 ^ t5 ^ t7 ^ t8;
    const u8 y7 = t3 ^ t4 ^ t5 ^ t6 ^ t8;
    const u8 y8 = t1 ^ t4 ^ t5 ^ t6 ^ t7;

    return (u64{y1} << 56) | (u64{y2} << 48) |
           (u64{y3} << 40) | (u64{y4} << 32) |
           (u64{y5} << 24) | (u64{y6} << 16) |
           (u64{y7} << 8)  | u64{y8};
}

// RFC 3713, 2.4.2: complementary FL and FLINV functions.
u64 camellia_fl(u64 x, u64 k) noexcept {
    u32 x1 = static_cast<u32>(x >> 32);
    u32 x2 = static_cast<u32>(x);
    const u32 k1 = static_cast<u32>(k >> 32);
    const u32 k2 = static_cast<u32>(k);
    x2 ^= std::rotl(x1 & k1, 1);
    x1 ^= (x2 | k2);
    return (u64{x1} << 32) | x2;
}

u64 camellia_flinv(u64 x, u64 k) noexcept {
    u32 x1 = static_cast<u32>(x >> 32);
    u32 x2 = static_cast<u32>(x);
    const u32 k1 = static_cast<u32>(k >> 32);
    const u32 k2 = static_cast<u32>(k);
    x1 ^= (x2 | k2);
    x2 ^= std::rotl(x1 & k1, 1);
    return (u64{x1} << 32) | x2;
}

constexpr u64 SIGMA1 = 0xA09E667F3BCC908BULL;
constexpr u64 SIGMA2 = 0xB67AE8584CAA73B2ULL;
constexpr u64 SIGMA3 = 0xC6EF372FE94F82BEULL;
constexpr u64 SIGMA4 = 0x54FF53A5F1D36F1CULL;
constexpr u64 SIGMA5 = 0x10E527FADE682D1DULL;
constexpr u64 SIGMA6 = 0xB05688C2B3E6C1FDULL;

} // namespace

void Camellia::set_key(INFO_SPAN key) {
    if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
        throw std::invalid_argument("Camellia key must be 16, 24 or 32 bytes");
    }

    const U128 kl{read64(key, 0), read64(key, 8)};
    U128 kr{};
    if (key.size() == 24) {
        const u64 suffix = read64(key, 16);
        kr = {suffix, ~suffix};
    } else if (key.size() == 32) {
        kr = {read64(key, 16), read64(key, 24)};
    }

    // KA and KB are the intermediate 128-bit keys of RFC 3713 section 2.2.
    U128 d = xor_128(kl, kr);
    d.lo ^= camellia_f(d.hi, SIGMA1);
    d.hi ^= camellia_f(d.lo, SIGMA2);
    d = xor_128(d, kl);
    d.lo ^= camellia_f(d.hi, SIGMA3);
    d.hi ^= camellia_f(d.lo, SIGMA4);
    const U128 ka = d;

    d = xor_128(ka, kr);
    d.lo ^= camellia_f(d.hi, SIGMA5);
    d.hi ^= camellia_f(d.lo, SIGMA6);
    const U128 kb = d;

    // RFC 3713 key schedule tables, using 0-based array positions.
    const auto H = [](U128 v, unsigned shift) { return rotl_128(v, shift).hi; };
    const auto L = [](U128 v, unsigned shift) { return rotl_128(v, shift).lo; };

    std::array<u64, 4> kw{};
    std::array<u64, 24> k{};
    std::array<u64, 6> ke{};
    kw[0] = kl.hi;
    kw[1] = kl.lo;

    if (key.size() == 16) {
        k[0] = ka.hi;    k[1] = ka.lo;
        k[2] = H(kl,15);k[3] = L(kl,15);
        k[4] = H(ka,15);k[5] = L(ka,15);
        ke[0]= H(ka,30);ke[1]= L(ka,30);
        k[6] = H(kl,45);k[7] = L(kl,45);
        k[8] = H(ka,45);k[9] = L(kl,60);
        k[10]= H(ka,60);k[11]= L(ka,60);
        ke[2]= H(kl,77);ke[3]= L(kl,77);
        k[12]= H(kl,94);k[13]= L(kl,94);
        k[14]= H(ka,94);k[15]= L(ka,94);
        k[16]= H(kl,111);k[17]= L(kl,111);
        kw[2]= H(ka,111);kw[3]= L(ka,111);
    } else {
        k[0] = kb.hi;    k[1] = kb.lo;
        k[2] = H(kr,15);k[3] = L(kr,15);
        k[4] = H(ka,15);k[5] = L(ka,15);
        ke[0]= H(kr,30);ke[1]= L(kr,30);
        k[6] = H(kb,30);k[7] = L(kb,30);
        k[8] = H(kl,45);k[9] = L(kl,45);
        k[10]= H(ka,45);k[11]= L(ka,45);
        ke[2]= H(kl,60);ke[3]= L(kl,60);
        k[12]= H(kr,60);k[13]= L(kr,60);
        k[14]= H(kb,60);k[15]= L(kb,60);
        k[16]= H(kl,77);k[17]= L(kl,77);
        ke[4]= H(ka,77);ke[5]= L(ka,77);
        k[18]= H(kr,94);k[19]= L(kr,94);
        k[20]= H(ka,94);k[21]= L(ka,94);
        k[22]= H(kl,111);k[23]= L(kl,111);
        kw[2]= H(kb,111);kw[3]= L(kb,111);
    }
    // Commit the complete schedule only after the key has been validated.
    whitening_keys_ = kw;
    round_keys_ = k;
    fl_keys_ = ke;
    rounds_ = key.size() == 16 ? 18 : 24;
}

INFO Camellia::crypt(INFO_SPAN block, bool decryption) const {
    if (rounds_ == 0) {
        throw std::logic_error("Camellia key has not been set");
    }
    if (block.size() != get_block_size()) {
        throw std::invalid_argument("Camellia block must be exactly 16 bytes");
    }

    u64 d1;
    u64 d2;
    if (!decryption) {
        d1 = read64(block, 0) ^ whitening_keys_[0];
        d2 = read64(block, 8) ^ whitening_keys_[1];
        for (std::size_t i = 0; i < rounds_; ++i) {
            if ((i % 2) == 0) d2 ^= camellia_f(d1, round_keys_[i]);
            else              d1 ^= camellia_f(d2, round_keys_[i]);
            if (((i + 1) % 6) == 0 && (i + 1) < rounds_) {
                const std::size_t stage = (i + 1) / 6 - 1;
                d1 = camellia_fl(d1, fl_keys_[2 * stage]);
                d2 = camellia_flinv(d2, fl_keys_[2 * stage + 1]);
            }
        }
        // Output halves are swapped (C = D2 || D1).
        d2 ^= whitening_keys_[2];
        d1 ^= whitening_keys_[3];
        INFO result(16);
        write64(result, 0, d2);
        write64(result, 8, d1);
        return result;
    }

    // Undo final swap / output whitening, then all rounds in reverse order.
    d2 = read64(block, 0) ^ whitening_keys_[2];
    d1 = read64(block, 8) ^ whitening_keys_[3];
    for (std::size_t i = rounds_; i-- > 0;) {
        if ((i % 2) == 0) d2 ^= camellia_f(d1, round_keys_[i]);
        else              d1 ^= camellia_f(d2, round_keys_[i]);
        if (i > 0 && (i % 6) == 0) {
            const std::size_t stage = i / 6 - 1;
            d1 = camellia_flinv(d1, fl_keys_[2 * stage]);
            d2 = camellia_fl(d2, fl_keys_[2 * stage + 1]);
        }
    }
    d1 ^= whitening_keys_[0];
    d2 ^= whitening_keys_[1];
    INFO result(16);
    write64(result, 0, d1);
    write64(result, 8, d2);
    return result;
}

INFO Camellia::encrypt(INFO_SPAN block) const { return crypt(block, false); }
INFO Camellia::decrypt(INFO_SPAN block) const { return crypt(block, true); }
