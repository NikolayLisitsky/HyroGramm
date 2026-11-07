#include "KeyDerivation.h"

#include <algorithm>
#include <array>
#include <bit>
#include <limits>
#include <stdexcept>

namespace hyro::crypto {
namespace {

constexpr std::array<std::uint32_t, 64> K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

using State = std::array<std::uint32_t, 8>;

void process_block(State& s, const std::uint8_t* b) {
    std::array<std::uint32_t, 64> w{};
    for (std::size_t i = 0; i < 16; ++i) {
        const auto j = i * 4;
        w[i] = (std::uint32_t(b[j]) << 24) |
               (std::uint32_t(b[j + 1]) << 16) |
               (std::uint32_t(b[j + 2]) << 8) | std::uint32_t(b[j + 3]);
    }
    for (std::size_t i = 16; i < 64; ++i) {
        const auto a = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const auto b0 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + a + w[i - 7] + b0;
    }
    auto [a, b0, c, d, e, f, g, h] = s;
    for (std::size_t i = 0; i < 64; ++i) {
        const auto s1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
        const auto ch = (e & f) ^ (~e & g);
        const auto temp1 = h + s1 + ch + K[i] + w[i];
        const auto s0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
        const auto maj = (a & b0) ^ (a & c) ^ (b0 & c);
        const auto temp2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b0;
        b0 = a;
        a = temp1 + temp2;
    }
    s[0] += a; s[1] += b0; s[2] += c; s[3] += d;
    s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

} // namespace

Sha256Digest sha256(std::span<const std::uint8_t> message) {
    if (message.size() > std::numeric_limits<std::uint64_t>::max() / 8) {
        throw std::length_error("SHA-256 input too long");
    }
    State state = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::size_t offset = 0;
    while (message.size() - offset >= 64) {
        process_block(state, message.data() + offset);
        offset += 64;
    }

    std::array<std::uint8_t, 128> last{};
    const auto leftover = message.size() - offset;
    std::copy(message.begin() + static_cast<std::ptrdiff_t>(offset), message.end(), last.begin());
    last[leftover] = 0x80;
    const auto final_size = leftover < 56 ? 64 : 128;
    const std::uint64_t bits = static_cast<std::uint64_t>(message.size()) * 8;
    for (std::size_t i = 0; i < 8; ++i) {
        last[final_size - 8 + i] = static_cast<std::uint8_t>(bits >> (56 - 8 * i));
    }
    process_block(state, last.data());
    if (final_size == 128) process_block(state, last.data() + 64);
    Sha256Digest digest{};
    for (std::size_t i = 0; i < 8; ++i) {
        for (std::size_t j = 0; j < 4; ++j) {
            digest[i * 4 + j] = static_cast<std::uint8_t>(state[i] >> (24 - 8 * j));
        }
    }
    return digest;
}

Sha256Digest hmac_sha256(std::span<const std::uint8_t> key,
                         std::span<const std::uint8_t> message) {
    std::array<std::uint8_t, 64> normalized{};
    if (key.size() > 64) {
        const auto digest = sha256(key);
        std::copy(digest.begin(), digest.end(), normalized.begin());
    } else {
        std::copy(key.begin(), key.end(), normalized.begin());
    }
    Bytes inner;
    inner.reserve(64 + message.size());
    for (auto c : normalized) inner.push_back(c ^ 0x36);
    inner.insert(inner.end(), message.begin(), message.end());
    const auto inner_hash = sha256(inner);
    Bytes outer;
    outer.reserve(64 + 32);
    for (auto c : normalized) outer.push_back(c ^ 0x5c);
    outer.insert(outer.end(), inner_hash.begin(), inner_hash.end());
    const auto result = sha256(outer);
    std::fill(normalized.begin(), normalized.end(), 0);
    std::fill(inner.begin(), inner.end(), 0);
    std::fill(outer.begin(), outer.end(), 0);
    return result;
}

void secure_erase(void* data, std::size_t size) noexcept {
    volatile auto* bytes = static_cast<volatile std::uint8_t*>(data);
    while (size-- != 0) *bytes++ = 0;
}

Bytes pbkdf2_hmac_sha256(std::span<const std::uint8_t> password,
                         std::span<const std::uint8_t> salt,
                         std::uint32_t iterations,
                         std::size_t output_size) {
    if (iterations == 0 || output_size == 0 || output_size > 1024)
        throw std::invalid_argument("Invalid PBKDF2 parameters");
    constexpr std::size_t digest_size = 32;
    Bytes derived;
    derived.reserve(output_size);
    Bytes input(salt.begin(), salt.end());
    input.resize(salt.size() + 4);
    for (std::uint64_t block = 1; derived.size() < output_size; ++block) {
        if (block > 0xffffffffULL) throw std::length_error("PBKDF2 output too long");
        for (unsigned i = 0; i < 4; ++i)
            input[salt.size() + i] = static_cast<std::uint8_t>(block >> (24 - 8 * i));
        auto u = hmac_sha256(password, input);
        auto t = u;
        for (std::uint32_t i = 1; i < iterations; ++i) {
            u = hmac_sha256(password, u);
            for (std::size_t j = 0; j < digest_size; ++j) t[j] ^= u[j];
        }
        const auto count = std::min(output_size - derived.size(), digest_size);
        derived.insert(derived.end(), t.begin(), t.begin() + static_cast<std::ptrdiff_t>(count));
        secure_erase(u.data(), u.size());
        secure_erase(t.data(), t.size());
    }
    secure_erase(input.data(), input.size());
    return derived;
}

Bytes hkdf_sha256(std::span<const std::uint8_t> ikm,
                  std::span<const std::uint8_t> salt,
                  std::span<const std::uint8_t> info,
                  std::size_t output_size) {
    if (output_size > 255 * 32) throw std::invalid_argument("HKDF output too long");
    const std::array<std::uint8_t, 32> default_salt{};
    const auto prk = hmac_sha256(salt.empty() ? std::span<const std::uint8_t>(default_salt) : salt, ikm);
    Bytes okm;
    okm.reserve(output_size);
    Bytes previous;
    for (std::size_t counter = 1; okm.size() < output_size; ++counter) {
        Bytes input;
        input.reserve(previous.size() + info.size() + 1);
        input.insert(input.end(), previous.begin(), previous.end());
        input.insert(input.end(), info.begin(), info.end());
        input.push_back(static_cast<std::uint8_t>(counter));
        const auto block = hmac_sha256(prk, input);
        std::fill(previous.begin(), previous.end(), 0);
        previous.assign(block.begin(), block.end());
        const auto n = std::min<std::size_t>(output_size - okm.size(), block.size());
        okm.insert(okm.end(), block.begin(), block.begin() + static_cast<std::ptrdiff_t>(n));
        std::fill(input.begin(), input.end(), 0);
    }
    std::fill(previous.begin(), previous.end(), 0);
    return okm;
}

} // namespace hyro::crypto
