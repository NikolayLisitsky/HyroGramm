#include "RC6.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {

constexpr std::uint32_t P32 = 0xB7E15163u;
constexpr std::uint32_t Q32 = 0x9E3779B9u;

// The RC6 specification defines key and block words in little-endian order.
std::uint32_t load_le32(INFO_SPAN input, std::size_t offset) {
    return static_cast<std::uint32_t>(input[offset])
         | (static_cast<std::uint32_t>(input[offset + 1]) << 8)
         | (static_cast<std::uint32_t>(input[offset + 2]) << 16)
         | (static_cast<std::uint32_t>(input[offset + 3]) << 24);
}

void store_le32(INFO& output, std::size_t offset, std::uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) {
        output[offset + i] = static_cast<BYTE>(value >> (8u * i));
    }
}

std::uint32_t rotate_left(std::uint32_t value, std::uint32_t count) {
    return std::rotl(value, static_cast<int>(count & 31u));
}

std::uint32_t rotate_right(std::uint32_t value, std::uint32_t count) {
    return std::rotr(value, static_cast<int>(count & 31u));
}

} // namespace

void RC6::set_key(INFO_SPAN key) {
    if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
        throw std::invalid_argument("RC6 key must contain 16, 24, or 32 bytes");
    }

    const std::size_t word_count = key.size() / 4;
    std::vector<std::uint32_t> L(word_count, 0);
    for (std::size_t index = 0; index < key.size(); ++index) {
        L[index / 4] |= static_cast<std::uint32_t>(key[index]) << (8u * (index % 4));
    }

    std::array<std::uint32_t, subkey_count_> next_keys{};
    next_keys[0] = P32;
    for (std::size_t index = 1; index < next_keys.size(); ++index) {
        next_keys[index] = next_keys[index - 1] + Q32;
    }

    std::uint32_t A = 0;
    std::uint32_t B = 0;
    std::size_t i = 0;
    std::size_t j = 0;
    const std::size_t iterations = 3 * std::max(next_keys.size(), L.size());
    for (std::size_t step = 0; step < iterations; ++step) {
        A = next_keys[i] = rotate_left(next_keys[i] + A + B, 3);
        B = L[j] = rotate_left(L[j] + A + B, A + B);
        i = (i + 1) % next_keys.size();
        j = (j + 1) % L.size();
    }

    subkeys_ = next_keys;
    key_initialized_ = true;
}

INFO RC6::encrypt(INFO_SPAN block) const {
    if (!key_initialized_) throw std::logic_error("RC6 key has not been set");
    if (block.size() != get_block_size())
        throw std::invalid_argument("RC6 expects a 16-byte input block");

    std::uint32_t A = load_le32(block, 0);
    std::uint32_t B = load_le32(block, 4);
    std::uint32_t C = load_le32(block, 8);
    std::uint32_t D = load_le32(block, 12);

    B += subkeys_[0];
    D += subkeys_[1];

    for (unsigned round = 1; round <= rounds_; ++round) {
        const std::uint32_t t = rotate_left(B * (2u * B + 1u), 5);
        const std::uint32_t u = rotate_left(D * (2u * D + 1u), 5);
        A = rotate_left(A ^ t, u) + subkeys_[2 * round];
        C = rotate_left(C ^ u, t) + subkeys_[2 * round + 1];

        const std::uint32_t old_A = A;
        A = B;
        B = C;
        C = D;
        D = old_A;
    }

    A += subkeys_[2 * rounds_ + 2];
    C += subkeys_[2 * rounds_ + 3];

    INFO result(16);
    store_le32(result, 0, A);
    store_le32(result, 4, B);
    store_le32(result, 8, C);
    store_le32(result, 12, D);
    return result;
}

INFO RC6::decrypt(INFO_SPAN block) const {
    if (!key_initialized_) throw std::logic_error("RC6 key has not been set");
    if (block.size() != get_block_size())
        throw std::invalid_argument("RC6 expects a 16-byte input block");

    std::uint32_t A = load_le32(block, 0);
    std::uint32_t B = load_le32(block, 4);
    std::uint32_t C = load_le32(block, 8);
    std::uint32_t D = load_le32(block, 12);

    C -= subkeys_[2 * rounds_ + 3];
    A -= subkeys_[2 * rounds_ + 2];

    for (unsigned round = rounds_; round > 0; --round) {
        const std::uint32_t old_D = D;
        D = C;
        C = B;
        B = A;
        A = old_D;

        const std::uint32_t u = rotate_left(D * (2u * D + 1u), 5);
        const std::uint32_t t = rotate_left(B * (2u * B + 1u), 5);
        C = rotate_right(C - subkeys_[2 * round + 1], t) ^ u;
        A = rotate_right(A - subkeys_[2 * round], u) ^ t;
    }

    D -= subkeys_[1];
    B -= subkeys_[0];

    INFO result(16);
    store_le32(result, 0, A);
    store_le32(result, 4, B);
    store_le32(result, 8, C);
    store_le32(result, 12, D);
    return result;
}
