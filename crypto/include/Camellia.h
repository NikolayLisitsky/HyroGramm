#pragma once

#include "SymmetricContext.h"

#include <array>
#include <cstddef>
#include <cstdint>

// Camellia block cipher (RFC 3713), implemented without external crypto libraries.
// 128-bit block; accepts 128-, 192- and 256-bit keys.
// As with SymmetricAlgorithm, do not call set_key concurrently with encrypt/decrypt.
class Camellia final : public SymmetricAlgorithm {
public:
    void set_key(INFO_SPAN key) override;
    [[nodiscard]] INFO encrypt(INFO_SPAN block) const override;
    [[nodiscard]] INFO decrypt(INFO_SPAN block) const override;
    [[nodiscard]] std::size_t get_block_size() const noexcept override { return 16; }

private:
    [[nodiscard]] INFO crypt(INFO_SPAN block, bool decryption) const;

    // 64-bit round keys (18 for 128-bit keys, 24 otherwise).
    std::array<std::uint64_t, 24> round_keys_{};
    // FL / FLINV keys (four for 128-bit keys, six otherwise).
    std::array<std::uint64_t, 6> fl_keys_{};
    // Input whitening [0,1], output whitening [2,3].
    std::array<std::uint64_t, 4> whitening_keys_{};
    std::size_t rounds_ = 0;
};
