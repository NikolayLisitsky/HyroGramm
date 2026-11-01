#pragma once

#include "SymmetricContext.h"

#include <array>
#include <cstddef>
#include <cstdint>

// RC6-32/20/b from Rivest, Robshaw, Sidney & Yin, "The RC6 Block Cipher" (1998).
// AES candidate: 128-bit blocks, 20 rounds, keys of 16/24/32 bytes.
// The block cipher is implemented here directly, not through any third-party crypto library.
// Do not call set_key concurrently with encrypt/decrypt on the same object.
class RC6 final : public SymmetricAlgorithm {
public:
    void set_key(INFO_SPAN key) override;
    [[nodiscard]] INFO encrypt(INFO_SPAN block) const override;
    [[nodiscard]] INFO decrypt(INFO_SPAN block) const override;
    [[nodiscard]] std::size_t get_block_size() const noexcept override { return 16; }

private:
    static constexpr unsigned rounds_ = 20;
    static constexpr std::size_t subkey_count_ = 2 * rounds_ + 4;
    std::array<std::uint32_t, subkey_count_> subkeys_{};
    bool key_initialized_ = false;
};
