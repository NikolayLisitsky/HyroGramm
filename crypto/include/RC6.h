#pragma once

#include "SymmetricContext.h"

#include <array>
#include <cstddef>
#include <cstdint>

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
