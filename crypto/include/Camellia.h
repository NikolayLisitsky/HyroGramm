#pragma once

#include "SymmetricContext.h"

#include <array>
#include <cstddef>
#include <cstdint>

class Camellia final : public SymmetricAlgorithm {
public:
    void set_key(INFO_SPAN key) override;
    [[nodiscard]] INFO encrypt(INFO_SPAN block) const override;
    [[nodiscard]] INFO decrypt(INFO_SPAN block) const override;
    [[nodiscard]] std::size_t get_block_size() const noexcept override { return 16; }

private:
    [[nodiscard]] INFO crypt(INFO_SPAN block, bool decryption) const;

    std::array<std::uint64_t, 24> round_keys_{};
    std::array<std::uint64_t, 6> fl_keys_{};
    std::array<std::uint64_t, 4> whitening_keys_{};
    std::size_t rounds_ = 0;
};
