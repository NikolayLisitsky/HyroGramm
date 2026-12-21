#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace hyro::crypto {

using Bytes = std::vector<std::uint8_t>;
using Sha256Digest = std::array<std::uint8_t, 32>;

[[nodiscard]] Sha256Digest sha256(std::span<const std::uint8_t> message);
[[nodiscard]] Sha256Digest hmac_sha256(std::span<const std::uint8_t> key,
                                       std::span<const std::uint8_t> message);
[[nodiscard]] Bytes pbkdf2_hmac_sha256(std::span<const std::uint8_t> password,
                                       std::span<const std::uint8_t> salt,
                                       std::uint32_t iterations,
                                       std::size_t output_size);

void secure_erase(void* data, std::size_t size) noexcept;

[[nodiscard]] Bytes hkdf_sha256(std::span<const std::uint8_t> ikm,
                                std::span<const std::uint8_t> salt,
                                std::span<const std::uint8_t> info,
                                std::size_t output_size);

}
