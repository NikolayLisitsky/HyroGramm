#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace hyro::crypto {

using Bytes = std::vector<std::uint8_t>;
using Sha256Digest = std::array<std::uint8_t, 32>;

// SHA-256 and HMAC/HKDF-SHA256 are implemented in this project (RFC 6234 / RFC 5869).
[[nodiscard]] Sha256Digest sha256(std::span<const std::uint8_t> message);
[[nodiscard]] Sha256Digest hmac_sha256(std::span<const std::uint8_t> key,
                                       std::span<const std::uint8_t> message);
[[nodiscard]] Bytes hkdf_sha256(std::span<const std::uint8_t> ikm,
                                std::span<const std::uint8_t> salt,
                                std::span<const std::uint8_t> info,
                                std::size_t output_size);

} // namespace hyro::crypto
