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
// RFC 8018 PBKDF2, built from the project's own SHA-256/HMAC implementation.
// Unlike Argon2id it is not memory-hard; use a unique random >=16-byte salt.
[[nodiscard]] Bytes pbkdf2_hmac_sha256(std::span<const std::uint8_t> password,
                                       std::span<const std::uint8_t> salt,
                                       std::uint32_t iterations,
                                       std::size_t output_size);

// Best-effort explicit wiping of a mutable secret buffer.
void secure_erase(void* data, std::size_t size) noexcept;

[[nodiscard]] Bytes hkdf_sha256(std::span<const std::uint8_t> ikm,
                                std::span<const std::uint8_t> salt,
                                std::span<const std::uint8_t> info,
                                std::size_t output_size);

} // namespace hyro::crypto
