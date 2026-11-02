#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace hyro::crypto {

// Operating-system cryptographically secure random number generator.
// Throws if it cannot obtain all requested bytes; never silently falls back
// to a non-cryptographic PRNG.
void secure_random_bytes(std::span<std::uint8_t> output);
[[nodiscard]] std::vector<std::uint8_t> secure_random(std::size_t size);

} // namespace hyro::crypto
