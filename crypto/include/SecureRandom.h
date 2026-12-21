#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace hyro::crypto {

void secure_random_bytes(std::span<std::uint8_t> output);
[[nodiscard]] std::vector<std::uint8_t> secure_random(std::size_t size);

}
