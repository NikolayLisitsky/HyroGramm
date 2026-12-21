#pragma once

#include "KeyDerivation.h"

#include <cstddef>
#include <cstdint>
#include <span>

namespace hyro::crypto {

struct DhKeyPair {
    Bytes private_key;
    Bytes public_key;
};

class DiffieHellman final {
public:
    static constexpr std::size_t public_key_size = 384;
    static constexpr std::size_t private_key_size = 40;

    [[nodiscard]] static DhKeyPair generate_key_pair();
    [[nodiscard]] static Bytes compute_public_key(std::span<const std::uint8_t> private_key);
    [[nodiscard]] static bool validate_public_key(std::span<const std::uint8_t> public_key);
    [[nodiscard]] static Bytes compute_shared_secret(std::span<const std::uint8_t> private_key, std::span<const std::uint8_t> peer_public_key);

    [[nodiscard]] static Bytes derive_session_key(
        std::span<const std::uint8_t> private_key,
        std::span<const std::uint8_t> own_public_key,
        std::span<const std::uint8_t> peer_public_key,
        std::span<const std::uint8_t> session_context,
        std::size_t key_size);
};

}
