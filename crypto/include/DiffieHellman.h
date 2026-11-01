#pragma once

#include "KeyDerivation.h"

#include <cstddef>
#include <cstdint>
#include <span>

namespace hyro::crypto {

struct DhKeyPair {
    Bytes private_key;  // 40 bytes. NEVER transmit or log.
    Bytes public_key;   // 384 bytes. Send to the peer through the server.
};

// Ephemeral finite-field Diffie-Hellman, named group ffdhe3072 (RFC 7919).
// Boost.Multiprecision is used only for integer arithmetic; the protocol is
// implemented here, without a third-party DH implementation.
// This educational implementation is not constant-time: do not deploy
// publicly without independent cryptographic review and authenticated exchange.
class DiffieHellman final {
public:
    static constexpr std::size_t public_key_size = 384;
    static constexpr std::size_t private_key_size = 40; // 320-bit random exponent

    [[nodiscard]] static DhKeyPair generate_key_pair();
    [[nodiscard]] static Bytes compute_public_key(std::span<const std::uint8_t> private_key);
    [[nodiscard]] static bool validate_public_key(std::span<const std::uint8_t> public_key);
    [[nodiscard]] static Bytes compute_shared_secret(
        std::span<const std::uint8_t> private_key,
        std::span<const std::uint8_t> peer_public_key);

    // session_context must be identical at both ends and should encode the
    // room ID, ordered peer identities, cipher and negotiated protocol version.
    // Reject empty context. Output is 16/24/32 bytes for Camellia or RC6.
    [[nodiscard]] static Bytes derive_session_key(
        std::span<const std::uint8_t> private_key,
        std::span<const std::uint8_t> own_public_key,
        std::span<const std::uint8_t> peer_public_key,
        std::span<const std::uint8_t> session_context,
        std::size_t key_size);
};

} // namespace hyro::crypto
