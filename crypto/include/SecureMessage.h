#pragma once

#include "KeyDerivation.h"
#include "SymmetricContext.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>

namespace hyro::crypto {

// Public alias for progress-aware authenticated packet operations.
using BlockProgress = ::BlockProgress;

enum class CipherId : std::uint8_t { Camellia = 1, RC6 = 2 };

struct MessageOptions {
    CipherId cipher = CipherId::Camellia;
    encryptionMethods mode = encryptionMethods::CBC;
    paddingMethods padding = paddingMethods::PKCS7;
};

struct OpenedMessage {
    Bytes plaintext;
    MessageOptions options;
};

// Versioned, authenticated binary packet for a single text message or file fragment.
// Encrypt-then-MAC: HMAC-SHA256 authenticates the entire header, ciphertext and
// caller-supplied associated_data before decryption or padding inspection.
// Different per-packet encryption/MAC keys come from HKDF(session_key, random salt).
// The session key MUST come from an authenticated key agreement for real deployment.
class SecureMessage {
public:
    static constexpr std::size_t header_size = 57;
    static constexpr std::size_t tag_size = 32;
    static constexpr std::size_t max_plaintext_size = 51 * 1024 * 1024;

    [[nodiscard]] static Bytes seal(std::span<const std::uint8_t> plaintext,
                                    std::span<const std::uint8_t> session_key,
                                    MessageOptions options,
                                    std::span<const std::uint8_t> associated_data = {},
                                    BlockProgress progress = {});
    [[nodiscard]] static OpenedMessage open(std::span<const std::uint8_t> packet,
                                            std::span<const std::uint8_t> session_key,
                                            std::span<const std::uint8_t> associated_data = {},
                                            BlockProgress progress = {});
};

} // namespace hyro::crypto
