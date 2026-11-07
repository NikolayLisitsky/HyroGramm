#include "SecureMessage.h"

#include "Camellia.h"
#include "RC6.h"
#include "SecureRandom.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string_view>

namespace hyro::crypto {
namespace {

constexpr std::array<std::uint8_t, 4> MAGIC = {'H', 'Y', 'R', 'O'};
constexpr std::uint8_t VERSION = 1;
constexpr std::size_t salt_offset = 9;
constexpr std::size_t iv_offset = 25;
constexpr std::size_t plain_length_offset = 41;
constexpr std::size_t cipher_length_offset = 49;
constexpr std::size_t block_size = 16;

void require_key_size(std::size_t size) {
    if (size != 16 && size != 24 && size != 32) {
        throw std::invalid_argument("Session key must be 16, 24 or 32 bytes");
    }
}

void require_options(const MessageOptions& o) {
    if (o.cipher != CipherId::Camellia && o.cipher != CipherId::RC6) {
        throw std::invalid_argument("Invalid cipher identifier");
    }
    if (static_cast<int>(o.mode) < static_cast<int>(encryptionMethods::ECB) ||
        static_cast<int>(o.mode) > static_cast<int>(encryptionMethods::Random_Delta)) {
        throw std::invalid_argument("Invalid encryption mode identifier");
    }
    if (static_cast<int>(o.padding) < static_cast<int>(paddingMethods::Zeros) ||
        static_cast<int>(o.padding) > static_cast<int>(paddingMethods::ISO_10126)) {
        throw std::invalid_argument("Invalid padding identifier");
    }
}

void write_u64(Bytes& dst, std::uint64_t x) {
    for (int i = 7; i >= 0; --i) {
        dst.push_back(static_cast<std::uint8_t>(x >> (8 * i)));
    }
}
std::uint64_t read_u64(std::span<const std::uint8_t> src, std::size_t off) {
    if (off > src.size() || src.size() - off < 8) {
        throw std::invalid_argument("Packet missing length field");
    }
    std::uint64_t x = 0;
    for (unsigned i = 0; i < 8; ++i) x = (x << 8) | src[off + i];
    return x;
}

std::unique_ptr<SymmetricAlgorithm> make_cipher(CipherId id) {
    if (id == CipherId::Camellia) return std::make_unique<Camellia>();
    if (id == CipherId::RC6) return std::make_unique<RC6>();
    throw std::invalid_argument("Unknown cipher");
}

Bytes derive(std::span<const std::uint8_t> secret,
             std::span<const std::uint8_t> salt,
             const MessageOptions& options,
             std::size_t length,
             std::string_view label) {
    Bytes context{'H','y','r','o','G','r','a','m','m','/', 'v','1','/'};
    context.insert(context.end(), label.begin(), label.end());
    context.push_back(static_cast<std::uint8_t>(options.cipher));
    context.push_back(static_cast<std::uint8_t>(options.mode));
    context.push_back(static_cast<std::uint8_t>(options.padding));
    context.push_back(static_cast<std::uint8_t>(secret.size()));
    return hkdf_sha256(secret, salt, context, length);
}

Bytes create_mac_input(std::span<const std::uint8_t> body,
                       std::span<const std::uint8_t> aad) {
    // Fixed-length fields + authenticated ciphertext; AAD is length-delimited.
    Bytes result;
    result.reserve(body.size() + 8 + aad.size());
    result.insert(result.end(), body.begin(), body.end());
    write_u64(result, static_cast<std::uint64_t>(aad.size()));
    result.insert(result.end(), aad.begin(), aad.end());
    return result;
}

bool ct_equal(std::span<const std::uint8_t> lhs,
              std::span<const std::uint8_t> rhs) {
    if (lhs.size() != rhs.size()) return false;
    unsigned diff = 0;
    for (std::size_t i = 0; i < lhs.size(); ++i) diff |= lhs[i] ^ rhs[i];
    return diff == 0;
}

std::unique_ptr<PaddingMethod> make_padding(paddingMethods method) {
    switch (method) {
        case paddingMethods::Zeros: return std::make_unique<ZerosPadding>(block_size);
        case paddingMethods::ANSI_X_923: return std::make_unique<ANSIX923Padding>(block_size);
        case paddingMethods::PKCS7: return std::make_unique<PKCS7Padding>(block_size);
        case paddingMethods::ISO_10126: return std::make_unique<ISO10126Padding>(block_size);
    }
    throw std::invalid_argument("Unknown padding");
}

Bytes remove_exact_padding(std::span<const std::uint8_t> padded,
                           paddingMethods method,
                           std::size_t expected_size) {
    if (method == paddingMethods::Zeros) {
        return ZerosPadding(block_size).remove_padding_exact(padded, expected_size);
    }
    const auto padding = make_padding(method);
    Bytes plaintext = padding->remove_padding(padded);
    if (plaintext.size() != expected_size) {
        throw std::runtime_error("Authenticated plaintext size mismatch");
    }
    return plaintext;
}

void require_message_length(std::size_t n) {
    if (n > SecureMessage::max_plaintext_size) {
        throw std::length_error("Packet plaintext exceeds 51 MiB.");
    }
}

} // namespace

Bytes SecureMessage::seal(std::span<const std::uint8_t> plaintext,
                          std::span<const std::uint8_t> session_key,
                          MessageOptions options,
                          std::span<const std::uint8_t> associated_data,
                          BlockProgress progress) {
    require_options(options);
    require_key_size(session_key.size());
    require_message_length(plaintext.size());
    if (associated_data.size() > 65536) {
        throw std::invalid_argument("Associated data must not exceed 64 KiB");
    }

    const auto salt = secure_random(16);
    Bytes iv(16, 0);
    if (options.mode != encryptionMethods::ECB) {
        iv = secure_random(16);
        if (options.mode == encryptionMethods::CTR) {
            // 96-bit per-packet random prefix, 32-bit counter starts at zero.
            std::fill(iv.end() - 4, iv.end(), 0);
        }
        if (options.mode == encryptionMethods::Random_Delta &&
            std::all_of(iv.begin() + 8, iv.end(), [](auto b) { return b == 0; })) {
            iv.back() = 1;
        }
    }
    const auto enc_key = derive(session_key, salt, options, session_key.size(), "enc/");
    const auto mac_key = derive(session_key, salt, options, 32, "mac/");
    auto cipher = make_cipher(options.cipher);
    auto context = SymmetricEncryptingContext(options.mode, options.padding, enc_key,
                        std::shared_ptr<SymmetricAlgorithm>(std::move(cipher)),
                        options.mode == encryptionMethods::ECB ? std::nullopt
                                                               : std::optional<INFO>(iv));
    const auto padding = make_padding(options.padding);
    const Bytes padded = padding->make_padding(plaintext);
    const Bytes ciphertext = context.encrypt_aligned_blocks(padded, std::move(progress));

    Bytes packet;
    packet.reserve(header_size + ciphertext.size() + tag_size);
    packet.insert(packet.end(), MAGIC.begin(), MAGIC.end());
    packet.push_back(VERSION);
    packet.push_back(static_cast<std::uint8_t>(options.cipher));
    packet.push_back(static_cast<std::uint8_t>(options.mode));
    packet.push_back(static_cast<std::uint8_t>(options.padding));
    packet.push_back(static_cast<std::uint8_t>(session_key.size()));
    packet.insert(packet.end(), salt.begin(), salt.end());
    packet.insert(packet.end(), iv.begin(), iv.end());
    write_u64(packet, static_cast<std::uint64_t>(plaintext.size()));
    write_u64(packet, static_cast<std::uint64_t>(ciphertext.size()));
    if (packet.size() != header_size) throw std::logic_error("Packet header size mismatch");
    packet.insert(packet.end(), ciphertext.begin(), ciphertext.end());
    const Bytes mac_input = create_mac_input(packet, associated_data);
    const auto tag = hmac_sha256(mac_key, mac_input);
    packet.insert(packet.end(), tag.begin(), tag.end());
    return packet;
}

OpenedMessage SecureMessage::open(std::span<const std::uint8_t> packet,
                                  std::span<const std::uint8_t> session_key,
                                  std::span<const std::uint8_t> associated_data,
                                  BlockProgress progress) {
    require_key_size(session_key.size());
    if (associated_data.size() > 65536 || packet.size() < header_size + tag_size + block_size) {
        throw std::invalid_argument("Invalid authenticated packet size");
    }
    if (!std::equal(MAGIC.begin(), MAGIC.end(), packet.begin()) || packet[4] != VERSION) {
        throw std::invalid_argument("Unrecognized packet format/version");
    }
    MessageOptions options{
        static_cast<CipherId>(packet[5]),
        static_cast<encryptionMethods>(packet[6]),
        static_cast<paddingMethods>(packet[7])
    };
    require_options(options);
    if (packet[8] != session_key.size()) {
        throw std::invalid_argument("Session key length does not match packet");
    }
    const auto original_len = read_u64(packet, plain_length_offset);
    const auto cipher_len = read_u64(packet, cipher_length_offset);
    if (original_len > max_plaintext_size ||
        cipher_len == 0 || cipher_len > max_plaintext_size + block_size ||
        cipher_len % block_size != 0 ||
        cipher_len != static_cast<std::uint64_t>(packet.size() - header_size - tag_size) ||
        cipher_len - original_len < 1 || cipher_len - original_len > block_size) {
        throw std::invalid_argument("Invalid encrypted packet lengths");
    }
    if (options.mode == encryptionMethods::ECB &&
        !std::all_of(packet.begin() + static_cast<std::ptrdiff_t>(iv_offset),
                     packet.begin() + static_cast<std::ptrdiff_t>(iv_offset + 16),
                     [](auto b) { return b == 0; })) {
        throw std::invalid_argument("ECB packet must not contain an IV");
    }
    if (options.mode == encryptionMethods::CTR &&
        !std::all_of(packet.begin() + static_cast<std::ptrdiff_t>(iv_offset + 12),
                     packet.begin() + static_cast<std::ptrdiff_t>(iv_offset + 16),
                     [](auto b) { return b == 0; })) {
        throw std::invalid_argument("Invalid CTR initial counter");
    }

    const std::span<const std::uint8_t> salt(packet.data() + salt_offset, 16);
    const std::span<const std::uint8_t> iv(packet.data() + iv_offset, 16);
    const auto mac_key = derive(session_key, salt, options, 32, "mac/");
    const auto body = packet.first(packet.size() - tag_size);
    const auto mac_input = create_mac_input(body, associated_data);
    const auto expected_tag = hmac_sha256(mac_key, mac_input);
    const auto tag = packet.last(tag_size);
    if (!ct_equal(expected_tag, tag)) {
        // Always reject before decrypting; prevents padding-oracle behaviour.
        throw std::runtime_error("Authentication failed: invalid HMAC or associated data");
    }

    const auto enc_key = derive(session_key, salt, options, session_key.size(), "enc/");
    auto cipher = make_cipher(options.cipher);
    auto context = SymmetricEncryptingContext(options.mode, options.padding, enc_key,
                        std::shared_ptr<SymmetricAlgorithm>(std::move(cipher)),
                        options.mode == encryptionMethods::ECB ? std::nullopt
                                                               : std::optional<INFO>(Bytes(iv.begin(), iv.end())));
    const auto ciphertext = packet.subspan(header_size, static_cast<std::size_t>(cipher_len));
    const auto padded = context.decrypt_aligned_blocks(ciphertext, std::move(progress));
    const auto plaintext = remove_exact_padding(padded, options.padding,
                                                static_cast<std::size_t>(original_len));
    return {plaintext, options};
}

} // namespace hyro::crypto
