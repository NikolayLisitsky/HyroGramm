#include "KeyDerivation.h"
#include "SecureMessage.h"

#include <array>
#include <algorithm>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

using hyro::crypto::Bytes;
using hyro::crypto::pbkdf2_hmac_sha256;

static std::string hex(const Bytes& bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (const auto byte : bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
    }
    return result;
}

static bool vector(std::string_view pw, std::string_view salt,
                   std::uint32_t iterations, std::string_view expected) {
    const auto asBytes = [](std::string_view s) {
        return std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
    };
    const auto result = pbkdf2_hmac_sha256(asBytes(pw), asBytes(salt),
                                           iterations, expected.size()/2);
    return hex(result) == expected;
}

int main() {
    if (!vector("password", "salt", 1,
                "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b") ||
        !vector("password", "salt", 2,
                "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43") ||
        !vector("password", "salt", 4096,
                "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")) {
        std::cerr << "FAILED: PBKDF2-SHA256 reference vector\n";
        return 1;
    }
    try {
        const std::array<std::uint8_t,1> p{0};
        (void)pbkdf2_hmac_sha256(p, p, 0, 32);
        std::cerr << "FAILED: PBKDF2 invalid iteration count accepted\n";
        return 1;
    } catch (const std::invalid_argument&) {}
    // Local-history transport: own Camellia-CTR authenticated with own HMAC.
    // Fresh salts/IVs must produce distinct packets; corruption/wrong AAD fails.
    const std::array<std::uint8_t,32> key = { 1, 2, 3, 4 };
    const std::array<std::uint8_t,17> aad = {'H','y','r','o','G','r','a','m','m','/','l','o','c','a','l','/','2'};
    const hyro::crypto::MessageOptions options{
        hyro::crypto::CipherId::Camellia, encryptionMethods::CTR, paddingMethods::PKCS7
    };
    Bytes payload(1024 * 1024 + 33, 0);
    for (std::size_t i = 0; i < payload.size(); i += 7) payload[i] = std::uint8_t(i % 251);
    auto sealed = hyro::crypto::SecureMessage::seal(payload, key, options, aad);
    const auto samePlain = hyro::crypto::SecureMessage::open(sealed, key, aad);
    if (samePlain.plaintext != payload ||
        samePlain.options.cipher != hyro::crypto::CipherId::Camellia ||
        samePlain.options.mode != encryptionMethods::CTR) {
        std::cerr << "FAILED: project Camellia/CTR/HMAC local encryption roundtrip\n";
        return 1;
    }
    const auto next = hyro::crypto::SecureMessage::seal(payload, key, options, aad);
    if (next == sealed) { std::cerr << "FAILED: repeated local packet\n"; return 1; }
    sealed[100] ^= 1;
    bool rejectedTamper = false, rejectedAAD = false;
    try { (void)hyro::crypto::SecureMessage::open(sealed, key, aad); }
    catch (const std::exception&) { rejectedTamper = true; }
    try { (void)hyro::crypto::SecureMessage::open(next, key); }
    catch (const std::exception&) { rejectedAAD = true; }
    if (!rejectedTamper || !rejectedAAD) {
        std::cerr << "FAILED: authentication bypass\n";
        return 1;
    }
    std::cout << "Own PBKDF2 vectors and authenticated Camellia/CTR storage: PASS\n";
    return 0;
}
