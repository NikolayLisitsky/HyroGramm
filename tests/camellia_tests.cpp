#include "Camellia.h"
#include "SymmetricContext.h"

#include <array>
#include <cstdint>
#include <exception>
#include <iostream>
#include <memory>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

void expect(bool condition, const std::string& label) {
    if (!condition) throw std::runtime_error(label);
}

template <typename Fn>
void expect_throw(Fn&& fn, const std::string& label) {
    try { fn(); } catch (const std::exception&) { return; }
    throw std::runtime_error(label);
}

INFO hex_bytes(std::string_view hex) {
    if (hex.size() % 2 != 0) throw std::invalid_argument("Odd hex string");
    auto digit = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw std::invalid_argument("Invalid hex digit");
    };
    INFO out(hex.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<BYTE>((digit(hex[i * 2]) << 4) | digit(hex[i * 2 + 1]));
    }
    return out;
}

struct KnownVector {
    const char* name;
    const char* key;
    const char* plaintext;
    const char* ciphertext;
};

// Three RFC 3713 Appendix A vectors and three additional OpenSSL test vectors.
constexpr std::array<KnownVector, 6> vectors = {{
    {"RFC Camellia-128",
     "0123456789abcdeffedcba9876543210",
     "0123456789abcdeffedcba9876543210",
     "67673138549669730857065648eabe43"},
    {"RFC Camellia-192",
     "0123456789abcdeffedcba98765432100011223344556677",
     "0123456789abcdeffedcba9876543210",
     "b4993401b3e996f84ee5cee7d79b09b9"},
    {"RFC Camellia-256",
     "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
     "0123456789abcdeffedcba9876543210",
     "9acc237dff16d76c20ef7c919e3a7509"},
    {"OpenSSL Camellia-128",
     "000102030405060708090a0b0c0d0e0f",
     "00112233445566778899aabbccddeeff",
     "77cf412067af8270613529149919546f"},
    {"OpenSSL Camellia-192",
     "000102030405060708090a0b0c0d0e0f1011121314151617",
     "00112233445566778899aabbccddeeff",
     "b22f3c36b72d31329eee8addc2906c68"},
    {"OpenSSL Camellia-256",
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "00112233445566778899aabbccddeeff",
     "2edf1f3418d53b88841fc8985fb1ecf2"}
}};

void test_vectors() {
    Camellia cipher;
    for (const auto& v : vectors) {
        const INFO key = hex_bytes(v.key);
        const INFO plain = hex_bytes(v.plaintext);
        const INFO expected = hex_bytes(v.ciphertext);
        cipher.set_key(key);
        expect(cipher.get_block_size() == 16, "Incorrect block size");
        expect(cipher.encrypt(plain) == expected, std::string(v.name) + ": encrypt mismatch");
        expect(cipher.decrypt(expected) == plain, std::string(v.name) + ": decrypt mismatch");
        std::cout << "PASS: " << v.name << " encryption/decryption\n";
    }
}

void test_input_validation() {
    Camellia cipher;
    const INFO block(16, 0x00);
    expect_throw([&] { (void)cipher.encrypt(block); }, "Unset key accepted");
    for (std::size_t bad_length : {0u, 1u, 15u, 17u, 23u, 25u, 31u, 33u}) {
        expect_throw([&] { cipher.set_key(INFO(bad_length, 1)); }, "Bad key length accepted");
    }
    cipher.set_key(INFO(16, 0));
    for (std::size_t bad_length : {0u, 1u, 15u, 17u, 32u}) {
        expect_throw([&] { (void)cipher.encrypt(INFO(bad_length)); }, "Bad plaintext accepted");
        expect_throw([&] { (void)cipher.decrypt(INFO(bad_length)); }, "Bad ciphertext accepted");
    }
}

void test_random_block_roundtrips() {
    std::mt19937_64 rng(0x5a17f3ecULL); // Test-only deterministic generator, not crypto randomness.
    Camellia cipher;
    for (std::size_t size : {16u, 24u, 32u}) {
        for (int i = 0; i < 1000; ++i) {
            INFO key(size);
            INFO plain(16);
            for (BYTE& b : key) b = static_cast<BYTE>(rng());
            for (BYTE& b : plain) b = static_cast<BYTE>(rng());
            cipher.set_key(key);
            const INFO encrypted = cipher.encrypt(plain);
            expect(cipher.decrypt(encrypted) == plain, "Randomized block round trip failed");
        }
    }
    std::cout << "PASS: 3000 deterministic randomized block round trips\n";
}

void test_modes_and_paddings() {
    constexpr std::array modes = {
        encryptionMethods::ECB, encryptionMethods::CBC, encryptionMethods::PCBC,
        encryptionMethods::CFB, encryptionMethods::OFB, encryptionMethods::CTR,
        encryptionMethods::Random_Delta
    };
    constexpr std::array paddings = {
        paddingMethods::Zeros, paddingMethods::ANSI_X_923,
        paddingMethods::PKCS7, paddingMethods::ISO_10126
    };
    std::size_t tested = 0;
    for (std::size_t key_size : {16u, 24u, 32u}) {
        INFO key(key_size, 0x7b);
        for (auto mode : modes) {
            for (auto padding : paddings) {
                for (std::size_t size : {0u, 1u, 15u, 16u, 17u, 63u, 256u}) {
                    INFO plain(size);
                    for (std::size_t i = 0; i < size; ++i)
                        plain[i] = static_cast<BYTE>((i % 254) + 1); // Zeros: avoid trailing zero.
                    auto cipher = std::make_shared<Camellia>();
                    const std::optional<INFO> iv = mode == encryptionMethods::ECB
                        ? std::nullopt : std::optional<INFO>{INFO(16, 0x25)};
                    SymmetricEncryptingContext ctx(mode, padding, key, cipher, iv);
                    INFO encrypted = ctx.encrypt(plain).get();
                    expect(ctx.decrypt(encrypted).get() == plain,
                           "Camellia context mode/padding integration failed");
                    ++tested;
                }
            }
        }
    }
    std::cout << "PASS: " << tested << " Camellia mode/padding/length combinations\n";
    std::cout << "NOTE: inherited Zeros padding has a known trailing-zero ambiguity.\n";
}

} // namespace

int main() {
    try {
        test_vectors();
        test_input_validation();
        test_random_block_roundtrips();
        test_modes_and_paddings();
        std::cout << "ALL CAMELLIA TESTS PASSED\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "CAMELLIA TEST FAILED: " << e.what() << '\n';
        return 1;
    }
}
