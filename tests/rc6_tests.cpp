#include "RC6.h"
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

template <typename Callable>
void expect_throw(Callable&& callable, const std::string& label) {
    try { callable(); } catch (const std::exception&) { return; }
    throw std::runtime_error(label);
}

INFO from_hex(std::string_view s) {
    if (s.size() % 2 != 0) throw std::invalid_argument("Odd-length hexadecimal string");
    const auto hex_digit = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<unsigned>(c - 'A' + 10);
        throw std::invalid_argument("Invalid hexadecimal digit");
    };
    INFO output(s.size() / 2);
    for (std::size_t i = 0; i < output.size(); ++i)
        output[i] = static_cast<BYTE>((hex_digit(s[i * 2]) << 4) | hex_digit(s[i * 2 + 1]));
    return output;
}

struct KnownVector {
    const char* name;
    const char* key;
    const char* plaintext;
    const char* ciphertext;
};

// All six known-answer vectors from the Appendix of the original RC6 paper:
// "The RC6 Block Cipher", Rivest, Robshaw, Sidney, Yin, version 1.1 (1998).
constexpr std::array<KnownVector, 6> vectors = {{
    {"RC6-128 zero",
     "00000000000000000000000000000000",
     "00000000000000000000000000000000",
     "8fc3a53656b1f778c129df4e9848a41e"},
    {"RC6-128 nonzero",
     "0123456789abcdef0112233445566778",
     "02132435465768798a9bacbdcedfe0f1",
     "524e192f4715c6231f51f6367ea43f18"},
    {"RC6-192 zero",
     "000000000000000000000000000000000000000000000000",
     "00000000000000000000000000000000",
     "6cd61bcb190b30384e8a3f168690ae82"},
    {"RC6-192 nonzero",
     "0123456789abcdef0112233445566778899aabbccddeeff0",
     "02132435465768798a9bacbdcedfe0f1",
     "688329d019e505041e52e92af95291d4"},
    {"RC6-256 zero",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "00000000000000000000000000000000",
     "8f5fbd0510d15fa893fa3fda6e857ec2"},
    {"RC6-256 nonzero",
     "0123456789abcdef0112233445566778899aabbccddeeff01032547698badcfe",
     "02132435465768798a9bacbdcedfe0f1",
     "c8241816f0d7e48920ad16a1674e5d48"}
}};

void test_known_vectors() {
    RC6 cipher;
    for (const auto& vector : vectors) {
        const INFO key = from_hex(vector.key);
        const INFO plaintext = from_hex(vector.plaintext);
        const INFO expected = from_hex(vector.ciphertext);
        cipher.set_key(key);
        expect(cipher.get_block_size() == 16, "Unexpected block size");
        expect(cipher.encrypt(plaintext) == expected,
               std::string(vector.name) + ": encryption does not match reference");
        expect(cipher.decrypt(expected) == plaintext,
               std::string(vector.name) + ": decryption does not match reference");
        std::cout << "PASS: " << vector.name << " (encryption/decryption)\n";
    }
}

void test_validation() {
    RC6 cipher;
    const INFO valid_block(16, 0);
    expect_throw([&] { (void)cipher.encrypt(valid_block); }, "Unset key accepted for encryption");
    expect_throw([&] { (void)cipher.decrypt(valid_block); }, "Unset key accepted for decryption");
    for (std::size_t key_size : {0u, 1u, 15u, 17u, 23u, 25u, 31u, 33u}) {
        expect_throw([&] { cipher.set_key(INFO(key_size, 0)); }, "Invalid key length accepted");
    }
    cipher.set_key(INFO(16, 0));
    for (std::size_t block_size : {0u, 1u, 15u, 17u, 32u}) {
        expect_throw([&] { (void)cipher.encrypt(INFO(block_size)); }, "Invalid block length accepted for encrypt");
        expect_throw([&] { (void)cipher.decrypt(INFO(block_size)); }, "Invalid block length accepted for decrypt");
    }
    const INFO zero_cipher = cipher.encrypt(valid_block);
    cipher.set_key(INFO(16, 1));
    expect(cipher.encrypt(valid_block) != zero_cipher, "Changing key did not change ciphertext");
    std::cout << "PASS: input validation and rekeying\n";
}

void test_roundtrip() {
    std::mt19937_64 rng(0x67CB8844125ULL); // Deterministic tests only, not cryptographic RNG.
    RC6 cipher;
    for (std::size_t key_size : {16u, 24u, 32u}) {
        for (int trial = 0; trial < 1000; ++trial) {
            INFO key(key_size);
            INFO plaintext(16);
            for (BYTE& byte : key) byte = static_cast<BYTE>(rng());
            for (BYTE& byte : plaintext) byte = static_cast<BYTE>(rng());
            cipher.set_key(key);
            const INFO encrypted = cipher.encrypt(plaintext);
            expect(cipher.decrypt(encrypted) == plaintext, "RC6 block roundtrip mismatch");
        }
    }
    std::cout << "PASS: 3000 deterministic block roundtrips\n";
}

void test_modes_and_padding() {
    constexpr std::array modes = {
        encryptionMethods::ECB, encryptionMethods::CBC, encryptionMethods::PCBC,
        encryptionMethods::CFB, encryptionMethods::OFB, encryptionMethods::CTR,
        encryptionMethods::Random_Delta
    };
    constexpr std::array paddings = {
        paddingMethods::Zeros, paddingMethods::ANSI_X_923,
        paddingMethods::PKCS7, paddingMethods::ISO_10126
    };
    std::size_t count = 0;
    for (std::size_t key_size : {16u, 24u, 32u}) {
        const INFO key(key_size, 0x59);
        for (const auto mode : modes) {
            for (const auto padding : paddings) {
                for (std::size_t size : {0u, 1u, 15u, 16u, 17u, 63u, 256u}) {
                    INFO plaintext(size);
                    for (std::size_t i = 0; i < size; ++i)
                        plaintext[i] = static_cast<BYTE>(1 + i % 254);
                    // The inherited Zeros unpadding removes trailing zero bytes;
                    // non-zero test payloads avoid this known ambiguity.
                    const std::optional<INFO> iv = mode == encryptionMethods::ECB
                        ? std::nullopt : std::optional<INFO>{INFO(16, 0x2b)};
                    auto algorithm = std::make_shared<RC6>();
                    SymmetricEncryptingContext context(mode, padding, key, algorithm, iv);
                    const INFO ciphertext = context.encrypt(plaintext).get();
                    expect(context.decrypt(ciphertext).get() == plaintext,
                           "RC6 context mode/padding roundtrip mismatch");
                    ++count;
                }
            }
        }
    }
    expect(count == 588, "Unexpected test count");
    std::cout << "PASS: " << count << " mode/padding/length combinations\n";
}

} // namespace

int main() {
    try {
        test_known_vectors();
        test_validation();
        test_roundtrip();
        test_modes_and_padding();
        std::cout << "ALL RC6 TESTS PASSED\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "RC6 TEST FAILED: " << e.what() << '\n';
        return 1;
    }
}
