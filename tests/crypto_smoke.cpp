#include "SymmetricContext.h"

#include <array>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>

// TEST DOUBLE ONLY: this is NOT a secure cipher and is never used by the chat app.
// It lets us verify that the inherited modes support a 16-byte block before
// the Camellia/RC6 implementations arrive in the next phase.
class XorTestCipher final : public SymmetricAlgorithm {
public:
    void set_key(INFO_SPAN key) override {
        if (key.size() != 16) throw std::invalid_argument("Test key must be 16 bytes");
        key_.assign(key.begin(), key.end());
    }

    INFO encrypt(INFO_SPAN block) const override {
        if (block.size() != 16 || key_.size() != 16) {
            throw std::invalid_argument("Test cipher requires 16-byte block and key");
        }
        INFO result(16);
        for (std::size_t i = 0; i < 16; ++i) result[i] = block[i] ^ key_[i];
        return result;
    }

    INFO decrypt(INFO_SPAN block) const override { return encrypt(block); }
    std::size_t get_block_size() const noexcept override { return 16; }
private:
    INFO key_;
};

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

INFO data_of_size(std::size_t size) {
    INFO data(size);
    for (std::size_t i = 0; i < size; ++i)
        data[i] = static_cast<BYTE>((i * 13 % 250) + 1); // Nonzero tail: Zeros has a known ambiguity.
    return data;
}

int main() {
    try {
        const INFO key(16, 0x42);
        const INFO iv(16, 0x19);
        const std::array modes = {
            encryptionMethods::ECB, encryptionMethods::CBC, encryptionMethods::PCBC,
            encryptionMethods::CFB, encryptionMethods::OFB, encryptionMethods::CTR,
            encryptionMethods::Random_Delta
        };
        const std::array paddings = {
            paddingMethods::Zeros, paddingMethods::ANSI_X_923,
            paddingMethods::PKCS7, paddingMethods::ISO_10126
        };
        unsigned tested = 0;
        for (const auto mode : modes) {
            for (const auto padding : paddings) {
                for (const std::size_t size : {0u, 1u, 15u, 16u, 17u, 100u, 10000u}) {
                    auto cipher = std::make_shared<XorTestCipher>();
                    const auto maybeIv = mode == encryptionMethods::ECB
                        ? std::optional<INFO>{}
                        : std::optional<INFO>{iv};
                    SymmetricEncryptingContext ctx(mode, padding, key, cipher, maybeIv);
                    const INFO source = data_of_size(size);
                    const INFO encrypted = ctx.encrypt(source).get();
                    const INFO decrypted = ctx.decrypt(encrypted).get();
                    require(source == decrypted, "128-bit block mode/padding round trip failed");
                    ++tested;
                }
            }
        }
        std::cout << "PASS: " << tested << " mode/padding/size combinations (16-byte block)\n";
        std::cout << "NOTE: this test does not certify production cryptographic security.\n";
        std::cout << "KNOWN ISSUE: Zeros padding loses trailing zero bytes; fix before file transfer.\n";
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
