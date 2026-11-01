#include "RC6.h"

#include <array>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {

INFO from_hex(std::string_view s) {
    if (s.size() % 2 != 0) throw std::invalid_argument("Odd hex string");
    const auto digit = [](char c) -> BYTE {
        if (c >= '0' && c <= '9') return static_cast<BYTE>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<BYTE>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<BYTE>(c - 'A' + 10);
        throw std::invalid_argument("Invalid hex digit");
    };
    INFO result;
    result.reserve(s.size() / 2);
    for (std::size_t i = 0; i < s.size(); i += 2)
        result.push_back(static_cast<BYTE>((digit(s[i]) << 4) | digit(s[i + 1])));
    return result;
}

void print_hex(INFO_SPAN bytes) {
    constexpr char digits[] = "0123456789abcdef";
    for (BYTE byte : bytes) std::cout << digits[byte >> 4] << digits[byte & 0x0f];
}

struct DemoVector {
    const char* key;
    const char* expected;
    unsigned key_bits;
};

} // namespace

int main() {
    // Zero plaintext and zero key: first, third and fifth vectors of original RC6 paper.
    constexpr std::array<DemoVector, 3> vectors = {{
        {"00000000000000000000000000000000", "8fc3a53656b1f778c129df4e9848a41e", 128},
        {"000000000000000000000000000000000000000000000000", "6cd61bcb190b30384e8a3f168690ae82", 192},
        {"0000000000000000000000000000000000000000000000000000000000000000", "8f5fbd0510d15fa893fa3fda6e857ec2", 256}
    }};

    const INFO plaintext(16, 0);
    for (const auto& vector : vectors) {
        RC6 cipher;
        cipher.set_key(from_hex(vector.key));
        const INFO ciphertext = cipher.encrypt(plaintext);
        const INFO decrypted = cipher.decrypt(ciphertext);
        const bool matches = ciphertext == from_hex(vector.expected) && decrypted == plaintext;
        std::cout << "RC6-" << vector.key_bits << '\n';
        std::cout << "  plaintext:  "; print_hex(plaintext); std::cout << '\n';
        std::cout << "  ciphertext: "; print_hex(ciphertext); std::cout << '\n';
        std::cout << "  RC6 paper:  " << (matches ? "PASS" : "FAIL") << "\n\n";
        if (!matches) return 1;
    }
    return 0;
}
