#include "Camellia.h"

#include <array>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
INFO from_hex(std::string_view s) {
    if (s.size() % 2) throw std::invalid_argument("Odd-length hex");
    INFO result;
    for (std::size_t i = 0; i < s.size(); i += 2) {
        auto digit = [](char c) -> BYTE {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            throw std::invalid_argument("Invalid hex digit");
        };
        result.push_back(static_cast<BYTE>((digit(s[i]) << 4) | digit(s[i+1])));
    }
    return result;
}

void print_hex(INFO_SPAN data) {
    const char* digits = "0123456789abcdef";
    for (BYTE b : data) std::cout << digits[b >> 4] << digits[b & 15];
}
} // namespace

int main() {
    constexpr std::string_view plain = "0123456789abcdeffedcba9876543210";
    constexpr std::array keys = {
        "0123456789abcdeffedcba9876543210",
        "0123456789abcdeffedcba98765432100011223344556677",
        "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff"
    };
    constexpr std::array expected = {
        "67673138549669730857065648eabe43",
        "b4993401b3e996f84ee5cee7d79b09b9",
        "9acc237dff16d76c20ef7c919e3a7509"
    };
    const INFO source = from_hex(plain);
    for (std::size_t i = 0; i < keys.size(); ++i) {
        Camellia cipher;
        cipher.set_key(from_hex(keys[i]));
        const INFO ciphertext = cipher.encrypt(source);
        const INFO recovered = cipher.decrypt(ciphertext);
        std::cout << "Camellia-" << (128 + i * 64) << '\n';
        std::cout << "  plaintext:  "; print_hex(source); std::cout << '\n';
        std::cout << "  ciphertext: "; print_hex(ciphertext); std::cout << '\n';
        const bool success = ciphertext == from_hex(expected[i]) && recovered == source;
        std::cout << "  RFC 3713:   " << (success ? "PASS" : "FAIL") << "\n\n";
        if (!success) return 1;
    }
}
