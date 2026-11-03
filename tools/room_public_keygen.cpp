#include "DiffieHellman.h"

#include <algorithm>
#include <iostream>

int main() {
    try {
        auto key = hyro::crypto::DiffieHellman::generate_key_pair();
        static constexpr char digits[] = "0123456789abcdef";
        for (auto b : key.public_key) {
            std::cout << digits[b >> 4] << digits[b & 15];
        }
        std::cout << '\n';
        std::fill(key.private_key.begin(), key.private_key.end(), 0);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "DH key generation failed: " << e.what() << '\n';
        return 1;
    }
}
