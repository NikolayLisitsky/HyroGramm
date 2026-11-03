#include "DiffieHellman.h"
#include "SecureMessage.h"

#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string_view>

int main() {
    using namespace hyro::crypto;
    try {
        auto a = DiffieHellman::generate_key_pair();
        auto b = DiffieHellman::generate_key_pair();
        constexpr std::string_view context = "HyroGramm-room-v1|999|1|2|Camellia|CBC|PKCS7";
        const Bytes ctx(context.begin(), context.end());
        const Bytes aKey = DiffieHellman::derive_session_key(
            a.private_key, a.public_key, b.public_key, ctx, 32);
        const Bytes bKey = DiffieHellman::derive_session_key(
            b.private_key, b.public_key, a.public_key, ctx, 32);
        if (aKey != bKey) throw std::runtime_error("Session keys differ");
        const Bytes msg{'H','y','r','o','G','r','a','m','m',0,0};
        MessageOptions options;
        options.cipher = CipherId::Camellia;
        options.mode = encryptionMethods::CBC;
        options.padding = paddingMethods::PKCS7;
        const auto packed = SecureMessage::seal(msg, aKey, options, ctx);
        const auto opened = SecureMessage::open(packed, bKey, ctx);
        if (opened.plaintext != msg) throw std::runtime_error("Message mismatch");
        std::fill(a.private_key.begin(), a.private_key.end(), 0);
        std::fill(b.private_key.begin(), b.private_key.end(), 0);
        std::cout << "Two clients computed the same session key: PASS\n";
        std::cout << "Camellia packet with room-associated data: PASS\n";
        std::cout << "Warning: this is a local cryptographic demo, not an authenticated network key exchange.\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Room demo failed: " << e.what() << '\n';
        return 1;
    }
}
