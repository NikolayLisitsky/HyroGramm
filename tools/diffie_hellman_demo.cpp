#include "DiffieHellman.h"
#include "Camellia.h"
#include "RC6.h"

#include <iostream>
#include <string_view>

using hyro::crypto::DiffieHellman;
using hyro::crypto::Bytes;

int main() {
    try {
        const auto alice = DiffieHellman::generate_key_pair();
        const auto bob = DiffieHellman::generate_key_pair();
        const std::string_view context = "v1|room=demonstration|users=alice,bob|cipher=Camellia";
        const Bytes c(context.begin(), context.end());
        const auto akey = DiffieHellman::derive_session_key(
            alice.private_key, alice.public_key, bob.public_key, c, 32);
        const auto bkey = DiffieHellman::derive_session_key(
            bob.private_key, bob.public_key, alice.public_key, c, 32);
        std::cout << "HyroGramm: Diffie-Hellman ffdhe3072\n";
        std::cout << "Alice public key: " << alice.public_key.size() << " bytes\n";
        std::cout << "Bob public key:   " << bob.public_key.size() << " bytes\n";
        std::cout << "Shared session key: " << (akey == bkey ? "MATCH" : "MISMATCH") << "\n";
        Camellia cipher;
        cipher.set_key(akey);
        const Bytes plaintext = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
        const auto ciphertext = cipher.encrypt(plaintext);
        std::cout << "Camellia encryption/decryption: "
                  << (cipher.decrypt(ciphertext) == plaintext ? "PASS" : "FAIL") << "\n";
        const std::string_view rccontext = "v1|room=demonstration|users=alice,bob|cipher=RC6";
        const Bytes rc(rccontext.begin(), rccontext.end());
        const auto rc6_key = DiffieHellman::derive_session_key(
            alice.private_key, alice.public_key, bob.public_key, rc, 32);
        RC6 rc6;
        rc6.set_key(rc6_key);
        std::cout << "RC6 encryption/decryption: "
                  << (rc6.decrypt(rc6.encrypt(plaintext)) == plaintext ? "PASS" : "FAIL") << "\n";
        std::cout << "Private key and shared secret are intentionally NOT printed.\n";
        return akey == bkey && cipher.decrypt(ciphertext) == plaintext ? 0 : 1;
    } catch (const std::exception& e) {
        std::cerr << "Diffie-Hellman demonstration failed: " << e.what() << '\n';
        return 1;
    }
}
