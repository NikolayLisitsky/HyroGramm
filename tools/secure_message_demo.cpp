#include "SecureMessage.h"
#include <iomanip>
#include <iostream>
#include <string>

int main() {
    using namespace hyro::crypto;
    try {
        const Bytes key(32, 0x4a); // Demonstration only; use a DH-derived secret in the app.
        const std::string str = "HyroGramm: encrypted text!";
        Bytes data(str.begin(), str.end());
        data.push_back(0);
        data.push_back(0);
        const Bytes aad{'r','o','o','m',':','d','e','m','o','|','s','e','q',':','1'};
        for (auto cipher : {CipherId::Camellia, CipherId::RC6}) {
            const MessageOptions options{cipher, encryptionMethods::CBC, paddingMethods::Zeros};
            const auto packet = SecureMessage::seal(data, key, options, aad);
            const auto decrypted = SecureMessage::open(packet, key, aad);
            std::cout << (cipher == CipherId::Camellia ? "Camellia" : "RC6")
                      << ": authenticated packet length " << packet.size()
                      << ", binary trailing zeros preserved "
                      << (decrypted.plaintext == data ? "PASS" : "FAIL") << '\n';
            auto tampered = packet;
            tampered[SecureMessage::header_size] ^= 0x01;
            bool rejected = false;
            try { (void)SecureMessage::open(tampered, key, aad); }
            catch (const std::exception&) { rejected = true; }
            std::cout << "Tampered ciphertext rejected: " << (rejected ? "PASS" : "FAIL") << '\n';
            if (decrypted.plaintext != data || !rejected) return 1;
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
