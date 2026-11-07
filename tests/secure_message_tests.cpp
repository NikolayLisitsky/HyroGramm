#include "SecureMessage.h"
#include "SecureRandom.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>

using namespace hyro::crypto;

namespace {
void check(bool ok, const std::string& message) {
    if (!ok) throw std::runtime_error(message);
}

template <class Fn>
void must_fail(Fn&& fn, const std::string& message) {
    try { fn(); }
    catch (const std::exception&) { return; }
    throw std::runtime_error("Expected rejection: " + message);
}

Bytes sample(std::size_t n) {
    Bytes bytes(n);
    for (std::size_t i = 0; i < n; ++i) bytes[i] = static_cast<std::uint8_t>((i * 23 + 7) % 256);
    if (n > 0) bytes[n - 1] = 0;
    if (n > 1) bytes[n - 2] = 0;
    if (n > 2) bytes[0] = 0;
    return bytes;
}

void verify_packet(const Bytes& packet, const Bytes& secret,
                   const Bytes& source, MessageOptions opts, const Bytes& aad) {
    const auto opened = SecureMessage::open(packet, secret, aad);
    check(opened.plaintext == source, "Roundtrip plaintext mismatch");
    check(opened.options.cipher == opts.cipher, "Cipher identifier mismatch");
    check(opened.options.mode == opts.mode, "Mode mismatch");
    check(opened.options.padding == opts.padding, "Padding mismatch");
}

void test_matrix() {
    const std::array ciphers = {CipherId::Camellia, CipherId::RC6};
    const std::array modes = {encryptionMethods::ECB, encryptionMethods::CBC,
                              encryptionMethods::PCBC, encryptionMethods::CFB,
                              encryptionMethods::OFB, encryptionMethods::CTR,
                              encryptionMethods::Random_Delta};
    const std::array paddings = {paddingMethods::Zeros, paddingMethods::ANSI_X_923,
                                 paddingMethods::PKCS7, paddingMethods::ISO_10126};
    const Bytes aad{'r','o','o','m','=','1','|','s','e','q','=','9'};
    unsigned cases = 0;
    for (auto cipher : ciphers) {
        for (std::size_t key_size : {16u, 24u, 32u}) {
            Bytes key = sample(key_size);
            for (auto mode : modes) {
                for (auto pad : paddings) {
                    MessageOptions opts{cipher, mode, pad};
                    for (std::size_t n : {0u, 1u, 15u, 16u, 17u, 31u, 32u, 63u, 500u}) {
                        const auto source = sample(n);
                        const auto packet = SecureMessage::seal(source, key, opts, aad);
                        check(packet.size() == SecureMessage::header_size +
                              ((n / 16) + 1) * 16 + SecureMessage::tag_size,
                              "Packet size incorrect");
                        verify_packet(packet, key, source, opts, aad);
                        ++cases;
                    }
                }
            }
        }
    }
    std::cout << "PASS: " << cases << " combinations: ciphers/keys/modes/paddings/lengths\n";
}

void test_tamper() {
    const auto key = secure_random(32);
    const Bytes aad{'h','y','r','o',':','r','o','o','m','-','a'};
    const Bytes other_aad{'h','y','r','o',':','r','o','o','m','-','b'};
    const auto data = sample(49);
    for (const auto mode : {encryptionMethods::CBC, encryptionMethods::CTR,
                            encryptionMethods::ECB, encryptionMethods::Random_Delta}) {
        const auto packet = SecureMessage::seal(data, key,
                          {CipherId::Camellia, mode, paddingMethods::Zeros}, aad);
        must_fail([&] { (void)SecureMessage::open(packet, key, other_aad); }, "Wrong AAD");
        auto bad_key = key;
        bad_key[0] ^= 1;
        must_fail([&] { (void)SecureMessage::open(packet, bad_key, aad); }, "Wrong key");
        for (std::size_t position : {4u, 5u, 6u, 7u, 8u, 9u, 25u, 41u, 49u, 57u}) {
            auto modified = packet;
            modified[position] ^= 1;
            must_fail([&] { (void)SecureMessage::open(modified, key, aad); }, "Modified header or ciphertext");
        }
        auto changed_tag = packet;
        changed_tag.back() ^= 1;
        must_fail([&] { (void)SecureMessage::open(changed_tag, key, aad); }, "Changed tag");
        auto shortened = packet;
        shortened.pop_back();
        must_fail([&] { (void)SecureMessage::open(shortened, key, aad); }, "Truncated packet");
        auto extended = packet;
        extended.push_back(0);
        must_fail([&] { (void)SecureMessage::open(extended, key, aad); }, "Extended packet");
        auto shorter_key = Bytes(key.begin(), key.end() - 1);
        must_fail([&] { (void)SecureMessage::open(packet, shorter_key, aad); }, "Invalid key length");
    }
    std::cout << "PASS: tampered header/ciphertext/tag, wrong key/AAD, invalid lengths rejected\n";
}

void test_progress_and_cancellation() {
    const auto key = secure_random(32);
    const auto data = sample(1024 * 1024);
    for (const auto mode : {encryptionMethods::CBC, encryptionMethods::CTR,
                            encryptionMethods::CFB, encryptionMethods::Random_Delta}) {
        const MessageOptions opts{CipherId::RC6, mode, paddingMethods::PKCS7};
        std::size_t last = 0;
        std::size_t total = 0;
        const auto packet = SecureMessage::seal(data, key, opts, {},
            [&](std::size_t done, std::size_t count) {
                check(done >= last && count > 0, "encryption progress not monotonic");
                last = done;
                total = count;
                return true;
            });
        check(total > 0 && last == total, "encryption did not reach 100 percent");
        last = 0;
        total = 0;
        const auto decoded = SecureMessage::open(packet, key, {},
            [&](std::size_t done, std::size_t count) {
                check(done >= last && count > 0, "decryption progress not monotonic");
                last = done;
                total = count;
                return true;
            });
        check(decoded.plaintext == data && last == total,
              "decryption with progress changed message");
        must_fail([&] {
            (void)SecureMessage::seal(data, key, opts, {},
                [](std::size_t done, std::size_t) { return done < 4096; });
        }, "cancel encryption at checkpoint");
        must_fail([&] {
            (void)SecureMessage::open(packet, key, {},
                [](std::size_t done, std::size_t) { return done < 4096; });
        }, "cancel decryption at checkpoint");
    }
    std::cout << "PASS: progress reporting and cooperative cancellation in all mode families\n";
}

void test_iv_randomness_and_binary() {
    const auto key = secure_random(16);
    const auto data = sample(65536 + 15);
    const auto a = SecureMessage::seal(data, key, {CipherId::RC6, encryptionMethods::CTR, paddingMethods::Zeros});
    const auto b = SecureMessage::seal(data, key, {CipherId::RC6, encryptionMethods::CTR, paddingMethods::Zeros});
    check(a != b, "Independent encryptions should not produce identical packets");
    check(!std::equal(a.begin() + 9, a.begin() + 25, b.begin() + 9),
          "Distinct encryptions should have independent salts");
    check(std::all_of(a.begin() + 37, a.begin() + 41, [](auto x){ return x == 0; }),
          "CTR counter starts from 0");
    check(SecureMessage::open(a, key).plaintext == data, "Large binary data roundtrip");
    check(SecureMessage::open(b, key).plaintext == data, "Large binary data roundtrip 2");
    must_fail([&] {
        const Bytes too_large(SecureMessage::max_plaintext_size + 1);
        (void)SecureMessage::seal(too_large, key, {});
    }, "Oversized packet rejection");
    check(secure_random(32) != secure_random(32), "OS CSPRNG sanity");
    std::cout << "PASS: fresh randomness, CTR IV layout, binary payload, size limit\n";
}
}

int main() {
    try {
        test_matrix();
        test_tamper();
        test_iv_randomness_and_binary();
        test_progress_and_cancellation();
        std::cout << "PASS: HyroGramm secure message envelope tests\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
