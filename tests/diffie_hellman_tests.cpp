#include "DiffieHellman.h"
#include "KeyDerivation.h"
#include "Camellia.h"
#include "RC6.h"

#include <algorithm>
#include <exception>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

using hyro::crypto::Bytes;
using hyro::crypto::DiffieHellman;
using hyro::crypto::Sha256Digest;

namespace {

void expect(bool ok, std::string_view what) {
    if (!ok) throw std::runtime_error(std::string(what));
}

template <class F> void must_fail(F f, std::string_view message) {
    try { f(); }
    catch (const std::exception&) { return; }
    throw std::runtime_error(std::string(message));
}

Bytes hex(std::string_view s) {
    if (s.size() % 2 != 0) throw std::invalid_argument("Odd hex length");
    Bytes b;
    b.reserve(s.size() / 2);
    const auto digit = [](char c) {
        if (c >= '0' && c <= '9') return int(c - '0');
        if (c >= 'a' && c <= 'f') return int(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return int(c - 'A' + 10);
        throw std::invalid_argument("Invalid hex");
    };
    for (std::size_t i = 0; i < s.size(); i += 2)
        b.push_back(static_cast<std::uint8_t>((digit(s[i]) << 4) | digit(s[i + 1])));
    return b;
}

Bytes ascii(std::string_view s) { return Bytes(s.begin(), s.end()); }

void test_sha_and_hkdf() {
    const auto a = hyro::crypto::sha256(ascii("abc"));
    expect(Bytes(a.begin(), a.end()) == hex("ba7816bf8f01cfea414140de5dae2223"
                                            "b00361a396177a9cb410ff61f20015ad"), "SHA256 abc test");
    const auto b = hyro::crypto::sha256({});
    expect(Bytes(b.begin(), b.end()) == hex("e3b0c44298fc1c149afbf4c8996fb924"
                                            "27ae41e4649b934ca495991b7852b855"), "SHA256 empty test");
    // RFC 5869 Appendix A.1, HKDF-SHA256 (full 42 bytes).
    const Bytes ikm(22, 0x0b);
    const auto salt = hex("000102030405060708090a0b0c");
    const auto info = hex("f0f1f2f3f4f5f6f7f8f9");
    const auto okm = hyro::crypto::hkdf_sha256(ikm, salt, info, 42);
    expect(okm == hex("3cb25f25faacd57a90434f64d0362f2a"
                      "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                      "34007208d5b887185865"), "RFC 5869 Appendix A.1");
    must_fail([&] { (void)hyro::crypto::hkdf_sha256(ikm, salt, info, 8161); },
              "HKDF max output length check");
    std::cout << "PASS: SHA-256 + RFC 5869 HKDF-SHA256\n";
}

void test_independent_vectors() {
    // Independent expected hashes generated using Python pow(2, x, p),
    // pow(2, y, p), and pow(B, x, p) against the ffdhe3072 RFC prime.
    Bytes alice(40, 0), bob(40, 0);
    alice[0] = bob[0] = 0x80;
    alice[38] = 0x30; alice[39] = 0x39; // 2^319 + 12345
    bob[37] = 0x01; bob[38] = 0x09; bob[39] = 0x32; // 2^319 + 67890
    const auto pub_a = DiffieHellman::compute_public_key(alice);
    const auto pub_b = DiffieHellman::compute_public_key(bob);
    const auto shared = DiffieHellman::compute_shared_secret(alice, pub_b);
    const auto a_hash = hyro::crypto::sha256(pub_a);
    const auto b_hash = hyro::crypto::sha256(pub_b);
    const auto z_hash = hyro::crypto::sha256(shared);
    expect(Bytes(a_hash.begin(), a_hash.end()) ==
           hex("47b9ab208bcab8c9156b4b62103c9691c38d3848954a61eb2b45c90d9e3e55f7"),
           "Public A differs from independent ffdhe3072 vector");
    expect(Bytes(b_hash.begin(), b_hash.end()) ==
           hex("635ac070eddab2a6071c0f42c8e7a1eefdcde0ebe45494ecea34769c94bcbc91"),
           "Public B differs from independent ffdhe3072 vector");
    expect(Bytes(z_hash.begin(), z_hash.end()) ==
           hex("e23bc22514b9d59ef53984c1faf686967d73a1f3c696f68eff68ae436abac3f0"),
           "Shared DH value differs from independent vector");
    std::cout << "PASS: independent ffdhe3072 deterministic vectors\n";
}

void test_exchange() {
    const auto alice = DiffieHellman::generate_key_pair();
    const auto bob = DiffieHellman::generate_key_pair();
    expect(alice.private_key.size() == 40 && bob.private_key.size() == 40, "Private key size");
    expect(alice.public_key.size() == 384 && bob.public_key.size() == 384, "Public key size");
    expect(alice.private_key != bob.private_key, "Distinct random private keys");
    expect(DiffieHellman::validate_public_key(alice.public_key), "Alice public key validation");
    expect(DiffieHellman::validate_public_key(bob.public_key), "Bob public key validation");

    auto az = DiffieHellman::compute_shared_secret(alice.private_key, bob.public_key);
    auto bz = DiffieHellman::compute_shared_secret(bob.private_key, alice.public_key);
    expect(az == bz && az.size() == 384, "Shared secret mismatch");

    for (std::size_t key_len : {16u, 24u, 32u}) {
        const auto ctx = ascii("v1|room=7b12|users=alice,bob|cipher=Camellia");
        auto akey = DiffieHellman::derive_session_key(
            alice.private_key, alice.public_key, bob.public_key, ctx, key_len);
        auto bkey = DiffieHellman::derive_session_key(
            bob.private_key, bob.public_key, alice.public_key, ctx, key_len);
        expect(akey == bkey && akey.size() == key_len, "HKDF derived keys differ");
        auto changed_ctx = ascii("v1|room=different|users=alice,bob|cipher=Camellia");
        auto altered = DiffieHellman::derive_session_key(
            alice.private_key, alice.public_key, bob.public_key, changed_ctx, key_len);
        expect(akey != altered, "Different context must yield different session key");

        Camellia camellia;
        camellia.set_key(akey);
        Bytes block = hex("0123456789abcdeffedcba9876543210");
        expect(camellia.decrypt(camellia.encrypt(block)) == block, "Camellia DH key roundtrip");

        RC6 rc6;
        const auto rc_ctx = ascii("v1|room=7b12|users=alice,bob|cipher=RC6");
        auto rc6_a = DiffieHellman::derive_session_key(
            alice.private_key, alice.public_key, bob.public_key, rc_ctx, key_len);
        auto rc6_b = DiffieHellman::derive_session_key(
            bob.private_key, bob.public_key, alice.public_key, rc_ctx, key_len);
        expect(rc6_a == rc6_b && rc6_a != akey, "RC6 key exchange/context separation");
        rc6.set_key(rc6_a);
        expect(rc6.decrypt(rc6.encrypt(block)) == block, "RC6 DH key roundtrip");
    }
    std::fill(az.begin(), az.end(), 0);
    std::fill(bz.begin(), bz.end(), 0);
    std::cout << "PASS: 3072-bit DH exchange, HKDF for 16/24/32-byte Camellia/RC6 keys\n";
}

void test_invalid_values() {
    auto pair = DiffieHellman::generate_key_pair();
    must_fail([&] { (void)DiffieHellman::compute_public_key(Bytes(39, 1)); }, "Wrong private length");
    must_fail([&] { (void)DiffieHellman::compute_public_key(Bytes(40, 0)); }, "Private scalar zero");
    expect(!DiffieHellman::validate_public_key(Bytes(383, 0)), "Wrong public length");
    for (std::uint8_t bad : {0u, 1u}) {
        Bytes public_zero(384, 0);
        public_zero.back() = bad;
        expect(!DiffieHellman::validate_public_key(public_zero), "Invalid low public scalar");
        must_fail([&] { (void)DiffieHellman::compute_shared_secret(pair.private_key, public_zero); },
                  "Invalid peer scalar accepted");
    }
    Bytes non_subgroup(384, 0);
    non_subgroup.back() = 5; // 5^q mod p = -1, not in the subgroup.
    expect(!DiffieHellman::validate_public_key(non_subgroup), "Non-subgroup element accepted");
    Bytes all_ones(384, 0xff);
    expect(!DiffieHellman::validate_public_key(all_ones), "Oversized public scalar");
    must_fail([&] { (void)DiffieHellman::derive_session_key(
        pair.private_key, pair.public_key, pair.public_key, ascii("room"), 16); }, "Self-key exchange");
    auto bob = DiffieHellman::generate_key_pair();
    must_fail([&] { (void)DiffieHellman::derive_session_key(
        pair.private_key, pair.public_key, bob.public_key, {}, 32); }, "Empty room context");
    must_fail([&] { (void)DiffieHellman::derive_session_key(
        pair.private_key, pair.public_key, bob.public_key, ascii("room"), 17); }, "Invalid key length");
    must_fail([&] { (void)DiffieHellman::derive_session_key(
        pair.private_key, bob.public_key, pair.public_key, ascii("room"), 16); }, "Wrong own public key");
    std::cout << "PASS: malformed DH inputs rejected\n";
}

} // namespace

int main() {
    try {
        test_sha_and_hkdf();
        test_independent_vectors();
        test_exchange();
        test_invalid_values();
        std::cout << "All Diffie-Hellman tests passed.\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
