#include "DiffieHellman.h"

#include <boost/multiprecision/cpp_int.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string_view>

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif

    #ifndef NOMINMAX
        #define NOMINMAX
    #endif

    #include <windows.h>
    #include <bcrypt.h>
#endif

namespace hyro::crypto {
namespace {

using boost::multiprecision::cpp_int;

// RFC 7919, Appendix A.2: ffdhe3072. This is the standard group prime,
// not a randomly generated prime unique to this application.
constexpr std::string_view p_hex =
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695"
    "A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617A"
    "D3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935"
    "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797A"
    "BC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4"
    "AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"
    "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005"
    "C58EF1837D1683B2C6F34A26C1B2EFFA886B4238611FCFDCDE355B3B6519035B"
    "BC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C"
    "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF"
    "5CAE82AB9C9DF69EE86D2BC522363A0DABC521979B0DEADA1DBF9A42D5C4484E"
    "0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B66C62E37FFFFFFFFFFFFFFFF";

cpp_int from_hex(std::string_view hex) {
    cpp_int value = 0;
    for (char c : hex) {
        unsigned digit;
        if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
        else if (c >= 'a' && c <= 'f') digit = static_cast<unsigned>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') digit = static_cast<unsigned>(c - 'A' + 10);
        else throw std::logic_error("Invalid ffdhe3072 prime constant");
        value = (value << 4) | digit;
    }
    return value;
}

const cpp_int& prime() {
    static const auto p = from_hex(p_hex);
    return p;
}

const cpp_int& subgroup_order() {
    static const cpp_int q = (prime() - 1) / 2;
    return q;
}

cpp_int from_big_endian(std::span<const std::uint8_t> bytes) {
    cpp_int x = 0;
    for (std::uint8_t b : bytes) x = (x << 8) | b;
    return x;
}

Bytes to_big_endian(cpp_int x, std::size_t byte_count) {
    if (x < 0) throw std::invalid_argument("Negative integer is not supported");
    Bytes result(byte_count);
    for (std::size_t i = byte_count; i-- > 0;) {
        result[i] = static_cast<std::uint8_t>((x & 0xff).convert_to<unsigned>());
        x >>= 8;
    }
    if (x != 0) throw std::overflow_error("Integer does not fit in fixed byte width");
    return result;
}

void secure_random_bytes(std::span<std::uint8_t> result) {
#ifdef _WIN32
    if (result.size() > 0xFFFFFFFFULL) throw std::length_error("Random request too large");
    if (!result.empty() && BCryptGenRandom(nullptr, result.data(),
          static_cast<ULONG>(result.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        throw std::runtime_error("Windows CNG secure RNG failed");
    }
#else
    if (result.empty()) return;
    int fd = open("/dev/urandom", O_RDONLY
    #ifdef O_CLOEXEC
        | O_CLOEXEC
    #endif
    );
    if (fd < 0) throw std::runtime_error("Could not open OS secure random device");
    std::size_t filled = 0;
    while (filled < result.size()) {
        const auto n = read(fd, result.data() + filled, result.size() - filled);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            throw std::runtime_error("OS secure random device read failed");
        }
        filled += static_cast<std::size_t>(n);
    }
    close(fd);
#endif
}

cpp_int private_scalar(std::span<const std::uint8_t> secret) {
    if (secret.size() != DiffieHellman::private_key_size) {
        throw std::invalid_argument("DH private key must be 40 bytes");
    }
    const auto x = from_big_endian(secret);
    if (x < 2 || x >= subgroup_order() - 1) {
        throw std::invalid_argument("DH private scalar outside accepted range");
    }
    return x;
}

bool valid_public_scalar(const cpp_int& y) {
    if (y < 2 || y > prime() - 2) return false;
    // Verify membership in the prime-order subgroup, rejecting malicious
    // low-order elements and invalid public values.
    return boost::multiprecision::powm(y, subgroup_order(), prime()) == 1;
}

void append_label(Bytes& out, std::string_view label) {
    out.insert(out.end(), label.begin(), label.end());
}

} // namespace

DhKeyPair DiffieHellman::generate_key_pair() {
    DhKeyPair pair;
    pair.private_key.resize(private_key_size);
    secure_random_bytes(pair.private_key);
    pair.private_key.front() |= 0x80; // Require a 320-bit exponent.
    pair.public_key = compute_public_key(pair.private_key);
    return pair;
}

Bytes DiffieHellman::compute_public_key(std::span<const std::uint8_t> private_key) {
    const auto x = private_scalar(private_key);
    const cpp_int generator = 2;
    const cpp_int y = boost::multiprecision::powm(generator, x, prime());
    return to_big_endian(y, public_key_size);
}

bool DiffieHellman::validate_public_key(std::span<const std::uint8_t> public_key) {
    if (public_key.size() != public_key_size) return false;
    return valid_public_scalar(from_big_endian(public_key));
}

Bytes DiffieHellman::compute_shared_secret(
    std::span<const std::uint8_t> private_key,
    std::span<const std::uint8_t> peer_public_key) {
    const auto x = private_scalar(private_key);
    if (!validate_public_key(peer_public_key)) {
        throw std::invalid_argument("Invalid DH peer public key");
    }
    const auto y = from_big_endian(peer_public_key);
    const cpp_int secret = boost::multiprecision::powm(y, x, prime());
    if (secret <= 1) throw std::runtime_error("Degenerate DH shared secret");
    return to_big_endian(secret, public_key_size);
}

Bytes DiffieHellman::derive_session_key(
    std::span<const std::uint8_t> private_key,
    std::span<const std::uint8_t> own_public_key,
    std::span<const std::uint8_t> peer_public_key,
    std::span<const std::uint8_t> session_context,
    std::size_t key_size) {
    if (key_size != 16 && key_size != 24 && key_size != 32) {
        throw std::invalid_argument("Camellia/RC6 key length must be 16, 24 or 32 bytes");
    }
    if (session_context.empty() || session_context.size() > 4096) {
        throw std::invalid_argument("Nonempty DH room context (max 4096 bytes) is required");
    }
    if (own_public_key.size() != public_key_size || peer_public_key.size() != public_key_size) {
        throw std::invalid_argument("Invalid DH public key encoding");
    }
    if (compute_public_key(private_key) != Bytes(own_public_key.begin(), own_public_key.end())) {
        throw std::invalid_argument("Own DH public key does not match private key");
    }
    const bool own_first = std::lexicographical_compare(
        own_public_key.begin(), own_public_key.end(), peer_public_key.begin(), peer_public_key.end());
    if (std::equal(own_public_key.begin(), own_public_key.end(), peer_public_key.begin())) {
        throw std::invalid_argument("DH participants must have distinct public keys");
    }
    const auto first = own_first ? own_public_key : peer_public_key;
    const auto second = own_first ? peer_public_key : own_public_key;
    Bytes transcript;
    append_label(transcript, "HyroGramm-DH-ffdhe3072-v1");
    transcript.insert(transcript.end(), first.begin(), first.end());
    transcript.insert(transcript.end(), second.begin(), second.end());
    transcript.push_back(static_cast<std::uint8_t>(session_context.size() >> 8));
    transcript.push_back(static_cast<std::uint8_t>(session_context.size()));
    transcript.insert(transcript.end(), session_context.begin(), session_context.end());
    const auto salt = sha256(transcript);

    Bytes info;
    append_label(info, "HyroGramm-Camellia-RC6-session-key-v1");
    info.push_back(static_cast<std::uint8_t>(key_size));
    info.insert(info.end(), session_context.begin(), session_context.end());
    auto shared = compute_shared_secret(private_key, peer_public_key);
    try {
        auto result = hkdf_sha256(shared, salt, info, key_size);
        std::fill(shared.begin(), shared.end(), 0);
        return result;
    } catch (...) {
        std::fill(shared.begin(), shared.end(), 0);
        throw;
    }
}

} // namespace hyro::crypto
