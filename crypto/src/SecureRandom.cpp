#include "SecureRandom.h"

#include <cerrno>
#include <limits>
#include <stdexcept>

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <windows.h>
    #include <bcrypt.h>
#else
    #include <fcntl.h>
    #include <unistd.h>
#endif

namespace hyro::crypto {

void secure_random_bytes(std::span<std::uint8_t> output) {
#ifdef _WIN32
    if (output.size() > std::numeric_limits<ULONG>::max()) {
        throw std::length_error("Random number request too large");
    }
    if (!output.empty() && BCryptGenRandom(
            nullptr, output.data(), static_cast<ULONG>(output.size()),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        throw std::runtime_error("Windows CNG random generation failed");
    }
#else
    if (output.empty()) return;
    int fd = open("/dev/urandom", O_RDONLY
    #ifdef O_CLOEXEC
        | O_CLOEXEC
    #endif
    );
    if (fd < 0) throw std::runtime_error("Cannot open system CSPRNG");
    std::size_t position = 0;
    while (position < output.size()) {
        auto amount = output.size() - position;
        if (amount > static_cast<std::size_t>(std::numeric_limits<ssize_t>::max())) {
            amount = static_cast<std::size_t>(std::numeric_limits<ssize_t>::max());
        }
        const auto n = read(fd, output.data() + position, amount);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            throw std::runtime_error("System CSPRNG failed");
        }
        position += static_cast<std::size_t>(n);
    }
    close(fd);
#endif
}

std::vector<std::uint8_t> secure_random(std::size_t size) {
    std::vector<std::uint8_t> output(size);
    secure_random_bytes(output);
    return output;
}

} // namespace hyro::crypto
