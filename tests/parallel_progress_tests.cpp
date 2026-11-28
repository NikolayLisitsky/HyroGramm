#include "Camellia.h"
#include "RC6.h"
#include "SymmetricContext.h"

#include <array>
#include <iostream>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>

namespace {
void require(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
// Test-only cipher records actual executing threads; never used by the app.
class Probe final : public SymmetricAlgorithm {
public:
    void set_key(INFO_SPAN) override {}
    INFO encrypt(INFO_SPAN block) const override {
        { std::lock_guard lock(mutex_); threads_.insert(std::this_thread::get_id()); }
        return INFO(block.begin(), block.end());
    }
    INFO decrypt(INFO_SPAN block) const override { return encrypt(block); }
    std::size_t get_block_size() const noexcept override { return 16; }
    std::size_t threads() const { std::lock_guard lock(mutex_); return threads_.size(); }
private:
    mutable std::mutex mutex_;
    mutable std::set<std::thread::id> threads_;
};
}
int main() {
    try {
        constexpr std::size_t blocks = 16384 + 4097;
        INFO plain(blocks * 16), key(16, 0x42), iv(16, 0xf9);
        for (std::size_t i = 0; i < plain.size(); ++i) plain[i] = BYTE(i * 13 + i / 31);
        const auto caller = std::this_thread::get_id();
        const std::array modes{encryptionMethods::ECB, encryptionMethods::CBC,
            encryptionMethods::PCBC, encryptionMethods::CFB, encryptionMethods::OFB,
            encryptionMethods::CTR, encryptionMethods::Random_Delta};
        for (bool rc6 : {false, true}) {
            for (auto mode : modes) {
                std::shared_ptr<SymmetricAlgorithm> cipher;
                if (rc6) cipher = std::make_shared<RC6>();
                else cipher = std::make_shared<Camellia>();
                auto maybeIv = mode == encryptionMethods::ECB ? std::optional<INFO>{} : std::optional<INFO>{iv};
                SymmetricEncryptingContext ctx(mode, paddingMethods::PKCS7, key, cipher, maybeIv);
                auto verifyProgress = [&] (auto operation) {
                    std::size_t last = 0, calls = 0;
                    auto result = operation([&](std::size_t done, std::size_t total) {
                        require(std::this_thread::get_id() == caller, "callback moved to worker");
                        require(total == blocks && done >= last && done <= total, "invalid progress");
                        last = done; ++calls; return true;
                    });
                    require(last == blocks && calls >= 2, "missing progress");
                    return result;
                };
                auto encrypted = verifyProgress([&](BlockProgress cb) { return ctx.encrypt_aligned_blocks(plain, cb); });
                require(encrypted == ctx.encrypt_aligned_blocks(plain), "callback changed ciphertext");
                require(verifyProgress([&](BlockProgress cb) { return ctx.decrypt_aligned_blocks(encrypted, cb); }) == plain, "round trip failed");
                for (bool decrypt : {false, true}) {
                    bool cancelled = false;
                    try {
                        auto cb = [](std::size_t done, std::size_t) { return done == 0; };
                        if (decrypt) (void)ctx.decrypt_aligned_blocks(encrypted, cb);
                        else (void)ctx.encrypt_aligned_blocks(plain, cb);
                    } catch (const std::runtime_error& err) { cancelled = std::string(err.what()) == "Operation cancelled"; }
                    require(cancelled, "cancellation did not propagate");
                }
            }
        }
        auto probe = std::make_shared<Probe>();
        SymmetricEncryptingContext ctx(encryptionMethods::ECB, paddingMethods::PKCS7, key, probe);
        require(ctx.encrypt_aligned_blocks(plain, [](auto, auto) { return true; }) == plain, "probe output");
        if (std::thread::hardware_concurrency() > 1) require(probe->threads() > 1, "no worker concurrency with progress");
        std::cout << "14 mode/cipher pairs, progress, cancellation and actual worker thread IDs: PASS (" << probe->threads() << " worker IDs)\n";
        return 0;
    } catch (const std::exception& err) { std::cerr << err.what() << '\n'; return 1; }
}
