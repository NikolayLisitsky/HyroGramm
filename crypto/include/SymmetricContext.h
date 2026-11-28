#pragma once

#include "Byte.h"

#include <cstddef>
#include <filesystem>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <vector>

enum class encryptionMethods {
    ECB,
    CBC,
    PCBC,
    CFB,
    OFB,
    CTR,
    Random_Delta
};

enum class paddingMethods {
    Zeros,
    ANSI_X_923,
    PKCS7,
    ISO_10126
};

class SymmetricAlgorithm {
public:
    virtual ~SymmetricAlgorithm() = default;

    virtual void set_key(INFO_SPAN key) = 0;
    [[nodiscard]] virtual INFO encrypt(INFO_SPAN block) const = 0;
    [[nodiscard]] virtual INFO decrypt(INFO_SPAN block) const = 0;
    [[nodiscard]] virtual std::size_t get_block_size() const noexcept = 0;
};

class PaddingMethod {
public:
    explicit PaddingMethod(std::size_t block_size) : block_size_(block_size) {}
    virtual ~PaddingMethod() = default;

    [[nodiscard]] virtual INFO make_padding(INFO_SPAN data) const = 0;
    [[nodiscard]] virtual INFO remove_padding(INFO_SPAN data) const = 0;

protected:
    std::size_t block_size_;
};

class ZerosPadding final : public PaddingMethod {
public:
    using PaddingMethod::PaddingMethod;
    [[nodiscard]] INFO make_padding(INFO_SPAN data) const override;
    [[nodiscard]] INFO remove_padding(INFO_SPAN data) const override;
    // Exactly preserves trailing zero bytes when the authenticated original length is known.
    [[nodiscard]] INFO remove_padding_exact(INFO_SPAN data, std::size_t original_size) const;
};

class ANSIX923Padding final : public PaddingMethod {
public:
    using PaddingMethod::PaddingMethod;
    [[nodiscard]] INFO make_padding(INFO_SPAN data) const override;
    [[nodiscard]] INFO remove_padding(INFO_SPAN data) const override;
};

class PKCS7Padding final : public PaddingMethod {
public:
    using PaddingMethod::PaddingMethod;
    [[nodiscard]] INFO make_padding(INFO_SPAN data) const override;
    [[nodiscard]] INFO remove_padding(INFO_SPAN data) const override;
};

class ISO10126Padding final : public PaddingMethod {
public:
    using PaddingMethod::PaddingMethod;
    [[nodiscard]] INFO make_padding(INFO_SPAN data) const override;
    [[nodiscard]] INFO remove_padding(INFO_SPAN data) const override;
};

// Return false to cancel at a block or batch boundary. Called periodically
// from the coordinating processing thread, not worker threads. Do not access Qt widgets.
using BlockProgress = std::function<bool(std::size_t, std::size_t)>;

class SymmetricEncryptingContext {
public:
    SymmetricEncryptingContext(
        encryptionMethods encryption_mode,
        paddingMethods padding_mode,
        INFO key,
        std::shared_ptr<SymmetricAlgorithm> algorithm,
        std::optional<INFO> initialization_vector = std::nullopt,
        std::vector<INFO> additional_parameters = {});

    // Асинхронная работа с массивами байтов.
    [[nodiscard]] std::future<INFO> encrypt(const INFO& data) const;
    [[nodiscard]] std::future<INFO> decrypt(const INFO& data) const;

    [[nodiscard]] std::future<void> encrypt(const INFO& data, INFO& result) const;
    [[nodiscard]] std::future<void> decrypt(const INFO& data, INFO& result) const;

    // Асинхронная потоковая работа с файлами.
    [[nodiscard]] std::future<void> encrypt(const std::filesystem::path& input_file,
                                            const std::filesystem::path& output_file) const;
    [[nodiscard]] std::future<void> decrypt(const std::filesystem::path& input_file,
                                            const std::filesystem::path& output_file) const;

    // Encrypt/decrypt blocks already padded to a non-empty multiple of block_size().
    // Used by the authenticated message envelope, which verifies MAC before unpadding.
    [[nodiscard]] INFO encrypt_aligned_blocks(INFO_SPAN data, BlockProgress progress = {}) const;
    [[nodiscard]] INFO decrypt_aligned_blocks(INFO_SPAN data, BlockProgress progress = {}) const;

    [[nodiscard]] std::size_t block_size() const noexcept { return block_size_; }
    [[nodiscard]] encryptionMethods encryption_mode() const noexcept { return encryption_mode_; }
    [[nodiscard]] paddingMethods padding_mode() const noexcept { return padding_mode_; }

private:
    [[nodiscard]] INFO encrypt_sync(INFO_SPAN data) const;
    [[nodiscard]] INFO decrypt_sync(INFO_SPAN data) const;
    [[nodiscard]] std::unique_ptr<PaddingMethod> make_padding_object() const;

    encryptionMethods encryption_mode_;
    paddingMethods padding_mode_;
    std::shared_ptr<SymmetricAlgorithm> algorithm_;
    std::size_t block_size_;
    INFO iv_;
    std::vector<INFO> additional_parameters_;
};
