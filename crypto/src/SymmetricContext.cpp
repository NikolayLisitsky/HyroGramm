#include "SymmetricContext.h"
#include "SecureRandom.h"

#include <algorithm>
#include <fstream>
#include <stdexcept>
#include <thread>

namespace {

constexpr std::size_t FILE_CHUNK_SIZE = 64 * 1024; 

std::size_t padding_length(std::size_t data_size, std::size_t block_size) {
    const std::size_t remainder = data_size % block_size;
    return remainder == 0 ? block_size : block_size - remainder;
}

void validate_padding_block_size(std::size_t block_size) {
    if (block_size == 0 || block_size > 255) {
        throw std::invalid_argument("Padding block size must be in [1, 255]");
    }
}

INFO slice(INFO_SPAN data, std::size_t offset, std::size_t count) {
    return INFO(data.begin() + static_cast<std::ptrdiff_t>(offset),
                data.begin() + static_cast<std::ptrdiff_t>(offset + count));
}

void write_bytes(std::ofstream& output, INFO_SPAN data) {
    if (!data.empty()) {
        output.write(reinterpret_cast<const char*>(data.data()),
                     static_cast<std::streamsize>(data.size()));
    }
    if (!output) {
        throw std::runtime_error("Failed to write output file");
    }
}

template <class Fn>
void parallel_for_blocks(std::size_t block_count, Fn&& fn) {
    if (block_count == 0) {
        return;
    }

    const std::size_t hardware = std::max<std::size_t>(1, std::thread::hardware_concurrency());
    const std::size_t workers_count = std::min({hardware, std::size_t(8), block_count});
    if (workers_count == 1 || block_count < 1024) {
        for (std::size_t i = 0; i < block_count; ++i) fn(i);
        return;
    }
    const std::size_t blocks_per_worker = (block_count + workers_count - 1) / workers_count;

    std::vector<std::future<void>> workers;
    workers.reserve(workers_count);

    for (std::size_t worker = 0; worker < workers_count; ++worker) {
        const std::size_t begin = worker * blocks_per_worker;
        const std::size_t end = std::min(block_count, begin + blocks_per_worker);
        if (begin >= end) {
            break;
        }

        workers.push_back(std::async(std::launch::async, [begin, end, &fn] {
            for (std::size_t i = begin; i < end; ++i) {
                fn(i);
            }
        }));
    }

    for (auto& worker : workers) {
        worker.get();
    }
}

class ModeProcessor {
public:
    ModeProcessor(std::shared_ptr<SymmetricAlgorithm> algorithm,
                  encryptionMethods mode,
                  INFO_SPAN iv,
                  const std::vector<INFO>& additional_parameters,
                  BlockProgress progress = {})
        : progress_(std::move(progress)),
          algorithm_(std::move(algorithm)),
          mode_(mode),
          block_size_(algorithm_->get_block_size()),
          feedback_(iv.begin(), iv.end()),
          counter_base_(iv.begin(), iv.end()),
          random_state_(iv.begin(), iv.end()) {

        if (mode_ == encryptionMethods::Random_Delta) {
            if (!additional_parameters.empty()) {
                delta_ = additional_parameters.front();
                if (delta_.size() != block_size_) {
                    throw std::invalid_argument("Random Delta delta must equal cipher block size");
                }
            } else {
                delta_.assign(block_size_, 0);
                const std::size_t half = block_size_ / 2;
                std::copy(iv.begin() + static_cast<std::ptrdiff_t>(half),
                          iv.end(),
                          delta_.begin() + static_cast<std::ptrdiff_t>(half));
            }

            if (std::all_of(delta_.begin(), delta_.end(), [](BYTE b) { return b == 0; })) {
                throw std::invalid_argument("Random Delta requires a non-zero delta");
            }
        }
    }

    INFO encrypt(INFO_SPAN data) {
        validate_block_data(data);
        switch (mode_) {
            case encryptionMethods::ECB:          return ecb(data, true);
            case encryptionMethods::CBC:          return cbc_encrypt(data);
            case encryptionMethods::PCBC:         return pcbc_encrypt(data);
            case encryptionMethods::CFB:          return cfb_encrypt(data);
            case encryptionMethods::OFB:          return ofb(data);
            case encryptionMethods::CTR:          return ctr(data);
            case encryptionMethods::Random_Delta: return random_delta(data);
        }
        throw std::logic_error("Unknown encryption mode");
    }

    INFO decrypt(INFO_SPAN data) {
        validate_block_data(data);
        switch (mode_) {
            case encryptionMethods::ECB:          return ecb(data, false);
            case encryptionMethods::CBC:          return cbc_decrypt(data);
            case encryptionMethods::PCBC:         return pcbc_decrypt(data);
            case encryptionMethods::CFB:          return cfb_decrypt(data);
            case encryptionMethods::OFB:          return ofb(data);
            case encryptionMethods::CTR:          return ctr(data);
            case encryptionMethods::Random_Delta: return random_delta(data);
        }
        throw std::logic_error("Unknown encryption mode");
    }

private:
    void validate_block_data(INFO_SPAN data) const {
        if (data.size() % block_size_ != 0) {
            throw std::invalid_argument("Mode input must contain whole cipher blocks");
        }
    }

    void checkpoint(std::size_t block, std::size_t total) const {
        if (progress_ && (block % 4096 == 0 || block == total) && !progress_(block, total))
            throw std::runtime_error("Operation cancelled");
    }

    template <typename Work>
    void apply_blocks(std::size_t count, Work&& work) const {
        if (!progress_) { parallel_for_blocks(count, work); return; }
        // The coordinating thread alone calls the progress callback after workers join.
        constexpr std::size_t batch = 16384;
        for (std::size_t begin = 0; begin < count; begin += batch) {
            checkpoint(begin, count);
            parallel_for_blocks(std::min(batch, count - begin),
                                [&](std::size_t i) { work(begin + i); });
        }
        checkpoint(count, count);
    }

    INFO ecb(INFO_SPAN data, bool encrypting) {
        const std::size_t count = data.size() / block_size_;
        INFO result(data.size());
        apply_blocks(count, [&](std::size_t i) {
            const INFO_SPAN block(data.data() + i * block_size_, block_size_);
            const INFO transformed = encrypting ? algorithm_->encrypt(block) : algorithm_->decrypt(block);
            std::copy(transformed.begin(), transformed.end(), result.begin() + i * block_size_);
        });
        return result;
    }

    INFO cbc_encrypt(INFO_SPAN data) {
        INFO result(data.size());
        for (std::size_t offset = 0; offset < data.size(); offset += block_size_) {
            checkpoint(offset / block_size_, data.size() / block_size_);
            const INFO_SPAN plain(data.data() + offset, block_size_);
            INFO mixed = bit_op::xor_vectors(plain, feedback_);
            INFO encrypted = algorithm_->encrypt(mixed);
            std::copy(encrypted.begin(), encrypted.end(),
                      result.begin() + static_cast<std::ptrdiff_t>(offset));
            feedback_ = std::move(encrypted);
        }
        checkpoint(data.size() / block_size_, data.size() / block_size_);
        return result;
    }

    INFO cbc_decrypt(INFO_SPAN data) {
        const std::size_t count = data.size() / block_size_;
        INFO result(data.size());
        apply_blocks(count, [&](std::size_t i) {
            const std::size_t offset = i * block_size_;
            const INFO_SPAN previous = i == 0 ? INFO_SPAN(feedback_)
                : INFO_SPAN(data.data() + offset - block_size_, block_size_);
            const INFO decoded = algorithm_->decrypt(INFO_SPAN(data.data() + offset, block_size_));
            for (std::size_t j = 0; j < block_size_; ++j)
                result[offset + j] = static_cast<BYTE>(decoded[j] ^ previous[j]);
        });
        if (count) feedback_ = slice(data, data.size() - block_size_, block_size_);
        return result;
    }

    INFO pcbc_encrypt(INFO_SPAN data) {
        INFO result(data.size());
        for (std::size_t offset = 0; offset < data.size(); offset += block_size_) {
            checkpoint(offset / block_size_, data.size() / block_size_);
            const INFO plain = slice(data, offset, block_size_);
            INFO mixed = bit_op::xor_vectors(plain, feedback_);
            INFO cipher = algorithm_->encrypt(mixed);
            std::copy(cipher.begin(), cipher.end(),
                      result.begin() + static_cast<std::ptrdiff_t>(offset));
            feedback_ = bit_op::xor_vectors(plain, cipher);
        }
        checkpoint(data.size() / block_size_, data.size() / block_size_);
        return result;
    }

    INFO pcbc_decrypt(INFO_SPAN data) {
        INFO result(data.size());
        for (std::size_t offset = 0; offset < data.size(); offset += block_size_) {
            checkpoint(offset / block_size_, data.size() / block_size_);
            const INFO cipher = slice(data, offset, block_size_);
            INFO decoded = algorithm_->decrypt(cipher);
            INFO plain = bit_op::xor_vectors(decoded, feedback_);
            std::copy(plain.begin(), plain.end(),
                      result.begin() + static_cast<std::ptrdiff_t>(offset));
            feedback_ = bit_op::xor_vectors(plain, cipher);
        }
        checkpoint(data.size() / block_size_, data.size() / block_size_);
        return result;
    }

    INFO cfb_encrypt(INFO_SPAN data) {
        INFO result(data.size());
        for (std::size_t offset = 0; offset < data.size(); offset += block_size_) {
            checkpoint(offset / block_size_, data.size() / block_size_);
            INFO stream = algorithm_->encrypt(feedback_);
            const INFO_SPAN plain(data.data() + offset, block_size_);
            INFO cipher = bit_op::xor_vectors(plain, stream);
            std::copy(cipher.begin(), cipher.end(),
                      result.begin() + static_cast<std::ptrdiff_t>(offset));
            feedback_ = std::move(cipher);
        }
        checkpoint(data.size() / block_size_, data.size() / block_size_);
        return result;
    }

    INFO cfb_decrypt(INFO_SPAN data) {
        const std::size_t count = data.size() / block_size_;
        INFO result(data.size());
        apply_blocks(count, [&](std::size_t i) {
            const std::size_t offset = i * block_size_;
            const INFO_SPAN previous = i == 0 ? INFO_SPAN(feedback_)
                : INFO_SPAN(data.data() + offset - block_size_, block_size_);
            const INFO decoded = algorithm_->encrypt(previous);
            for (std::size_t j = 0; j < block_size_; ++j)
                result[offset + j] = static_cast<BYTE>(data[offset + j] ^ decoded[j]);
        });
        if (count) feedback_ = slice(data, data.size() - block_size_, block_size_);
        return result;
    }

    INFO ofb(INFO_SPAN data) {
        INFO result(data.size());
        for (std::size_t offset = 0; offset < data.size(); offset += block_size_) {
            checkpoint(offset / block_size_, data.size() / block_size_);
            feedback_ = algorithm_->encrypt(feedback_);
            const INFO_SPAN block(data.data() + offset, block_size_);
            INFO transformed = bit_op::xor_vectors(block, feedback_);
            std::copy(transformed.begin(), transformed.end(),
                      result.begin() + static_cast<std::ptrdiff_t>(offset));
        }
        checkpoint(data.size() / block_size_, data.size() / block_size_);
        return result;
    }

    INFO ctr(INFO_SPAN data) {
        const std::size_t block_count = data.size() / block_size_;
        INFO result(data.begin(), data.end());
        const std::uint64_t base_index = block_index_;

        auto work = [&](std::size_t i) {
            const INFO counter = bit_op::add_number_to_bytes(counter_base_, base_index + i);
            const INFO stream = algorithm_->encrypt(counter);
            const std::size_t offset = i * block_size_;
            for (std::size_t j = 0; j < block_size_; ++j) {
                result[offset + j] = static_cast<BYTE>(data[offset + j] ^ stream[j]);
            }
        };
        apply_blocks(block_count, work);
        block_index_ += block_count;
        return result;
    }

    INFO random_delta(INFO_SPAN data) {
        INFO result(data.size());
        const std::size_t count = data.size() / block_size_;
        constexpr std::size_t batch = 16384;
        for (std::size_t begin = 0; begin < count; begin += batch) {
            checkpoint(begin, count);
            const std::size_t n = std::min(batch, count - begin);
            INFO states(n * block_size_);
            for (std::size_t i = 0; i < n; ++i) {
                std::copy(random_state_.begin(), random_state_.end(), states.begin() + i * block_size_);
                bit_op::add_bytes_in_place(random_state_, delta_);
            }
            parallel_for_blocks(n, [&](std::size_t i) {
                const INFO stream = algorithm_->encrypt(INFO_SPAN(states.data() + i * block_size_, block_size_));
                const std::size_t offset = (begin + i) * block_size_;
                for (std::size_t j = 0; j < block_size_; ++j)
                    result[offset + j] = static_cast<BYTE>(data[offset + j] ^ stream[j]);
            });
        }
        checkpoint(count, count);
        return result;
    }

    BlockProgress progress_;
    std::shared_ptr<SymmetricAlgorithm> algorithm_;
    encryptionMethods mode_;
    std::size_t block_size_;
    INFO feedback_;
    INFO counter_base_;
    std::uint64_t block_index_ = 0;
    INFO random_state_;
    INFO delta_;
};

}

INFO ZerosPadding::make_padding(INFO_SPAN data) const {
    validate_padding_block_size(block_size_);
    const std::size_t count = padding_length(data.size(), block_size_);
    INFO result(data.begin(), data.end());
    result.resize(result.size() + count, 0);
    return result;
}

INFO ZerosPadding::remove_padding(INFO_SPAN data) const {
    validate_padding_block_size(block_size_);
    if (data.empty() || data.size() % block_size_ != 0) {
        throw std::runtime_error("Invalid Zeros padding: data size");
    }
    std::size_t count = 0;
    while (count < block_size_ && count < data.size() && data[data.size() - 1 - count] == 0) {
        ++count;
    }
    if (count == 0) {
        throw std::runtime_error("Invalid Zeros padding: no trailing zero byte");
    }
    return INFO(data.begin(), data.end() - static_cast<std::ptrdiff_t>(count));
}

INFO ZerosPadding::remove_padding_exact(INFO_SPAN data, std::size_t original_size) const {
    validate_padding_block_size(block_size_);
    if (data.empty() || data.size() % block_size_ != 0 ||
        original_size >= data.size() || data.size() - original_size > block_size_) {
        throw std::runtime_error("Invalid Zeros padding length");
    }
    if (!std::all_of(data.begin() + static_cast<std::ptrdiff_t>(original_size),
                     data.end(), [](BYTE b) { return b == 0; })) {
        throw std::runtime_error("Invalid Zeros padding contents");
    }
    return INFO(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(original_size));
}

INFO ANSIX923Padding::make_padding(INFO_SPAN data) const {
    validate_padding_block_size(block_size_);
    const std::size_t count = padding_length(data.size(), block_size_);
    INFO result(data.begin(), data.end());
    result.resize(result.size() + count, 0);
    result.back() = static_cast<BYTE>(count);
    return result;
}

INFO ANSIX923Padding::remove_padding(INFO_SPAN data) const {
    validate_padding_block_size(block_size_);
    if (data.empty() || data.size() % block_size_ != 0) {
        throw std::runtime_error("Invalid ANSI X9.23 padding: data size");
    }
    const std::size_t count = data.back();
    if (count == 0 || count > block_size_ || count > data.size()) {
        throw std::runtime_error("Invalid ANSI X9.23 padding length");
    }
    const std::size_t start = data.size() - count;
    for (std::size_t i = start; i + 1 < data.size(); ++i) {
        if (data[i] != 0) {
            throw std::runtime_error("Invalid ANSI X9.23 padding bytes");
        }
    }
    return INFO(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(start));
}

INFO PKCS7Padding::make_padding(INFO_SPAN data) const {
    validate_padding_block_size(block_size_);
    const std::size_t count = padding_length(data.size(), block_size_);
    INFO result(data.begin(), data.end());
    result.resize(result.size() + count, static_cast<BYTE>(count));
    return result;
}

INFO PKCS7Padding::remove_padding(INFO_SPAN data) const {
    validate_padding_block_size(block_size_);
    if (data.empty() || data.size() % block_size_ != 0) {
        throw std::runtime_error("Invalid PKCS7 padding: data size");
    }
    const std::size_t count = data.back();
    if (count == 0 || count > block_size_ || count > data.size()) {
        throw std::runtime_error("Invalid PKCS7 padding length");
    }
    for (std::size_t i = data.size() - count; i < data.size(); ++i) {
        if (data[i] != count) {
            throw std::runtime_error("Invalid PKCS7 padding bytes");
        }
    }
    return INFO(data.begin(), data.end() - static_cast<std::ptrdiff_t>(count));
}

INFO ISO10126Padding::make_padding(INFO_SPAN data) const {
    validate_padding_block_size(block_size_);
    const std::size_t count = padding_length(data.size(), block_size_);
    INFO result(data.begin(), data.end());
    const std::size_t old_size = result.size();
    result.resize(old_size + count);

    if (count > 1) {
        hyro::crypto::secure_random_bytes(std::span<BYTE>(result.data() + old_size, count - 1));
    }
    result.back() = static_cast<BYTE>(count);
    return result;
}

INFO ISO10126Padding::remove_padding(INFO_SPAN data) const {
    validate_padding_block_size(block_size_);
    if (data.empty() || data.size() % block_size_ != 0) {
        throw std::runtime_error("Invalid ISO 10126 padding: data size");
    }
    const std::size_t count = data.back();
    if (count == 0 || count > block_size_ || count > data.size()) {
        throw std::runtime_error("Invalid ISO 10126 padding length");
    }
    return INFO(data.begin(), data.end() - static_cast<std::ptrdiff_t>(count));
}

SymmetricEncryptingContext::SymmetricEncryptingContext(
    encryptionMethods encryption_mode,
    paddingMethods padding_mode,
    INFO key,
    std::shared_ptr<SymmetricAlgorithm> algorithm,
    std::optional<INFO> initialization_vector,
    std::vector<INFO> additional_parameters)
    : encryption_mode_(encryption_mode),
      padding_mode_(padding_mode),
      algorithm_(std::move(algorithm)),
      block_size_(algorithm_ ? algorithm_->get_block_size() : 0),
      additional_parameters_(std::move(additional_parameters)) {

    if (!algorithm_) {
        throw std::invalid_argument("Symmetric algorithm must not be null");
    }
    if (block_size_ == 0) {
        throw std::invalid_argument("Cipher block size must be positive");
    }

    algorithm_->set_key(key);

    if (encryption_mode_ == encryptionMethods::ECB) {
        if (initialization_vector.has_value() && !initialization_vector->empty()) {
            throw std::invalid_argument("ECB does not use an initialization vector");
        }
    } else {
        if (!initialization_vector.has_value()) {
            throw std::invalid_argument("Selected mode requires an initialization vector");
        }
        if (initialization_vector->size() != block_size_) {
            throw std::invalid_argument("Initialization vector must equal cipher block size");
        }
        iv_ = std::move(*initialization_vector);
    }

    if (encryption_mode_ == encryptionMethods::Random_Delta &&
        !additional_parameters_.empty() &&
        additional_parameters_.front().size() != block_size_) {
        throw std::invalid_argument("Random Delta additional delta must equal cipher block size");
    }
}

std::unique_ptr<PaddingMethod> SymmetricEncryptingContext::make_padding_object() const {
    switch (padding_mode_) {
        case paddingMethods::Zeros:      return std::make_unique<ZerosPadding>(block_size_);
        case paddingMethods::ANSI_X_923: return std::make_unique<ANSIX923Padding>(block_size_);
        case paddingMethods::PKCS7:      return std::make_unique<PKCS7Padding>(block_size_);
        case paddingMethods::ISO_10126:  return std::make_unique<ISO10126Padding>(block_size_);
    }
    throw std::logic_error("Unknown padding mode");
}

INFO SymmetricEncryptingContext::encrypt_sync(INFO_SPAN data) const {
    const auto padding = make_padding_object();
    const INFO padded = padding->make_padding(data);
    ModeProcessor processor(algorithm_, encryption_mode_, iv_, additional_parameters_);
    return processor.encrypt(padded);
}

INFO SymmetricEncryptingContext::decrypt_sync(INFO_SPAN data) const {
    if (data.empty() || data.size() % block_size_ != 0) {
        throw std::invalid_argument("Ciphertext must be a non-zero multiple of cipher block size");
    }
    ModeProcessor processor(algorithm_, encryption_mode_, iv_, additional_parameters_);
    const INFO padded = processor.decrypt(data);
    const auto padding = make_padding_object();
    return padding->remove_padding(padded);
}

INFO SymmetricEncryptingContext::encrypt_aligned_blocks(INFO_SPAN data, BlockProgress progress) const {
    if (data.empty() || data.size() % block_size_ != 0) {
        throw std::invalid_argument("Expected non-empty aligned plaintext blocks");
    }
    ModeProcessor processor(algorithm_, encryption_mode_, iv_, additional_parameters_, std::move(progress));
    return processor.encrypt(data);
}

INFO SymmetricEncryptingContext::decrypt_aligned_blocks(INFO_SPAN data, BlockProgress progress) const {
    if (data.empty() || data.size() % block_size_ != 0) {
        throw std::invalid_argument("Expected non-empty aligned ciphertext blocks");
    }
    ModeProcessor processor(algorithm_, encryption_mode_, iv_, additional_parameters_, std::move(progress));
    return processor.decrypt(data);
}

std::future<INFO> SymmetricEncryptingContext::encrypt(const INFO& data) const {
    return std::async(std::launch::async, [this, data] {
        return encrypt_sync(data);
    });
}

std::future<INFO> SymmetricEncryptingContext::decrypt(const INFO& data) const {
    return std::async(std::launch::async, [this, data] {
        return decrypt_sync(data);
    });
}

std::future<void> SymmetricEncryptingContext::encrypt(const INFO& data, INFO& result) const {
    return std::async(std::launch::async, [this, data, &result] {
        result = encrypt_sync(data);
    });
}

std::future<void> SymmetricEncryptingContext::decrypt(const INFO& data, INFO& result) const {
    return std::async(std::launch::async, [this, data, &result] {
        result = decrypt_sync(data);
    });
}

std::future<void> SymmetricEncryptingContext::encrypt(
    const std::filesystem::path& input_file,
    const std::filesystem::path& output_file) const {

    return std::async(std::launch::async, [this, input_file, output_file] {
        std::ifstream input(input_file, std::ios::binary);
        if (!input) {
            throw std::runtime_error("Cannot open input file: " + input_file.string());
        }
        std::ofstream output(output_file, std::ios::binary | std::ios::trunc);
        if (!output) {
            throw std::runtime_error("Cannot open output file: " + output_file.string());
        }

        ModeProcessor processor(algorithm_, encryption_mode_, iv_, additional_parameters_);
        const auto padding = make_padding_object();
        INFO pending;
        pending.reserve(FILE_CHUNK_SIZE + block_size_);
        INFO buffer(FILE_CHUNK_SIZE);

        while (input) {
            input.read(reinterpret_cast<char*>(buffer.data()),
                       static_cast<std::streamsize>(buffer.size()));
            const std::streamsize read_count = input.gcount();
            if (read_count > 0) {
                pending.insert(pending.end(), buffer.begin(),
                               buffer.begin() + read_count);
            }
            if (!input && !input.eof()) {
                throw std::runtime_error("Error while reading input file");
            }

            const std::size_t full_size = (pending.size() / block_size_) * block_size_;
            if (full_size > 0) {
                const INFO encrypted = processor.encrypt(
                    INFO_SPAN(pending.data(), full_size));
                write_bytes(output, encrypted);
                pending.erase(pending.begin(),
                              pending.begin() + static_cast<std::ptrdiff_t>(full_size));
            }
        }
        const INFO final_padded = padding->make_padding(pending);
        const INFO final_encrypted = processor.encrypt(final_padded);
        write_bytes(output, final_encrypted);
    });
}

std::future<void> SymmetricEncryptingContext::decrypt(
    const std::filesystem::path& input_file,
    const std::filesystem::path& output_file) const {

    return std::async(std::launch::async, [this, input_file, output_file] {
        std::ifstream input(input_file, std::ios::binary);
        if (!input) {
            throw std::runtime_error("Cannot open input file: " + input_file.string());
        }
        std::ofstream output(output_file, std::ios::binary | std::ios::trunc);
        if (!output) {
            throw std::runtime_error("Cannot open output file: " + output_file.string());
        }

        ModeProcessor processor(algorithm_, encryption_mode_, iv_, additional_parameters_);
        const auto padding = make_padding_object();
        INFO pending;
        pending.reserve(FILE_CHUNK_SIZE + 2 * block_size_);
        INFO buffer(FILE_CHUNK_SIZE);

        while (input) {
            input.read(reinterpret_cast<char*>(buffer.data()),
                       static_cast<std::streamsize>(buffer.size()));
            const std::streamsize read_count = input.gcount();
            if (read_count > 0) {
                pending.insert(pending.end(), buffer.begin(),
                               buffer.begin() + read_count);
            }
            if (!input && !input.eof()) {
                throw std::runtime_error("Error while reading encrypted file");
            }
            const std::size_t full_blocks = pending.size() / block_size_;
            if (full_blocks > 1) {
                const std::size_t process_size = (full_blocks - 1) * block_size_;
                const INFO decrypted = processor.decrypt(
                    INFO_SPAN(pending.data(), process_size));
                write_bytes(output, decrypted);
                pending.erase(pending.begin(),
                              pending.begin() + static_cast<std::ptrdiff_t>(process_size));
            }
        }

        if (pending.empty() || pending.size() % block_size_ != 0) {
            throw std::runtime_error("Encrypted file is empty or truncated");
        }

        const INFO final_padded = processor.decrypt(pending);
        const INFO final_plain = padding->remove_padding(final_padded);
        write_bytes(output, final_plain);
    });
}
