#include "Byte.h"

#include <stdexcept>

namespace bit_op {
namespace {

struct PhysicalBit {
    std::size_t byte_index;
    std::size_t bit_in_byte;
};

PhysicalBit to_physical(std::size_t bit_count,
                        std::size_t logical_index,
                        BitOrder order) {
    if (logical_index >= bit_count) {
        throw std::out_of_range("Bit index is outside the value");
    }

    if (order == BitOrder::MostSignificantFirst) {
        return {logical_index / 8, 7 - (logical_index % 8)};
    }

    const std::size_t byte_from_end = logical_index / 8;
    const std::size_t byte_index = (bit_count / 8 - 1) - byte_from_end;
    return {byte_index, logical_index % 8};
}

} // namespace

bool get_logical_bit(INFO_SPAN value,
                     std::size_t logical_index,
                     BitOrder order) {
    const auto p = to_physical(value.size() * 8, logical_index, order);
    return ((value[p.byte_index] >> p.bit_in_byte) & 0x01u) != 0;
}

void set_logical_bit(std::span<BYTE> value,
                     std::size_t logical_index,
                     BitOrder order,
                     bool bit) {
    const auto p = to_physical(value.size() * 8, logical_index, order);
    const BYTE mask = static_cast<BYTE>(1u << p.bit_in_byte);
    if (bit) {
        value[p.byte_index] = static_cast<BYTE>(value[p.byte_index] | mask);
    } else {
        value[p.byte_index] = static_cast<BYTE>(value[p.byte_index] & static_cast<BYTE>(~mask));
    }
}

INFO permutations_by_bytes(INFO_SPAN value,
                           std::span<const std::size_t> p_block,
                           BitOrder order,
                           IndexBase base) {
    if (value.empty() && !p_block.empty()) {
        throw std::invalid_argument("Cannot permute bits of an empty value");
    }
    if (p_block.size() % 8 != 0) {
        throw std::invalid_argument("P-block output size must be a multiple of 8 bits");
    }

    const std::size_t input_bits = value.size() * 8;
    const std::size_t index_base = base == IndexBase::One ? 1u : 0u;
    INFO result(p_block.size() / 8, 0);

    for (std::size_t out = 0; out < p_block.size(); ++out) {
        if (p_block[out] < index_base) {
            throw std::out_of_range("P-block contains an index below selected base");
        }
        const std::size_t in = p_block[out] - index_base;
        if (in >= input_bits) {
            throw std::out_of_range("P-block contains an index outside input value");
        }

        if (get_logical_bit(value, in, order)) {
            set_logical_bit(result, out, order, true);
        }
    }
    return result;
}

INFO xor_vectors(INFO_SPAN lhs, INFO_SPAN rhs) {
    if (lhs.size() != rhs.size()) {
        throw std::invalid_argument("XOR operands must have equal sizes");
    }
    INFO result(lhs.size());
    for (std::size_t i = 0; i < lhs.size(); ++i) {
        result[i] = static_cast<BYTE>(lhs[i] ^ rhs[i]);
    }
    return result;
}

void xor_in_place(INFO& lhs, INFO_SPAN rhs) {
    if (lhs.size() != rhs.size()) {
        throw std::invalid_argument("XOR operands must have equal sizes");
    }
    for (std::size_t i = 0; i < lhs.size(); ++i) {
        lhs[i] = static_cast<BYTE>(lhs[i] ^ rhs[i]);
    }
}

INFO add_number_to_bytes(INFO_SPAN value, std::uint64_t number) {
    INFO result(value.begin(), value.end());
    std::size_t i = result.size();
    std::uint64_t carry = number;

    while (i > 0 && carry != 0) {
        --i;
        const std::uint64_t sum = static_cast<std::uint64_t>(result[i]) + (carry & 0xFFu);
        result[i] = static_cast<BYTE>(sum & 0xFFu);
        carry = (carry >> 8u) + (sum >> 8u);
    }
    return result;
}

void add_bytes_in_place(INFO& state, INFO_SPAN delta) {
    if (state.size() != delta.size()) {
        throw std::invalid_argument("State and delta must have equal sizes");
    }

    unsigned carry = 0;
    for (std::size_t i = state.size(); i > 0; --i) {
        const unsigned sum = static_cast<unsigned>(state[i - 1])
                           + static_cast<unsigned>(delta[i - 1])
                           + carry;
        state[i - 1] = static_cast<BYTE>(sum & 0xFFu);
        carry = sum >> 8u;
    }
}

} // namespace bit_op
