#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

using BYTE = std::uint8_t;
using INFO = std::vector<BYTE>;
using INFO_SPAN = std::span<const BYTE>;

enum class BitOrder {
    LeastSignificantFirst,
    MostSignificantFirst
};

enum class IndexBase {
    Zero,
    One
};

namespace bit_op {
bool get_logical_bit(INFO_SPAN value, std::size_t logical_index, BitOrder order);
void set_logical_bit(std::span<BYTE> value,
                     std::size_t logical_index,
                     BitOrder order,
                     bool bit);

INFO permutations_by_bytes(INFO_SPAN value,
                           std::span<const std::size_t> p_block,
                           BitOrder order,
                           IndexBase base);

INFO xor_vectors(INFO_SPAN lhs, INFO_SPAN rhs);
void xor_in_place(INFO& lhs, INFO_SPAN rhs);

// Прибавление беззнакового числа к байтовому значению в big-endian виде
// по модулю 2^(8 * value.size()).
INFO add_number_to_bytes(INFO_SPAN value, std::uint64_t number);

void add_bytes_in_place(INFO& state, INFO_SPAN delta);

} // namespace bit_op
