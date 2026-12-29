/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_arm64_encoding.h"

#include <cstddef>

namespace bytebinder::arm64 {
    /// @brief Sixteen bytes of code that jump to any address.
    struct absolute_jump {
        uint32_t load = encode_load_literal(jump_register, 2);
        uint32_t jump = encode_jump_to_register(jump_register);
        uint32_t destination_low = 0;
        uint32_t destination_high = 0;

        constexpr explicit absolute_jump(uint64_t destination)
            : destination_low(static_cast<uint32_t>(destination)), destination_high(static_cast<uint32_t>(destination >> 32)) {}
    };

    inline constexpr size_t absolute_jump_destination_offset = offsetof(absolute_jump, destination_low);
}
