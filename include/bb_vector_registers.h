/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_api.h"

#include <array>
#include <cstddef>
#include <cstdint>

namespace bytebinder {
    /**
     * @brief A thread's 128-bit vector registers, which also carry its
     *        floating-point values: V0..V31 on aarch64 and XMM0..XMM15 on x86_64.
     *        Element 0 of a register is its lower half. A double fills that half,
     *        a float the lower 32 bits of it.
     */
    struct BYTEBINDER_API vector_registers {
    #if defined(__aarch64__) || defined(_M_ARM64)
        static constexpr size_t register_count = 32;
    #else
        static constexpr size_t register_count = 16;
    #endif

        using value = std::array<uint64_t, 2>;
        std::array<value, register_count> values{};
    };
}
