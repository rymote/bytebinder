/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include <cstdint>
#include <vector>

namespace bytebinder::arm64 {
    /**
     * @brief A small piece of executable memory that belongs to one hooked address.
     *        It starts with a jump to the detour, followed by the moved instructions.
     */
    struct hook_slot {
        uintptr_t address = 0;
        uintptr_t target = 0;
        std::vector<uint32_t> replaced_instructions;
    };
}
