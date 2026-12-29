/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include <cstddef>
#include <cstdint>

namespace bytebinder::arm64 {
    /// @brief A page that hook slots are taken from.
    struct hook_slot_page {
        uintptr_t base = 0;
        size_t used_slots = 0;
    };
}
