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
    /// @brief A moved branch whose target moves along with it.
    struct internal_branch {
        size_t position = 0;
        size_t target_index = 0;
        uint32_t offset_start = 0;
        uint32_t offset_width = 0;
    };
}
