/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_api.h"

#include <cstddef>

namespace bytebinder {
    /// @brief Snapshot of a text search in flight.
    struct BYTEBINDER_API text_search_progress {
        size_t bytes_searched = 0;
        size_t bytes_total = 0;
        size_t matches_so_far = 0;
    };
}
