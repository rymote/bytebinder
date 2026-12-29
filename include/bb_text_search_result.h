/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_api.h"
#include "bb_text_match.h"

#include <cstddef>
#include <vector>

namespace bytebinder {
    /// @brief What find_text found, in address order.
    struct BYTEBINDER_API text_search_result {
        std::vector<text_match> matches;
        size_t bytes_searched = 0;
        /// True when the search stopped at max_results, so there may be more.
        bool reached_limit = false;
    };
}
