/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_api.h"
#include "bb_memory_accessor.h"
#include "bb_text_search_progress.h"

#include <atomic>
#include <cstddef>
#include <functional>
#include <string>

namespace bytebinder {
    /// @brief Where and how find_text looks.
    struct BYTEBINDER_API text_search_options {
        bool includes_utf8 = true;
        bool includes_utf16 = true;
        /// Only the letters A to Z are treated alike when this is false.
        bool matches_case = true;
        /// Searches only this module when it is not empty.
        std::string module_name;
        int required_protection = protection::read;
        int forbidden_protection = protection::none;
        /// The search stops after this many matches. 0 means no limit.
        size_t max_results = 10000;
        const std::atomic<bool>* cancel = nullptr;
        std::function<void(const text_search_progress&)> on_progress;
    };
}
