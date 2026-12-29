/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */
#pragma once

#if defined(__APPLE__)

#include <cstdint>
#include <optional>

#include "bb_debug_event.h"

namespace bytebinder::darwin {
    struct mach_thread_step {
        uint64_t start_address = 0;
        bool was_requested = false;
        std::optional<debug_event> deferred_hit;
    };
}

#endif
