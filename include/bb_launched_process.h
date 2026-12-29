/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_api.h"

#include <cstdint>

namespace bytebinder {
    /// @brief A program that launch_process started.
    struct BYTEBINDER_API launched_process {
        uint32_t process_id = 0;
        /// The first thread's id on Windows and Linux, 0 on macOS.
        uint64_t main_thread_id = 0;
    };
}
