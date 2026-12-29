/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

/**
 * @file
 * @brief Writing into code that a process may be running at that moment.
 */

#include "bb_api.h"

#include <cstdint>
#include <span>

namespace bytebinder {
    class process;

    /**
     * @brief Writes @p code at @p address even when the page is read-only, puts
     *        the page's protection back, and makes the processor forget the old
     *        instructions.
     *
     * On macOS a page cannot be writable and executable at once, so a remote
     * target is paused for the moment its page is not executable. The calling
     * process can change its own code on Apple silicon, but on Intel only code on
     * pages that it is not running at that moment.
     *
     * @throws memory_operation_exception when not all of it could be written.
     */
    BYTEBINDER_API void write_code(const process& target, uintptr_t address, std::span<const uint8_t> code);
}
