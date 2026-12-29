/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

/**
 * @file
 * @brief Starting a program, optionally held before its first instruction so a
 *        debugger can be attached or breakpoints set in its startup code.
 *
 * Example:
 * @code
 * bb::launch_options options;
 * options.executable = "/opt/tools/server";
 * options.starts_suspended = true;
 * const auto launched = bb::launch_process(options);
 * auto target = bb::process::attach(launched.process_id);
 * const auto entry = bb::find_entry_point(target);
 * bb::resume_launched(launched);
 * @endcode
 */

#include "bb_api.h"
#include "bb_launch_options.h"
#include "bb_launched_process.h"

#include <cstdint>
#include <optional>

namespace bytebinder {
    class process;

    /**
     * @brief Starts a program. It keeps running when the caller exits. Its
     *        output goes where the caller's goes, and it gets no input.
     * @throws memory_operation_exception with the system's reason on failure.
     */
    [[nodiscard]] BYTEBINDER_API launched_process launch_process(const launch_options& options);

    /// @brief Lets a program run that was launched with starts_suspended.
    ///        Returns false when it no longer exists.
    BYTEBINDER_API bool resume_launched(const launched_process& launched);

    /// @brief Ends a process at once, without giving it a chance to save
    ///        anything. Returns false when it does not exist or may not be ended.
    BYTEBINDER_API bool terminate_process(uint32_t process_id);

    /**
     * @brief The address of the first instruction of the program's own code:
     *        what LC_MAIN names on macOS, and the header's entry point on
     *        Windows and Linux. The system's loader runs before it. Works on a
     *        process that has not run yet, when its modules cannot be listed.
     */
    [[nodiscard]] BYTEBINDER_API std::optional<uintptr_t> find_entry_point(const process& target);
}
