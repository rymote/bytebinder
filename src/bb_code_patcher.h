/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace bytebinder::arm64 {
    /**
     * @brief Replaces code in this process on arm64.
     *
     * macOS never lets a page be writable and executable at once. The patch is
     * therefore made in a copy of the page, which then takes the place of the
     * original in one step. On Linux the page is writable for a moment and each
     * instruction is replaced in one step. Either way other threads can keep
     * running code on the page.
     *
     * Memory that is not executable is simply written.
     *
     * @throws memory_operation_exception when the system does not allow it.
     */
    void patch_code(uintptr_t address, std::span<const uint8_t> code);

    /**
     * @brief Like patch_code, for more than one instruction: every other thread is
     *        paused, and none of them is in the middle of the replaced code.
     *
     * @throws memory_operation_exception also when a thread stays in that code.
     */
    void patch_code_with_threads_paused(uintptr_t address, std::span<const uint8_t> code);

    /// @brief The reason why this process may not change its code, if there is one.
    [[nodiscard]] std::optional<std::string> code_patching_obstacle();

    [[nodiscard]] bool is_executable(uintptr_t address);

    /**
     * @brief Lets jumps through a register land anywhere in the code around @p address.
     *
     * Linux programs can be built so that such a jump may only land on a marked
     * instruction, which moved code does not always do. Does nothing on macOS.
     */
    void allow_jumps_into_code(uintptr_t address);
}
