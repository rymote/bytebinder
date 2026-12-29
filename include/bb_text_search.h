/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

/**
 * @file
 * @brief Finding text anywhere in a process, in UTF-8 and UTF-16 at once.
 *
 * Example:
 * @code
 * bb::text_search_options options;
 * options.matches_case = false;
 * for (const auto& match : bb::find_text(target, "game over", options).matches) {
 *     std::printf("0x%lx\n", match.address);
 * }
 * @endcode
 */

#include "bb_api.h"
#include "bb_text_search_options.h"
#include "bb_text_search_result.h"

#include <string_view>

namespace bytebinder {
    class process;

    /**
     * @brief Searches the readable memory of @p target for @p text, given in
     *        UTF-8. Text that crosses from one mapped region into the next is
     *        not found.
     * @throws memory_operation_exception when @p text is empty or not valid
     *         UTF-8, when no encoding is included, or when the module is not
     *         loaded.
     */
    [[nodiscard]] BYTEBINDER_API text_search_result find_text(
        const process& target,
        std::string_view text,
        const text_search_options& options = {});
}
