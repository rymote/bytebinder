/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_hook_slot.h"
#include "bb_hook_slot_page.h"

#include <cstddef>
#include <mutex>
#include <optional>
#include <span>
#include <vector>

namespace bytebinder::arm64 {
    /**
     * @brief Hands out executable memory for hooks.
     *
     * Slots are never freed, because a thread may still be running in one after its
     * hook was removed. Hooking the same function again uses the same slot.
     */
    class hook_slot_allocator {
    public:
        static constexpr size_t slot_size = 128;

        static hook_slot_allocator& instance();

        /// @brief A slot that a single branch at @p target reaches, if there is room for one.
        [[nodiscard]] std::optional<uintptr_t> allocate_near(uintptr_t target, std::span<const uint32_t> replaced_instructions);

        /// @brief A slot anywhere.
        /// @throws memory_operation_exception when there is no memory left.
        [[nodiscard]] uintptr_t allocate(uintptr_t target, std::span<const uint32_t> replaced_instructions);

    private:
        [[nodiscard]] std::optional<uintptr_t> take(uintptr_t target, std::span<const uint32_t> replaced_instructions, bool has_to_be_near);

        std::mutex mutex;
        std::vector<hook_slot> slots;
        std::vector<hook_slot_page> pages;
    };
}
