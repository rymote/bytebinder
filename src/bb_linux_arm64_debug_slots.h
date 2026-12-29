/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_watchpoint.h"

#include <cstdint>
#include <optional>

#include <sys/types.h>

struct user_hwdebug_state;

namespace bytebinder {
    /**
     * @brief The hardware debug slots of a stopped thread on Linux on arm64.
     *
     * The processor has separate registers for watching data and for stopping at an
     * instruction. Both share the slot numbers 0 to 3 here, and a slot uses one of them.
     */
    class linux_arm64_debug_slots {
    public:
        static constexpr int slot_count = 4;

        explicit linux_arm64_debug_slots(pid_t thread_id) : thread_id(thread_id) {}

        bool set(int slot, const watchpoint& point) const;
        bool clear(int slot) const;

        /// @brief The slot that watches the data closest to @p accessed_address, or -1.
        [[nodiscard]] int data_slot_for(uintptr_t accessed_address) const;

        /// @brief The slot that stops at @p instruction_address, or -1.
        [[nodiscard]] int execute_slot_for(uintptr_t instruction_address) const;

        /**
         * @brief Runs one instruction with every slot off. A slot stops the thread before
         *        its instruction, so it would stop there forever otherwise.
         *
         * @return The wait status when something else than the finished step stopped the thread.
         */
        [[nodiscard]] std::optional<int> step_over() const;

    private:
        [[nodiscard]] bool read(int register_set, user_hwdebug_state& state) const;
        bool write(int register_set, const user_hwdebug_state& state) const;
        bool change(int register_set, int slot, uint64_t address, uint32_t control) const;

        pid_t thread_id;
    };
}
