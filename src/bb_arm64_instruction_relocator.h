/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_arm64_internal_branch.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace bytebinder::arm64 {
    /**
     * @brief Rewrites instructions so that they do the same at another address.
     *
     * Most instructions can be copied. Those that mean something relative to their
     * own address are replaced with ones that name the absolute address.
     */
    class instruction_relocator {
    public:
        /**
         * @param source_address Where the instructions run today.
         * @param destination Where the result will run. Must be a multiple of 8.
         * @throws memory_operation_exception when an instruction cannot be moved.
         */
        instruction_relocator(uintptr_t source_address, std::span<const uint32_t> instructions, uintptr_t destination);

        /// @brief The moved instructions, followed by a jump to what came after them.
        [[nodiscard]] std::vector<uint32_t> relocate();

    private:
        void choose_scratch_register();
        void relocate_one(uint32_t instruction, uintptr_t address);
        void relocate_literal_load(uint32_t instruction, uintptr_t literal_address);
        void relocate_conditional_branch(uint32_t instruction, uint32_t inverted, uint32_t offset_start, uint32_t offset_width, uintptr_t target);
        void emit_jump(uintptr_t target);
        void emit_load_value(uint32_t register_number, uint64_t value);
        void emit_branch_to_moved(uint32_t instruction, uint32_t offset_start, uint32_t offset_width, uintptr_t target);
        [[nodiscard]] bool is_moved(uintptr_t address) const;
        [[nodiscard]] uint32_t scratch() const;
        void place_literals();

        uintptr_t source_address;
        std::span<const uint32_t> instructions;
        uintptr_t destination;
        uint32_t scratch_register = 0;
        std::vector<uint32_t> code;
        std::vector<size_t> new_positions;
        std::vector<std::pair<size_t, uint64_t>> literals;
        std::vector<internal_branch> internal_branches;
    };
}
