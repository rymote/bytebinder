/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_function_detour.h"

#include <span>
#include <vector>

namespace bytebinder::arm64 {
    /**
     * @brief Detours a function on Apple silicon and on Linux on arm64.
     *
     * Its first instruction becomes a branch to a slot nearby, which jumps on to the
     * detour. A single instruction is replaced in one step, so nothing has to be
     * paused. When there is no free memory in reach of a branch, the first four
     * instructions become a jump that reaches everywhere.
     */
    class arm64_detour final : public function_detour {
    public:
        arm64_detour(uintptr_t target, uintptr_t detour, uintptr_t* original);

        bool remove() override;

    private:
        void write_target(std::span<const uint32_t> instructions) const;

        uintptr_t target;
        uintptr_t slot = 0;
        std::vector<uint32_t> replaced_instructions;
        std::vector<uint32_t> installed_instructions;
    };
}
