/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_function_detour.h"

#include <polyhook2/Detour/ADetour.hpp>

namespace bytebinder {
    /// @brief Detours a function in x86 code with PolyHook.
    class polyhook_detour final : public function_detour {
    public:
        polyhook_detour(uintptr_t target, uintptr_t detour, uintptr_t* original);

        bool remove() override;

    private:
        // PolyHook always writes 64 bits here, which is more than a pointer on x86.
        uint64_t trampoline = 0;
        std::unique_ptr<PLH::Detour> implementation;
    };
}
