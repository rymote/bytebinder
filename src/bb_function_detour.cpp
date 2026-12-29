/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#include "bb_function_detour.h"

#if defined(__aarch64__) && !defined(_WIN32)
    #include "bb_arm64_detour.h"
#else
    #include "bb_polyhook_detour.h"
#endif

namespace bytebinder {
    std::unique_ptr<function_detour> function_detour::install(uintptr_t target, uintptr_t detour, uintptr_t* original) {
#if defined(__aarch64__) && !defined(_WIN32)
        return std::make_unique<arm64::arm64_detour>(target, detour, original);
#else
        return std::make_unique<polyhook_detour>(target, detour, original);
#endif
    }
}
