/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include <cstdint>
#include <memory>

namespace bytebinder {
    /**
     * @brief An installed detour of one function in this process. PolyHook does the
     *        work on x86, arm64_detour on arm64.
     */
    class function_detour {
    public:
        virtual ~function_detour() = default;

        /// @brief Gives the function its original behavior back.
        virtual bool remove() = 0;

        /**
         * @brief Sends every call of @p target to @p detour.
         * @param original When not null, receives the address that still runs the
         *        original function. It is set before the first call can arrive.
         * @throws memory_operation_exception when the function cannot be hooked.
         */
        static std::unique_ptr<function_detour> install(uintptr_t target, uintptr_t detour, uintptr_t* original);
    };
}
