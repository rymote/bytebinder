/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

namespace bytebinder {
    /// @brief The instruction sets the assembler can produce code for.
    enum class instruction_set {
        x86,
        x86_64,
        arm64
    };

    /// @brief The instruction set this build of bytebinder runs on.
    [[nodiscard]] constexpr instruction_set native_instruction_set() noexcept {
#if defined(__aarch64__) || defined(_M_ARM64)
        return instruction_set::arm64;
#elif defined(__x86_64__) || defined(_M_X64)
        return instruction_set::x86_64;
#else
        return instruction_set::x86;
#endif
    }
}
