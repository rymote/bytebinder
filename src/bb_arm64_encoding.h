/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include <cstdint>

/// Encodings of the few arm64 instructions that hooks and patches are made of.
namespace bytebinder::arm64 {
    inline constexpr uint32_t instruction_size = 4;
    inline constexpr uint32_t no_operation = 0xD503201F;
    inline constexpr uint32_t return_to_caller = 0xD65F03C0;

    /// How far b and bl reach, in either direction.
    inline constexpr int64_t branch_reach = 128 * 1024 * 1024;

    /// The register that calls may change on their way, so a jump can use it.
    inline constexpr uint32_t jump_register = 17;

    [[nodiscard]] constexpr bool is_branch_in_reach(uintptr_t from, uintptr_t to) {
        const auto distance = static_cast<int64_t>(to - from);
        return distance % instruction_size == 0 && distance >= -branch_reach && distance < branch_reach;
    }

    [[nodiscard]] constexpr uint32_t encode_branch(uintptr_t from, uintptr_t to) {
        return 0x14000000 | (static_cast<uint32_t>((to - from) >> 2) & 0x03FFFFFF);
    }

    [[nodiscard]] constexpr uint32_t encode_call(uintptr_t from, uintptr_t to) {
        return 0x94000000 | (static_cast<uint32_t>((to - from) >> 2) & 0x03FFFFFF);
    }

    [[nodiscard]] constexpr bool is_call(uint32_t instruction) {
        return (instruction & 0xFC000000) == 0x94000000;
    }

    /// Reads a signed field of @p width bits that starts at bit @p start.
    [[nodiscard]] constexpr int64_t signed_field(uint32_t instruction, uint32_t start, uint32_t width) {
        const uint64_t field = (instruction >> start) & ((uint64_t{1} << width) - 1);
        const uint64_t sign = uint64_t{1} << (width - 1);
        return static_cast<int64_t>((field ^ sign) - sign);
    }

    [[nodiscard]] constexpr uint32_t encode_jump_to_register(uint32_t register_number) {
        return 0xD61F0000 | register_number << 5;
    }

    [[nodiscard]] constexpr uint32_t encode_call_to_register(uint32_t register_number) {
        return 0xD63F0000 | register_number << 5;
    }

    /// ldr xN, with the value @p instruction_distance instructions further on.
    [[nodiscard]] constexpr uint32_t encode_load_literal(uint32_t register_number, uint32_t instruction_distance) {
        return 0x58000000 | (instruction_distance & 0x7FFFF) << 5 | register_number;
    }
}
