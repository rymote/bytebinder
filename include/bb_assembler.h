/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

/**
 * @file
 * @brief Turning assembly text into machine code, the reverse of mem::disasm.
 *
 * x86 and x86_64 use Intel syntax. arm64 uses the syntax ARM's own manuals use,
 * which is also what disassemblers print. The target instruction set does not
 * have to be the one this process runs on.
 *
 * Example:
 * @code
 * const auto code = bb::assemble("mov eax, 1; ret", target_address,
 *                                bb::instruction_set::x86_64);
 * bb::write_code(target, target_address, code);
 * @endcode
 */

#include "bb_api.h"
#include "bb_instruction_set.h"

#include <cstdint>
#include <string_view>
#include <vector>

namespace bytebinder {
    /**
     * @brief Assembles @p source as it would run at @p address. Statements are
     *        separated by a line break or a semicolon.
     *
     * Branch targets and other code addresses are written as absolute addresses
     * and become relative to @p address, so the result is only valid there.
     *
     * @throws memory_operation_exception with memory_error_code::ASSEMBLY_FAILED
     *         when a statement is not valid or its target is out of reach. The
     *         message names the statement.
     */
    [[nodiscard]] BYTEBINDER_API std::vector<uint8_t> assemble(
        std::string_view source,
        uint64_t address,
        instruction_set target = native_instruction_set());
}
