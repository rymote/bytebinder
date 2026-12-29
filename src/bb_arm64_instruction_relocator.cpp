/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#include "bb_arm64_instruction_relocator.h"
#include "bb_arm64_encoding.h"
#include "bb_memory_operation_exception.h"

#include <array>
#include <string>

namespace bytebinder::arm64 {
    namespace {
        constexpr uint32_t no_scratch_register = 0;
        constexpr uint32_t zero_register = 31;

        [[noreturn]] void fail(const std::string& reason) {
            throw memory_operation_exception("Unable to hook the function: " + reason, memory_error_code::HOOK_INSTALLATION_FAILED);
        }

        bool is_page_or_address(uint32_t instruction) { return (instruction & 0x1F000000) == 0x10000000; }
        bool is_literal_load(uint32_t instruction) { return (instruction & 0x3B000000) == 0x18000000; }
        bool is_branch(uint32_t instruction) { return (instruction & 0xFC000000) == 0x14000000; }
        bool is_condition_branch(uint32_t instruction) { return (instruction & 0xFF000000) == 0x54000000; }
        bool is_zero_branch(uint32_t instruction) { return (instruction & 0x7E000000) == 0x34000000; }
        bool is_bit_branch(uint32_t instruction) { return (instruction & 0x7E000000) == 0x36000000; }
        bool is_compare_branch(uint32_t instruction) { return (instruction & 0x7E000000) == 0x74000000; }
        bool is_undefined(uint32_t instruction) { return (instruction >> 16) == 0; }

        bool uses_register(uint32_t instruction, uint32_t register_number) {
            if (is_branch(instruction) || is_call(instruction) || is_condition_branch(instruction)) return false;
            const auto field = [instruction](uint32_t start) { return (instruction >> start) & 0x1F; };
            if (is_page_or_address(instruction) || is_literal_load(instruction) || is_zero_branch(instruction) || is_bit_branch(instruction)) {
                return field(0) == register_number;
            }
            return field(0) == register_number || field(5) == register_number || field(10) == register_number || field(16) == register_number;
        }

        uint32_t with_offset(uint32_t instruction, uint32_t start, uint32_t width, int64_t instruction_distance) {
            const uint32_t mask = ((uint32_t{1} << width) - 1) << start;
            return (instruction & ~mask) | ((static_cast<uint32_t>(instruction_distance) << start) & mask);
        }
    }

    instruction_relocator::instruction_relocator(uintptr_t source_address, std::span<const uint32_t> instructions, uintptr_t destination)
        : source_address(source_address), instructions(instructions), destination(destination) {}

    std::vector<uint32_t> instruction_relocator::relocate() {
        choose_scratch_register();

        // The long jump of an earlier hook: its last two words are an address, not instructions.
        if (instructions.size() == 4 && instructions[0] == encode_load_literal(jump_register, 2)
            && instructions[1] == encode_jump_to_register(jump_register)) {
            scratch_register = jump_register;
            emit_jump(static_cast<uint64_t>(instructions[3]) << 32 | instructions[2]);
            place_literals();
            return std::move(code);
        }

        for (size_t index = 0; index < instructions.size(); ++index) {
            new_positions.push_back(code.size());
            relocate_one(instructions[index], source_address + index * instruction_size);
        }
        emit_jump(source_address + instructions.size() * instruction_size);

        for (const auto& branch : internal_branches) {
            const auto distance = static_cast<int64_t>(new_positions[branch.target_index]) - static_cast<int64_t>(branch.position);
            code[branch.position] = with_offset(code[branch.position], branch.offset_start, branch.offset_width, distance);
        }
        place_literals();
        return std::move(code);
    }

    void instruction_relocator::choose_scratch_register() {
        for (const uint32_t candidate : {jump_register, jump_register - 1}) {
            bool is_used = false;
            for (const uint32_t instruction : instructions) is_used = is_used || uses_register(instruction, candidate);
            if (!is_used) {
                scratch_register = candidate;
                return;
            }
        }
    }

    uint32_t instruction_relocator::scratch() const {
        if (scratch_register == no_scratch_register) fail("its first instructions use both x16 and x17.");
        return scratch_register;
    }

    void instruction_relocator::relocate_one(uint32_t instruction, uintptr_t address) {
        const auto target_of = [&](uint32_t start, uint32_t width) {
            return address + static_cast<uintptr_t>(signed_field(instruction, start, width) * instruction_size);
        };

        if (is_undefined(instruction)) fail("there is no code at that address.");
        if (is_compare_branch(instruction)) fail("it starts with a compare-and-branch instruction, which cannot be moved.");

        if (is_page_or_address(instruction)) {
            const int64_t offset = signed_field(instruction, 5, 19) * 4 + ((instruction >> 29) & 3);
            const bool is_page = (instruction & 0x80000000) != 0;
            const uintptr_t value = is_page ? (address & ~uintptr_t{0xFFF}) + static_cast<uintptr_t>(offset * 4096)
                                            : address + static_cast<uintptr_t>(offset);
            if (!is_page && is_moved(value)) fail("it refers to its own first instructions.");
            emit_load_value(instruction & 0x1F, value);
        } else if (is_literal_load(instruction)) {
            relocate_literal_load(instruction, target_of(5, 19));
        } else if (is_branch(instruction)) {
            const uintptr_t target = target_of(0, 26);
            if (is_moved(target)) emit_branch_to_moved(instruction, 0, 26, target);
            else emit_jump(target);
        } else if (is_call(instruction)) {
            const uintptr_t target = target_of(0, 26);
            if (is_moved(target)) fail("it calls its own first instructions.");
            emit_load_value(scratch(), target);
            code.push_back(encode_call_to_register(scratch()));
        } else if (is_condition_branch(instruction)) {
            // The conditions 14 and 15 both mean always, so they have no opposite.
            if ((instruction & 0xE) == 0xE) fail("it starts with a branch that is always taken.");
            relocate_conditional_branch(instruction, instruction ^ 1, 5, 19, target_of(5, 19));
        } else if (is_zero_branch(instruction)) {
            relocate_conditional_branch(instruction, instruction ^ 0x01000000, 5, 19, target_of(5, 19));
        } else if (is_bit_branch(instruction)) {
            relocate_conditional_branch(instruction, instruction ^ 0x01000000, 5, 14, target_of(5, 14));
        } else {
            code.push_back(instruction);
        }
    }

    void instruction_relocator::relocate_literal_load(uint32_t instruction, uintptr_t literal_address) {
        if (is_moved(literal_address)) fail("it refers to its own first instructions.");

        const uint32_t loaded_register = instruction & 0x1F;
        const uint32_t kind = instruction >> 30;
        const bool is_vector = (instruction & 0x04000000) != 0;
        if (is_vector) {
            constexpr std::array<uint32_t, 3> loads = {0xBD400000, 0xFD400000, 0x3DC00000};
            if (kind >= loads.size()) fail("there is no code at that address.");
            emit_load_value(scratch(), literal_address);
            code.push_back(loads[kind] | scratch() << 5 | loaded_register);
            return;
        }
        // Prefetching is only a hint, and loading into the zero register does nothing.
        constexpr std::array<uint32_t, 3> loads = {0xB9400000, 0xF9400000, 0xB9800000};
        if (kind >= loads.size() || loaded_register == zero_register) {
            code.push_back(no_operation);
            return;
        }
        emit_load_value(loaded_register, literal_address);
        code.push_back(loads[kind] | loaded_register << 5 | loaded_register);
    }

    void instruction_relocator::relocate_conditional_branch(uint32_t instruction, uint32_t inverted, uint32_t offset_start, uint32_t offset_width, uintptr_t target) {
        if (is_moved(target)) {
            emit_branch_to_moved(instruction, offset_start, offset_width, target);
            return;
        }
        const size_t branch_position = code.size();
        code.push_back(0);
        emit_jump(target);
        code[branch_position] = with_offset(inverted, offset_start, offset_width, static_cast<int64_t>(code.size() - branch_position));
    }

    void instruction_relocator::emit_jump(uintptr_t target) {
        const uintptr_t position = destination + code.size() * instruction_size;
        if (is_branch_in_reach(position, target)) {
            code.push_back(encode_branch(position, target));
            return;
        }
        emit_load_value(scratch(), target);
        code.push_back(encode_jump_to_register(scratch()));
    }

    void instruction_relocator::emit_load_value(uint32_t register_number, uint64_t value) {
        literals.emplace_back(code.size(), value);
        code.push_back(encode_load_literal(register_number, 0));
    }

    void instruction_relocator::emit_branch_to_moved(uint32_t instruction, uint32_t offset_start, uint32_t offset_width, uintptr_t target) {
        internal_branches.push_back({code.size(), (target - source_address) / instruction_size, offset_start, offset_width});
        code.push_back(instruction);
    }

    bool instruction_relocator::is_moved(uintptr_t address) const {
        return address >= source_address && address < source_address + instructions.size() * instruction_size;
    }

    void instruction_relocator::place_literals() {
        if (code.size() % 2 != 0) code.push_back(no_operation);
        for (const auto& [position, value] : literals) {
            code[position] = with_offset(code[position], 5, 19, static_cast<int64_t>(code.size() - position));
            code.push_back(static_cast<uint32_t>(value));
            code.push_back(static_cast<uint32_t>(value >> 32));
        }
    }
}
