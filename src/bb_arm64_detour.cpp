/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#if defined(__aarch64__) && !defined(_WIN32)


#include "bb_arm64_detour.h"
#include "bb_arm64_absolute_jump.h"
#include "bb_arm64_instruction_relocator.h"
#include "bb_code_patcher.h"
#include "bb_hook_slot_allocator.h"
#include "bb_local_accessor.h"
#include "bb_memory_operation_exception.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <string>

#include <unistd.h>

namespace bytebinder::arm64 {
    namespace {
        constexpr size_t long_jump_instructions = sizeof(absolute_jump) / instruction_size;
        constexpr size_t inspected_instructions = 1024;

        [[noreturn]] void fail(const std::string& reason) {
            throw memory_operation_exception("Unable to hook the function: " + reason, memory_error_code::HOOK_INSTALLATION_FAILED);
        }

        std::span<const uint8_t> as_code(std::span<const uint32_t> instructions) {
            return {reinterpret_cast<const uint8_t*>(instructions.data()), instructions.size_bytes()};
        }

        std::vector<uint32_t> read_instructions(uintptr_t address, size_t count) {
            std::vector<uint32_t> instructions(count);
            const auto page_size = static_cast<uintptr_t>(getpagesize());
            const uintptr_t page_end = (address & ~(page_size - 1)) + page_size;
            const size_t in_page = std::min<size_t>(count, (page_end - address) / instruction_size);
            size_t readable = in_page;
            if (in_page < count && is_executable(page_end)) readable = count;
            std::memcpy(instructions.data(), reinterpret_cast<const void*>(address), readable * instruction_size);
            instructions.resize(readable);
            return instructions;
        }

        std::array<uint32_t, long_jump_instructions> make_long_jump(uintptr_t destination) {
            const absolute_jump jump(destination);
            return {jump.load, jump.jump, jump.destination_low, jump.destination_high};
        }

        bool leaves_for_good(uint32_t instruction) {
            const bool is_branch = (instruction & 0xFC000000) == 0x14000000;
            const bool is_register_branch = (instruction & 0xFE000000) == 0xD6000000;
            const bool is_register_call = is_register_branch && ((instruction >> 21) & 7) == 1;
            const bool is_breakpoint = (instruction & 0xFFE0001F) == 0xD4200000;
            return is_branch || is_breakpoint || (is_register_branch && !is_register_call);
        }

        bool calls(uint32_t instruction) {
            return is_call(instruction) || ((instruction & 0xFE000000) == 0xD6000000 && ((instruction >> 21) & 7) == 1);
        }

        void require_room_for_long_jump(std::span<const uint32_t> code) {
            if (code.size() < long_jump_instructions) fail("it is too short for the jump it needs.");
            const auto installed = make_long_jump(0);
            if (code[0] == installed[0] && code[1] == installed[1]) return;
            for (size_t index = 0; index + 1 < long_jump_instructions; ++index) {
                if (leaves_for_good(code[index])) fail("it is too short for the jump it needs.");
                if (calls(code[index])) fail("it calls another function before there is room for the jump it needs.");
            }
        }

        // A branch into the replaced code would land in the middle of the jump, and a loop that
        // starts with the function's first instruction would run the detour every time around.
        void require_no_branch_back(uintptr_t target, std::span<const uint32_t> code, size_t replaced) {
            const uintptr_t replaced_end = target + replaced * instruction_size;
            for (size_t index = replaced; index < code.size(); ++index) {
                const uint32_t instruction = code[index];
                const uintptr_t address = target + index * instruction_size;
                uint32_t start = 5;
                uint32_t width = 0;
                if ((instruction & 0x7C000000) == 0x14000000) {
                    start = 0;
                    width = 26;
                } else if ((instruction & 0xFF000000) == 0x54000000 || (instruction & 0x7E000000) == 0x34000000) {
                    width = 19;
                } else if ((instruction & 0x7E000000) == 0x36000000) {
                    width = 14;
                } else {
                    continue;
                }
                const uintptr_t destination = address + static_cast<uintptr_t>(signed_field(instruction, start, width) * instruction_size);
                if (destination == target && start != 0) fail("it is a loop that starts with its first instruction.");
                if (destination > target && destination < replaced_end) fail("it branches back into its first instructions.");
            }
        }

        std::vector<uint32_t> make_slot_code(uintptr_t slot, uintptr_t target, uintptr_t detour, std::span<const uint32_t> replaced) {
            const auto jump = make_long_jump(detour);
            std::vector<uint32_t> code(jump.begin(), jump.end());
            const auto moved = instruction_relocator(target, replaced, slot + sizeof(absolute_jump)).relocate();
            code.insert(code.end(), moved.begin(), moved.end());
            if (code.size() * instruction_size > hook_slot_allocator::slot_size) fail("its first instructions take too much room.");
            return code;
        }
    }

    arm64_detour::arm64_detour(uintptr_t target, uintptr_t detour, uintptr_t* original) : target(target) {
        if (target % instruction_size != 0 || detour == 0 || !is_executable(target)) fail("there is no code at that address.");
        if (const auto obstacle = code_patching_obstacle()) fail(*obstacle);

        const auto code = read_instructions(target, inspected_instructions);
        const auto near_slot = hook_slot_allocator::instance().allocate_near(target, std::span(code).first(1));
        if (near_slot.has_value()) {
            slot = *near_slot;
            replaced_instructions.assign(code.begin(), code.begin() + 1);
            installed_instructions = {encode_branch(target, slot)};
        } else {
            require_room_for_long_jump(code);
            slot = hook_slot_allocator::instance().allocate(target, std::span(code).first(long_jump_instructions));
            replaced_instructions.assign(code.begin(), code.begin() + long_jump_instructions);
            allow_jumps_into_code(target);
            const auto jump = make_long_jump(slot);
            installed_instructions.assign(jump.begin(), jump.end());
        }
        require_no_branch_back(target, code, replaced_instructions.size());

        patch_code(slot, as_code(make_slot_code(slot, target, detour, replaced_instructions)));
        const uintptr_t previous_original = original != nullptr ? *original : 0;
        if (original != nullptr) *original = slot + sizeof(absolute_jump);
        try {
            write_target(installed_instructions);
        } catch (const memory_operation_exception& exception) {
            if (original != nullptr) *original = previous_original;
            fail(exception.what());
        }
    }

    bool arm64_detour::remove() {
        try {
            if (std::memcmp(reinterpret_cast<const void*>(target), installed_instructions.data(), as_code(installed_instructions).size()) == 0) {
                write_target(replaced_instructions);
                return true;
            }
        } catch (const memory_operation_exception&) {
            // A thread stays in the function. The slot below can still be changed.
        }

        // Another hook sits on top of this one, or the function is in use: skip the detour instead.
        try {
            const uint64_t destination = slot + sizeof(absolute_jump);
            patch_code(slot + absolute_jump_destination_offset, {reinterpret_cast<const uint8_t*>(&destination), sizeof(destination)});
            return true;
        } catch (const memory_operation_exception&) {
            return false;
        }
    }

    void arm64_detour::write_target(std::span<const uint32_t> instructions) const {
        if (instructions.size() == 1) patch_code(target, as_code(instructions));
        else patch_code_with_threads_paused(target, as_code(instructions));
    }
}

#endif
