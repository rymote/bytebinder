/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#if defined(__linux__) && defined(__aarch64__)

#include "bb_linux_arm64_debug_slots.h"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <limits>

#include <asm/ptrace.h>
#include <elf.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>

namespace bytebinder {
    namespace {
        constexpr uint32_t control_enabled = 1;
        constexpr uint32_t control_user_mode = 2 << 1;
        constexpr uint32_t control_loads = 1 << 3;
        constexpr uint32_t control_stores = 2 << 3;
        constexpr uint32_t control_byte_select_shift = 5;
        constexpr uint32_t control_whole_instruction = 0xF << control_byte_select_shift;
        constexpr uint64_t watched_block_mask = 7;

        size_t available_slots(const user_hwdebug_state& state) {
            return std::min<size_t>(state.dbg_info & 0xFF, std::size(state.dbg_regs));
        }
    }

    bool linux_arm64_debug_slots::read(int register_set, user_hwdebug_state& state) const {
        iovec buffer{&state, sizeof(state)};
        if (ptrace(PTRACE_GETREGSET, thread_id, register_set, &buffer) != 0) return false;
        for (auto& entry : state.dbg_regs) {
            // The kernel returns the first watched byte here, but the control value counts from the start of the block.
            if (register_set == NT_ARM_HW_WATCH) entry.addr &= ~watched_block_mask;
        }
        return true;
    }

    bool linux_arm64_debug_slots::write(int register_set, const user_hwdebug_state& state) const {
        user_hwdebug_state copy = state;
        iovec buffer{&copy, offsetof(user_hwdebug_state, dbg_regs) + available_slots(state) * sizeof(state.dbg_regs[0])};
        return ptrace(PTRACE_SETREGSET, thread_id, register_set, &buffer) == 0;
    }

    bool linux_arm64_debug_slots::change(int register_set, int slot, uint64_t address, uint32_t control) const {
        user_hwdebug_state state{};
        if (slot < 0 || slot >= slot_count || !read(register_set, state) || static_cast<size_t>(slot) >= available_slots(state)) return false;
        state.dbg_regs[slot].addr = address;
        state.dbg_regs[slot].ctrl = control;
        return write(register_set, state);
    }

    bool linux_arm64_debug_slots::set(int slot, const watchpoint& point) const {
        if (point.condition == watchpoint_condition::execute) {
            if (point.address % 4 != 0) return false;
            change(NT_ARM_HW_WATCH, slot, 0, 0);
            return change(NT_ARM_HW_BREAK, slot, point.address, control_whole_instruction | control_user_mode | control_enabled);
        }
        const bool has_valid_size = point.size == 1 || point.size == 2 || point.size == 4 || point.size == 8;
        if (!has_valid_size || point.address % point.size != 0) return false;

        const uint32_t watched_bytes = ((1U << point.size) - 1) << (point.address & watched_block_mask);
        const uint32_t accesses = point.condition == watchpoint_condition::read_write ? control_loads | control_stores : control_stores;
        change(NT_ARM_HW_BREAK, slot, 0, 0);
        return change(NT_ARM_HW_WATCH, slot, point.address & ~watched_block_mask,
                      watched_bytes << control_byte_select_shift | accesses | control_user_mode | control_enabled);
    }

    bool linux_arm64_debug_slots::clear(int slot) const {
        const bool is_data_cleared = change(NT_ARM_HW_WATCH, slot, 0, 0);
        const bool is_execute_cleared = change(NT_ARM_HW_BREAK, slot, 0, 0);
        return is_data_cleared || is_execute_cleared;
    }

    int linux_arm64_debug_slots::data_slot_for(uintptr_t accessed_address) const {
        user_hwdebug_state state{};
        if (!read(NT_ARM_HW_WATCH, state)) return -1;

        // An access that starts before the watched bytes reports its own start.
        int closest = -1;
        uint64_t closest_distance = std::numeric_limits<uint64_t>::max();
        for (int slot = 0; slot < slot_count; ++slot) {
            const auto& entry = state.dbg_regs[slot];
            const uint32_t watched_bytes = (entry.ctrl >> control_byte_select_shift) & 0xFF;
            if ((entry.ctrl & control_enabled) == 0 || watched_bytes == 0) continue;
            const uint64_t first = entry.addr + static_cast<uint64_t>(__builtin_ctz(watched_bytes));
            const uint64_t last = entry.addr + static_cast<uint64_t>(31 - __builtin_clz(watched_bytes));
            const uint64_t distance = accessed_address < first ? first - accessed_address : accessed_address > last ? accessed_address - last : 0;
            if (distance < closest_distance) {
                closest = slot;
                closest_distance = distance;
            }
        }
        return closest;
    }

    int linux_arm64_debug_slots::execute_slot_for(uintptr_t instruction_address) const {
        user_hwdebug_state state{};
        if (!read(NT_ARM_HW_BREAK, state)) return -1;
        for (int slot = 0; slot < slot_count; ++slot) {
            const auto& entry = state.dbg_regs[slot];
            if ((entry.ctrl & control_enabled) != 0 && entry.addr == instruction_address) return slot;
        }
        return -1;
    }

    std::optional<int> linux_arm64_debug_slots::step_over() const {
        user_hwdebug_state data_state{};
        user_hwdebug_state execute_state{};
        const bool has_data_state = read(NT_ARM_HW_WATCH, data_state);
        const bool has_execute_state = read(NT_ARM_HW_BREAK, execute_state);
        for (int slot = 0; slot < slot_count; ++slot) clear(slot);

        int wait_status = 0;
        pid_t stopped = -1;
        if (ptrace(PTRACE_SINGLESTEP, thread_id, nullptr, nullptr) == 0) {
            do {
                stopped = waitpid(thread_id, &wait_status, __WALL);
            } while (stopped < 0 && errno == EINTR);
        }
        const bool is_stopped = stopped != thread_id || WIFSTOPPED(wait_status);
        if (is_stopped && has_data_state) write(NT_ARM_HW_WATCH, data_state);
        if (is_stopped && has_execute_state) write(NT_ARM_HW_BREAK, execute_state);

        const bool is_step_finished = stopped != thread_id || (WIFSTOPPED(wait_status) && WSTOPSIG(wait_status) == SIGTRAP);
        return is_step_finished ? std::nullopt : std::optional<int>(wait_status);
    }
}

#endif
