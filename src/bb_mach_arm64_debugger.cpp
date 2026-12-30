/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#if defined(__APPLE__) && defined(__aarch64__)

#include "bb_mach_arm64_debugger.h"

#include <algorithm>
#include <cstring>
#include <utility>

#include <mach/arm/exception.h>
#include <mach/mach_vm.h>

#include "bb_mach_exception_reply.h"

namespace bytebinder::darwin {
    namespace {
        constexpr std::chrono::milliseconds lifecycle_poll_interval(100);
        constexpr std::chrono::milliseconds detach_quiet_period(30);
        constexpr int maximum_detach_events = 1000;
        constexpr uint64_t instruction_bytes = 4;
        constexpr uint64_t single_step_flag = 1;
        // Breakpoints and steps, and what ends a program that does not handle it.
        constexpr exception_mask_t debugged_exceptions = EXC_MASK_BREAKPOINT | EXC_MASK_BAD_ACCESS | EXC_MASK_BAD_INSTRUCTION | EXC_MASK_ARITHMETIC;
        constexpr uint32_t control_enabled = 1;
        constexpr uint32_t control_user_mode = 2U << 1U;
        constexpr uint32_t control_loads = 1U << 3U;
        constexpr uint32_t control_stores = 2U << 3U;
        constexpr uint32_t control_whole_instruction = 0xFU << 5U;
        constexpr uint32_t control_byte_select_shift = 5;
        constexpr uint64_t watched_block_mask = 7;
        constexpr uint64_t maximum_access_bytes = 64;
        constexpr uint32_t breakpoint_instruction_mask = 0xFFE0001F;
        constexpr uint32_t breakpoint_instruction = 0xD4200000;

        std::optional<cpu_registers> read_thread_state(thread_act_t thread_port) {
            arm_thread_state64_t state{};
            mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
            if (thread_get_state(thread_port, ARM_THREAD_STATE64, reinterpret_cast<thread_state_t>(&state), &count) != KERN_SUCCESS) {
                return std::nullopt;
            }
            cpu_registers registers;
            registers.instruction_pointer = arm_thread_state64_get_pc(state);
            registers.stack_pointer = arm_thread_state64_get_sp(state);
            registers.frame_pointer = arm_thread_state64_get_fp(state);
            std::copy(std::begin(state.__x), std::end(state.__x), registers.general_registers.begin());
            registers.general_registers[29] = registers.frame_pointer;
            registers.general_registers[30] = arm_thread_state64_get_lr(state);
            return registers;
        }

        std::optional<arm_neon_state64_t> read_vector_state(thread_act_t thread_port) {
            arm_neon_state64_t state{};
            mach_msg_type_number_t count = ARM_NEON_STATE64_COUNT;
            if (thread_get_state(thread_port, ARM_NEON_STATE64, reinterpret_cast<thread_state_t>(&state), &count) != KERN_SUCCESS) {
                return std::nullopt;
            }
            return state;
        }

        bool is_execute_condition(const watchpoint& point) {
            return point.condition == watchpoint_condition::execute;
        }

        bool is_well_formed(const watchpoint& point) {
            if (is_execute_condition(point)) {
                return point.address % instruction_bytes == 0;
            }
            const bool has_valid_size = point.size == 1 || point.size == 2 || point.size == 4 || point.size == 8;
            return has_valid_size && point.address % point.size == 0;
        }
    }

    mach_arm64_debugger::mach_arm64_debugger(uint32_t process_id) : task(process_id) {}

    mach_arm64_debugger::~mach_arm64_debugger() {
        detach();
    }

    std::vector<thread_entry> mach_arm64_debugger::threads() const {
        std::vector<thread_entry> entries;
        if (const auto available = task.threads()) {
            for (const auto& thread : *available) {
                entries.push_back({ thread.identifier() });
            }
        }
        return entries;
    }

    bool mach_arm64_debugger::suspend_thread(uint64_t thread_id) {
        const auto thread = task.find_thread(thread_id);
        return thread.has_value() && thread_suspend(thread->port()) == KERN_SUCCESS;
    }

    bool mach_arm64_debugger::resume_thread(uint64_t thread_id) {
        const auto thread = task.find_thread(thread_id);
        return thread.has_value() && thread_resume(thread->port()) == KERN_SUCCESS;
    }

    std::set<uint64_t> mach_arm64_debugger::suspend_threads_except(const std::set<uint64_t>& skipped) {
        std::set<uint64_t> suspended;
        if (const auto available = task.threads()) {
            for (const auto& thread : *available) {
                if (skipped.count(thread.identifier()) == 0 && thread_suspend(thread.port()) == KERN_SUCCESS) {
                    suspended.insert(thread.identifier());
                }
            }
        }
        return suspended;
    }

    void mach_arm64_debugger::resume_threads(const std::set<uint64_t>& thread_ids) {
        const auto available = thread_ids.empty() ? std::nullopt : task.threads();
        if (available.has_value()) {
            for (const auto& thread : *available) {
                if (thread_ids.count(thread.identifier()) > 0) {
                    thread_resume(thread.port());
                }
            }
        }
    }

    std::optional<cpu_registers> mach_arm64_debugger::read_registers(uint64_t thread_id) {
        const auto thread = task.find_thread(thread_id);
        return thread.has_value() ? read_thread_state(thread->port()) : std::nullopt;
    }

    bool mach_arm64_debugger::write_registers(uint64_t thread_id, const cpu_registers& registers) {
        const auto thread = task.find_thread(thread_id);
        if (!thread.has_value()) {
            return false;
        }
        arm_thread_state64_t state{};
        mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
        if (thread_get_state(thread->port(), ARM_THREAD_STATE64, reinterpret_cast<thread_state_t>(&state), &count) != KERN_SUCCESS) {
            return false;
        }
        std::copy_n(registers.general_registers.begin(), std::size(state.__x), std::begin(state.__x));
        arm_thread_state64_set_pc_fptr(state, reinterpret_cast<void*>(registers.instruction_pointer));
        arm_thread_state64_set_sp(state, registers.stack_pointer);
        arm_thread_state64_set_fp(state, registers.general_registers[29]);
        arm_thread_state64_set_lr_fptr(state, reinterpret_cast<void*>(registers.general_registers[30]));
        return thread_set_state(thread->port(), ARM_THREAD_STATE64, reinterpret_cast<thread_state_t>(&state), ARM_THREAD_STATE64_COUNT) == KERN_SUCCESS;
    }

    std::optional<vector_registers> mach_arm64_debugger::read_vector_registers(uint64_t thread_id) {
        const auto thread = task.find_thread(thread_id);
        const auto state = thread.has_value() ? read_vector_state(thread->port()) : std::nullopt;
        if (!state.has_value()) {
            return std::nullopt;
        }
        vector_registers registers;
        static_assert(sizeof(registers.values) == sizeof(state->__v));
        std::memcpy(registers.values.data(), state->__v, sizeof(state->__v));
        return registers;
    }

    bool mach_arm64_debugger::write_vector_registers(uint64_t thread_id, const vector_registers& registers) {
        const auto thread = task.find_thread(thread_id);
        auto state = thread.has_value() ? read_vector_state(thread->port()) : std::nullopt;
        if (!state.has_value()) {
            return false;
        }
        std::memcpy(state->__v, registers.values.data(), sizeof(state->__v));
        return thread_set_state(thread->port(), ARM_NEON_STATE64, reinterpret_cast<thread_state_t>(&*state), ARM_NEON_STATE64_COUNT) == KERN_SUCCESS;
    }

    bool mach_arm64_debugger::apply_debug_state(thread_act_t thread_port, uint64_t thread_id, bool arms_data, bool arms_execute, bool steps_once) const {
        arm_debug_state64_t state{};
        const auto slots = armed_slots.find(thread_id);
        for (int slot = 0; slots != armed_slots.end() && slot < slot_count; ++slot) {
            const auto& point = slots->second[static_cast<size_t>(slot)];
            if (!point.has_value()) {
                continue;
            }
            if (is_execute_condition(*point)) {
                if (arms_execute) {
                    state.__bvr[slot] = point->address;
                    state.__bcr[slot] = control_whole_instruction | control_user_mode | control_enabled;
                }
            } else if (arms_data) {
                const auto first_byte = static_cast<uint32_t>(point->address & watched_block_mask);
                const uint32_t selected_bytes = ((1U << point->size) - 1U) << first_byte;
                const uint32_t accesses = point->condition == watchpoint_condition::read_write ? control_loads | control_stores : control_stores;
                state.__wvr[slot] = point->address & ~watched_block_mask;
                state.__wcr[slot] = (selected_bytes << control_byte_select_shift) | accesses | control_user_mode | control_enabled;
            }
        }
        state.__mdscr_el1 = steps_once ? single_step_flag : 0;
        return thread_set_state(thread_port, ARM_DEBUG_STATE64, reinterpret_cast<thread_state_t>(&state), ARM_DEBUG_STATE64_COUNT) == KERN_SUCCESS;
    }

    bool mach_arm64_debugger::set_watchpoint(uint64_t thread_id, int slot, const watchpoint& point) {
        const auto thread = task.find_thread(thread_id);
        if (!thread.has_value() || slot < 0 || slot >= slot_count || !is_well_formed(point)) {
            return false;
        }
        armed_slots[thread_id][static_cast<size_t>(slot)] = point;
        // A thread in the middle of a step picks the new state up when the step finishes.
        return steps.count(thread_id) > 0 || apply_debug_state(thread->port(), thread_id, true, true, false);
    }

    bool mach_arm64_debugger::clear_watchpoint(uint64_t thread_id, int slot) {
        const auto slots = armed_slots.find(thread_id);
        if (slots == armed_slots.end() || slot < 0 || slot >= slot_count) {
            return false;
        }
        slots->second[static_cast<size_t>(slot)].reset();
        const auto thread = task.find_thread(thread_id);
        return thread.has_value() && (steps.count(thread_id) > 0 || apply_debug_state(thread->port(), thread_id, true, true, false));
    }

    bool mach_arm64_debugger::attach() {
        if (is_debugging || !task.is_open()) {
            return false;
        }
        mach_port_t port = MACH_PORT_NULL;
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) != KERN_SUCCESS) {
            return false;
        }
        mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
        saved_ports = {};
        saved_ports.count = EXC_TYPES_COUNT;
        const bool is_redirected = task_get_exception_ports(task.port(), debugged_exceptions, saved_ports.masks.data(), &saved_ports.count, saved_ports.ports.data(), saved_ports.behaviors.data(), saved_ports.flavors.data()) == KERN_SUCCESS
            && task_set_exception_ports(task.port(), debugged_exceptions, port, static_cast<exception_behavior_t>(EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES), THREAD_STATE_NONE) == KERN_SUCCESS;
        if (!is_redirected) {
            mach_port_deallocate(mach_task_self(), port);
            mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
            return false;
        }

        exception_port = port;
        is_debugging = true;
        has_exited = false;
        known_threads.clear();
        for (const auto& thread : threads()) {
            known_threads.insert(thread.thread_id);
        }
        next_lifecycle_poll = std::chrono::steady_clock::now() + lifecycle_poll_interval;
        debug_event attached;
        attached.kind = debug_event_kind::process_created;
        ready_events.push_back(attached);
        return true;
    }

    bool mach_arm64_debugger::detach() {
        if (!is_debugging) {
            return true;
        }
        armed_slots.clear();
        if (const auto available = task.threads()) {
            for (const auto& thread : *available) {
                apply_debug_state(thread.port(), thread.identifier(), false, false, false);
            }
        }
        steps.clear();
        ready_events.clear();
        answer_held_exception(!held_exception.has_value() || !held_exception->is_crash);

        // A trap that is still on its way here would kill the target if nobody answered it.
        for (int answered = 0; answered < maximum_detach_events; ++answered) {
            const auto request = receive_exception(detach_quiet_period);
            if (!request.has_value()) {
                break;
            }
            hold_exception(*request);
            apply_debug_state(held_exception->thread_port, held_exception->thread_id, false, false, false);
            const auto registers = read_thread_state(held_exception->thread_port);
            answer_held_exception(!held_exception->is_crash && (!registers.has_value() || !has_breakpoint_at(registers->instruction_pointer)));
        }

        task_set_exception_ports(task.port(), debugged_exceptions, MACH_PORT_NULL, EXCEPTION_DEFAULT, THREAD_STATE_NONE);
        for (mach_msg_type_number_t index = 0; index < saved_ports.count; ++index) {
            if (saved_ports.ports[index] != MACH_PORT_NULL) {
                task_set_exception_ports(task.port(), saved_ports.masks[index], saved_ports.ports[index], saved_ports.behaviors[index], saved_ports.flavors[index]);
                mach_port_deallocate(mach_task_self(), saved_ports.ports[index]);
            }
        }
        saved_ports = {};
        mach_port_deallocate(mach_task_self(), exception_port);
        mach_port_mod_refs(mach_task_self(), exception_port, MACH_PORT_RIGHT_RECEIVE, -1);
        exception_port = MACH_PORT_NULL;
        is_debugging = false;
        return true;
    }

    std::optional<mach_exception_request> mach_arm64_debugger::receive_exception(std::chrono::milliseconds timeout) const {
        mach_exception_request request{};
        const auto received = mach_msg(&request.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(request), exception_port, static_cast<mach_msg_timeout_t>(timeout.count()), MACH_PORT_NULL);
        return received == MACH_MSG_SUCCESS ? std::optional(request) : std::nullopt;
    }

    void mach_arm64_debugger::hold_exception(const mach_exception_request& request) {
        constexpr mach_msg_id_t reply_identifier_offset = 100;
        mach_held_exception held;
        held.reply_port = request.header.msgh_remote_port;
        held.reply_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(request.header.msgh_bits), 0);
        held.reply_identifier = request.header.msgh_id + reply_identifier_offset;
        held.thread_port = request.thread.name;
        held.task_port = request.task.name;
        held.thread_id = mach_thread::identifier_of(request.thread.name);
        held.is_crash = request.exception != EXC_BREAKPOINT;
        held_exception = held;
    }

    void mach_arm64_debugger::answer_held_exception(bool is_handled) {
        if (!held_exception.has_value()) {
            return;
        }
        const mach_held_exception held = *std::exchange(held_exception, std::nullopt);
        mach_exception_reply reply{};
        reply.header.msgh_bits = held.reply_bits;
        reply.header.msgh_size = sizeof(reply);
        reply.header.msgh_remote_port = held.reply_port;
        reply.header.msgh_id = held.reply_identifier;
        reply.data_representation = NDR_record;
        reply.return_code = is_handled ? KERN_SUCCESS : KERN_FAILURE;
        mach_msg(&reply.header, MACH_SEND_MSG, sizeof(reply), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
        mach_port_deallocate(mach_task_self(), held.thread_port);
        mach_port_deallocate(mach_task_self(), held.task_port);
    }

    std::optional<debug_event> mach_arm64_debugger::take_ready_event() {
        if (ready_events.empty()) {
            return std::nullopt;
        }
        debug_event event = ready_events.front();
        ready_events.pop_front();
        return event;
    }

    std::optional<debug_event> mach_arm64_debugger::wait_for_event(int timeout_milliseconds) {
        if (!is_debugging) {
            return std::nullopt;
        }
        const bool has_deadline = timeout_milliseconds >= 0;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(timeout_milliseconds, 0));
        while (true) {
            if (ready_events.empty() && !held_exception.has_value()) {
                poll_lifecycle();
            }
            if (auto event = take_ready_event()) {
                return event;
            }
            if (has_exited && !has_deadline) {
                return std::nullopt;
            }
            // A long wait is cut into pieces, because new threads and exits are only found by polling.
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            const auto longest_wait = has_deadline ? std::min(remaining, lifecycle_poll_interval) : lifecycle_poll_interval;
            const auto request = receive_exception(std::max(longest_wait, std::chrono::milliseconds(0)));
            if (!request.has_value()) {
                if (has_deadline && std::chrono::steady_clock::now() >= deadline) {
                    return std::nullopt;
                }
                continue;
            }
            hold_exception(*request);
            if (!interpret_exception(*request)) {
                answer_held_exception(true);
                if (has_deadline && std::chrono::steady_clock::now() >= deadline) {
                    return std::nullopt;
                }
            }
        }
    }

    // Queues what the exception means and returns true, or returns false when the thread
    // only needs to run on.
    bool mach_arm64_debugger::interpret_exception(const mach_exception_request& request) {
        const uint64_t thread_id = held_exception->thread_id;
        const thread_act_t thread_port = held_exception->thread_port;
        const auto registers = read_thread_state(thread_port);
        if (!registers.has_value()) {
            return false;
        }
        debug_event event;
        event.thread_id = thread_id;
        event.registers = *registers;
        event.exception_address = registers->instruction_pointer;
        event.native_exception_code = static_cast<uint32_t>(request.codes[0]);

        if (request.exception != EXC_BREAKPOINT) {
            // A step cannot finish on an instruction that does not run.
            if (steps.erase(thread_id) > 0) {
                apply_debug_state(thread_port, thread_id, true, true, false);
            }
            event.kind = debug_event_kind::exception;
            event.native_exception_code = static_cast<uint32_t>(request.exception);
            event.accessed_address = request.exception == EXC_BAD_ACCESS ? static_cast<uint64_t>(request.codes[1]) : 0;
            ready_events.push_back(event);
            return true;
        }

        const auto active_step = steps.find(thread_id);
        if (request.codes[0] == EXC_ARM_DA_DEBUG) {
            event.watchpoint_slot = data_slot_for(thread_id, static_cast<uint64_t>(request.codes[1]));
            if (event.watchpoint_slot < 0) {
                // The watchpoint was cleared while its trap was on the way. A step that is
                // still under way has to finish, or the thread would never be armed again.
                const bool is_stepping = active_step != steps.end();
                apply_debug_state(thread_port, thread_id, !is_stepping, !is_stepping, is_stepping);
                return false;
            }
            event.kind = debug_event_kind::watchpoint_hit;
            mach_thread_step step = active_step == steps.end() ? mach_thread_step{ registers->instruction_pointer, false, std::nullopt } : active_step->second;
            step.deferred_hit = event;
            steps[thread_id] = step;
            apply_debug_state(thread_port, thread_id, false, false, true);
            return false;
        }

        const bool is_on_breakpoint = has_breakpoint_at(registers->instruction_pointer);
        if (active_step != steps.end() && (registers->instruction_pointer != active_step->second.start_address || !is_on_breakpoint)) {
            const mach_thread_step step = active_step->second;
            steps.erase(active_step);
            apply_debug_state(thread_port, thread_id, true, true, false);
            finish_step(step, event);
            return !ready_events.empty();
        }

        const int execute_slot = active_step == steps.end() ? execute_slot_for(thread_id, registers->instruction_pointer) : -1;
        if (execute_slot >= 0) {
            event.kind = debug_event_kind::watchpoint_hit;
            event.watchpoint_slot = execute_slot;
            held_exception->steps_before_resuming = true;
        } else if (!is_on_breakpoint) {
            // The processor can deliver one more step trap after stepping was turned off.
            apply_debug_state(thread_port, thread_id, true, true, false);
            return false;
        } else {
            event.kind = debug_event_kind::breakpoint_hit;
        }
        ready_events.push_back(event);
        return true;
    }

    void mach_arm64_debugger::finish_step(const mach_thread_step& step, const debug_event& event) {
        if (step.deferred_hit.has_value()) {
            ready_events.push_back(*step.deferred_hit);
        }
        if (step.was_requested) {
            debug_event stepped = event;
            stepped.kind = debug_event_kind::single_step;
            ready_events.push_back(stepped);
        }
    }

    bool mach_arm64_debugger::step_thread(uint64_t thread_id) {
        if (!held_exception.has_value() || held_exception->thread_id != thread_id) {
            return false;
        }
        const auto registers = read_thread_state(held_exception->thread_port);
        if (!registers.has_value()) {
            return false;
        }
        held_exception->steps_before_resuming = false;
        steps[thread_id] = { registers->instruction_pointer, true, std::nullopt };
        return apply_debug_state(held_exception->thread_port, thread_id, true, false, true);
    }

    bool mach_arm64_debugger::step_suspended_thread(uint64_t thread_id) {
        const auto thread = task.find_thread(thread_id);
        const auto registers = thread.has_value() ? read_thread_state(thread->port()) : std::nullopt;
        if (!is_debugging || !registers.has_value()) {
            return false;
        }
        steps[thread_id] = { registers->instruction_pointer, true, std::nullopt };
        return apply_debug_state(thread->port(), thread_id, true, false, true);
    }

    bool mach_arm64_debugger::continue_event(const debug_event& event, bool is_handled) {
        if (!is_debugging) {
            return false;
        }
        // Several events can come from one stop. The thread runs on after the last of them.
        if (!ready_events.empty() || !held_exception.has_value()) {
            return true;
        }
        if (held_exception->steps_before_resuming) {
            steps[event.thread_id] = { event.registers.instruction_pointer, false, std::nullopt };
            apply_debug_state(held_exception->thread_port, event.thread_id, false, false, true);
        }
        // The program counter does not move past a breakpoint on arm64, so one that belongs to
        // the target itself has to reach the target's own handling or it would repeat forever.
        const bool is_targets_own_breakpoint = event.kind == debug_event_kind::breakpoint_hit && has_breakpoint_at(event.exception_address);
        answer_held_exception(is_handled && !is_targets_own_breakpoint);
        return true;
    }

    bool mach_arm64_debugger::continue_at_breakpoint(const debug_event& event) {
        if (!is_debugging || event.kind != debug_event_kind::breakpoint_hit) {
            return false;
        }
        if (ready_events.empty()) {
            answer_held_exception(true);
        }
        return true;
    }

    // Mach exception ports do not announce threads or exits, so those are found by polling.
    void mach_arm64_debugger::poll_lifecycle() {
        const auto now = std::chrono::steady_clock::now();
        if (has_exited || now < next_lifecycle_poll) {
            return;
        }
        next_lifecycle_poll = now + lifecycle_poll_interval;
        const auto available = task.threads();
        if (!available.has_value() || available->empty()) {
            has_exited = true;
            debug_event exited;
            exited.kind = debug_event_kind::process_exited;
            ready_events.push_back(exited);
            return;
        }
        std::set<uint64_t> current_threads;
        for (const auto& thread : *available) {
            current_threads.insert(thread.identifier());
        }
        for (const auto thread_id : current_threads) {
            if (known_threads.count(thread_id) == 0) {
                debug_event created;
                created.kind = debug_event_kind::thread_created;
                created.thread_id = thread_id;
                ready_events.push_back(created);
            }
        }
        for (const auto thread_id : known_threads) {
            if (current_threads.count(thread_id) == 0) {
                debug_event ended;
                ended.kind = debug_event_kind::thread_exited;
                ended.thread_id = thread_id;
                ready_events.push_back(ended);
                armed_slots.erase(thread_id);
                steps.erase(thread_id);
            }
        }
        known_threads = std::move(current_threads);
    }

    // The reported address is where the access began, which can be below the watched bytes.
    int mach_arm64_debugger::data_slot_for(uint64_t thread_id, uint64_t accessed_address) const {
        const auto slots = armed_slots.find(thread_id);
        if (slots == armed_slots.end()) {
            return -1;
        }
        int nearest_slot = -1;
        uint64_t nearest_distance = maximum_access_bytes;
        for (int slot = 0; slot < slot_count; ++slot) {
            const auto& point = slots->second[static_cast<size_t>(slot)];
            if (!point.has_value() || is_execute_condition(*point)) {
                continue;
            }
            if (accessed_address >= point->address && accessed_address < point->address + point->size) {
                return slot;
            }
            if (point->address > accessed_address && point->address - accessed_address < nearest_distance) {
                nearest_distance = point->address - accessed_address;
                nearest_slot = slot;
            }
        }
        return nearest_slot;
    }

    int mach_arm64_debugger::execute_slot_for(uint64_t thread_id, uint64_t instruction_address) const {
        const auto slots = armed_slots.find(thread_id);
        for (int slot = 0; slots != armed_slots.end() && slot < slot_count; ++slot) {
            const auto& point = slots->second[static_cast<size_t>(slot)];
            if (point.has_value() && is_execute_condition(*point) && point->address == instruction_address) {
                return slot;
            }
        }
        return -1;
    }

    bool mach_arm64_debugger::has_breakpoint_at(uint64_t address) const {
        uint32_t instruction = 0;
        mach_vm_size_t bytes_read = 0;
        return mach_vm_read_overwrite(task.port(), address, sizeof(instruction), reinterpret_cast<mach_vm_address_t>(&instruction), &bytes_read) == KERN_SUCCESS
            && bytes_read == sizeof(instruction)
            && (instruction & breakpoint_instruction_mask) == breakpoint_instruction;
    }
}

#endif
