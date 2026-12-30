/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */
#pragma once

#if defined(__APPLE__) && defined(__aarch64__)

#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <vector>

#include "bb_cpu_registers.h"
#include "bb_debug_event.h"
#include "bb_mach_exception_request.h"
#include "bb_mach_held_exception.h"
#include "bb_mach_saved_exception_ports.h"
#include "bb_mach_task.h"
#include "bb_mach_thread_step.h"
#include "bb_thread_entry.h"
#include "bb_vector_registers.h"
#include "bb_watchpoint.h"

namespace bytebinder::darwin {
    // What debugger does on macOS on arm64. Its public functions mean the same there.
    //
    // arm64 traps before a watched access or instruction runs, and stays on it until the
    // trap is disarmed. So each trap is stepped over here: disarm the thread, run one
    // instruction, arm it again. A data hit is reported after that step, so the watched
    // memory already holds the new value, as it does on x64.
    class mach_arm64_debugger {
    public:
        explicit mach_arm64_debugger(uint32_t process_id);
        ~mach_arm64_debugger();

        mach_arm64_debugger(const mach_arm64_debugger&) = delete;
        mach_arm64_debugger& operator=(const mach_arm64_debugger&) = delete;

        [[nodiscard]] std::vector<thread_entry> threads() const;
        bool suspend_thread(uint64_t thread_id);
        bool resume_thread(uint64_t thread_id);
        std::set<uint64_t> suspend_threads_except(const std::set<uint64_t>& skipped);
        void resume_threads(const std::set<uint64_t>& thread_ids);
        [[nodiscard]] std::optional<cpu_registers> read_registers(uint64_t thread_id);
        bool write_registers(uint64_t thread_id, const cpu_registers& registers);
        [[nodiscard]] std::optional<vector_registers> read_vector_registers(uint64_t thread_id);
        bool write_vector_registers(uint64_t thread_id, const vector_registers& registers);
        bool set_watchpoint(uint64_t thread_id, int slot, const watchpoint& point);
        bool clear_watchpoint(uint64_t thread_id, int slot);
        bool attach();
        bool detach();
        [[nodiscard]] std::optional<debug_event> wait_for_event(int timeout_milliseconds);
        bool continue_event(const debug_event& event, bool is_handled);

        bool continue_at_breakpoint(const debug_event& event);
        bool step_thread(uint64_t thread_id);
        bool step_suspended_thread(uint64_t thread_id);

    private:
        static constexpr int slot_count = 4;
        using watchpoint_slots = std::array<std::optional<watchpoint>, slot_count>;

        bool apply_debug_state(thread_act_t thread_port, uint64_t thread_id, bool arms_data, bool arms_execute, bool steps_once) const;
        [[nodiscard]] std::optional<mach_exception_request> receive_exception(std::chrono::milliseconds timeout) const;
        void hold_exception(const mach_exception_request& request);
        void answer_held_exception(bool is_handled);
        [[nodiscard]] bool interpret_exception(const mach_exception_request& request);
        void finish_step(const mach_thread_step& step, const debug_event& event);
        void poll_lifecycle();
        [[nodiscard]] int data_slot_for(uint64_t thread_id, uint64_t accessed_address) const;
        [[nodiscard]] int execute_slot_for(uint64_t thread_id, uint64_t instruction_address) const;
        [[nodiscard]] bool has_breakpoint_at(uint64_t address) const;
        [[nodiscard]] std::optional<debug_event> take_ready_event();

        mach_task task;
        bool is_debugging = false;
        bool has_exited = false;
        mach_port_t exception_port = MACH_PORT_NULL;
        mach_saved_exception_ports saved_ports;
        std::optional<mach_held_exception> held_exception;
        std::deque<debug_event> ready_events;
        std::map<uint64_t, watchpoint_slots> armed_slots;
        std::map<uint64_t, mach_thread_step> steps;
        std::set<uint64_t> known_threads;
        std::chrono::steady_clock::time_point next_lifecycle_poll;
    };
}

#endif
