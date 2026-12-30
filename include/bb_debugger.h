/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

/**
 * @file
 * @brief Thread-level debugging primitives: suspend and resume a thread, read or
 *        write its integer and vector registers, arm or clear the CPU's hardware watchpoints
 *        on it, and run the debug event loop that catches a watchpoint trap and
 *        reports the faulting instruction. Together these are "find what accesses
 *        this address": arm a watchpoint, then wait for the hit.
 *
 * Platform model:
 *  - Windows: a thread is opened by its id; suspend and register access need no
 *    separate debug attach. The event loop uses DebugActiveProcess and
 *    WaitForDebugEvent, so it controls the whole process.
 *  - Linux: suspend_thread ptrace-attaches and stops the thread, resume_thread
 *    detaches it, and register access requires the thread be suspended first.
 *    The event loop attaches to the process and drives it with ptrace cont/wait.
 *    The caller must be permitted to trace the target (same user and a
 *    permissive ptrace_scope, or root).
 *  - macOS: everything needs the task port that task_for_pid returns, which
 *    requires root or the debugger entitlement for a foreign process. The event
 *    loop rides on Mach exception ports and the target keeps running after
 *    attach. On Intel a thread is addressed by its Mach port, on Apple silicon
 *    by its system-wide number.
 *
 * arm64 on macOS, compared with x86:
 *  - The processor traps before a watched access. The debugger runs the
 *    instruction before it reports the hit, so the memory holds the new value
 *    while the event's registers still point at the exact instruction.
 *  - The instruction pointer stays on a software breakpoint, so a breakpoint of
 *    the caller's own is released with continue_at_breakpoint or step_thread.
 *  - New threads and the target's exit are found by looking ten times a second,
 *    and thread_created is the moment to arm a new thread's watchpoints.
 */

#include "bb_api.h"
#include "bb_cpu_registers.h"
#include "bb_debug_event.h"
#include "bb_thread_entry.h"
#include "bb_vector_registers.h"
#include "bb_watchpoint.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <vector>

namespace bytebinder {
#if defined(__APPLE__) && defined(__aarch64__)
    namespace darwin {
        class mach_arm64_debugger;
    }
#endif

    /**
     * @brief Debug control bound to one process. Not thread safe: a debugger
     *        holds per-thread OS state (handles, ptrace attachment), so drive one
     *        debugger from a single thread.
     */
    class BYTEBINDER_API debugger {
    public:
        /// @brief Binds a debugger to @p process_id. Binding performs no global
        ///        attach; per-thread state is acquired on first use and released
        ///        in the destructor.
        explicit debugger(uint32_t process_id);
        ~debugger();

        debugger(const debugger&) = delete;
        debugger& operator=(const debugger&) = delete;

        /// @brief The bound process id.
        [[nodiscard]] uint32_t process_id() const noexcept { return bound_process_id; }

        /// @brief Enumerates the bound process's threads.
        [[nodiscard]] std::vector<thread_entry> threads() const;

        /**
         * @brief Suspends @p thread_id. On Windows this increments the thread's
         *        suspend count; on Linux it attaches and stops the thread; on
         *        macOS it increments the Mach suspend count. Returns false if the
         *        thread cannot be controlled. Nested suspends must be matched by
         *        the same number of resume_thread calls.
         */
        bool suspend_thread(uint64_t thread_id);

        /// @brief Reverses a suspend_thread on @p thread_id.
        bool resume_thread(uint64_t thread_id);

        /// @brief Suspends every thread whose id is not in @p skipped, and
        ///        returns the ids of those it suspended.
        std::set<uint64_t> suspend_threads_except(const std::set<uint64_t>& skipped);

        /// @brief Reverses one suspend of each thread in @p thread_ids.
        void resume_threads(const std::set<uint64_t>& thread_ids);

        /**
         * @brief Reads @p thread_id's integer registers. On Linux the thread must
         *        be suspended first. Returns nullopt on failure.
         */
        [[nodiscard]] std::optional<cpu_registers> read_registers(uint64_t thread_id);

        /**
         * @brief Writes @p thread_id's integer registers from @p registers. On
         *        Linux the thread must be suspended first. Returns false on
         *        failure.
         */
        bool write_registers(uint64_t thread_id, const cpu_registers& registers);

        /**
         * @brief Reads @p thread_id's vector registers, which hold floating-point
         *        arguments and results. The thread must be suspended or stopped on
         *        an event. Returns nullopt on failure and on 32-bit processors.
         */
        [[nodiscard]] std::optional<vector_registers> read_vector_registers(uint64_t thread_id);

        /**
         * @brief Writes @p thread_id's vector registers from @p registers and
         *        leaves its floating-point control and status alone. The thread must
         *        be suspended or stopped on an event. Returns false on failure and
         *        on 32-bit processors.
         */
        bool write_vector_registers(uint64_t thread_id, const vector_registers& registers);

        /// @brief The number of hardware watchpoint slots a thread has (four on
        ///        x86, x86_64 and arm64).
        [[nodiscard]] static constexpr int watchpoint_slot_count() noexcept { return 4; }

        /**
         * @brief Arms hardware watchpoint @p slot (0..3) on @p thread_id to trap
         *        @p point. Replaces whatever that slot held. On Linux the thread
         *        must be suspended first. Returns false if the slot is out of
         *        range, the watchpoint is malformed, the architecture has no
         *        supported watchpoints (x86, x86_64 and arm64 have them),
         *        or the thread cannot be controlled.
         *
         * @note The hardware delivers the trap as a debug exception to the
         *       process that owns the thread; catching that exception and
         *       reporting the faulting instruction is the exception-wait loop,
         *       which is a separate step from arming the slot here.
         */
        bool set_watchpoint(uint64_t thread_id, int slot, const watchpoint& point);

        /// @brief Disables hardware watchpoint @p slot on @p thread_id. On Linux
        ///        the thread must be suspended first. Returns false if the slot is
        ///        out of range or the thread cannot be controlled.
        bool clear_watchpoint(uint64_t thread_id, int slot);

        /**
         * @brief Becomes the controlling debugger of the bound process so its
         *        exceptions, including hardware watchpoint traps, are delivered to
         *        wait_for_event. On Windows this calls DebugActiveProcess and
         *        arranges for the target to keep running when the debugger
         *        detaches; on Linux it ptrace-attaches to the process and leaves
         *        it stopped so watchpoints can be armed before the first continue.
         *        On macOS it takes over the process's breakpoint exceptions and
         *        leaves it running. Returns false on failure or if already
         *        attached.
         */
        bool attach();

        /// @brief Stops debugging and leaves the target process running. Safe to
        ///        call when not attached. Returns false only if a live detach
        ///        failed.
        bool detach();

        /**
         * @brief Blocks until the next debug event, or until
         *        @p timeout_milliseconds elapses (pass a negative value to wait
         *        without a timeout). Returns nullopt on timeout or error. The
         *        target is left stopped on a returned event and must be released
         *        with continue_event (except process_exited, after which the
         *        target is gone).
         */
        [[nodiscard]] std::optional<debug_event> wait_for_event(int timeout_milliseconds);

        /**
         * @brief Resumes the target after wait_for_event. When @p handled is true
         *        the stopping exception is swallowed (the choice for the
         *        debugger's own watchpoint trap); when false it is passed on to
         *        the target's own handlers. A no-op for process_exited. Returns
         *        false on failure.
         */
        bool continue_event(const debug_event& event, bool handled);

        /**
         * @brief Resumes the target after a breakpoint_hit on a software
         *        breakpoint the caller wrote, with the instruction at that address
         *        still to run. The thread hits it again if it is still there.
         *        Only macOS on arm64 implements this and the two step functions;
         *        elsewhere they return false.
         */
        bool continue_at_breakpoint(const debug_event& event);

        /// @brief Makes @p thread_id, stopped by the current event, run a single
        ///        instruction after continue_event and then report single_step.
        bool step_thread(uint64_t thread_id);

        /// @brief The same for a thread that suspend_thread stopped. It steps once
        ///        it is resumed. Requires attach.
        bool step_suspended_thread(uint64_t thread_id);

    private:
        uint32_t bound_process_id = 0;

#if defined(__APPLE__) && defined(__aarch64__)
        std::unique_ptr<darwin::mach_arm64_debugger> implementation;
#else
        bool debugging_active = false;
#endif

#if defined(__linux__) && defined(__aarch64__)
        std::optional<int> interrupting_wait_status;
#endif

#if defined(__APPLE__) && !defined(__aarch64__)
        unsigned int task_port = 0;
        bool owns_task_port = false;
        unsigned int exception_port = 0;
        bool reply_pending = false;
        unsigned int pending_remote_port = 0;
        unsigned int pending_bits = 0;
        int pending_id = 0;
#endif
    };
}
