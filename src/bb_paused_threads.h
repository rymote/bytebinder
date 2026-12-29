/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include <cstdint>
#include <vector>

#if defined(__APPLE__)
    #include <mach/mach.h>
#else
    #include <sys/types.h>
#endif

namespace bytebinder::arm64 {
    /**
     * @brief Holds every other thread of this process still while it exists.
     *
     * One of them may be holding the lock of the memory allocator, so nothing may be
     * allocated or freed until resume was called.
     *
     * Linux has no call for this, so every thread gets a signal and waits in its
     * handler. That can end a blocking system call early, like any other signal.
     */
    class paused_threads {
    public:
        paused_threads();
        ~paused_threads();
        paused_threads(const paused_threads&) = delete;
        paused_threads& operator=(const paused_threads&) = delete;

        /// @brief False when a thread could not be paused.
        [[nodiscard]] bool is_complete() const noexcept { return has_paused_all; }

        /// @brief True when a thread already ran an instruction of the range, but not its last.
        [[nodiscard]] bool is_any_inside(uintptr_t begin, uintptr_t end) const noexcept;

        void resume() noexcept;

    private:
        bool pause_new_threads() noexcept;

#if defined(__APPLE__)
        std::vector<thread_act_t> threads;
#else
        [[nodiscard]] bool wait_for_threads() const noexcept;

        std::vector<pid_t> threads;
        int round = 0;
#endif
        bool has_paused_all = false;
    };
}
