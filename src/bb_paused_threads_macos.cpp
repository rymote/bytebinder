/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#if defined(__APPLE__) && defined(__aarch64__)


#include "bb_paused_threads.h"

#include <algorithm>

#include <mach/mach_vm.h>

namespace bytebinder::arm64 {
    namespace {
        constexpr size_t maximum_threads = 8192;
    }

    paused_threads::paused_threads() {
        threads.reserve(maximum_threads);
        // A thread that still runs can start another one, so look until there is none left.
        while (pause_new_threads()) {}
    }

    paused_threads::~paused_threads() {
        resume();
    }

    bool paused_threads::pause_new_threads() noexcept {
        thread_act_array_t found = nullptr;
        mach_msg_type_number_t count = 0;
        if (task_threads(mach_task_self(), &found, &count) != KERN_SUCCESS) return false;

        const thread_act_t own_thread = pthread_mach_thread_np(pthread_self());
        bool has_new = false;
        bool has_room = true;
        for (mach_msg_type_number_t index = 0; index < count; ++index) {
            const thread_act_t thread = found[index];
            const bool is_known = thread == own_thread || std::find(threads.begin(), threads.end(), thread) != threads.end();
            if (!is_known && threads.size() == threads.capacity()) has_room = false;
            if (!is_known && has_room && thread_suspend(thread) == KERN_SUCCESS) {
                threads.push_back(thread);
                has_new = true;
            } else {
                mach_port_deallocate(mach_task_self(), thread);
            }
        }
        mach_vm_deallocate(mach_task_self(), reinterpret_cast<mach_vm_address_t>(found), count * sizeof(thread_act_t));
        has_paused_all = has_room;
        return has_new && has_room;
    }

    bool paused_threads::is_any_inside(uintptr_t begin, uintptr_t end) const noexcept {
        return std::any_of(threads.begin(), threads.end(), [begin, end](thread_act_t thread) {
            arm_thread_state64_t state{};
            mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
            if (thread_get_state(thread, ARM_THREAD_STATE64, reinterpret_cast<thread_state_t>(&state), &count) != KERN_SUCCESS) return false;
            const uintptr_t position = arm_thread_state64_get_pc(state);
            return position > begin && position < end;
        });
    }

    void paused_threads::resume() noexcept {
        for (const thread_act_t thread : threads) {
            thread_resume(thread);
            mach_port_deallocate(mach_task_self(), thread);
        }
        threads.clear();
    }
}

#endif
