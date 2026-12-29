/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#if defined(__APPLE__)

#include "bb_mach_task.h"

#include <utility>

#include <unistd.h>

namespace bytebinder::darwin {
    mach_task::mach_task(uint32_t process_id) {
        if (static_cast<pid_t>(process_id) == getpid()) {
            task_port = mach_task_self();
            return;
        }
        owns_port = task_for_pid(mach_task_self(), static_cast<int>(process_id), &task_port) == KERN_SUCCESS;
        if (!owns_port) {
            task_port = MACH_PORT_NULL;
        }
    }

    mach_task::~mach_task() {
        if (owns_port) {
            mach_port_deallocate(mach_task_self(), task_port);
        }
    }

    std::optional<std::vector<mach_thread>> mach_task::threads() const {
        thread_act_array_t ports = nullptr;
        mach_msg_type_number_t count = 0;
        if (!is_open() || task_threads(task_port, &ports, &count) != KERN_SUCCESS) {
            return std::nullopt;
        }
        std::vector<mach_thread> threads;
        threads.reserve(count);
        for (mach_msg_type_number_t index = 0; index < count; ++index) {
            mach_thread thread(mach_thread::identifier_of(ports[index]), ports[index]);
            if (thread.identifier() != 0) {
                threads.push_back(std::move(thread));
            }
        }
        vm_deallocate(mach_task_self(), reinterpret_cast<vm_address_t>(ports), count * sizeof(thread_act_t));
        return threads;
    }

    std::optional<mach_thread> mach_task::find_thread(uint64_t identifier) const {
        auto available = threads();
        if (available.has_value()) {
            for (auto& thread : *available) {
                if (thread.identifier() == identifier) {
                    return std::move(thread);
                }
            }
        }
        return std::nullopt;
    }
}

#endif
