/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#if defined(__APPLE__)

#include "bb_mach_thread.h"

#include <utility>

namespace bytebinder::darwin {
    mach_thread::~mach_thread() {
        if (thread_port != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), thread_port);
        }
    }

    mach_thread::mach_thread(mach_thread&& other) noexcept
        : thread_identifier(other.thread_identifier), thread_port(std::exchange(other.thread_port, MACH_PORT_NULL)) {}

    mach_thread& mach_thread::operator=(mach_thread&& other) noexcept {
        std::swap(thread_identifier, other.thread_identifier);
        std::swap(thread_port, other.thread_port);
        return *this;
    }

    uint64_t mach_thread::identifier_of(thread_act_t port) {
        thread_identifier_info_data_t information{};
        mach_msg_type_number_t count = THREAD_IDENTIFIER_INFO_COUNT;
        if (thread_info(port, THREAD_IDENTIFIER_INFO, reinterpret_cast<thread_info_t>(&information), &count) != KERN_SUCCESS) {
            return 0;
        }
        return information.thread_id;
    }
}

#endif
