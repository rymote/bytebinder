/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */
#pragma once

#if defined(__APPLE__)

#include <cstdint>

#include <mach/mach.h>

namespace bytebinder::darwin {
    // A thread stays stopped in the kernel until its exception message is answered.
    struct mach_held_exception {
        mach_port_t reply_port = MACH_PORT_NULL;
        mach_msg_bits_t reply_bits = 0;
        mach_msg_id_t reply_identifier = 0;
        thread_act_t thread_port = MACH_PORT_NULL;
        task_t task_port = MACH_PORT_NULL;
        uint64_t thread_id = 0;
        bool steps_before_resuming = false;
        bool is_crash = false;
    };
}

#endif
