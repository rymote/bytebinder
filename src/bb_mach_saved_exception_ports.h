/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */
#pragma once

#if defined(__APPLE__)

#include <array>

#include <mach/mach.h>

namespace bytebinder::darwin {
    struct mach_saved_exception_ports {
        mach_msg_type_number_t count = 0;
        std::array<exception_mask_t, EXC_TYPES_COUNT> masks{};
        std::array<mach_port_t, EXC_TYPES_COUNT> ports{};
        std::array<exception_behavior_t, EXC_TYPES_COUNT> behaviors{};
        std::array<thread_state_flavor_t, EXC_TYPES_COUNT> flavors{};
    };
}

#endif
