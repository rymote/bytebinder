/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */
#pragma once

#if defined(__APPLE__)

#include <mach/mach.h>

namespace bytebinder::darwin {
    struct mach_exception_reply {
        mach_msg_header_t header;
        NDR_record_t data_representation;
        kern_return_t return_code;
    };
}

#endif
