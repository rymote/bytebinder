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
#pragma pack(push, 4)
    // The layout the kernel sends for EXCEPTION_DEFAULT with MACH_EXCEPTION_CODES.
    struct mach_exception_request {
        mach_msg_header_t header;
        mach_msg_body_t body;
        mach_msg_port_descriptor_t thread;
        mach_msg_port_descriptor_t task;
        NDR_record_t data_representation;
        exception_type_t exception;
        mach_msg_type_number_t code_count;
        int64_t codes[2];
        uint8_t trailer[128];
    };
#pragma pack(pop)
}

#endif
