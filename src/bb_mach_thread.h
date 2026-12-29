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
    // Owns one reference to a thread port. The identifier is the system-wide thread
    // number that Activity Monitor and lldb show, which stays stable between listings.
    class mach_thread {
    public:
        mach_thread(uint64_t identifier, thread_act_t port) : thread_identifier(identifier), thread_port(port) {}
        ~mach_thread();

        mach_thread(mach_thread&& other) noexcept;
        mach_thread& operator=(mach_thread&& other) noexcept;
        mach_thread(const mach_thread&) = delete;
        mach_thread& operator=(const mach_thread&) = delete;

        [[nodiscard]] uint64_t identifier() const { return thread_identifier; }
        [[nodiscard]] thread_act_t port() const { return thread_port; }

        [[nodiscard]] static uint64_t identifier_of(thread_act_t port);

    private:
        uint64_t thread_identifier;
        thread_act_t thread_port;
    };
}

#endif
