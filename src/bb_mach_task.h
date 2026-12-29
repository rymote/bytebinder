/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */
#pragma once

#if defined(__APPLE__)

#include <cstdint>
#include <optional>
#include <vector>

#include <mach/mach.h>

#include "bb_mach_thread.h"

namespace bytebinder::darwin {
    class mach_task {
    public:
        explicit mach_task(uint32_t process_id);
        ~mach_task();

        mach_task(const mach_task&) = delete;
        mach_task& operator=(const mach_task&) = delete;

        [[nodiscard]] bool is_open() const { return task_port != MACH_PORT_NULL; }
        [[nodiscard]] task_t port() const { return task_port; }

        // Returns nullopt once the process has exited.
        [[nodiscard]] std::optional<std::vector<mach_thread>> threads() const;
        [[nodiscard]] std::optional<mach_thread> find_thread(uint64_t identifier) const;

    private:
        task_t task_port = MACH_PORT_NULL;
        bool owns_port = false;
    };
}

#endif
