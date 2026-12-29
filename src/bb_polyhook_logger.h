/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include <polyhook2/ErrorLog.hpp>

namespace bytebinder {
    /// @brief Writes PolyHook's warnings and errors to the standard error stream.
    class polyhook_logger final : public PLH::Logger {
    public:
        void log(const std::string& message, PLH::ErrorLevel level) override;
    };
}
