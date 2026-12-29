/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#if !defined(__aarch64__) || defined(_WIN32)

#include "bb_polyhook_logger.h"

#include <iostream>

namespace bytebinder {
    void polyhook_logger::log(const std::string& message, PLH::ErrorLevel level) {
        if (level == PLH::ErrorLevel::INFO) return;
        const char* const level_name = level == PLH::ErrorLevel::SEV ? "SEV" : "WARN";
        std::cerr << "[bytebinder/polyhook][" << level_name << "] " << message << std::endl;
    }
}

#endif
