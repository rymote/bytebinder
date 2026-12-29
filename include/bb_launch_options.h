/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_api.h"

#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace bytebinder {
    /// @brief What launch_process starts. All text is UTF-8.
    struct BYTEBINDER_API launch_options {
        std::filesystem::path executable;
        /// Without the program's own name.
        std::vector<std::string> arguments;
        /// The caller's own directory when empty.
        std::filesystem::path working_directory;
        /// Added to the caller's environment. An existing name is replaced.
        std::vector<std::pair<std::string, std::string>> environment;
        /// Leaves the program before its first instruction until resume_launched.
        bool starts_suspended = false;
    };
}
