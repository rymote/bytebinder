/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_api.h"
#include "bb_text_encoding.h"

#include <cstdint>

namespace bytebinder {
    /// @brief One place where a text search found its text.
    struct BYTEBINDER_API text_match {
        uintptr_t address = 0;
        text_encoding encoding = text_encoding::utf8;
    };
}
