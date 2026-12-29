/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

namespace bytebinder {
    /// @brief How a piece of text is stored. utf16 is little-endian, as Windows,
    ///        macOS frameworks and most game engines keep it.
    enum class text_encoding {
        utf8,
        utf16
    };
}
