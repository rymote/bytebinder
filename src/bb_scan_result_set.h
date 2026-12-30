/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include "bb_scan_match.h"

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace bytebinder {
    // The surviving addresses of one stretch of memory. While many survive, the
    // bytes are kept once with one bit per address, which takes little more than
    // the memory itself. When few do, only those are listed.
    struct scan_block {
        uintptr_t first_address = 0;
        size_t stride = 1;
        std::vector<uint8_t> bytes;
        std::vector<uint64_t> kept;
        std::vector<scan_match> few;
        size_t count = 0;

        [[nodiscard]] bool is_dense() const noexcept { return !kept.empty(); }
        [[nodiscard]] size_t memory_size() const noexcept {
            return sizeof(scan_block) + bytes.capacity() + kept.capacity() * sizeof(uint64_t) + few.capacity() * sizeof(scan_match);
        }
    };

    struct scan_result_set {
        std::vector<scan_block> blocks;
        size_t count = 0;
        size_t memory_size = 0;

        explicit scan_result_set(std::vector<scan_block> found) : blocks(std::move(found)) {
            for (const auto& block : blocks) {
                count += block.count;
                memory_size += block.memory_size();
            }
        }

        // In the order of their addresses.
        [[nodiscard]] std::vector<scan_match> page(size_t first, size_t maximum, size_t width) const;
    };
}
