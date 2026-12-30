/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#include "bb_scan_session.h"
#include "bb_memory_exceptions.h"
#include "bb_scan_result_set.h"

#include <algorithm>
#include <bit>
#include <chrono>
#include <cmath>
#include <cstring>
#include <exception>
#include <mutex>
#include <system_error>
#include <thread>
#include <type_traits>

namespace bytebinder {
    namespace {
        constexpr size_t window_step = 64 * 1024;
        constexpr size_t readable_unit = 4096;
        constexpr size_t most_undo_steps = 32;
        constexpr size_t most_undo_memory = size_t{1} << 30;
        constexpr size_t windows_per_thread = 16;

        using byte_range = std::pair<size_t, size_t>;

        // Calls the visitor with a test of a value against its previous one, so
        // that the kind of comparison is chosen once and not for every value.
        template<typename ValueType, typename Visitor>
        void with_test(const scan_constraint& constraint, Visitor&& visitor) {
            constexpr bool is_float = std::is_floating_point_v<ValueType>;
            ValueType low;
            ValueType high;
            if constexpr (is_float) {
                low = static_cast<ValueType>(constraint.float_operand);
                high = static_cast<ValueType>(constraint.float_operand_high);
            } else {
                low = static_cast<ValueType>(constraint.integer_operand);
                high = static_cast<ValueType>(constraint.integer_operand_high);
            }
            const double tolerance = constraint.float_tolerance;
            const auto is_same = [tolerance](ValueType value, ValueType expected) {
                if constexpr (is_float) {
                    return value == expected || (tolerance > 0.0 && std::fabs(static_cast<double>(value) - static_cast<double>(expected)) <= tolerance);
                } else {
                    return value == expected;
                }
            };
            // Not a number is never equal to itself, but it has not changed either.
            const auto is_untouched = [](ValueType value, ValueType previous) {
                return std::memcmp(&value, &previous, sizeof(ValueType)) == 0;
            };
            switch (constraint.compare) {
                case scan_compare::equal:            visitor([=](ValueType value, ValueType) { return is_same(value, low); }); break;
                case scan_compare::not_equal:        visitor([=](ValueType value, ValueType) { return !is_same(value, low); }); break;
                case scan_compare::greater:          visitor([=](ValueType value, ValueType) { return value > low; }); break;
                case scan_compare::less:             visitor([=](ValueType value, ValueType) { return value < low; }); break;
                case scan_compare::greater_or_equal: visitor([=](ValueType value, ValueType) { return value >= low; }); break;
                case scan_compare::less_or_equal:    visitor([=](ValueType value, ValueType) { return value <= low; }); break;
                case scan_compare::between:          visitor([=](ValueType value, ValueType) { return value >= low && value <= high; }); break;
                case scan_compare::changed:          visitor([=](ValueType value, ValueType previous) { return !is_untouched(value, previous); }); break;
                case scan_compare::unchanged:        visitor([=](ValueType value, ValueType previous) { return is_untouched(value, previous); }); break;
                case scan_compare::increased:        visitor([=](ValueType value, ValueType previous) { return value > previous; }); break;
                case scan_compare::decreased:        visitor([=](ValueType value, ValueType previous) { return value < previous; }); break;
                case scan_compare::increased_by:     visitor([=](ValueType value, ValueType previous) { return is_same(value, static_cast<ValueType>(previous + low)); }); break;
                case scan_compare::decreased_by:     visitor([=](ValueType value, ValueType previous) { return is_same(value, static_cast<ValueType>(previous - low)); }); break;
            }
        }

        template<typename Visitor>
        void with_type(scan_value_type type, Visitor&& visitor) {
            switch (type) {
                case scan_value_type::int8:    visitor(int8_t{}); break;
                case scan_value_type::uint8:   visitor(uint8_t{}); break;
                case scan_value_type::int16:   visitor(int16_t{}); break;
                case scan_value_type::uint16:  visitor(uint16_t{}); break;
                case scan_value_type::int32:   visitor(int32_t{}); break;
                case scan_value_type::uint32:  visitor(uint32_t{}); break;
                case scan_value_type::int64:   visitor(int64_t{}); break;
                case scan_value_type::uint64:  visitor(uint64_t{}); break;
                case scan_value_type::float32: visitor(float{}); break;
                case scan_value_type::float64: visitor(double{}); break;
            }
        }

        // The parts that could be read. A page in the middle may be gone.
        void read_ranges(memory_accessor& accessor, uintptr_t address, uint8_t* buffer, size_t size, std::vector<byte_range>& ranges) {
            ranges.clear();
            size_t position = accessor.read(address, buffer, size);
            if (position > 0) ranges.emplace_back(0, position);
            while (position < size) {
                const size_t piece = std::min(size - position, readable_unit - (address + position) % readable_unit);
                const size_t got = accessor.read(address + position, buffer + position, piece);
                if (got > 0) {
                    if (!ranges.empty() && ranges.back().second == position) {
                        ranges.back().second = position + got;
                    } else {
                        ranges.emplace_back(position, position + got);
                    }
                }
                position += piece;
            }
        }

        // Turns a block with bits into one with a list where that is smaller.
        void pack(scan_block& block, size_t width) {
            if (block.count * sizeof(scan_match) >= block.bytes.size()) return;
            block.few.reserve(block.count);
            for (size_t word = 0; word < block.kept.size(); ++word) {
                for (uint64_t bits = block.kept[word]; bits != 0; bits &= bits - 1) {
                    const size_t offset = (word * 64 + static_cast<size_t>(std::countr_zero(bits))) * block.stride;
                    scan_match match;
                    match.address = block.first_address + offset;
                    std::memcpy(match.previous_value.data(), block.bytes.data() + offset, width);
                    block.few.push_back(match);
                }
            }
            block.bytes = {};
            block.kept = {};
        }

        struct window {
            uintptr_t first_address = 0;
            size_t slot_count = 0;
        };

        // Does the work for every index on several threads. The calling one takes
        // part and is the only one that reports progress.
        template<typename Work, typename Report>
        void for_each_index(size_t count, const std::atomic<bool>* cancel, Work&& work, Report&& report) {
            std::atomic<size_t> next{0};
            std::atomic<bool> has_failed{false};
            std::exception_ptr failure;
            std::mutex failure_mutex;
            const auto run = [&](bool reports) {
                try {
                    auto last_report = std::chrono::steady_clock::now();
                    while (!has_failed.load(std::memory_order_relaxed) && (cancel == nullptr || !cancel->load(std::memory_order_relaxed))) {
                        const size_t index = next.fetch_add(1, std::memory_order_relaxed);
                        if (index >= count) return;
                        work(index);
                        if (reports && std::chrono::steady_clock::now() - last_report > std::chrono::milliseconds(50)) {
                            last_report = std::chrono::steady_clock::now();
                            report(std::min(index + 1, count));
                        }
                    }
                } catch (...) {
                    const std::lock_guard<std::mutex> lock(failure_mutex);
                    if (!failure) failure = std::current_exception();
                    has_failed = true;
                }
            };
            const size_t usable = std::clamp<size_t>(std::thread::hardware_concurrency(), 1, 8);
            std::vector<std::thread> helpers;
            for (size_t index = 1; index < std::min(usable, count / windows_per_thread); ++index) {
                try {
                    helpers.emplace_back(run, false);
                } catch (const std::system_error&) {
                    break;
                }
            }
            run(true);
            for (auto& helper : helpers) helper.join();
            if (failure) std::rethrow_exception(failure);
        }

        std::shared_ptr<const scan_result_set> collect(std::vector<scan_block>& blocks) {
            std::erase_if(blocks, [](const scan_block& block) { return block.count == 0; });
            return std::make_shared<const scan_result_set>(std::move(blocks));
        }
    }

    std::vector<scan_match> scan_result_set::page(size_t first, size_t maximum, size_t width) const {
        std::vector<scan_match> matches;
        matches.reserve(std::min(maximum, count > first ? count - first : 0));
        size_t skipped = first;
        for (const auto& block : blocks) {
            if (matches.size() >= maximum) break;
            if (skipped >= block.count) {
                skipped -= block.count;
                continue;
            }
            if (!block.is_dense()) {
                for (size_t index = skipped; index < block.few.size() && matches.size() < maximum; ++index) matches.push_back(block.few[index]);
                skipped = 0;
                continue;
            }
            for (size_t word = 0; word < block.kept.size() && matches.size() < maximum; ++word) {
                const auto bits_set = static_cast<size_t>(std::popcount(block.kept[word]));
                if (skipped >= bits_set) {
                    skipped -= bits_set;
                    continue;
                }
                for (uint64_t bits = block.kept[word]; bits != 0 && matches.size() < maximum; bits &= bits - 1) {
                    if (skipped > 0) {
                        --skipped;
                        continue;
                    }
                    const size_t offset = (word * 64 + static_cast<size_t>(std::countr_zero(bits))) * block.stride;
                    scan_match match;
                    match.address = block.first_address + offset;
                    std::memcpy(match.previous_value.data(), block.bytes.data() + offset, width);
                    matches.push_back(match);
                }
            }
        }
        return matches;
    }

    scan_session::scan_session(process target, scan_value_type type)
        : target(std::move(target)), type(type) {}

    void scan_session::set_value_type(scan_value_type new_type) {
        if (scanned) {
            throw memory_operation_exception(
                "Cannot change a scan session's value type after a scan; call reset() first.",
                memory_error_code::INVALID_OPERATION);
        }
        type = new_type;
    }

    void scan_session::set_module(std::optional<std::string_view> module_name) {
        if (module_name.has_value()) {
            module_restriction = std::string(*module_name);
        } else {
            module_restriction.reset();
        }
    }

    size_t scan_session::first_scan(const scan_constraint& constraint) {
        if (scan_compare_uses_previous(constraint.compare)) {
            throw memory_operation_exception(
                "first_scan requires an operand comparison; previous-relative "
                "comparisons are only valid on next_scan.",
                memory_error_code::INVALID_OPERATION);
        }
        return run_first_scan(&constraint);
    }

    size_t scan_session::first_scan_unknown() {
        return run_first_scan(nullptr);
    }

    size_t scan_session::run_first_scan(const scan_constraint* constraint) {
        const size_t width = scan_value_type_width(type);
        const size_t stride = alignment == 0 ? width : alignment;

        reset();

        std::optional<module_info> restricted_module;
        if (module_restriction.has_value()) {
            restricted_module = target.find_module(*module_restriction);
            if (!restricted_module.has_value()) {
                throw memory_operation_exception(
                    "Scan module not found: " + *module_restriction,
                    memory_error_code::MODULE_INFO_RETRIEVAL_FAILED);
            }
        }

        const size_t slots_per_window = std::max<size_t>(window_step / stride, 1);
        std::vector<window> windows;
        size_t bytes_total = 0;
        for (const auto& region : target.regions(required_region_protection, forbidden_region_protection)) {
            uintptr_t region_begin = region.base;
            uintptr_t region_end = region.base + region.size;
            if (restricted_module.has_value()) {
                region_begin = std::max(region_begin, restricted_module->base);
                region_end = std::min(region_end, restricted_module->base + restricted_module->size);
            }
            region_begin += (stride - region_begin % stride) % stride;
            if (region_begin >= region_end || region_end - region_begin < width) continue;
            bytes_total += region_end - region_begin;
            for (size_t slots = (region_end - region_begin - width) / stride + 1; slots > 0;) {
                const size_t taken = std::min(slots, slots_per_window);
                windows.push_back({region_begin, taken});
                region_begin += taken * stride;
                slots -= taken;
            }
        }

        std::vector<scan_block> blocks(windows.size());
        std::atomic<size_t> found{0};
        memory_accessor& accessor = target.accessor();
        const auto report = [&](size_t done) {
            if (progress_callback) progress_callback({static_cast<size_t>(static_cast<double>(bytes_total) * (static_cast<double>(done) / static_cast<double>(windows.size()))), bytes_total, found.load()});
        };
        with_type(type, [&](auto sample) {
            using element_type = decltype(sample);
            const auto scan = [&](auto test) {
                for_each_index(windows.size(), cancel_flag, [&](size_t index) {
                    const window& current = windows[index];
                    thread_local std::vector<uint8_t> buffer;
                    thread_local std::vector<uint64_t> kept;
                    std::vector<byte_range> ranges;
                    const size_t size = (current.slot_count - 1) * stride + width;
                    if (buffer.size() < size) buffer.resize(size);
                    read_ranges(accessor, current.first_address, buffer.data(), size, ranges);
                    kept.assign((current.slot_count + 63) / 64, 0);
                    size_t count = 0;
                    for (const auto& [begin, end] : ranges) {
                        for (size_t slot = (begin + stride - 1) / stride; slot * stride + width <= end; ++slot) {
                            element_type value;
                            std::memcpy(&value, buffer.data() + slot * stride, sizeof(value));
                            if (test(value, value)) {
                                kept[slot / 64] |= uint64_t{1} << (slot % 64);
                                ++count;
                            }
                        }
                    }
                    if (count == 0) return;
                    scan_block& block = blocks[index];
                    block.first_address = current.first_address;
                    block.stride = stride;
                    block.count = count;
                    block.kept = kept;
                    block.bytes.assign(buffer.begin(), buffer.begin() + static_cast<ptrdiff_t>(size));
                    pack(block, width);
                    found += count;
                }, report);
            };
            if (constraint == nullptr) {
                scan([](element_type, element_type) { return true; });
            } else {
                with_test<element_type>(*constraint, scan);
            }
        });

        matches = collect(blocks);
        if (progress_callback) progress_callback({bytes_total, bytes_total, matches->count});
        scanned = true;
        return matches->count;
    }

    size_t scan_session::next_scan(const scan_constraint& constraint) {
        if (!scanned) {
            throw memory_operation_exception(
                "next_scan requires a prior first_scan or first_scan_unknown.",
                memory_error_code::INVALID_OPERATION);
        }

        const size_t width = scan_value_type_width(type);
        const std::vector<scan_block>& earlier = matches->blocks;
        std::vector<scan_block> blocks(earlier.size());
        std::atomic<size_t> found{0};
        memory_accessor& accessor = target.accessor();
        with_type(type, [&](auto sample) {
            using element_type = decltype(sample);
            with_test<element_type>(constraint, [&](auto test) {
                const auto passes = [&](const uint8_t* current, const uint8_t* previous) {
                    element_type value;
                    element_type previous_value;
                    std::memcpy(&value, current, sizeof(value));
                    std::memcpy(&previous_value, previous, sizeof(value));
                    return test(value, previous_value);
                };
                for_each_index(earlier.size(), cancel_flag, [&](size_t index) {
                    const scan_block& before = earlier[index];
                    scan_block& block = blocks[index];
                    thread_local std::vector<uint8_t> buffer;
                    std::vector<byte_range> ranges;
                    if (before.is_dense()) {
                        buffer.resize(std::max(buffer.size(), before.bytes.size()));
                        read_ranges(accessor, before.first_address, buffer.data(), before.bytes.size(), ranges);
                        block.kept.assign(before.kept.size(), 0);
                        for (const auto& [begin, end] : ranges) {
                            for (size_t slot = (begin + before.stride - 1) / before.stride; slot * before.stride + width <= end; ++slot) {
                                const uint64_t bit = uint64_t{1} << (slot % 64);
                                const size_t offset = slot * before.stride;
                                if ((before.kept[slot / 64] & bit) != 0 && passes(buffer.data() + offset, before.bytes.data() + offset)) {
                                    block.kept[slot / 64] |= bit;
                                    ++block.count;
                                }
                            }
                        }
                        block.first_address = before.first_address;
                        block.stride = before.stride;
                        if (block.count > 0) {
                            block.bytes.assign(buffer.begin(), buffer.begin() + static_cast<ptrdiff_t>(before.bytes.size()));
                            pack(block, width);
                        }
                    } else {
                        const uintptr_t start = before.few.front().address;
                        const size_t size = before.few.back().address + width - start;
                        buffer.resize(std::max(buffer.size(), size));
                        read_ranges(accessor, start, buffer.data(), size, ranges);
                        size_t range = 0;
                        for (const auto& match : before.few) {
                            const size_t offset = match.address - start;
                            while (range < ranges.size() && ranges[range].second < offset + width) ++range;
                            if (range == ranges.size()) break;
                            if (ranges[range].first > offset || !passes(buffer.data() + offset, match.previous_value.data())) continue;
                            scan_match updated;
                            updated.address = match.address;
                            std::memcpy(updated.previous_value.data(), buffer.data() + offset, width);
                            block.few.push_back(updated);
                        }
                        block.count = block.few.size();
                        block.few.shrink_to_fit();
                    }
                    found += block.count;
                }, [&](size_t done) {
                    if (progress_callback) progress_callback({done, earlier.size(), found.load()});
                });
            });
        });

        history.push_back(matches);
        matches = collect(blocks);
        listed_matches.reset();
        size_t history_memory = 0;
        for (const auto& step : history) history_memory += step->memory_size;
        while (history.size() > 1 && (history.size() > most_undo_steps || history_memory > most_undo_memory)) {
            history_memory -= history.front()->memory_size;
            history.erase(history.begin());
        }
        if (progress_callback) progress_callback({1, 1, matches->count});
        return matches->count;
    }

    void scan_session::undo() {
        if (history.empty()) return;
        matches = std::move(history.back());
        history.pop_back();
        listed_matches.reset();
    }

    void scan_session::reset() {
        matches.reset();
        listed_matches.reset();
        history.clear();
        scanned = false;
    }

    const std::vector<scan_match>& scan_session::results() const {
        if (!listed_matches) listed_matches = std::make_shared<const std::vector<scan_match>>(results_page(0, result_count()));
        return *listed_matches;
    }

    std::vector<scan_match> scan_session::results_page(size_t first, size_t maximum) const {
        return matches ? matches->page(first, maximum, scan_value_type_width(type)) : std::vector<scan_match>();
    }

    size_t scan_session::result_count() const noexcept {
        return matches ? matches->count : 0;
    }
}
