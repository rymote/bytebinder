/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#include "bb_text_search.h"
#include "bb_memory_operation_exception.h"
#include "bb_process.h"

#include <algorithm>
#include <array>
#include <optional>
#include <string>

namespace bytebinder {
    namespace {
        constexpr size_t window_size = 1024 * 1024;

        [[noreturn]] void fail(const std::string& reason) {
            throw memory_operation_exception(reason, memory_error_code::INVALID_OPERATION);
        }

        uint8_t to_lower(uint8_t character) {
            return character >= 'A' && character <= 'Z' ? static_cast<uint8_t>(character + ('a' - 'A')) : character;
        }

        struct needle {
            text_encoding encoding;
            std::vector<uint8_t> bytes;
            // A UTF-16 character outside ASCII can contain a byte that looks like a letter.
            std::vector<bool> ignores_case;

            bool matches(const uint8_t* memory) const {
                for (size_t index = 0; index < bytes.size(); ++index) {
                    const uint8_t found = ignores_case[index] ? to_lower(memory[index]) : memory[index];
                    if (found != bytes[index]) return false;
                }
                return true;
            }
        };

        std::u32string decode_utf8(std::string_view text) {
            std::u32string characters;
            for (size_t cursor = 0; cursor < text.size();) {
                const auto first = static_cast<uint8_t>(text[cursor]);
                const size_t length = first < 0x80 ? 1 : (first >> 5) == 0x6 ? 2 : (first >> 4) == 0xE ? 3 : (first >> 3) == 0x1E ? 4 : 0;
                if (length == 0 || cursor + length > text.size()) fail("The text is not valid UTF-8.");
                char32_t character = length == 1 ? first : first & (0xFFU >> (length + 1));
                for (size_t index = 1; index < length; ++index) {
                    const auto next = static_cast<uint8_t>(text[cursor + index]);
                    if ((next >> 6) != 0x2) fail("The text is not valid UTF-8.");
                    character = (character << 6) | (next & 0x3FU);
                }
                characters.push_back(character);
                cursor += length;
            }
            return characters;
        }

        needle make_utf8_needle(std::string_view text, bool matches_case) {
            needle result{text_encoding::utf8, {}, {}};
            for (const char character : text) {
                const auto byte = static_cast<uint8_t>(character);
                result.bytes.push_back(matches_case ? byte : to_lower(byte));
                result.ignores_case.push_back(!matches_case && byte < 0x80);
            }
            return result;
        }

        needle make_utf16_needle(std::string_view text, bool matches_case) {
            needle result{text_encoding::utf16, {}, {}};
            const auto append = [&](char32_t unit) {
                const bool is_ascii = unit < 0x80;
                const auto low = static_cast<uint8_t>(unit & 0xFF);
                result.bytes.push_back(!matches_case && is_ascii ? to_lower(low) : low);
                result.bytes.push_back(static_cast<uint8_t>((unit >> 8) & 0xFF));
                result.ignores_case.push_back(!matches_case && is_ascii);
                result.ignores_case.push_back(false);
            };
            for (const char32_t character : decode_utf8(text)) {
                if (character < 0x10000) {
                    append(character);
                } else {
                    append(0xD800 + ((character - 0x10000) >> 10));
                    append(0xDC00 + ((character - 0x10000) & 0x3FF));
                }
            }
            return result;
        }

        std::vector<region_info> regions_to_search(const process& target, const text_search_options& options) {
            auto regions = target.regions(options.required_protection | protection::read, options.forbidden_protection);
            if (options.module_name.empty()) return regions;
            const auto module = target.find_module(options.module_name);
            if (!module.has_value()) fail("The module \"" + options.module_name + "\" is not loaded.");
            std::vector<region_info> inside_module;
            for (auto& region : regions) {
                const uintptr_t start = std::max(region.base, module->base);
                const uintptr_t end = std::min(region.base + region.size, module->base + module->size);
                if (start >= end) continue;
                region.base = start;
                region.size = end - start;
                inside_module.push_back(std::move(region));
            }
            return inside_module;
        }
    }

    text_search_result find_text(const process& target, std::string_view text, const text_search_options& options) {
        if (text.empty()) fail("There is no text to search for.");
        std::vector<needle> needles;
        if (options.includes_utf8) needles.push_back(make_utf8_needle(text, options.matches_case));
        if (options.includes_utf16) needles.push_back(make_utf16_needle(text, options.matches_case));
        if (needles.empty()) fail("Choose at least one encoding to search for.");

        std::array<bool, 256> can_start{};
        size_t longest = 0;
        for (const auto& needle : needles) {
            for (size_t byte = 0; byte < can_start.size(); ++byte) {
                const auto candidate = static_cast<uint8_t>(byte);
                can_start[byte] = can_start[byte] || (needle.ignores_case[0] ? to_lower(candidate) : candidate) == needle.bytes[0];
            }
            longest = std::max(longest, needle.bytes.size());
        }

        const auto regions = regions_to_search(target, options);
        text_search_progress progress;
        for (const auto& region : regions) progress.bytes_total += region.size;

        text_search_result result;
        std::vector<uint8_t> window(window_size + longest);
        for (const auto& region : regions) {
            for (size_t offset = 0; offset < region.size; offset += window_size) {
                if (options.cancel != nullptr && options.cancel->load(std::memory_order_relaxed)) return result;
                const size_t wanted = std::min(window.size(), region.size - offset);
                const size_t available = target.accessor().read(region.base + offset, window.data(), wanted);
                // What starts in the overlap belongs to the next window.
                const size_t starts = std::min(available, window_size);
                for (size_t index = 0; index < starts; ++index) {
                    if (!can_start[window[index]]) continue;
                    for (const auto& needle : needles) {
                        if (index + needle.bytes.size() > available || !needle.matches(window.data() + index)) continue;
                        if (options.max_results != 0 && result.matches.size() >= options.max_results) {
                            result.reached_limit = true;
                            return result;
                        }
                        result.matches.push_back({region.base + offset + index, needle.encoding});
                    }
                }
                result.bytes_searched += starts;
                progress.bytes_searched = std::min(progress.bytes_total, progress.bytes_searched + std::min(window_size, wanted));
                progress.matches_so_far = result.matches.size();
                if (options.on_progress) options.on_progress(progress);
            }
        }
        return result;
    }
}
