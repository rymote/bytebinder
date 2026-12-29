/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#if defined(__aarch64__) && !defined(_WIN32)


#include "bb_hook_slot_allocator.h"
#include "bb_arm64_encoding.h"
#include "bb_memory_operation_exception.h"

#include <algorithm>
#include <utility>

#include <unistd.h>

#if defined(__APPLE__)
    #include <mach/mach.h>
    #include <mach/mach_vm.h>
#else
    #include "bb_local_accessor.h"

    #include <sys/mman.h>
#endif

namespace bytebinder::arm64 {
    namespace {
        using address_range = std::pair<uintptr_t, uintptr_t>;

        uintptr_t page_size() {
            static const auto size = static_cast<uintptr_t>(getpagesize());
            return size;
        }

        bool is_page_near(uintptr_t page, uintptr_t target) {
            return is_branch_in_reach(target, page) && is_branch_in_reach(page + page_size(), target)
                && is_branch_in_reach(target, page + page_size()) && is_branch_in_reach(page, target);
        }

#if defined(__APPLE__)
        std::optional<uintptr_t> make_page(std::optional<uintptr_t> address) {
            mach_vm_address_t page = address.value_or(0);
            const int flags = address.has_value() ? VM_FLAGS_FIXED : VM_FLAGS_ANYWHERE;
            if (mach_vm_allocate(mach_task_self(), &page, page_size(), flags) != KERN_SUCCESS) return std::nullopt;
            if (mach_vm_protect(mach_task_self(), page, page_size(), FALSE, VM_PROT_READ | VM_PROT_EXECUTE) == KERN_SUCCESS) return page;
            mach_vm_deallocate(mach_task_self(), page, page_size());
            return std::nullopt;
        }

        std::vector<address_range> free_ranges(uintptr_t lowest, uintptr_t highest) {
            std::vector<address_range> ranges;
            mach_vm_address_t cursor = lowest;
            while (cursor < highest) {
                mach_vm_address_t region_start = cursor;
                mach_vm_size_t region_size = 0;
                vm_region_basic_info_data_64_t information{};
                mach_msg_type_number_t information_count = VM_REGION_BASIC_INFO_COUNT_64;
                mach_port_t object_name = MACH_PORT_NULL;
                const kern_return_t result = mach_vm_region(mach_task_self(), &region_start, &region_size, VM_REGION_BASIC_INFO_64,
                                                            reinterpret_cast<vm_region_info_t>(&information), &information_count, &object_name);
                const uintptr_t range_end = result == KERN_SUCCESS ? std::min<uintptr_t>(region_start, highest) : highest;
                if (range_end > cursor) ranges.emplace_back(cursor, range_end);
                if (result != KERN_SUCCESS) break;
                cursor = region_start + region_size;
            }
            return ranges;
        }
#else
        std::optional<uintptr_t> make_page(std::optional<uintptr_t> address) {
            const int placement = address.has_value() ? MAP_FIXED_NOREPLACE : 0;
            void* const page = mmap(reinterpret_cast<void*>(address.value_or(0)), page_size(), PROT_READ | PROT_EXEC,
                                    MAP_PRIVATE | MAP_ANONYMOUS | placement, -1, 0);
            if (page == MAP_FAILED) return std::nullopt;
            // Kernels before 4.17 take the address as a hint only.
            if (!address.has_value() || reinterpret_cast<uintptr_t>(page) == *address) return reinterpret_cast<uintptr_t>(page);
            munmap(page, page_size());
            return std::nullopt;
        }

        std::vector<address_range> free_ranges(uintptr_t lowest, uintptr_t highest) {
            constexpr uintptr_t lowest_usable_address = 0x10000;
            std::vector<address_range> ranges;
            uintptr_t cursor = std::max(lowest, lowest_usable_address);
            // The kernel lists the regions in order.
            for (const auto& region : local_accessor::instance().regions()) {
                if (region.base >= highest) break;
                if (region.base > cursor) ranges.emplace_back(cursor, region.base);
                cursor = std::max<uintptr_t>(cursor, region.base + region.size);
            }
            if (cursor < highest) ranges.emplace_back(cursor, highest);
            return ranges;
        }
#endif

        std::optional<uintptr_t> make_page_near(uintptr_t target) {
            const auto reach = static_cast<uintptr_t>(branch_reach);
            const uintptr_t lowest = target > reach ? target - reach : 0;
            const uintptr_t page_mask = ~(page_size() - 1);

            std::vector<uintptr_t> candidates;
            for (const auto& [begin, end] : free_ranges(lowest, target + reach)) {
                const uintptr_t first_page = (begin + page_size() - 1) & page_mask;
                if (first_page + page_size() > end) continue;
                const uintptr_t last_page = (end - page_size()) & page_mask;
                candidates.push_back(first_page > target ? first_page : last_page);
            }

            const auto distance = [target](uintptr_t page) { return page > target ? page - target : target - page; };
            std::sort(candidates.begin(), candidates.end(), [&](uintptr_t left, uintptr_t right) { return distance(left) < distance(right); });
            for (const uintptr_t candidate : candidates) {
                if (!is_page_near(candidate, target)) continue;
                if (const auto page = make_page(candidate)) return page;
            }
            return std::nullopt;
        }
    }

    hook_slot_allocator& hook_slot_allocator::instance() {
        static hook_slot_allocator allocator;
        return allocator;
    }

    std::optional<uintptr_t> hook_slot_allocator::allocate_near(uintptr_t target, std::span<const uint32_t> replaced_instructions) {
        return take(target, replaced_instructions, true);
    }

    uintptr_t hook_slot_allocator::allocate(uintptr_t target, std::span<const uint32_t> replaced_instructions) {
        if (const auto address = take(target, replaced_instructions, false)) return *address;
        throw memory_operation_exception("No memory left for a hook.", memory_error_code::ALLOCATION_FAILED);
    }

    std::optional<uintptr_t> hook_slot_allocator::take(uintptr_t target, std::span<const uint32_t> replaced_instructions, bool has_to_be_near) {
        const std::lock_guard<std::mutex> guard(mutex);
        const auto known = std::find_if(slots.begin(), slots.end(), [&](const hook_slot& slot) {
            return slot.target == target && std::ranges::equal(slot.replaced_instructions, replaced_instructions)
                && (!has_to_be_near || is_branch_in_reach(target, slot.address));
        });
        if (known != slots.end()) return known->address;

        auto page = std::find_if(pages.begin(), pages.end(), [&](const hook_slot_page& candidate) {
            return (candidate.used_slots + 1) * slot_size <= page_size() && (!has_to_be_near || is_page_near(candidate.base, target));
        });
        if (page == pages.end()) {
            const auto base = has_to_be_near ? make_page_near(target) : make_page(std::nullopt);
            if (!base.has_value()) return std::nullopt;
            page = pages.insert(pages.end(), {*base, 0});
        }
        const uintptr_t address = page->base + page->used_slots * slot_size;
        ++page->used_slots;
        slots.push_back({address, target, {replaced_instructions.begin(), replaced_instructions.end()}});
        return address;
    }
}

#endif
