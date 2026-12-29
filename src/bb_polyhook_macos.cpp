/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

// The macOS part of PolyHook, built into PolyHook in place of its Misc.cpp and MemAccessor.cpp.
// At 8cd6cb4 the first does not compile, and the second cannot make code writable.

#include "polyhook2/MemAccessor.hpp"
#include "polyhook2/MemProtector.hpp"
#include "polyhook2/Misc.hpp"
#include "polyhook2/PolyHookOsIncludes.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include <mach/mach.h>
#include <mach/mach_error.h>
#include <mach/mach_vm.h>

// Without an operating system, Misc.cpp only holds the functions that are the same everywhere.
#undef POLYHOOK2_OS_APPLE
#include BYTEBINDER_POLYHOOK_MISC_SOURCE
#define POLYHOOK2_OS_APPLE

namespace {
    uint64_t page_start(uint64_t address) {
        return address & ~(static_cast<uint64_t>(vm_page_size) - 1);
    }

    uint64_t page_end(uint64_t address) {
        return page_start(address + vm_page_size - 1);
    }

    bool find_region(mach_vm_address_t& address, mach_vm_size_t& size, vm_region_submap_info_data_64_t& information, natural_t& depth) {
        mach_msg_type_number_t information_count = VM_REGION_SUBMAP_INFO_COUNT_64;
        return mach_vm_region_recurse(mach_task_self(), &address, &size, &depth,
                                      reinterpret_cast<vm_region_recurse_info_t>(&information), &information_count) == KERN_SUCCESS;
    }

    PLH::ProtFlag protection_of(uint64_t address) {
        natural_t depth = 0;
        while (true) {
            mach_vm_address_t region_address = address;
            mach_vm_size_t region_size = 0;
            vm_region_submap_info_data_64_t information{};
            if (!find_region(region_address, region_size, information, depth) || region_address > address) return PLH::ProtFlag::UNSET;
            if (!information.is_submap) return PLH::TranslateProtection(information.protection);
            ++depth;
        }
    }

    bool read_memory(uint64_t source, uint64_t destination, uint64_t size, size_t& read) noexcept {
        mach_vm_size_t copied = 0;
        const bool succeeded = mach_vm_read_overwrite(mach_task_self(), source, size, destination, &copied) == KERN_SUCCESS;
        read = succeeded ? static_cast<size_t>(copied) : 0;
        return succeeded && copied > 0;
    }
}

bool PLH::MemAccessor::mem_copy(uint64_t dest, uint64_t src, uint64_t size) const {
    std::memcpy(reinterpret_cast<void*>(dest), reinterpret_cast<const void*>(src), static_cast<size_t>(size));
    return true;
}

bool PLH::MemAccessor::safe_mem_write(uint64_t dest, uint64_t src, uint64_t size, size_t& written) const noexcept {
    const bool succeeded = mach_vm_write(mach_task_self(), dest, static_cast<vm_offset_t>(src), static_cast<mach_msg_type_number_t>(size)) == KERN_SUCCESS;
    written = succeeded ? static_cast<size_t>(size) : 0;
    return succeeded;
}

bool PLH::MemAccessor::safe_mem_read(uint64_t src, uint64_t dest, uint64_t size, size_t& read) const noexcept {
    if (read_memory(src, dest, size, read)) return true;

    // PolyHook reads past the end of short functions, where the next page may not exist.
    const uint64_t size_in_page = page_start(src) + vm_page_size - src;
    return size_in_page < size && read_memory(src, dest, size_in_page, read);
}

PLH::ProtFlag PLH::MemAccessor::mem_protect(uint64_t dest, uint64_t size, PLH::ProtFlag prot, bool& status) const {
    const PLH::ProtFlag previous_protection = protection_of(dest);
    const bool is_for_writing = prot & PLH::ProtFlag::W;
    const vm_prot_t protection = static_cast<vm_prot_t>(TranslateProtection(prot));
    const uint64_t start = page_start(dest);
    const uint64_t protected_size = page_end(dest + size) - start;

    // Code never becomes writable on macOS, only a private copy of it does.
    kern_return_t result = mach_vm_protect(mach_task_self(), start, protected_size, FALSE, is_for_writing ? protection | VM_PROT_COPY : protection);
    if (result != KERN_SUCCESS && is_for_writing) {
        result = mach_vm_protect(mach_task_self(), start, protected_size, FALSE, protection);
    }
    status = result == KERN_SUCCESS;

    // PolyHook does not look at the status and would write anyway, which ends the program.
    if (!status && is_for_writing) {
        throw std::runtime_error(std::string("macOS does not allow changing the code: ") + mach_error_string(result));
    }
    return previous_protection;
}

bool PLH::boundedAllocSupported() {
    return true;
}

uint64_t PLH::boundAlloc(uint64_t min, uint64_t max, uint64_t size) {
    return boundAllocLegacy(min, max, size);
}

uint64_t PLH::boundAllocLegacy(uint64_t start, uint64_t end, uint64_t size) {
    const uint64_t allocated_size = page_end(size);
    const uint64_t first_address = page_end(start);
    if (allocated_size == 0 || end < allocated_size || first_address > end - allocated_size) return 0;
    const uint64_t last_address = page_start(end - allocated_size);
    const uint64_t middle = page_start(first_address + (last_address - first_address) / 2);
    const auto distance_to_middle = [middle](uint64_t address) { return address > middle ? address - middle : middle - address; };

    std::vector<uint64_t> candidates;
    uint64_t gap_start = first_address;
    while (gap_start <= last_address) {
        mach_vm_address_t region_address = gap_start;
        mach_vm_size_t region_size = 0;
        vm_region_submap_info_data_64_t information{};
        natural_t depth = 0;
        const bool has_region = find_region(region_address, region_size, information, depth);
        const uint64_t gap_end = has_region ? std::min<uint64_t>(region_address, last_address + allocated_size) : last_address + allocated_size;
        if (gap_end >= gap_start + allocated_size) {
            candidates.push_back(std::clamp(middle, gap_start, gap_end - allocated_size));
        }
        if (!has_region) break;
        gap_start = std::max<uint64_t>(gap_start, region_address + region_size);
    }

    std::sort(candidates.begin(), candidates.end(), [&](uint64_t left, uint64_t right) {
        return distance_to_middle(left) < distance_to_middle(right);
    });
    for (const uint64_t candidate : candidates) {
        mach_vm_address_t address = candidate;
        if (mach_vm_allocate(mach_task_self(), &address, allocated_size, VM_FLAGS_FIXED) == KERN_SUCCESS) return address;
    }
    return 0;
}

void PLH::boundAllocFree(uint64_t address, uint64_t size) {
    mach_vm_deallocate(mach_task_self(), address, page_end(size));
}

size_t PLH::getAllocationAlignment() {
    return getPageSize();
}

size_t PLH::getPageSize() {
    return static_cast<size_t>(vm_page_size);
}
