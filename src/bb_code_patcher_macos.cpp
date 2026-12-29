/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#if defined(__APPLE__) && defined(__aarch64__)

#include "bb_code_patcher.h"
#include "bb_darwin.h"
#include "bb_local_accessor.h"
#include "bb_memory_operation_exception.h"
#include "bb_paused_threads.h"

#include <chrono>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>

#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <unistd.h>

extern "C" int csops(pid_t process_id, unsigned int operation, void* result, size_t result_size);

namespace bytebinder::arm64 {
    namespace {
        // From the kernel's cs_blobs.h, which the SDK does not include.
        constexpr unsigned int read_signing_status = 0;
        constexpr uint32_t enforces_signed_code = 0x1000;

        constexpr int attempts_to_find_code_unused = 200;

        std::mutex patch_mutex;

        [[noreturn]] void fail(const std::string& reason) {
            throw memory_operation_exception(reason, memory_error_code::WRITE_FAILED);
        }

        uintptr_t page_start(uintptr_t address) {
            return address & ~(static_cast<uintptr_t>(vm_page_size) - 1);
        }

        // Runs while other threads are paused: it must not allocate, lock or throw.
        kern_return_t replace_pages(uintptr_t address, std::span<const uint8_t> code) noexcept {
            const uintptr_t start = page_start(address);
            const mach_vm_size_t size = page_start(address + code.size() - 1) + vm_page_size - start;

            mach_vm_address_t copy = 0;
            kern_return_t result = mach_vm_allocate(mach_task_self(), &copy, size, VM_FLAGS_ANYWHERE);
            if (result != KERN_SUCCESS) return result;

            std::memcpy(reinterpret_cast<void*>(copy), reinterpret_cast<const void*>(start), size);
            std::memcpy(reinterpret_cast<void*>(copy + (address - start)), code.data(), code.size());
            sys_dcache_flush(reinterpret_cast<void*>(copy), size);

            result = mach_vm_protect(mach_task_self(), copy, size, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
            if (result == KERN_SUCCESS) {
                mach_vm_address_t destination = start;
                vm_prot_t current_protection = VM_PROT_NONE;
                vm_prot_t maximum_protection = VM_PROT_NONE;
                result = mach_vm_remap(mach_task_self(), &destination, size, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(), copy,
                                       FALSE, &current_protection, &maximum_protection, VM_INHERIT_COPY);
            }
            mach_vm_deallocate(mach_task_self(), copy, size);
            if (result == KERN_SUCCESS) sys_icache_invalidate(reinterpret_cast<void*>(address), code.size());
            return result;
        }

        void require_permission() {
            if (const auto obstacle = code_patching_obstacle()) fail(*obstacle);
        }

        void check(kern_return_t result) {
            if (result != KERN_SUCCESS) fail(std::string("Could not replace the code at that address: ") + mach_error_string(result));
        }
    }

    std::optional<std::string> code_patching_obstacle() {
        uint32_t status = 0;
        const bool is_refused = csops(getpid(), read_signing_status, &status, sizeof(status)) == 0 && (status & enforces_signed_code) != 0;
        if (!is_refused) return std::nullopt;
        return "macOS would end this program for running changed code. Sign it with the entitlement "
               "com.apple.security.cs.allow-unsigned-executable-memory, or without the hardened runtime.";
    }

    bool is_executable(uintptr_t address) {
        return (darwin::query_protection(mach_task_self(), address).value_or(protection::none) & protection::execute) != 0;
    }

    void allow_jumps_into_code(uintptr_t) {}

    void patch_code(uintptr_t address, std::span<const uint8_t> code) {
        if (code.empty()) return;

        const uintptr_t last_page = page_start(address + code.size() - 1);
        const int page_protection = darwin::query_protection(mach_task_self(), address).value_or(protection::none);
        if (page_start(address) != last_page && is_executable(last_page) != ((page_protection & protection::execute) != 0)) {
            const size_t first_size = page_start(address) + vm_page_size - address;
            patch_code(address, code.first(first_size));
            patch_code(address + first_size, code.subspan(first_size));
            return;
        }

        if ((page_protection & protection::execute) == 0) {
            if (local_accessor::instance().write(address, code.data(), code.size()) != code.size()) fail("Could not write to that address.");
            return;
        }

        const std::lock_guard<std::mutex> guard(patch_mutex);
        if ((page_protection & protection::write) != 0) {
            // Both at once only happens in memory for just-in-time compilers, which each thread can unlock for itself.
            pthread_jit_write_protect_np(0);
            std::memcpy(reinterpret_cast<void*>(address), code.data(), code.size());
            pthread_jit_write_protect_np(1);
            sys_icache_invalidate(reinterpret_cast<void*>(address), code.size());
            return;
        }
        require_permission();
        check(replace_pages(address, code));
    }

    void patch_code_with_threads_paused(uintptr_t address, std::span<const uint8_t> code) {
        require_permission();
        const std::lock_guard<std::mutex> guard(patch_mutex);
        for (int attempt = 0; attempt < attempts_to_find_code_unused; ++attempt) {
            paused_threads threads;
            const bool is_unused = threads.is_complete() && !threads.is_any_inside(address, address + code.size());
            const kern_return_t result = is_unused ? replace_pages(address, code) : KERN_SUCCESS;
            threads.resume();
            if (is_unused) {
                check(result);
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        fail("Another thread stays in the code that has to be replaced.");
    }
}

#endif
