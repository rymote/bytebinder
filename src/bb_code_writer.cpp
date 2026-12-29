/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#include "bb_code_writer.h"
#include "bb_code_patcher.h"
#include "bb_memory_operation_exception.h"
#include "bb_process.h"

#include <string>

#if defined(_WIN32)
    #include <windows.h>
#elif defined(__APPLE__)
    #include <libkern/OSCacheControl.h>
    #include <mach/mach.h>
    #include <mach/mach_vm.h>
    #include <mach/vm_statistics.h>
#else
    #include <fcntl.h>
    #include <unistd.h>
#endif

namespace bytebinder {
    namespace {
        [[noreturn]] void fail(const std::string& reason) {
            throw memory_operation_exception(reason, memory_error_code::WRITE_FAILED);
        }

        void write_through_protection(memory_accessor& accessor, uintptr_t address, std::span<const uint8_t> code, int temporary_protection) {
            const int original_protection = accessor.read_protection(address);
            accessor.set_protection(address, code.size(), temporary_protection);
            const size_t written = accessor.write(address, code.data(), code.size());
            if (original_protection >= 0) accessor.set_protection(address, code.size(), original_protection);
            if (written != code.size()) fail("Could not write to the code at that address.");
        }

#if defined(__APPLE__)
        // Holds a remote process still, and lets it go on every way out.
        class paused_task {
        public:
            explicit paused_task(uint32_t process_id) {
                if (task_for_pid(mach_task_self(), static_cast<int>(process_id), &task) != KERN_SUCCESS) {
                    fail("Could not open the process to change its code.");
                }
                if (task_suspend(task) != KERN_SUCCESS) {
                    mach_port_deallocate(mach_task_self(), task);
                    fail("Could not pause the process to change its code.");
                }
            }
            ~paused_task() {
                task_resume(task);
                mach_port_deallocate(mach_task_self(), task);
            }
            paused_task(const paused_task&) = delete;
            paused_task& operator=(const paused_task&) = delete;

            mach_port_t port() const { return task; }

        private:
            mach_port_t task = MACH_PORT_NULL;
        };
#endif
    }

    void write_code(const process& target, uintptr_t address, std::span<const uint8_t> code) {
        if (code.empty()) return;
        auto& accessor = target.accessor();
#if defined(_WIN32)
        write_through_protection(accessor, address, code, protection::read | protection::write | protection::execute);
        const auto process_id = target.id();
        const HANDLE handle = process_id.has_value() ? OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, FALSE, *process_id) : GetCurrentProcess();
        if (handle != nullptr) {
            FlushInstructionCache(handle, reinterpret_cast<LPCVOID>(address), code.size());
            if (process_id.has_value()) CloseHandle(handle);
        }
#elif defined(__APPLE__)
        const auto process_id = target.id();
    #if defined(__aarch64__)
        if (accessor.is_local()) {
            arm64::patch_code(address, code);
            return;
        }
    #endif
        // Pausing this process would also stop the code that lets it go on.
        if (accessor.is_local() || !process_id.has_value()) {
            write_through_protection(accessor, address, code, protection::read | protection::write);
            sys_icache_invalidate(reinterpret_cast<void*>(address), code.size());
            return;
        }
        const paused_task task(*process_id);
        write_through_protection(accessor, address, code, protection::read | protection::write);
        vm_machine_attribute_val_t cache_operation = MATTR_VAL_CACHE_FLUSH;
        mach_vm_machine_attribute(task.port(), address, code.size(), MATTR_CACHE, &cache_operation);
#else
        const auto process_id = target.id();
        if (!process_id.has_value()) {
    #if defined(__aarch64__)
            arm64::patch_code(address, code);
            return;
    #endif
            write_through_protection(accessor, address, code, protection::read | protection::write | protection::execute);
            auto* const start = reinterpret_cast<char*>(address);
            __builtin___clear_cache(start, start + code.size());
            return;
        }
        // The kernel lets this file write through a page's protection and keeps the caches right.
        const int memory = ::open(("/proc/" + std::to_string(*process_id) + "/mem").c_str(), O_RDWR | O_CLOEXEC);
        if (memory < 0) fail("Could not open the process to change its code.");
        const ssize_t written = ::pwrite(memory, code.data(), code.size(), static_cast<off_t>(address));
        ::close(memory);
        if (written != static_cast<ssize_t>(code.size())) fail("Could not write to the code at that address.");
#endif
    }
}
