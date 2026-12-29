/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#if defined(__linux__) && defined(__aarch64__)

#include "bb_code_patcher.h"
#include "bb_arm64_encoding.h"
#include "bb_local_accessor.h"
#include "bb_memory_operation_exception.h"
#include "bb_paused_threads.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>

#include <sys/mman.h>
#include <unistd.h>

namespace bytebinder::arm64 {
    namespace {
        constexpr auto time_to_find_code_unused = std::chrono::seconds(2);

        std::mutex patch_mutex;

        [[noreturn]] void fail(const std::string& reason) {
            throw memory_operation_exception(reason, memory_error_code::WRITE_FAILED);
        }

        uintptr_t page_start(uintptr_t address) {
            return address & ~(static_cast<uintptr_t>(getpagesize()) - 1);
        }

        // Unlike local_accessor::read_protection, this tells free memory from memory that allows everything.
        int find_protection(uintptr_t address) {
            const std::unique_ptr<FILE, int (*)(FILE*)> mappings(std::fopen("/proc/self/maps", "re"), &std::fclose);
            if (mappings == nullptr) fail("Could not read /proc/self/maps.");

            std::array<char, 512> line{};
            bool is_line_start = true;
            while (std::fgets(line.data(), line.size(), mappings.get()) != nullptr) {
                const bool has_range = is_line_start;
                is_line_start = std::strchr(line.data(), '\n') != nullptr;
                if (!has_range) continue;

                char* position = nullptr;
                const uintptr_t begin = std::strtoul(line.data(), &position, 16);
                const uintptr_t end = std::strtoul(position + 1, &position, 16);
                if (address < begin) break;
                if (address >= end) continue;
                return (position[1] == 'r' ? protection::read : 0) | (position[2] == 'w' ? protection::write : 0)
                    | (position[3] == 'x' ? protection::execute : 0);
            }
            return protection::none;
        }

        // Another thread sees each instruction either before or after the change.
        void copy_instructions(uintptr_t address, std::span<const uint8_t> code) noexcept {
            const uint8_t* source = code.data();
            const uintptr_t end = address + code.size();
            while (address < end) {
                uint32_t instruction = 0;
                if (address % instruction_size == 0 && end - address >= instruction_size) {
                    std::memcpy(&instruction, source, instruction_size);
                    __atomic_store_n(reinterpret_cast<uint32_t*>(address), instruction, __ATOMIC_RELEASE);
                    address += instruction_size;
                    source += instruction_size;
                } else {
                    __atomic_store_n(reinterpret_cast<uint8_t*>(address), *source, __ATOMIC_RELEASE);
                    ++address;
                    ++source;
                }
            }
        }

        // Runs while other threads are paused: it must not allocate, lock or throw.
        // Returns an errno value, or 0.
        int replace_code(uintptr_t address, std::span<const uint8_t> code, bool is_writable) noexcept {
            void* const start = reinterpret_cast<void*>(page_start(address));
            const size_t size = page_start(address + code.size() - 1) + static_cast<uintptr_t>(getpagesize()) - page_start(address);
            // This also takes the page out of branch target identification, on purpose: the patch may
            // replace the landing pad that an indirect call to a function needs otherwise.
            if (!is_writable && mprotect(start, size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return errno;
            copy_instructions(address, code);
            const int result = !is_writable && mprotect(start, size, PROT_READ | PROT_EXEC) != 0 ? errno : 0;
            __builtin___clear_cache(reinterpret_cast<char*>(address), reinterpret_cast<char*>(address + code.size()));
            return result;
        }

        void check(int error) {
            if (error == 0) return;
            fail("Linux did not allow to change the code at that address (" + std::string(std::strerror(error))
                 + "). SELinux and systemd's MemoryDenyWriteExecute can forbid it.");
        }
    }

    std::optional<std::string> code_patching_obstacle() {
        return std::nullopt;
    }

    bool is_executable(uintptr_t address) {
        return (find_protection(address) & protection::execute) != 0;
    }

    void allow_jumps_into_code(uintptr_t address) {
        // Pages that were patched before are regions of their own, so this takes all code that is in one piece.
        uintptr_t begin = 0;
        uintptr_t end = 0;
        for (const auto& region : local_accessor::instance().regions()) {
            if (region.protection != (protection::read | protection::execute)) continue;
            if (region.base != end) {
                if (address < end) break;
                begin = region.base;
            }
            end = region.base + region.size;
        }
        if (address < begin || address >= end) return;
        if (mprotect(reinterpret_cast<void*>(begin), end - begin, PROT_READ | PROT_EXEC) != 0) check(errno);
    }

    void patch_code(uintptr_t address, std::span<const uint8_t> code) {
        while (!code.empty()) {
            const uintptr_t page_end = page_start(address) + static_cast<uintptr_t>(getpagesize());
            const auto in_page = code.first(std::min<size_t>(code.size(), page_end - address));
            const int page_protection = find_protection(address);
            if (page_protection == protection::none) fail("There is no memory to write to at that address.");
            if ((page_protection & protection::execute) == 0) {
                if (local_accessor::instance().write(address, in_page.data(), in_page.size()) != in_page.size()) {
                    fail("Could not write to that address.");
                }
            } else {
                const std::lock_guard<std::mutex> guard(patch_mutex);
                check(replace_code(address, in_page, (page_protection & protection::write) != 0));
            }
            address += in_page.size();
            code = code.subspan(in_page.size());
        }
    }

    void patch_code_with_threads_paused(uintptr_t address, std::span<const uint8_t> code) {
        const std::lock_guard<std::mutex> guard(patch_mutex);
        const bool is_writable = (find_protection(address) & protection::write) != 0;
        const auto deadline = std::chrono::steady_clock::now() + time_to_find_code_unused;
        bool was_complete = false;
        do {
            paused_threads threads;
            was_complete = threads.is_complete();
            const bool is_unused = was_complete && !threads.is_any_inside(address, address + code.size());
            const int error = is_unused ? replace_code(address, code, is_writable) : 0;
            threads.resume();
            if (is_unused) {
                check(error);
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        } while (std::chrono::steady_clock::now() < deadline);
        fail(was_complete ? "Another thread stays in the code that has to be replaced."
                          : "Another thread could not be paused. It may be blocking all signals.");
    }
}

#endif
