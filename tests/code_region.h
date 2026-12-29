#pragma once

#if defined(__aarch64__) && !defined(_WIN32)

#include "bb_code_writer.h"
#include "bb_process.h"

#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

#include <sys/mman.h>
#include <unistd.h>

// Two pages of executable memory. An isolated region has no free memory around it that a
// single branch could reach.
class code_region {
public:
    explicit code_region(bool is_isolated) : size(is_isolated ? isolation_size : code_size()) {
        reservation = mmap(nullptr, size, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (reservation == MAP_FAILED) throw std::runtime_error("No memory for the test code.");
        start = reinterpret_cast<uintptr_t>(reservation) + (is_isolated ? isolation_size / 2 : 0);
        if (mprotect(reinterpret_cast<void*>(start), code_size(), PROT_READ | PROT_EXEC) != 0) {
            throw std::runtime_error("No executable memory for the test code.");
        }
    }

    ~code_region() { munmap(reservation, size); }
    code_region(const code_region&) = delete;
    code_region& operator=(const code_region&) = delete;

    [[nodiscard]] uintptr_t address() const { return start; }

    void place(uintptr_t address, std::span<const uint32_t> instructions) const {
        bytebinder::write_code(bytebinder::process::current(), address,
                               {reinterpret_cast<const uint8_t*>(instructions.data()), instructions.size_bytes()});
    }

private:
    static constexpr size_t isolation_size = size_t{600} * 1024 * 1024;
    static size_t code_size() { return static_cast<size_t>(getpagesize()) * 2; }

    void* reservation = nullptr;
    size_t size = 0;
    uintptr_t start = 0;
};

#endif
