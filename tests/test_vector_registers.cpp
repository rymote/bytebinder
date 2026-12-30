#include <catch2/catch_test_macros.hpp>
#include "bytebinder.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <new>
#include <optional>
#include <thread>

#if defined(_WIN32)
#include <windows.h>

TEST_CASE("debugger reads and writes vector registers", "[debugger][vector]") {
    std::atomic<bool> is_running{false};
    std::atomic<bool> keep_running{true};
    std::thread worker([&] {
        is_running = true;
        while (keep_running) {}
    });
    while (!is_running) std::this_thread::yield();
    const uint64_t thread_id = GetThreadId(static_cast<HANDLE>(worker.native_handle()));

    bb::debugger session(static_cast<uint32_t>(GetCurrentProcessId()));
    CHECK(session.suspend_thread(thread_id));
    const auto original = session.read_vector_registers(thread_id);
    auto changed = original.value_or(bb::vector_registers());
    changed.values[0] = {0x4004000000000000, 7};
    changed.values[15] = {0x3FF8000000000000, 9};
    const bool was_written = original.has_value() && session.write_vector_registers(thread_id, changed);
    const auto read_again = session.read_vector_registers(thread_id);
    const bool was_restored = original.has_value() && session.write_vector_registers(thread_id, *original);
    CHECK(session.resume_thread(thread_id));
    keep_running = false;
    worker.join();

    REQUIRE(original.has_value());
    CHECK(was_written);
    REQUIRE(read_again.has_value());
    CHECK(read_again->values == changed.values);
    CHECK(was_restored);
}

#elif defined(__x86_64__) || defined(__aarch64__)
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
    struct vector_exchange {
        uint64_t loaded[2] = {0x3FF8000000000000, 0x1122334455667788};
        uint64_t found[2] = {};
        volatile uint32_t is_loaded = 0;
        volatile uint32_t keep_running = 1;
        volatile uint32_t is_finished = 0;
        volatile uint64_t thread_id = 0;
    };

    // Keeps the values in vector register 9 until it is told to stop, then stores what it holds.
    void hold_vector(vector_exchange& exchange) {
    #if defined(__aarch64__)
        uint32_t scratch = 1;
        asm volatile(
            "ldr q9, [%[loaded]]\n"
            "str %w[scratch], [%[is_loaded]]\n"
            "1: ldr %w[scratch], [%[keep_running]]\n"
            "cbnz %w[scratch], 1b\n"
            "str q9, [%[found]]\n"
            : [scratch] "+&r"(scratch)
            : [loaded] "r"(exchange.loaded), [found] "r"(exchange.found), [is_loaded] "r"(&exchange.is_loaded), [keep_running] "r"(&exchange.keep_running)
            : "v9", "memory");
    #else
        asm volatile(
            "movups (%[loaded]), %%xmm9\n"
            "movl $1, (%[is_loaded])\n"
            "1: pause\n"
            "cmpl $0, (%[keep_running])\n"
            "jne 1b\n"
            "movups %%xmm9, (%[found])\n"
            :
            : [loaded] "r"(exchange.loaded), [found] "r"(exchange.found), [is_loaded] "r"(&exchange.is_loaded), [keep_running] "r"(&exchange.keep_running)
            : "xmm9", "cc", "memory");
    #endif
        exchange.is_finished = 1;
    }

    bool becomes_set(const volatile uint32_t& flag) {
        for (int attempt = 0; attempt < 3000 && flag == 0; ++attempt) usleep(1000);
        return flag != 0;
    }

    void exchange_vector(bb::debugger& session, vector_exchange& exchange) {
        const bool is_loaded = becomes_set(exchange.is_loaded);
        const uint64_t thread_id = exchange.thread_id;
        const bool was_suspended = session.suspend_thread(thread_id);
        const auto registers = session.read_vector_registers(thread_id);
        auto changed = registers.value_or(bb::vector_registers());
        changed.values[9] = {0x4004000000000000, 0x99AABBCCDDEEFF00};
        const bool was_written = registers.has_value() && session.write_vector_registers(thread_id, changed);
        const auto read_again = session.read_vector_registers(thread_id);
        const bool was_resumed = session.resume_thread(thread_id);
        exchange.keep_running = 0;
        const bool is_finished = becomes_set(exchange.is_finished);

        CHECK(is_loaded);
        CHECK(was_suspended);
        CHECK(was_resumed);
        CHECK(is_finished);
        REQUIRE(registers.has_value());
        CHECK(registers->values[9] == bb::vector_registers::value{exchange.loaded[0], exchange.loaded[1]});
        CHECK(was_written);
        REQUIRE(read_again.has_value());
        CHECK(read_again->values == changed.values);
        CHECK(exchange.found[0] == changed.values[9][0]);
        CHECK(exchange.found[1] == changed.values[9][1]);
    }
}

#if defined(__APPLE__)
TEST_CASE("debugger reads and writes vector registers", "[debugger][vector]") {
    vector_exchange exchange;
    std::thread worker([&exchange] {
    #if defined(__aarch64__)
        uint64_t identifier = 0;
        pthread_threadid_np(nullptr, &identifier);
        exchange.thread_id = identifier;
    #else
        exchange.thread_id = pthread_mach_thread_np(pthread_self());
    #endif
        hold_vector(exchange);
    });
    bb::debugger session(static_cast<uint32_t>(getpid()));
    // A failed REQUIRE must not leave the thread running.
    struct joined_thread {
        std::thread& thread;
        ~joined_thread() { thread.join(); }
    } const joined{worker};
    exchange_vector(session, exchange);
}
#elif defined(__linux__)
TEST_CASE("debugger reads and writes vector registers", "[debugger][vector][fork]") {
    void* const memory = mmap(nullptr, sizeof(vector_exchange), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    REQUIRE(memory != MAP_FAILED);
    auto& exchange = *new (memory) vector_exchange();
    struct forked_child {
        pid_t process_id;
        ~forked_child() {
            kill(process_id, SIGKILL);
            waitpid(process_id, nullptr, 0);
        }
    } const child{fork()};
    if (child.process_id == 0) {
        hold_vector(exchange);
        for (;;) pause();
    }
    exchange.thread_id = static_cast<uint64_t>(child.process_id);
    bb::debugger session(static_cast<uint32_t>(child.process_id));
    exchange_vector(session, exchange);
}
#endif
#endif
