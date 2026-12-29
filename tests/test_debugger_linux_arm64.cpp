#if defined(__linux__) && defined(__aarch64__)

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include "bytebinder.h"

#include <cstdint>
#include <functional>
#include <optional>

#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
    struct shared_numbers {
        volatile uint64_t written;
        volatile uint32_t small_numbers[2];
        volatile uint64_t read_only;
        volatile uint64_t rounds;
    };

    shared_numbers& numbers() {
        static auto* const memory = static_cast<shared_numbers*>(
            mmap(nullptr, sizeof(shared_numbers), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
        return *memory;
    }

    __attribute__((noinline)) uint64_t watched_function(uint64_t number) {
        asm volatile("" : "+r"(number));
        return number + 1;
    }

    // Read at run time, so the compiler cannot call a copy of the function that it made for one argument.
    uint64_t (*volatile call_watched_function)(uint64_t) = watched_function;

    // A child that changes the numbers over and over, and the debugger that is attached to it.
    class debugged_child {
    public:
        debugged_child() : process_id(start()), session(static_cast<uint32_t>(process_id)) {
            REQUIRE(session.attach());
            current.kind = bb::debug_event_kind::breakpoint_hit;
            current.thread_id = thread_id();
        }

        ~debugged_child() {
            kill(process_id, SIGKILL);
            waitpid(process_id, nullptr, 0);
        }

        uint64_t thread_id() const { return static_cast<uint64_t>(process_id); }

        std::optional<bb::debug_event> next_event() {
            if (!session.continue_event(current, true)) return std::nullopt;
            const auto event = session.wait_for_event(3000);
            if (event.has_value()) current = *event;
            return event;
        }

        const pid_t process_id;
        bb::debugger session;

    private:
        static pid_t start() {
            numbers() = {};
            const pid_t child = fork();
            if (child != 0) return child;
            for (;;) {
                numbers().written = numbers().written + 1;
                numbers().small_numbers[1] = numbers().small_numbers[1] + 1;
                (void)numbers().read_only;
                numbers().rounds = numbers().rounds + call_watched_function(0);
                usleep(1000);
            }
        }

        bb::debug_event current;
    };

    uintptr_t address_of(const volatile void* memory) { return reinterpret_cast<uintptr_t>(memory); }
}

TEST_CASE("arm64 watchpoints report every write once it is done", "[debugger][watchpoint][arm64][linux]") {
    debugged_child child;
    const int slot = GENERATE(0, 3);
    REQUIRE(child.session.set_watchpoint(child.thread_id(), slot, {address_of(&numbers().written), 8, bb::watchpoint_condition::write}));

    std::optional<uint64_t> previous;
    for (int hit = 0; hit < 5; ++hit) {
        const auto event = child.next_event();
        REQUIRE(event.has_value());
        REQUIRE(event->kind == bb::debug_event_kind::watchpoint_hit);
        CHECK(event->watchpoint_slot == slot);
        if (previous.has_value()) CHECK(numbers().written == *previous + 1);
        previous = numbers().written;
    }
}

TEST_CASE("arm64 watchpoints tell their slots apart", "[debugger][watchpoint][arm64][linux]") {
    debugged_child child;
    REQUIRE(child.session.set_watchpoint(child.thread_id(), 0, {address_of(&numbers().small_numbers[0]), 4, bb::watchpoint_condition::write}));
    REQUIRE(child.session.set_watchpoint(child.thread_id(), 1, {address_of(&numbers().small_numbers[1]), 4, bb::watchpoint_condition::write}));
    REQUIRE(child.session.set_watchpoint(child.thread_id(), 2, {address_of(&numbers().read_only), 8, bb::watchpoint_condition::read_write}));
    REQUIRE(child.session.set_watchpoint(child.thread_id(), 3, {address_of(reinterpret_cast<void*>(&watched_function)), 1, bb::watchpoint_condition::execute}));

    CHECK_FALSE(child.session.set_watchpoint(child.thread_id(), 4, {address_of(&numbers().written), 8, bb::watchpoint_condition::write}));
    CHECK_FALSE(child.session.set_watchpoint(child.thread_id(), 0, {address_of(&numbers().written) + 1, 8, bb::watchpoint_condition::write}));

    auto event = child.next_event();
    for (int hit = 0; hit < 9; ++hit) {
        REQUIRE(event.has_value());
        REQUIRE(event->kind == bb::debug_event_kind::watchpoint_hit);
        const int slot = event->watchpoint_slot;
        CHECK(slot != 0);
        if (slot == 3) CHECK(event->registers.instruction_pointer == address_of(reinterpret_cast<void*>(&watched_function)));
        event = child.next_event();
        REQUIRE(event.has_value());
        CHECK(event->watchpoint_slot == slot % 3 + 1);
    }
}

TEST_CASE("arm64 registers can be changed and the child runs on after detach", "[debugger][arm64][linux]") {
    debugged_child child;
    const auto function = address_of(reinterpret_cast<void*>(&watched_function));
    REQUIRE(child.session.set_watchpoint(child.thread_id(), 0, {function, 1, bb::watchpoint_condition::execute}));
    const auto event = child.next_event();
    REQUIRE(event.has_value());
    REQUIRE(event->kind == bb::debug_event_kind::watchpoint_hit);

    auto registers = event->registers;
    registers.general_registers[0] = 1'000'000;
    REQUIRE(child.session.write_registers(child.thread_id(), registers));
    const auto written = child.session.read_registers(child.thread_id());
    REQUIRE(written.has_value());
    CHECK(written->general_registers == registers.general_registers);
    CHECK(written->instruction_pointer == registers.instruction_pointer);

    // The watchpoint is still armed. Left behind, it would end the child.
    REQUIRE(child.session.detach());
    usleep(50'000);
    CHECK(numbers().rounds > 1'000'010);
    CHECK(waitpid(child.process_id, nullptr, WNOHANG) == 0);
}

#endif
