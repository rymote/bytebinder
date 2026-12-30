#if defined(__APPLE__) && defined(__aarch64__)

#include <catch2/catch_test_macros.hpp>
#include "bytebinder.h"
#include "test_support.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <functional>
#include <optional>
#include <thread>
#include <vector>

#include <mach/mach.h>
#include <pthread.h>

// Another process can only be debugged by root, or when this test program is signed
// with com.apple.security.cs.debugger and com.apple.security.get-task-allow. The tests
// that need it are skipped otherwise.
namespace {
    constexpr size_t instruction_bytes = 4;
    const std::vector<uint8_t> breakpoint_code = {0x00, 0x00, 0x20, 0xD4};

    volatile uint64_t watched_value = 0;

    __attribute__((noinline)) void advance_watched_value() {
        watched_value = watched_value + 1;
    }

    uint32_t start_counting_child(useconds_t pause) {
        const pid_t child = fork();
        if (child == 0) {
            // A crash of the child would otherwise be reported as one of the tests.
            signal(SIGSEGV, SIG_DFL);
            for (;;) {
                advance_watched_value();
                usleep(pause);
            }
        }
        return static_cast<uint32_t>(child);
    }

    // The child is a copy of this process, so the same addresses are valid in both.
    struct counting_child {
        explicit counting_child(useconds_t pause = 1000) : process_id(start_counting_child(pause)) {}

        const uint32_t process_id;

        ~counting_child() {
            kill(static_cast<pid_t>(process_id), SIGKILL);
            waitpid(static_cast<pid_t>(process_id), nullptr, 0);
        }

        [[nodiscard]] bool is_accessible() const {
            mach_port_t task = MACH_PORT_NULL;
            if (task_for_pid(mach_task_self(), static_cast<int>(process_id), &task) != KERN_SUCCESS) return false;
            mach_port_deallocate(mach_task_self(), task);
            return true;
        }

        [[nodiscard]] bool is_being_stepped() const {
            mach_port_t task = MACH_PORT_NULL;
            if (task_for_pid(mach_task_self(), static_cast<int>(process_id), &task) != KERN_SUCCESS) return false;
            thread_act_array_t threads = nullptr;
            mach_msg_type_number_t thread_count = 0;
            arm_debug_state64_t state{};
            if (task_threads(task, &threads, &thread_count) == KERN_SUCCESS) {
                mach_msg_type_number_t state_count = ARM_DEBUG_STATE64_COUNT;
                thread_get_state(threads[0], ARM_DEBUG_STATE64, reinterpret_cast<thread_state_t>(&state), &state_count);
                mach_port_deallocate(mach_task_self(), threads[0]);
                vm_deallocate(mach_task_self(), reinterpret_cast<vm_address_t>(threads), thread_count * sizeof(thread_act_t));
            }
            mach_port_deallocate(mach_task_self(), task);
            return (state.__mdscr_el1 & 1) != 0;
        }

        [[nodiscard]] uint64_t count() const {
            return bb::process::attach(process_id).at(reinterpret_cast<uintptr_t>(&watched_value)).read<uint64_t>();
        }

        [[nodiscard]] bool keeps_counting() const {
            const uint64_t earlier = count();
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            return count() > earlier;
        }
    };

    std::optional<bb::debug_event> wait_for_kind(bb::debugger& session, bb::debug_event_kind kind) {
        for (int attempt = 0; attempt < 50; ++attempt) {
            const auto event = session.wait_for_event(1000);
            if (!event.has_value() || event->kind == kind) return event;
            session.continue_event(*event, true);
        }
        return std::nullopt;
    }

    bool is_inside_advance_watched_value(uint64_t address) {
        const auto start = reinterpret_cast<uint64_t>(&advance_watched_value);
        return address >= start && address < start + 16 * instruction_bytes;
    }

    bb::watchpoint watch(bb::watchpoint_condition condition) {
        return {reinterpret_cast<uintptr_t>(&watched_value), sizeof(watched_value), condition};
    }
}

#define REQUIRE_CHILD_ACCESS(child) \
    if (!(child).is_accessible()) SKIP("this test program may not debug other processes")

TEST_CASE("arm64 debugger controls a thread of its own process", "[debugger][arm64]") {
    std::atomic<uint64_t> counter{0};
    std::atomic<uint64_t> worker_id{0};
    std::atomic<bool> keep_running{true};
    std::thread worker([&] {
        uint64_t identifier = 0;
        pthread_threadid_np(nullptr, &identifier);
        worker_id = identifier;
        while (keep_running) counter.fetch_add(1);
    });
    while (counter == 0) std::this_thread::yield();

    bb::debugger session(static_cast<uint32_t>(getpid()));
    bool is_listed = false;
    for (const auto& thread : session.threads()) is_listed = is_listed || thread.thread_id == worker_id;
    CHECK(is_listed);

    CHECK(session.suspend_thread(worker_id));
    const uint64_t stopped_at = counter;
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    const uint64_t still_at = counter;
    const auto registers = session.read_registers(worker_id);
    const bool was_written = registers.has_value() && session.write_registers(worker_id, *registers);
    const auto read_again = session.read_registers(worker_id);
    CHECK(session.resume_thread(worker_id));
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    CHECK(counter > stopped_at);
    keep_running = false;
    worker.join();

    CHECK(still_at == stopped_at);
    REQUIRE(registers.has_value());
    CHECK(was_written);
    CHECK(registers->instruction_pointer != 0);
    CHECK(registers->stack_pointer != 0);
    CHECK(registers->general_registers[29] == registers->frame_pointer);
    REQUIRE(read_again.has_value());
    CHECK(read_again->instruction_pointer == registers->instruction_pointer);
    CHECK(read_again->general_registers == registers->general_registers);
}

TEST_CASE("arm64 debugger refuses malformed watchpoints", "[debugger][arm64][watchpoint]") {
    std::atomic<bool> keep_running{true};
    std::atomic<uint64_t> worker_id{0};
    std::thread worker([&] {
        uint64_t identifier = 0;
        pthread_threadid_np(nullptr, &identifier);
        worker_id = identifier;
        while (keep_running) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    });
    while (worker_id == 0) std::this_thread::yield();

    bb::debugger session(static_cast<uint32_t>(getpid()));
    const auto address = reinterpret_cast<uintptr_t>(&watched_value);
    CHECK_FALSE(session.set_watchpoint(worker_id, 4, watch(bb::watchpoint_condition::write)));
    CHECK_FALSE(session.set_watchpoint(worker_id, 0, {address, 3, bb::watchpoint_condition::write}));
    CHECK_FALSE(session.set_watchpoint(worker_id, 0, {address + 1, 4, bb::watchpoint_condition::write}));
    CHECK_FALSE(session.set_watchpoint(worker_id, 0, {address + 2, 1, bb::watchpoint_condition::execute}));
    CHECK_FALSE(session.set_watchpoint(0, 0, watch(bb::watchpoint_condition::write)));
    keep_running = false;
    worker.join();
}

TEST_CASE("arm64 debugger reports what writes an address", "[debugger][arm64][watchpoint][eventloop]") {
    const counting_child child;
    REQUIRE_CHILD_ACCESS(child);
    bb::debugger session(child.process_id);
    REQUIRE(session.attach());
    CHECK_FALSE(session.attach());
    for (const auto& thread : session.threads()) {
        REQUIRE(session.set_watchpoint(thread.thread_id, 2, watch(bb::watchpoint_condition::write)));
    }

    uint64_t previous_value = 0;
    for (int hit = 0; hit < 3; ++hit) {
        const auto event = wait_for_kind(session, bb::debug_event_kind::watchpoint_hit);
        REQUIRE(event.has_value());
        CHECK(event->watchpoint_slot == 2);
        CHECK(is_inside_advance_watched_value(event->registers.instruction_pointer));
        const uint64_t value = child.count();
        CHECK((hit == 0 || value == previous_value + 1));
        previous_value = value;
        REQUIRE(session.continue_event(*event, true));
    }

    for (const auto& thread : session.threads()) CHECK(session.clear_watchpoint(thread.thread_id, 2));
    CHECK(session.detach());
    CHECK(child.keeps_counting());
}

TEST_CASE("arm64 debugger still reports hits after many quick clears", "[debugger][arm64][watchpoint][eventloop]") {
    const counting_child child(1000);
    REQUIRE_CHILD_ACCESS(child);
    bb::debugger session(child.process_id);
    REQUIRE(session.attach());
    const auto threads = session.threads();
    REQUIRE(threads.size() == 1);
    const uint64_t thread_id = threads.front().thread_id;

    // An access can trap a second time when its thread just woke up. The watchpoint is
    // cleared right after the first trap, and the second one is left to arrive after that.
    bool was_armed_and_cleared = true;
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (std::chrono::steady_clock::now() < end) {
        was_armed_and_cleared &= session.set_watchpoint(thread_id, 0, watch(bb::watchpoint_condition::read_write));
        for (int waits = 0; waits < 1000 && !child.is_being_stepped(); ++waits) {
            if (const auto event = session.wait_for_event(0)) session.continue_event(*event, true);
        }
        was_armed_and_cleared &= session.clear_watchpoint(thread_id, 0);
        if (const auto event = session.wait_for_event(1)) session.continue_event(*event, true);
    }
    CHECK(was_armed_and_cleared);

    REQUIRE(session.set_watchpoint(thread_id, 0, watch(bb::watchpoint_condition::write)));
    CHECK(wait_for_kind(session, bb::debug_event_kind::watchpoint_hit).has_value());
    CHECK(session.detach());
    CHECK(child.keeps_counting());
}

TEST_CASE("arm64 debugger traps an instruction before it runs", "[debugger][arm64][watchpoint][eventloop]") {
    const counting_child child;
    REQUIRE_CHILD_ACCESS(child);
    const auto function = reinterpret_cast<uintptr_t>(&advance_watched_value);
    bb::debugger session(child.process_id);
    REQUIRE(session.attach());
    for (const auto& thread : session.threads()) {
        REQUIRE(session.set_watchpoint(thread.thread_id, 0, {function, 1, bb::watchpoint_condition::execute}));
    }

    uint64_t previous_value = 0;
    for (int hit = 0; hit < 3; ++hit) {
        const auto event = wait_for_kind(session, bb::debug_event_kind::watchpoint_hit);
        REQUIRE(event.has_value());
        CHECK(event->watchpoint_slot == 0);
        CHECK(event->registers.instruction_pointer == function);
        const uint64_t value = child.count();
        CHECK((hit == 0 || value == previous_value + 1));
        previous_value = value;
        REQUIRE(session.continue_event(*event, true));
    }
    CHECK(session.detach());
    CHECK(child.keeps_counting());
}

TEST_CASE("arm64 debugger steps over a software breakpoint", "[debugger][arm64][eventloop]") {
    const counting_child child;
    REQUIRE_CHILD_ACCESS(child);
    const auto function = reinterpret_cast<uintptr_t>(&advance_watched_value);
    const auto target = bb::process::attach(child.process_id);
    const std::vector<uint8_t> original = target.at(function).read_bytes(instruction_bytes);
    bb::debugger session(child.process_id);
    REQUIRE(session.attach());
    bb::write_code(target, function, breakpoint_code);

    for (int hit = 0; hit < 3; ++hit) {
        const auto event = wait_for_kind(session, bb::debug_event_kind::breakpoint_hit);
        REQUIRE(event.has_value());
        CHECK(event->exception_address == function);

        bb::write_code(target, function, original);
        REQUIRE(session.step_thread(event->thread_id));
        REQUIRE(session.continue_at_breakpoint(*event));
        const auto stepped = wait_for_kind(session, bb::debug_event_kind::single_step);
        REQUIRE(stepped.has_value());
        CHECK(stepped->thread_id == event->thread_id);
        CHECK(stepped->registers.instruction_pointer == function + instruction_bytes);
        bb::write_code(target, function, breakpoint_code);
        REQUIRE(session.continue_event(*stepped, true));
    }

    bb::write_code(target, function, original);
    CHECK(session.detach());
    CHECK(child.keeps_counting());
}

TEST_CASE("arm64 debugger steps a suspended thread", "[debugger][arm64][eventloop]") {
    const counting_child child;
    REQUIRE_CHILD_ACCESS(child);
    const auto function = reinterpret_cast<uintptr_t>(&advance_watched_value);
    const auto target = bb::process::attach(child.process_id);
    bb::debugger session(child.process_id);
    REQUIRE(session.attach());
    const auto suspended = session.suspend_threads_except({});
    REQUIRE(suspended.size() == 1);
    const uint64_t thread_id = *suspended.begin();

    const auto before = session.read_registers(thread_id);
    REQUIRE(before.has_value());
    auto registers = *before;
    registers.instruction_pointer = function;
    REQUIRE(session.write_registers(thread_id, registers));
    REQUIRE(session.step_suspended_thread(thread_id));
    session.resume_threads(suspended);
    const auto stepped = wait_for_kind(session, bb::debug_event_kind::single_step);
    REQUIRE(stepped.has_value());
    CHECK(stepped->registers.instruction_pointer == function + instruction_bytes);

    // Puts the thread back where it was, so the child goes on as if nothing happened.
    REQUIRE(session.write_registers(thread_id, *before));
    REQUIRE(session.continue_event(*stepped, true));
    CHECK(session.detach());
    CHECK(child.keeps_counting());
}

TEST_CASE("arm64 debugger reports a crash that can be repaired or passed on", "[debugger][arm64][eventloop]") {
    const counting_child child;
    REQUIRE_CHILD_ACCESS(child);
    const auto function = reinterpret_cast<uintptr_t>(&advance_watched_value);
    const auto target = bb::process::attach(child.process_id);
    const std::vector<uint8_t> original = target.at(function).read_bytes(2 * instruction_bytes);
    // mov x9, #0x40 and ldr x9, [x9]
    const std::vector<uint8_t> crashing_code = {0x09, 0x08, 0x80, 0xD2, 0x29, 0x01, 0x40, 0xF9};
    bb::debugger session(child.process_id);
    REQUIRE(session.attach());
    bb::write_code(target, function, crashing_code);

    const auto crash = wait_for_kind(session, bb::debug_event_kind::exception);
    REQUIRE(crash.has_value());
    CHECK(crash->exception_address == function + instruction_bytes);
    CHECK(crash->accessed_address == 0x40);
    CHECK(crash->native_exception_code == EXC_BAD_ACCESS);

    bb::write_code(target, function, original);
    auto registers = crash->registers;
    registers.instruction_pointer = function;
    REQUIRE(session.write_registers(crash->thread_id, registers));
    REQUIRE(session.continue_event(*crash, true));
    CHECK(child.keeps_counting());

    bb::write_code(target, function, crashing_code);
    const auto last_crash = wait_for_kind(session, bb::debug_event_kind::exception);
    REQUIRE(last_crash.has_value());
    REQUIRE(session.continue_event(*last_crash, false));
    CHECK(wait_for_kind(session, bb::debug_event_kind::process_exited).has_value());
}

TEST_CASE("arm64 debugger notices the target's exit", "[debugger][arm64][eventloop]") {
    const counting_child child;
    REQUIRE_CHILD_ACCESS(child);
    bb::debugger session(child.process_id);
    REQUIRE(session.attach());
    REQUIRE(wait_for_kind(session, bb::debug_event_kind::process_created).has_value());
    kill(static_cast<pid_t>(child.process_id), SIGKILL);

    // Without a timeout the wait has to end by itself once the target is gone.
    std::optional<bb::debug_event> event;
    do {
        event = session.wait_for_event(-1);
    } while (event.has_value() && event->kind != bb::debug_event_kind::process_exited);
    CHECK(event.has_value());
    CHECK_FALSE(session.wait_for_event(-1).has_value());
    CHECK(session.detach());
}

#endif
