#if defined(__aarch64__) && !defined(_WIN32)

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include "bytebinder.h"
#include "code_region.h"
#include "moved_instruction_case.h"

#include <array>
#include <atomic>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include <pthread.h>
#include <unistd.h>

namespace {
    using test_function = uint64_t (*)(uint64_t, uint64_t);

    constexpr uint64_t detour_mark = 1'000'000'000;
    constexpr uint32_t add_one = 0x91000400;                // add x0, x0, #1
    constexpr uint32_t save_return_address = 0xAA1E03EF;    // mov x15, x30
    constexpr uint32_t return_to_saved_address = 0xD65F01E0; // ret x15
    constexpr uint32_t plain_return = 0xD65F03C0;
    constexpr uintptr_t helper_offset = 0x400;
    constexpr uintptr_t data_offset = 0x500;
    constexpr size_t hook_moves_at_most = 4;

    test_function original_function = nullptr;
    test_function second_original_function = nullptr;

    uint64_t marking_detour(uint64_t first, uint64_t second) {
        return original_function(first, second) + detour_mark;
    }

    uint64_t second_marking_detour(uint64_t first, uint64_t second) {
        return second_original_function(first, second) + 2 * detour_mark;
    }

    std::vector<uint64_t> results_of(uintptr_t address) {
        std::vector<uint64_t> results;
        for (const uint64_t first : {uint64_t{0}, uint64_t{1}, uint64_t{2}, uint64_t{7}, uint64_t{0x100}, ~uint64_t{0}}) {
            for (const uint64_t second : {uint64_t{0}, uint64_t{1}, uint64_t{1} << 40}) {
                results.push_back(reinterpret_cast<test_function>(address)(first, second));
            }
        }
        return results;
    }

    std::vector<uint64_t> marked(std::vector<uint64_t> results, uint64_t mark = detour_mark) {
        for (uint64_t& result : results) result += mark;
        return results;
    }

    std::vector<uint32_t> code_at(uintptr_t address, size_t count) {
        std::vector<uint32_t> code(count);
        std::memcpy(code.data(), reinterpret_cast<const void*>(address), count * sizeof(uint32_t));
        return code;
    }

    uint32_t branch_offset(int64_t distance, uint32_t start, uint32_t width) {
        return (static_cast<uint32_t>(distance / 4) & ((1u << width) - 1)) << start;
    }

    uint32_t address_offset(int64_t offset) {
        return (static_cast<uint32_t>(offset) & 3) << 29 | (static_cast<uint32_t>(offset >> 2) & 0x7FFFF) << 5;
    }

    const std::vector<moved_instruction_case> moved_cases = {
        {"adr", [](uintptr_t from, uintptr_t region) -> std::vector<uint32_t> {
            return {0x10000009 | address_offset(static_cast<int64_t>(region + data_offset - from)), 0xF9400129, 0x8B090000};
        }},
        {"adr backwards", [](uintptr_t from, uintptr_t region) -> std::vector<uint32_t> {
            return {0x10000009 | address_offset(static_cast<int64_t>(region + 3 - from)), 0x8B090000};
        }},
        {"adrp", [](uintptr_t, uintptr_t) -> std::vector<uint32_t> {
            return {0x90000009 | address_offset(-3), 0x8B090000};
        }},
        {"ldr w", [](uintptr_t from, uintptr_t region) -> std::vector<uint32_t> {
            return {0x18000009 | branch_offset(static_cast<int64_t>(region + data_offset - from), 5, 19), 0x8B090000};
        }},
        {"ldr x", [](uintptr_t from, uintptr_t region) -> std::vector<uint32_t> {
            return {0x58000009 | branch_offset(static_cast<int64_t>(region + data_offset - from), 5, 19), 0x8B090000};
        }},
        {"ldrsw", [](uintptr_t from, uintptr_t region) -> std::vector<uint32_t> {
            return {0x98000009 | branch_offset(static_cast<int64_t>(region + data_offset - from), 5, 19), 0x8B090000};
        }},
        {"prfm", [](uintptr_t from, uintptr_t region) -> std::vector<uint32_t> {
            return {0xD8000000 | branch_offset(static_cast<int64_t>(region + data_offset - from), 5, 19)};
        }},
        {"ldr s", [](uintptr_t from, uintptr_t region) -> std::vector<uint32_t> {
            return {0x1C000001 | branch_offset(static_cast<int64_t>(region + data_offset - from), 5, 19), 0x9E660029, 0x8B090000};
        }},
        {"ldr d", [](uintptr_t from, uintptr_t region) -> std::vector<uint32_t> {
            return {0x5C000001 | branch_offset(static_cast<int64_t>(region + data_offset - from), 5, 19), 0x9E660029, 0x8B090000};
        }},
        {"ldr q", [](uintptr_t from, uintptr_t region) -> std::vector<uint32_t> {
            return {0x9C000001 | branch_offset(static_cast<int64_t>(region + data_offset - from), 5, 19), 0x9EAE0029, 0x8B090000};
        }},
        {"b", [](uintptr_t, uintptr_t) -> std::vector<uint32_t> { return {0x14000000 | branch_offset(8, 0, 26), 0x91010000}; }, true},
        {"b far ahead", [](uintptr_t, uintptr_t) -> std::vector<uint32_t> {
            return {0x14000000 | branch_offset(28, 0, 26), 0x91010000, 0x91010000, 0x91010000, 0x91010000, 0x91010000, 0x91010000};
        }, true},
        {"bl", [](uintptr_t from, uintptr_t region) -> std::vector<uint32_t> {
            return {0x94000000 | branch_offset(static_cast<int64_t>(region + helper_offset - from), 0, 26)};
        }, true},
        {"cbz x", [](uintptr_t, uintptr_t) -> std::vector<uint32_t> { return {0xB4000001 | branch_offset(8, 5, 19), 0x91010000}; }},
        {"cbnz x", [](uintptr_t, uintptr_t) -> std::vector<uint32_t> { return {0xB5000001 | branch_offset(8, 5, 19), 0x91010000}; }},
        {"cbz w", [](uintptr_t, uintptr_t) -> std::vector<uint32_t> { return {0x34000001 | branch_offset(8, 5, 19), 0x91010000}; }},
        {"cbz far ahead", [](uintptr_t, uintptr_t) -> std::vector<uint32_t> {
            return {0xB4000001 | branch_offset(24, 5, 19), 0x91010000, 0x91010000, 0x91010000, 0x91010000, 0x91010000};
        }},
        {"tbz", [](uintptr_t, uintptr_t) -> std::vector<uint32_t> { return {0x36000001 | branch_offset(8, 5, 14), 0x91010000}; }},
        {"tbnz high bit", [](uintptr_t, uintptr_t) -> std::vector<uint32_t> {
            return {0xB7400001 | branch_offset(24, 5, 14), 0x91010000, 0x91010000, 0x91010000, 0x91010000, 0x91010000};
        }},
        {"b.eq", [](uintptr_t, uintptr_t) -> std::vector<uint32_t> { return {0xF100003F, 0x54000000 | branch_offset(8, 5, 19), 0x91010000}; }},
        {"b.hi", [](uintptr_t, uintptr_t) -> std::vector<uint32_t> {
            return {0xF100003F, 0x54000008 | branch_offset(24, 5, 19), 0x91010000, 0x91010000, 0x91010000, 0x91010000, 0x91010000};
        }},
        {"x17", [](uintptr_t, uintptr_t) -> std::vector<uint32_t> { return {0xAA0103F1, 0x8B110000}; }},
        {"x16 and x17", [](uintptr_t, uintptr_t) -> std::vector<uint32_t> { return {0xAA0103F1, 0xAA1103F0, 0x8B100000}; }, true},
    };

    // Some instructions that count up x0, the case under test, and enough of them after it.
    std::vector<uint32_t> make_function(const moved_instruction_case& test_case, size_t position, uintptr_t address, uintptr_t region) {
        std::vector<uint32_t> code;
        if (position > 0) code.push_back(save_return_address);
        while (code.size() < position) code.push_back(add_one);
        const auto tested = test_case.make_code(address + code.size() * 4, region);
        code.insert(code.end(), tested.begin(), tested.end());
        code.insert(code.end(), 6, add_one);
        code.push_back(position > 0 ? return_to_saved_address : plain_return);
        return code;
    }

    void place_helpers(const code_region& region) {
        region.place(region.address() + helper_offset, std::array<uint32_t, 2>{0x9101F400, plain_return}); // add x0, x0, #125
        region.place(region.address() + data_offset, std::array<uint32_t, 4>{0x80001234, 0x12345678, 0x9ABCDEF0, 0x0FEDCBA9});
    }

    __attribute__((noinline)) int hooked_compiled_function(int value) {
        volatile int copy = value;
        return copy * 3;
    }

    int (*original_compiled_function)(int) = nullptr;
    int compiled_detour(int value) { return original_compiled_function(value + 1) + 5; }

    pid_t (*original_getppid)() = nullptr;
    pid_t getppid_detour() { return -original_getppid(); }
}

TEST_CASE("arm64 hooks keep every kind of moved instruction working", "[hook][arm64]") {
    const bool is_isolated = GENERATE(false, true);
    const size_t position = GENERATE(size_t{0}, size_t{1}, size_t{2}, size_t{3});
    const code_region region(is_isolated);
    place_helpers(region);
    const uintptr_t address = region.address() + 0x100;

    for (const auto& test_case : moved_cases) {
        INFO(test_case.name << " at position " << position << (is_isolated ? ", long jump" : ", short jump"));
        const bool is_call = std::string(test_case.name) == "bl";
        if (is_call && position == 0) continue; // This is a call site, which has a test of its own.

        const auto code = make_function(test_case, position, address, region.address());
        region.place(address, code);
        const auto before = results_of(address);

        if (is_isolated && test_case.blocks_long_jump && position + 1 < hook_moves_at_most) {
            CHECK_THROWS_AS(bb::mem(address).hook(marking_detour, &original_function), bb::memory_operation_exception);
            CHECK(code_at(address, code.size()) == code);
            continue;
        }

        auto handle = bb::mem(address).hook(marking_detour, &original_function);
        const auto hooked_code = code_at(address, code.size());
        const size_t replaced = is_isolated ? hook_moves_at_most : 1;
        CHECK(std::equal(code.begin() + static_cast<ptrdiff_t>(replaced), code.end(), hooked_code.begin() + static_cast<ptrdiff_t>(replaced)));
        CHECK(hooked_code[0] != code[0]);
        CHECK(results_of(address) == marked(before));
        CHECK(results_of(reinterpret_cast<uintptr_t>(original_function)) == before);

        CHECK(handle.unhook());
        CHECK(code_at(address, code.size()) == code);
        CHECK(results_of(address) == before);
    }
}

TEST_CASE("arm64 hooks refuse functions they would break", "[hook][arm64]") {
    const code_region near_region(false);
    const code_region isolated_region(true);
    const auto refuses = [](const code_region& region, const std::vector<uint32_t>& code) {
        region.place(region.address(), code);
        try {
            bb::mem(region.address()).hook(marking_detour, &original_function).unhook();
            return false;
        } catch (const bb::memory_operation_exception&) {
            return code_at(region.address(), code.size()) == code;
        }
    };

    const std::vector<uint32_t> only_returns = {plain_return, add_one, add_one, add_one, plain_return};
    CHECK_FALSE(refuses(near_region, only_returns));
    CHECK(refuses(isolated_region, only_returns));

    const std::vector<uint32_t> loop_to_start = {0xD1000400, 0xB5FFFFE0, add_one, add_one, add_one, plain_return};
    CHECK(refuses(near_region, loop_to_start));
    CHECK_FALSE(refuses(isolated_region, loop_to_start));

    const std::vector<uint32_t> loop_to_third = {add_one, add_one, 0xD1000400, add_one, add_one, 0xB5FFFFA0, plain_return};
    CHECK_FALSE(refuses(near_region, loop_to_third));
    CHECK(refuses(isolated_region, loop_to_third));

    const std::vector<uint32_t> uses_both_registers = {0xAA0003F1, 0xAA0003F0, add_one, add_one, add_one, plain_return};
    CHECK_FALSE(refuses(near_region, uses_both_registers));
    CHECK(refuses(isolated_region, uses_both_registers));

    CHECK(refuses(near_region, {0, add_one, add_one, add_one, plain_return}));

    static uint32_t not_code[8] = {add_one, add_one, add_one, add_one, plain_return};
    CHECK_THROWS_AS(bb::mem(reinterpret_cast<void*>(not_code)).hook(marking_detour, &original_function), bb::memory_operation_exception);
}

TEST_CASE("arm64 hooks work on compiled and system functions", "[hook][arm64]") {
    int (*volatile call)(int) = hooked_compiled_function;
    REQUIRE(call(4) == 12);
    auto handle = bb::mem(reinterpret_cast<void*>(&hooked_compiled_function)).hook(compiled_detour, &original_compiled_function);
    CHECK(handle.installed());
    CHECK(call(4) == 20);
    CHECK(original_compiled_function(4) == 12);
    CHECK(handle.unhook());
    CHECK_FALSE(handle.installed());
    CHECK(call(4) == 12);

    const pid_t parent = getppid();
    auto system_handle = bb::mem(reinterpret_cast<void*>(&getppid)).hook(getppid_detour, &original_getppid);
    CHECK(getppid() == -parent);
    CHECK(system_handle.unhook());
    CHECK(getppid() == parent);
}

TEST_CASE("arm64 hooks of one function can be removed in any order", "[hook][arm64]") {
    const code_region region(GENERATE(false, true));
    const std::vector<uint32_t> code = {add_one, add_one, add_one, add_one, add_one, plain_return};
    region.place(region.address(), code);
    const auto before = results_of(region.address());

    const int order = GENERATE(0, 1, 2);
    for (int round = 0; round < 3; ++round) {
        INFO("order " << order << ", round " << round);
        auto first = bb::mem(region.address()).hook(marking_detour, &original_function);
        auto second = bb::mem(region.address()).hook(second_marking_detour, &second_original_function);
        CHECK(results_of(region.address()) == marked(before, 3 * detour_mark));

        if (order == 0) {
            CHECK(second.unhook());
            CHECK(results_of(region.address()) == marked(before));
            CHECK(first.unhook());
            CHECK(code_at(region.address(), code.size()) == code);
        } else if (order == 1) {
            CHECK(first.unhook());
            CHECK(results_of(region.address()) == marked(before, 2 * detour_mark));
            CHECK(second.unhook());
        } else {
            bb::mem::unhook_all();
            CHECK(code_at(region.address(), code.size()) == code);
        }
        CHECK(results_of(region.address()) == before);
    }
}

TEST_CASE("arm64 hooks can change while other threads run the function", "[hook][arm64][threads]") {
    const bool is_isolated = GENERATE(false, true);
    const code_region region(is_isolated);
    region.place(region.address(), std::vector<uint32_t>{add_one, add_one, add_one, add_one, add_one, plain_return});
    const auto function = reinterpret_cast<test_function>(region.address());

    // The detour reads its original from here, so it is set once and stays valid.
    bb::mem(region.address()).hook(marking_detour, &original_function).unhook();

    std::atomic<bool> has_to_stop{false};
    std::atomic<uint64_t> wrong_results{0};
    std::atomic<uint64_t> hooked_calls{0};
    std::atomic<uint64_t> plain_calls{0};
    std::vector<std::thread> callers;
    for (int index = 0; index < 4; ++index) {
        callers.emplace_back([&] {
            while (!has_to_stop.load(std::memory_order_relaxed)) {
                const uint64_t result = function(10, 0);
                if (result == 15) ++plain_calls;
                else if (result == 15 + detour_mark) ++hooked_calls;
                else ++wrong_results;
            }
        });
    }
    for (int round = 0; round < 300; ++round) {
        auto handle = bb::mem(region.address()).hook(marking_detour, &original_function);
        std::this_thread::sleep_for(std::chrono::microseconds(200));
        CHECK(handle.unhook());
        std::this_thread::sleep_for(std::chrono::microseconds(200));
    }
    has_to_stop = true;
    for (auto& caller : callers) caller.join();
    CHECK(wrong_results == 0);
    CHECK(hooked_calls > 0);
    CHECK(plain_calls > 0);
    CHECK(function(10, 0) == 15);
}

TEST_CASE("arm64 write helpers change code that runs", "[mem][arm64]") {
    const code_region region(GENERATE(false, true));
    place_helpers(region);
    const uintptr_t address = region.address();
    const uintptr_t helper = address + helper_offset;
    const auto function = reinterpret_cast<test_function>(address);

    region.place(address, std::vector<uint32_t>{add_one, add_one, add_one, plain_return});
    REQUIRE(function(10, 0) == 13);

    SECTION("nop, ret and write") {
        bb::mem(address + 4).nop(8);
        CHECK(function(10, 0) == 11);
        bb::mem(address).ret();
        CHECK(function(10, 0) == 10);
        bb::mem(address).write<uint32_t>(add_one);
        CHECK(function(10, 0) == 11);
    }

    SECTION("jmp") {
        bb::mem(address).jmp(helper);
        CHECK(function(10, 0) == 135);
        bb::mem(address).jmp(reinterpret_cast<uintptr_t>(&second_marking_detour));
        second_original_function = reinterpret_cast<test_function>(helper);
        CHECK(function(10, 0) == 135 + 2 * detour_mark);
    }

    SECTION("call, set_call and a hooked call site") {
        region.place(address, std::vector<uint32_t>{save_return_address, add_one, add_one, return_to_saved_address});
        bb::mem call_site(address + 4);
        call_site.call(helper);
        CHECK(function(10, 0) == 136);

        test_function called = nullptr;
        CHECK_THROWS_AS(call_site.call(address + 0x10000000), bb::memory_operation_exception);
        const auto far_function = reinterpret_cast<void*>(&second_marking_detour);
        second_original_function = reinterpret_cast<test_function>(helper);
        try {
            call_site.hook(second_marking_detour, &called);
            CHECK(reinterpret_cast<uintptr_t>(called) == helper);
            CHECK(function(10, 0) == 136 + 2 * detour_mark);
            call_site.call(helper);
            call_site.set_call(far_function);
            CHECK(function(10, 0) == 136 + 2 * detour_mark);
        } catch (const bb::memory_operation_exception& exception) {
            // An isolated call site has no room for the jump that a far function needs.
            CHECK(exception.get_error_code() == bb::memory_error_code::ALLOCATION_FAILED);
            CHECK(function(10, 0) == 136);
        }
    }
}

TEST_CASE("arm64 memory becomes executable once it was written", "[mem][arm64]") {
    bb::mem::init();
    for (bb::mem memory : {bb::mem::alloc(16), bb::mem::alloc_near(reinterpret_cast<uintptr_t>(&hooked_compiled_function), 16)}) {
        memory.write<uint32_t>(add_one);
        memory.add(4).ret();
        bb::mem::make_executable(memory, 8);
        CHECK(memory.get<test_function>()(1, 0) == 2);
        memory.nop(4);
        CHECK(memory.get<test_function>()(1, 0) == 1);
    }

    bb::mem assembled = bb::mem::assemble([](asmjit::a64::Assembler& assembler) {
        assembler.add(asmjit::a64::x0, asmjit::a64::x0, asmjit::a64::x1);
        assembler.ret(asmjit::a64::x30);
    });
    CHECK(assembled.get<test_function>()(3, 4) == 7);
    assembled.nop(4);
    CHECK(assembled.get<test_function>()(3, 4) == 3);
}

TEST_CASE("arm64 scoped_unlock opens data", "[mem][arm64]") {
#if defined(__APPLE__)
    CHECK_THROWS_AS(bb::scoped_unlock(reinterpret_cast<uintptr_t>(&hooked_compiled_function), 4), bb::memory_operation_exception);
#endif

    void* const page = mmap(nullptr, static_cast<size_t>(getpagesize()), PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
    REQUIRE(page != MAP_FAILED);
    {
        const bb::scoped_unlock unlock(reinterpret_cast<uintptr_t>(page), 4);
        *static_cast<int*>(page) = 5;
    }
    CHECK(*static_cast<int*>(page) == 5);
    munmap(page, static_cast<size_t>(getpagesize()));
}

#endif
