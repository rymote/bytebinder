#include <catch2/catch_test_macros.hpp>

#include "bytebinder.h"
#include "test_support.h"

#include <cstdint>
#include <cstring>
#include <vector>

namespace {
    using number_function = int (*)();

    constexpr int generated_number = 42;
    constexpr int detour_number = 7;

    NOINLINE int return_detour_number() { return detour_number; }

    // int generated() { return 42; }
#if BYTEBINDER_TEST_ARM64
    const std::vector<uint8_t> generated_function = { 0x40, 0x05, 0x80, 0x52, 0xC0, 0x03, 0x5F, 0xD6 };
#else
    const std::vector<uint8_t> generated_function = { 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3 };
#endif

    bb::mem place_code(const std::vector<uint8_t>& code) {
        bb::mem::init(nullptr, reinterpret_cast<uintptr_t>(buffer), sizeof(buffer));
        const bb::mem placed = bb::mem::alloc(256);
        std::memcpy(reinterpret_cast<void*>(placed.address), code.data(), code.size());
        return placed;
    }

    number_function as_function(bb::mem code) { return reinterpret_cast<number_function>(code.address); }

#if !BYTEBINDER_TEST_ARM64
    constexpr int call_offset = sizeof(void*) == 8 ? 4 : 3;

    NOINLINE int return_called_number() { return generated_number; }

    // Reserves stack space, calls return_called_number and returns its result.
    bb::mem place_caller() {
        std::vector<uint8_t> code;
        const auto append_stack_change = [&code](uint8_t operation) {
            if constexpr (sizeof(void*) == 8) code.push_back(0x48);
            code.insert(code.end(), { 0x83, operation, 0x28 });
        };
        append_stack_change(0xEC);
        code.insert(code.end(), { 0xE8, 0, 0, 0, 0 });
        append_stack_change(0xC4);
        code.push_back(0xC3);

        const bb::mem caller = place_code(code);
        caller.add(call_offset).set_call(reinterpret_cast<void*>(&return_called_number));
        return caller;
    }
#endif
}

TEST_CASE("static_hook hooks the function its pattern finds", "[hook][static_hook]") {
    const bb::mem code = place_code(generated_function);
    bb::mem::make_executable(code, generated_function.size());
    bb::mem::storage.base = code.address;
    bb::mem::storage.size = generated_function.size() + 1;

#if BYTEBINDER_TEST_ARM64
    bb::static_hook<int> hooked("40 05 ? 52 C0 03 5F D6", &return_detour_number);
#else
    bb::static_hook<int> hooked("B8 2A ? ? ? 90 90", &return_detour_number);
#endif
    const number_function function = as_function(code);
    REQUIRE(function() == generated_number);

    bb::run_init_funcs();
    bb::function_initializers().clear();
    CHECK(function() == detour_number);
    CHECK(hooked() == generated_number);

    CHECK(bb::mem::unhook(hooked.handle_ref()));
    CHECK(function() == generated_number);
}

#if !BYTEBINDER_TEST_ARM64
TEST_CASE("Hooking a call redirects only that call", "[hook][call_site]") {
    const bb::mem caller = place_caller();
    const number_function function = as_function(caller);
    REQUIRE(function() == generated_number);

    number_function original = nullptr;
    const bb::hook_handle handle = caller.add(call_offset).hook(&return_detour_number, &original);
    CHECK_FALSE(handle.installed());
    CHECK(function() == detour_number);
    CHECK(return_called_number() == generated_number);
    REQUIRE(original != nullptr);
    CHECK(original() == generated_number);
}

TEST_CASE("static_hook redirects the call its pattern finds", "[hook][static_hook][call_site]") {
    const bb::mem caller = place_caller();
    bb::mem::storage.base = caller.address;
    bb::mem::storage.size = 32;

    const bb::static_hook<int> hooked("E8 ? ? ? ?", &return_detour_number);
    bb::run_init_funcs();
    bb::function_initializers().clear();
    CHECK(as_function(caller)() == detour_number);
    CHECK(hooked() == generated_number);
}
#endif
