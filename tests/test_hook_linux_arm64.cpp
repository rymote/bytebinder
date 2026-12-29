#if defined(__linux__) && defined(__aarch64__)

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include "bytebinder.h"
#include "code_region.h"

#include <atomic>
#include <csignal>
#include <thread>
#include <vector>

#include <asm/hwcap.h>
#include <pthread.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
    using number_function = uint64_t (*)(uint64_t);

    constexpr int guarded_protection = PROT_READ | PROT_EXEC | 0x10; // PROT_BTI
    constexpr uint32_t landing_pad = 0xD503245F;     // bti c
    constexpr uint32_t sign_return = 0xD503233F;     // paciasp
    constexpr uint32_t check_return = 0xD50323BF;    // autiasp
    constexpr uint32_t save_frame = 0xA9BF7BFD;      // stp x29, x30, [sp, #-16]!
    constexpr uint32_t restore_frame = 0xA8C17BFD;   // ldp x29, x30, [sp], #16
    constexpr uint32_t add_one = 0x91000400;         // add x0, x0, #1
    constexpr uint32_t plain_return = 0xD65F03C0;

    number_function original_function = nullptr;
    uint64_t add_thousand(uint64_t number) { return original_function(number) + 1000; }

    bool has_landing_checks() { return (getauxval(AT_HWCAP2) & HWCAP2_BTI) != 0; }

    void guard(const code_region& region) {
        REQUIRE(mprotect(reinterpret_cast<void*>(region.address()), static_cast<size_t>(getpagesize()) * 2, guarded_protection) == 0);
    }

    int signal_that_ends(number_function function) {
        const pid_t child = fork();
        if (child == 0) {
            for (const int signal_number : {SIGILL, SIGSEGV, SIGBUS}) std::signal(signal_number, SIG_DFL);
            function(1);
            _exit(0);
        }
        int status = 0;
        waitpid(child, &status, 0);
        return WIFSIGNALED(status) ? WTERMSIG(status) : 0;
    }
}

TEST_CASE("hooks work where jumps may only land on marked instructions", "[hook][arm64][linux]") {
    if (!has_landing_checks()) SKIP("This processor does not check where jumps land.");

    const code_region region(GENERATE(false, true));
    // At the end of the page, the function goes on in a page that no hook has to write to.
    const uintptr_t address = region.address() + (GENERATE(false, true) ? static_cast<uintptr_t>(getpagesize()) - 16 : 0);
    const auto function = reinterpret_cast<number_function>(address);

    region.place(address, std::vector<uint32_t>{add_one, add_one, add_one, add_one, add_one, plain_return});
    guard(region);
    REQUIRE(signal_that_ends(function) == SIGILL);

    const std::vector<std::vector<uint32_t>> functions = {
        {landing_pad, add_one, add_one, add_one, add_one, add_one, plain_return},
        {sign_return, save_frame, add_one, add_one, add_one, add_one, add_one, restore_frame, check_return, plain_return},
    };
    for (const auto& code : functions) {
        region.place(address, code);
        guard(region);
        REQUIRE(function(1) == 6);

        auto handle = bb::mem(address).hook(add_thousand, &original_function);
        CHECK(function(1) == 1006);
        CHECK(original_function(1) == 6);
        CHECK(handle.unhook());
        CHECK(function(1) == 6);
    }
}

TEST_CASE("a hook that needs all threads to pause fails when one blocks signals", "[hook][arm64][linux][threads]") {
    const code_region region(true);
    region.place(region.address(), std::vector<uint32_t>{add_one, add_one, add_one, add_one, add_one, plain_return});
    const auto function = reinterpret_cast<number_function>(region.address());

    std::atomic<int> stage{0};
    std::thread blocker([&stage] {
        sigset_t signals;
        sigfillset(&signals);
        pthread_sigmask(SIG_BLOCK, &signals, nullptr);
        stage = 1;
        while (stage != 2) usleep(1000);
        // The signals of the failed attempts arrive now and must not do any harm.
        pthread_sigmask(SIG_UNBLOCK, &signals, nullptr);
        stage = 3;
        while (stage != 4) usleep(1000);
    });
    while (stage != 1) usleep(1000);

    CHECK_THROWS_AS(bb::mem(region.address()).hook(add_thousand, &original_function), bb::memory_operation_exception);
    CHECK(function(1) == 6);

    stage = 2;
    while (stage != 3) usleep(1000);
    auto handle = bb::mem(region.address()).hook(add_thousand, &original_function);
    CHECK(function(1) == 1006);
    CHECK(handle.unhook());
    CHECK(function(1) == 6);

    stage = 4;
    blocker.join();
}

#endif
