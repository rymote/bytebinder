#include <bytebinder/bytebinder.h>

#include <cstdio>

#if defined(_MSC_VER)
    #define NEVER_INLINE __declspec(noinline)
#else
    #define NEVER_INLINE __attribute__((noinline))
#endif

namespace {
    volatile int last_value = 0;

    NEVER_INLINE int add_one(int value) {
        volatile int result = value;
        last_value = result;
        result = result + 1;
        last_value = result;
        return result;
    }

    NEVER_INLINE int add_hundred(int value) { return value + 100; }

    int failed_checks = 0;

    void check(bool condition, const char* description) {
        std::printf("%s: %s\n", condition ? "passed" : "FAILED", description);
        if (!condition) ++failed_checks;
    }
}

int main() {
    try {
        bb::mem::init();
        int (*volatile function)(int) = &add_one;

        int (*original)(int) = nullptr;
        bb::hook_handle handle = bb::mem(reinterpret_cast<void*>(&add_one)).hook(&add_hundred, &original);
        check(function(1) == 101, "a hooked function runs the detour");
        check(original(1) == 2, "the original function still runs");
        check(bb::mem::unhook(handle) && function(1) == 2, "the hook can be removed");

        // Uses asmjit from this program, not only from inside bytebinder.
        const bb::mem code = bb::mem::assemble([](Assembler& assembler) { assembler.nop(); });
        check(code.valid(), "code can be assembled");
    } catch (const std::exception& exception) {
        check(false, exception.what());
    }
    return failed_checks == 0 ? 0 : 1;
}
