#include <catch2/catch_test_macros.hpp>
#include "bytebinder.h"

#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

namespace {
    constexpr uint64_t code_address = 0x100000000;

    std::vector<uint8_t> arm64_words(std::initializer_list<uint32_t> words) {
        std::vector<uint8_t> bytes;
        for (const uint32_t word : words) {
            for (int shift = 0; shift < 32; shift += 8) bytes.push_back(static_cast<uint8_t>(word >> shift));
        }
        return bytes;
    }

    std::string failure_of(std::string_view source, bb::instruction_set target) {
        try {
            static_cast<void>(bb::assemble(source, code_address, target));
            return {};
        } catch (const bb::memory_operation_exception& exception) {
            REQUIRE(exception.get_error_code() == bb::memory_error_code::ASSEMBLY_FAILED);
            return exception.what();
        }
    }
}

TEST_CASE("assemble encodes x86_64 text", "[assembler]") {
    const auto assemble = [](std::string_view source) { return bb::assemble(source, code_address, bb::instruction_set::x86_64); };
    REQUIRE(assemble("mov eax, 1; ret") == std::vector<uint8_t>{0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3});
    REQUIRE(assemble("nop\n\nnop\n") == std::vector<uint8_t>{0x90, 0x90});
    REQUIRE(assemble("add dword ptr [rbx+4], 1") == std::vector<uint8_t>{0x83, 0x43, 0x04, 0x01});
    REQUIRE(assemble("call 0x100000100") == std::vector<uint8_t>{0xE8, 0xFB, 0x00, 0x00, 0x00});
    REQUIRE(assemble("je 0x100000020") == std::vector<uint8_t>{0x74, 0x1E});
}

TEST_CASE("assemble encodes arm64 text", "[assembler]") {
    const std::vector<std::pair<std::string_view, uint32_t>> expected = {
        {"nop", 0xD503201F},
        {"ret", 0xD65F03C0},
        {"mov x0, #5", 0xD28000A0},
        {"sub x20, x8, x19", 0xCB130114},
        {"sub x9, x9, #0x40", 0xD1010129},
        {"cmp w8, #1, lsl #12", 0x7140051F},
        {"add x0, x0, w21, sxtw", 0x8B35C000},
        {"str w9, [x4, #8]", 0xB9000889},
        {"stp x29, x30, [sp, #-0x10]!", 0xA9BF7BFD},
        {"ldp d9, d8, [sp], #0x50", 0x6CC523E9},
        {"ldr x0, [x1, x2, lsl #3]", 0xF8627820},
        {"ldrsb w9, [x20], #-0x18", 0x38DE8689},
        {"ldrsb x9, [x25], #1", 0x38801729},
        {"cset w0, eq", 0x1A9F17E0},
        {"fmov d0, #1.0", 0x1E6E1000},
        {"ld1 {v16.4s}, [x5]", 0x4C4078B0},
        {"b #0x100000100", 0x14000040},
        {"b.eq #0x100000020", 0x54000100},
        {"cbz w0, #0x100000040", 0x34000200},
        {"tbnz w8, #0x1f, #0x100000040", 0x37F80208},
        {"adrp x0, #0x100005000", 0xB0000020},
    };
    for (const auto& [source, word] : expected) {
        INFO(source);
        CHECK(bb::assemble(source, code_address, bb::instruction_set::arm64) == arm64_words({word}));
    }
    REQUIRE(bb::assemble("mov w0, #1; ret", code_address, bb::instruction_set::arm64) == arm64_words({0x52800020, 0xD65F03C0}));
}

TEST_CASE("assemble refuses what it cannot encode", "[assembler]") {
    using enum bb::instruction_set;
    CHECK(failure_of("", x86_64).find("no instruction") != std::string::npos);
    CHECK(failure_of("nop; bogus", x86_64).find("bogus") != std::string::npos);
    CHECK(failure_of("inc [rax]", x86_64).find("how large") != std::string::npos);
    CHECK(failure_of("jmp 0x900000000000", x86_64).find("out of reach") != std::string::npos);
    CHECK(failure_of("bogus x0", arm64).find("bogus") != std::string::npos);
    CHECK(failure_of("b #0x900000000", arm64).find("out of reach") != std::string::npos);
    CHECK_FALSE(failure_of("mov x0, #0x123456789", arm64).empty());
    CHECK_FALSE(failure_of("ldr x0, [w1]", arm64).empty());
    CHECK_FALSE(failure_of("add x0, x1", arm64).empty());
    CHECK_FALSE(failure_of("mov x31, x0", arm64).empty());
    CHECK_FALSE(failure_of("ldr x0, [", arm64).empty());
    CHECK_THROWS_AS(static_cast<void>(bb::assemble("nop", 0x100000002, arm64)), bb::memory_operation_exception);
}
