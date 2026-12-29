#include <catch2/catch_test_macros.hpp>
#include "bytebinder.h"
#include "scan_test_accessor.h"

#include <memory>
#include <string_view>

namespace {
    constexpr uintptr_t memory_base = 0x10000;
    constexpr size_t memory_size = 3 * 1024 * 1024;

    std::shared_ptr<scan_test_accessor> make_memory() {
        return std::make_shared<scan_test_accessor>(memory_base, memory_size);
    }

    void place(scan_test_accessor& memory, size_t offset, std::string_view bytes) {
        REQUIRE(memory.write(memory_base + offset, bytes.data(), bytes.size()) == bytes.size());
    }
}

TEST_CASE("find_text finds UTF-8 and UTF-16 text", "[text_search]") {
    const auto memory = make_memory();
    place(*memory, 0x100, "Game over");
    place(*memory, 0x201, std::string_view("G\0a\0m\0e\0 \0o\0v\0e\0r\0", 18));
    place(*memory, 0x300, "GAME OVER");
    const bb::process target(memory);

    const auto exact = bb::find_text(target, "Game over");
    REQUIRE(exact.matches.size() == 2);
    CHECK(exact.matches[0].address == memory_base + 0x100);
    CHECK(exact.matches[0].encoding == bb::text_encoding::utf8);
    CHECK(exact.matches[1].address == memory_base + 0x201);
    CHECK(exact.matches[1].encoding == bb::text_encoding::utf16);
    CHECK(exact.bytes_searched == memory_size);

    bb::text_search_options options;
    options.matches_case = false;
    CHECK(bb::find_text(target, "gAmE oVeR", options).matches.size() == 3);
    options.includes_utf16 = false;
    CHECK(bb::find_text(target, "game over", options).matches.size() == 2);
}

TEST_CASE("find_text finds text across its read windows once", "[text_search]") {
    const auto memory = make_memory();
    for (const size_t offset : {size_t{1024 * 1024 - 3}, size_t{1024 * 1024}, size_t{2 * 1024 * 1024 - 1}, memory_size - 6}) {
        place(*memory, offset, "needle");
        const auto found = bb::find_text(bb::process(memory), "needle");
        REQUIRE(found.matches.size() == 1);
        CHECK(found.matches[0].address == memory_base + offset);
        place(*memory, offset, std::string_view("\0\0\0\0\0\0", 6));
    }
}

TEST_CASE("find_text handles characters outside ASCII", "[text_search]") {
    const auto memory = make_memory();
    place(*memory, 0x40, "\xC5\xA0koda \xF0\x9F\x9A\x97");
    place(*memory, 0x80, std::string_view("\x60\x01k\0o\0d\0a\0 \0\x3D\xD8\x97\xDE", 16));
    bb::text_search_options options;
    options.matches_case = false;
    CHECK(bb::find_text(bb::process(memory), "\xC5\xA0KODA \xF0\x9F\x9A\x97", options).matches.size() == 2);
    CHECK_THROWS_AS(static_cast<void>(bb::find_text(bb::process(memory), "\xC5")), bb::memory_operation_exception);
}

TEST_CASE("find_text respects its limits", "[text_search]") {
    const auto memory = make_memory();
    for (size_t offset = 0; offset < 0x100; offset += 0x10) place(*memory, offset, "again");
    memory->set_module("game", 0x20, 0x30);
    const bb::process target(memory);

    bb::text_search_options options;
    options.max_results = 5;
    CHECK(bb::find_text(target, "again", options).matches.size() == 5);
    CHECK(bb::find_text(target, "again", options).reached_limit);
    options.max_results = 16;
    CHECK_FALSE(bb::find_text(target, "again", options).reached_limit);

    options.module_name = "game";
    CHECK(bb::find_text(target, "again", options).matches.size() == 3);
    options.module_name = "missing";
    CHECK_THROWS_AS(static_cast<void>(bb::find_text(target, "again", options)), bb::memory_operation_exception);

    const std::atomic<bool> cancelled{true};
    options.module_name.clear();
    options.cancel = &cancelled;
    CHECK(bb::find_text(target, "again", options).matches.empty());
    CHECK_THROWS_AS(static_cast<void>(bb::find_text(target, "")), bb::memory_operation_exception);
}
