#include <catch2/catch_test_macros.hpp>
#include "bytebinder.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <thread>

namespace {
    bool becomes_true(const std::function<bool()>& condition) {
        for (int attempt = 0; attempt < 200; ++attempt) {
            if (condition()) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return false;
    }

    // Writes its working directory, an environment variable and an argument to a file.
    bb::launch_options writes_to(const std::filesystem::path& output) {
        bb::launch_options options;
#if defined(_WIN32)
        options.executable = std::filesystem::path(std::getenv("SystemRoot")) / "System32" / "cmd.exe";
        options.arguments = {"/c", "echo", "%BYTEBINDER_LAUNCH_TEST%>", output.string()};
#else
        options.executable = "/bin/sh";
        options.arguments = {"-c", "pwd > \"$1\"; echo \"$BYTEBINDER_LAUNCH_TEST $2\" >> \"$1\"", "sh", output.string(), "two  words"};
        options.working_directory = "/usr";
#endif
        options.environment = {{"BYTEBINDER_LAUNCH_TEST", "carried"}};
        return options;
    }

    std::string content_of(const std::filesystem::path& path) {
        std::ifstream stream(path);
        return {std::istreambuf_iterator<char>(stream), {}};
    }
}

TEST_CASE("launch_process holds a program until it is resumed", "[process_launch]") {
    const auto output = std::filesystem::temp_directory_path() / ("bytebinder-launch-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    auto options = writes_to(output);
    options.starts_suspended = true;
    const auto launched = bb::launch_process(options);
    REQUIRE(launched.process_id != 0);

    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK_FALSE(std::filesystem::exists(output));

    REQUIRE(bb::resume_launched(launched));
    CHECK(becomes_true([&] { return content_of(output).find("carried") != std::string::npos; }));
#if !defined(_WIN32)
    CHECK(content_of(output) == "/usr\ncarried two  words\n");
    CHECK(becomes_true([&] { return ::kill(static_cast<pid_t>(launched.process_id), 0) != 0; }));
#endif
    std::filesystem::remove(output);
}

TEST_CASE("terminate_process ends a launched program", "[process_launch]") {
    bb::launch_options options;
#if defined(_WIN32)
    options.executable = std::filesystem::path(std::getenv("SystemRoot")) / "System32" / "ping.exe";
    options.arguments = {"-n", "60", "127.0.0.1"};
#else
    options.executable = "/bin/sleep";
    options.arguments = {"60"};
#endif
    const auto launched = bb::launch_process(options);
    REQUIRE(bb::terminate_process(launched.process_id));
    const auto is_listed = [&] {
        for (const auto& entry : bb::list_processes()) {
            if (entry.process_id == launched.process_id) return true;
        }
        return false;
    };
    CHECK(becomes_true([&] { return !is_listed(); }));
}

TEST_CASE("launch_process explains what it cannot start", "[process_launch]") {
    bb::launch_options options;
    options.executable = "/no/such/program";
    CHECK_THROWS_AS(static_cast<void>(bb::launch_process(options)), bb::memory_operation_exception);
}

TEST_CASE("find_entry_point names code of the program itself", "[process_launch]") {
    const auto entry = bb::find_entry_point(bb::process::current());
    REQUIRE(entry.has_value());
    const auto modules = bb::process::current().modules();
    REQUIRE_FALSE(modules.empty());
    CHECK((bb::process::current().accessor().read_protection(*entry) & bb::protection::execute) != 0);
    CHECK(*entry >= modules.front().base);
    CHECK(*entry < modules.front().base + modules.front().size);
}
