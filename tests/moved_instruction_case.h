#pragma once

#include <cstdint>
#include <functional>
#include <vector>

struct moved_instruction_case {
    const char* name;
    // Receives the address the code will run at and the start of its region.
    std::function<std::vector<uint32_t>(uintptr_t, uintptr_t)> make_code;
    // Leaves the function, calls another one or uses both registers a long jump could use.
    bool blocks_long_jump = false;
};
