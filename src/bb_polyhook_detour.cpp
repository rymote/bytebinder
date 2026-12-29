/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#if !defined(__aarch64__) || defined(_WIN32)

#include "bb_polyhook_detour.h"
#include "bb_memory_operation_exception.h"
#include "bb_polyhook_logger.h"

#include <polyhook2/Detour/x64Detour.hpp>
#include <polyhook2/Detour/x86Detour.hpp>

#include <type_traits>

namespace bytebinder {
    polyhook_detour::polyhook_detour(uintptr_t target, uintptr_t detour, uintptr_t* original) {
        [[maybe_unused]] static const bool has_logger = [] {
            PLH::Log::registerLogger(std::make_shared<polyhook_logger>());
            return true;
        }();

        using native_detour = std::conditional_t<sizeof(void*) == 4, PLH::x86Detour, PLH::x64Detour>;
        uint64_t* const trampoline_result = sizeof(void*) == 8 && original != nullptr ? reinterpret_cast<uint64_t*>(original) : &trampoline;
        try {
            implementation = std::make_unique<native_detour>(target, detour, trampoline_result);
            if (!implementation->hook()) {
                throw memory_operation_exception("Unable to hook the function.", memory_error_code::HOOK_INSTALLATION_FAILED);
            }
            if (original != nullptr && sizeof(void*) == 4) *original = static_cast<uintptr_t>(trampoline);
        } catch (const memory_operation_exception&) {
            throw;
        } catch (const std::exception& exception) {
            throw memory_operation_exception("Unable to hook the function: " + std::string(exception.what()),
                                              memory_error_code::HOOK_INSTALLATION_FAILED);
        }
    }

    bool polyhook_detour::remove() {
        return implementation->unHook();
    }
}

#endif
