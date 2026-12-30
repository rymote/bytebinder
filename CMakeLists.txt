# bytebinder - A C++ Library for Low-Level Memory Manipulation
#
# Authors: Péter Marton, Jovan Ivanovic
# License: BSD 3-Clause
#
# This file is part of bytebinder, a powerful tool for reading, writing, hooking, and manipulating memory addresses.
#
# Repository: https://github.com/rymote/bytebinder

cmake_minimum_required(VERSION 3.28)

project(bytebinder
    VERSION 1.0.0
    LANGUAGES CXX
)

include(CMakePackageConfigHelpers)
include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(BYTEBINDER_BUILD_STATIC "Build the static archive target" ON)
option(BYTEBINDER_BUILD_SHARED "Build the shared library target" ON)
option(BYTEBINDER_BUILD_TESTS  "Build the Catch2 test runner"
       ${PROJECT_IS_TOP_LEVEL})
option(BYTEBINDER_ENABLE_SANITIZERS "Enable AddressSanitizer + UBSan in Debug builds" OFF)
option(BYTEBINDER_BUILD_USAGE_EXAMPLES "Compile docs/usage/*.cpp as smoke targets" OFF)

# Use the dynamic CRT on MSVC (/MD[d]) so EXE + libbytebinder.dll share one
# heap and STL allocator. With the static CRT (/MT[d]) each module has its own,
# which corrupts or hangs any std::string/vector/shared_ptr that crosses the
# DLL boundary (e.g. mem::scan, process::current, mem::disasm). PolyHook is
# pinned to the same runtime for the same reason.
set(POLYHOOK_BUILD_STATIC_RUNTIME OFF CACHE BOOL "")

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL")
endif()

set(BYTEBINDER_IS_APPLE_SILICON OFF)
if(APPLE)
    set(BYTEBINDER_ARCHITECTURES ${CMAKE_OSX_ARCHITECTURES})
    if(NOT BYTEBINDER_ARCHITECTURES)
        set(BYTEBINDER_ARCHITECTURES ${CMAKE_SYSTEM_PROCESSOR})
    endif()
    list(LENGTH BYTEBINDER_ARCHITECTURES BYTEBINDER_ARCHITECTURE_COUNT)
    if(BYTEBINDER_ARCHITECTURE_COUNT GREATER 1)
        message(FATAL_ERROR "bytebinder builds for one architecture at a time. Set CMAKE_OSX_ARCHITECTURES to arm64 or x86_64.")
    endif()
    if(BYTEBINDER_ARCHITECTURES STREQUAL "arm64")
        set(BYTEBINDER_IS_APPLE_SILICON ON)
    endif()
endif()

set(BYTEBINDER_HAS_NATIVE_HOOKS ${BYTEBINDER_IS_APPLE_SILICON})
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
    set(BYTEBINDER_HAS_NATIVE_HOOKS ON)
endif()

set(BYTEBINDER_POLYHOOK_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/deps/polyhook)
if(BYTEBINDER_HAS_NATIVE_HOOKS)
    # PolyHook only supports x86. bytebinder has its own hooks on arm64 and only
    # needs the assembler and disassembler that come with PolyHook.
    set(ASMJIT_STATIC ON CACHE BOOL "" FORCE)
    set(ASMTK_STATIC ON CACHE BOOL "" FORCE)
    set(ASMJIT_DIR ${BYTEBINDER_POLYHOOK_DIRECTORY}/asmjit CACHE PATH "" FORCE)
    set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
    set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
    add_subdirectory(${BYTEBINDER_POLYHOOK_DIRECTORY}/asmtk)
    add_subdirectory(${BYTEBINDER_POLYHOOK_DIRECTORY}/zydis/dependencies/zycore)
    add_subdirectory(${BYTEBINDER_POLYHOOK_DIRECTORY}/zydis)
else()
    add_subdirectory(${BYTEBINDER_POLYHOOK_DIRECTORY})
endif()

# Workaround: PolyHook 8cd6cb4 forgot #include <iterator> in x64Detour.cpp;
# inject it via the compiler so we don't have to patch the submodule.
if(TARGET PolyHook_2 AND NOT MSVC)
    target_compile_options(PolyHook_2 PRIVATE "SHELL:-include iterator")
endif()
# Workaround: the macOS part of PolyHook 8cd6cb4 does not compile and could not
# change code if it did. bytebinder brings its own, again without a patch.
if(TARGET PolyHook_2 AND APPLE)
    target_compile_options(PolyHook_2 PRIVATE "SHELL:-include sys/mman.h")
    get_target_property(BYTEBINDER_POLYHOOK_SOURCES PolyHook_2 SOURCES)
    list(FILTER BYTEBINDER_POLYHOOK_SOURCES EXCLUDE REGEX "/sources/(Misc|MemAccessor)\\.cpp$")
    set_target_properties(PolyHook_2 PROPERTIES SOURCES "${BYTEBINDER_POLYHOOK_SOURCES}")
    target_sources(PolyHook_2 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/bb_polyhook_macos.cpp)
    target_compile_definitions(PolyHook_2 PRIVATE
        BYTEBINDER_POLYHOOK_MISC_SOURCE="${BYTEBINDER_POLYHOOK_DIRECTORY}/sources/Misc.cpp")
endif()

set(BYTEBINDER_PUBLIC_HEADERS
    include/bb_api.h
    include/bb_assembler.h
    include/bb_chain_resolution.h
    include/bb_chain_step.h
    include/bb_code_scan.h
    include/bb_code_writer.h
    include/bb_cpu_registers.h
    include/bb_vector_registers.h
    include/bb_debug_event.h
    include/bb_debug_event_kind.h
    include/bb_debug_register_encoding.h
    include/bb_debugger.h
    include/bb_disasm.h
    include/bb_dump.h
    include/bb_heuristics.h
    include/bb_hook_handle.h
    include/bb_init_func.h
    include/bb_init_registry.h
    include/bb_init_system.h
    include/bb_instruction_pattern_element.h
    include/bb_instruction_set.h
    include/bb_launch_options.h
    include/bb_launched_process.h
    include/bb_local_accessor.h
    include/bb_log_level.h
    include/bb_log_sink.h
    include/bb_macros.h
    include/bb_mem.h
    include/bb_mem_holder.h
    include/bb_memory_accessor.h
    include/bb_memory_dump_options.h
    include/bb_memory_dump_result.h
    include/bb_memory_error_code.h
    include/bb_memory_exceptions.h
    include/bb_memory_operation_exception.h
    include/bb_module_info.h
    include/bb_pattern.h
    include/bb_pch.h
    include/bb_pointer_chain.h
    include/bb_pointer_path.h
    include/bb_pointer_scan_options.h
    include/bb_pointer_scanner.h
    include/bb_process.h
    include/bb_process_entry.h
    include/bb_process_enumeration.h
    include/bb_process_launch.h
    include/bb_region_info.h
    include/bb_remote_accessor.h
    include/bb_scan_compare.h
    include/bb_scan_constraint.h
    include/bb_scan_match.h
    include/bb_scan_session.h
    include/bb_scan_value_type.h
    include/bb_scoped_unlock.h
    include/bb_static_func.h
    include/bb_static_hook.h
    include/bb_static_mem.h
    include/bb_string_table_run.h
    include/bb_symbol_info.h
    include/bb_symbolize_result.h
    include/bb_symbols.h
    include/bb_text_encoding.h
    include/bb_text_match.h
    include/bb_text_search.h
    include/bb_text_search_options.h
    include/bb_text_search_progress.h
    include/bb_text_search_result.h
    include/bb_thread_entry.h
    include/bb_thread_enumeration.h
    include/bb_typed_scan.h
    include/bb_version.h
    include/bb_vmt.h
    include/bb_vmt_handle.h
    include/bb_vtable_candidate.h
    include/bb_watch_handle.h
    include/bb_watchpoint.h
    include/bb_watchpoint_condition.h
    include/bb_function_entry.h
    include/bb_function_source.h
    include/bb_xref.h
    include/bb_xref_kind.h
    include/bytebinder.h
)

set(BYTEBINDER_SOURCES
    src/bb_arm64_detour.cpp
    src/bb_arm64_instruction_relocator.cpp
    src/bb_arm64_statement_encoder.cpp
    src/bb_assembler.cpp
    src/bb_code_patcher_linux.cpp
    src/bb_code_patcher_macos.cpp
    src/bb_code_scan.cpp
    src/bb_code_writer.cpp
    src/bb_darwin.cpp
    src/bb_debugger.cpp
    src/bb_disasm.cpp
    src/bb_dump.cpp
    src/bb_function_detour.cpp
    src/bb_heuristics.cpp
    src/bb_hook_handle.cpp
    src/bb_hook_slot_allocator.cpp
    src/bb_linux_arm64_debug_slots.cpp
    src/bb_local_accessor.cpp
    src/bb_log_sink.cpp
    src/bb_mach_arm64_debugger.cpp
    src/bb_mach_task.cpp
    src/bb_mach_thread.cpp
    src/bb_mem.cpp
    src/bb_memory_operation_exception.cpp
    src/bb_pattern.cpp
    src/bb_paused_threads_linux.cpp
    src/bb_paused_threads_macos.cpp
    src/bb_pointer_chain.cpp
    src/bb_pointer_scanner.cpp
    src/bb_polyhook_detour.cpp
    src/bb_polyhook_logger.cpp
    src/bb_process.cpp
    src/bb_process_enumeration.cpp
    src/bb_process_launch.cpp
    src/bb_remote_accessor.cpp
    src/bb_scan_session.cpp
    src/bb_scan_value_type.cpp
    src/bb_scoped_unlock.cpp
    src/bb_symbols.cpp
    src/bb_text_search.cpp
    src/bb_thread_enumeration.cpp
    src/bb_version.cpp
    src/bb_vmt.cpp
    src/bb_vmt_handle.cpp
)

add_library(bytebinder-objects OBJECT
    ${BYTEBINDER_SOURCES}
    ${BYTEBINDER_PUBLIC_HEADERS}
)

target_include_directories(bytebinder-objects
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/bytebinder>
    PRIVATE
        ${BYTEBINDER_POLYHOOK_DIRECTORY}
        ${BYTEBINDER_POLYHOOK_DIRECTORY}/asmjit/src
        ${BYTEBINDER_POLYHOOK_DIRECTORY}/asmtk/src
        ${BYTEBINDER_POLYHOOK_DIRECTORY}/zydis/include
        ${BYTEBINDER_POLYHOOK_DIRECTORY}/zydis/dependencies/zycore/include
)

if(TARGET PolyHook_2)
    target_link_libraries(bytebinder-objects PUBLIC PolyHook_2)
endif()
# An installed PolyHook does not name the libraries it needs, so they are all named here.
# Installed, they have the names from their own packages, which bytebinderConfig.cmake loads.
target_link_libraries(bytebinder-objects PUBLIC
    $<BUILD_INTERFACE:asmtk> $<INSTALL_INTERFACE:asmjit::asmtk>
    $<BUILD_INTERFACE:asmjit> $<INSTALL_INTERFACE:asmjit::asmjit>
    $<BUILD_INTERFACE:Zydis> $<INSTALL_INTERFACE:Zydis::Zydis>
    $<BUILD_INTERFACE:Zycore> $<INSTALL_INTERFACE:Zycore::Zycore>)
if(WIN32)
    target_link_libraries(bytebinder-objects PUBLIC dbghelp)
endif()
target_compile_features(bytebinder-objects PUBLIC cxx_std_20)
target_precompile_headers(bytebinder-objects PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include/bb_pch.h>)

target_compile_definitions(bytebinder-objects PRIVATE
    BYTEBINDER_VERSION_STRING="${PROJECT_VERSION}")

if(BYTEBINDER_ENABLE_SANITIZERS AND NOT MSVC)
    target_compile_options(bytebinder-objects PUBLIC
        $<$<CONFIG:Debug>:-fsanitize=address;-fsanitize=undefined;-fno-omit-frame-pointer>
    )
    target_link_options(bytebinder-objects PUBLIC
        $<$<CONFIG:Debug>:-fsanitize=address;-fsanitize=undefined>
    )
endif()

set(BYTEBINDER_BUILT_TARGETS "")

if(BYTEBINDER_BUILD_STATIC)
    add_library(bytebinder-static STATIC $<TARGET_OBJECTS:bytebinder-objects>)
    target_link_libraries(bytebinder-static PUBLIC bytebinder-objects)
    set_target_properties(bytebinder-static PROPERTIES
        OUTPUT_NAME bytebinder
        EXPORT_NAME static
    )
    list(APPEND BYTEBINDER_BUILT_TARGETS bytebinder-static)
endif()

if(BYTEBINDER_BUILD_SHARED)
    add_library(bytebinder-shared SHARED $<TARGET_OBJECTS:bytebinder-objects>)
    target_link_libraries(bytebinder-shared PUBLIC bytebinder-objects)
    target_compile_definitions(bytebinder-objects PRIVATE BYTEBINDER_BUILD_SHARED)
    target_compile_definitions(bytebinder-shared INTERFACE BYTEBINDER_USE_SHARED)
    set_target_properties(bytebinder-shared PROPERTIES
        OUTPUT_NAME bytebinder
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR}
        EXPORT_NAME shared
    )
    list(APPEND BYTEBINDER_BUILT_TARGETS bytebinder-shared)
endif()

if(BYTEBINDER_BUILT_TARGETS)
    set_target_properties(${BYTEBINDER_BUILT_TARGETS} PROPERTIES
        ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
        LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
    )
endif()

set(BYTEBINDER_INSTALLED_TARGETS ${BYTEBINDER_BUILT_TARGETS} bytebinder-objects)
if(TARGET PolyHook_2)
    list(APPEND BYTEBINDER_INSTALLED_TARGETS PolyHook_2)
endif()
install(TARGETS ${BYTEBINDER_INSTALLED_TARGETS}
    EXPORT bytebinderTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
if(MSVC AND BYTEBINDER_BUILD_SHARED)
    install(FILES $<TARGET_PDB_FILE:bytebinder-shared> DESTINATION ${CMAKE_INSTALL_BINDIR} OPTIONAL)
endif()
install(FILES ${BYTEBINDER_PUBLIC_HEADERS}
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/bytebinder)

set(BYTEBINDER_LICENSE_DIRECTORY ${CMAKE_INSTALL_DATADIR}/licenses/bytebinder)
install(FILES LICENSE.md DESTINATION ${BYTEBINDER_LICENSE_DIRECTORY} RENAME bytebinder.md)
install(FILES ${BYTEBINDER_POLYHOOK_DIRECTORY}/asmjit/LICENSE.md DESTINATION ${BYTEBINDER_LICENSE_DIRECTORY} RENAME asmjit.md)
install(FILES ${BYTEBINDER_POLYHOOK_DIRECTORY}/asmtk/LICENSE.md DESTINATION ${BYTEBINDER_LICENSE_DIRECTORY} RENAME asmtk.md)
install(FILES ${BYTEBINDER_POLYHOOK_DIRECTORY}/zydis/LICENSE DESTINATION ${BYTEBINDER_LICENSE_DIRECTORY} RENAME Zydis.txt)
install(FILES ${BYTEBINDER_POLYHOOK_DIRECTORY}/zydis/dependencies/zycore/LICENSE DESTINATION ${BYTEBINDER_LICENSE_DIRECTORY} RENAME Zycore.txt)
if(TARGET PolyHook_2)
    install(FILES ${BYTEBINDER_POLYHOOK_DIRECTORY}/LICENSE DESTINATION ${BYTEBINDER_LICENSE_DIRECTORY} RENAME PolyHook.txt)
endif()

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/bytebinderConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

configure_file(bytebinderConfig.cmake.in ${CMAKE_CURRENT_BINARY_DIR}/bytebinderConfig.cmake COPYONLY)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/bytebinderConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/bytebinderConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/bytebinder)

install(EXPORT bytebinderTargets
    NAMESPACE bytebinder::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/bytebinder)

if(BYTEBINDER_BUILD_TESTS)
    enable_testing()
    include(FetchContent)
    FetchContent_Declare(
        Catch2
        GIT_REPOSITORY https://github.com/catchorg/Catch2.git
        GIT_TAG v3.6.0
    )
    FetchContent_MakeAvailable(Catch2)

    file(GLOB BYTEBINDER_TEST_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/*.cpp)
    add_executable(bytebinder-tests ${BYTEBINDER_TEST_SOURCES})
    target_include_directories(bytebinder-tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_compile_definitions(bytebinder-tests PRIVATE
        BYTEBINDER_EXPECTED_VERSION="${PROJECT_VERSION}")
    target_link_libraries(bytebinder-tests
        PRIVATE
            $<IF:$<TARGET_EXISTS:bytebinder-static>,bytebinder-static,bytebinder-shared>
            Catch2::Catch2WithMain)
    set_target_properties(bytebinder-tests PROPERTIES
        OUTPUT_NAME bytebinder_tests
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
    )

    if(BYTEBINDER_IS_APPLE_SILICON)
        # The debugger tests are skipped unless the program may debug its children.
        add_custom_command(TARGET bytebinder-tests POST_BUILD
            COMMAND codesign --force --sign - --entitlements
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/debugger_entitlements.plist $<TARGET_FILE:bytebinder-tests>
            VERBATIM)
    endif()

    include(CTest)
    include(Catch)
    catch_discover_tests(bytebinder-tests PROPERTIES SKIP_RETURN_CODE 4)
endif()

if(BYTEBINDER_BUILD_USAGE_EXAMPLES)
    add_subdirectory(docs/usage)
endif()
