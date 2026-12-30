/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#include "bb_version.h"

#ifndef BYTEBINDER_VERSION_STRING
#define BYTEBINDER_VERSION_STRING "0.0.0"
#endif

namespace {
    // Bump whenever any exported struct/class layout changes.
    // Revision 1: baseline (mem, process, memory_accessor, region_info,
    //             module_info, symbol_info, symbolize_result, scan_result,
    //             module_section, instruction, pattern, log_sink).
    // Revision 2: v0.3 additions (xref, instruction_pattern_element,
    //             vtable_candidate, string_table_run, memory_dump_options,
    //             memory_dump_result, chain_step, chain_resolution) and the
    //             new process member functions that use them.
    // Revision 3: assemble, write_code, find_text and launch_process with the
    //             option and result types they use. debugger gained stepping and
    //             macOS arm64 support, and cpu_registers holds X0..X30 on arm64.
    //             The headers no longer include PolyHook.
    // Revision 4: debug_event reports accessed_address, scan_constraint has a
    //             float tolerance, and scan_session keeps its results and a
    //             longer undo history in shared result sets. debugger reads
    //             and writes vector registers.
    constexpr uint32_t kAbiRevision = 4;
}

extern "C" const char* bytebinder_version(void) {
    return BYTEBINDER_VERSION_STRING;
}

extern "C" uint32_t bytebinder_abi_revision(void) {
    return kAbiRevision;
}
