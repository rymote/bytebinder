<div align="center">
    <a href="https://github.com/rymote/bytebinder"><img src="https://github.com/rymote/bytebinder/blob/master/.github/rymote-bytebinder-cover.png" alt="rymote/bytebinder" /></a>
</div>
<br />

<div align="center">
  bytebinder - Low-level memory manipulation and management library
</div>

<div align="center">
  <sub>
    Brought to you by 
    <a href="https://github.com/martonp96">@martonp96</a>,
    <a href="https://github.com/jovanivanovic">@jovanivanovic</a>,
    <a href="https://github.com/rymote">@rymote</a>
  </sub>
</div>

> [!CAUTION]
> ## Disclaimer
> 
> **Important Notice:**
> 
> **bytebinder** is provided as a tool for legitimate security research and educational purposes only. The authors of this library do not condone or support any use of this library for malicious or illegal activities. Users of **bytebinder** are solely responsible for compliance with all applicable laws and regulations.
> 
> ### Responsibility and Liability
> 
> - The authors and contributors of **bytebinder** are not responsible for any damages, data loss, or legal issues that may arise from the use or misuse of this library.
> - This software is provided "as is," without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and noninfringement.
> - In no event shall the authors or copyright holders be liable for any claim, damages, or other liability, whether in an action of contract, tort, or otherwise, arising from, out of, or in connection with the software or the use or other dealings in the software.
> 
> ### Intended Use
> 
> **bytebinder** is intended for:
> 
> - Security researchers conducting vulnerability assessments.
> - Educators teaching low-level programming and security concepts.
> - Developers creating debugging and testing tools.
> 
> ### Prohibited Use
> 
> **bytebinder** must not be used for:
> 
> - Unauthorized access to computer systems or networks.
> - Distribution of malware or malicious payloads.
> - Any other activities that violate applicable laws or regulations.
> 
> **By using bytebinder, you agree to this disclaimer and affirm that you understand the potential risks and legal implications associated with its use.**

## Features

- **In-process and out-of-process**: same `bb::mem` API drives the calling process or a remote PID via `bb::process::attach(pid)`.
- **Memory address handling**: fluent offset math, RIP-relative arithmetic, typed accessor-aware reads and writes (`read<T>`, `write<T>`, `read_bytes`, `write_bytes`).
- **Hooking and patching**: function detours (PolyHook 2.0 on x86, native on Apple silicon and Linux on arm64), `nop`/`ret`/`jmp`/`call` primitives, declarative `bb::static_hook` registrations, `bb::vmt` vtable patching.
- **Disassembly**: `mem.disasm(n)` returns Zydis-decoded `bb::instruction`s — works on local and remote memory.
- **Assembly**: `bb::assemble("mov eax, 1; ret", address)` turns text into machine code for x86, x86_64 and arm64, whatever the host is.
- **Text search**: `bb::find_text` finds text in UTF-8 and UTF-16 at once, with optional case folding, cancel and progress.
- **Code writing**: `bb::write_code` changes code that a process may be running, and restores the page protection.
- **Launching**: `bb::launch_process` starts a program, optionally held before its first instruction; `bb::find_entry_point` says where its own code begins.
- **Symbol resolution**: `process.resolve_symbol(name)` and `process.symbolize(addr)`: Linux ELF `.dynsym`/`.symtab` parser, Windows DbgHelp, macOS Mach-O `LC_SYMTAB` (including dyld shared cache images).
- **Memory scanning and pattern matching**: IDA-style signatures with chunked-read scanning for remote targets.
- **Progressive value scanning**: Cheat Engine-style `scan_session` with first scan (exact/range/unknown), next-scan predicates (changed/unchanged/increased/decreased/by delta), undo, a tolerance for floats, alignment and region/module filters, cancel flag and progress callback.
- **Reverse pointer scanning**: `pointer_scanner` builds a slot index and finds static-based `pointer_path`s that resolve to a volatile address and survive restarts; emitted paths feed straight into `resolve_chain`/`watch_chain`.
- **Process and thread enumeration**: `list_processes`/`find_processes_by_name` and `list_threads` across Windows, Linux, and macOS.
- **Debugger primitives**: `debugger` offers thread suspend/resume, integer and vector register read/write (`cpu_registers`, `vector_registers`), hardware watchpoints (`set_watchpoint`/`clear_watchpoint`, up to four slots), and an exception-wait loop (`attach`/`wait_for_event`/`continue_event`) that reports watchpoint hits with the faulting instruction: the core of "find what writes this address". A crash arrives as an `exception` event before the target handles it, with the address it tried to reach. Runs on x86/x86_64, on Linux on arm64, and on macOS on Apple silicon, where it can also step single instructions (`step_thread`).
- **Memory watching**: cancellable polling with RAII handles.
- **Foreign protection changes**: `ptrace`-injected `mprotect` on Linux x86_64, aarch64, and 32-bit ARM (with multi-thread freeze); `mach_vm_protect` on a `task_for_pid` port on macOS.
- **Robust error handling**: typed exceptions with `memory_error_code`.

### Platform support

| Platform | Status |
|---|---|
| Windows (MSVC, x64) | supported, exercised in CI |
| Linux (x86_64) | supported, exercised in CI (Debug + Release, ASan + UBSan) |
| Linux (arm64) | supported natively, with bytebinder's own hooks instead of PolyHook; CI job on the `ubuntu-24.04-arm` runner. The disassembler and the code scans read x86 only. |
| Linux (32-bit ARM) | no build: PolyHook has no hooks for it. CI only checks that the part that works on other processes compiles. |
| macOS (x86_64) | Mach VM + dyld accessors; CI job on the `macos-15-intel` runner. Hooks use PolyHook with bytebinder's own macOS part (`src/bb_polyhook_macos.cpp`), because the bundled one does not compile. A program with the hardened runtime needs `com.apple.security.cs.allow-unsigned-executable-memory` for hooks. Attaching to another process needs root or the `com.apple.security.cs.debugger` entitlement. |
| macOS (arm64) | supported natively, with bytebinder's own hooks instead of PolyHook; CI job on the `macos-15` runner. Attaching to another process needs root or the `com.apple.security.cs.debugger` entitlement. The disassembler and the code scans read x86 only. |

## Installation

> **Note**: On x86, function detours rely on PolyHook 2.0 and require a function with
> enough bytes to safely overwrite the prologue (typically ≥ 14 bytes on x64).
> Hooking very small leaf functions may fail with `Function too small to hook`.
> On arm64 one instruction is enough, see [Hooks on arm64](#hooks-on-arm64).

### Prerequisites

- CMake **3.28+**
- A C++20-capable compiler (MSVC 19.30+, GCC 12+, Clang 15+)
- Git (the build pulls in PolyHook 2.0 as a submodule)

### Build from source

```sh
git clone --recurse-submodules https://github.com/rymote/bytebinder.git
cd bytebinder
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

The build produces `bytebinder` static + shared libraries under `build/lib/`.
The Catch2 test runner builds as `bytebinder_tests`; run with
`ctest --test-dir build`.

### Build options

| Option | Default | Description |
|---|---|---|
| `BYTEBINDER_BUILD_STATIC` | `ON` | Build the static archive target. |
| `BYTEBINDER_BUILD_SHARED` | `ON` | Build the shared library target. |
| `BYTEBINDER_BUILD_TESTS` | `ON` (top-level) | Build the Catch2 test runner. |
| `BYTEBINDER_ENABLE_SANITIZERS` | `OFF` | Compile with AddressSanitizer + UBSan in Debug. |
| `BYTEBINDER_BUILD_USAGE_EXAMPLES` | `OFF` | Compile the programs in `docs/usage/` as smoke targets. |

### Consume from another CMake project

```cmake
find_package(bytebinder CONFIG REQUIRED)
target_link_libraries(my_target PRIVATE bytebinder::shared)  # or bytebinder::static
```

This works with an installed bytebinder (`cmake --install build --prefix <folder>`) and with a downloaded release zip.
Unpack the zip, then add its folder to `CMAKE_PREFIX_PATH`. Each zip is complete, with the headers, the libraries
bytebinder needs, and their licenses. It holds one variant, so link `bytebinder::static` or `bytebinder::shared` as its
name says. On Windows, also match Debug or Release.

Zip names are `bytebinder-<platform>-<version>-<release|debug>-<static|shared>.zip`, where the platform is `windows`,
`linux-x64`, `linux-arm64`, `macos-x64` or `macos-arm64`. CI builds and runs a small program with every zip (`tests/package`).

## Examples

Complete, compilable programs live in [`docs/usage/`](docs/usage) (read/write, remote attach, progressive value search, xrefs + hooking, memory dumps, vtable discovery, pointer chains, scan sessions, reverse pointer scanning, and find-what-writes). Configure with `-DBYTEBINDER_BUILD_USAGE_EXAMPLES=ON` to build them.

### Initialization, scan, and hook

```cpp
#include <bytebinder/bytebinder.h>

int main() {
    // Bind to the current process's main module. On Windows this calls
    // GetModuleHandleA(nullptr); on Linux it walks dl_iterate_phdr.
    bb::mem::init();

    // Find a function by signature (IDA-style; '?' is a wildcard nibble).
    bb::mem target = bb::mem::scan("48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC 20");

    using fn_t = int(*)(int);
    fn_t original = nullptr;
    auto handle = target.hook<fn_t>([](int value) {
        return original(value) + 1;
    }, &original);

    // ... do work ...

    handle.unhook();        // remove this hook
    bb::mem::unhook_all();  // or remove every hook installed via bytebinder
}
```

### Reading and writing typed values

```cpp
#include <bytebinder/bytebinder.h>

int main() {
    auto current_process = bb::process::current();
    auto address = current_process.at(reinterpret_cast<uintptr_t>(&some_global));
    int32_t value = address.read<int32_t>();
    address.write<int32_t>(value + 1);
}
```

### Reading strings across page boundaries

```cpp
auto target = bb::process::attach(target_pid);
auto label = target.at(some_address).read_cstring(/*max=*/256);
if (label.has_value()) std::printf("name: %s\n", label->c_str());
```

### Multi-match pattern scanning with cancel + progress

```cpp
std::atomic<bool> cancel_flag{false};
auto target = bb::process::current();
auto result = target.scan_all(
    "DE AD BE EF",
    /*module=*/std::nullopt,
    /*max=*/0,
    &cancel_flag,
    [](const bb::pattern::scan_progress& progress) {
        std::printf("progress: %zu / %zu bytes, %zu hits\n",
                    progress.bytes_scanned, progress.bytes_total,
                    progress.matches_so_far);
    });
std::printf("found %zu matches\n", result.matches.size());
```

### Plain byte-array scan

```cpp
const uint8_t needle[] = {0x55, 0x48, 0x89, 0xE5};
auto hit = bb::process::current().find_bytes({needle, sizeof(needle)});
if (hit.valid()) std::printf("hit at 0x%lx\n", hit.address);
```

### Typed value scans

```cpp
auto target = bb::process::attach(target_pid);

// Find every int32 == 42.
auto exact_hits = target.scan_value<int32_t>(42);

// Float epsilon match.
auto nearly_one_point_five = target.scan_value_in_range<float>(1.49f, 1.51f);

// Bitmask: low byte == 0x80.
auto low_byte_eight_zero = target.scan_value_with_mask<uint32_t>(0x80, 0xFF);
```

### Finding cross-references to a function

```cpp
auto target = bb::process::current();
auto target_address = reinterpret_cast<uintptr_t>(&suspicious_function);
auto xrefs = target.find_xrefs(target_address);
for (const auto& reference : xrefs) {
    std::printf("xref: 0x%lx (kind=%d)\n",
                reference.instruction_address, static_cast<int>(reference.kind));
}
```

### Listing the functions in a module

```cpp
auto target = bb::process::current();
auto modules = target.modules();
for (const auto& function : target.find_functions(modules.front().name)) {
    std::printf("function at 0x%lx, %zu bytes\n", function.address, function.size);
}
```

On an x64 PE module this reads the exception directory, then adds direct call and tail jump targets to find leaf functions. Other modules fall back to `find_prologues`, a heuristic that guesses from bytes and can both miss functions and flag code that only looks like a start.

### Locating vtables and string tables

```cpp
auto target = bb::process::current();
auto vtables = target.find_vtables(/*module=*/std::nullopt, /*min_entries=*/4);
for (const auto& candidate : vtables) {
    std::printf("vtable at 0x%lx with %zu entries\n",
                candidate.address, candidate.entries.size());
}

auto strings = target.find_string_tables(std::nullopt, /*min_length=*/24);
std::printf("found %zu string tables\n", strings.size());
```

### Snapshotting process memory

```cpp
bb::memory_dump_options options;
options.include_anonymous_mappings = true;
auto result = bb::process::current().dump_memory("./mem-snapshot", options);
std::printf("dumped %zu regions, %zu bytes total. Manifest: %s\n",
            result.regions_dumped, result.total_bytes_written,
            result.manifest_path.string().c_str());
```

### Walking a deep pointer chain

```cpp
auto target = bb::process::attach(target_pid);
std::array<bb::chain_step, 4> steps{{
    {0x20, true},
    {0xC10, true},
    {0x78, true},
    {0x1B0, false},   // leaf field — no deref
}};
auto resolution = target.resolve_chain(module_base, steps);
if (resolution.address.has_value()) {
    auto value = target.at(*resolution.address).read<uint32_t>();
} else {
    std::printf("chain broke at step %zu while reading 0x%lx\n",
                resolution.failed_at_step, resolution.partial_walk_addr);
}
```

### Reading a typed value at the end of a chain

```cpp
auto target = bb::process::attach(target_pid);
auto health = target.read_chain<uint32_t>(module_base, steps);
if (health.has_value()) std::printf("health = %u\n", *health);
```

### Finding pointers to a known address

```cpp
auto target = bb::process::attach(target_pid);
auto holders = target.find_pointers_to(known_struct_address);
std::printf("%zu writable slots hold a pointer to 0x%lx\n",
            holders.size(), known_struct_address);
```

### Watching a chain across leaf reallocation

```cpp
auto target = bb::process::attach(target_pid);
auto handle = target.watch_chain(
    module_base, steps,
    [](uintptr_t resolved) {
        std::printf("chain now resolves to 0x%lx\n", resolved);
    },
    std::chrono::milliseconds{50});
// keep handle alive for as long as you want callbacks; ~handle stops the worker.
```

### Progressive value scanning (scan session)

```cpp
bb::scan_session session(bb::process::current(), bb::scan_value_type::int32);

session.first_scan(bb::scan_constraint::equals<int32_t>(100));   // exact
// value drops, then settles at 80:
session.next_scan(bb::scan_constraint::decreased());
session.next_scan(bb::scan_constraint::equals<int32_t>(80));

for (const auto& match : session.results()) {
    std::printf("candidate at 0x%zx\n", static_cast<size_t>(match.address));
}
session.undo();   // back to the previous survivor set
```

First scan can be exact, a range (`between`), or `first_scan_unknown()` (keep
everything, so later next-scans compare against the recorded value). Set
alignment, a protection/module filter, a cancel flag, or a progress callback
before scanning.

### Reverse pointer scanning

```cpp
bb::pointer_scanner scanner(bb::process::attach(target_pid));

bb::pointer_scan_options options;
options.max_depth = 4;
options.max_offset = 0x400;

for (const auto& path : scanner.find_paths(volatile_leaf_address, options)) {
    // path.base is a static (module-relative) address; path.offsets is the walk.
    auto resolution = scanner.target_process().resolve_chain(path.base, path.to_chain_steps());
    // resolution.address == volatile_leaf_address
}
```

### Find what writes an address (debugger watchpoints)

```cpp
bb::debugger debug_session(target_pid);
debug_session.attach();

const bb::watchpoint point{address, 8, bb::watchpoint_condition::write};
for (const auto& thread : debug_session.threads()) {
    debug_session.set_watchpoint(thread.thread_id, /*slot=*/0, point);
}

// On Linux the target is left stopped after attach; kick it off first with
// continue_event(). On Windows and macOS the first event arrives from wait.
while (auto event = debug_session.wait_for_event(/*timeout_ms=*/5000)) {
    if (event->kind == bb::debug_event_kind::watchpoint_hit) {
        std::printf("written by instruction at 0x%zx\n",
                    static_cast<size_t>(event->registers.instruction_pointer));
    }
    debug_session.continue_event(*event, /*handled=*/true);
}
```

`debugger` also exposes `suspend_thread`/`resume_thread` and
`read_registers`/`write_registers`, and `read_vector_registers`/`write_vector_registers` for
floating-point and vector values. Hardware watchpoints and the event loop use
the CPU debug registers on x86/x86_64 and on arm64; attaching to another process needs the
same privileges as any debugger (a parent always qualifies; otherwise
`yama.ptrace_scope`/`CAP_SYS_PTRACE` on Linux, or root / the debugger
entitlement on macOS). The event loops for Windows, Linux and macOS on arm64
are exercised end-to-end in the test suite; the one for macOS on Intel is
compile-verified. The arm64 tests on macOS debug another process, so the build signs the
test program with `com.apple.security.cs.debugger` and
`com.apple.security.get-task-allow`; they are skipped where macOS still refuses.

On macOS on arm64 the debugger can step over a software breakpoint of your own:

```cpp
const std::vector<uint8_t> breakpoint_code = bb::assemble("brk #0", address, bb::instruction_set::arm64);
const auto original = target.at(address).read_bytes(breakpoint_code.size());
bb::write_code(target, address, breakpoint_code);

// On a breakpoint_hit at that address:
bb::write_code(target, address, original);
debug_session.step_thread(event->thread_id);
debug_session.continue_at_breakpoint(*event);
// The next single_step event is the moment to write breakpoint_code again.
```

### Capturing diagnostic logs

```cpp
bb::set_log_sink([](bb::log_level level, std::string_view message) {
    std::fprintf(stderr, "[bytebinder %d] %.*s\n",
                 static_cast<int>(level), int(message.size()), message.data());
});
```

### Resolving multiple symbols at once

```cpp
std::array<std::string_view, 3> needed{"memcpy", "memmove", "memset"};
auto results = bb::process::current().resolve_symbols(needed);
for (size_t index = 0; index < needed.size(); ++index) {
    if (results[index].has_value()) {
        std::printf("%-10s -> 0x%lx\n",
                    std::string(needed[index]).c_str(), results[index]->address);
    }
}
```

### Watching for memory changes

```cpp
auto watch = bb::mem(some_address).watch(
    sizeof(int),
    []{ std::cout << "value changed!\n"; },
    std::chrono::milliseconds{50});

// keep `watch` alive for as long as you want callbacks; its destructor stops
// the worker thread cleanly. Call `watch.stop()` to cancel earlier.
```

### Out-of-process: attach to another PID

```cpp
#include <bytebinder/bytebinder.h>

int main(int argc, char** argv) {
    auto target = bb::process::attach(std::stoul(argv[1]));

    for (auto& loaded : target.modules()) {
        std::printf("%-40s 0x%lx (%zu bytes)\n",
                    loaded.name.c_str(), loaded.base, loaded.size);
    }

    bb::mem hit = target.scan("DE AD BE EF ?? ?? CA FE", "libgame.so");
    if (hit.valid()) {
        const auto first_eight = hit.read_bytes(8);
        const uint32_t marker  = hit.read<uint32_t>(/*offset=*/16);
        // mutate it
        target.at(hit.address + 16).write<uint32_t>(0xCAFEBEEF);
    }
}
```

Backed by `Read/WriteProcessMemory` + `VirtualQueryEx` on Windows and
`process_vm_readv/writev` + `/proc/<pid>/maps` on Linux.

**What's local-only**: `mem::hook<T>`, `mem::set_call`, `mem::assemble`,
`mem::alloc`, and `mem::alloc_near` operate on the calling process and throw
`memory_operation_exception(INVALID_OPERATION)` if invoked through a
remote-bound `mem`. Use `mem::read<T>` / `mem::read_bytes` /
`mem::write<T>` / `mem::write_bytes` for cross-process I/O — they go through
the bound accessor and work for both local and remote.

**Linux note**: `remote_accessor::set_protection` is implemented via
`ptrace` + an injected `mprotect` syscall on **x86_64**, **aarch64**, and
**32-bit ARM** (both ARM and Thumb modes). The flow:

1. Walk `/proc/<pid>/task/` and `PTRACE_ATTACH` every thread, retrying until
   no new TIDs appear (handles thread creation racing the freeze).
2. On the leader thread: save the GPR set + 8 bytes at the program counter,
   overlay the architecture's syscall instruction (`0F 05` x86_64,
   `D4 00 00 01` aarch64, `EF 00 00 00` ARM, `DF 00` Thumb), set the syscall
   args (`rax/rdi/rsi/rdx`, `x8/x0/x1/x2`, or `r7/r0/r1/r2`),
   `PTRACE_SINGLESTEP`, read the result.
3. Restore bytes + registers and `PTRACE_DETACH` every thread.

The target must be `ptrace`-attachable: a parent always qualifies; otherwise
`yama.ptrace_scope` and `CAP_SYS_PTRACE` apply. The x86_64 + multi-thread
and aarch64 paths are exercised end-to-end in CI; the arm path is only
syntax-checked under a cross-compiler (`crossbuild-essential-armhf`) and needs
real hardware or a QEMU runner for live verification. Reads, writes, region enumeration, and scanning never
need ptrace.

### Disassembly

```cpp
bb::mem entry_point = bb::mem(reinterpret_cast<void*>(&some_function));
for (const auto& decoded : entry_point.disasm(/*max_instructions=*/8)) {
    std::printf("0x%lx  %-40s  ; %zu bytes\n",
                decoded.address, decoded.text.c_str(), decoded.length);
}
```

Backed by Zydis. Decoder mode is x86_64 on 64-bit hosts, x86 on 32-bit hosts.
Reads the bytes through the bound accessor, so it works equally for an
in-process pointer or a `bb::process::attach(pid).at(addr)` remote view.

### Assembling and patching code

```cpp
auto target = bb::process::attach(target_process_id);
const auto code = bb::assemble("xor eax, eax; ret", function_address, bb::instruction_set::x86_64);
bb::write_code(target, function_address, code);
```

Statements are separated by a line break or a semicolon. x86 uses Intel syntax, arm64 the syntax of
ARM's manuals. Branch targets are absolute addresses, so the result is only valid at the address given.
A statement that is not valid throws `ASSEMBLY_FAILED` with a message that names it.

### Finding text

```cpp
bb::text_search_options options;
options.matches_case = false;
options.module_name = "game.exe";
for (const auto& match : bb::find_text(target, "game over", options).matches) {
    std::printf("0x%lx\n", match.address);
}
```

### Starting a program under control

```cpp
bb::launch_options options;
options.executable = "/opt/tools/server";
options.arguments = {"--port", "8080"};
options.starts_suspended = true;

const auto launched = bb::launch_process(options);
auto target = bb::process::attach(launched.process_id);
const auto entry_point = bb::find_entry_point(target);
bb::resume_launched(launched);
```

### Hooks on arm64

On Apple silicon and on Linux on arm64, `mem::hook`, `unhook` and the write helpers have the same interface as on x86.
What differs:

- **A hook replaces one instruction** with a branch to a small stub nearby. It is swapped in one step, so other
  threads can keep running the function. Without free memory within 128 MiB, as for most system functions on macOS, the first
  four instructions become a longer jump. All other threads are then paused for a moment.
- **Some functions are refused** with a `memory_operation_exception` instead of being broken: a loop that starts with
  the function's first instruction, and, for the longer jump, functions that are too short, call another function or
  are branched back into within those four instructions.
- **Hooks of one function stack** and can be removed in any order.
- **Instructions take 4 bytes.** `nop` needs a multiple of 4, `jmp` writes 16 bytes and changes `x17`, and `call`
  reaches 128 MiB. `mem::assemble` takes an `asmjit::a64::Assembler`.

Only on macOS:

- **The hardened runtime needs an entitlement.** A program signed with it can only be hooked from inside with
  `com.apple.security.cs.allow-unsigned-executable-memory`. Without it `hook` throws, because macOS would end the
  program.
- **Memory is never writable and executable at once.** Memory from `mem::alloc` and `mem::alloc_near` becomes
  executable with `mem::make_executable`. `write`, `nop`, `ret`, `jmp`, `call` and `write_code` can still change it
  afterwards, and code in general. `scoped_unlock` refuses code.

Only on Linux:

- **Pausing threads uses a signal**, the highest real-time signal that nothing handles. It can end a blocking system
  call early with `EINTR`. `hook` throws when a thread blocks all signals. Only the longer jump needs this.
- **Changed pages lose branch target identification.** Programs built with `-mbranch-protection` only allow indirect
  calls to land on marked instructions, and a hook may replace one. For the longer jump this applies to all code of the
  module.
- **Code pages are writable for a moment.** SELinux rules or systemd's `MemoryDenyWriteExecute` that forbid this make
  `hook` throw.

### vtable hooking

```cpp
bb::vmt vtable_view(reinterpret_cast<uintptr_t>(my_object));
auto handle = vtable_view.hook(/*index=*/3, reinterpret_cast<void*>(&my_detour));

// ... later ...
handle.unhook();   // restores the original entry
```

The patch is process-wide: every instance sharing the vtable observes the
detour. To isolate one instance, copy the vtable first and rebind the
object's vtable pointer (application-specific, not provided here).

### Symbol resolution

```cpp
auto current_process = bb::process::current();

if (auto resolved = current_process.resolve_symbol("memcpy")) {
    std::printf("memcpy lives at 0x%lx (in %s)\n",
                resolved->address, resolved->module_name.c_str());
}

if (auto symbolized = current_process.symbolize(some_address)) {
    std::printf("0x%lx -> %s+%zu\n",
                some_address, symbolized->symbol.name.c_str(),
                symbolized->offset_from_start);
}
```

On **Linux**, parses each loaded module's ELF `.dynsym` and `.symtab`
directly from disk (no `libelf` dependency). Stripped binaries only expose
dynamic symbols. Tables are cached per module path. Functions that glibc
chooses when a program starts, such as `memcpy` on arm64, are not found.

On **Windows**, uses DbgHelp's `SymFromName` / `SymFromAddr`. Non-exported
symbols require PDB availability for the loaded module. Currently
local-only (remote-process Windows symbols would need to share the
`OpenProcess` HANDLE with DbgHelp; tracked separately).

### Declarative pattern-bound hooks

```cpp
static int my_detour(int value);
static bb::static_hook<int, int> patched_func("E8 ? ? ? ? 8B C8", my_detour);

int main() {
    bb::mem::init();
    bb::run_init_funcs();   // resolves and installs every static_* registration
    return patched_func(42);
}
```

## API reference

The full surface is documented inline in `include/`. The summary below is a navigation aid. Every public type also lives in its own header named after it (for example `bb_xref.h`, `bb_chain_step.h`, `bb_hook_handle.h`); the feature headers listed here include those, so existing includes keep working.

### Headers at a glance

| Header | Public surface |
|---|---|
| `bytebinder.h` | umbrella header (single include) |
| `bb_process.h` | `process`, `process::module_section`, `process::scan_result` |
| `bb_mem.h` | `mem`, `hook_handle`, `watch_handle` |
| `bb_memory_accessor.h` | `memory_accessor`, `protection` namespace, `region_info`, `module_info` |
| `bb_local_accessor.h`, `bb_remote_accessor.h` | concrete accessors |
| `bb_pattern.h` | `pattern`, `parse_ida_pattern`, `pattern::scan_progress` |
| `bb_pointer_chain.h` | `chain_step`, `chain_resolution`, `process::resolve_chain`, `read_chain`, `find_pointers_to`, `watch_chain` |
| `bb_typed_scan.h` | `process::scan_value`, `scan_value_in_range`, `scan_value_with_mask` |
| `bb_scan_session.h` | `scan_session`, `scan_session_progress` (+ `bb_scan_value_type.h`, `bb_scan_compare.h`, `bb_scan_constraint.h`, `bb_scan_match.h`) |
| `bb_pointer_scanner.h` | `pointer_scanner`, `pointer_path`, `pointer_scan_options` |
| `bb_process_enumeration.h` | `process_entry`, `list_processes`, `find_processes_by_name` |
| `bb_thread_enumeration.h` | `thread_entry`, `list_threads`, `list_current_process_threads` |
| `bb_debugger.h` | `debugger`, `cpu_registers`, `vector_registers`, `watchpoint`, `watchpoint_condition`, `debug_event`, `debug_event_kind`, `debug_register_encoding` |
| `bb_code_scan.h` | `xref`, `xref_kind`, `function_entry`, `function_source`, `instruction_pattern_element`, `find_xrefs`, `find_functions`, `find_prologues`, `find_instruction_pattern` |
| `bb_heuristics.h` | `vtable_candidate`, `string_table_run`, `find_vtables`, `find_string_tables` |
| `bb_dump.h` | `memory_dump_options`, `memory_dump_result`, `dump_memory` |
| `bb_symbols.h` | `symbol_info`, `symbolize_result` |
| `bb_disasm.h` | `instruction`, `resolve_rip_relative` |
| `bb_assembler.h` | `assemble` (+ `bb_instruction_set.h`) |
| `bb_code_writer.h` | `write_code` |
| `bb_text_search.h` | `find_text` (+ `bb_text_search_options.h`, `bb_text_search_result.h`, `bb_text_search_progress.h`, `bb_text_match.h`, `bb_text_encoding.h`) |
| `bb_process_launch.h` | `launch_process`, `resume_launched`, `terminate_process`, `find_entry_point` (+ `bb_launch_options.h`, `bb_launched_process.h`) |
| `bb_vmt.h` | `vmt`, `vmt_handle` |
| `bb_scoped_unlock.h` | `scoped_unlock` |
| `bb_log_sink.h` | `log_level`, `log_sink`, `set_log_sink` |
| `bb_version.h` | `bytebinder_version()`, `bytebinder_abi_revision()` |
| `bb_init_system.h` | `static_mem`, `static_func`, `static_hook`, `init_func`, `run_init_funcs` |
| `bb_memory_exceptions.h` | `memory_operation_exception`, `memory_error_code` |

### `bb::process`

Handle to the current process or a remote PID. Owns a `memory_accessor`.

| Method | Returns | Local? | Notes |
|---|---|---|---|
| `process::current()` | `process` | local | Binds to the calling process. |
| `process::attach(pid)` | `process` | remote | Opens the target via OS primitives. |
| `id()` | `optional<uint32_t>` | both | Process ID, if any. |
| `alive()` | `bool` | both | False once a remote target exits. |
| `at(address)` | `mem` | both | Bind a `mem` to this process at `address`. |
| `regions()` | `vector<region_info>` | both | All committed regions. |
| `regions(req, forbidden=0)` | `vector<region_info>` | both | Filtered by protection bits. |
| `modules()` | `vector<module_info>` | both | Loaded modules with base + size. |
| `find_module(name)` | `optional<module_info>` | both | Match by basename or full path. |
| `module_sections(module)` | `vector<module_section>` | both | Parses PE/ELF section table. Cached per module path. |
| `is_readable(addr, len=0)` | `bool` | both | Range fully covered by readable regions. |
| `is_writable(addr, len=0)` | `bool` | both | Range fully covered by writable regions. |
| `scan(pattern, module={})` | `mem` | both | First-match. Throws if module not found. |
| `scan_all(pattern, module={}, max=10000)` | `scan_result` | both | All matches up to `max` (0 = unlimited). |
| `scan_all(pattern, module, max, cancel*, on_progress)` | `scan_result` | both | Cancellable + progress callback per 64 KiB window. |
| `resolve_symbol(name, module={})` | `optional<symbol_info>` | Linux: both, Windows: local | DbgHelp on Windows; ELF .dynsym/.symtab on Linux. |
| `resolve_symbols(span<name>, module={})` | `vector<optional<symbol_info>>` | same | Single table parse per module. |
| `symbolize(address)` | `optional<symbolize_result>` | same | Symbol + offset_from_start. |
| `resolve_chain(base, steps)` | `chain_resolution` | both | Stateless walker. Diagnostics on failure. |
| `read_chain<T>(base, steps)` | `optional<T>` | both | resolve_chain + typed read. |
| `find_pointers_to(target, ...)` | `vector<uintptr_t>` | both | Pointer-aligned scan, writable-data default. |
| `watch_chain(base, steps, on_resolve, interval)` | `watch_handle` | both | Re-walk + cache; fires on changed final addr. |

Thread safety: all const methods are safe to call concurrently from multiple threads on the same `process` instance.

### `bb::mem`

Fluent wrapper over a `(uintptr_t address, memory_accessor*)` pair.

| Method | Returns | Local? | Notes |
|---|---|---|---|
| `add(offset)` | `mem` | both | Pure arithmetic. |
| `rip(offset=3)` | `mem` | both | Resolves x86-64 RIP-relative displacement via the bound accessor. |
| `get<T>(offset=0)` | `T` (pointer-shaped) | local-only | Returns a typed pointer; throws `INVALID_OPERATION` for remote. |
| `read<T>(offset=0)` | `T` | both | Typed read via accessor. |
| `read_bytes(size, offset=0)` | `vector<uint8_t>` | both | Resizes to actual bytes read. |
| `read_cstring(max=4096)` | `optional<string>` | both | Stops at NUL. |
| `read_wstring(max=4096)` | `optional<u16string>` | both | UTF-16, stops at NUL. |
| `set<T>(value)` / `write<T>(value, offset=0)` | `void` | both | Typed write via accessor. |
| `write_bytes(span, offset=0)` | `void` | both | |
| `nop(size)` | `void` | local-only | Fills with no-operation instructions. On arm64 a multiple of 4. Honors dry-run. |
| `ret()` | `void` | local-only | Writes a return instruction. Honors dry-run. |
| `jmp(function)` | `mem` | local-only | Absolute jump: 12 bytes on x86_64, 7 on x86, 16 on arm64. |
| `call(function)` | `void` | local-only | Relative call. On arm64 within 128 MiB. |
| `set_call(target)` | `void` | local-only | Makes the call at this address go to `target`, at any distance. |
| `hook<T>(detour, original_out=nullptr)` | `hook_handle` | local-only | Function detour. If there is a call at this address (`E8`, or `bl` on arm64), that call is redirected instead. |
| `compare(buffer, size)` | `bool` | both | |
| `find(buffer, size)` | `mem` | both | First occurrence within `mem::storage`. |
| `dump(out, size)` | `void` | both | Hex dump for debugging. |
| `watch(size, cb, interval=1s)` | `watch_handle` | local-only | RAII polling. |
| `disasm(max_instr, max_bytes=1024)` | `vector<instruction>` | both | Zydis-decoded; reads via accessor. |
| `disasm_one()` | `optional<instruction>` | both | |
| `mem::scan(pattern)` (static) | `mem` | local-only | Scans `mem::storage`. Use `process::scan` for remote. |
| `mem::alloc(size)` (static) | `mem` | local-only | Bump-allocates from the bytebinder heap. |
| `mem::alloc_near(target, size)` (static) | `mem` | local-only | Within ±2 GiB of `target`. |
| `mem::make_executable(region, size)` (static) | `void` | local-only | W^X flip. |
| `mem::assemble(asm_function)` (static) | `mem` | local-only | AsmJit-backed code generation. |

### `bb::memory_accessor`

Abstract base. Implementations: `bb::local_accessor`, `bb::remote_accessor`.

| Method | Returns | Notes |
|---|---|---|
| `is_local()` | `bool` | |
| `process_id()` | `optional<uint32_t>` | |
| `read(addr, dst, n)` | `size_t` | Returns bytes actually read; partial on permission gap. |
| `write(addr, src, n)` | `size_t` | Local accessor temporarily flips page protection. |
| `read_protection(addr)` | `int` (posix bits) | |
| `set_protection(addr, n, new)` | `int` (previous) | Linux remote uses ptrace + injected `mprotect`. |
| `regions()` | `vector<region_info>` | |
| `modules()` | `vector<module_info>` | |
| `find_module(name)` | `optional<module_info>` | Helper on the base class. |

Thread safety: `read`, `regions`, `modules`, `read_protection` are safe to call concurrently. `write` and `set_protection` need external serialization on overlapping pages.

### `bb::pattern`

IDA-style signature matcher.

| Method | Returns | Notes |
|---|---|---|
| `parse_ida_pattern(text)` (free) | `pattern` | `?` and `??` are wildcard nibbles. |
| `scan()` | `uintptr_t` | Scans `mem::storage`. |
| `scan(accessor, base, size)` | `uintptr_t` | First match in a range. |
| `scan_all(accessor, base, size, max, on_match)` | `size_t` (matches reported) | `on_match` returning false stops early. `max=0` is unlimited. |
| `scan_all(accessor, base, size, max, on_match, cancel*, on_progress)` | `size_t` | Cancellable + progress callback per 64 KiB. |

### `bb::vmt` / `bb::vmt_handle`

Read and patch vtable entries on objects with a reversible handle.

| Method | Returns | Notes |
|---|---|---|
| `vmt(object_address)` | `vmt` | Reads `*object_address` to get the vtable. |
| `hook(index, target)` | `vmt_handle` | Patches `vtable[index]`. |
| `vmt_handle::unhook()` | `bool` | Restores the original entry. |

### Free functions and helper types

| Symbol | Purpose |
|---|---|
| `bb::parse_ida_pattern(text)` | Build a `pattern` from an IDA-style hex string. |
| `bb::set_log_sink(sink)` | Install (or clear with `{}`) a process-wide log callback. |
| `bb::log_level` | `debug` / `info` / `warn` / `error`. |
| `bb::run_init_funcs()` | Resolve and install every `static_*` registration. |
| `bytebinder_version()` | Semantic version string of the linked build. |
| `bytebinder_abi_revision()` | Monotonic ABI revision; check at dlopen time. |
| `bb::region_info` | `{base, size, protection, mapped_path}`. |
| `bb::module_info` | `{name, path, base, size}`. |
| `bb::process::module_section` | `{name, base, size, protection}` from PE/ELF section table. |
| `bb::symbol_info` | `{name, module_name, address, size}`. |
| `bb::symbolize_result` | `{symbol, offset_from_start}`. |
| `bb::process::scan_result` | `{matches, regions_scanned, regions_skipped, bytes_scanned}`. |
| `bb::pattern::scan_progress` | `{bytes_scanned, bytes_total, matches_so_far}`. |
| `bb::instruction` | `{address, length, mnemonic, text, bytes}` decoded by Zydis. |
| `bb::scoped_unlock` | RAII page-protection flip. |
| `bb::hook_handle`, `bb::watch_handle` | RAII cancellation handles. |

### Errors

`bb::memory_operation_exception` is thrown by every primitive on failure and carries a `bb::memory_error_code` enum value (`READ_FAILED`, `WRITE_FAILED`, `PROTECTION_CHANGE_FAILED`, `HOOK_INSTALLATION_FAILED`, `PATTERN_MATCH_FAILED`, `MODULE_INFO_RETRIEVAL_FAILED`, `INVALID_OPERATION`). For diagnostic breadcrumbs at OS-error sites, install a `bb::log_sink`.

### Dry-run mode

`bb::mem::set_dry_run(true)` causes the patch primitives (`nop`, `ret`, `jmp`,
`call`, `set_call`) to skip their writes. Useful for unit-testing call sites
without mutating real code. (The legacy aliases `set_debug` / `is_debug` are
deprecated.)
