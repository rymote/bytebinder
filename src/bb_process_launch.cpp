/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#include "bb_process_launch.h"
#include "bb_memory_operation_exception.h"
#include "bb_process.h"

#include <cstring>
#include <map>
#include <string>
#include <system_error>
#include <thread>

#if defined(_WIN32)
    #include <windows.h>
    #include <winternl.h>
#else
    #include <cerrno>
    #include <csignal>
    #include <fcntl.h>
    #include <sys/wait.h>
    #include <unistd.h>
    #if defined(__APPLE__)
        #include <crt_externs.h>
        #include <mach-o/loader.h>
        #include <spawn.h>
    #else
        #include <elf.h>
        #include <fstream>
        #include <link.h>
        #include <sys/ptrace.h>
    #endif
#endif

namespace bytebinder {
    namespace {
        [[noreturn]] void fail(const std::string& reason) {
            throw memory_operation_exception(reason, memory_error_code::INVALID_OPERATION);
        }

        void check_options(const launch_options& options) {
            std::error_code error;
            if (!std::filesystem::is_regular_file(options.executable, error)) fail("There is no program at \"" + options.executable.string() + "\".");
            if (!options.working_directory.empty() && !std::filesystem::is_directory(options.working_directory, error)) {
                fail("There is no folder at \"" + options.working_directory.string() + "\".");
            }
            for (const auto& [name, value] : options.environment) {
                if (name.empty() || name.find('=') != std::string::npos) fail("\"" + name + "\" is not a name an environment variable can have.");
            }
        }

#if defined(_WIN32)
        std::wstring to_wide(const std::string& text) {
            if (text.empty()) return {};
            const int length = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
            std::wstring result(static_cast<size_t>(length), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(), length);
            return result;
        }

        // The reverse of how CommandLineToArgvW and the C runtime split a command line.
        void append_quoted(std::wstring& command_line, const std::wstring& argument) {
            if (!command_line.empty()) command_line.push_back(L' ');
            // cmd.exe does not read its own arguments this way, so quotes only go where they are needed.
            if (!argument.empty() && argument.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
                command_line += argument;
                return;
            }
            command_line.push_back(L'"');
            size_t backslashes = 0;
            for (const wchar_t character : argument) {
                if (character == L'\\') {
                    ++backslashes;
                    continue;
                }
                command_line.append(character == L'"' ? backslashes * 2 + 1 : backslashes, L'\\');
                backslashes = 0;
                command_line.push_back(character);
            }
            command_line.append(backslashes * 2, L'\\');
            command_line.push_back(L'"');
        }

        struct ignores_case {
            bool operator()(const std::wstring& left, const std::wstring& right) const { return _wcsicmp(left.c_str(), right.c_str()) < 0; }
        };

        std::wstring environment_block(const launch_options& options) {
            std::map<std::wstring, std::wstring, ignores_case> variables;
            wchar_t* const current = GetEnvironmentStringsW();
            for (const wchar_t* entry = current; entry != nullptr && *entry != L'\0'; entry += wcslen(entry) + 1) {
                const std::wstring text(entry);
                // Names such as "=C:" start with the separator.
                const size_t separator = text.find(L'=', 1);
                if (separator != std::wstring::npos) variables[text.substr(0, separator)] = text.substr(separator + 1);
            }
            FreeEnvironmentStringsW(current);
            for (const auto& [name, value] : options.environment) variables[to_wide(name)] = to_wide(value);
            std::wstring block;
            for (const auto& [name, value] : variables) {
                block += name + L"=" + value;
                block.push_back(L'\0');
            }
            block.push_back(L'\0');
            return block;
        }
#else
        char** current_environment() {
    #if defined(__APPLE__)
            return *_NSGetEnviron();
    #else
            return environ;
    #endif
        }

        std::vector<std::string> environment_entries(const launch_options& options) {
            std::map<std::string, std::string> variables;
            for (char** entry = current_environment(); entry != nullptr && *entry != nullptr; ++entry) {
                const std::string text(*entry);
                const size_t separator = text.find('=');
                if (separator != std::string::npos) variables[text.substr(0, separator)] = text.substr(separator + 1);
            }
            for (const auto& [name, value] : options.environment) variables[name] = value;
            std::vector<std::string> entries;
            for (const auto& [name, value] : variables) entries.push_back(name + "=" + value);
            return entries;
        }

        std::vector<char*> pointers_to(std::vector<std::string>& texts) {
            std::vector<char*> pointers;
            for (auto& text : texts) pointers.push_back(text.data());
            pointers.push_back(nullptr);
            return pointers;
        }

        // An exited child would otherwise stay in the process table and look alive.
        void collect_when_it_exits(pid_t process_id) {
            std::thread([process_id] {
                int status = 0;
                while (waitpid(process_id, &status, 0) < 0 && errno == EINTR) {}
            }).detach();
        }
#endif
    }

    launched_process launch_process(const launch_options& options) {
        check_options(options);
        launched_process launched;
#if defined(_WIN32)
        std::wstring command_line;
        append_quoted(command_line, options.executable.wstring());
        for (const auto& argument : options.arguments) append_quoted(command_line, to_wide(argument));
        std::wstring environment = environment_block(options);
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION information{};
        const DWORD flags = CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP | (options.starts_suspended ? CREATE_SUSPENDED : 0);
        const std::wstring directory = options.working_directory.wstring();
        if (!CreateProcessW(options.executable.c_str(), command_line.data(), nullptr, nullptr, FALSE, flags, environment.data(),
                            directory.empty() ? nullptr : directory.c_str(), &startup, &information)) {
            fail("The program could not be started: " + std::system_category().message(static_cast<int>(GetLastError())));
        }
        launched.process_id = information.dwProcessId;
        launched.main_thread_id = information.dwThreadId;
        CloseHandle(information.hThread);
        CloseHandle(information.hProcess);
#else
        std::vector<std::string> argument_texts{options.executable.string()};
        argument_texts.insert(argument_texts.end(), options.arguments.begin(), options.arguments.end());
        std::vector<std::string> environment_texts = environment_entries(options);
        const std::vector<char*> arguments = pointers_to(argument_texts);
        const std::vector<char*> environment = pointers_to(environment_texts);
    #if defined(__APPLE__)
        posix_spawnattr_t attributes;
        posix_spawnattr_init(&attributes);
        sigset_t default_signals;
        sigfillset(&default_signals);
        posix_spawnattr_setsigdefault(&attributes, &default_signals);
        sigset_t no_signals;
        sigemptyset(&no_signals);
        posix_spawnattr_setsigmask(&attributes, &no_signals);
        short flags = POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_CLOEXEC_DEFAULT;
        if (options.starts_suspended) flags = static_cast<short>(flags | POSIX_SPAWN_START_SUSPENDED);
        posix_spawnattr_setflags(&attributes, flags);

        posix_spawn_file_actions_t file_actions;
        posix_spawn_file_actions_init(&file_actions);
        posix_spawn_file_actions_addopen(&file_actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
        for (const int stream : {STDOUT_FILENO, STDERR_FILENO}) {
            if (fcntl(stream, F_GETFD) >= 0) posix_spawn_file_actions_addinherit_np(&file_actions, stream);
        }
        if (!options.working_directory.empty()) posix_spawn_file_actions_addchdir_np(&file_actions, options.working_directory.c_str());

        pid_t process_id = 0;
        const int error = posix_spawn(&process_id, options.executable.c_str(), &file_actions, &attributes, arguments.data(), environment.data());
        posix_spawn_file_actions_destroy(&file_actions);
        posix_spawnattr_destroy(&attributes);
        if (error != 0) fail(std::string("The program could not be started: ") + std::strerror(error));
    #else
        // The child reports a failed exec through this pipe, which a successful one closes.
        int failure_pipe[2];
        if (pipe2(failure_pipe, O_CLOEXEC) != 0) fail(std::string("The program could not be started: ") + std::strerror(errno));
        const pid_t process_id = fork();
        if (process_id == 0) {
            setsid();
            const int input = ::open("/dev/null", O_RDONLY);
            if (input >= 0) dup2(input, STDIN_FILENO);
            const bool is_ready = (options.working_directory.empty() || chdir(options.working_directory.c_str()) == 0)
                && (!options.starts_suspended || ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == 0);
            if (is_ready) execve(options.executable.c_str(), arguments.data(), environment.data());
            const int error = errno;
            [[maybe_unused]] const ssize_t reported = ::write(failure_pipe[1], &error, sizeof(error));
            _exit(127);
        }
        ::close(failure_pipe[1]);
        int error = process_id < 0 ? errno : 0;
        if (process_id > 0) {
            if (::read(failure_pipe[0], &error, sizeof(error)) != static_cast<ssize_t>(sizeof(error))) error = 0;
            // A traced program stops when its exec is done. Letting go with SIGSTOP leaves it there.
            int status = 0;
            if (error != 0 || options.starts_suspended) waitpid(process_id, &status, 0);
            if (error == 0 && options.starts_suspended) ptrace(PTRACE_DETACH, process_id, nullptr, reinterpret_cast<void*>(static_cast<intptr_t>(SIGSTOP)));
        }
        ::close(failure_pipe[0]);
        if (error != 0) fail(std::string("The program could not be started: ") + std::strerror(error));
        launched.main_thread_id = static_cast<uint64_t>(process_id);
    #endif
        launched.process_id = static_cast<uint32_t>(process_id);
        collect_when_it_exits(process_id);
#endif
        return launched;
    }

    bool resume_launched(const launched_process& launched) {
#if defined(_WIN32)
        const HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, static_cast<DWORD>(launched.main_thread_id));
        if (thread == nullptr) return false;
        const DWORD previous_count = ResumeThread(thread);
        CloseHandle(thread);
        return previous_count != static_cast<DWORD>(-1);
#else
        return ::kill(static_cast<pid_t>(launched.process_id), SIGCONT) == 0;
#endif
    }

    bool terminate_process(uint32_t process_id) {
#if defined(_WIN32)
        const HANDLE handle = OpenProcess(PROCESS_TERMINATE, FALSE, process_id);
        if (handle == nullptr) return false;
        const bool is_ended = TerminateProcess(handle, 1) != 0;
        CloseHandle(handle);
        return is_ended;
#else
        // 0 and 1 would mean a group of processes and the system itself.
        return process_id > 1 && ::kill(static_cast<pid_t>(process_id), SIGKILL) == 0;
#endif
    }

    std::optional<uintptr_t> find_entry_point(const process& target) {
        auto& accessor = target.accessor();
        const auto read_value = [&accessor](uintptr_t address, auto& value) {
            return accessor.read(address, &value, sizeof(value)) == sizeof(value);
        };
#if defined(_WIN32)
        const auto process_id = target.id();
        const HANDLE handle = process_id.has_value() ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, *process_id) : GetCurrentProcess();
        if (handle == nullptr) return std::nullopt;
        PROCESS_BASIC_INFORMATION information{};
        using query_function = NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
        const auto query = reinterpret_cast<query_function>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
        const bool is_known = query != nullptr && query(handle, ProcessBasicInformation, &information, sizeof(information), nullptr) >= 0;
        if (process_id.has_value()) CloseHandle(handle);
        if (!is_known) return std::nullopt;

        constexpr size_t image_base_position = sizeof(void*) * 2;
        uintptr_t image_base = 0;
        IMAGE_DOS_HEADER dos_header{};
        IMAGE_NT_HEADERS headers{};
        if (!read_value(reinterpret_cast<uintptr_t>(information.PebBaseAddress) + image_base_position, image_base)
            || !read_value(image_base, dos_header) || dos_header.e_magic != IMAGE_DOS_SIGNATURE
            || !read_value(image_base + static_cast<uintptr_t>(dos_header.e_lfanew), headers) || headers.Signature != IMAGE_NT_SIGNATURE
            || headers.OptionalHeader.AddressOfEntryPoint == 0) {
            return std::nullopt;
        }
        return image_base + headers.OptionalHeader.AddressOfEntryPoint;
#elif defined(__APPLE__)
        for (const auto& region : target.regions(protection::read | protection::execute)) {
            mach_header_64 header{};
            if (!read_value(region.base, header) || header.magic != MH_MAGIC_64 || header.filetype != MH_EXECUTE) continue;
            uintptr_t cursor = region.base + sizeof(header);
            for (uint32_t index = 0; index < header.ncmds; ++index) {
                load_command command{};
                if (!read_value(cursor, command) || command.cmdsize < sizeof(command)) break;
                entry_point_command entry{};
                if (command.cmd == LC_MAIN && read_value(cursor, entry)) return region.base + static_cast<uintptr_t>(entry.entryoff);
                cursor += command.cmdsize;
            }
        }
        return std::nullopt;
#else
        const std::string owner = target.id().has_value() ? std::to_string(*target.id()) : "self";
        std::ifstream values("/proc/" + owner + "/auxv", std::ios::binary);
        ElfW(auxv_t) entry{};
        while (values.read(reinterpret_cast<char*>(&entry), sizeof(entry)) && entry.a_type != AT_NULL) {
            if (entry.a_type == AT_ENTRY) return static_cast<uintptr_t>(entry.a_un.a_val);
        }
        return std::nullopt;
#endif
    }
}
