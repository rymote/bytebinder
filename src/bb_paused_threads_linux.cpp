/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#if defined(__linux__) && defined(__aarch64__)

#include "bb_paused_threads.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <climits>
#include <csignal>
#include <cstdlib>
#include <ctime>

#include <dirent.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

namespace bytebinder::arm64 {
    namespace {
        constexpr size_t maximum_threads = 8192;
        constexpr int64_t nanoseconds_to_wait = 250'000'000;
        constexpr int no_round = 0;

        struct paused_thread {
            std::atomic<int> round;
            std::atomic<pid_t> thread_id;
            std::atomic<uintptr_t> position;
        };

        // Threads can answer after their round is over, so all of this lives as long as the program.
        std::array<paused_thread, maximum_threads> answers;
        std::atomic<size_t> answer_count{0};
        std::atomic<int> current_round{no_round};

        pid_t own_thread_id() {
            return static_cast<pid_t>(syscall(SYS_gettid));
        }

        int64_t now_in_nanoseconds() {
            timespec now{};
            clock_gettime(CLOCK_MONOTONIC, &now);
            return int64_t{now.tv_sec} * 1'000'000'000 + now.tv_nsec;
        }

        void wait_in_handler(int, siginfo_t* information, void* context) {
            const int saved_error = errno;
            const int round = information->si_value.sival_int;
            if (information->si_code == SI_QUEUE && information->si_pid == getpid() && round != no_round && current_round.load() == round) {
                const size_t index = answer_count.fetch_add(1);
                if (index < answers.size()) {
                    answers[index].thread_id = own_thread_id();
                    answers[index].position = static_cast<ucontext_t*>(context)->uc_mcontext.pc;
                    answers[index].round = round;
                }
                while (current_round.load() == round) {
                    syscall(SYS_futex, &current_round, FUTEX_WAIT_PRIVATE, round, nullptr, nullptr, 0);
                }
            }
            errno = saved_error;
        }

        // The handler stays installed: a thread that blocked the signal may still receive it much
        // later, and without a handler that would end the program.
        int install_handler() {
            for (int candidate = SIGRTMAX; candidate >= SIGRTMIN; --candidate) {
                struct sigaction existing{};
                if (sigaction(candidate, nullptr, &existing) != 0 || existing.sa_handler != SIG_DFL) continue;
                struct sigaction action{};
                action.sa_sigaction = wait_in_handler;
                action.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;
                sigfillset(&action.sa_mask);
                if (sigaction(candidate, &action, nullptr) == 0) return candidate;
            }
            return 0;
        }

        int pause_signal() {
            static const int signal_number = install_handler();
            return signal_number;
        }

        bool send_signal(pid_t thread_id, int round) {
            siginfo_t information{};
            information.si_code = SI_QUEUE;
            information.si_pid = getpid();
            information.si_uid = getuid();
            information.si_value.sival_int = round;
            return syscall(SYS_rt_tgsigqueueinfo, getpid(), thread_id, pause_signal(), &information) == 0;
        }

        bool is_gone(pid_t thread_id) {
            return syscall(SYS_tgkill, getpid(), thread_id, 0) != 0 && errno == ESRCH;
        }

        bool has_answered(pid_t thread_id, int round) {
            const size_t count = std::min(answer_count.load(), answers.size());
            return std::any_of(answers.begin(), answers.begin() + static_cast<ptrdiff_t>(count), [&](const paused_thread& answer) {
                return answer.round.load() == round && answer.thread_id.load() == thread_id;
            });
        }
    }

    paused_threads::paused_threads() {
        static std::atomic<int> last_round{no_round};
        threads.reserve(maximum_threads);
        if (pause_signal() == 0) return;

        round = ++last_round;
        answer_count = 0;
        current_round = round;
        has_paused_all = true;
        // A thread that still runs can start another one, so look until there is none left.
        while (pause_new_threads()) {}
    }

    paused_threads::~paused_threads() {
        resume();
    }

    bool paused_threads::pause_new_threads() noexcept {
        // readdir would allocate, and a paused thread may be holding the lock for that.
        const int directory = open("/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (directory < 0) {
            has_paused_all = false;
            return false;
        }

        const pid_t own_thread = own_thread_id();
        bool has_new = false;
        alignas(dirent64) std::array<char, 4096> entries;
        long size = 0;
        while (has_paused_all && (size = syscall(SYS_getdents64, directory, entries.data(), entries.size())) > 0) {
            for (long offset = 0; offset < size;) {
                const auto* const entry = reinterpret_cast<const dirent64*>(entries.data() + offset);
                offset += entry->d_reclen;
                const auto thread_id = static_cast<pid_t>(std::strtol(entry->d_name, nullptr, 10));
                if (thread_id <= 0 || thread_id == own_thread || std::find(threads.begin(), threads.end(), thread_id) != threads.end()) continue;
                if (threads.size() == threads.capacity()) {
                    has_paused_all = false;
                } else if (send_signal(thread_id, round)) {
                    threads.push_back(thread_id);
                    has_new = true;
                } else if (errno != ESRCH) {
                    has_paused_all = false;
                }
            }
        }
        if (size < 0) has_paused_all = false;
        close(directory);
        if (has_paused_all && has_new) has_paused_all = wait_for_threads();
        return has_new && has_paused_all;
    }

    bool paused_threads::wait_for_threads() const noexcept {
        const int64_t deadline = now_in_nanoseconds() + nanoseconds_to_wait;
        for (const pid_t thread_id : threads) {
            while (!has_answered(thread_id, round) && !is_gone(thread_id)) {
                if (now_in_nanoseconds() > deadline) return false;
                constexpr timespec pause{0, 20'000};
                nanosleep(&pause, nullptr);
            }
        }
        return true;
    }

    bool paused_threads::is_any_inside(uintptr_t begin, uintptr_t end) const noexcept {
        const size_t count = std::min(answer_count.load(), answers.size());
        return std::any_of(answers.begin(), answers.begin() + static_cast<ptrdiff_t>(count), [&](const paused_thread& answer) {
            const uintptr_t position = answer.position.load();
            return answer.round.load() == round && position > begin && position < end;
        });
    }

    void paused_threads::resume() noexcept {
        if (round == no_round) return;
        round = no_round;
        current_round = no_round;
        syscall(SYS_futex, &current_round, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
        threads.clear();
    }
}

#endif
