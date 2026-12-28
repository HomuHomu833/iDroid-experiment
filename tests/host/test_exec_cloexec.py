# SPDX-License-Identifier: GPL-3.0-or-later

"""Exercise production close-on-exec tracking/reconciliation from kernel/bsd.cpp.

The surrounding subsystems are stubs; the production tracking, loopback-alias
replacement, fork reconciliation (including EINTR retry and EMFILE fallback),
and exec closure bodies are extracted directly from kernel/bsd.cpp.
"""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


def function(text, signature):
    start = text.index(signature)
    brace = text.index("{", start)
    end, depth = brace + 1, 1
    while depth:
        depth += (text[end] == "{") - (text[end] == "}")
        end += 1
    return text[start:end]


@unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux /proc/self/fd and dup3")
class ExecCloexecTest(unittest.TestCase):
    def test_reconcile_and_replace_matching_slot(self):
        compiler = shutil.which("c++")
        if not compiler:
            self.skipTest("requires a host C++ compiler")
        bsd = (ROOT / "kernel/bsd.cpp").read_text()

        # Extract the real ExecCloseFd table + helper bodies from kernel/bsd.cpp.
        exec_block_start = bsd.index("struct ExecCloseFd {")
        exec_block_end = bsd.index("// A broken pipe, FIFO, or socket still reports EPIPE.", exec_block_start)
        exec_block = bsd[exec_block_start:exec_block_end]

        reconcile_block = "\n".join([
            function(bsd, "int replace_matching_slot("),
            function(bsd, "void record_exec_cloexec("),
            function(bsd, "void forget_exec_fd("),
            function(bsd, "bool is_internal_exec_fd("),
            function(bsd, "void reconcile_exec_fd("),
            function(bsd, "void reconcile_exec_fds_fallback("),
            function(bsd, "void reconcile_exec_fds_after_fork("),
            function(bsd, "void close_exec_pipes("),
        ])

        source = r'''
#include <algorithm>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>
#include "kernel/lock.h"

static int g_inject_eintr_once = 0;
static int g_inject_eio_once = 0;
static int g_getdents_calls = 0;

static long test_syscall(long number, ...) {
  if (number == SYS_getdents64) {
    ++g_getdents_calls;
    if (g_inject_eintr_once > 0) {
      --g_inject_eintr_once;
      errno = EINTR;
      return -1;
    }
    if (g_inject_eio_once > 0) {
      --g_inject_eio_once;
      errno = EIO;
      return -1;
    }
    __builtin_va_list ap;
    __builtin_va_start(ap, number);
    int fd = __builtin_va_arg(ap, int);
    void* buf = __builtin_va_arg(ap, void*);
    size_t count = __builtin_va_arg(ap, size_t);
    __builtin_va_end(ap);
    return ::syscall(SYS_getdents64, fd, buf, count);
  }
  abort();
}

namespace idroid {
uint32_t g_log_mask = 0;
void logf(const char*, ...) {}
static int g_mock_internal_fd = -1;
namespace fileport {
inline constexpr rlim_t kOpenFiles = 32768;
bool is_internal_fd(int fd) { return fd >= 0 && fd == g_mock_internal_fd; }
}
namespace proc { bool is_image_fd(int) { return false; } }
namespace kevent { bool is_internal_fd(int) { return false; } }
namespace wifi { bool is_internal_fd(int) { return false; } }
namespace gpu { bool is_host_pidfd(int) { return false; } bool is_internal_fd(int) { return false; } }
namespace torch { bool is_internal_fd(int) { return false; } }
namespace hostlink { bool is_internal_fd(int) { return false; } }
namespace fsevents { void forget(int) {} }
namespace trap {
bool is_open_receiver(int) { return false; }
bool net_is_internal_fd(int) { return false; }
int net_lo_closing(int) { return -1; }
void net_fd_closed(int) {}
void net_lo_closed(int) {}
void dev_synth_drop(int) {}
Lock g_open_lock;
std::vector<int> g_pending_opens;
bool g_fork_had_in_flight_cloexec = false;
Lock fd_slots[256];
Lock& fd_slot(int fd) { return fd_slots[static_cast<unsigned>(fd) % std::size(fd_slots)]; }
void fd_replaced(int) {}
int close_guest_slot(int fd) { return ::close(fd); }
''' + exec_block + r'''
#define syscall test_syscall
''' + reconcile_block + r'''
#undef syscall
}  // namespace trap
}  // namespace idroid

using namespace idroid;

static void check(bool ok, const char* msg) {
  if (!ok) {
    fprintf(stderr, "FAIL: %s\n", msg);
    _exit(1);
  }
}

static bool is_open_fd(int fd) { return fcntl(fd, F_GETFD) >= 0; }

int main() {
  // 1. replace_matching_slot refreshes tracked identity for guest CLOEXEC fd,
  //    leaves untracked internal CLOEXEC fd untracked, and leaves plain fd unmarked.
  {
    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    int guest_clo = dup(udp);
    int internal_clo = fcntl(udp, F_DUPFD_CLOEXEC, 0);
    int plain = dup(udp);
    check(udp >= 0 && guest_clo >= 0 && internal_clo >= 0 && plain >= 0, "create test sockets");
    check(trap::set_fd_flags(udp, FD_CLOEXEC) == 0, "mark primary udp FD_CLOEXEC");
    check(trap::set_fd_flags(guest_clo, FD_CLOEXEC) == 0, "mark guest alias FD_CLOEXEC");
    // internal_clo intentionally NOT registered in g_exec_pipes (simulates private kevent dup).
    struct stat old_st{};
    check(fstat(udp, &old_st) == 0, "stat original udp socket");

    int replacement = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    check(replacement >= 0, "create replacement unix socket");
    check(trap::replace_matching_slot(replacement, udp, old_st.st_dev, old_st.st_ino) == 0,
          "replace primary udp slot");
    check(trap::replace_matching_slot(replacement, guest_clo, old_st.st_dev, old_st.st_ino) == 0,
          "replace guest alias slot");
    check(trap::replace_matching_slot(replacement, internal_clo, old_st.st_dev, old_st.st_ino) == 0,
          "replace internal alias slot");
    check(trap::replace_matching_slot(replacement, plain, old_st.st_dev, old_st.st_ino) == 0,
          "replace plain alias slot");
    // Stale identity must be rejected.
    check(trap::replace_matching_slot(replacement, udp, old_st.st_dev, old_st.st_ino) < 0 && errno == EBADF,
          "reject stale identity");
    close(replacement);

    check(fcntl(udp, F_GETFD) == FD_CLOEXEC && fcntl(guest_clo, F_GETFD) == FD_CLOEXEC &&
          fcntl(internal_clo, F_GETFD) == FD_CLOEXEC && fcntl(plain, F_GETFD) == 0,
          "preserved flags after replace_matching_slot");

    trap::close_exec_pipes();
    check(!is_open_fd(udp), "converted primary CLOEXEC socket closed at exec");
    check(!is_open_fd(guest_clo), "converted guest CLOEXEC alias closed at exec");
    check(is_open_fd(internal_clo), "untracked internal CLOEXEC alias preserved at exec");
    check(is_open_fd(plain), "plain alias preserved at exec");
    close(internal_clo);
    close(plain);
  }

  // 2. reconcile_exec_fds_after_fork retries EINTR on getdents64 without losing fds.
  {
    int unregistered = open("/dev/null", O_RDONLY | O_CLOEXEC);
    int internal = open("/dev/null", O_RDONLY | O_CLOEXEC);
    check(unregistered >= 0 && internal >= 0, "open fds for EINTR test");
    g_mock_internal_fd = internal;
    g_inject_eintr_once = 2;
    g_getdents_calls = 0;
    trap::g_fork_had_in_flight_cloexec = true;
    trap::reconcile_exec_fds_after_fork();
    check(g_inject_eintr_once == 0 && g_getdents_calls >= 3, "retried EINTR on getdents64");
    trap::close_exec_pipes();
    check(!is_open_fd(unregistered), "EINTR retry registered and closed guest fd");
    check(is_open_fd(internal), "EINTR retry excluded internal fd");
    g_mock_internal_fd = -1;
    close(internal);
  }

  // 3. reconcile_exec_fds_after_fork falls back on non-EINTR getdents64 error.
  {
    pid_t child = fork();
    check(child >= 0, "fork for getdents EIO fallback test");
    if (child == 0) {
      rlimit rl{};
      check(getrlimit(RLIMIT_NOFILE, &rl) == 0, "getrlimit");
      rl.rlim_cur = 64;
      check(setrlimit(RLIMIT_NOFILE, &rl) == 0, "setrlimit 64");

      int unregistered = open("/dev/null", O_RDONLY | O_CLOEXEC);
      int internal = open("/dev/null", O_RDONLY | O_CLOEXEC);
      check(unregistered >= 0 && internal >= 0, "open fds for getdents EIO fallback test");
      g_mock_internal_fd = internal;
      g_inject_eio_once = 1;
      trap::g_fork_had_in_flight_cloexec = true;
      trap::reconcile_exec_fds_after_fork();
      check(g_inject_eio_once == 0, "injected EIO on getdents64");
      trap::close_exec_pipes();
      check(!is_open_fd(unregistered), "getdents error fallback registered and closed guest fd");
      check(is_open_fd(internal), "getdents error fallback excluded internal fd");
      _exit(0);
    }
    int status = 0;
    check(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "getdents EIO fallback child passed");
  }

  // 4. reconcile_exec_fds_after_fork falls back to bounded F_GETFD scan on EMFILE.
  {
    pid_t child = fork();
    check(child >= 0, "fork for EMFILE fallback test");
    if (child == 0) {
      rlimit rl{};
      check(getrlimit(RLIMIT_NOFILE, &rl) == 0, "getrlimit");
      rl.rlim_cur = 64;
      check(setrlimit(RLIMIT_NOFILE, &rl) == 0, "setrlimit 64");

      int internal = open("/dev/null", O_RDONLY | O_CLOEXEC);
      int unregistered = open("/dev/null", O_RDONLY | O_CLOEXEC);
      check(internal >= 0 && unregistered >= 0, "open internal and unregistered fds");
      g_mock_internal_fd = internal;

      std::vector<int> fillers;
      for (;;) {
        int f = open("/dev/null", O_RDONLY);
        if (f < 0) {
          check(errno == EMFILE, "filled fd table to EMFILE");
          break;
        }
        fillers.push_back(f);
      }

      // Confirm /proc/self/fd itself cannot be opened right now.
      int probe = open("/proc/self/fd", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
      check(probe < 0 && errno == EMFILE, "/proc/self/fd fails with EMFILE");

      trap::g_fork_had_in_flight_cloexec = true;
      trap::reconcile_exec_fds_after_fork();

      // Free the filler fds (simulating guest closing slots before exec).
      for (int f : fillers) close(f);

      trap::close_exec_pipes();
      check(!is_open_fd(unregistered), "EMFILE fallback registered and closed guest CLOEXEC fd");
      check(is_open_fd(internal), "EMFILE fallback excluded internal CLOEXEC fd");
      _exit(0);
    }
    int status = 0;
    check(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "EMFILE fallback child passed");
  }

  puts("exec_cloexec host test: all ok");
  return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "exec_cloexec_test.cpp"
            exe = Path(tmp) / "exec_cloexec_test"
            src.write_text(source)
            subprocess.run(
                [compiler, "-std=gnu++20", "-O2", "-I", str(ROOT), str(src), "-o", str(exe)],
                check=True,
            )
            res = subprocess.run([str(exe)], check=False, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
            self.assertIn("exec_cloexec host test: all ok", res.stdout)


if __name__ == "__main__":
    unittest.main()
