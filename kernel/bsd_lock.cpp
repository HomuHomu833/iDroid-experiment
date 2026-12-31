// SPDX-License-Identifier: GPL-3.0-or-later

// fcntl's advisory record locks. Darwin and the host have the same lock model - a
// lock belongs to the process for the plain commands and to the open file description
// for the F_OFD_* ones - so each command is the host's fcntl with Darwin's struct
// flock converted. Only the owner pid a query reports is the guest's to say.
#include "bsd_lock.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "darwin.h"
#include "open_guard.h"
#include "proc.h"
#include "pthread_cancel.h"
#include "signals.h"
#include "threads.h"

namespace idroid::trap {

namespace d = idroid::darwin;

Sys do_fcntl_lock(int fd, int cmd, uint64_t arg) {
  // Darwin's struct flock: start, len, pid, type (1 read, 2 unlock, 3 write), whence.
  struct DFlock { int64_t start, len; int32_t pid; int16_t type, whence; } df;
  if (!copy_in(&df, arg, sizeof df)) return Sys::fail(d::EFAULT_);
  struct flock64 lf {};
  // An unknown type must never become an unlock. XNU also accepts
  // F_UNLCK in a query, where only a conflicting writer is reported.
  const bool query = cmd == 7 || cmd == 66 || cmd == 92 || cmd == 94;
  switch (df.type) {
    case 1: lf.l_type = F_RDLCK; break;
    case 2: lf.l_type = query ? F_RDLCK : F_UNLCK; break;
    case 3: lf.l_type = F_WRLCK; break;
    default:
      if (fcntl(fd, F_GETFD) < 0) return Sys::fail(d::err(errno));
      return Sys::fail(d::EINVAL_);
  }
  lf.l_whence = df.whence;
  lf.l_start = df.start;
  lf.l_len = df.len;
  lf.l_pid = 0;
  int lcmd = cmd == 7 || cmd == 66 ? F_GETLK64 : cmd == 8 ? F_SETLK64 : cmd == 9 ? F_SETLKW64
           : cmd == 90 ? F_OFD_SETLK : cmd == 91 ? F_OFD_SETLKW : F_OFD_GETLK;
  if ((cmd == 8 || cmd == 9 || cmd == 10) && lf.l_type != F_UNLCK) {
    Hold guard(g_open_lock);
    g_record_locked = true;
  }
  if ((cmd == 90 || cmd == 91 || cmd == 93) && lf.l_type != F_UNLCK) note_description_lock(fd);
  if (cmd == 10 || cmd == 93) {
    // struct flocktimeout: the flock, then a timespec. Linux has no timed lock wait:
    // cap each sleep at 5 ms and count actual elapsed time since the first conflict.
    struct { int64_t sec, nsec; } to;
    if (arg > UINT64_MAX - sizeof df || !copy_in(&to, arg + sizeof df, sizeof to))
      return Sys::fail(d::EFAULT_);
    // Widen before scaling the guest's 64-bit seconds; keep sub-ms timeouts intact.
    const auto timeout_ns = static_cast<__int128>(to.sec) * 1000000000 + to.nsec;
    int64_t start_ns = -1;
    lcmd = cmd == 10 ? F_SETLK64 : F_OFD_SETLK;
    ThreadHost* th = current_thread();
    for (;;) {
      if (fcntl(fd, lcmd, &lf) == 0) return Sys::ok();
      if (errno != EAGAIN && errno != EACCES) return Sys::fail(d::err(errno));
      timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      const int64_t ns = now.tv_sec * 1000000000LL + now.tv_nsec;
      if (start_ns < 0) start_ns = ns;
      const auto left = timeout_ns - (ns - start_ns);
      if (left <= 0) return Sys::fail(d::ETIMEDOUT_);
      if (thread_ending() || (th && guest_signal_has_pending(th))) return Sys::fail(d::EINTR_);
      constexpr long kPollNs = 5000000;
      const timespec delay{0, left < kPollNs ? static_cast<long>(left) : kPollNs};
      int nr;
      {
        threads::BlockingGuard bg;
        nr = pthread_cancel::use_cancel_syscall()
                 ? static_cast<int>(pthread_cancel::raw_or_cancel(
                       SYS_nanosleep, reinterpret_cast<long>(&delay), 0))
                 : nanosleep(&delay, nullptr);
      }
      if (nr < 0) {
        if (errno != EINTR) return Sys::fail(d::err(errno));
        if (pthread_cancel::should_cancel_active(pthread_cancel::t_active_cancel_flags) ||
            thread_ending() || (th && guest_signal_has_pending(th)))
          return Sys::fail(d::EINTR_);
      }
    }
  }
  {
    const bool blocking = lcmd == F_SETLKW64 || lcmd == F_OFD_SETLKW;
    threads::BlockingGuard bg(blocking);
    int r = (blocking && pthread_cancel::use_cancel_syscall())
                ? static_cast<int>(pthread_cancel::raw_or_cancel(
                      SYS_fcntl, fd, lcmd, reinterpret_cast<long>(&lf)))
                : fcntl(fd, lcmd, &lf);
    if (r != 0) return Sys::fail(d::err(errno));
  }
  if (query) {
    // XNU reports the owner process's pid, and -1 for a lock it cannot name one for
    // (an OFD or flock lock). The host's pid is not the guest's.
    auto owner = [&] { return lf.l_pid > 0 ? proc::guest_pid_of(lf.l_pid) : -1; };
    // F_GETLKPID and F_OFD_GETLKPID: only a lock of process l_pid (-1: of any), so past another's
    // the search goes on to either side of it.
    // shortcut: a second process's read lock under the very same bytes is not seen. Read
    // /proc/locks if a program needs that one.
    const bool by_pid = (cmd == 66 || cmd == 94) && df.pid != -1;
    if (by_pid && lf.l_type != F_UNLCK && owner() != df.pid) {
      const int type = df.type == 3 ? F_WRLCK : F_RDLCK;
      auto last = [&] { return lf.l_len ? lf.l_start + lf.l_len - 1 : INT64_MAX; };
      int64_t from = df.start, to = 0;
      struct stat st;
      if (df.whence == SEEK_CUR) from += lseek(fd, 0, SEEK_CUR);
      if (df.whence == SEEK_END && fstat(fd, &st) == 0) from += st.st_size;
      to = df.len > 0 ? from + df.len - 1 : df.len ? from - 1 : INT64_MAX;
      if (df.len < 0) from += df.len;
      bool failed = false;
      auto find = [&](auto& self, int64_t a, int64_t b) -> bool {
        lf = {};
        lf.l_type = static_cast<short>(type);
        lf.l_whence = SEEK_SET;
        lf.l_start = a;
        lf.l_len = b == INT64_MAX ? 0 : b - a + 1;
        if (fcntl(fd, lcmd, &lf) != 0) failed = true;
        if (failed || lf.l_type == F_UNLCK) return false;
        if (owner() == df.pid) return true;
        const int64_t first = lf.l_start, end = last();
        return (first > a && self(self, a, first - 1)) || (end < b && self(self, end + 1, b));
      };
      if (!find(find, from, to)) {
        if (failed) return Sys::fail(d::err(errno));
        lf.l_type = F_UNLCK;
      }
    }
    if (lf.l_type == F_UNLCK) {  // the question comes back, its start counted from the file's
      df.type = 2;
      if (df.whence == SEEK_CUR) df.start += lseek(fd, 0, SEEK_CUR);
    } else {
      df = {lf.l_start, lf.l_len, owner(), static_cast<int16_t>(lf.l_type == F_RDLCK ? 1 : 3), SEEK_SET};
    }
    if (!copy_out(arg, &df, sizeof df)) return Sys::fail(d::EFAULT_);
  }
  return Sys::ok();
}

}  // namespace idroid::trap
