// SPDX-License-Identifier: GPL-3.0-or-later

// What sigpending answers: the signals that are pending for the calling thread and blocked
// from delivery. POSIX and XNU: the thread's own pending signals and the process's, masked
// by the thread's blocked set. A signal that is not blocked is delivered, not pending.
// The masks are Darwin's 32-bit sigset_t (bit dsig - 1), as ThreadHost::guest_sigmask.
#pragma once
#include <signal.h>

#include <cstdint>

namespace idroid {

// `host` is what the host holds pending for the thread (a guest signal that is blocked stays
// with the host until it is unblocked); `linux_of` maps a Darwin signal number to the host's,
// or 0 for one that is not delivered to the guest. `thread_soft` and `process_soft` are the
// signals ikernel's handler queued while the guest was in a call (ThreadHost::pending_sigs and
// the process-wide set).
template <class LinuxOf>
uint32_t sigpending_set(uint32_t thread_soft, uint32_t process_soft, const sigset_t& host,
                        uint32_t blocked, LinuxOf linux_of) {
  uint32_t pending = thread_soft | process_soft;
  for (int dsig = 1; dsig <= 31; ++dsig) {
    const int lsig = linux_of(dsig);
    if (lsig > 0 && sigismember(&host, lsig) == 1) pending |= 1u << (dsig - 1);
  }
  return pending & blocked;
}

}  // namespace idroid
