// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <atomic>
#include <cstddef>

#include "trap.h"

namespace idroid::sysv_sem {
void init();
void release(int32_t pid);
trap::Sys get(int32_t key, int count, int flags);
trap::Sys control(int id, int index, int command, uint64_t arg);
trap::Sys operate(int id, uint64_t ops, int count);

// For ipcs (sysv_ipc.cpp): struct seminfo, and the set at a place in the table as semctl's IPC_STAT
// gives it (false: there is none).
inline constexpr size_t kInfoSize = 72;
void info(int32_t (&out)[10]);
bool describe(int place, void* out);

// Sleeps until *changed is not `seq`, a word in the arena that a signal's arrival moves too. Whether
// a signal, or the end of the thread, is what ended it.
bool sleep_on(std::atomic<uint32_t>* changed, uint32_t seq);
}  // namespace idroid::sysv_sem
