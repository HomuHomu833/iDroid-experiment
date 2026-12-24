// SPDX-License-Identifier: GPL-3.0-or-later

// macOS's System V shared memory and message queues, and what ipcs lists of all three kinds
// (semaphores: sysv_sem.h). An iPhone's kernel has none of them. Never the host's own System V
// IPC, which Android keeps from apps: the tables are in the shared arena, a segment's memory is a
// file of this boot's (path::shm_dir).
#pragma once
#include <cstdint>

#include "trap.h"

namespace idroid::sysv_ipc {

// Before the first fork, on macOS. The rest does nothing without it.
void init();
// shmsys, shmat, shmdt, shmget, shmctl, msgsys, msgctl, msgget, msgsnd, msgrcv and semsys, by
// syscall number, with the call's arguments.
trap::Sys call(int number, const uint64_t* a);

// A fork: `child` is attached to what `parent` is, at the same addresses.
void fork(int32_t parent, int32_t child);
// An exec or an end: `pid` is attached to nothing any more. Its mappings are the caller's to drop.
void release(int32_t pid);

// kern.sysv.shm{max,min,mni,seg,all}, in the order of struct shminfo.
int64_t shm_limit(int which);
trap::Sys shm_limit_rw(int which, const uint64_t* a);
// kern.sysv.ipcs.{shm,sem,msg}, a sysctl's arguments in a: ipcs(1)'s questions.
enum class Kind { kShm, kSem, kMsg };
trap::Sys ipcs(Kind kind, const uint64_t* a);

}  // namespace idroid::sysv_ipc
