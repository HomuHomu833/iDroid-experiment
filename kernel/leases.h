// SPDX-License-Identifier: GPL-3.0-or-later

// File leases (fcntl F_SETLEASE, F_GETLEASE), macOS's alone (CONFIG_FILE_LEASES). The holder of one
// hears before another process opens or changes the file, and that process waits meanwhile. After
// XNU bsd/vfs/vfs_subr.c (vnode_setlease, vnode_breaklease).
#pragma once
#include <sys/stat.h>

#include <atomic>
#include <cstdint>

namespace idroid::leases {

inline constexpr uint32_t kDowngrade = 0x200, kRelease = 0x400;  // NOTE_LEASE_* (bsd/sys/event.h)

void init();
extern std::atomic<uint32_t>* g_count;
inline bool any() { return g_count && g_count->load(std::memory_order_relaxed) != 0; }

// `type` F_RDLCK 1, F_UNLCK 2 or F_WRLCK 3; `expected` opens (writers, for a read lease) are the
// caller's own. 0 or a Darwin errno.
int set(int fd, const struct stat& st, int type, int expected);
int get(const struct stat& st);
int open_count(const struct stat& st);  // the file's opens in every process, and one more if it is mapped
// The caller opens (Darwin's flags) or changes the file or folder at host_path: returns once no
// lease stands against it, or EAGAIN at once with O_NONBLOCK.
int break_file(const char* host_path, uint32_t oflags);
void break_parent(const char* host_path, uint32_t oflags);
void break_parent_of(int fd, uint32_t oflags);
// This process closed, was given or inherited descriptors: whether its leases still have one. In an
// exec, which its close-on-exec ones do not outlive.
void sync(bool exec = false);
bool mine();  // whether this process has one, for sync after a close
// The NOTE_LEASE_* bits sent to the file's watchers since *seen, which moves on.
uint32_t events(const struct stat& st, uint64_t* seen);

}  // namespace idroid::leases
