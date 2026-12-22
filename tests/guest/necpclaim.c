// SPDX-License-Identifier: GPL-3.0-or-later

// An NECP client one process makes and another claims: AirPlay's sender makes the connection
// of a mirrored screen, and the video conference daemon, which sends the video, takes it over
// by its client id (nw_connection_create_with_client_id). tests/abi/necpclaim.c holds what
// XNU answers of a client's parameters and of the claims that fail. Naming another process
// takes a privilege (root has it here), and whether a Mac lets a process name itself depends
// on its macOS, so a claim that succeeds is checked here, between two processes, with what
// macOS 27.3 answered within one: a claim made twice holds, and a client's unread result goes
// with it. Numbers and layouts are as described there.
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

extern int syscall(int, ...);
enum { sys_proc_info = 336, sys_necp_open = 501, sys_necp_client_action = 502 };
enum { add = 1, remove_ = 2, copy_parameters = 3, copy_result = 4, copy_updated = 16, claim = 19 };

static const uint8_t any[16];  // a wildcard id: every client of the descriptor
static int failed;
#define CHECK(x) do { if (!(x)) { failed = 1; printf("FAILED line %d (errno %d): %s\n", __LINE__, errno, #x); fflush(stdout); } } while (0)

static int action(int fd, int what, const uint8_t* id, void* buf, size_t len) {
  errno = 0;
  return syscall(sys_necp_client_action, fd, what, id, (size_t)16, buf, len);
}
static int readable(int fd) {
  struct pollfd p = {fd, POLLIN, 0};
  return poll(&p, 1, 0) == 1 && (p.revents & POLLIN);
}
// The action finds no such client.
static int gone(int fd, int what, const uint8_t* id) {
  uint8_t buf[2048];
  return action(fd, what, id, buf, sizeof buf) == -1 && errno == ENOENT;
}
static uint64_t unique_id(pid_t pid) {
  uint8_t info[56] = {0};
  uint64_t unique = 0;
  syscall(sys_proc_info, 2, pid, 17, 0ull, info, (int)sizeof info);
  memcpy(&unique, info + 16, sizeof unique);
  return unique;
}
static size_t parameters(uint8_t* out, uint64_t claimer) {
  static const uint8_t flags[9] = {250, 4}, upid[5] = {210, 8};
  memcpy(out, flags, 9);
  memcpy(out + 9, upid, 5);
  memcpy(out + 14, &claimer, 8);
  return 22;
}
static int make(int fd, uint64_t claimer, uint8_t* id) {
  uint8_t p[32];
  return action(fd, add, id, p, parameters(p, claimer));
}

struct ids {
  uint8_t claimed[16], other[16], removed[16], closed[16], orphaned[16], late[16], unread[16], shared[16];
};
static int to_child[2], to_parent[2];
// A duplicate of an NECP descriptor, which survives fork (no FP_CLOFORK): both processes have it.
static int shared = -1;
static void tell(int fd, const void* p, size_t n) { if (write(fd, p, n) != (ssize_t)n) _exit(9); }
static void hear(int fd, void* p, size_t n) { if (read(fd, p, n) != (ssize_t)n) _exit(9); }

static int claimer(void) {
  uint64_t self = unique_id(getpid());
  uint8_t buf[2048], want[32], step;
  struct ids ids;
  int fd = syscall(sys_necp_open, 0);
  tell(to_parent[1], &self, sizeof self);
  hear(to_child[0], &ids, sizeof ids);
  CHECK(gone(fd, claim, ids.other));     // delegated to the parent
  CHECK(gone(fd, claim, ids.removed));
  CHECK(gone(fd, claim, ids.closed));    // its creator's descriptor is closed
  CHECK(gone(fd, claim, ids.orphaned));  // its creator is dead
  CHECK(gone(fd, copy_parameters, ids.claimed));
  CHECK(action(fd, claim, ids.claimed, NULL, 0) == 0);
  CHECK(action(fd, claim, ids.claimed, NULL, 0) == 0);  // again: it is still this process's
  size_t n = parameters(want, self);
  CHECK(action(fd, copy_parameters, ids.claimed, buf, sizeof buf) == (int)n && !memcmp(buf, want, n));
  CHECK(action(fd, copy_result, ids.claimed, buf, sizeof buf) > 0);
  // A result its creator has not read is unread on the descriptor that claims it.
  int fresh = syscall(sys_necp_open, 0);
  CHECK(fresh >= 0 && !readable(fresh));
  CHECK(action(fresh, claim, ids.unread, NULL, 0) == 0);
  CHECK(readable(fresh));
  CHECK(action(fresh, copy_updated, any, buf, sizeof buf) > 0);
  CHECK(!readable(fresh));
  // One made on the descriptor both processes have is claimed from there, once: removed, it
  // cannot be claimed again while its creator lives.
  CHECK(action(shared, copy_parameters, ids.shared, buf, sizeof buf) > 0);
  CHECK(action(fresh, claim, ids.shared, NULL, 0) == 0);
  CHECK(gone(shared, copy_parameters, ids.shared));
  CHECK(action(fresh, remove_, ids.shared, NULL, 0) == 0);
  CHECK(gone(fresh, claim, ids.shared));
  CHECK(gone(fd, claim, ids.shared));
  tell(to_parent[1], "c", 1);
  hear(to_child[0], &step, 1);  // the parent has closed its descriptor
  CHECK(action(fd, copy_result, ids.claimed, buf, sizeof buf) > 0);
  CHECK(gone(fd, claim, ids.late));
  CHECK(action(fd, remove_, ids.claimed, NULL, 0) == 0);
  CHECK(gone(fd, claim, ids.claimed));
  return failed;
}

int main(void) {
  uint8_t buf[2048], step;
  struct ids ids;
  uint64_t theirs;
  int fd = syscall(sys_necp_open, 0), closing = syscall(sys_necp_open, 0);
  int opened = syscall(sys_necp_open, 0);
  shared = dup(opened);
  CHECK(fd >= 0 && closing >= 0 && shared >= 0 && !pipe(to_child) && !pipe(to_parent));
  pid_t child = fork();
  if (!child) _exit(claimer());
  hear(to_parent[0], &theirs, sizeof theirs);
  int handing = syscall(sys_necp_open, 0);  // one client, whose result is never read here
  CHECK(make(fd, theirs, ids.claimed) == 0);
  CHECK(make(fd, unique_id(getpid()), ids.other) == 0);
  CHECK(make(fd, theirs, ids.removed) == 0 && action(fd, remove_, ids.removed, NULL, 0) == 0);
  CHECK(make(closing, theirs, ids.closed) == 0 && close(closing) == 0);
  CHECK(make(fd, theirs, ids.late) == 0);
  CHECK(make(handing, theirs, ids.unread) == 0 && readable(handing));
  CHECK(make(shared, theirs, ids.shared) == 0);
  pid_t orphaning = fork();
  if (!orphaning) {
    int own = syscall(sys_necp_open, 0);
    uint8_t id[16];
    make(own, theirs, id);
    tell(to_parent[1], id, sizeof id);
    _exit(0);
  }
  hear(to_parent[0], ids.orphaned, 16);
  waitpid(orphaning, NULL, 0);
  tell(to_child[1], &ids, sizeof ids);
  hear(to_parent[0], &step, 1);
  // The client claimed from `handing` took its unread result along. On XNU the descriptor
  // stops being readable at once; ikernel's claimer cannot reach it, so the process finds out
  // at its next NECP call that samples the route, or within three seconds (necp_route_tick).
  for (int tenth = 0; tenth < 50 && readable(handing); ++tenth) usleep(100000);
  CHECK(!readable(handing));
  CHECK(gone(handing, copy_updated, any));
  // Claimed: it has left here. The others have not.
  CHECK(gone(fd, copy_result, ids.claimed));
  CHECK(gone(fd, copy_parameters, ids.claimed));
  CHECK(gone(fd, remove_, ids.claimed));
  CHECK(action(fd, copy_result, ids.late, buf, sizeof buf) > 0);
  // Offers are not used up: each ends with its client.
  for (int i = 0; i < 200; ++i) {
    uint8_t id[16];
    if (make(fd, theirs, id) || action(fd, remove_, id, NULL, 0)) { CHECK(!"an offer"); break; }
  }
  close(fd);
  tell(to_child[1], "g", 1);
  int status = -1;
  waitpid(child, &status, 0);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  if (!failed) puts("done");
  return failed;
}
