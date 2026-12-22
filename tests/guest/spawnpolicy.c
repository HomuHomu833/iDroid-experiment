// SPDX-License-Identifier: GPL-3.0-or-later

// posix_spawn's process control, jetsam and role attributes as XNU applies them
// (bsd/kern/kern_exec.c posix_spawn, exec_handle_spawnattr_policy) and the calls that read
// them back: proc_info's pbi_flags (PROC_FLAG_PC_*), PROC_SELFSET_PCONTROL,
// memorystatus_control's GET_PRIORITY_LIST and GET_MEMLIMIT_PROPERTIES
// (bsd/kern/kern_memorystatus.c) and getpriority(PRIO_DARWIN_ROLE); and the checks on the
// port actions (posix_spawn, exec_handle_port_actions).
#include <errno.h>
#include <mach/mach.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

// From libsystem_kernel (spawn_private.h, libproc.h, kern_memorystatus.h, resource.h).
int posix_spawnattr_setpcontrol_np(posix_spawnattr_t*, const int);
int posix_spawnattr_setjetsam_ext(posix_spawnattr_t*, short, int, int, int);
int posix_spawnattr_set_darwin_role_np(const posix_spawnattr_t*, uint64_t);
int proc_setpcontrol(const int);
int getpriority(int, unsigned int);
extern int __proc_info(int callnum, int pid, uint32_t flavor, uint64_t arg, void* buffer, int buffersize);
int memorystatus_control(uint32_t command, int32_t pid, uint32_t flags, void* buffer, size_t buffersize);
// The system call under posix_spawn: struct _posix_spawn_args_desc is 9 size/pointer pairs,
// port actions the third.
extern int __posix_spawn(pid_t*, const char*, const uint64_t* desc, char* const*, char* const*);

#define POSIX_SPAWN_START_SUSPENDED 0x0080
#define JETSAM_ACTIVE_FATAL 0x04
#define JETSAM_HIWATER_BACKGROUND 0x02
#define JETSAM_RELAUNCH_MED 0x20
#define PRIO_DARWIN_ROLE 6
#define PRIO_DARWIN_ROLE_NON_UI 3
#define PC_MASK 0x600  // PROC_FLAG_PC_MASK

struct entry { int32_t pid, priority; uint64_t user_data; int32_t limit; uint32_t state; };
struct memlimits { int32_t active; uint32_t active_attr; int32_t inactive; uint32_t inactive_attr; };

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static uint32_t bsd_flags(pid_t pid) {
  uint32_t info[34] = {0};  // struct proc_bsdinfo, pbi_flags first
  return __proc_info(2, pid, 3 /*PROC_PIDTBSDINFO*/, 0, info, sizeof info) == sizeof info ? info[0] : ~0u;
}
static uint32_t short_flags(pid_t pid) {
  uint32_t info[16] = {0};  // struct proc_bsdshortinfo, pbsi_flags at +32
  return __proc_info(2, pid, 13 /*PROC_PIDT_SHORTBSDINFO*/, 0, info, sizeof info) == sizeof info ? info[8] : ~0u;
}

// A child that never runs (POSIX_SPAWN_START_SUSPENDED), spawned with attr.
static pid_t spawn_suspended(posix_spawnattr_t* attr) {
  posix_spawnattr_setflags(attr, POSIX_SPAWN_START_SUSPENDED);
  char* argv[] = {"/usr/local/bin/spawnpolicy", NULL};
  pid_t pid = 0;
  return posix_spawn(&pid, argv[0], NULL, attr, argv, NULL) ? -1 : pid;
}
static void reap(pid_t pid) {
  int status;
  kill(pid, SIGKILL);
  waitpid(pid, &status, 0);
}

// Spawns this program to exit at once with `count` port actions of the types given (others
// PSPA_SPECIAL with no port) in a buffer of `size` bytes (0: what they take). Returns 0 or errno.
static uint32_t g_action_port;  // the first action's port name (0: MACH_PORT_NULL)

static int spawn_actions(int count, const uint32_t* types, int ntypes, size_t size) {
  static uint8_t buf[20000];
  memset(buf, 0, sizeof buf);
  memcpy(buf, &count, 4);  // pspa_alloc
  memcpy(buf + 4, &count, 4);
  for (int i = 0; i < count && 8 + (i + 1) * 24 <= (int)sizeof buf; ++i) {
    uint32_t type = i < ntypes ? types[i] : 0, which = 4 /*TASK_BOOTSTRAP_PORT*/;
    memcpy(buf + 8 + i * 24, &type, 4);
    if (type == 0) memcpy(buf + 8 + i * 24 + 20, &which, 4);
  }
  memcpy(buf + 8 + 8, &g_action_port, 4);  // _ps_port_action new_port
  uint64_t desc[18] = {0};
  desc[4] = size ? size : 8 + 24 * (uint64_t)count;
  desc[5] = (uint64_t)buf;
  char* argv[] = {"/usr/local/bin/spawnpolicy", "exit", NULL};
  pid_t pid = 0;
  errno = 0;
  if (__posix_spawn(&pid, argv[0], desc, argv, NULL) != 0) return errno ? errno : -1;
  int status;
  waitpid(pid, &status, 0);
  return 0;
}

int main(int argc, char** argv) {
  if (argc > 1 && !strcmp(argv[1], "exit")) return 0;
  if (geteuid() != 0) { puts("spawnpolicy: not root, skipped"); return 0; }

  uint32_t types[16];
  check("port actions: one special port", spawn_actions(1, NULL, 0, 0) == 0);
  check("port actions: fewer bytes than one action EINVAL", spawn_actions(1, NULL, 0, 16) == EINVAL);
  check("port actions: count not the size EINVAL", spawn_actions(2, NULL, 0, 32) == EINVAL);
  check("port actions: past a page EINVAL", spawn_actions(683, NULL, 0, 0) == EINVAL);
  types[0] = 6;
  check("port actions: an unknown type EINVAL", spawn_actions(1, types, 1, 0) == EINVAL);
  types[0] = 2;  // PSPA_AU_SESSION: a case only with CONFIG_AUDIT, which iOS is built without
  check("port actions: PSPA_AU_SESSION EINVAL on iOS", spawn_actions(1, types, 1, 0) == EINVAL);
  for (int i = 0; i < 4; ++i) types[i] = 4;
  check("port actions: four registered ports EINVAL", spawn_actions(4, types, 4, 0) == EINVAL);
  check("port actions: three registered ports", spawn_actions(3, types, 3, 0) == 0);
  types[0] = types[1] = 5;
  check("port actions: two PAC task ports EINVAL", spawn_actions(2, types, 2, 0) == EINVAL);
  for (int i = 0; i < 15; ++i) types[i] = 1;
  check("port actions: 15 exception ports EINVAL", spawn_actions(15, types, 15, 0) == EINVAL);
  // Each valid name needs a send right in the caller's space (or is a dead name).
  mach_port_t port = 0;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
  g_action_port = port;
  check("port actions: a receive right alone EINVAL", spawn_actions(1, NULL, 0, 0) == EINVAL);
  mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
  check("port actions: a send right", spawn_actions(1, NULL, 0, 0) == 0);
  g_action_port = 0x7fff0003;
  check("port actions: a name not in the space EINVAL", spawn_actions(1, NULL, 0, 0) == EINVAL);
  g_action_port = ~0u;
  check("port actions: MACH_PORT_DEAD", spawn_actions(1, NULL, 0, 0) == 0);
  g_action_port = 0;

  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  posix_spawnattr_setpcontrol_np(&attr, 1 /*POSIX_SPAWN_PCONTROL_THROTTLE*/);
  posix_spawnattr_setjetsam_ext(&attr, JETSAM_ACTIVE_FATAL | JETSAM_RELAUNCH_MED, 40, 300, 150);
  posix_spawnattr_set_darwin_role_np(&attr, PRIO_DARWIN_ROLE_NON_UI);
  pid_t pid = spawn_suspended(&attr);
  check("spawn with pcontrol, jetsam and role", pid > 0);
  if (pid <= 0) return 1;

  check("pbi_flags: PROC_FLAG_PC_THROTTLE", (bsd_flags(pid) & PC_MASK) == 0x200);
  check("pbsi_flags: PROC_FLAG_PC_THROTTLE", (short_flags(pid) & PC_MASK) == 0x200);
  check("getpriority(PRIO_DARWIN_ROLE): the spawn's role",
        getpriority(PRIO_DARWIN_ROLE, pid) == PRIO_DARWIN_ROLE_NON_UI);

  struct entry e = {0};
  int r = memorystatus_control(1 /*GET_PRIORITY_LIST*/, pid, 0, &e, sizeof e);
  check("priority entry: one entry's size", r == (int)sizeof e);
  check("priority entry: pid, band and active limit", e.pid == pid && e.priority == 40 && e.limit == 300);
  check("priority entry: active, relaunch med", e.state == (0x80 | 0x200));
  check("priority list: size of one pid", memorystatus_control(1, pid, 0, NULL, 0) == (int)sizeof e);
  errno = 0;
  check("priority list: wrong size EINVAL", memorystatus_control(1, pid, 0, &e, 20) == -1 && errno == EINVAL);
  struct memlimits m = {0};
  r = memorystatus_control(8 /*GET_MEMLIMIT_PROPERTIES*/, pid, 0, &m, sizeof m);
  check("memlimits: as given, active fatal",
        r == 0 && m.active == 300 && m.active_attr == 1 && m.inactive == 150 && m.inactive_attr == 0);
  errno = 0;
  check("memlimits: pid 0 EINVAL", memorystatus_control(8, 0, 0, &m, sizeof m) == -1 && errno == EINVAL);
  reap(pid);
  errno = 0;
  check("priority entry: reaped pid ESRCH", memorystatus_control(1, pid, 0, &e, sizeof e) == -1 && errno == ESRCH);

  // -1 is the default band; limits not given are the default one, fatal.
  posix_spawnattr_t dflt;
  posix_spawnattr_init(&dflt);
  posix_spawnattr_setjetsam_ext(&dflt, 0, -1, 0, -1);
  pid = spawn_suspended(&dflt);
  memset(&e, 0, sizeof e);
  memset(&m, 0, sizeof m);
  memorystatus_control(1, pid, 0, &e, sizeof e);
  memorystatus_control(8, pid, 0, &m, sizeof m);
  check("band -1: JETSAM_PRIORITY_DEFAULT", e.priority == 180);
  check("no limits: the default, fatal",
        m.active > 0 && m.active == m.inactive && m.active_attr == 1 && m.inactive_attr == 1 && e.limit == m.active);
  check("no pcontrol: no PROC_FLAG_PC_*", (bsd_flags(pid) & PC_MASK) == 0);
  reap(pid);

  // No jetsam attributes: the band forkproc gives every new process, JETSAM_PRIORITY_DEFAULT.
  posix_spawnattr_t none;
  posix_spawnattr_init(&none);
  pid = spawn_suspended(&none);
  memset(&e, 0, sizeof e);
  memorystatus_control(1, pid, 0, &e, sizeof e);
  check("no JETSAM_SET: JETSAM_PRIORITY_DEFAULT", e.pid == pid && e.priority == 180);
  reap(pid);
  pid = fork();
  if (pid == 0) { pause(); _exit(0); }
  memset(&e, 0, sizeof e);
  memorystatus_control(1, pid, 0, &e, sizeof e);
  check("fork: JETSAM_PRIORITY_DEFAULT", e.pid == pid && e.priority == 180);
  reap(pid);

  // HIWATER_BACKGROUND: the active limit becomes the default one, fatal, the inactive not.
  posix_spawnattr_t hw;
  posix_spawnattr_init(&hw);
  posix_spawnattr_setjetsam_ext(&hw, JETSAM_HIWATER_BACKGROUND | 0x08, 0, 100, 50);
  pid = spawn_suspended(&hw);
  memset(&m, 0, sizeof m);
  memorystatus_control(8, pid, 0, &m, sizeof m);
  check("hiwater background: default active fatal, inactive not",
        m.active > 100 && m.active_attr == 1 && m.inactive == 50 && m.inactive_attr == 0);
  reap(pid);

  // PROC_SELFSET_PCONTROL on the caller.
  check("proc_setpcontrol(SUSPEND)", proc_setpcontrol(2) == 0 && (bsd_flags(getpid()) & PC_MASK) == 0x400);
  errno = 0;
  check("PROC_SELFSET_PCONTROL past P_PCMAX EINVAL",
        __proc_info(5 /*SETCONTROL*/, getpid(), 1, 4, NULL, 0) == -1 && errno == EINVAL);
  errno = 0;
  check("PROC_SELFSET_PCONTROL of another pid EINVAL",
        __proc_info(5, getpid() + 1000, 1, 1, NULL, 0) == -1 && errno == EINVAL);
  check("pcontrol kept after refusals", (bsd_flags(getpid()) & PC_MASK) == 0x400);

  puts(bad ? "spawnpolicy: FAIL" : "spawnpolicy: all ok");
  if (!bad) puts("done");  // scripts/test-guest.sh looks for it
  return bad != 0;
}
