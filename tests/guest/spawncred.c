// SPDX-License-Identifier: GPL-3.0-or-later

// posix_spawnattr_set_{uid,gid,groups,login}_np (_posix_spawn_posix_cred_info):
// verifies XNU semantics for root credential overrides (UID, GID, GROUPS updating egid,
// ngroups==0, KAUTH_UID_NONE/KAUTH_GID_NONE, login, persona precedence, PSFA_OPEN before
// credential drop, POSIX_SPAWN_SETEXEC -> ENOTSUP, raw attr_size==0, ERANGE/EFAULT/EINVAL,
// setuid-image interaction) and non-root EPERM rejection. Also POSIX_SPAWN_RESETIDS, which gives
// the child the parent's real ids and no other groups, and posix_spawnattr_setexceptionports_np's
// port action (PSPA_EXCEPTION), which sets the child task's exception port.
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/kauth.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;
extern int issetugid(void);
extern int posix_spawnattr_set_uid_np(posix_spawnattr_t* attr, uid_t uid);
extern int posix_spawnattr_set_gid_np(posix_spawnattr_t* attr, gid_t gid);
extern int posix_spawnattr_set_groups_np(posix_spawnattr_t* attr, int ngroups, gid_t* groups,
                                         uid_t gmuid);
extern int posix_spawnattr_set_login_np(posix_spawnattr_t* attr, const char* login);
extern int posix_spawnattr_setexceptionports_np(posix_spawnattr_t*, exception_mask_t, mach_port_t,
                                                exception_behavior_t, thread_state_flavor_t);
#define EXC_BEHAVIOR (EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES)

// Origin of the Darwin interface definitions below:
// - BSD_posix_spawn (244): XNU bsd/kern/syscalls.master (kernel/gen/trap_names.inc).
// - struct _posix_spawn_args_desc, struct _posix_spawn_posix_cred_info (340 bytes),
//   _posix_spawn_persona_info, and POSIX_SPAWN_POSIX_CRED_* / PERSONA_* flags:
//   XNU bsd/sys/spawn_internal.h.
#define BSD_posix_spawn 244
#define SPAWN_CRED_UID 0x00010000u
#define SPAWN_CRED_GID 0x00020000u
#define SPAWN_CRED_GROUPS 0x00040000u

struct raw_posix_cred_info {
  uint32_t flags;
  uint32_t uid;
  uint32_t gid;
  uint32_t ngroups;
  uint32_t groups[16];
  uint32_t gmuid;
  char login[256];
};

struct raw_spawn_args_desc {
  size_t attr_size;
  void* attrp;
  size_t file_actions_size;
  void* file_actions;
  size_t port_actions_size;
  void* port_actions;
  size_t mac_extensions_size;
  void* mac_extensions;
  size_t coal_info_size;
  void* coal_info;
  size_t persona_info_size;
  void* persona_info;
  size_t posix_cred_info_size;
  void* posix_cred_info;
  size_t subsystem_root_path_size;
  void* subsystem_root_path;
  size_t conclave_id_size;
  void* conclave_id;
  uint64_t reserved[46];  // pad to 512 bytes for forward compatibility
};

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static int raw_posix_spawn(pid_t* pid, const char* path, const struct raw_spawn_args_desc* ad,
                           char* const argv[], char* const envp[]) {
  errno = 0;
  int r = (int)syscall(BSD_posix_spawn, pid, path, ad, argv, envp);
  return r < 0 ? errno : 0;
}
#pragma clang diagnostic pop

struct cred_report {
  uid_t ruid;
  uid_t euid;
  gid_t rgid;
  gid_t egid;
  int tainted;
  int setuid0_err;
  int nonroot_spawn_uid_err;
  int nonroot_spawn_gid_err;
  int nonroot_spawn_groups_err;
  int nonroot_spawn_login_err;
  int nonroot_setexec_err;
  int ngroups;
  gid_t groups[16];
};

static int child_report(const char* self) {
  struct cred_report r;
  memset(&r, 0, sizeof r);
  r.ruid = getuid();
  r.euid = geteuid();
  r.rgid = getgid();
  r.egid = getegid();
  r.tainted = issetugid();
  r.ngroups = getgroups(16, r.groups);
  if (r.euid != 0) {
    errno = 0;
    r.setuid0_err = setuid(0) == 0 ? 0 : errno;

    // Non-root child must be refused all posix_spawnattr_set_*_np calls.
    char* args[] = {(char*)self, "--noop", NULL};
    pid_t pid = -1;
    posix_spawnattr_t a;

    posix_spawnattr_init(&a);
    posix_spawnattr_set_uid_np(&a, r.ruid);
    r.nonroot_spawn_uid_err = posix_spawn(&pid, self, NULL, &a, args, environ);
    posix_spawnattr_destroy(&a);

    posix_spawnattr_init(&a);
    posix_spawnattr_set_gid_np(&a, r.rgid);
    r.nonroot_spawn_gid_err = posix_spawn(&pid, self, NULL, &a, args, environ);
    posix_spawnattr_destroy(&a);

    posix_spawnattr_init(&a);
    gid_t g = r.rgid;
    posix_spawnattr_set_groups_np(&a, 1, &g, r.ruid);
    r.nonroot_spawn_groups_err = posix_spawn(&pid, self, NULL, &a, args, environ);
    posix_spawnattr_destroy(&a);

    posix_spawnattr_init(&a);
    posix_spawnattr_set_login_np(&a, "mobile");
    r.nonroot_spawn_login_err = posix_spawn(&pid, self, NULL, &a, args, environ);
    posix_spawnattr_destroy(&a);

    posix_spawnattr_init(&a);
    posix_spawnattr_set_uid_np(&a, 0);
    posix_spawnattr_setflags(&a, POSIX_SPAWN_SETEXEC);
    r.nonroot_setexec_err = posix_spawn(NULL, self, NULL, &a, args, environ);
    posix_spawnattr_destroy(&a);
  }
  ssize_t n = write(STDOUT_FILENO, &r, sizeof r);
  return n == (ssize_t)sizeof r ? 0 : 2;
}

static struct cred_report read_report_fd(int fd) {
  struct cred_report r;
  memset(&r, 0, sizeof r);
  size_t got = 0;
  while (got < sizeof r) {
    ssize_t n = read(fd, (char*)&r + got, sizeof r - got);
    if (n < 0 && errno == EINTR) continue;
    assert(n > 0);
    got += (size_t)n;
  }
  return r;
}

static struct cred_report spawn_and_read(const char* path, const posix_spawnattr_t* attr) {
  int pfd[2];
  assert(pipe(pfd) == 0);
  posix_spawn_file_actions_t fa;
  assert(posix_spawn_file_actions_init(&fa) == 0);
  assert(posix_spawn_file_actions_addclose(&fa, pfd[0]) == 0);
  assert(posix_spawn_file_actions_adddup2(&fa, pfd[1], STDOUT_FILENO) == 0);
  assert(posix_spawn_file_actions_addclose(&fa, pfd[1]) == 0);

  pid_t child = -1;
  char* args[] = {(char*)path, "--report", NULL};
  int err = posix_spawn(&child, path, &fa, attr, args, environ);
  posix_spawn_file_actions_destroy(&fa);
  close(pfd[1]);
  assert(err == 0 && child > 0);

  struct cred_report r = read_report_fd(pfd[0]);
  close(pfd[0]);
  int st = 0;
  assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  return r;
}

static struct cred_report raw_spawn_and_read(const char* path, const struct raw_spawn_args_desc* ad) {
  int pfd[2];
  assert(pipe(pfd) == 0);
  pid_t helper = fork();
  assert(helper >= 0);
  if (helper == 0) {
    close(pfd[0]);
    assert(dup2(pfd[1], STDOUT_FILENO) == STDOUT_FILENO);
    close(pfd[1]);
    char* args[] = {(char*)path, "--report", NULL};
    pid_t child = -1;
    int err = raw_posix_spawn(&child, path, ad, args, environ);
    if (err != 0 || child <= 0) _exit(err ? err : 98);
    int cst = 0;
    if (waitpid(child, &cst, 0) != child || !WIFEXITED(cst) || WEXITSTATUS(cst) != 0) _exit(97);
    _exit(0);
  }
  close(pfd[1]);
  struct cred_report r = read_report_fd(pfd[0]);
  close(pfd[0]);
  int st = 0;
  assert(waitpid(helper, &st, 0) == helper && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  return r;
}

// Exits 0 where the crash port posix_spawnattr_setexceptionports_np asked for is this task's.
static int exception_port(void) {
  exception_mask_t masks[EXC_TYPES_COUNT];
  mach_msg_type_number_t count = EXC_TYPES_COUNT;
  mach_port_t ports[EXC_TYPES_COUNT];
  exception_behavior_t behaviors[EXC_TYPES_COUNT];
  thread_state_flavor_t flavors[EXC_TYPES_COUNT];
  if (task_get_exception_ports(mach_task_self(), EXC_MASK_CRASH, masks, &count, ports, behaviors, flavors)) return 8;
  return count == 1 && masks[0] == EXC_MASK_CRASH && ports[0] != MACH_PORT_NULL && behaviors[0] == EXC_BEHAVIOR &&
                 flavors[0] == ARM_THREAD_STATE64
             ? 0
             : 9;
}

static int copy_file(const char* src, const char* dst) {
  int in = open(src, O_RDONLY);
  if (in < 0) return -1;
  int out = open(dst, O_CREAT | O_EXCL | O_WRONLY, 0755);
  if (out < 0) {
    close(in);
    return -1;
  }
  char buf[16384];
  for (;;) {
    ssize_t n = read(in, buf, sizeof buf);
    if (n < 0 && errno == EINTR) continue;
    if (n == 0) break;
    if (n < 0) {
      close(in);
      close(out);
      return -1;
    }
    ssize_t off = 0;
    while (off < n) {
      ssize_t w = write(out, buf + off, (size_t)(n - off));
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) {
        close(in);
        close(out);
        return -1;
      }
      off += w;
    }
  }
  close(in);
  close(out);
  return 0;
}

int main(int argc, char** argv) {
  const char* self = argv[0];
  if (argc > 1 && !strcmp(argv[1], "--noop")) return 0;
  if (argc > 1 && !strcmp(argv[1], "--report")) return child_report(self);
  if (argc > 1 && !strcmp(argv[1], "--exception-port")) return exception_port();
  if (argc > 1 && !strcmp(argv[1], "--write-fd3")) {
    const char msg[] = "ok";
    if (getuid() != 501 || geteuid() != 501) return 10;
    return write(3, msg, 2) == 2 ? 0 : 11;
  }
  if (argc > 2 && !strcmp(argv[1], "--expect-open-eacces")) {
    if (getuid() != 501 || geteuid() != 501) return 10;
    errno = 0;
    int fd = open(argv[2], O_WRONLY | O_TRUNC);
    if (fd >= 0) {
      close(fd);
      return 11;
    }
    return errno == EACCES ? 0 : 12;
  }

  assert(geteuid() == 0);

  // Give the parent extra supplementary groups so we prove child replacement drops them.
  gid_t parent_groups[] = {0, 1, 2, 80};
  assert(setgroups(4, parent_groups) == 0);

  // 1. UID only: drops ruid/euid/svuid, leaves gid/groups inherited, cannot regain root.
  {
    posix_spawnattr_t attr;
    assert(posix_spawnattr_init(&attr) == 0);
    assert(posix_spawnattr_set_uid_np(&attr, 501) == 0);
    struct cred_report r = spawn_and_read(self, &attr);
    posix_spawnattr_destroy(&attr);
    assert(r.ruid == 501 && r.euid == 501);
    assert(r.rgid == 0 && r.egid == 0);
    assert(r.tainted == 0);
    assert(r.setuid0_err == EPERM);
    assert(r.nonroot_spawn_uid_err == EPERM);
    assert(r.nonroot_spawn_gid_err == EPERM);
    assert(r.nonroot_spawn_groups_err == EPERM);
    assert(r.nonroot_spawn_login_err == EPERM);
    assert(r.nonroot_setexec_err == EPERM);
    assert(r.ngroups == 4 && r.groups[0] == 0 && r.groups[3] == 80);
  }

  // 2. GID only and UID+GID without GROUPS: updates rgid/egid/svgid and replaces the
  // old primary group (wheel, gid 0) in the group list rather than leaving gid 0 behind;
  // choosing a GID already in the supplementary list swaps it with the old primary (XNU
  // kauth_cred_change_egid).
  {
    posix_spawnattr_t attr;
    assert(posix_spawnattr_init(&attr) == 0);
    assert(posix_spawnattr_set_gid_np(&attr, 501) == 0);
    struct cred_report r_gid = spawn_and_read(self, &attr);
    posix_spawnattr_destroy(&attr);
    assert(r_gid.ruid == 0 && r_gid.euid == 0);
    assert(r_gid.rgid == 501 && r_gid.egid == 501);
    assert(r_gid.ngroups == 4 && r_gid.groups[0] == 501 && r_gid.groups[1] == 1 &&
           r_gid.groups[2] == 2 && r_gid.groups[3] == 80);

    assert(posix_spawnattr_init(&attr) == 0);
    assert(posix_spawnattr_set_uid_np(&attr, 501) == 0);
    assert(posix_spawnattr_set_gid_np(&attr, 501) == 0);
    struct cred_report r = spawn_and_read(self, &attr);
    posix_spawnattr_destroy(&attr);
    assert(r.ruid == 501 && r.euid == 501);
    assert(r.rgid == 501 && r.egid == 501);
    assert(r.ngroups == 4 && r.groups[0] == 501 && r.groups[1] == 1 && r.groups[2] == 2 &&
           r.groups[3] == 80);

    assert(posix_spawnattr_init(&attr) == 0);
    assert(posix_spawnattr_set_uid_np(&attr, 501) == 0);
    assert(posix_spawnattr_set_gid_np(&attr, 80) == 0);
    struct cred_report r_swap = spawn_and_read(self, &attr);
    posix_spawnattr_destroy(&attr);
    assert(r_swap.ruid == 501 && r_swap.euid == 501);
    assert(r_swap.rgid == 80 && r_swap.egid == 80);
    assert(r_swap.ngroups == 4 && r_swap.groups[0] == 80 && r_swap.groups[1] == 1 &&
           r_swap.groups[2] == 2 && r_swap.groups[3] == 0);
  }

  // 3. GROUPS only: sets egid = groups[0] and drops parent wheel (gid 0), matching XNU.
  {
    posix_spawnattr_t attr;
    assert(posix_spawnattr_init(&attr) == 0);
    gid_t gs[] = {20, 80};
    assert(posix_spawnattr_set_groups_np(&attr, 2, gs, 501) == 0);
    struct cred_report r = spawn_and_read(self, &attr);
    posix_spawnattr_destroy(&attr);
    assert(r.ruid == 0 && r.euid == 0);
    assert(r.rgid == 0 && r.egid == 20);
    assert(r.ngroups == 2 && r.groups[0] == 20 && r.groups[1] == 80);
  }

  // 4. UID + GID + GROUPS together (including GID != groups[0]): GID sets rgid/svgid,
  // GROUPS sets egid = groups[0] and drops parent groups, UID sets ruid/euid/svuid.
  {
    posix_spawnattr_t attr;
    assert(posix_spawnattr_init(&attr) == 0);
    gid_t gs[] = {20, 80, 20, 12};
    assert(posix_spawnattr_set_uid_np(&attr, 501) == 0);
    assert(posix_spawnattr_set_gid_np(&attr, 501) == 0);
    assert(posix_spawnattr_set_groups_np(&attr, 4, gs, 501) == 0);
    struct cred_report r = spawn_and_read(self, &attr);
    posix_spawnattr_destroy(&attr);
    assert(r.ruid == 501 && r.euid == 501);
    assert(r.rgid == 501 && r.egid == 20);
    assert(r.tainted == 0);
    assert(r.setuid0_err == EPERM);
    // Repeats are kept, as XNU's kauth_cred_model_setgroups does.
    assert(r.ngroups == 4 && r.groups[0] == 20 && r.groups[1] == 80 && r.groups[2] == 20 && r.groups[3] == 12);
  }

  // 5. Root posix_spawnattr_set_login_np succeeds cleanly.
  {
    posix_spawnattr_t attr;
    assert(posix_spawnattr_init(&attr) == 0);
    assert(posix_spawnattr_set_login_np(&attr, "mobile") == 0);
    struct cred_report r = spawn_and_read(self, &attr);
    posix_spawnattr_destroy(&attr);
    assert(r.ruid == 0 && r.euid == 0);
  }

  // 6. Parent credentials must remain completely unchanged.
  {
    gid_t cur[16];
    int n = getgroups(16, cur);
    assert(getuid() == 0 && geteuid() == 0 && getgid() == 0 && getegid() == 0);
    assert(n == 4 && cur[0] == 0 && cur[1] == 1 && cur[2] == 2 && cur[3] == 80);
  }

  // 7. Root + POSIX_SPAWN_SETEXEC + posix_cred_info returns ENOTSUP (XNU kern_exec.c),
  // leaving the caller alive with unchanged credentials.
  {
    posix_spawnattr_t attr;
    assert(posix_spawnattr_init(&attr) == 0);
    gid_t gs[] = {501, 20};
    assert(posix_spawnattr_set_uid_np(&attr, 501) == 0);
    assert(posix_spawnattr_set_gid_np(&attr, 501) == 0);
    assert(posix_spawnattr_set_groups_np(&attr, 2, gs, 501) == 0);
    assert(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC) == 0);
    char* args[] = {(char*)self, "--noop", NULL};
    assert(posix_spawn(NULL, self, NULL, &attr, args, environ) == ENOTSUP);
    posix_spawnattr_destroy(&attr);
    assert(getuid() == 0 && geteuid() == 0 && getgid() == 0 && getegid() == 0);
  }

  // 8. Raw syscall checks as root: ERANGE, EFAULT, EINVAL, null ignore, attr_size==0
  // skip-adopt, ngroups==0 (egid=0), KAUTH_UID_NONE/KAUTH_GID_NONE, and persona precedence.
  {
    size_t page = (size_t)getpagesize();
    void* bad = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(bad != MAP_FAILED);

    char* args[] = {(char*)self, "--noop", NULL};
    uint8_t min_attr[16] = {};
    struct raw_posix_cred_info ci;
    struct raw_spawn_args_desc ad;
    pid_t child = -1;

    memset(&ci, 0, sizeof ci);
    memset(&ad, 0, sizeof ad);
    ad.attr_size = sizeof min_attr;
    ad.attrp = min_attr;
    ad.posix_cred_info = &ci;
    ad.posix_cred_info_size = sizeof(ci) - 4;
    assert(raw_posix_spawn(&child, self, &ad, args, environ) == ERANGE);
    ad.posix_cred_info_size = sizeof(ci) + 4;
    assert(raw_posix_spawn(&child, self, &ad, args, environ) == ERANGE);

    ad.posix_cred_info_size = sizeof ci;
    ad.posix_cred_info = bad;
    assert(raw_posix_spawn(&child, self, &ad, args, environ) == EFAULT);

    ci.flags = SPAWN_CRED_GROUPS;
    ci.ngroups = 17;
    ad.posix_cred_info = &ci;
    assert(raw_posix_spawn(&child, self, &ad, args, environ) == EINVAL);

    ad.posix_cred_info = NULL;
    child = -1;
    assert(raw_posix_spawn(&child, self, &ad, args, environ) == 0 && child > 0);
    int st = 0;
    assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // attr_size == 0 validates the block but does not adopt it (XNU ip_px_sa == NULL).
    memset(&ci, 0, sizeof ci);
    ci.flags = SPAWN_CRED_UID;
    ci.uid = 501;
    memset(&ad, 0, sizeof ad);
    ad.posix_cred_info_size = sizeof ci;
    ad.posix_cred_info = &ci;
    struct cred_report r0 = raw_spawn_and_read(self, &ad);
    assert(r0.ruid == 0 && r0.euid == 0);

    // ngroups == 0 with valid attr sets egid = 0 and clears supplementary groups.
    memset(&ci, 0, sizeof ci);
    ci.flags = SPAWN_CRED_UID | SPAWN_CRED_GID | SPAWN_CRED_GROUPS;
    ci.uid = 501;
    ci.gid = 501;
    ci.ngroups = 0;
    memset(&ad, 0, sizeof ad);
    ad.attr_size = sizeof min_attr;
    ad.attrp = min_attr;
    ad.posix_cred_info_size = sizeof ci;
    ad.posix_cred_info = &ci;
    struct cred_report r_empty = raw_spawn_and_read(self, &ad);
    assert(r_empty.ruid == 501 && r_empty.euid == 501);
    assert(r_empty.rgid == 501 && r_empty.egid == 0);
    assert(r_empty.ngroups == 1 && r_empty.groups[0] == 0);

    // KAUTH_UID_NONE / KAUTH_GID_NONE leave UID/GID unchanged.
    memset(&ci, 0, sizeof ci);
    ci.flags = SPAWN_CRED_UID | SPAWN_CRED_GID;
    ci.uid = KAUTH_UID_NONE;
    ci.gid = KAUTH_GID_NONE;
    struct cred_report r_none = raw_spawn_and_read(self, &ad);
    assert(r_none.ruid == 0 && r_none.euid == 0 && r_none.rgid == 0 && r_none.egid == 0);

    // Both posix_cred_info and persona_info: persona overrides UID/GID after posix_cred.
    uint32_t persona[4] = {1000, SPAWN_CRED_UID | SPAWN_CRED_GID, 502, 20};
    memset(&ci, 0, sizeof ci);
    ci.flags = SPAWN_CRED_UID | SPAWN_CRED_GID | SPAWN_CRED_GROUPS;
    ci.uid = 501;
    ci.gid = 501;
    ci.ngroups = 2;
    ci.groups[0] = 80;
    ci.groups[1] = 12;
    ad.persona_info_size = sizeof persona;
    ad.persona_info = persona;
    struct cred_report r_both = raw_spawn_and_read(self, &ad);
    assert(r_both.ruid == 502 && r_both.euid == 502);
    assert(r_both.rgid == 20 && r_both.egid == 20);
    // The persona's gid takes the place of the first group (kauth_cred_change_egid).
    assert(r_both.ngroups == 2 && r_both.groups[0] == 20 && r_both.groups[1] == 12);

    munmap(bad, page);
  }

  // 9. PSFA_OPEN runs with the parent's root credentials before dropping to UID 501.
  // Use mode 0400 so ikernel stores the virtual mode xattr and enforces EACCES on direct
  // UID 501 writes, proving the spawn file action succeeded because it ran as root.
  {
    char dir[] = "/tmp/spawncred-open-XXXXXX";
    assert(mkdtemp(dir) != NULL);
    char root_file[256];
    snprintf(root_file, sizeof root_file, "%s/root_only", dir);
    int f = open(root_file, O_CREAT | O_EXCL | O_RDWR, 0600);
    assert(f >= 0);
    close(f);
    assert(chown(root_file, 0, 0) == 0 && chmod(root_file, 0400) == 0);

    // Negative control: a child already running as UID 501 gets EACCES opening the file.
    {
      posix_spawnattr_t attr;
      assert(posix_spawnattr_init(&attr) == 0);
      assert(posix_spawnattr_set_uid_np(&attr, 501) == 0);
      assert(posix_spawnattr_set_gid_np(&attr, 501) == 0);
      char* args[] = {(char*)self, "--expect-open-eacces", root_file, NULL};
      pid_t child = -1;
      assert(posix_spawn(&child, self, NULL, &attr, args, environ) == 0 && child > 0);
      posix_spawnattr_destroy(&attr);
      int st = 0;
      assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }

    posix_spawn_file_actions_t fa;
    assert(posix_spawn_file_actions_init(&fa) == 0);
    assert(posix_spawn_file_actions_addopen(&fa, 3, root_file, O_WRONLY | O_TRUNC, 0) == 0);
    posix_spawnattr_t attr;
    assert(posix_spawnattr_init(&attr) == 0);
    assert(posix_spawnattr_set_uid_np(&attr, 501) == 0);
    assert(posix_spawnattr_set_gid_np(&attr, 501) == 0);
    char* args[] = {(char*)self, "--write-fd3", NULL};
    pid_t child = -1;
    assert(posix_spawn(&child, self, &fa, &attr, args, environ) == 0 && child > 0);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&attr);
    int st = 0;
    assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    char check_buf[8] = {};
    int rf = open(root_file, O_RDONLY);
    assert(rf >= 0 && read(rf, check_buf, sizeof check_buf) == 2 && !memcmp(check_buf, "ok", 2));
    close(rf);
    unlink(root_file);
    rmdir(dir);
  }

  // 10. A setuid-root image after spawn credential adoption: iOS has no CONFIG_SETUID, so the ids
  // stay 501, and issetugid says 1 all the same (XNU exec_handle_sugid).
  {
    char exe[1024] = {};
    uint32_t exe_sz = sizeof exe;
    assert(_NSGetExecutablePath(exe, &exe_sz) == 0);
    char dir[] = "/tmp/spawncred-suid-XXXXXX";
    assert(mkdtemp(dir) != NULL);
    char tmp_path[256];
    snprintf(tmp_path, sizeof tmp_path, "%s/bin", dir);
    int staged = copy_file(exe, tmp_path) == 0 && chown(tmp_path, 0, 0) == 0 &&
                 chmod(tmp_path, 04755) == 0;
    if (staged) {
      posix_spawnattr_t attr;
      assert(posix_spawnattr_init(&attr) == 0);
      assert(posix_spawnattr_set_uid_np(&attr, 501) == 0);
      assert(posix_spawnattr_set_gid_np(&attr, 501) == 0);
      struct cred_report r = spawn_and_read(tmp_path, &attr);
      posix_spawnattr_destroy(&attr);
      unlink(tmp_path);
      rmdir(dir);
      assert(r.ruid == 501 && r.euid == 501 && r.rgid == 501 && r.egid == 501 && r.tainted == 1);
    } else {
      unlink(tmp_path);
      rmdir(dir);
      assert(!"failed to stage setuid copy");
    }
  }

  // 11. POSIX_SPAWN_RESETIDS of a parent whose real uid is 501 and effective uid root.
  {
    pid_t helper = fork();
    if (helper == 0) {
      gid_t groups[] = {20, 80};
      assert(setgid(20) == 0 && setgroups(2, groups) == 0 && setreuid(501, 0) == 0);
      posix_spawnattr_t attr;
      assert(posix_spawnattr_init(&attr) == 0);
      assert(posix_spawnattr_setflags(&attr, POSIX_SPAWN_RESETIDS) == 0);
      struct cred_report r = spawn_and_read(self, &attr);
      assert(r.ruid == 501 && r.euid == 501 && r.rgid == 20 && r.egid == 20);
      assert(r.ngroups == 1 && r.groups[0] == 20);
      _exit(0);
    }
    int st = 0;
    assert(waitpid(helper, &st, 0) == helper && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  }

  // 12. posix_spawnattr_setexceptionports_np sets the child's exception port.
  {
    mach_port_t port = MACH_PORT_NULL;
    assert(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) == 0);
    assert(mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND) == 0);
    posix_spawnattr_t attr;
    assert(posix_spawnattr_init(&attr) == 0);
    assert(posix_spawnattr_setexceptionports_np(&attr, EXC_MASK_CRASH, port, EXC_BEHAVIOR, ARM_THREAD_STATE64) == 0);
    char* args[] = {(char*)self, "--exception-port", NULL};
    pid_t child = -1;
    assert(posix_spawn(&child, self, NULL, &attr, args, environ) == 0 && child > 0);
    posix_spawnattr_destroy(&attr);
    int st = 0;
    assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  }

  printf("done\n");
  return 0;
}
