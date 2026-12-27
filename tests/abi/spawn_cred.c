// SPDX-License-Identifier: GPL-3.0-or-later

// Non-root posix_spawn with _posix_spawn_posix_cred_info
// (posix_spawnattr_set_{uid,gid,groups,login}_np): XNU checks size (ERANGE) before
// superuser privilege (EPERM), ignores null pointers or zero sizes, and rejects
// unprivileged requests before copyin or path lookup, including with POSIX_SPAWN_SETEXEC.
#include <errno.h>
#include <spawn.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "abi.h"

extern char** environ;
extern int posix_spawnattr_set_uid_np(posix_spawnattr_t* attr, uid_t uid);
extern int posix_spawnattr_set_gid_np(posix_spawnattr_t* attr, gid_t gid);
extern int posix_spawnattr_set_groups_np(posix_spawnattr_t* attr, int ngroups, gid_t* groups,
                                         uid_t gmuid);
extern int posix_spawnattr_set_login_np(posix_spawnattr_t* attr, const char* login);

// Origin of the Darwin interface definitions below:
// - BSD_posix_spawn (244): XNU bsd/kern/syscalls.master (kernel/gen/trap_names.inc).
// - struct _posix_spawn_args_desc and struct _posix_spawn_posix_cred_info (340 bytes)
//   and POSIX_SPAWN_POSIX_CRED_UID (0x10000): XNU bsd/sys/spawn_internal.h.
#define BSD_posix_spawn 244
#define SPAWN_CRED_UID 0x00010000u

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
  uint64_t reserved[46];  // pad to 512 bytes so newer XNU versions see zeroed trailing fields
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

static char* program;

static int spawn_with_attr(const posix_spawnattr_t* attr) {
  pid_t child = -1;
  char* args[] = {program, "child", NULL};
  int err = posix_spawn(&child, program, NULL, attr, args, environ);
  if (!err && child > 0) {
    int st = 0;
    waitpid(child, &st, 0);
  }
  return err;
}

static void setexec_uid(void) {
  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  posix_spawnattr_set_uid_np(&attr, getuid());
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC);
  char* args[] = {program, "child", NULL};
  int err = posix_spawn(NULL, program, NULL, &attr, args, environ);
  posix_spawnattr_destroy(&attr);
  _exit(err);
}

static void setexec_gid(void) {
  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  posix_spawnattr_set_gid_np(&attr, getgid());
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC);
  char* args[] = {program, "child", NULL};
  int err = posix_spawn(NULL, program, NULL, &attr, args, environ);
  posix_spawnattr_destroy(&attr);
  _exit(err);
}

static void setexec_groups(void) {
  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  gid_t g = getgid();
  posix_spawnattr_set_groups_np(&attr, 1, &g, getuid());
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC);
  char* args[] = {program, "child", NULL};
  int err = posix_spawn(NULL, program, NULL, &attr, args, environ);
  posix_spawnattr_destroy(&attr);
  _exit(err);
}

int main(int argc, char** argv) {
  if (argc > 1 && !strcmp(argv[1], "child")) return 0;
  // Match macOS's non-root test runner when started as root under ikernel.
  if (geteuid() == 0 && (setgid(501) != 0 || setuid(501) != 0)) return 1;
  program = argv[0];

  posix_spawnattr_t attr;
  gid_t g = getgid();

  posix_spawnattr_init(&attr);
  posix_spawnattr_set_uid_np(&attr, getuid());
  REC("non-root same uid", "err=%d", spawn_with_attr(&attr));
  posix_spawnattr_destroy(&attr);

  posix_spawnattr_init(&attr);
  posix_spawnattr_set_uid_np(&attr, 0);
  REC("non-root uid 0", "err=%d", spawn_with_attr(&attr));
  posix_spawnattr_destroy(&attr);

  posix_spawnattr_init(&attr);
  posix_spawnattr_set_gid_np(&attr, getgid());
  REC("non-root same gid", "err=%d", spawn_with_attr(&attr));
  posix_spawnattr_destroy(&attr);

  posix_spawnattr_init(&attr);
  posix_spawnattr_set_gid_np(&attr, 0);
  REC("non-root gid 0", "err=%d", spawn_with_attr(&attr));
  posix_spawnattr_destroy(&attr);

  posix_spawnattr_init(&attr);
  posix_spawnattr_set_groups_np(&attr, 1, &g, getuid());
  REC("non-root groups", "err=%d", spawn_with_attr(&attr));
  posix_spawnattr_destroy(&attr);

  posix_spawnattr_init(&attr);
  posix_spawnattr_set_login_np(&attr, "mobile");
  REC("non-root login", "err=%d", spawn_with_attr(&attr));
  posix_spawnattr_destroy(&attr);

  abi_child("setexec same uid", setexec_uid);
  abi_child("setexec same gid", setexec_gid);
  abi_child("setexec groups", setexec_groups);

  // Raw descriptor size, null/zero ignore, and validation order.
  size_t page = (size_t)getpagesize();
  void* bad = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (bad == MAP_FAILED) return 1;

  char* args[] = {program, "child", NULL};
  struct raw_posix_cred_info ci;
  struct raw_spawn_args_desc ad;
  pid_t child;

  memset(&ad, 0, sizeof ad);
  ad.posix_cred_info_size = sizeof ci;
  ad.posix_cred_info = NULL;
  child = -1;
  int err = raw_posix_spawn(&child, program, &ad, args, environ);
  if (!err && child > 0) waitpid(child, NULL, 0);
  REC("raw null ptr size 340", "err=%d", err);

  memset(&ad, 0, sizeof ad);
  ad.posix_cred_info_size = 16;
  ad.posix_cred_info = NULL;
  child = -1;
  err = raw_posix_spawn(&child, program, &ad, args, environ);
  if (!err && child > 0) waitpid(child, NULL, 0);
  REC("raw null ptr size 16", "err=%d", err);

  memset(&ad, 0, sizeof ad);
  ad.posix_cred_info_size = 0;
  ad.posix_cred_info = bad;
  child = -1;
  err = raw_posix_spawn(&child, program, &ad, args, environ);
  if (!err && child > 0) waitpid(child, NULL, 0);
  REC("raw zero size bad ptr", "err=%d", err);

  memset(&ci, 0, sizeof ci);
  ci.flags = SPAWN_CRED_UID;
  ci.uid = getuid();
  memset(&ad, 0, sizeof ad);
  ad.posix_cred_info = &ci;

  ad.posix_cred_info_size = sizeof(ci) - 4;
  REC("raw size 336", "err=%d", raw_posix_spawn(&child, program, &ad, args, environ));

  ad.posix_cred_info_size = sizeof(ci) + 4;
  REC("raw size 344", "err=%d", raw_posix_spawn(&child, program, &ad, args, environ));

  ad.posix_cred_info_size = sizeof ci;
  ad.posix_cred_info = bad;
  REC("raw non-root bad ptr", "err=%d", raw_posix_spawn(&child, program, &ad, args, environ));

  ci.flags = 0;
  ad.posix_cred_info = &ci;
  REC("raw non-root flags 0", "err=%d", raw_posix_spawn(&child, program, &ad, args, environ));

  ci.flags = SPAWN_CRED_UID;
  REC("raw non-root missing path", "err=%d",
      raw_posix_spawn(&child, "/no/such/binary", &ad, args, environ));

  // Combined error precedence: file_actions copy/validation runs before posix_cred_info
  // (EFAULT/EINVAL win over EPERM/ERANGE), while PSFA_CHDIR path lookup runs after.
  memset(&ad, 0, sizeof ad);
  ad.file_actions_size = 1048;
  ad.file_actions = bad;
  ad.posix_cred_info_size = sizeof ci;
  ad.posix_cred_info = &ci;
  REC("raw bad fa ptr + non-root pcred", "err=%d",
      raw_posix_spawn(&child, program, &ad, args, environ));

  ad.posix_cred_info_size = sizeof(ci) - 4;
  REC("raw bad fa ptr + bad pcred size", "err=%d",
      raw_posix_spawn(&child, program, &ad, args, environ));

  uint8_t tiny_fa[4] = {};
  ad.file_actions_size = sizeof tiny_fa;
  ad.file_actions = tiny_fa;
  ad.posix_cred_info_size = sizeof ci;
  REC("raw short fa size + non-root pcred", "err=%d",
      raw_posix_spawn(&child, program, &ad, args, environ));

  uint8_t chdir_fa[8 + 1040] = {};
  int one = 1, psfa_chdir = 5;
  memcpy(chdir_fa, &one, 4);
  memcpy(chdir_fa + 4, &one, 4);
  memcpy(chdir_fa + 8, &psfa_chdir, 4);
  strcpy((char*)chdir_fa + 16, "/no/such/dir");
  ad.file_actions_size = sizeof chdir_fa;
  ad.file_actions = chdir_fa;
  REC("raw bad chdir + non-root pcred", "err=%d",
      raw_posix_spawn(&child, program, &ad, args, environ));

  munmap(bad, page);
  ABI_END();
  return 0;
}
