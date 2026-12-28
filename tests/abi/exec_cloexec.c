// SPDX-License-Identifier: GPL-3.0-or-later

// Verify FD_CLOEXEC / O_CLOEXEC / F_DUPFD_CLOEXEC / dup3(O_CLOEXEC) / FIOCLEX /
// FIONCLEX / shm_open / posix_spawn file actions across execve, posix_spawn, and
// POSIX_SPAWN_SETEXEC for regular files, directories, /dev/null, and sockets.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <netinet/in.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "abi.h"

extern int fileport_makeport(int fd, mach_port_t* port);
extern int fileport_makefd(mach_port_t port);
extern char** environ;
static char* program;

struct CheckSpec {
  const char* key;
  int fd;
};

static int run_check_execve(const struct CheckSpec* specs, int count) {
  fflush(stdout);
  pid_t child = fork();
  if (child < 0) return 1;
  if (child == 0) {
    char* argv[64];
    char nums[30][16];
    int n = 0;
    argv[n++] = program;
    argv[n++] = "check";
    for (int i = 0; i < count; ++i) {
      snprintf(nums[i], sizeof nums[i], "%d", specs[i].fd);
      argv[n++] = (char*)specs[i].key;
      argv[n++] = nums[i];
    }
    argv[n] = NULL;
    execve(program, argv, environ);
    _exit(127);
  }
  int status = 0;
  return waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}

static int run_check_spawn(const posix_spawn_file_actions_t* actions,
                           const posix_spawnattr_t* attr,
                           const struct CheckSpec* specs, int count,
                           int setexec) {
  fflush(stdout);
  char* argv[64];
  char nums[30][16];
  int n = 0;
  argv[n++] = program;
  argv[n++] = "check";
  for (int i = 0; i < count; ++i) {
    snprintf(nums[i], sizeof nums[i], "%d", specs[i].fd);
    argv[n++] = (char*)specs[i].key;
    argv[n++] = nums[i];
  }
  argv[n] = NULL;

  pid_t child = -1;
  if (setexec) {
    child = fork();
    if (child < 0) return 1;
    if (child == 0) {
      posix_spawn(NULL, program, actions, attr, argv, environ);
      _exit(127);
    }
  } else {
    if (posix_spawn(&child, program, actions, attr, argv, environ) != 0) return 1;
  }
  int status = 0;
  return waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}

static int make_reg_file(int extra_flags) {
  char path[] = "/tmp/abi-cloexec-XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0) return -1;
  int opened = open(path, O_RDONLY | extra_flags);
  unlink(path);
  close(fd);
  return opened;
}

int main(int argc, char** argv) {
  if (argc >= 2 && strcmp(argv[1], "check") == 0) {
    for (int i = 2; i + 1 < argc; i += 2) {
      int fd = atoi(argv[i + 1]);
      int fl = fcntl(fd, F_GETFD);
      REC(argv[i], "open=%d getfd=%d errno=%d", fl >= 0, fl >= 0 ? fl : -1, fl < 0 ? errno : 0);
    }
    return 0;
  }

  program = argv[0];

  // 1. execve across regular files, directory, /dev/null, F_DUPFD_CLOEXEC,
  //    FIOCLEX/FIONCLEX, dup/dup2/dup3, Unix + TCP sockets, and shm_open.
  int reg_clo = make_reg_file(O_CLOEXEC);
  int reg_plain = make_reg_file(0);
  int dir_clo = open("/tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  int null_setfd = open("/dev/null", O_RDWR);
  int reg_cleared = make_reg_file(O_CLOEXEC);
  int reg_fioclex = make_reg_file(0);
  int reg_fionclex = make_reg_file(0);
  int reg_dupfd_clo = (reg_plain >= 0) ? fcntl(reg_plain, F_DUPFD_CLOEXEC, 30) : -1;
  int reg_dup_of_clo = (reg_clo >= 0) ? dup(reg_clo) : -1;
  int reg_dup2_other = (reg_clo >= 0) ? dup2(reg_clo, 35) : -1;
  int reg_dup2_self = make_reg_file(O_CLOEXEC);
  int reg_dup3_clo = (reg_plain >= 0) ? dup3(reg_plain, 36, O_CLOEXEC) : -1;
  int reg_dup3_plain_src = make_reg_file(O_CLOEXEC);
  int reg_dup3_clear = (reg_dup3_plain_src >= 0) ? dup2(reg_dup3_plain_src, 37) : -1;
  int unix_clo = socket(AF_UNIX, SOCK_STREAM, 0);
  int unix_cleared = socket(AF_UNIX, SOCK_STREAM, 0);
  int tcp_clo = socket(AF_INET, SOCK_STREAM, 0);
  int kev_plain = socket(32 /*PF_SYSTEM*/, SOCK_RAW, 1 /*SYSPROTO_EVENT*/);
  int kev_clo = socket(32 /*PF_SYSTEM*/, SOCK_RAW, 1 /*SYSPROTO_EVENT*/);

  char shm_name[64];
  snprintf(shm_name, sizeof shm_name, "/abi-clo-%d-a", (int)getpid());
  int shm_default = shm_open(shm_name, O_CREAT | O_RDWR, 0600);
  shm_unlink(shm_name);
  snprintf(shm_name, sizeof shm_name, "/abi-clo-%d-b", (int)getpid());
  int shm_cleared = shm_open(shm_name, O_CREAT | O_RDWR, 0600);
  shm_unlink(shm_name);

  int p2[2] = {-1, -1};
  int p2_cleared[2] = {-1, -1};
  if (pipe2(p2, O_CLOEXEC) != 0 || pipe2(p2_cleared, O_CLOEXEC) != 0) return 1;

  mach_port_t fport = MACH_PORT_NULL;
  int fp_default = -1, fp_cleared = -1;
  if (reg_plain >= 0 && fileport_makeport(reg_plain, &fport) == 0) {
    fp_default = fileport_makefd(fport);
    fp_cleared = fileport_makefd(fport);
    mach_port_deallocate(mach_task_self(), fport);
  }

  if (reg_clo < 0 || reg_plain < 0 || dir_clo < 0 || null_setfd < 0 ||
      reg_cleared < 0 || reg_fioclex < 0 || reg_fionclex < 0 ||
      reg_dupfd_clo < 0 || reg_dup_of_clo < 0 || reg_dup2_other < 0 ||
      reg_dup2_self < 0 || reg_dup3_clo < 0 || reg_dup3_plain_src < 0 ||
      reg_dup3_clear < 0 || unix_clo < 0 || unix_cleared < 0 || tcp_clo < 0 ||
      kev_plain < 0 || kev_clo < 0 ||
      shm_default < 0 || shm_cleared < 0 || fp_default < 0 || fp_cleared < 0)
    return 1;

  if (fcntl(null_setfd, F_SETFD, FD_CLOEXEC) != 0) return 1;
  if (fcntl(reg_cleared, F_SETFD, 0) != 0) return 1;
  if (ioctl(reg_fioclex, FIOCLEX) != 0) return 1;
  if (ioctl(reg_fionclex, FIOCLEX) != 0 || ioctl(reg_fionclex, FIONCLEX) != 0) return 1;
  if (dup2(reg_dup2_self, reg_dup2_self) != reg_dup2_self) return 1;
  if (fcntl(reg_dup3_clear, F_SETFD, FD_CLOEXEC) != 0) return 1;
  if (dup3(reg_plain, reg_dup3_clear, 0) != reg_dup3_clear) return 1;
  if (fcntl(unix_clo, F_SETFD, FD_CLOEXEC) != 0) return 1;
  if (fcntl(unix_cleared, F_SETFD, FD_CLOEXEC) != 0 || fcntl(unix_cleared, F_SETFD, 0) != 0) return 1;
  if (fcntl(tcp_clo, F_SETFD, FD_CLOEXEC) != 0) return 1;
  REC("pf_system event initial getfd", "%d", fcntl(kev_plain, F_GETFD));
  if (fcntl(kev_clo, F_SETFD, FD_CLOEXEC) != 0) return 1;
  REC("shm_open initial getfd", "%d", fcntl(shm_default, F_GETFD));
  if (fcntl(shm_cleared, F_SETFD, 0) != 0) return 1;
  REC("fileport_makefd initial getfd", "%d", fcntl(fp_default, F_GETFD));
  if (fcntl(fp_cleared, F_SETFD, 0) != 0) return 1;
  if (fcntl(p2_cleared[0], F_SETFD, 0) != 0) return 1;

  struct CheckSpec exec_specs[] = {
      {"execve reg O_CLOEXEC", reg_clo},
      {"execve reg plain", reg_plain},
      {"execve dir O_CLOEXEC", dir_clo},
      {"execve devnull F_SETFD", null_setfd},
      {"execve reg cleared", reg_cleared},
      {"execve reg FIOCLEX", reg_fioclex},
      {"execve reg FIONCLEX", reg_fionclex},
      {"execve reg F_DUPFD_CLOEXEC", reg_dupfd_clo},
      {"execve dup of cloexec", reg_dup_of_clo},
      {"execve dup2 other", reg_dup2_other},
      {"execve dup2 self", reg_dup2_self},
      {"execve dup3 O_CLOEXEC", reg_dup3_clo},
      {"execve dup3 clear", reg_dup3_clear},
      {"execve unix F_SETFD", unix_clo},
      {"execve unix cleared", unix_cleared},
      {"execve tcp F_SETFD", tcp_clo},
      {"execve pf_system event plain", kev_plain},
      {"execve pf_system event F_SETFD", kev_clo},
      {"execve shm_open default", shm_default},
      {"execve shm_open cleared", shm_cleared},
      {"execve fileport_makefd default", fp_default},
      {"execve fileport_makefd cleared", fp_cleared},
      {"execve pipe2 O_CLOEXEC read", p2[0]},
      {"execve pipe2 O_CLOEXEC write", p2[1]},
      {"execve pipe2 cleared read", p2_cleared[0]},
  };
  if (run_check_execve(exec_specs, (int)(sizeof exec_specs / sizeof exec_specs[0]))) return 1;

  // 2. posix_spawn with plain cloexec fds, PSFA_INHERIT, PSFA_DUP2 (other & self).
  {
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) return 1;
    if (posix_spawn_file_actions_addinherit_np(&actions, reg_fioclex) != 0 ||
        posix_spawn_file_actions_addinherit_np(&actions, unix_clo) != 0 ||
        posix_spawn_file_actions_adddup2(&actions, reg_clo, 40) != 0 ||
        posix_spawn_file_actions_adddup2(&actions, reg_dup2_self, reg_dup2_self) != 0)
      return 1;
    struct CheckSpec spawn_specs[] = {
        {"spawn reg O_CLOEXEC", reg_clo},
        {"spawn reg plain", reg_plain},
        {"spawn devnull F_SETFD", null_setfd},
        {"spawn reg F_DUPFD_CLOEXEC", reg_dupfd_clo},
        {"spawn tcp F_SETFD", tcp_clo},
        {"spawn shm_open default", shm_default},
        {"spawn fileport_makefd default", fp_default},
        {"spawn fileport_makefd cleared", fp_cleared},
        {"spawn inherit reg", reg_fioclex},
        {"spawn inherit unix", unix_clo},
        {"spawn dup2 other", 40},
        {"spawn dup2 self", reg_dup2_self},
    };
    int err = run_check_spawn(&actions, NULL, spawn_specs,
                              (int)(sizeof spawn_specs / sizeof spawn_specs[0]), 0);
    posix_spawn_file_actions_destroy(&actions);
    if (err) return 1;
  }

  // 3. posix_spawn with POSIX_SPAWN_CLOEXEC_DEFAULT + PSFA_INHERIT.
  {
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    if (posix_spawn_file_actions_init(&actions) != 0 || posix_spawnattr_init(&attr) != 0) return 1;
    if (posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) != 0 ||
        posix_spawn_file_actions_addinherit_np(&actions, STDOUT_FILENO) != 0 ||
        posix_spawn_file_actions_addinherit_np(&actions, reg_clo) != 0 ||
        posix_spawn_file_actions_adddup2(&actions, reg_plain, reg_plain) != 0)
      return 1;
    struct CheckSpec def_specs[] = {
        {"spawn default inherit cloexec", reg_clo},
        {"spawn default dup2 self plain", reg_plain},
        {"spawn default unnamed plain", reg_cleared},
        {"spawn default unnamed cloexec", tcp_clo},
    };
    int err = run_check_spawn(&actions, &attr, def_specs,
                              (int)(sizeof def_specs / sizeof def_specs[0]), 0);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    if (err) return 1;
  }

  // 4. POSIX_SPAWN_SETEXEC closes FD_CLOEXEC files, /dev/null, sockets, and shm_open
  //    while keeping non-CLOEXEC descriptors open.
  {
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr) != 0) return 1;
    if (posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC) != 0) return 1;
    struct CheckSpec setexec_specs[] = {
        {"setexec reg O_CLOEXEC", reg_clo},
        {"setexec reg plain", reg_plain},
        {"setexec devnull F_SETFD", null_setfd},
        {"setexec unix F_SETFD", unix_clo},
        {"setexec tcp F_SETFD", tcp_clo},
        {"setexec shm_open default", shm_default},
    };
    int err = run_check_spawn(NULL, &attr, setexec_specs,
                              (int)(sizeof setexec_specs / sizeof setexec_specs[0]), 1);
    posix_spawnattr_destroy(&attr);
    if (err) return 1;
  }

  close(reg_clo);
  close(reg_plain);
  close(dir_clo);
  close(null_setfd);
  close(reg_cleared);
  close(reg_fioclex);
  close(reg_fionclex);
  close(reg_dupfd_clo);
  close(reg_dup_of_clo);
  close(reg_dup2_other);
  close(reg_dup2_self);
  close(reg_dup3_clo);
  close(reg_dup3_plain_src);
  close(reg_dup3_clear);
  close(unix_clo);
  close(unix_cleared);
  close(tcp_clo);
  close(kev_plain);
  close(kev_clo);
  close(shm_default);
  close(shm_cleared);
  close(fp_default);
  close(fp_cleared);
  close(p2[0]);
  close(p2[1]);
  close(p2_cleared[0]);
  close(p2_cleared[1]);

  // 5. PSFA_OPEN with O_CLOEXEC: when the open lands directly on the requested slot,
  //    XNU skips finishdup so UF_EXCLOSE persists and closes the descriptor at exec;
  //    when duplication is needed (target slot > lowest free), finishdup clears UF_EXCLOSE.
  {
    int probe = open("/dev/null", O_RDONLY);
    if (probe < 0) return 1;
    int direct_slot = probe;
    close(probe);
    int dup_slot = direct_slot + 20;
    while (fcntl(dup_slot, F_GETFD) >= 0) ++dup_slot;

    // 5a. Direct slot with O_CLOEXEC -> closed at exec; dup slot with O_CLOEXEC -> survives.
    {
      posix_spawn_file_actions_t actions;
      if (posix_spawn_file_actions_init(&actions) != 0) return 1;
      if (posix_spawn_file_actions_addopen(&actions, direct_slot, "/dev/null", O_RDONLY | O_CLOEXEC, 0) != 0 ||
          posix_spawn_file_actions_addopen(&actions, dup_slot, "/dev/null", O_RDONLY | O_CLOEXEC, 0) != 0)
        return 1;
      struct CheckSpec specs[] = {
          {"spawn open direct O_CLOEXEC", direct_slot},
          {"spawn open dup O_CLOEXEC", dup_slot},
      };
      int err = run_check_spawn(&actions, NULL, specs, 2, 0);
      posix_spawn_file_actions_destroy(&actions);
      if (err) return 1;
    }

    // 5b. Direct slot without O_CLOEXEC -> survives.
    {
      posix_spawn_file_actions_t actions;
      if (posix_spawn_file_actions_init(&actions) != 0) return 1;
      if (posix_spawn_file_actions_addopen(&actions, direct_slot, "/dev/null", O_RDONLY, 0) != 0)
        return 1;
      struct CheckSpec specs[] = {
          {"spawn open direct plain", direct_slot},
      };
      int err = run_check_spawn(&actions, NULL, specs, 1, 0);
      posix_spawn_file_actions_destroy(&actions);
      if (err) return 1;
    }

    // 5c. Same with POSIX_SPAWN_CLOEXEC_DEFAULT.
    {
      posix_spawn_file_actions_t actions;
      posix_spawnattr_t attr;
      if (posix_spawn_file_actions_init(&actions) != 0 || posix_spawnattr_init(&attr) != 0) return 1;
      if (posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) != 0 ||
          posix_spawn_file_actions_addinherit_np(&actions, STDOUT_FILENO) != 0 ||
          posix_spawn_file_actions_addopen(&actions, direct_slot, "/dev/null", O_RDONLY | O_CLOEXEC, 0) != 0 ||
          posix_spawn_file_actions_addopen(&actions, dup_slot, "/dev/null", O_RDONLY | O_CLOEXEC, 0) != 0)
        return 1;
      struct CheckSpec specs[] = {
          {"spawn default open direct O_CLOEXEC", direct_slot},
          {"spawn default open dup O_CLOEXEC", dup_slot},
      };
      int err = run_check_spawn(&actions, &attr, specs, 2, 0);
      posix_spawnattr_destroy(&attr);
      posix_spawn_file_actions_destroy(&actions);
      if (err) return 1;
    }
  }

  ABI_END();
  return 0;
}
