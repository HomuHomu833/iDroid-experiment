// SPDX-License-Identifier: GPL-3.0-or-later

// The MAC label calls as security/mac_base.c answers them, iOS's configuration: struct mac's
// checks (m_buflen 1 to MAC_MAX_LABEL_BUF_LEN, the string within it), the target looked up
// (ESRCH, EBADF, ENOENT, ENOSYS for a socket), a named element no policy externalizes
// ENOENT, "*" and "?name" read as "", a set element EINVAL without "/" and ENOPOLICY with
// one, vnode labels ENOSYS (no CONFIG_MACF_LAZY_VNODE_LABELS), and __mac_getfsstat's sizes.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) ++failures;
}

enum { GET_FILE = 382, SET_FILE = 383, GET_LINK = 384, SET_PROC = 387, GET_PROC = 386,
       GET_FD = 388, SET_FD = 389, GET_PID = 390, MAC_EXECVE = 380, GET_MOUNT = 425,
       GETFSSTAT = 426 };
#ifndef ENOPOLICY
#define ENOPOLICY 103
#endif
struct mac { unsigned long buflen; char* string; };

static long fail_errno(long r) { return r == -1 ? errno : 0; }

int main(void) {
  char text[64];
  struct mac m = {sizeof text, text};
  strcpy(text, "*");
  check("get_proc \"*\": \"\"", syscall(GET_PROC, &m) == 0 && text[0] == 0);
  strcpy(text, "?sandbox,?amfi");
  check("get_proc \"?sandbox,?amfi\": \"\"", syscall(GET_PROC, &m) == 0 && text[0] == 0);
  strcpy(text, "sandbox");
  check("get_proc a named element: ENOENT", fail_errno(syscall(GET_PROC, &m)) == ENOENT);
  struct mac empty = {0, text};
  check("m_buflen 0: EINVAL", fail_errno(syscall(GET_PROC, &empty)) == EINVAL);
  struct mac big = {8193, text};
  check("m_buflen past 8192: EINVAL", fail_errno(syscall(GET_PROC, &big)) == EINVAL);
  struct mac shortbuf = {3, text};
  strcpy(text, "sandbox");
  check("a list longer than m_buflen: ENAMETOOLONG", fail_errno(syscall(GET_PROC, &shortbuf)) == ENAMETOOLONG);
  check("no struct mac: EFAULT", fail_errno(syscall(GET_PROC, (void*)8)) == EFAULT);

  strcpy(text, "*");
  strcpy(text, "*");  // a get leaves "", itself an element no policy has
  check("get_pid self", syscall(GET_PID, getpid(), &m) == 0);
  strcpy(text, "*");  // a get leaves "", itself an element no policy has
  check("get_pid none: ESRCH", fail_errno(syscall(GET_PID, 99999, &m)) == ESRCH);
  strcpy(text, "*");  // a get leaves "", itself an element no policy has
  check("get_file /", syscall(GET_FILE, "/", &m) == 0);
  strcpy(text, "*");  // a get leaves "", itself an element no policy has
  check("get_file none: ENOENT", fail_errno(syscall(GET_FILE, "/idroid-none", &m)) == ENOENT);
  strcpy(text, "*");  // a get leaves "", itself an element no policy has
  check("get_link /tmp (a link)", syscall(GET_LINK, "/tmp", &m) == 0);
  strcpy(text, "*");  // a get leaves "", itself an element no policy has
  check("get_mount /", syscall(GET_MOUNT, "/", &m) == 0);
  int fd = open("/", O_RDONLY);
  strcpy(text, "*");  // a get leaves "", itself an element no policy has
  check("get_fd a directory", syscall(GET_FD, fd, &m) == 0);
  int sv[2];
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  strcpy(text, "*");  // a get leaves "", itself an element no policy has
  check("get_fd a socket: ENOSYS", fail_errno(syscall(GET_FD, sv[0], &m)) == ENOSYS);
  strcpy(text, "*");  // a get leaves "", itself an element no policy has
  check("get_fd none: EBADF", fail_errno(syscall(GET_FD, 999, &m)) == EBADF);

  strcpy(text, "sandbox");
  check("set_proc without \"/\": EINVAL", fail_errno(syscall(SET_PROC, &m)) == EINVAL);
  strcpy(text, "sandbox/x");
  check("set_proc: ENOPOLICY", fail_errno(syscall(SET_PROC, &m)) == ENOPOLICY);
  check("set_file: no vnode labels on iOS, ENOSYS", fail_errno(syscall(SET_FILE, "/idroid-none", &m)) == ENOSYS);
  check("set_fd a socket: ENOSYS", fail_errno(syscall(SET_FD, sv[0], &m)) == ENOSYS);
  check("set_fd none: EBADF", fail_errno(syscall(SET_FD, 999, &m)) == EBADF);
  char* argv[] = {"/usr/bin/true", 0};
  check("__mac_execve with a label: ENOPOLICY, no exec",
        fail_errno(syscall(MAC_EXECVE, "/usr/bin/true", argv, argv + 1, &m)) == ENOPOLICY);

  long count = syscall(GETFSSTAT, 0, 0, 0, 0, 1);
  check("__mac_getfsstat: the mount count", count > 0);
  static char buf[2168 * 1] = "-";
  check("__mac_getfsstat: labels not one a statfs: EINVAL", fail_errno(syscall(GETFSSTAT, buf, 336, &m, 16, 1)) == EINVAL);
  struct mac* macs[1] = {&m};
  strcpy(text, "*");
  check("__mac_getfsstat: one statfs, its label \"\"", syscall(GETFSSTAT, buf, 336, macs, 8, 1) == 1 && text[0] == 0);
  strcpy(text, "sandbox");
  check("__mac_getfsstat: a named element: ENOENT", fail_errno(syscall(GETFSSTAT, buf, 336, macs, 8, 1)) == ENOENT);
  printf(failures ? "FAILED\n" : "done\n");
  return failures != 0;
}
