// SPDX-License-Identifier: GPL-3.0-or-later

// The terminal ioctls Libc's termios calls and pty users make (XNU bsd/sys/ttycom.h,
// bsd/kern/tty.c, tty_dev.c, tty_compat.c, vfs/vfs_vnops.c), on a pty pair:
// FIODTYPE, TIOCDRAIN (tcdrain), TIOCFLUSH (tcflush), TIOCSTOP/TIOCSTART (tcflow),
// TIOCOUTQ, TIOCGSID (tcgetsid), TIOCSCTTY, TIOCSTI, TIOCPKT, TIOCEXT, TIOCSIG.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static int pending(int fd) {
  int n = -1;
  return ioctl(fd, FIONREAD, &n) == 0 ? n : -1;
}

// In a new session whose controlling terminal is the slave: tcgetsid, then TIOCSTI.
// Exit status: 0 all good, 1 tcgetsid wrong, 2 TIOCSTI wrong, 3 TIOCSTI refused by the host
// (EIO: Linux's dev.tty.legacy_tiocsti off; EACCES: Android's policy for apps).
static int in_session(const char* name) {
  if (setsid() < 0) return 1;
  int fd = open(name, O_RDWR);
  if (fd < 0 || ioctl(fd, TIOCSCTTY, 0) != 0 || tcgetsid(fd) != getpid()) return 1;
  struct termios t;
  tcgetattr(fd, &t);
  t.c_lflag &= ~(ICANON | ECHO);
  tcsetattr(fd, TCSANOW, &t);
  char c = 'x';
  if (ioctl(fd, TIOCSTI, &c) != 0) return errno == EIO || errno == EACCES ? 3 : 2;
  char got = 0;
  return read(fd, &got, 1) == 1 && got == 'x' ? 0 : 2;
}

int main(void) {
  int master = posix_openpt(O_RDWR | O_NOCTTY);
  check("posix_openpt", master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0);
  char name[128];
  snprintf(name, sizeof name, "%s", ptsname(master));
  int slave = open(name, O_RDWR | O_NOCTTY);
  check("the slave opens", slave >= 0);

  int type = -1, null = open("/dev/null", O_RDWR), file = open("/usr/lib/dyld", O_RDONLY);
  check("FIODTYPE of a tty: D_TTY", ioctl(slave, FIODTYPE, &type) == 0 && type == 3);
  check("FIODTYPE of /dev/null: D_DISK, as XNU has it", ioctl(null, FIODTYPE, &type) == 0 && type == 2);
  errno = 0;
  check("FIODTYPE of a file: ENOTTY", ioctl(file, FIODTYPE, &type) == -1 && errno == ENOTTY);
  close(null);
  close(file);

  check("tcdrain", tcdrain(slave) == 0);
  struct termios raw;
  tcgetattr(slave, &raw);
  raw.c_lflag &= ~(ICANON | ECHO);
  tcsetattr(slave, TCSANOW, &raw);
  write(master, "abc", 3);
  usleep(100000);
  check("input waits", pending(slave) == 3);
  check("tcflush TCIFLUSH empties it", tcflush(slave, TCIFLUSH) == 0 && pending(slave) == 0);
  write(master, "abc", 3);
  usleep(100000);
  int zero = 0;
  check("TIOCFLUSH 0 flushes both", ioctl(slave, TIOCFLUSH, &zero) == 0 && pending(slave) == 0);
  int outq = -1;
  check("TIOCOUTQ", ioctl(slave, TIOCOUTQ, &outq) == 0 && outq >= 0);
  // Android's policy for apps refuses Linux's only way to stop output (EACCES).
  errno = 0;
  if (tcflow(slave, TCOOFF) == -1 && errno == EACCES)
    puts("(tcflow: the host refuses it here)");
  else
    check("tcflow TCOOFF, TCOON", errno == 0 && tcflow(slave, TCOON) == 0);
  errno = 0;
  check("tcgetsid of a tty that is not ours: ENOTTY", tcgetsid(slave) == -1 && errno == ENOTTY);

  pid_t child = fork();
  if (child == 0) _exit(in_session(name));
  int status = -1;
  waitpid(child, &status, 0);
  check("tcgetsid of our controlling tty: our session",
        WIFEXITED(status) && WEXITSTATUS(status) != 1);
  if (WIFEXITED(status) && WEXITSTATUS(status) == 3)
    puts("(TIOCSTI: the host refuses it here)");
  else
    check("TIOCSTI puts input in our controlling tty", WIFEXITED(status) && WEXITSTATUS(status) == 0);

  int one = 1;
  check("TIOCPKT on", ioctl(master, TIOCPKT, &one) == 0);
  write(slave, "hi", 2);
  usleep(100000);
  char pkt[8] = {0};
  ssize_t n = read(master, pkt, sizeof pkt);
  check("a packet: TIOCPKT_DATA, then the data", n == 3 && pkt[0] == 0 && !memcmp(pkt + 1, "hi", 2));
  ioctl(master, TIOCPKT, &zero);

  struct termios t;
  check("TIOCEXT on sets EXTPROC",
        ioctl(master, TIOCEXT, &one) == 0 && tcgetattr(slave, &t) == 0 && (t.c_lflag & EXTPROC));
  check("TIOCEXT off clears it",
        ioctl(master, TIOCEXT, &zero) == 0 && tcgetattr(slave, &t) == 0 && !(t.c_lflag & EXTPROC));

  errno = 0;
  check("TIOCSIG 0: EINVAL", ioctl(master, TIOCSIG, 0) == -1 && errno == EINVAL);
  errno = 0;
  check("TIOCSIG past NSIG: EINVAL", ioctl(master, TIOCSIG, 40) == -1 && errno == EINVAL);

  // The far end is the user's own to chmod: Ruby's PTY.open does (Homebrew's post-install steps).
  struct stat st;
  int pair = posix_openpt(O_RDWR | O_NOCTTY);
  const char* far = grantpt(pair) == 0 && unlockpt(pair) == 0 ? ptsname(pair) : "";
  check("a granted pty is 0620", stat(far, &st) == 0 && (st.st_mode & 07777) == 0620);
  check("chmod of it", chmod(far, 0600) == 0 && stat(far, &st) == 0 && (st.st_mode & 07777) == 0600);
  int end = open(far, O_RDWR | O_NOCTTY);
  check("fchmod of it", fchmod(end, 0622) == 0 && fstat(end, &st) == 0 && (st.st_mode & 07777) == 0622);

  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
