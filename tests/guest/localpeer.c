// SPDX-License-Identifier: GPL-3.0-or-later

// AF_UNIX SOL_LOCAL peer identity guest test:
// verifies LOCAL_PEERCRED (xucred), LOCAL_PEERPID, LOCAL_PEEREPID, LOCAL_PEERTOKEN
// (audit_token_t), and getpeereid() both within a single process and across processes
// where a root server accepts connections from dropped-privilege UID 501 / GID 20 +
// supplementary groups children spawned via posix_spawnattr_set_{uid,gid,groups}_np.
#include <assert.h>
#include <errno.h>
#include <mach/mach.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/ucred.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;
extern int posix_spawnattr_set_uid_np(posix_spawnattr_t* attr, uid_t uid);
extern int posix_spawnattr_set_gid_np(posix_spawnattr_t* attr, gid_t gid);
extern int posix_spawnattr_set_groups_np(posix_spawnattr_t* attr, int ngroups, gid_t* groups,
                                         uid_t gmuid);

static int write_all(int fd, const void* buf, size_t n) {
  size_t off = 0;
  while (off < n) {
    ssize_t w = write(fd, (const char*)buf + off, n - off);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return -1;
    off += (size_t)w;
  }
  return 0;
}

static int read_all(int fd, void* buf, size_t n) {
  size_t off = 0;
  while (off < n) {
    ssize_t r = read(fd, (char*)buf + off, n - off);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return -1;
    off += (size_t)r;
  }
  return 0;
}

struct client_report {
  audit_token_t self_tok;
  uid_t srv_euid;
  gid_t srv_egid;
  pid_t srv_pid;
  pid_t srv_epid;
  struct xucred srv_cred;
  audit_token_t srv_tok;
};

static int run_client(const char* sock_path) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return 10;

  struct sockaddr_un sun;
  memset(&sun, 0, sizeof sun);
  sun.sun_family = AF_UNIX;
  strlcpy(sun.sun_path, sock_path, sizeof sun.sun_path);
  if (connect(fd, (struct sockaddr*)&sun, sizeof sun) != 0) return 11;

  struct client_report rep;
  memset(&rep, 0, sizeof rep);
  mach_msg_type_number_t cnt = TASK_AUDIT_TOKEN_COUNT;
  if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&rep.self_tok, &cnt) != 0)
    return 12;

  if (getpeereid(fd, &rep.srv_euid, &rep.srv_egid) != 0) return 13;

  socklen_t len = sizeof rep.srv_pid;
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &rep.srv_pid, &len) != 0 || len != sizeof rep.srv_pid)
    return 14;

  len = sizeof rep.srv_epid;
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEEREPID, &rep.srv_epid, &len) != 0 ||
      len != sizeof rep.srv_epid)
    return 15;

  len = sizeof rep.srv_cred;
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &rep.srv_cred, &len) != 0 ||
      len != sizeof rep.srv_cred)
    return 16;

  len = sizeof rep.srv_tok;
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &rep.srv_tok, &len) != 0 ||
      len != sizeof rep.srv_tok)
    return 17;

  if (write_all(fd, &rep, sizeof rep) != 0) return 18;

  // Stay alive until server finishes querying our peer identity.
  char ack = 0;
  if (read_all(fd, &ack, 1) != 0 || ack != 'k') return 19;

  close(fd);
  return 0;
}

// A peer that has ended has no PID or token; its credentials stay (on XNU also after it is
// reaped, where ikernel has nothing left to read them from: ENOTCONN).
static void verify_ended_peer(int fd, uid_t want_uid, int reaped) {
  pid_t pid = -1;
  audit_token_t tok;
  struct xucred cr;
  socklen_t len = sizeof pid;
  errno = 0;
  assert(getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) == -1 && errno == ENOTCONN);
  len = sizeof pid;
  errno = 0;
  assert(getsockopt(fd, SOL_LOCAL, LOCAL_PEEREPID, &pid, &len) == -1 && errno == ENOTCONN);
  len = sizeof tok;
  errno = 0;
  assert(getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &tok, &len) == -1 && errno == ENOTCONN);
  len = sizeof cr;
  errno = 0;
  int r = getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &cr, &len);
  assert((r == 0 && len == sizeof cr && cr.cr_uid == want_uid) ||
         (reaped && r == -1 && errno == ENOTCONN));
}

static void verify_cross_process(const char* self_path, const char* sock_path, int srv,
                                 uid_t want_uid, gid_t want_rgid, const gid_t* groups, int ngroups) {
  posix_spawnattr_t attr;
  assert(posix_spawnattr_init(&attr) == 0);
  assert(posix_spawnattr_set_uid_np(&attr, want_uid) == 0);
  assert(posix_spawnattr_set_gid_np(&attr, want_rgid) == 0);
  gid_t gcopy[16];
  assert(ngroups > 0 && ngroups <= 16);
  memcpy(gcopy, groups, (size_t)ngroups * sizeof(gid_t));
  assert(posix_spawnattr_set_groups_np(&attr, ngroups, gcopy, want_uid) == 0);

  pid_t child = -1;
  char* args[] = {(char*)self_path, (char*)"--client", (char*)sock_path, NULL};
  int serr = posix_spawn(&child, self_path, NULL, &attr, args, environ);
  posix_spawnattr_destroy(&attr);
  assert(serr == 0 && child > 0);

  int acc = accept(srv, NULL, NULL);
  assert(acc >= 0);

  struct client_report rep;
  assert(read_all(acc, &rep, sizeof rep) == 0);

  // Verify server sees child's lowered credentials, groups, PID, and exact audit token.
  const gid_t want_egid = groups[0];
  uid_t peuid = 0;
  gid_t pegid = 0;
  assert(getpeereid(acc, &peuid, &pegid) == 0);
  assert(peuid == want_uid);
  assert(pegid == want_egid);

  unsigned char raw[sizeof(struct xucred)];
  memset(raw, 0xaa, sizeof raw);
  socklen_t len = sizeof raw;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERCRED, raw, &len) == 0);
  assert(len == sizeof(struct xucred));
  struct xucred cr;
  memcpy(&cr, raw, sizeof cr);
  uint16_t pad = 0;
  memcpy(&pad, raw + 10, sizeof pad);
  assert(cr.cr_version == XUCRED_VERSION);
  assert(cr.cr_uid == want_uid);
  assert(cr.cr_ngroups == ngroups);
  assert(pad == 0);
  for (int i = 0; i < ngroups; ++i) assert(cr.cr_groups[i] == groups[i]);
  for (int i = ngroups; i < NGROUPS; ++i) assert(cr.cr_groups[i] == 0);

  pid_t ppid = -1, pepid = -1;
  len = sizeof ppid;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERPID, &ppid, &len) == 0);
  assert(len == sizeof ppid && ppid == child);

  len = sizeof pepid;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEEREPID, &pepid, &len) == 0);
  assert(len == sizeof pepid && pepid == child);

  audit_token_t ptok;
  memset(&ptok, 0xaa, sizeof ptok);
  len = sizeof ptok;
  assert(getsockopt(acc, SOL_LOCAL, LOCAL_PEERTOKEN, &ptok, &len) == 0);
  assert(len == sizeof ptok);
  assert(memcmp(&ptok, &rep.self_tok, sizeof ptok) == 0);
  assert(ptok.val[1] == want_uid);   // euid
  assert(ptok.val[2] == want_egid);  // egid
  assert(ptok.val[3] == want_uid);   // ruid
  assert(ptok.val[4] == want_rgid);  // rgid
  assert(ptok.val[5] == (uint32_t)child);

  // Verify child saw root server's credentials, PID, and audit token.
  audit_token_t self_tok;
  mach_msg_type_number_t cnt = TASK_AUDIT_TOKEN_COUNT;
  assert(task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self_tok, &cnt) == 0);
  assert(rep.srv_euid == 0 && rep.srv_egid == 0);
  assert(rep.srv_pid == getpid() && rep.srv_epid == getpid());
  assert(rep.srv_cred.cr_version == XUCRED_VERSION);
  assert(rep.srv_cred.cr_uid == 0 && rep.srv_cred.cr_ngroups >= 1 && rep.srv_cred.cr_groups[0] == 0);
  assert(memcmp(&rep.srv_tok, &self_tok, sizeof self_tok) == 0);

  // Let the child exit, and ask before and after it is reaped.
  char ack = 'k';
  assert(write_all(acc, &ack, 1) == 0);
  siginfo_t si;
  memset(&si, 0, sizeof si);
  while (waitid(P_PID, (id_t)child, &si, WEXITED | WNOWAIT) < 0 && errno == EINTR) {}
  verify_ended_peer(acc, want_uid, 0);
  int st = 0;
  assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  verify_ended_peer(acc, want_uid, 1);
  close(acc);
}

int main(int argc, char** argv) {
  if (argc >= 3 && strcmp(argv[1], "--client") == 0) return run_client(argv[2]);

  assert(geteuid() == 0);

  // Quick same-process sanity checks (stream/dgram socketpairs, unconnected, setsockopt).
  {
    int sp[2] = {-1, -1}, dp[2] = {-1, -1};
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, dp) == 0);
    int unconn = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(unconn >= 0);

    struct xucred cr;
    socklen_t len = sizeof cr;
    assert(getsockopt(sp[0], SOL_LOCAL, LOCAL_PEERCRED, &cr, &len) == 0 && len == sizeof cr);
    assert(cr.cr_version == 0 && cr.cr_uid == 0 && cr.cr_ngroups >= 1 && cr.cr_groups[0] == 0);

    len = sizeof cr;
    errno = 0;
    assert(getsockopt(dp[0], SOL_LOCAL, LOCAL_PEERCRED, &cr, &len) == -1 && errno == EINVAL);

    pid_t pid = -1;
    len = sizeof pid;
    assert(getsockopt(dp[0], SOL_LOCAL, LOCAL_PEERPID, &pid, &len) == 0 && pid == getpid());
    len = sizeof pid;
    assert(getsockopt(dp[0], SOL_LOCAL, LOCAL_PEEREPID, &pid, &len) == 0 && pid == getpid());

    len = sizeof pid;
    errno = 0;
    assert(getsockopt(unconn, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) == -1 && errno == ENOTCONN);

    errno = 0;
    assert(setsockopt(sp[0], SOL_LOCAL, LOCAL_PEERCRED, &cr, sizeof cr) == -1 &&
           errno == EOPNOTSUPP);
    errno = 0;
    assert(setsockopt(sp[0], SOL_LOCAL, LOCAL_PEERCRED, NULL, sizeof cr) == -1 &&
           errno == EFAULT);

    close(sp[0]);
    close(sp[1]);
    close(dp[0]);
    close(dp[1]);
    close(unconn);
  }

  // Cross-process root server + dropped-privilege UID 501 / GID 20 + groups children.
  char sock_path[96];
  snprintf(sock_path, sizeof sock_path, "/tmp/localpeer_%d.sock", (int)getpid());
  unlink(sock_path);

  int srv = socket(AF_UNIX, SOCK_STREAM, 0);
  assert(srv >= 0);
  struct sockaddr_un sun;
  memset(&sun, 0, sizeof sun);
  sun.sun_family = AF_UNIX;
  strlcpy(sun.sun_path, sock_path, sizeof sun.sun_path);
  assert(bind(srv, (struct sockaddr*)&sun, sizeof sun) == 0);
  assert(chmod(sock_path, 0666) == 0);
  assert(listen(srv, 4) == 0);

  // Listening socket must report ENOTCONN on all peer identity queries (and getpeereid).
  {
    struct xucred lcr;
    socklen_t llen = sizeof lcr;
    errno = 0;
    assert(getsockopt(srv, SOL_LOCAL, LOCAL_PEERCRED, &lcr, &llen) == -1 && errno == ENOTCONN);
    pid_t lpid = -1;
    llen = sizeof lpid;
    errno = 0;
    assert(getsockopt(srv, SOL_LOCAL, LOCAL_PEERPID, &lpid, &llen) == -1 && errno == ENOTCONN);
    llen = sizeof lpid;
    errno = 0;
    assert(getsockopt(srv, SOL_LOCAL, LOCAL_PEEREPID, &lpid, &llen) == -1 && errno == ENOTCONN);
    audit_token_t ltok;
    llen = sizeof ltok;
    errno = 0;
    assert(getsockopt(srv, SOL_LOCAL, LOCAL_PEERTOKEN, &ltok, &llen) == -1 && errno == ENOTCONN);
    uid_t lu = 0;
    gid_t lg = 0;
    errno = 0;
    assert(getpeereid(srv, &lu, &lg) == -1 && errno == ENOTCONN);
  }

  // Case 1: UID 501, GID 20, groups {20, 12, 80}.
  const gid_t groups1[] = {20, 12, 80};
  verify_cross_process(argv[0], sock_path, srv, 501, 20, groups1, 3);

  // Case 2: UID 501, rgid 20, groups {80, 12} -> egid becomes 80 while rgid stays 20.
  const gid_t groups2[] = {80, 12};
  verify_cross_process(argv[0], sock_path, srv, 501, 20, groups2, 2);

  close(srv);
  unlink(sock_path);
  puts("done");
  return 0;
}
