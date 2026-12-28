// SPDX-License-Identifier: GPL-3.0-or-later

// AF_UNIX SOL_LOCAL (level 0) peer identity socket options: LOCAL_PEERCRED (1),
// LOCAL_PEERPID (2), LOCAL_PEEREPID (3), and LOCAL_PEERTOKEN (6), plus getpeereid(3).
// Records return values, errnos, output lengths, and self-consistent identity relations
// on connected/unconnected SOCK_STREAM and SOCK_DGRAM sockets.
#include "abi.h"

#include <errno.h>
#include <mach/mach.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/ucred.h>
#include <sys/un.h>

static void rec_err(const char* key, int r) {
  REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);
}

static void rec_err_len(const char* key, int r, socklen_t len) {
  REC(key, "r=%d errno=%d len=%u", r, r < 0 ? errno : 0, (unsigned)len);
}

static int get_opt(int fd, int opt, void* val, socklen_t* len) {
  errno = 0;
  return getsockopt(fd, SOL_LOCAL, opt, val, len);
}

static int set_opt(int fd, int opt, const void* val, socklen_t len) {
  errno = 0;
  return setsockopt(fd, SOL_LOCAL, opt, val, len);
}

int main(void) {
  if (geteuid() == 0 && (setgid(501) != 0 || setuid(501) != 0)) return 1;

  audit_token_t self_tok;
  memset(&self_tok, 0, sizeof self_tok);
  mach_msg_type_number_t tok_cnt = TASK_AUDIT_TOKEN_COUNT;
  if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self_tok, &tok_cnt) != 0)
    return 2;

  gid_t self_groups[64];
  int ng = getgroups(64, self_groups);
  if (ng < 1) return 3;
  int expect_ng = ng > NGROUPS ? NGROUPS : ng;

  int sp[2] = {-1, -1};
  int dp[2] = {-1, -1};
  int unconn_s = socket(AF_UNIX, SOCK_STREAM, 0);
  int unconn_d = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0 ||
      socketpair(AF_UNIX, SOCK_DGRAM, 0, dp) != 0 ||
      unconn_s < 0 || unconn_d < 0)
    return 4;

  // 1. Connected SOCK_STREAM (socketpair).
  {
    unsigned char raw[sizeof(struct xucred)];
    memset(raw, 0xaa, sizeof raw);
    socklen_t len = sizeof raw;
    int r = get_opt(sp[0], LOCAL_PEERCRED, raw, &len);
    struct xucred cr;
    memcpy(&cr, raw, sizeof cr);
    uint16_t pad = 0;
    memcpy(&pad, raw + 10, sizeof pad);
    int trail_zero = 1;
    for (int i = cr.cr_ngroups; i < NGROUPS; ++i)
      if (cr.cr_groups[i] != 0) trail_zero = 0;
    int groups_match = (cr.cr_ngroups == expect_ng &&
                        memcmp(cr.cr_groups, self_groups, (size_t)expect_ng * sizeof(gid_t)) == 0);
    REC("stream cred", "r=%d len=%u ver=%u uid=%d egid=%d ng=%d groups=%d pad0=%d trail0=%d",
        r, (unsigned)len, cr.cr_version, cr.cr_uid == geteuid(),
        cr.cr_ngroups > 0 && cr.cr_groups[0] == getegid(), cr.cr_ngroups == expect_ng,
        groups_match, pad == 0, trail_zero);

    pid_t pid = -1;
    len = sizeof pid;
    r = get_opt(sp[0], LOCAL_PEERPID, &pid, &len);
    REC("stream pid", "r=%d len=%u match=%d", r, (unsigned)len, pid == getpid());

    pid = -1;
    len = sizeof pid;
    r = get_opt(sp[0], LOCAL_PEEREPID, &pid, &len);
    REC("stream epid", "r=%d len=%u match=%d", r, (unsigned)len, pid == getpid());

    audit_token_t tok;
    memset(&tok, 0xaa, sizeof tok);
    len = sizeof tok;
    r = get_opt(sp[0], LOCAL_PEERTOKEN, &tok, &len);
    REC("stream token", "r=%d len=%u match=%d", r, (unsigned)len,
        memcmp(&tok, &self_tok, sizeof tok) == 0);

    uid_t peuid = (uid_t)-1;
    gid_t pegid = (gid_t)-1;
    errno = 0;
    r = getpeereid(sp[0], &peuid, &pegid);
    REC("stream getpeereid", "r=%d errno=%d uid=%d gid=%d",
        r, r < 0 ? errno : 0, peuid == geteuid(), pegid == getegid());
  }

  // 2. Connected SOCK_DGRAM (socketpair).
  {
    struct xucred cr;
    socklen_t len = sizeof cr;
    int r = get_opt(dp[0], LOCAL_PEERCRED, &cr, &len);
    rec_err_len("dgram pair cred", r, len);

    pid_t pid = -1;
    len = sizeof pid;
    r = get_opt(dp[0], LOCAL_PEERPID, &pid, &len);
    REC("dgram pair pid", "r=%d len=%u match=%d", r, (unsigned)len, pid == getpid());

    pid = -1;
    len = sizeof pid;
    r = get_opt(dp[0], LOCAL_PEEREPID, &pid, &len);
    REC("dgram pair epid", "r=%d len=%u match=%d", r, (unsigned)len, pid == getpid());

    audit_token_t tok;
    memset(&tok, 0xaa, sizeof tok);
    len = sizeof tok;
    r = get_opt(dp[0], LOCAL_PEERTOKEN, &tok, &len);
    REC("dgram pair token", "r=%d len=%u match=%d", r, (unsigned)len,
        memcmp(&tok, &self_tok, sizeof tok) == 0);

    uid_t peuid = (uid_t)-1;
    gid_t pegid = (gid_t)-1;
    errno = 0;
    r = getpeereid(dp[0], &peuid, &pegid);
    rec_err("dgram pair getpeereid", r);
  }

  // 3. Unconnected SOCK_STREAM and SOCK_DGRAM.
  {
    unsigned char buf[128];
    socklen_t len = sizeof(struct xucred);
    rec_err_len("unconn stream cred", get_opt(unconn_s, LOCAL_PEERCRED, buf, &len), len);
    len = sizeof(pid_t);
    rec_err_len("unconn stream pid", get_opt(unconn_s, LOCAL_PEERPID, buf, &len), len);
    len = sizeof(pid_t);
    rec_err_len("unconn stream epid", get_opt(unconn_s, LOCAL_PEEREPID, buf, &len), len);
    len = sizeof(audit_token_t);
    rec_err_len("unconn stream token", get_opt(unconn_s, LOCAL_PEERTOKEN, buf, &len), len);
    uid_t u = 0;
    gid_t g = 0;
    errno = 0;
    rec_err("unconn stream getpeereid", getpeereid(unconn_s, &u, &g));

    len = sizeof(struct xucred);
    rec_err_len("unconn dgram cred", get_opt(unconn_d, LOCAL_PEERCRED, buf, &len), len);
    len = sizeof(pid_t);
    rec_err_len("unconn dgram pid", get_opt(unconn_d, LOCAL_PEERPID, buf, &len), len);
    len = sizeof(pid_t);
    rec_err_len("unconn dgram epid", get_opt(unconn_d, LOCAL_PEEREPID, buf, &len), len);
    len = sizeof(audit_token_t);
    rec_err_len("unconn dgram token", get_opt(unconn_d, LOCAL_PEERTOKEN, buf, &len), len);
    errno = 0;
    rec_err("unconn dgram getpeereid", getpeereid(unconn_d, &u, &g));
  }

  // 4. Buffer sizing, truncation, NULL pointers, and setsockopt on all four options.
  {
    const struct {
      int opt;
      const char* name;
      socklen_t sz;
    } cases[] = {
        {LOCAL_PEERCRED, "cred", sizeof(struct xucred)},
        {LOCAL_PEERPID, "pid", sizeof(pid_t)},
        {LOCAL_PEEREPID, "epid", sizeof(pid_t)},
        {LOCAL_PEERTOKEN, "token", sizeof(audit_token_t)},
    };
    unsigned char buf[128];
    char key[64];
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
      int opt = cases[i].opt;
      socklen_t sz = cases[i].sz;
      const char* nm = cases[i].name;
      socklen_t len;

      len = sz + 16;
      snprintf(key, sizeof key, "%s larger", nm);
      rec_err_len(key, get_opt(sp[0], opt, buf, &len), len);

      len = sz - 1;
      snprintf(key, sizeof key, "%s smaller", nm);
      rec_err_len(key, get_opt(sp[0], opt, buf, &len), len);

      len = 0;
      snprintf(key, sizeof key, "%s zero", nm);
      rec_err_len(key, get_opt(sp[0], opt, buf, &len), len);

      len = (socklen_t)-1;
      snprintf(key, sizeof key, "%s neg len", nm);
      rec_err_len(key, get_opt(sp[0], opt, buf, &len), len);

      len = sz;
      snprintf(key, sizeof key, "%s null val", nm);
      rec_err_len(key, get_opt(sp[0], opt, NULL, &len), len);

      snprintf(key, sizeof key, "%s null len", nm);
      rec_err(key, get_opt(sp[0], opt, buf, NULL));

      snprintf(key, sizeof key, "%s null both conn", nm);
      rec_err(key, get_opt(sp[0], opt, NULL, NULL));

      snprintf(key, sizeof key, "%s null both unconn", nm);
      rec_err(key, get_opt(unconn_s, opt, NULL, NULL));

      snprintf(key, sizeof key, "%s set conn", nm);
      rec_err(key, set_opt(sp[0], opt, buf, sz));

      snprintf(key, sizeof key, "%s set unconn", nm);
      rec_err(key, set_opt(unconn_s, opt, buf, sz));

      snprintf(key, sizeof key, "%s set null", nm);
      rec_err(key, set_opt(sp[0], opt, NULL, 0));

      snprintf(key, sizeof key, "%s set null nonzero", nm);
      rec_err(key, set_opt(sp[0], opt, NULL, sz));
    }
  }

  // 5. Fault handling and error precedence on PROT_READ / PROT_NONE pages.
  {
    size_t pg = (size_t)getpagesize();
    void* ro = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    void* na = mmap(NULL, pg, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (ro == MAP_FAILED || na == MAP_FAILED) return 5;
    socklen_t seed = sizeof(struct xucred);
    memcpy(ro, &seed, sizeof seed);
    if (mprotect(ro, pg, PROT_READ) != 0) return 6;

    unsigned char buf[128];
    socklen_t len = sizeof(struct xucred);
    rec_err_len("cred conn val ro", get_opt(sp[0], LOCAL_PEERCRED, ro, &len), len);
    rec_err("cred conn len ro", get_opt(sp[0], LOCAL_PEERCRED, buf, (socklen_t*)ro));
    rec_err("cred conn len na", get_opt(sp[0], LOCAL_PEERCRED, buf, (socklen_t*)na));
    rec_err("cred conn val null len ro", get_opt(sp[0], LOCAL_PEERCRED, NULL, (socklen_t*)ro));

    len = sizeof(struct xucred);
    rec_err_len("cred unconn val ro", get_opt(unconn_s, LOCAL_PEERCRED, ro, &len), len);
    rec_err("cred unconn len ro", get_opt(unconn_s, LOCAL_PEERCRED, buf, (socklen_t*)ro));
    rec_err("cred unconn len na", get_opt(unconn_s, LOCAL_PEERCRED, buf, (socklen_t*)na));

    rec_err("cred dgram len null", get_opt(unconn_d, LOCAL_PEERCRED, buf, NULL));
    rec_err("cred dgram null both", get_opt(unconn_d, LOCAL_PEERCRED, NULL, NULL));
    len = sizeof(struct xucred);
    rec_err_len("cred dgram val ro", get_opt(unconn_d, LOCAL_PEERCRED, ro, &len), len);
    rec_err("cred dgram len ro", get_opt(unconn_d, LOCAL_PEERCRED, buf, (socklen_t*)ro));
    rec_err("cred dgram len na", get_opt(unconn_d, LOCAL_PEERCRED, buf, (socklen_t*)na));

    munmap(ro, pg);
    munmap(na, pg);
  }

  // 6. The other end closed, in a process that goes on.
  {
    close(sp[1]);
    struct xucred cr;
    socklen_t len = sizeof cr;
    int r = get_opt(sp[0], LOCAL_PEERCRED, &cr, &len);
    REC("peer closed cred", "r=%d len=%u uid=%d", r, (unsigned)len, r == 0 && cr.cr_uid == geteuid());
    pid_t pid = -1;
    len = sizeof pid;
    rec_err_len("peer closed pid", get_opt(sp[0], LOCAL_PEERPID, &pid, &len), len);
  }

  close(sp[0]);
  close(dp[0]);
  close(dp[1]);
  close(unconn_s);
  close(unconn_d);
  ABI_END();
  return 0;
}
