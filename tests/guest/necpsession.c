// SPDX-License-Identifier: GPL-3.0-or-later

// NECP policy sessions and necp_match_policy as XNU answers them (bsd/net/necp.c,
// necp_client.c): opening a session, adding, getting, listing, deleting and applying
// policies, session priority, domain filters and tries, and what a non-session descriptor
// gets.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int failures;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) ++failures;
}
static long err(long r) { return r == -1 ? errno : 0; }

enum { SYS_necp_match_policy = 460, SYS_necp_open = 501, SYS_necp_session_open = 522,
       SYS_necp_session_action = 523, ENODEV_ = 19 };

static long act(int fd, unsigned action, const void* in, size_t in_len, void* out, size_t out_len) {
  return syscall(SYS_necp_session_action, fd, action, in, in_len, out, out_len);
}

// A TLV: type, 32-bit length, value.
static size_t tlv(unsigned char* at, unsigned char type, const void* v, unsigned len) {
  at[0] = type;
  memcpy(at + 1, &len, 4);
  memcpy(at + 5, v, len);
  return 5 + len;
}

// A policy of order `order`: DROP for a default condition.
static size_t policy(unsigned char* b, unsigned order) {
  size_t n = tlv(b, 2, &order, 4);
  unsigned char drop = 3, def[2] = {0, 0};
  n += tlv(b + n, 4, &drop, 1);
  n += tlv(b + n, 3, def, 2);
  return n;
}

int main(void) {
  unsigned char params[16] = {0}, result[688];
  memset(result, 0xee, sizeof result);
  check("necp_match_policy: no parameters EINVAL", err(syscall(SYS_necp_match_policy, 0, 16, result)) == EINVAL);
  check("necp_match_policy: over 1024 bytes EINVAL", err(syscall(SYS_necp_match_policy, params, 1025, result)) == EINVAL);
  check("necp_match_policy: no result EINVAL", err(syscall(SYS_necp_match_policy, params, 16, 0)) == EINVAL);
  check("necp_match_policy: a match, no policy result",
        syscall(SYS_necp_match_policy, params, 16, result) == 0 && result[0] == 0 && result[687] == 0);

  int file = open("/", O_RDONLY);
  check("session action: not a session ENODEV", err(act(file, 5, 0, 0, 0, 0)) == ENODEV_);
  check("session action: no descriptor EBADF", err(act(999, 5, 0, 0, 0, 0)) == EBADF);
  int client = (int)syscall(SYS_necp_open, 0);
  check("session action: a client descriptor EINVAL", client >= 0 && err(act(client, 5, 0, 0, 0, 0)) == EINVAL);

  int s = (int)syscall(SYS_necp_session_open, 0);
  if (geteuid() != 0) {
    check("necp_session_open: not root, not entitled EACCES", s == -1 && errno == EACCES);
    printf(failures ? "FAILED\n" : "done\n");
    return failures != 0;
  }
  check("necp_session_open", s >= 0);
  check("session: close-on-exec", (fcntl(s, F_GETFD) & FD_CLOEXEC) != 0);
  check("session: an unknown action EINVAL", err(act(s, 99, 0, 0, 0, 0)) == EINVAL);

  unsigned char b[256], got[256];
  unsigned id1 = 0, id2 = 0, id;
  size_t n = policy(b, 20);
  check("POLICY_ADD: no room for the id EINVAL", err(act(s, 1, b, n, &id1, 2)) == EINVAL);
  check("POLICY_ADD", act(s, 1, b, n, &id1, 4) == 0 && id1 == 1);
  n = policy(b, 10);
  check("POLICY_ADD: a second, the next id", act(s, 1, b, n, &id2, 4) == 0 && id2 == 2);
  unsigned char bad[64];
  unsigned order = 1, nine = 9;
  size_t m = tlv(bad, 2, &order, 4);
  unsigned char bogus = 99;
  m += tlv(bad + m, 4, &bogus, 1);
  check("POLICY_ADD: an unknown result EINVAL", err(act(s, 1, bad, m, &id, 4)) == EINVAL);
  m = tlv(bad, 2, &order, 4);
  unsigned char drop = 3;
  m += tlv(bad + m, 4, &drop, 1);
  check("POLICY_ADD: no condition EINVAL", err(act(s, 1, bad, m, &id, 4)) == EINVAL);
  unsigned char def[2] = {0, 0}, other[6] = {4, 0, 1, 2, 3, 4};
  m += tlv(bad + m, 3, def, 2);
  m += tlv(bad + m, 3, other, 6);
  check("POLICY_ADD: a default condition with another EINVAL", err(act(s, 1, bad, m, &id, 4)) == EINVAL);

  memset(got, 0, sizeof got);
  check("POLICY_GET: order, result, conditions",
        act(s, 2, &id1, 4, got, sizeof got) == 0 && got[0] == 2 && got[5] == 20 && got[9] == 4 && got[14] == 3 &&
        got[15] == 3 && got[20] == 0);
  check("POLICY_GET: a short buffer EINVAL", err(act(s, 2, &id1, 4, got, 8)) == EINVAL);
  check("POLICY_GET: no such policy ENOENT", err(act(s, 2, &nine, 4, got, sizeof got)) == ENOENT);

  memset(got, 0, sizeof got);
  unsigned first, second;
  int listed = act(s, 5, 0, 0, got, sizeof got) == 0;
  memcpy(&first, got + 5, 4);
  memcpy(&second, got + 14, 4);
  check("POLICY_LIST_ALL: by order", listed && got[0] == 5 && first == id2 && second == id1);
  check("POLICY_DELETE", act(s, 3, &id2, 4, 0, 0) == 0);
  check("POLICY_DELETE: then gone ENOENT", err(act(s, 3, &id2, 4, 0, 0)) == ENOENT);
  check("POLICY_APPLY_ALL", act(s, 4, 0, 0, 0, 0) == 0);
  check("POLICY_LIST_ALL: a 9-byte entry needs 9 bytes", err(act(s, 5, 0, 0, got, 8)) == EINVAL);
  check("POLICY_DELETE_ALL", act(s, 6, 0, 0, 0, 0) == 0 && err(act(s, 2, &id1, 4, got, sizeof got)) == ENOENT);

  unsigned prio = 1;
  check("SET_SESSION_PRIORITY: control, as root", act(s, 7, &prio, 4, 0, 0) == 0);
  check("SET_SESSION_PRIORITY: no value EINVAL", err(act(s, 7, &prio, 2, 0, 0)) == EINVAL);
  check("LOCK_SESSION_TO_PROC", act(s, 8, 0, 0, 0, 0) == 0);
  check("REGISTER_SERVICE: ignored", act(s, 9, 0, 0, 0, 0) == 0);
  unsigned dumped = 7;
  check("POLICY_DUMP_ALL: no kernel policy", act(s, 11, 0, 0, &dumped, 4) == 0 && dumped == 0);

  unsigned filter[3] = {64, 0, 0}, fid = 0;
  check("ADD_DOMAIN_FILTER: the wrong size EINVAL", err(act(s, 12, filter, 8, &fid, 4)) == EINVAL);
  check("ADD_DOMAIN_FILTER", act(s, 12, filter, 12, &fid, 4) == 0 && fid != 0);
  check("REMOVE_DOMAIN_FILTER", act(s, 13, &fid, 4, 0, 0) == 0);
  check("REMOVE_DOMAIN_FILTER: then gone ENOENT", err(act(s, 13, &fid, 4, 0, 0)) == ENOENT);

  check("TRIE_DUMP_ALL: no trie ENOENT", err(act(s, 18, 0, 0, got, sizeof got)) == ENOENT);
  unsigned trie[12] = {0, 8, 4, 2, 2, 1, 1, 1, 0, 0, 0, 0}, tid = 0;
  check("ADD_DOMAIN_TRIE", act(s, 15, trie, sizeof trie, &tid, 4) == 0 && tid != 0);
  unsigned count = 0;
  check("TRIE_DUMP_ALL: one", act(s, 18, 0, 0, got, sizeof got) == 0 && (memcpy(&count, got, 4), count == 1));
  check("REMOVE_ALL_DOMAIN_TRIES", act(s, 17, 0, 0, 0, 0) == 0 && err(act(s, 16, &tid, 4, 0, 0)) == ENOENT);

  int dup_s = dup(s);
  n = policy(b, 5);
  check("a duplicate shares the session", act(dup_s, 1, b, n, &id, 4) == 0 && act(s, 2, &id, 4, got, sizeof got) == 0);
  printf(failures ? "FAILED\n" : "done\n");
  return failures != 0;
}
