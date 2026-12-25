// SPDX-License-Identifier: GPL-3.0-or-later

// mach_port_mod_refs: what it answers for a right the name does not hold, for a count that would
// go below zero or past the most there can be (65535), and for rights there is one of; and how
// many references there are then.
#include <limits.h>
#include <mach/mach.h>

#include "abi.h"

enum { kMost = 65535 };

static int mod(mach_port_t name, mach_port_right_t right, int delta) {
  return mach_port_mod_refs(mach_task_self(), name, right, delta);
}
static int refs(mach_port_t name, mach_port_right_t right) {
  mach_port_urefs_t n = 0;
  kern_return_t kr = mach_port_get_refs(mach_task_self(), name, right, &n);
  return kr ? -(int)kr : (int)n;  // below zero: the call's own answer
}
static mach_port_t made(mach_port_right_t right) {
  mach_port_t p = MACH_PORT_NULL;
  mach_port_allocate(mach_task_self(), right, &p);
  return p;
}
static mach_port_t send_once_to(mach_port_t port) {
  mach_port_t once = MACH_PORT_NULL;
  mach_msg_type_name_t type = 0;
  mach_port_extract_right(mach_task_self(), port, MACH_MSG_TYPE_MAKE_SEND_ONCE, &once, &type);
  return once;
}
#define SEND MACH_PORT_RIGHT_SEND
#define RECEIVE MACH_PORT_RIGHT_RECEIVE
#define SEND_ONCE MACH_PORT_RIGHT_SEND_ONCE
#define PORT_SET MACH_PORT_RIGHT_PORT_SET
#define DEAD_NAME MACH_PORT_RIGHT_DEAD_NAME
// The answer, and the references of right `r` there are after it.
#define MOD(key, name, right, delta, r)           \
  do {                                            \
    int kr = mod(name, right, delta);             \
    REC(key, "kr=%d refs=%d", kr, refs(name, r)); \
  } while (0)

// Each of these in a child: a right the name does not hold can also raise a guard exception.
static void dead_name(void) {
  mach_port_t d = made(DEAD_NAME);
  MOD("dead name, DEAD_NAME -2", d, DEAD_NAME, -2, DEAD_NAME);
  MOD("dead name, DEAD_NAME +65536", d, DEAD_NAME, kMost + 1, DEAD_NAME);
  MOD("dead name, DEAD_NAME +65535", d, DEAD_NAME, kMost, DEAD_NAME);
  MOD("dead name, DEAD_NAME -1 of the most", d, DEAD_NAME, -1, DEAD_NAME);
  MOD("dead name, DEAD_NAME -65535 of the most", d, DEAD_NAME, -kMost, DEAD_NAME);
}
static void send_counts(void) {
  mach_port_t p = made(RECEIVE);
  mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
  MOD("send right, SEND -2", p, SEND, -2, SEND);
  MOD("send right, SEND +65536", p, SEND, kMost + 1, SEND);
  MOD("send right, SEND INT_MAX", p, SEND, INT_MAX, SEND);
  MOD("send right, SEND INT_MIN", p, SEND, INT_MIN, SEND);
  MOD("send right, SEND +65535", p, SEND, kMost, SEND);
  MOD("send right, SEND +1 of the most", p, SEND, 1, SEND);
  MOD("send right, SEND -1 of the most", p, SEND, -1, SEND);
  MOD("send right, SEND -65535 of the most", p, SEND, -kMost, SEND);
}
static void one_of(void) {
  mach_port_t p = made(RECEIVE), s = made(PORT_SET), once = send_once_to(p);
  MOD("receive right, RECEIVE +1", p, RECEIVE, 1, RECEIVE);
  MOD("receive right, RECEIVE -2", p, RECEIVE, -2, RECEIVE);
  MOD("receive right, RECEIVE 0", p, RECEIVE, 0, RECEIVE);
  MOD("port set, PORT_SET +1", s, PORT_SET, 1, PORT_SET);
  MOD("port set, PORT_SET -2", s, PORT_SET, -2, PORT_SET);
  MOD("port set, PORT_SET 0", s, PORT_SET, 0, PORT_SET);
  MOD("send-once right, SEND_ONCE +1", once, SEND_ONCE, 1, SEND_ONCE);
  MOD("send-once right, SEND_ONCE -2", once, SEND_ONCE, -2, SEND_ONCE);
  MOD("send-once right, SEND_ONCE 0", once, SEND_ONCE, 0, SEND_ONCE);
  MOD("send-once right, SEND_ONCE -1", once, SEND_ONCE, -1, SEND_ONCE);
}
static void not_in_receive(void) {
  mach_port_t p = made(RECEIVE);
  MOD("receive right, SEND +1", p, SEND, 1, SEND);
  MOD("receive right, SEND 0", p, SEND, 0, SEND);
  MOD("receive right, SEND_ONCE -1", p, SEND_ONCE, -1, RECEIVE);
  MOD("receive right, PORT_SET -1", p, PORT_SET, -1, RECEIVE);
  MOD("receive right, DEAD_NAME -1", p, DEAD_NAME, -1, RECEIVE);
}
static void not_in_set(void) {
  mach_port_t s = made(PORT_SET);
  MOD("port set, SEND +1", s, SEND, 1, PORT_SET);
  MOD("port set, RECEIVE -1", s, RECEIVE, -1, PORT_SET);
  MOD("port set, DEAD_NAME -1", s, DEAD_NAME, -1, PORT_SET);
}
static void not_in_send_once(void) {
  mach_port_t p = made(RECEIVE), once = send_once_to(p);
  MOD("send-once right, SEND +1", once, SEND, 1, SEND_ONCE);
  MOD("send-once right, DEAD_NAME -1", once, DEAD_NAME, -1, SEND_ONCE);
}
static void not_in_dead_name(void) {
  mach_port_t d = made(DEAD_NAME);
  MOD("dead name, SEND +1", d, SEND, 1, DEAD_NAME);
  MOD("dead name, SEND -1", d, SEND, -1, DEAD_NAME);
  MOD("dead name, SEND_ONCE -1", d, SEND_ONCE, -1, DEAD_NAME);
  MOD("dead name, RECEIVE -1", d, RECEIVE, -1, DEAD_NAME);
}
// A send right and a send-once right whose port has ended.
static void port_ended(void) {
  mach_port_t p = made(RECEIVE), once = send_once_to(p);
  mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
  mod(p, RECEIVE, -1);
  MOD("send right, its port ended, SEND -1", p, SEND, -1, DEAD_NAME);
  MOD("send right, its port ended, DEAD_NAME -1", p, DEAD_NAME, -1, DEAD_NAME);
  MOD("send-once right, its port ended, SEND_ONCE -1", once, SEND_ONCE, -1, DEAD_NAME);
  MOD("send-once right, its port ended, DEAD_NAME -1", once, DEAD_NAME, -1, DEAD_NAME);
}

int main(void) {
  abi_child("dead name's count", dead_name);
  abi_child("send right's count", send_counts);
  abi_child("rights there is one of", one_of);
  abi_child("rights a receive right is not", not_in_receive);
  abi_child("rights a port set is not", not_in_set);
  abi_child("rights a send-once right is not", not_in_send_once);
  abi_child("rights a dead name is not", not_in_dead_name);
  abi_child("rights whose port ended", port_ended);
  ABI_END();
  return 0;
}
