// SPDX-License-Identifier: GPL-3.0-or-later

// Receive rights sent where they lead back to their own queue, so that nobody could ever receive
// them: what the send answers, and what becomes of the ports. And rights that wait in each
// other's queues without leading back, and in which order nested ports are told dead.
#include <mach/mach.h>
#include <mach/notify.h>
#include <string.h>

#include "abi.h"

typedef struct {
  mach_msg_header_t h;
  mach_msg_body_t b;
  mach_msg_port_descriptor_t d;
} Carrier;

// A port with a send right to it under the same name: what the name is afterwards says whether
// the port lives.
static mach_port_t port(void) {
  mach_port_t p = MACH_PORT_NULL;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p);
  mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
  return p;
}
static const char* state(mach_port_t name) {
  mach_port_type_t t = 0;
  if (mach_port_type(mach_task_self(), name, &t)) return "no name";
  return t & MACH_PORT_TYPE_DEAD_NAME ? "dead" : t & MACH_PORT_TYPE_RECEIVE ? "receive right here" : "alive";
}
// Sends the receive right of `right` to `to`.
static int carry(mach_port_t to, mach_port_t right) {
  Carrier m;
  memset(&m, 0, sizeof m);
  m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
  m.h.msgh_size = sizeof m;
  m.h.msgh_remote_port = to;
  m.b.msgh_descriptor_count = 1;
  m.d.name = right;
  m.d.disposition = MACH_MSG_TYPE_MOVE_RECEIVE;
  m.d.type = MACH_MSG_PORT_DESCRIPTOR;
  return mach_msg(&m.h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof m, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
}
// Receives from `from`; the port the message carries, or the name it tells of.
static int take(mach_port_t from, mach_port_t* name) {
  struct {
    Carrier m;
    mach_msg_max_trailer_t t;
  } r;
  memset(&r, 0, sizeof r);
  int kr = mach_msg(&r.m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof r, from, 0, MACH_PORT_NULL);
  if (r.m.h.msgh_bits & MACH_MSGH_BITS_COMPLEX) *name = r.m.d.name;
  else *name = ((mach_dead_name_notification_t*)&r)->not_port;
  return kr;
}
static int end(mach_port_t p) { return mach_port_mod_refs(mach_task_self(), p, MACH_PORT_RIGHT_RECEIVE, -1); }
static int ask(mach_port_t name, int what, mach_port_t tell) {
  mach_port_t before = MACH_PORT_NULL;
  return mach_port_request_notification(mach_task_self(), name, what, 0, tell, MACH_MSG_TYPE_MAKE_SEND_ONCE, &before);
}

int main(void) {
  mach_port_t a = port(), b, c, got = MACH_PORT_NULL, got2 = MACH_PORT_NULL;
  int kr = carry(a, a);
  REC("a port sent to itself", "kr=%#x %s", kr, state(a));

  a = port(), b = port();
  kr = carry(b, a);
  REC("a in b's queue", "kr=%#x a %s, b %s", kr, state(a), state(b));
  kr = carry(a, b);
  REC("then b in a's", "kr=%#x a %s, b %s", kr, state(a), state(b));

  a = port(), b = port(), c = port();
  kr = carry(b, a);
  int kr2 = carry(c, b);
  REC("a in b's queue, b in c's", "kr=%#x %#x a %s, b %s, c %s", kr, kr2, state(a), state(b), state(c));
  kr = carry(a, c);
  REC("then c in a's", "kr=%#x a %s, b %s, c %s", kr, state(a), state(b), state(c));

  a = port(), b = port(), c = port();
  carry(b, a);
  carry(c, b);
  kr = take(c, &got);
  kr2 = take(got, &got2);
  REC("nested rights received again", "kr=%#x %#x b is itself %d, a is itself %d", kr, kr2, got == b, got2 == a);
  kr = carry(a, c);
  REC("and c sent to a", "kr=%#x a %s, c %s", kr, state(a), state(c));

  // Each the port that is to get the other's receive right when it would end.
  a = port(), b = port();
  kr = ask(a, MACH_NOTIFY_PORT_DESTROYED, b);
  kr2 = ask(b, MACH_NOTIFY_PORT_DESTROYED, a);
  REC("port-destroyed requests to each other", "kr=%#x %#x", kr, kr2);
  kr = end(a);
  REC("the first ends", "kr=%#x a %s, b %s", kr, state(a), state(b));
  kr = end(b);
  REC("and the second", "kr=%#x a %s, b %s", kr, state(a), state(b));

  // Ports 0 in 1's queue, and 1, then 2, in 3's: 3 ends.
  mach_port_t p[4], tell = port();
  char order[5] = "";
  for (int i = 0; i < 4; i++) {
    p[i] = port();
    ask(p[i], MACH_NOTIFY_DEAD_NAME, tell);
  }
  carry(p[1], p[0]);
  carry(p[3], p[1]);
  carry(p[3], p[2]);
  end(p[3]);
  for (int n = 0; n < 4 && !take(tell, &got); n++)
    for (int i = 0; i < 4; i++)
      if (got == p[i]) order[n] = (char)('0' + i);
  REC("nested ports told dead", "%s", order);

  // The header's own rights are send rights.
  mach_msg_header_t h;
  memset(&h, 0, sizeof h);
  a = port(), b = port();
  h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_RECEIVE, 0);
  h.msgh_size = sizeof h;
  h.msgh_remote_port = a;
  kr = mach_msg(&h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof h, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
  REC("MOVE_RECEIVE of the destination", "kr=%#x %s", kr, state(a));
  h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MOVE_RECEIVE);
  h.msgh_local_port = b;
  kr = mach_msg(&h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof h, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
  REC("MOVE_RECEIVE of the reply port", "kr=%#x %s", kr, state(b));
  ABI_END();
  return 0;
}
