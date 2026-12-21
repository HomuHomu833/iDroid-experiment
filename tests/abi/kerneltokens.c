// SPDX-License-Identifier: GPL-3.0-or-later

// The security and audit tokens in the trailer of a message the kernel sent: its
// notifications and a timer's expiry. (A MIG reply's cannot be asked for here: XNU takes a
// message to a kernel object only from the MIG stubs' own mach_msg2 call.) XNU gives them KERNEL_SECURITY_TOKEN and
// KERNEL_AUDIT_TOKEN (all zero), and a task's own message its own; a receiver tells the
// two apart by them (Chromium's mojo takes a dead-name or no-senders notification only with
// the kernel's audit token, and drops it as an unknown peer's otherwise).
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <string.h>

#include "abi.h"

// libsystem_kernel's Mach timer traps (the SDK has no header for them).
mach_port_name_t mk_timer_create(void);
kern_return_t mk_timer_destroy(mach_port_name_t name);
kern_return_t mk_timer_arm(mach_port_name_t name, uint64_t expire_time);

static const char* security_of(const security_token_t* s) {
  static const security_token_t kernel = KERNEL_SECURITY_TOKEN_VALUE;
  if (!memcmp(s, &kernel, sizeof kernel)) return "kernel";
  return s->val[0] == geteuid() && s->val[1] == getegid() ? "self" : "other";
}

static const char* audit_of(const audit_token_t* a) {
  static const audit_token_t kernel = KERNEL_AUDIT_TOKEN_VALUE;
  if (!memcmp(a, &kernel, sizeof kernel)) return "kernel";
  return (pid_t)a->val[5] == getpid() && a->val[1] == geteuid() ? "self" : "other";
}

// Waits briefly for a message on `port`; records whether one came, its id, and the
// trailer's tokens as "kernel", "self" (this task's euid and egid, its pid) or "other".
static void receive(const char* key, mach_port_t port) {
  struct {
    mach_msg_header_t h;
    char body[128];
    mach_msg_audit_trailer_t room;
  } m;
  memset(&m, 0, sizeof m);
  kern_return_t kr = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT | MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) |
                                        MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
                              0, sizeof m, port, 1000, MACH_PORT_NULL);
  if (kr != KERN_SUCCESS) {
    REC(key, "kr %d", kr);
    return;
  }
  const mach_msg_audit_trailer_t* t = (const mach_msg_audit_trailer_t*)((const char*)&m + m.h.msgh_size);
  REC(key, "id %d, security token %s, audit token %s", m.h.msgh_id, security_of(&t->msgh_sender),
      audit_of(&t->msgh_audit));
}

static void request(const char* key, mach_port_t port, mach_msg_id_t which, mach_port_t notify) {
  mach_port_t previous = MACH_PORT_NULL;
  REC(key, "%d", mach_port_request_notification(mach_task_self(), port, which, 0, notify,
                                                 MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous));
}

int main(void) {
  mach_port_t me = mach_task_self();
  mach_port_t notify;
  mach_port_allocate(me, MACH_PORT_RIGHT_RECEIVE, &notify);

  // No-senders, on a port that has none: it comes at once.
  mach_port_t lone;
  mach_port_allocate(me, MACH_PORT_RIGHT_RECEIVE, &lone);
  request("no-senders request", lone, MACH_NOTIFY_NO_SENDERS, notify);
  receive("no-senders", notify);

  // Dead name: the receive right of a port this task holds a send right to goes. Looked at
  // with mach_port_peek first, then received.
  mach_port_t dying;
  mach_port_allocate(me, MACH_PORT_RIGHT_RECEIVE, &dying);
  mach_port_insert_right(me, dying, dying, MACH_MSG_TYPE_MAKE_SEND);
  request("dead-name request", dying, MACH_NOTIFY_DEAD_NAME, notify);
  mach_port_mod_refs(me, dying, MACH_PORT_RIGHT_RECEIVE, -1);
  {
    mach_port_seqno_t seqno = 0;
    mach_msg_size_t size = 0;
    mach_msg_id_t id = 0;
    mach_msg_audit_trailer_t t;
    mach_msg_type_number_t cnt = sizeof t;
    memset(&t, 0, sizeof t);
    kern_return_t kr = mach_port_peek(me, notify, MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) |
                                                      MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
                                      &seqno, &size, &id, (mach_msg_trailer_info_t)&t, &cnt);
    if (kr != KERN_SUCCESS) REC("dead-name peek", "kr %d", kr);
    else REC("dead-name peek", "id %d, security token %s, audit token %s", id, security_of(&t.msgh_sender),
             audit_of(&t.msgh_audit));
  }
  receive("dead-name", notify);
  mach_port_deallocate(me, dying);

  // Send-once: a send-once right let go of unused.
  mach_port_t once_port, once;
  mach_msg_type_name_t type;
  mach_port_allocate(me, MACH_PORT_RIGHT_RECEIVE, &once_port);
  REC("make send-once", "%d", mach_port_extract_right(me, once_port, MACH_MSG_TYPE_MAKE_SEND_ONCE, &once, &type));
  REC("drop send-once", "%d", mach_port_deallocate(me, once));
  receive("send-once", once_port);

  // Port destroyed: the receive right comes back in the notification.
  mach_port_t doomed;
  mach_port_allocate(me, MACH_PORT_RIGHT_RECEIVE, &doomed);
  request("port-destroyed request", doomed, MACH_NOTIFY_PORT_DESTROYED, notify);
  mach_port_mod_refs(me, doomed, MACH_PORT_RIGHT_RECEIVE, -1);
  receive("port-destroyed", notify);

  // A timer's expiry.
  mach_port_t timer = mk_timer_create();
  REC("timer arm", "%d", mk_timer_arm(timer, mach_absolute_time()));
  receive("timer", timer);
  mk_timer_destroy(timer);

  // A message of this task's own.
  mach_port_t other;
  mach_port_allocate(me, MACH_PORT_RIGHT_RECEIVE, &other);
  mach_msg_header_t h = {0};
  h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0);
  h.msgh_size = sizeof h;
  h.msgh_remote_port = other;
  h.msgh_id = 1234;
  REC("own send", "%d", mach_msg(&h, MACH_SEND_MSG, sizeof h, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL));
  receive("own message", other);
  ABI_END();
  return 0;
}
