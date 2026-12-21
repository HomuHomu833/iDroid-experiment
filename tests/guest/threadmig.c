// SPDX-License-Identifier: GPL-3.0-or-later

// thread_act routines as XNU answers them (osfmk/kern/thread_act.c, ipc_tt.c): act_get_state,
// act_set_state and thread_set_state (a suspended thread sent to another function),
// thread_abort, thread_abort_safely, thread_get_special_port, thread_set_special_port and
// thread_raise_exception (a macOS-only routine).
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-64s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

// A MIG request of inline arguments to `port`; the reply's return code.
static kern_return_t raw_call(mach_port_t port, int id, const void* args, unsigned len) {
  union {
    struct {
      mach_msg_header_t h;
      NDR_record_t ndr;
      char args[32];
    } rq;
    struct {
      mach_msg_header_t h;
      NDR_record_t ndr;
      int32_t kr;
      char data[64];
    } rp;
  } m;
  memset(&m, 0, sizeof m);
  m.rq.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
  m.rq.h.msgh_size = (unsigned)(sizeof m.rq.h + sizeof m.rq.ndr + len);
  m.rq.h.msgh_remote_port = port;
  m.rq.h.msgh_local_port = mig_get_reply_port();
  m.rq.h.msgh_id = id;
  m.rq.ndr = NDR_record;
  memcpy(m.rq.args, args, len);
  kern_return_t kr = mach_msg(&m.rq.h, MACH_SEND_MSG | MACH_RCV_MSG, m.rq.h.msgh_size, sizeof m, m.rq.h.msgh_local_port, 0,
                              MACH_PORT_NULL);
  if (kr) return kr;
  return m.rp.h.msgh_id == id + 100 ? m.rp.kr : -1;
}

static volatile int g_started, g_landed;

static void landing(void) {
  g_landed = 1;
  for (;;) pause();
}

static void* spin(void* arg) {
  (void)arg;
  g_started = 1;
  for (;;) __asm__ volatile("" ::: "memory");
  return 0;
}

#define STATE64 6
#define STATE64_COUNT 68

int main(void) {
  mach_port_t self = mach_task_self(), host = mach_host_self(), me = mach_thread_self();
  pthread_t pt;
  pthread_create(&pt, 0, spin, 0);
  while (!g_started) usleep(1000);
  mach_port_t th = pthread_mach_thread_np(pt);

  // thread_abort, thread_abort_safely
  check("thread_abort", thread_abort(th) == KERN_SUCCESS);
  check("thread_abort_safely", thread_abort_safely(th) == KERN_SUCCESS);
  check("thread_abort: the task port KERN_INVALID_ARGUMENT", thread_abort(self) == KERN_INVALID_ARGUMENT);

  // act_get_state, act_set_state
  uint64_t st[STATE64_COUNT / 2];
  mach_msg_type_number_t n = STATE64_COUNT;
  check("act_get_state: the caller's own thread KERN_INVALID_ARGUMENT",
        act_get_state(me, STATE64, (thread_state_t)st, &n) == KERN_INVALID_ARGUMENT);
  n = STATE64_COUNT;
  check("act_get_state: another thread", act_get_state(th, STATE64, (thread_state_t)st, &n) == KERN_SUCCESS &&
                                             n == STATE64_COUNT);
  check("act_set_state: the caller's own thread KERN_INVALID_ARGUMENT",
        act_set_state(me, STATE64, (thread_state_t)st, STATE64_COUNT) == KERN_INVALID_ARGUMENT);

  // thread_set_state: the suspended thread goes on at landing()
  check("thread_suspend", thread_suspend(th) == KERN_SUCCESS);
  n = STATE64_COUNT;
  check("thread_get_state", thread_get_state(th, STATE64, (thread_state_t)st, &n) == KERN_SUCCESS);
  check("thread_set_state: an unknown flavor KERN_INVALID_ARGUMENT",
        thread_set_state(th, 99, (thread_state_t)st, STATE64_COUNT) == KERN_INVALID_ARGUMENT);
  check("thread_set_state: too short KERN_INVALID_ARGUMENT",
        thread_set_state(th, STATE64, (thread_state_t)st, 10) == KERN_INVALID_ARGUMENT);
#if __has_feature(ptrauth_intrinsics)
  st[32] = (uint64_t)__builtin_ptrauth_strip((void*)landing, 0);  // pc (the state is NO_PTRAUTH)
#else
  st[32] = (uint64_t)landing;
#endif
  check("thread_set_state: a new pc", thread_set_state(th, STATE64, (thread_state_t)st, STATE64_COUNT) == KERN_SUCCESS);
  check("thread_resume", thread_resume(th) == KERN_SUCCESS);
  for (int i = 0; i < 1000 && !g_landed; ++i) usleep(1000);
  check("thread_set_state: the thread went on at the new pc", g_landed);

  // thread_get_special_port, thread_set_special_port
  mach_port_t sp = MACH_PORT_NULL;
  check("get_special_port: THREAD_KERNEL_PORT is the thread's port",
        thread_get_special_port(me, THREAD_KERNEL_PORT, &sp) == KERN_SUCCESS && sp == me);
  check("get_special_port: an unknown one KERN_INVALID_ARGUMENT", thread_get_special_port(me, 9, &sp) == KERN_INVALID_ARGUMENT);
  check("set_special_port: THREAD_KERNEL_PORT KERN_NO_ACCESS",
        thread_set_special_port(me, THREAD_KERNEL_PORT, MACH_PORT_NULL) == KERN_NO_ACCESS);
  check("set_special_port: another KERN_INVALID_ARGUMENT", thread_set_special_port(me, 2, MACH_PORT_NULL) == KERN_INVALID_ARGUMENT);

  // thread_raise_exception: CONFIG_ROSETTA (macOS); iOS's server does not have it
  int32_t args[6] = {1 /*EXC_BAD_ACCESS*/, 2, 0, 0, 0, 0};
  check("thread_raise_exception: MIG_BAD_ID on iOS", raw_call(me, 3629, args, sizeof args) == MIG_BAD_ID);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
