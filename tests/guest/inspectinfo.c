// SPDX-License-Identifier: GPL-3.0-or-later

// What inspection tools read about a task (XNU osfmk/kern/ipc_tt.c, task.c, vm/vm_map.c):
// task_/thread_get_exception_ports_info, mach_vm_page_info, task_purgable_info; a
// thread's voucher (thread.c) and corpses (corpses/corpse.c). Called through dlsym under
// our own prototypes, since the iOS SDK leaves some of them out.
#include <dlfcn.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct { natural_t port_object, receiver_object; } port_info;  // ipc_info_port_t
typedef kern_return_t (*exc_info_fn)(mach_port_t, exception_mask_t, exception_mask_t*, mach_msg_type_number_t*,
                                     port_info*, exception_behavior_t*, thread_state_flavor_t*);
typedef kern_return_t (*page_info_fn)(mach_port_t, uint64_t, int, int*, mach_msg_type_number_t*);
typedef kern_return_t (*purgable_fn)(mach_port_t, void*);
typedef kern_return_t (*get_voucher_fn)(mach_port_t, int, mach_port_t*);
typedef kern_return_t (*set_voucher_fn)(mach_port_t, mach_port_t);
typedef kern_return_t (*swap_voucher_fn)(mach_port_t, mach_port_t, mach_port_t*);
typedef kern_return_t (*create_voucher_fn)(mach_port_t, const void*, mach_msg_type_number_t, mach_port_t*);
typedef kern_return_t (*corpse_fn)(mach_port_t, mach_port_t*);
typedef kern_return_t (*read_for_pid_fn)(mach_port_t, int, mach_port_t*);

static void* idle(void* arg) {
  (void)arg;
  pause();
  return NULL;
}

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

struct handlers {
  mach_msg_type_number_t n;
  exception_mask_t masks[EXC_TYPES_COUNT];
  port_info info[EXC_TYPES_COUNT];
  exception_behavior_t behaviors[EXC_TYPES_COUNT];
  thread_state_flavor_t flavors[EXC_TYPES_COUNT];
};

static kern_return_t get(exc_info_fn fn, mach_port_t target, struct handlers* h) {
  memset(h, 0, sizeof *h);
  h->n = EXC_TYPES_COUNT;
  return fn(target, EXC_MASK_ALL, h->masks, &h->n, h->info, h->behaviors, h->flavors);
}

// The handler for `mask`'s exception, or NULL.
static const port_info* handler(const struct handlers* h, exception_mask_t mask, exception_behavior_t* b) {
  for (mach_msg_type_number_t i = 0; i < h->n; ++i)
    if (h->masks[i] & mask) {
      if (b) *b = h->behaviors[i];
      return &h->info[i];
    }
  return NULL;
}

int main(void) {
  exc_info_fn task_info_fn = (exc_info_fn)dlsym(RTLD_DEFAULT, "task_get_exception_ports_info");
  exc_info_fn thread_info_fn = (exc_info_fn)dlsym(RTLD_DEFAULT, "thread_get_exception_ports_info");
  page_info_fn page_info = (page_info_fn)dlsym(RTLD_DEFAULT, "mach_vm_page_info");
  purgable_fn purgable = (purgable_fn)dlsym(RTLD_DEFAULT, "task_purgable_info");
  if (!task_info_fn || !thread_info_fn || !page_info || !purgable) {
    puts("FAILED: missing symbols");
    return 1;
  }
  mach_port_t self = mach_task_self(), me = mach_thread_self();

  mach_port_t a = MACH_PORT_NULL, b = MACH_PORT_NULL;
  mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &a);
  mach_port_insert_right(self, a, a, MACH_MSG_TYPE_MAKE_SEND);
  mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &b);
  mach_port_insert_right(self, b, b, MACH_MSG_TYPE_MAKE_SEND);
  check("task_set_exception_ports BAD_ACCESS",
        task_set_exception_ports(self, EXC_MASK_BAD_ACCESS, a, EXCEPTION_DEFAULT, THREAD_STATE_NONE) ==
            KERN_SUCCESS);
  check("task_set_exception_ports ARITHMETIC",
        task_set_exception_ports(self, EXC_MASK_ARITHMETIC, b, EXCEPTION_STATE_IDENTITY, ARM_THREAD_STATE64) ==
            KERN_SUCCESS);

  struct handlers h1, h2;
  check("task_get_exception_ports_info", get(task_info_fn, self, &h1) == KERN_SUCCESS && h1.n >= 2);
  exception_behavior_t beh = 0;
  const port_info* pa = handler(&h1, EXC_MASK_BAD_ACCESS, &beh);
  const port_info* pb = handler(&h1, EXC_MASK_ARITHMETIC, NULL);
  check("a handler is a port id and a receiver id, not a right",
        pa && pa->port_object && pa->receiver_object && beh == EXCEPTION_DEFAULT);
  check("two ports, two ids; one receiver",
        pa && pb && pa->port_object != pb->port_object && pa->receiver_object == pb->receiver_object);
  check("the ids are stable", get(task_info_fn, self, &h2) == KERN_SUCCESS &&
                                  handler(&h2, EXC_MASK_BAD_ACCESS, NULL) && pa &&
                                  handler(&h2, EXC_MASK_BAD_ACCESS, NULL)->port_object == pa->port_object);
  const port_info* none = handler(&h1, EXC_MASK_SOFTWARE, NULL);
  check("no handler is a zero id", !none || none->port_object == 0);

  mach_port_t read_port = MACH_PORT_NULL;
  read_for_pid_fn read_for_pid = (read_for_pid_fn)dlsym(RTLD_DEFAULT, "task_read_for_pid");
  if (read_for_pid && read_for_pid(self, getpid(), &read_port) == KERN_SUCCESS) {
    check("from the task's read port too",
          get(task_info_fn, read_port, &h2) == KERN_SUCCESS && handler(&h2, EXC_MASK_BAD_ACCESS, NULL) && pa &&
              handler(&h2, EXC_MASK_BAD_ACCESS, NULL)->port_object == pa->port_object);
  }
  task_set_exception_ports(self, EXC_MASK_BAD_ACCESS | EXC_MASK_ARITHMETIC, MACH_PORT_NULL, EXCEPTION_DEFAULT,
                           THREAD_STATE_NONE);

  check("thread_set_exception_ports",
        thread_set_exception_ports(me, EXC_MASK_BAD_ACCESS, a, EXCEPTION_DEFAULT, THREAD_STATE_NONE) ==
            KERN_SUCCESS);
  pa = get(thread_info_fn, me, &h1) == KERN_SUCCESS ? handler(&h1, EXC_MASK_BAD_ACCESS, NULL) : NULL;
  check("thread_get_exception_ports_info", pa && pa->port_object && pa->receiver_object);
  thread_set_exception_ports(me, EXC_MASK_BAD_ACCESS, MACH_PORT_NULL, EXCEPTION_DEFAULT, THREAD_STATE_NONE);

  volatile char* page = malloc(1 << 16);
  page[0] = 1;
  int info[8] = {};
  mach_msg_type_number_t count = 8;
  check("mach_vm_page_info BASIC: present",
        page_info(self, (uint64_t)(uintptr_t)page, 1 /*VM_PAGE_INFO_BASIC*/, info, &count) == KERN_SUCCESS &&
            count == 8 && (info[0] & VM_PAGE_QUERY_PAGE_PRESENT));
  count = 7;
  check("mach_vm_page_info: the unpadded count 7",
        page_info(self, (uint64_t)(uintptr_t)page, 1, info, &count) == KERN_SUCCESS && count == 7);
  count = 8;
  check("mach_vm_page_info: a bad flavor",
        page_info(self, (uint64_t)(uintptr_t)page, 2, info, &count) == KERN_INVALID_ARGUMENT);
  count = 4;
  check("mach_vm_page_info: a bad count", page_info(self, (uint64_t)(uintptr_t)page, 1, info, &count) ==
                                              KERN_INVALID_ARGUMENT);
  free((void*)page);

  uint64_t stats[34];
  memset(stats, 0xff, sizeof stats);
  int zero = 1;
  check("task_purgable_info", purgable(self, stats) == KERN_SUCCESS);
  for (int i = 0; i < 34; ++i) zero &= stats[i] == 0;
  check("task_purgable_info: nothing volatile", zero);

  get_voucher_fn get_voucher = (get_voucher_fn)dlsym(RTLD_DEFAULT, "thread_get_mach_voucher");
  set_voucher_fn set_voucher = (set_voucher_fn)dlsym(RTLD_DEFAULT, "thread_set_mach_voucher");
  swap_voucher_fn swap_voucher = (swap_voucher_fn)dlsym(RTLD_DEFAULT, "thread_swap_mach_voucher");
  create_voucher_fn create_voucher = (create_voucher_fn)dlsym(RTLD_DEFAULT, "host_create_mach_voucher");
  corpse_fn corpse = (corpse_fn)dlsym(RTLD_DEFAULT, "task_generate_corpse");
  if (get_voucher && set_voucher && swap_voucher && create_voucher && corpse) {
    mach_port_t old = MACH_PORT_NULL, v = MACH_PORT_NULL, got = MACH_PORT_NULL;
    const uint32_t recipe[4] = {3 /*MACH_VOUCHER_ATTR_KEY_BANK*/, 610 /*MACH_VOUCHER_ATTR_BANK_CREATE*/, 0, 0};
    check("thread_get_mach_voucher", get_voucher(me, 0, &old) == KERN_SUCCESS);
    check("a bank voucher", create_voucher(mach_host_self(), recipe, sizeof recipe, &v) == KERN_SUCCESS && v);
    check("thread_set_mach_voucher, then get gives it back",
          set_voucher(me, v) == KERN_SUCCESS && get_voucher(me, 0, &got) == KERN_SUCCESS && got == v);
    check("set the null voucher, get gives null",
          set_voucher(me, MACH_PORT_NULL) == KERN_SUCCESS && get_voucher(me, 0, &got) == KERN_SUCCESS &&
              got == MACH_PORT_NULL);
    check("a port that is no voucher is the null one",  // XNU convert_port_to_voucher
          set_voucher(me, v) == KERN_SUCCESS && set_voucher(me, a) == KERN_SUCCESS &&
              get_voucher(me, 0, &got) == KERN_SUCCESS && got == MACH_PORT_NULL);
    pthread_t other;
    pthread_create(&other, NULL, idle, NULL);
    check("another, started thread's voucher is not ours to set",
          set_voucher(pthread_mach_thread_np(other), v) == KERN_INVALID_ARGUMENT);
    mach_port_t swapped = MACH_PORT_NULL;
    check("thread_swap_mach_voucher is no longer supported",
          swap_voucher(me, v, &swapped) == KERN_NOT_SUPPORTED);
    set_voucher(me, old);

    mach_port_t c = MACH_PORT_NULL;
    check("task_generate_corpse: corpses are off", corpse(self, &c) == KERN_NOT_SUPPORTED && !c);
  } else {
    check("voucher and corpse symbols", 0);
  }

  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
