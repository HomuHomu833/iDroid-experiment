// SPDX-License-Identifier: GPL-3.0-or-later

// More task and voucher routines as XNU answers them (osfmk/kern/task.c,
// osfmk/arm64/machine_task.c, osfmk/ipc/ipc_voucher.c): task_terminate, task_set_info, the
// task's debug state, its footprint limit and voucher, and a voucher's attributes.
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "private.h"

static int bad;
static void check(const char* what, int ok) {
  printf("%-64s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

// arm_debug_state64_t (osfmk/mach/arm/_structs.h)
struct debug_state {
  uint64_t bvr[16], bcr[16], wvr[16], wcr[16], mdscr_el1;
};
#define DEBUG_STATE64 15
#define DEBUG_COUNT (sizeof(struct debug_state) / 4)
#define KEY_BANK 3

struct recipe {
  uint32_t key, command, previous, size;
  char content[1000];
};

int main(void) {
  mach_port_t self = mach_task_self(), host = mach_host_self();

  check("task_terminate: a process KERN_FAILURE", task_terminate(self) == KERN_FAILURE);
  check("task_terminate: the host port KERN_INVALID_ARGUMENT", task_terminate(host) == KERN_INVALID_ARGUMENT);
  integer_t words[4] = {0};
  check("task_set_info: KERN_INVALID_ARGUMENT", task_set_info(self, 20, words, 4) == KERN_INVALID_ARGUMENT);
  check("task_set_info: TASK_TRACE_MEMORY_INFO KERN_NOT_SUPPORTED", task_set_info(self, 24, words, 4) == KERN_NOT_SUPPORTED);

  struct debug_state ds;
  memset(&ds, 0xff, sizeof ds);
  mach_msg_type_number_t n = DEBUG_COUNT;
  check("task_get_state: no debug state is zeros",
        task_get_state(self, DEBUG_STATE64, (thread_state_t)&ds, &n) == KERN_SUCCESS && n == DEBUG_COUNT && !ds.bcr[0] &&
            !ds.mdscr_el1);
  n = DEBUG_COUNT - 1;
  check("task_get_state: another count KERN_INVALID_ARGUMENT",
        task_get_state(self, DEBUG_STATE64, (thread_state_t)&ds, &n) == KERN_INVALID_ARGUMENT);
  n = 68;
  check("task_get_state: the thread state KERN_INVALID_ARGUMENT",
        task_get_state(self, 6, (thread_state_t)&ds, &n) == KERN_INVALID_ARGUMENT);
  check("task_set_state: THREAD_STATE_NONE with none KERN_FAILURE", task_set_state(self, 5, (thread_state_t)&ds, 0) == KERN_FAILURE);
  memset(&ds, 0, sizeof ds);
  check("task_set_state: an empty debug state", task_set_state(self, DEBUG_STATE64, (thread_state_t)&ds, DEBUG_COUNT) == KERN_SUCCESS);

  int old = 0;
  if (geteuid() == 0) {
    check("set_phys_footprint_limit", task_set_phys_footprint_limit(self, 700, &old) == KERN_SUCCESS);
    check("set_phys_footprint_limit: the old one back",
          task_set_phys_footprint_limit(self, -1, &old) == KERN_SUCCESS && old == 700);
    check("set_phys_footprint_limit: none is -1", task_set_phys_footprint_limit(self, -1, &old) == KERN_SUCCESS && old == -1);
  } else {
    check("set_phys_footprint_limit: not root KERN_NO_ACCESS", task_set_phys_footprint_limit(self, 700, &old) == KERN_NO_ACCESS);
  }

  mach_port_t v = 77;
  check("task_get_mach_voucher: null", task_get_mach_voucher(self, 0, &v) == KERN_SUCCESS && v == MACH_PORT_NULL);
  check("task_get_mach_voucher: the host port KERN_INVALID_TASK", task_get_mach_voucher(host, 0, &v) == KERN_INVALID_TASK);
  check("task_set_mach_voucher", task_set_mach_voucher(self, MACH_PORT_NULL) == KERN_SUCCESS);
  v = MACH_PORT_NULL;
  check("task_swap_mach_voucher: KERN_NOT_SUPPORTED", task_swap_mach_voucher(self, MACH_PORT_NULL, &v) == KERN_NOT_SUPPORTED);

  // A voucher of the task's bank attribute (MACH_VOUCHER_ATTR_BANK_CREATE 610)
  uint32_t create[4] = {KEY_BANK, 610, 0, 0};
  mach_port_t voucher = MACH_PORT_NULL;
  check("host_create_mach_voucher", host_create_mach_voucher(host, (void*)create, sizeof create, &voucher) == KERN_SUCCESS &&
                                        voucher != MACH_PORT_NULL);
  char text[1000];
  n = sizeof text;
  check("extract_attr_content: the bank's",
        mach_voucher_extract_attr_content(voucher, KEY_BANK, (void*)text, &n) == KERN_SUCCESS && n > 1 && n == strlen(text) + 1 &&
            strstr(text, "Bank Context"));
  n = 100;
  check("extract_attr_content: too small KERN_NO_SPACE",
        mach_voucher_extract_attr_content(voucher, KEY_BANK, (void*)text, &n) == KERN_NO_SPACE);
  n = sizeof text;
  check("extract_attr_content: a key without a value",
        mach_voucher_extract_attr_content(voucher, 1, (void*)text, &n) == KERN_SUCCESS && n == 0);
  n = sizeof text;
  check("extract_attr_content: the host port KERN_INVALID_ARGUMENT",
        mach_voucher_extract_attr_content(host, KEY_BANK, (void*)text, &n) == KERN_INVALID_ARGUMENT);
  struct recipe rec;
  memset(&rec, 0, sizeof rec);
  n = sizeof rec;
  check("extract_all_attr_recipes: the bank's alone",
        mach_voucher_extract_all_attr_recipes(voucher, (void*)&rec, &n) == KERN_SUCCESS && rec.key == KEY_BANK &&
            n == 16 + rec.size && strstr(rec.content, "Bank Context"));
  n = 8;
  check("extract_all_attr_recipes: too small KERN_NO_SPACE",
        mach_voucher_extract_all_attr_recipes(voucher, (void*)&rec, &n) == KERN_NO_SPACE);
  n = sizeof rec;
  check("mach_voucher_debug_info: KERN_NOT_SUPPORTED",
        mach_voucher_debug_info(self, voucher, (void*)&rec, &n) == KERN_NOT_SUPPORTED);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
