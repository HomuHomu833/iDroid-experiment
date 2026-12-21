// SPDX-License-Identifier: GPL-3.0-or-later

// Task routines as the release kernel answers them (XNU osfmk/kern/task.c): the dyld
// registration routines, task_inspect, the exc-guard behavior, and the routines only a
// DEVELOPMENT or DEBUG kernel has.
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-64s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

int main(void) {
  mach_port_t self = mach_task_self(), host = mach_host_self();

  // dyld registration
  dyld_kernel_image_info_t info;
  memset(&info, 0, sizeof info);
  check("register_dyld_image_infos", task_register_dyld_image_infos(self, &info, 1) == KERN_SUCCESS);
  check("unregister_dyld_image_infos", task_unregister_dyld_image_infos(self, &info, 1) == KERN_SUCCESS);
  check("register_dyld_shared_cache_image_info",
        task_register_dyld_shared_cache_image_info(self, info, 0, 0) == KERN_SUCCESS);
  check("register_dyld_shared_cache_image_info: the host port KERN_INVALID_TASK",
        task_register_dyld_shared_cache_image_info(host, info, 0, 0) == KERN_INVALID_TASK);
  dyld_kernel_image_info_array_t infos = 0;
  mach_msg_type_number_t ninfos = 0;
  check("get_dyld_image_infos: KERN_NOT_SUPPORTED", task_get_dyld_image_infos(self, &infos, &ninfos) == KERN_NOT_SUPPORTED);
  check("register_dyld_set_dyld_state: KERN_NOT_SUPPORTED", task_register_dyld_set_dyld_state(self, 1) == KERN_NOT_SUPPORTED);
  dyld_kernel_process_info_t pinfo;
  check("register_dyld_get_process_state: KERN_NOT_SUPPORTED",
        task_register_dyld_get_process_state(self, &pinfo) == KERN_NOT_SUPPORTED);

  // DEVELOPMENT || DEBUG only
  check("test_sync_upcall: KERN_NOT_SUPPORTED", task_test_sync_upcall(self, MACH_PORT_NULL) == KERN_NOT_SUPPORTED);
  check("test_async_upcall_propagation: KERN_NOT_SUPPORTED",
        task_test_async_upcall_propagation(self, MACH_PORT_NULL, 0, 0) == KERN_NOT_SUPPORTED);
  check("set_corpse_forking_behavior: KERN_NOT_SUPPORTED", task_set_corpse_forking_behavior(self, 0) == KERN_NOT_SUPPORTED);

  // task_inspect
  task_inspect_basic_counts_data_t counts;
  mach_msg_type_number_t n = TASK_INSPECT_BASIC_COUNTS_COUNT;
  check("task_inspect: basic counts", task_inspect(self, TASK_INSPECT_BASIC_COUNTS, (task_inspect_info_t)&counts, &n) ==
                                          KERN_SUCCESS && n == TASK_INSPECT_BASIC_COUNTS_COUNT);
  n = TASK_INSPECT_BASIC_COUNTS_COUNT;
  check("task_inspect: an unknown flavor KERN_INVALID_ARGUMENT",
        task_inspect(self, 7, (task_inspect_info_t)&counts, &n) == KERN_INVALID_ARGUMENT);
  n = 2;
  check("task_inspect: too small KERN_INVALID_ARGUMENT",
        task_inspect(self, TASK_INSPECT_BASIC_COUNTS, (task_inspect_info_t)&counts, &n) == KERN_INVALID_ARGUMENT);

  // exc-guard behavior: a release kernel only lets it grow
  task_exc_guard_behavior_t cur = 0, now = 0;
  check("get_exc_guard_behavior", task_get_exc_guard_behavior(self, &cur) == KERN_SUCCESS && !(cur & ~0xffu));
  const task_exc_guard_behavior_t up = cur | TASK_EXC_GUARD_VM_DELIVER | TASK_EXC_GUARD_VM_FATAL;
  check("set_exc_guard_behavior: more", task_set_exc_guard_behavior(self, up) == KERN_SUCCESS &&
                                            task_get_exc_guard_behavior(self, &now) == KERN_SUCCESS && now == up);
  check("set_exc_guard_behavior: DELIVER taken away KERN_DENIED",
        task_set_exc_guard_behavior(self, up & ~TASK_EXC_GUARD_VM_DELIVER) == KERN_DENIED);
  check("set_exc_guard_behavior: ONCE added KERN_DENIED",
        task_set_exc_guard_behavior(self, up | TASK_EXC_GUARD_VM_ONCE) == KERN_DENIED);
  check("set_exc_guard_behavior: unknown bits KERN_INVALID_VALUE",
        task_set_exc_guard_behavior(self, up | 0x100) == KERN_INVALID_VALUE);
  check("get_exc_guard_behavior: the host port KERN_INVALID_TASK",
        task_get_exc_guard_behavior(host, &now) == KERN_INVALID_TASK);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
