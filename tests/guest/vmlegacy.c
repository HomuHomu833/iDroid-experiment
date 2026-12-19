// SPDX-License-Identifier: GPL-3.0-or-later

// mach_task_is_self for a task port other than mach_task_self_ (libsyscall answers that one
// itself), and the vm_map subsystem's vm_region_64 and vm_read, which on arm64 are
// the mach_vm_* routines under their old ids (XNU osfmk/kern/ipc_tt.c, osfmk/vm/vm_user.c).
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern boolean_t mach_task_is_self(task_name_t task);
extern kern_return_t task_name_for_pid(mach_port_name_t, int, mach_port_name_t*);

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static const char kData[] = "vmlegacy data";

int main(void) {
  mach_port_t name = MACH_PORT_NULL;
  if (task_name_for_pid(mach_task_self(), getpid(), &name) == KERN_SUCCESS && name != mach_task_self())
    check("mach_task_is_self of this task's name port", mach_task_is_self(name));
  check("mach_task_is_self of a non-task port is false", !mach_task_is_self(mach_host_self()));

  vm_address_t addr = (vm_address_t)kData;
  vm_size_t size = 0;
  vm_region_basic_info_data_64_t info;
  mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
  mach_port_t object = MACH_PORT_NULL;
  kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                                  (vm_region_info_t)&info, &cnt, &object);
  check("vm_region_64 finds the region holding a constant",
        kr == KERN_SUCCESS && addr <= (vm_address_t)kData && (vm_address_t)kData < addr + size);
  vm_region_basic_info_data_t info32;
  cnt = VM_REGION_BASIC_INFO_COUNT;
  addr = (vm_address_t)kData;
  // The iOS SDK exports no vm_region stub for arm64e; its flavor goes through vm_region_64.
  kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO, (vm_region_info_t)&info32, &cnt, &object);
  check("vm_region_64 with the 32-bit-offset flavor", kr == KERN_SUCCESS && (info32.protection & VM_PROT_READ));

  vm_offset_t data = 0;
  mach_msg_type_number_t data_cnt = 0;
  kr = vm_read(mach_task_self(), (vm_address_t)kData, sizeof kData, &data, &data_cnt);
  check("vm_read copies this task's memory",
        kr == KERN_SUCCESS && data_cnt == sizeof kData && !memcmp((void*)data, kData, sizeof kData));
  if (kr == KERN_SUCCESS) vm_deallocate(mach_task_self(), data, data_cnt);

  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
