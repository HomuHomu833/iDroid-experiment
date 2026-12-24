// SPDX-License-Identifier: GPL-3.0-or-later

// Host, clock and processor routines as a release XNU answers them (osfmk/kern/host.c,
// machine.c, zalloc.c, lock_group.c, clock_oldops.c, processor.c, vm/vm_user.c,
// vm/vm_memory_entry.c, vm/memory_object.c, UserNotification/KUNCUserNotifications.c).
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

// The library exports these; the iOS SDK's headers leave them out.
kern_return_t mach_zone_force_gc(host_t);
kern_return_t mach_zone_info_for_largest_zone(host_priv_t, mach_zone_name_t*, mach_zone_info_t*);
kern_return_t mach_zone_get_zlog_zones(host_priv_t, mach_zone_name_array_t*, mach_msg_type_number_t*);
kern_return_t clock_get_attributes(clock_serv_t, clock_flavor_t, clock_attr_t, mach_msg_type_number_t*);

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

int main(void) {
  host_t host = mach_host_self();
  mach_zone_name_array_t names = NULL;
  mach_zone_info_array_t info = NULL;
  mach_memory_info_array_t meminfo = NULL;
  mach_msg_type_number_t nnames = 0, ninfo = 0, nmem = 0;
  check("mach_zone_info: no com.apple.private.memoryinfo KERN_DENIED",
        mach_zone_info(host, &names, &nnames, &info, &ninfo) == KERN_DENIED);
  lockgroup_info_array_t groups = NULL;
  mach_msg_type_number_t ngroups = 7;
  check("host_lockgroup_info: no lock groups", host_lockgroup_info(host, &groups, &ngroups) == KERN_SUCCESS && ngroups == 0);
  check("mach_zone_force_gc", mach_zone_force_gc(host) == KERN_SUCCESS);
  hash_info_bucket_array_t buckets = NULL;
  mach_msg_type_number_t nbuckets = 0;
  check("host_virtual_physical_table_info: no MACH_VM_DEBUG KERN_FAILURE",
        host_virtual_physical_table_info(host, &buckets, &nbuckets) == KERN_FAILURE);
  mach_port_t entry = MACH_PORT_NULL;
  check("mach_memory_object_memory_entry_64: an internal object",
        mach_memory_object_memory_entry_64(host, 1, 16384, VM_PROT_READ | VM_PROT_WRITE, MACH_PORT_NULL, &entry) ==
                KERN_SUCCESS && entry != MACH_PORT_NULL);
  check("mach_memory_object_memory_entry_64: external, no pager KERN_INVALID_ARGUMENT",
        mach_memory_object_memory_entry_64(host, 0, 16384, VM_PROT_READ, MACH_PORT_NULL, &entry) == KERN_INVALID_ARGUMENT);
  kernel_boot_info_t boot;
  check("host_get_boot_info: the host port is no control port",
        host_get_boot_info(host, boot) == KERN_INVALID_HOST);
  clock_serv_t clock = MACH_PORT_NULL;
  int res = 0;
  mach_msg_type_number_t one = 1;
  check("clock_get_attributes: the system clock's resolution 10 ms",
        host_get_clock_service(host, SYSTEM_CLOCK, &clock) == KERN_SUCCESS &&
            clock_get_attributes(clock, CLOCK_GET_TIME_RES, &res, &one) == KERN_SUCCESS && res == 10000000);
  one = 1;
  check("clock_get_attributes: an unknown flavor KERN_INVALID_VALUE",
        clock_get_attributes(clock, 9, &res, &one) == KERN_INVALID_VALUE);
  mach_timespec_t when = {0, 0};
  check("clock_set_time: no clock_priv server MIG_BAD_ID", clock_set_time(clock, when) == MIG_BAD_ID);

  host_priv_t priv = MACH_PORT_NULL;
  if (host_get_host_priv_port(host, &priv) != KERN_SUCCESS || priv == MACH_PORT_NULL) {
    check("not root: no host control port", geteuid() != 0);
    puts(bad ? "FAILED" : "done");
    return bad != 0;
  }
  check("mach_memory_info: root, still no entitlement KERN_DENIED",
        mach_memory_info(priv, &names, &nnames, &info, &ninfo, &meminfo, &nmem) == KERN_DENIED);
  mach_zone_name_t zname;
  mach_zone_info_t zinfo;
  check("mach_zone_info_for_largest_zone: no debugger KERN_INVALID_HOST",
        mach_zone_info_for_largest_zone(priv, &zname, &zinfo) == KERN_INVALID_HOST);
  check("mach_zone_get_zlog_zones: no zone logging KERN_FAILURE",
        mach_zone_get_zlog_zones(priv, &names, &nnames) == KERN_FAILURE);
  memset(boot, 1, sizeof boot);
  check("host_get_boot_info: no boot arguments", host_get_boot_info(priv, boot) == KERN_SUCCESS && boot[0] == 0);
  int vm[HOST_VM_INFO_COUNT];
  mach_msg_type_number_t nvm = HOST_VM_INFO_COUNT;
  check("host_priv_statistics: HOST_VM_INFO",
        host_priv_statistics(priv, HOST_VM_INFO, vm, &nvm) == KERN_SUCCESS && nvm == HOST_VM_INFO_COUNT);
  memory_object_default_t manager = MACH_PORT_NULL;
  check("host_default_memory_manager: none to give",
        host_default_memory_manager(priv, &manager, 0) == KERN_SUCCESS && manager == MACH_PORT_NULL);
  static char page[16384] __attribute__((aligned(16384))) = {1};
  check("mach_vm_wire: wire a page", mach_vm_wire(priv, mach_task_self(), (mach_vm_address_t)page, sizeof page, VM_PROT_READ) == KERN_SUCCESS);
  check("mach_vm_wire: unwire it", mach_vm_wire(priv, mach_task_self(), (mach_vm_address_t)page, sizeof page, 0) == KERN_SUCCESS);
  check("mach_vm_wire: nothing mapped KERN_INVALID_ADDRESS",
        mach_vm_wire(priv, mach_task_self(), 0x10000, 16384, VM_PROT_READ) == 1);
  check("mach_vm_wire: the host port KERN_INVALID_HOST",
        mach_vm_wire(host, mach_task_self(), (mach_vm_address_t)page, sizeof page, VM_PROT_READ) == KERN_INVALID_HOST);
  mach_port_t und = MACH_PORT_NULL, got = MACH_PORT_NULL;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &und);
  check("host_set_UNDServer / host_get_UNDServer",
        host_set_UNDServer(priv, und) == KERN_SUCCESS && host_get_UNDServer(priv, &got) == KERN_SUCCESS && got == und);
  check("host_reboot: only launchd's reboot ends the system here", host_reboot(priv, 0) == KERN_FAILURE);
  processor_array_t cpus = NULL;
  mach_msg_type_number_t ncpus = 0;
  if (host_processors(priv, &cpus, &ncpus) == KERN_SUCCESS && ncpus) {
    int word = 0;
    check("processor_start: no processor_exit on arm64 KERN_NOT_SUPPORTED", processor_start(cpus[0]) == KERN_NOT_SUPPORTED);
    check("processor_exit: KERN_NOT_SUPPORTED", processor_exit(cpus[0]) == KERN_NOT_SUPPORTED);
    check("processor_control: KERN_FAILURE", processor_control(cpus[0], &word, 1) == KERN_FAILURE);
    check("processor_assign: KERN_FAILURE", processor_assign(cpus[0], MACH_PORT_NULL, 0) == KERN_FAILURE);
  } else {
    check("host_processors", 0);
  }
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
