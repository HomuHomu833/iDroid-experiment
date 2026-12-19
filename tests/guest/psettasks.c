// SPDX-License-Identifier: GPL-3.0-or-later

// What top, lsmp and vm_purgeable_stat walk (XNU osfmk/kern/host.c, processor.c):
// host_processor_sets -> host_processor_set_priv -> processor_set_tasks(_with_flavor), and
// processor_set_default, processor_set_info, host_kernel_version; host_processors and
// processor_info, as top -l and hostinfo read the CPUs.
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static int has_self(task_array_t tasks, mach_msg_type_number_t n, int flavor) {
  int found = 0;
  for (mach_msg_type_number_t i = 0; i < n; ++i) {
    int pid = -1;
    if (flavor != TASK_FLAVOR_NAME && pid_for_task(tasks[i], &pid) == KERN_SUCCESS && pid == getpid()) found = 1;
    if (flavor == TASK_FLAVOR_NAME) {
      struct task_basic_info info;
      mach_msg_type_number_t c = TASK_BASIC_INFO_COUNT;
      if (task_info(tasks[i], TASK_BASIC_INFO, (task_info_t)&info, &c) == KERN_SUCCESS) found = 1;
    }
    mach_port_deallocate(mach_task_self(), tasks[i]);
  }
  vm_deallocate(mach_task_self(), (vm_address_t)tasks, n * sizeof *tasks);
  return found;
}

int main(void) {
  char version[512] = {};
  kern_return_t kr = host_kernel_version(mach_host_self(), version);
  char sysver[512] = {};
  size_t len = sizeof sysver;
  sysctlbyname("kern.version", sysver, &len, NULL, 0);
  check("host_kernel_version is kern.version", kr == KERN_SUCCESS && version[0] && !strcmp(version, sysver));

  processor_set_name_t name = MACH_PORT_NULL;
  check("processor_set_default gives the name port",
        processor_set_default(mach_host_self(), &name) == KERN_SUCCESS && name != MACH_PORT_NULL);
  host_t host = MACH_PORT_NULL;
  struct processor_set_basic_info basic = {};
  mach_msg_type_number_t count = PROCESSOR_SET_BASIC_INFO_COUNT;
  kr = processor_set_info(name, PROCESSOR_SET_BASIC_INFO, &host, (processor_set_info_t)&basic, &count);
  check("processor_set_info BASIC_INFO: CPUs and TIMESHARE",
        kr == KERN_SUCCESS && count == 2 && basic.processor_count == sysconf(_SC_NPROCESSORS_CONF) &&
            basic.default_policy == POLICY_TIMESHARE && host != MACH_PORT_NULL);
  int enabled = 0;
  count = 1;
  check("processor_set_info ENABLED_POLICIES",
        processor_set_info(name, 3 /*PROCESSOR_SET_ENABLED_POLICIES, xnu mach/processor_info.h*/, &host, (processor_set_info_t)&enabled, &count) ==
                KERN_SUCCESS && enabled == (POLICY_TIMESHARE | POLICY_RR | POLICY_FIFO));
  count = 0;
  check("processor_set_info: no room is KERN_FAILURE",
        processor_set_info(name, PROCESSOR_SET_BASIC_INFO, &host, (processor_set_info_t)&basic, &count) ==
            KERN_FAILURE);
  task_array_t tasks = NULL;
  mach_msg_type_number_t ntasks = 0;
  check("the name port lists no tasks",
        processor_set_tasks(name, &tasks, &ntasks) == KERN_INVALID_ARGUMENT);

  host_priv_t priv = MACH_PORT_NULL;
  if (host_get_host_priv_port(mach_host_self(), &priv) != KERN_SUCCESS || priv == MACH_PORT_NULL) {
    check("not root: no host_priv, so no task list", geteuid() != 0);
    puts(bad ? "FAILED" : "done");
    return bad != 0;
  }
  processor_set_name_array_t psets = NULL;
  mach_msg_type_number_t npsets = 0;
  check("host_processor_sets: one set", host_processor_sets(priv, &psets, &npsets) == KERN_SUCCESS && npsets == 1);
  processor_set_t pset = MACH_PORT_NULL;
  check("host_processor_set_priv gives the control port",
        npsets == 1 && host_processor_set_priv(priv, psets[0], &pset) == KERN_SUCCESS && pset != MACH_PORT_NULL);
  check("processor_set_tasks lists this task",
        processor_set_tasks(pset, &tasks, &ntasks) == KERN_SUCCESS && ntasks >= 1 &&
            has_self(tasks, ntasks, TASK_FLAVOR_CONTROL));
  check("processor_set_tasks_with_flavor NAME: name ports",
        processor_set_tasks_with_flavor(pset, TASK_FLAVOR_NAME, &tasks, &ntasks) == KERN_SUCCESS && ntasks >= 1 &&
            has_self(tasks, ntasks, TASK_FLAVOR_NAME));
  check("processor_set_tasks_with_flavor: a bad flavor",
        processor_set_tasks_with_flavor(pset, 7, &tasks, &ntasks) == KERN_INVALID_ARGUMENT);


  processor_array_t cpus = NULL;
  mach_msg_type_number_t ncpus = 0;
  check("host_processors: a port per CPU",
        host_processors(priv, &cpus, &ncpus) == KERN_SUCCESS && ncpus == sysconf(_SC_NPROCESSORS_CONF));
  int masters = 0, slots_ok = 1, loads_ok = 1;
  for (mach_msg_type_number_t i = 0; i < ncpus; ++i) {
    struct processor_basic_info pb = {};
    count = PROCESSOR_BASIC_INFO_COUNT;
    if (processor_info(cpus[i], PROCESSOR_BASIC_INFO, &host, (processor_info_t)&pb, &count) != KERN_SUCCESS ||
        count != PROCESSOR_BASIC_INFO_COUNT || pb.slot_num != (int)i || pb.cpu_type != CPU_TYPE_ARM64 || !pb.running)
      slots_ok = 0;
    masters += pb.is_master;
    struct processor_cpu_load_info load = {};
    count = PROCESSOR_CPU_LOAD_INFO_COUNT;
    if (processor_info(cpus[i], PROCESSOR_CPU_LOAD_INFO, &host, (processor_info_t)&load, &count) != KERN_SUCCESS ||
        count != PROCESSOR_CPU_LOAD_INFO_COUNT)
      loads_ok = 0;
  }
  check("processor_info BASIC_INFO: slots, arm64, one master", ncpus && slots_ok && masters == 1);
  check("processor_info CPU_LOAD_INFO", ncpus && loads_ok);
  if (ncpus) {
    uint32_t stat64[20];
    count = 20;
    check("processor_info CPU_STAT64 (count 20)",
          processor_info(cpus[0], 4 /*PROCESSOR_CPU_STAT64, xnu mach/arm/processor_info.h*/, &host,
                         (processor_info_t)stat64, &count) == KERN_SUCCESS && count == 20);
    count = 4;
    check("processor_info: a bad flavor is KERN_FAILURE",
          processor_info(cpus[0], 99, &host, (processor_info_t)stat64, &count) == KERN_FAILURE);
    processor_set_name_t assigned = MACH_PORT_NULL;
    check("processor_get_assignment gives the set",
          processor_get_assignment(cpus[0], &assigned) == KERN_SUCCESS && assigned == name);
  }

  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
