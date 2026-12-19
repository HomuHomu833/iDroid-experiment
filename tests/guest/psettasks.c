// SPDX-License-Identifier: GPL-3.0-or-later

// What top, lsmp and vm_purgeable_stat walk (XNU osfmk/kern/host.c, processor.c):
// host_processor_sets -> host_processor_set_priv -> processor_set_tasks(_with_flavor), and
// processor_set_default, processor_set_info, host_kernel_version.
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

  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
