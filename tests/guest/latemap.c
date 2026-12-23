// SPDX-License-Identifier: GPL-3.0-or-later

// Memory another task mapped into this one is there from the moment mach_vm_remap returns:
// a system call may be the first to read or write it, before the program touched it.
#include <assert.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

kern_return_t mach_vm_remap(vm_map_t, mach_vm_address_t*, mach_vm_size_t, mach_vm_offset_t, int, vm_map_t,
                            mach_vm_address_t, boolean_t, vm_prot_t*, vm_prot_t*, vm_inherit_t);

// The child's side: the kernel reads one page of the parent's and writes the other. Its exit
// status says what failed.
static int use_untouched(int from_parent) {
  mach_vm_address_t at[2];
  if (read(from_parent, at, sizeof at) != sizeof at) return 10;
  const struct rlimit* in = (const struct rlimit*)at[0];
  struct rlimit* out = (struct rlimit*)at[1];
  if (setrlimit(RLIMIT_CORE, in) != 0) return 11;
  if (getrlimit(RLIMIT_CORE, out) != 0) return 12;
  if (out->rlim_cur != in->rlim_cur || out->rlim_max != in->rlim_max) return 13;
  return 0;
}

int main(void) {
  const size_t page = (size_t)getpagesize();
  struct rlimit* pages[2];
  for (int i = 0; i < 2; ++i) {
    pages[i] = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(pages[i] != MAP_FAILED);
    memset(pages[i], 0xa5, page);
  }
  assert(getrlimit(RLIMIT_CORE, pages[0]) == 0);

  int to_child[2];
  assert(pipe(to_child) == 0);
  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    close(to_child[1]);
    _exit(use_untouched(to_child[0]));
  }
  close(to_child[0]);

  mach_port_t task = MACH_PORT_NULL;
  assert(task_for_pid(mach_task_self(), child, &task) == KERN_SUCCESS);
  mach_vm_address_t at[2] = {0, 0};
  for (int i = 0; i < 2; ++i) {
    vm_prot_t cur = 0, max = 0;
    assert(mach_vm_remap(task, &at[i], page, 0, VM_FLAGS_ANYWHERE, mach_task_self(),
                         (mach_vm_address_t)(uintptr_t)pages[i], FALSE, &cur, &max,
                         VM_INHERIT_NONE) == KERN_SUCCESS);
    assert((cur & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE));
  }
  assert(write(to_child[1], at, sizeof at) == sizeof at);
  close(to_child[1]);

  int status = 0;
  assert(waitpid(child, &status, 0) == child);
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    printf("FAILED: child status %#x\n", status);
    return 1;
  }
  // The pages are the parent's own, and not copies.
  if (memcmp(&pages[1][0], &pages[0][0], sizeof(struct rlimit)) != 0) {
    printf("FAILED: the child's write did not reach the parent\n");
    return 1;
  }
  mach_port_deallocate(mach_task_self(), task);
  puts("done");
  return 0;
}
