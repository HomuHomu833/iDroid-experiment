// SPDX-License-Identifier: GPL-3.0-or-later

// A program changes functions in its own file and runs them: VM_PROT_COPY makes the pages its own and
// writable, and they become code again (XNU osfmk/vm/vm_map.c, vm_map_protect). First one page, then a
// range with that page in the middle, which is no longer one mapping of the file.
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>

extern kern_return_t mach_vm_protect(vm_map_t, mach_vm_address_t, mach_vm_size_t, boolean_t, vm_prot_t);

// Three functions, each on a page of its own, that give 1, 2 and 3.
__asm__(
    ".text\n.p2align 14\n"
    "_first:\n mov w0, #1\n ret\n .p2align 14\n"
    "_second:\n mov w0, #2\n ret\n .p2align 14\n"
    "_third:\n mov w0, #3\n ret\n .p2align 14\n");
extern int first(void), second(void), third(void);

static int failures;
static void check(const char* what, int ok) {
  printf("%-55s %s\n", what, ok ? "ok" : "FAIL");
  failures += !ok;
}

// Writes `mov w0, #value` over the start of each function from `at`, a page apart.
static int change(uint64_t at, int pages, int value) {
  const mach_vm_size_t size = (mach_vm_size_t)pages * 16384;
  if (mach_vm_protect(mach_task_self(), at, size, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)) return 0;
  for (int i = 0; i < pages; i++) *(volatile uint32_t*)(at + (uint64_t)i * 16384) = 0x52800000u | (uint32_t)(value + i) << 5;
  const kern_return_t kr = mach_vm_protect(mach_task_self(), at, size, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
  sys_icache_invalidate((void*)at, size);
  return kr == KERN_SUCCESS;
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  const uint64_t at = (uint64_t)first;
  check("the functions as they are in the file", first() == 1 && second() == 2 && third() == 3);
  check("one page changed is code again", change(at + 16384, 1, 20));
  if (!failures) check("it runs, and its neighbours too", first() == 1 && second() == 20 && third() == 3);
  check("a range with that page in it is code again", change(at, 3, 30));
  if (!failures) check("all three run as changed", first() == 30 && second() == 31 && third() == 32);
  if (!failures) printf("done\n");
  return failures;
}
