// SPDX-License-Identifier: GPL-3.0-or-later

// mach_port_names (XNU osfmk/ipc/mach_port.c), which configd and leak tools call, and
// mach_vm_page_query / mach_vm_page_range_query (osfmk/vm/vm_user.c), which libmalloc's
// footprint and introspection call, on the caller's own task.
#include <mach/mach.h>
// (<mach/mach_vm.h> is not in the iOS SDK; the calls are in libSystem.)
typedef uint64_t mach_vm_address_t;
typedef uint64_t mach_vm_size_t;
kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t*, mach_vm_size_t, int);
kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
kern_return_t mach_vm_page_query(vm_map_t, mach_vm_address_t, integer_t*, integer_t*);
kern_return_t mach_vm_page_range_query(vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t,
                                       mach_vm_size_t*);
#include <stdio.h>
#include <string.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

int main(void) {
  mach_port_t recv = MACH_PORT_NULL;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &recv);
  mach_port_name_array_t names = NULL;
  mach_port_type_array_t types = NULL;
  mach_msg_type_number_t ncount = 0, tcount = 0;
  kern_return_t kr = mach_port_names(mach_task_self(), &names, &ncount, &types, &tcount);
  check("mach_port_names answers", kr == KERN_SUCCESS && ncount == tcount && ncount > 1);
  int found_recv = 0, found_self = 0;
  for (mach_msg_type_number_t i = 0; kr == KERN_SUCCESS && i < ncount; ++i) {
    if (names[i] == recv && (types[i] & MACH_PORT_TYPE_RECEIVE)) found_recv = 1;
    if (names[i] == mach_task_self() && (types[i] & MACH_PORT_TYPE_SEND)) found_self = 1;
  }
  check("it lists a receive right with its type", found_recv);
  check("it lists the task port as a send right", found_self);
  if (kr == KERN_SUCCESS) {
    mach_vm_deallocate(mach_task_self(), (mach_vm_address_t)names, ncount * sizeof *names);
    mach_vm_deallocate(mach_task_self(), (mach_vm_address_t)types, tcount * sizeof *types);
  }

  const mach_vm_size_t page = vm_page_size;
  mach_vm_address_t base = 0;
  mach_vm_allocate(mach_task_self(), &base, 3 * page, VM_FLAGS_ANYWHERE);
  memset((void*)base, 1, page);  // the first page only
  integer_t disp = -1, refs = -1;
  kr = mach_vm_page_query(mach_task_self(), base, &disp, &refs);
  check("mach_vm_page_query: a touched page is present",
        kr == KERN_SUCCESS && (disp & VM_PAGE_QUERY_PAGE_PRESENT));
  kr = mach_vm_page_query(mach_task_self(), base + page, &disp, &refs);
  check("mach_vm_page_query: an untouched page is not", kr == KERN_SUCCESS && !(disp & VM_PAGE_QUERY_PAGE_PRESENT));

  int d[4] = {-1, -1, -1, -1};
  mach_vm_size_t count = 4;
  kr = mach_vm_page_range_query(mach_task_self(), base, 3 * page, (mach_vm_address_t)d, &count);
  check("mach_vm_page_range_query: an int per page",
        kr == KERN_SUCCESS && count == 3 && (d[0] & VM_PAGE_QUERY_PAGE_PRESENT) &&
            !(d[1] & VM_PAGE_QUERY_PAGE_PRESENT) && d[3] == -1);
  count = 1;
  d[1] = -1;
  kr = mach_vm_page_range_query(mach_task_self(), base, 3 * page, (mach_vm_address_t)d, &count);
  check("mach_vm_page_range_query: no more than count", kr == KERN_SUCCESS && count == 1 && d[1] == -1);
  count = 5;
  kr = mach_vm_page_range_query(mach_task_self(), base, 0, (mach_vm_address_t)d, &count);
  check("mach_vm_page_range_query: a zero size leaves count", kr == KERN_SUCCESS && count == 5);

  mach_vm_deallocate(mach_task_self(), base, 3 * page);
  kr = mach_vm_page_query(mach_task_self(), base, &disp, &refs);
  check("mach_vm_page_query: an unmapped page is 0", kr == KERN_SUCCESS && disp == 0);

  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
