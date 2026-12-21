// SPDX-License-Identifier: GPL-3.0-or-later

// The rest of the VM routines as a release XNU answers them (osfmk/vm/vm_user.c, vm_map.c,
// vm_debug.c, vm_memory_entry.c): read_list, write, msync, machine_attribute, task_wire,
// vm_map_page_query, vm_purgable_control, the 32-bit vm_region_recurse, memory entry
// purgeable control, access tracking and page counts, reallocate and exec lockdown.
#include <errno.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-64s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

#define PAGE 16384ul

static mach_vm_address_t alloc(mach_vm_size_t size) {
  mach_vm_address_t a = 0;
  return mach_vm_allocate(mach_task_self(), &a, size, VM_FLAGS_ANYWHERE) == KERN_SUCCESS ? a : 0;
}

// Sends MIG request `id` to `port` with `len` bytes of inline arguments, as the user stub
// would (some routines have no stub in this library), and returns the reply's RetCode; the
// reply's data after it is copied to `out`.
static kern_return_t raw_call(mach_port_t port, int id, const void* args, unsigned len, void* out, unsigned outlen) {
  union {  // mach_msg receives the reply over the request
    struct {
      mach_msg_header_t h;
      NDR_record_t ndr;
      char args[64];
    } rq;
    struct {
      mach_msg_header_t h;
      NDR_record_t ndr;
      int32_t kr;
      char data[256];
    } rp;
  } m;
  memset(&m, 0, sizeof m);
  m.rq.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
  m.rq.h.msgh_size = len ? (unsigned)(sizeof m.rq.h + sizeof m.rq.ndr + len) : (unsigned)sizeof m.rq.h;
  m.rq.h.msgh_remote_port = port;
  m.rq.h.msgh_local_port = mig_get_reply_port();
  m.rq.h.msgh_id = id;
  m.rq.ndr = NDR_record;
  memcpy(m.rq.args, args, len);
  kern_return_t kr = mach_msg(&m.rq.h, MACH_SEND_MSG | MACH_RCV_MSG, m.rq.h.msgh_size, sizeof m, m.rq.h.msgh_local_port, 0,
                              MACH_PORT_NULL);
  if (kr) return kr;
  if (m.rp.h.msgh_id != id + 100) return -1;
  if (out) memcpy(out, m.rp.data, outlen);
  return m.rp.kr;
}

// A page nothing is mapped at.
static mach_vm_address_t hole(void) {
  mach_vm_address_t a = alloc(PAGE);
  mach_vm_deallocate(mach_task_self(), a, PAGE);
  return a;
}

int main(void) {
  mach_port_t self = mach_task_self(), host = mach_host_self();
  mach_vm_address_t a = alloc(2 * PAGE);
  for (int i = 0; i < 2 * (int)PAGE; ++i) ((unsigned char*)a)[i] = (unsigned char)(i * 7);

  kern_return_t kr;

  // mach_vm_read_list. (Each hole is made just before its use: an allocation may take it.)
  static mach_vm_read_entry_t list;
  memset(list, 0, sizeof list);
  list[0].address = a + 5;
  list[0].size = 100;
  check("read_list: copied", mach_vm_read_list(self, list, 1) == KERN_SUCCESS);
  check("read_list: a copy at the same page offset",
        list[0].address && list[0].address != a + 5 && (list[0].address & (PAGE - 1)) == 5 &&
            list[0].size == 100 && !memcmp((void*)list[0].address, (void*)(a + 5), 100));
  memset(list, 0, sizeof list);
  const mach_vm_address_t gone = hole();
  list[0].address = gone;
  list[0].size = PAGE;
  list[1].address = a;  // an empty range: no copy, the result left as it was
  check("read_list: a failure is the result, past an empty range", mach_vm_read_list(self, list, 2) == KERN_INVALID_ADDRESS);
  check("read_list: MIG gives no list back with an error", list[0].address == gone && list[1].address == a);
  check("read_list: more than 256 entries KERN_INVALID_ARGUMENT", mach_vm_read_list(self, list, 257) == KERN_INVALID_ARGUMENT);

  // mach_vm_write
  unsigned char buf[64];
  for (int i = 0; i < 64; ++i) buf[i] = (unsigned char)(0xa0 + i);
  check("write: over mapped memory",
        mach_vm_write(self, a + 100, (vm_offset_t)buf, sizeof buf) == KERN_SUCCESS && !memcmp((void*)(a + 100), buf, 64));
  check("write: nothing mapped KERN_INVALID_ADDRESS", mach_vm_write(self, hole(), (vm_offset_t)buf, sizeof buf) == KERN_INVALID_ADDRESS);
  mprotect((void*)(a + PAGE), PAGE, PROT_READ);
  check("write: a read-only page KERN_PROTECTION_FAILURE",
        mach_vm_write(self, a + PAGE, (vm_offset_t)buf, sizeof buf) == KERN_PROTECTION_FAILURE);
  mprotect((void*)(a + PAGE), PAGE, PROT_READ | PROT_WRITE);

  // mach_vm_msync
  check("msync: ASYNCHRONOUS with SYNCHRONOUS KERN_INVALID_ARGUMENT",
        mach_vm_msync(self, a, PAGE, VM_SYNC_ASYNCHRONOUS | VM_SYNC_SYNCHRONOUS) == KERN_INVALID_ARGUMENT);
  check("msync: empty", mach_vm_msync(self, a, 0, VM_SYNC_SYNCHRONOUS) == KERN_SUCCESS);
  check("msync: mapped", mach_vm_msync(self, a, 2 * PAGE, VM_SYNC_SYNCHRONOUS) == KERN_SUCCESS);
  check("msync: a hole is skipped", mach_vm_msync(self, hole(), PAGE, VM_SYNC_SYNCHRONOUS) == KERN_SUCCESS);
  check("msync: a hole with CONTIGUOUS KERN_INVALID_ADDRESS",
        mach_vm_msync(self, hole(), PAGE, VM_SYNC_SYNCHRONOUS | VM_SYNC_CONTIGUOUS) == KERN_INVALID_ADDRESS);
  check("msync: the host port is no map KERN_INVALID_TASK", mach_vm_msync(host, a, PAGE, VM_SYNC_SYNCHRONOUS) == KERN_INVALID_TASK);

  // mach_vm_machine_attribute
  vm_machine_attribute_val_t val = MATTR_VAL_CACHE_SYNC;
  check("machine_attribute: MATTR_CACHE sync",
        mach_vm_machine_attribute(self, a, PAGE, MATTR_CACHE, &val) == KERN_SUCCESS && val == MATTR_VAL_CACHE_SYNC);
  check("machine_attribute: another attribute KERN_INVALID_ADDRESS",
        mach_vm_machine_attribute(self, a, PAGE, 2, &val) == KERN_INVALID_ADDRESS);
  check("machine_attribute: a hole KERN_FAILURE", mach_vm_machine_attribute(self, hole(), PAGE, MATTR_CACHE, &val) == KERN_FAILURE);
  check("machine_attribute: empty", mach_vm_machine_attribute(self, hole(), 0, 2, &val) == KERN_SUCCESS);

  // task_wire, vm_map_page_query, vm_purgable_control
  const int one = 1;  // task_wire (3815), which no library exports
  check("task_wire: KERN_NOT_SUPPORTED", raw_call(self, 3815, &one, 4, 0, 0) == KERN_NOT_SUPPORTED);
  check("task_wire: the host port is no map", raw_call(host, 3815, &one, 4, 0, 0) == KERN_INVALID_ARGUMENT);
  int disp = 0, refs = 0;
  check("vm_map_page_query: a touched page is present",
        vm_map_page_query(self, a, &disp, &refs) == KERN_SUCCESS && (disp & VM_PAGE_QUERY_PAGE_PRESENT));
  int state = 7;
  check("vm_purgable_control: GET_STATE nonvolatile",
        vm_purgable_control(self, a, VM_PURGABLE_GET_STATE, &state) == KERN_SUCCESS && state == VM_PURGABLE_NONVOLATILE);
  state = VM_PURGABLE_NONVOLATILE;
  check("vm_purgable_control: nothing mapped KERN_INVALID_ADDRESS",
        vm_purgable_control(self, hole(), VM_PURGABLE_GET_STATE, &state) == KERN_INVALID_ADDRESS);
  mprotect((void*)(a + PAGE), PAGE, PROT_READ);
  check("vm_purgable_control: setting a read-only page KERN_PROTECTION_FAILURE",
        vm_purgable_control(self, a + PAGE, VM_PURGABLE_SET_STATE, &state) == KERN_PROTECTION_FAILURE);
  mprotect((void*)(a + PAGE), PAGE, PROT_READ | PROT_WRITE);
  check("vm_purgable_control: SET_STATE_FROM_KERNEL KERN_INVALID_ARGUMENT",
        vm_purgable_control(self, a, VM_PURGABLE_SET_STATE_FROM_KERNEL, &state) == KERN_INVALID_ARGUMENT);

  // vm_region_recurse (vm_map.defs 3821): vm_region_submap_info, its offset 32 bits. No
  // library exports it on LP64. Reply: address, size, depth, infoCnt, info.
  struct {
    uint64_t address;
    uint32_t depth, count;
  } __attribute__((packed)) rr = {a, 0, VM_REGION_SUBMAP_INFO_COUNT};
  struct {
    uint64_t address, size;
    uint32_t depth, count;
    int32_t info[19];
  } __attribute__((packed)) region;
  check("vm_region_recurse: 15 words, read/write",
        raw_call(self, 3821, &rr, sizeof rr, &region, sizeof region) == KERN_SUCCESS && region.count == 15 &&
            region.address <= a && region.address + region.size > a && region.info[0] == (VM_PROT_READ | VM_PROT_WRITE));
  rr.count = 12;
  check("vm_region_recurse: fewer words KERN_INVALID_ARGUMENT",
        raw_call(self, 3821, &rr, sizeof rr, 0, 0) == KERN_INVALID_ARGUMENT);
  uint64_t in[2] = {a, a + 8}, out[2] = {0, 0};
  mach_msg_type_number_t nout = 2;
  check("update_pointers_with_remote_tags: no MTE KERN_FAILURE",
        mach_vm_update_pointers_with_remote_tags(self, in, 2, out, &nout) == KERN_FAILURE);
  nout = 1;
  check("update_pointers_with_remote_tags: counts differ KERN_INVALID_ARGUMENT",
        mach_vm_update_pointers_with_remote_tags(self, in, 2, out, &nout) == KERN_INVALID_ARGUMENT);

  // Memory entries
  mach_port_t plain = MACH_PORT_NULL, purg = MACH_PORT_NULL;
  memory_object_size_t esize = PAGE;
  mach_make_memory_entry_64(self, &esize, 0, MAP_MEM_NAMED_CREATE | VM_PROT_READ | VM_PROT_WRITE, &plain, MACH_PORT_NULL);
  esize = PAGE;
  mach_make_memory_entry_64(self, &esize, 0, MAP_MEM_NAMED_CREATE | MAP_MEM_PURGABLE | VM_PROT_READ | VM_PROT_WRITE, &purg,
                            MACH_PORT_NULL);
  state = 7;
  check("entry purgable_control: not purgeable KERN_INVALID_ARGUMENT",
        plain && mach_memory_entry_purgable_control(plain, VM_PURGABLE_GET_STATE, &state) == KERN_INVALID_ARGUMENT);
  check("entry purgable_control: purgeable, nonvolatile",
        purg && mach_memory_entry_purgable_control(purg, VM_PURGABLE_GET_STATE, &state) == KERN_SUCCESS &&
            state == VM_PURGABLE_NONVOLATILE);
  state = VM_PURGABLE_VOLATILE;
  check("entry purgable_control: SET_STATE_FROM_KERNEL KERN_INVALID_ARGUMENT",
        mach_memory_entry_purgable_control(purg, VM_PURGABLE_SET_STATE_FROM_KERNEL, &state) == KERN_INVALID_ARGUMENT);
  int tracking = 0;
  uint32_t reads = 0, writes = 0;
  check("entry access_tracking: release kernel KERN_NOT_SUPPORTED",
        mach_memory_entry_access_tracking(plain, &tracking, &reads, &writes) == KERN_NOT_SUPPORTED);
  {
    uint64_t res = 9, dirty = 9, swapped = 9;
    check("entry get_page_counts: a new object has no pages",
          mach_memory_entry_get_page_counts(plain, &res, &dirty, &swapped) == KERN_SUCCESS && !res && !dirty && !swapped);
    check("entry get_page_counts: a task port is no entry",
          mach_memory_entry_get_page_counts(self, &res, &dirty, &swapped) == KERN_INVALID_ARGUMENT);
  }

  // mach_vm_reallocate
  {
    mach_vm_address_t src = alloc(PAGE), dst = alloc(3 * PAGE), out = 0;
    memset((void*)src, 0x5a, PAGE);
    check("reallocate: an unknown option KERN_INVALID_ARGUMENT",
          mach_vm_reallocate(self, src, PAGE, &out, 2 * PAGE, 0, 2, VM_FLAGS_ANYWHERE) == KERN_INVALID_ARGUMENT && out == 0);
    out = 0;
    check("reallocate: smaller KERN_INVALID_ARGUMENT",
          mach_vm_reallocate(self, src, 2 * PAGE, &out, PAGE, 0, 0, VM_FLAGS_ANYWHERE) == KERN_INVALID_ARGUMENT);
    out = src;
    check("reallocate: an overlapping overwrite KERN_INVALID_ADDRESS",
          mach_vm_reallocate(self, src, PAGE, &out, 2 * PAGE, 0, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE) ==
              KERN_INVALID_ADDRESS && out == src);
    out = dst;
    kr = mach_vm_reallocate(self, src, PAGE, &out, 2 * PAGE, 0, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE);
    check("reallocate: moved over a fixed range",
          kr == KERN_SUCCESS && out == dst && ((unsigned char*)dst)[0] == 0x5a && ((unsigned char*)dst)[PAGE - 1] == 0x5a &&
              ((unsigned char*)dst)[PAGE] == 0);
    check("reallocate: the source is gone", mach_vm_write(self, src, (vm_offset_t)buf, 8) == KERN_INVALID_ADDRESS);
    src = alloc(PAGE);
    memset((void*)src, 0x33, PAGE);
    out = dst;
    kr = mach_vm_reallocate(self, src, PAGE, &out, PAGE, 0, VM_REALLOCATE_ZERO_FILL_SOURCE,
                            VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE);
    check("reallocate: ZERO_FILL_SOURCE leaves zeroes",
          kr == KERN_SUCCESS && ((unsigned char*)dst)[0] == 0x33 && ((unsigned char*)src)[0] == 0);
  }

  // vm_map_exec_lockdown: last, as it lasts as long as the map
  // (vm_map_exec_lockdown, 3831, which no library exports)
  {
    check("exec_lockdown: the host port is no map", raw_call(host, 3831, 0, 0, 0, 0) == KERN_INVALID_ARGUMENT);
    check("exec_lockdown", raw_call(self, 3831, 0, 0, 0, 0) == KERN_SUCCESS);
    errno = 0;
    check("exec_lockdown: mprotect to executable EACCES", mprotect((void*)a, PAGE, PROT_READ | PROT_EXEC) == -1 && errno == EACCES);
    errno = 0;
    check("exec_lockdown: a new executable mapping EACCES",
          mmap(0, PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0) == MAP_FAILED && errno == EACCES);
    check("exec_lockdown: read/write still allowed", mprotect((void*)a, PAGE, PROT_READ | PROT_WRITE) == 0);
  }
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
