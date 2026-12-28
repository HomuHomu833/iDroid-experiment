// SPDX-License-Identifier: GPL-3.0-or-later

// A program with MoltenVK linked into its own file, or into a library of its own that has more in it, calls
// it there: there is no MoltenVK's library for ikernel to give it another in place of. It gets this one
// beside it instead (DYLD_INSERT_LIBRARIES; kernel/path.cpp, has_moltenvk), and in each file with MoltenVK
// in it, before anything there runs, every function of Vulkan's that it names is made a jump to the one here.
//
// The jump takes the place of the function, which nothing runs any more, so it reaches this library wherever
// it is. A function too short for it branches to one at the end of a longer function: a page of jumps beside
// the program is out of a branch's reach (128 MB) in a large one.
#include <dlfcn.h>
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Here rather than <mach/mach_vm.h>, which iOS's SDK has only an error in.
extern kern_return_t mach_vm_protect(vm_map_t, mach_vm_address_t, mach_vm_size_t, boolean_t, vm_prot_t);

struct jump { uint32_t load, go; uint64_t to; };  // ldr x16, [pc, #8]; br x16
enum { kMost = 1024, kPage = 16384 };
struct function { uint64_t at, size; void* to; };

static int by_address(const void* a, const void* b) {
  const uint64_t x = ((const struct function*)a)->at, y = ((const struct function*)b)->at;
  return x < y ? -1 : x > y;
}

// Gives each function the size there is to the next one's start (LC_FUNCTION_STARTS: distances, ULEB128).
static void measure(struct function* f, int n, uint64_t at, uint64_t end, const uint8_t* p, const uint8_t* stop) {
  int i = 0;
  while (i < n) {
    uint64_t distance = 0;
    for (int shift = 0; p < stop && shift < 64; shift += 7) {
      distance |= (uint64_t)(*p & 0x7f) << shift;
      if (!(*p++ & 0x80)) break;
    }
    at = distance ? at + distance : end;
    for (; i < n && f[i].at < at; i++) f[i].size = at - f[i].at;
    if (at == end) break;
  }
}

static Dl_info here;
static void* own;

static void turn(const struct mach_header* image, intptr_t moved) {
  const struct mach_header_64* h = (const struct mach_header_64*)image;
  if (h->magic != MH_MAGIC_64 || (h->flags & MH_DYLIB_IN_CACHE) || (const void*)h == here.dli_fbase) return;
  const uint64_t slide = (uint64_t)moved;
  const struct symtab_command* symbols = NULL;
  const struct linkedit_data_command* starts = NULL;
  const struct segment_command_64 *text = NULL, *link = NULL;
  const uint8_t* at = (const uint8_t*)(h + 1);
  for (uint32_t i = 0; i < h->ncmds; i++) {
    const struct load_command* c = (const struct load_command*)at;
    const struct segment_command_64* s = (const struct segment_command_64*)at;
    if (c->cmd == LC_SYMTAB) symbols = (const struct symtab_command*)c;
    if (c->cmd == LC_FUNCTION_STARTS) starts = (const struct linkedit_data_command*)c;
    if (c->cmd == LC_SEGMENT_64 && !strcmp(s->segname, SEG_TEXT)) text = s;
    if (c->cmd == LC_SEGMENT_64 && !strcmp(s->segname, SEG_LINKEDIT)) link = s;
    at += c->cmdsize;
  }
  if (!symbols || !text || !link) return;
  const uint64_t file = slide + link->vmaddr - link->fileoff;
  const struct nlist_64* list = (const struct nlist_64*)(file + symbols->symoff);
  const char* names = (const char*)(file + symbols->stroff);

  // MoltenVK's own function, which no loader has: without it the file's Vulkan is another's.
  bool molten = false;
  for (uint32_t i = 0; i < symbols->nsyms && !molten; i++)
    molten = (list[i].n_type & (N_STAB | N_TYPE)) == N_SECT && list[i].n_un.n_strx < symbols->strsize &&
             !strncmp(names + list[i].n_un.n_strx, "_vkGetMoltenVKConfiguration", 27);
  if (!molten) return;
  const uint64_t from = slide + text->vmaddr, end = from + text->vmsize;
  static struct function f[kMost];  // dyld tells of one file at a time
  int n = 0;
  for (uint32_t i = 0; i < symbols->nsyms && n < kMost; i++) {
    if ((list[i].n_type & (N_STAB | N_TYPE)) != N_SECT || list[i].n_un.n_strx >= symbols->strsize) continue;
    const char* name = names + list[i].n_un.n_strx;
    if (strncmp(name, "_vk", 3)) continue;
    const uint64_t function = slide + list[i].n_value;
    void* to = dlsym(own, name + 1);
    if (to && function >= from && function < end) f[n++] = (struct function){function, 0, to};
  }
  if (!n || !starts) return;
  qsort(f, (size_t)n, sizeof *f, by_address);
  int kept = 1;  // one of several names for the same function
  for (int i = 1; i < n; i++)
    if (f[i].at != f[kept - 1].at) f[kept++] = f[i];
  n = kept;
  const uint8_t* at_starts = (const uint8_t*)(file + starts->dataoff);
  measure(f, n, from, end, at_starts, at_starts + starts->datasize);

  // The pages they are on and no more: a page written to is a copy, and the rest may be tens of megabytes.
  const uint64_t first = f[0].at & ~(uint64_t)(kPage - 1);
  const uint64_t size = ((f[n - 1].at + f[n - 1].size + kPage - 1) & ~(uint64_t)(kPage - 1)) - first;
  if (mach_vm_protect(mach_task_self(), first, size, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)) {
    fprintf(stderr, "iDroid: the MoltenVK in this program cannot be turned to the phone's GPU\n");
    return;
  }
  int spare = 0;
  for (int i = 0; i < n; i++) {
    uint64_t at = f[i].at;
    if (f[i].size < sizeof(struct jump)) {
      while (spare < n && f[spare].size < 2 * sizeof(struct jump)) spare++;
      at = spare < n ? f[spare].at + f[spare].size - sizeof(struct jump) : 0;
      spare++;
      const int64_t away = (int64_t)(at - f[i].at);
      if (!at || away >= 0x8000000 || away < -0x8000000) {
        fprintf(stderr, "iDroid: a Vulkan function of this program's stays MoltenVK's\n");
        continue;
      }
      *(uint32_t*)f[i].at = 0x14000000 | ((uint32_t)(away >> 2) & 0x3ffffff);
    }
    const struct jump jump = {0x58000050, 0xd61f0200, (uint64_t)f[i].to};
    memcpy((void*)at, &jump, sizeof jump);
  }
  if (mach_vm_protect(mach_task_self(), first, size, false, VM_PROT_READ | VM_PROT_EXECUTE))
    fprintf(stderr, "iDroid: this program's own Vulkan functions cannot be made to run again\n");
  sys_icache_invalidate((void*)first, size);
}

// dyld calls it for each file there is, and for each that is loaded later before that one's own code runs.
__attribute__((constructor)) static void turn_all(void) {
  if (dladdr((void*)turn, &here) && (own = dlopen(here.dli_fname, RTLD_NOW | RTLD_NOLOAD)))
    _dyld_register_func_for_add_image(turn);
}
