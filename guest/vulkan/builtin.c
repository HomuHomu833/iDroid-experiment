// SPDX-License-Identifier: GPL-3.0-or-later

// A program with MoltenVK linked into its own file, or into a library of its own that has more in it, calls
// it there: there is no MoltenVK's library for ikernel to give it another in place of. It gets this one
// beside it instead (DYLD_INSERT_LIBRARIES; kernel/path.cpp, has_moltenvk), and in each file with MoltenVK
// in it, before anything there runs, every function of Vulkan's that it names is made a jump to the one here.
//
// A jump is one instruction, as some of the functions are no longer than that. It goes to a page near the
// program, which goes on to wherever this library is.
#include <dlfcn.h>
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

// Here rather than <mach/mach_vm.h>, which iOS's SDK has only an error in.
extern kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t*, mach_vm_size_t, int);
extern kern_return_t mach_vm_protect(vm_map_t, mach_vm_address_t, mach_vm_size_t, boolean_t, vm_prot_t);

struct island { uint32_t load, jump; uint64_t to; };  // ldr x16, [pc, #8]; br x16
enum { kIslands = 1024, kPage = 16384, kReach = 0x7000000 };  // a branch reaches 128 MB
_Static_assert(kIslands * sizeof(struct island) == kPage, "one page of them");

static struct island* near(uint64_t text) {
  for (uint64_t off = 0; off < kReach; off += 1 << 20) {
    for (int below = 0; below < 2; below++) {
      mach_vm_address_t at = (below ? text - off - kPage : text + off) & ~(uint64_t)(kPage - 1);
      if (!mach_vm_allocate(mach_task_self(), &at, kPage, VM_FLAGS_FIXED)) return (struct island*)at;
    }
  }
  return NULL;
}

static Dl_info here;
static void* own;

static void turn(const struct mach_header* image, intptr_t moved) {
  const struct mach_header_64* h = (const struct mach_header_64*)image;
  if (h->magic != MH_MAGIC_64 || (h->flags & MH_DYLIB_IN_CACHE) || (const void*)h == here.dli_fbase) return;
  const uint64_t slide = (uint64_t)moved;
  const struct symtab_command* symbols = NULL;
  const struct segment_command_64 *text = NULL, *link = NULL;
  const uint8_t* at = (const uint8_t*)(h + 1);
  for (uint32_t i = 0; i < h->ncmds; i++) {
    const struct load_command* c = (const struct load_command*)at;
    const struct segment_command_64* s = (const struct segment_command_64*)at;
    if (c->cmd == LC_SYMTAB) symbols = (const struct symtab_command*)c;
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
  const uint64_t from = slide + text->vmaddr;
  struct island* islands = near(from + text->vmsize);
  if (!islands) return;
  uint32_t* functions[kIslands];
  uint64_t first = ~0ull, last = 0;
  int n = 0;
  for (uint32_t i = 0; i < symbols->nsyms && n < kIslands; i++) {
    if ((list[i].n_type & (N_STAB | N_TYPE)) != N_SECT || list[i].n_un.n_strx >= symbols->strsize) continue;
    const char* name = names + list[i].n_un.n_strx;
    if (strncmp(name, "_vk", 3)) continue;
    const uint64_t function = slide + list[i].n_value;
    void* to = dlsym(own, name + 1);
    if (!to || function < from || function >= from + text->vmsize) continue;
    islands[n] = (struct island){0x58000050, 0xd61f0200, (uint64_t)to};
    functions[n++] = (uint32_t*)function;
    if (function < first) first = function;
    if (function > last) last = function;
  }
  if (!n) return;
  // The pages they are on and no more: a page written to is a copy, and the rest may be tens of megabytes.
  first &= ~(uint64_t)(kPage - 1);
  const uint64_t size = (last & ~(uint64_t)(kPage - 1)) + kPage - first;
  if (mach_vm_protect(mach_task_self(), (mach_vm_address_t)islands, kPage, false, VM_PROT_READ | VM_PROT_EXECUTE) ||
      mach_vm_protect(mach_task_self(), first, size, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)) {
    fprintf(stderr, "iDroid: the MoltenVK in this program cannot be turned to the phone's GPU\n");
    return;
  }
  for (int i = 0; i < n; i++) {
    const int64_t away = (int64_t)&islands[i] - (int64_t)functions[i];
    *functions[i] = 0x14000000 | ((uint32_t)(away >> 2) & 0x3ffffff);
  }
  if (mach_vm_protect(mach_task_self(), first, size, false, VM_PROT_READ | VM_PROT_EXECUTE))
    fprintf(stderr, "iDroid: this program's own Vulkan functions cannot be made to run again\n");
  sys_icache_invalidate((void*)first, size);
  sys_icache_invalidate(islands, kPage);
}

// dyld calls it for each file there is, and for each that is loaded later before that one's own code runs.
__attribute__((constructor)) static void turn_all(void) {
  if (dladdr((void*)turn, &here) && (own = dlopen(here.dli_fname, RTLD_NOW | RTLD_NOLOAD)))
    _dyld_register_func_for_add_image(turn);
}
