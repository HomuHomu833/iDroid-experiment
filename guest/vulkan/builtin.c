// SPDX-License-Identifier: GPL-3.0-or-later

// A program with MoltenVK linked into its own file calls it there: there is no library of its own for
// ikernel to give it another in place of. It gets this one beside it instead (DYLD_INSERT_LIBRARIES;
// kernel/path.cpp, has_moltenvk), and before the program starts every function of Vulkan's that its file
// names is made a jump to the one here.
//
// A jump is one instruction, as some of the functions are no longer than that. It goes to a page near the
// program, which goes on to wherever this library is.
// shortcut: the program's own file alone; look at its libraries too when one has MoltenVK linked in.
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

__attribute__((constructor)) static void turn(void) {
  // The program is not the first image where libraries are put in beside it, as this one.
  const struct mach_header_64* h = NULL;
  uint32_t image = 0;
  while (image < _dyld_image_count() && (h = (const void*)_dyld_get_image_header(image)) && h->filetype != MH_EXECUTE) image++;
  if (!h || h->magic != MH_MAGIC_64 || h->filetype != MH_EXECUTE) return;
  const uint64_t slide = (uint64_t)_dyld_get_image_vmaddr_slide(image);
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

  // MoltenVK's own function, which no loader has: without it the program's Vulkan is another's.
  bool molten = false;
  for (uint32_t i = 0; i < symbols->nsyms && !molten; i++)
    molten = (list[i].n_type & (N_STAB | N_TYPE)) == N_SECT && list[i].n_un.n_strx < symbols->strsize &&
             !strncmp(names + list[i].n_un.n_strx, "_vkGetMoltenVKConfiguration", 27);
  Dl_info here;
  if (!molten || !dladdr((void*)turn, &here)) return;
  void* own = dlopen(here.dli_fname, RTLD_NOW | RTLD_NOLOAD);
  const uint64_t from = slide + text->vmaddr;
  struct island* islands = own ? near(from + text->vmsize) : NULL;
  if (!islands) return;
  int n = 0;
  if (mach_vm_protect(mach_task_self(), from, text->vmsize, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)) {
    fprintf(stderr, "iDroid: the MoltenVK in this program cannot be turned to the phone's GPU\n");
    return;
  }
  for (uint32_t i = 0; i < symbols->nsyms && n < kIslands; i++) {
    if ((list[i].n_type & (N_STAB | N_TYPE)) != N_SECT || list[i].n_un.n_strx >= symbols->strsize) continue;
    const char* name = names + list[i].n_un.n_strx;
    if (strncmp(name, "_vk", 3)) continue;
    const uint64_t function = slide + list[i].n_value;
    void* to = dlsym(own, name + 1);
    if (!to || function < from || function >= from + text->vmsize) continue;
    islands[n] = (struct island){0x58000050, 0xd61f0200, (uint64_t)to};
    const int64_t away = (int64_t)((uint64_t)&islands[n] - function);
    *(uint32_t*)function = 0x14000000 | ((uint32_t)(away >> 2) & 0x3ffffff);
    n++;
  }
  mach_vm_protect(mach_task_self(), from, text->vmsize, false, VM_PROT_READ | VM_PROT_EXECUTE);
  mach_vm_protect(mach_task_self(), (mach_vm_address_t)islands, kPage, false, VM_PROT_READ | VM_PROT_EXECUTE);
  sys_icache_invalidate((void*)from, text->vmsize);
  sys_icache_invalidate(islands, kPage);
}
