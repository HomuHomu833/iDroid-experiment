// SPDX-License-Identifier: GPL-3.0-or-later
// Calls and structures of the kernel's that the iOS SDK leaves out, for the guest tests: their
// names, numbers and layouts as XNU's osfmk/mach/{mach_vm,mach_voucher,memory_entry}.defs,
// mach_traps.h and bsd/sys/{kern_control,kern_event,sys_domain}.h have them.
#pragma once
#include <mach/mach.h>
#include <stdint.h>
#include <sys/ioctl.h>

mach_port_t mach_reply_port(void);
kern_return_t mach_memory_entry_access_tracking(mach_port_t, int*, uint32_t*, uint32_t*);
kern_return_t mach_memory_entry_get_page_counts(mach_port_t, uint64_t*, uint64_t*, uint64_t*);
kern_return_t mach_memory_entry_purgable_control(mach_port_t, vm_purgable_t, int*);
kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t*, mach_vm_size_t, int);
kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
kern_return_t mach_vm_machine_attribute(vm_map_t, mach_vm_address_t, mach_vm_size_t, vm_machine_attribute_t,
                                        vm_machine_attribute_val_t*);
kern_return_t mach_vm_msync(vm_map_t, mach_vm_address_t, mach_vm_size_t, vm_sync_t);
kern_return_t mach_vm_read_list(vm_map_t, mach_vm_read_entry_t, unsigned int);
kern_return_t mach_vm_read_overwrite(vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t, mach_vm_size_t*);
kern_return_t mach_vm_reallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t*, mach_vm_size_t,
                                 mach_vm_offset_t, int, int);
kern_return_t mach_vm_update_pointers_with_remote_tags(vm_map_t, mach_vm_offset_t*, mach_msg_type_number_t,
                                                       mach_vm_offset_t*, mach_msg_type_number_t*);
kern_return_t mach_vm_write(vm_map_t, mach_vm_address_t, vm_offset_t, mach_msg_type_number_t);
kern_return_t mach_voucher_debug_info(mach_port_t, mach_port_t, unsigned char*, mach_msg_type_number_t*);
kern_return_t mach_voucher_extract_all_attr_recipes(mach_port_t, unsigned char*, mach_msg_type_number_t*);
kern_return_t mach_voucher_extract_attr_content(mach_port_t, unsigned int, unsigned char*, mach_msg_type_number_t*);

#if !__has_include(<sys/kern_control.h>)
#ifndef AF_SYSTEM
#define AF_SYSTEM 32
#endif
#ifndef PF_SYSTEM
#define PF_SYSTEM AF_SYSTEM
#endif
#define SYSPROTO_EVENT 1
#define SYSPROTO_CONTROL 2
#define AF_SYS_CONTROL 2
#define KEV_VENDOR_APPLE 1
#define KEV_NETWORK_CLASS 1
struct ctl_info { uint32_t ctl_id; char ctl_name[96]; };
struct sockaddr_ctl { unsigned char sc_len, sc_family; uint16_t ss_sysaddr; uint32_t sc_id, sc_unit, sc_reserved[5]; };
struct kev_request { uint32_t vendor_code, kev_class, kev_subclass; };
#define CTLIOCGINFO _IOWR('N', 3, struct ctl_info)
#define SIOCSKEVFILT _IOW('e', 2, struct kev_request)
#define SIOCGKEVFILT _IOR('e', 3, struct kev_request)
#else
#include <sys/kern_control.h>
#include <sys/kern_event.h>
#include <sys/sys_domain.h>
#endif
