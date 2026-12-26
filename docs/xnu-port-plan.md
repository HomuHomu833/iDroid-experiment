# Plan: match XNU 26 (iOS and macOS) in ikernel

Working plan for this fork. It is meant to be picked up by a new session that has `adb` and a
rooted device. This fork does not send pull requests upstream; upstream is only merged in.

The full gap list, generated from the XNU tree, is [xnu-coverage.md](xnu-coverage.md)
(`python3 tools/xnu_coverage.py work/src/xnu work/src > docs/xnu-coverage.md`). Regenerate it after
each batch of work, and use it to pick what to do next.

## Scope

- **In scope, matched 1:1 with XNU where possible:** BSD syscalls, Mach traps, Mach IPC/MIG
  replies, `kqueue`/`kevent`, ulock/psynch/workq, the MAC framework (`__mac_syscall`), and
  the Sandbox (Seatbelt) decisions a program can observe. That covers argument validation,
  errno and `kern_return_t` values and their order, struct layouts, and side effects.
- **Priority:** anything that stops a real program from running. Portable Ruby hit
  `fdatasync`, `waitid`, `sandbox-exec`, legacy `stat`, and `clock_sleep_trap`; the WIP
  commit `bf85241` came out of that. Use the same blocker-first method (below) for each new
  program.
- **Out of scope:** App Store, accounts, iCloud, StoreKit, and other userland services.
  Change them only where a kernel answer is wrong.
- **Rules that do not change** (AGENTS.md, CONTRIBUTING.md): clean-room only. Read Apple's
  code to learn the behavior, then write our own; never copy APSL code. Numbers, struct
  layouts and names are allowed with their origin cited (`// XNU bsd/kern/kern_time.c`).
  SPDX header on new files, `git commit -s`.

## Reference sources

`work/` is git-ignored, so a new session has to fetch these again. The core projects are
published once for both platforms, in `distribution-macOS` tag `macos-265` (the iOS
manifest only lists WebKit and libiconv). Every tag below is that release's:

```sh
mkdir -p work/src && cd work/src
for p in xnu:xnu-12377.121.6 dyld:dyld-1378 libpthread:libpthread-539.100.4 \
         libdispatch:libdispatch-1542.100.32 libplatform:libplatform-375.120.2 \
         Libc:Libc-1752.120.2 Libsystem:Libsystem-1356 Libinfo:Libinfo-600 \
         libmalloc:libmalloc-812.100.31 Libnotify:Libnotify-348.120.4 \
         IOKitUser:IOKitUser-100231.120.3 Security:Security-61901.120.67 \
         objc4:objc4-951.7 libclosure:libclosure-96 configd:configd-1405.120.5 \
         system_cmds:system_cmds-1042.120.1 file_cmds:file_cmds-479 \
         AvailabilityVersions:AvailabilityVersions-157.2 \
         CommonCrypto:CommonCrypto-600035 DiskArbitration:DiskArbitration-535.120.1.0.1 \
         IOHIDFamily:IOHIDFamily-2238.120.5 IOKitTools:IOKitTools-125 \
         PowerManagement:PowerManagement-1846.120.8.0.1 adv_cmds:adv_cmds-237 \
         basic_cmds:basic_cmds-70 bootstrap_cmds:bootstrap_cmds-138 copyfile:copyfile-240 \
         doc_cmds:doc_cmds-69 libfs:libfs-35 libutil:libutil-73 lsof:lsof-76 \
         mDNSResponder:mDNSResponder-2881.120.11 misc_cmds:misc_cmds-45 \
         network_cmds:network_cmds-741.100.2 removefile:removefile-85.100.6 \
         shell_cmds:shell_cmds-329 syslog:syslog-406 text_cmds:text_cmds-199 top:top-144; do
  git clone -q --depth 1 --branch "${p#*:}" "https://github.com/apple-oss-distributions/${p%%:*}.git" &
done; wait
```

**Limits of the sources:**

- **iOS 27 has no published source.** The firmware is iOS 27.2.1; xnu-12377.121.6 is
  iOS/macOS 26.5. `kernel/gen/trap_names.inc` already has two iOS 27 syscalls that 26.5
  lacks: `pipe2` (148) and `dup3` (149). For anything 27-only, the firmware's
  `libsystem_kernel` stubs and the ABI tests are the reference.
- **launchd and libxpc are closed source** (the last open launchd is from OS X 10.9). Their
  kernel interface has to be read off the firmware: see "Firmware census" below.
- **Seatbelt itself is closed source.** XNU has only the MAC framework (`security/`) and the
  hook points. Allow/deny decisions have to be matched by observation: the
  `tests/abi/` records from a real device or Mac, and the profiles the firmware ships
  (`/System/Library/Sandbox/Profiles/*.sb` on macOS; read at runtime, never committed).

## Done in the planning session

- Upstream `tiann/iDroid` main (`4ea48d7c`) is already merged. Re-check with
  `git fetch https://github.com/tiann/iDroid main && git log HEAD..FETCH_HEAD`.
- `455e437`: `Knote` back to 200 bytes (`mem_seen` from `ee9b5ac` grew it and broke
  `keventactivetest`'s layout assert).
- `d5a9193`: host tests build again after the WIP (stubs for `copy_out`, `copy_in`,
  `network_denied`, kext history; `commpagetest` now sets up the shared arena).
- All 88 host tests build, cross-compiled on x86_64 for arm64 (see "Build without the NDK").
  These pass under qemu: sandboxtest, coalitionpolicytest, commpagetest, waittest,
  semtest, stattest, every kevent test. Not run under qemu (they need a real arm64 kernel):
  `threadinfotest` (PAC), `proclifecycle` (child subreaper), and `socktest`'s IPv6 and
  multicast cases. **Run all of them on the device.**
- `tools/xnu_coverage.py` compares an XNU tree with `kernel/`: syscalls, Mach traps, MIG
  routines, sysctl names, and the commands or flavors of fcntl, proc_info, kevent, csops,
  memorystatus_control, ulock and task/thread/host info. Output: `docs/xnu-coverage.md`.

## Survey of the 26.5 sources (start here)

A full read of xnu-12377.121.6 and the 39 user-space projects above. Two questions:
what does XNU define that ikernel lacks (the supply side, `docs/xnu-coverage.md`), and
which of those does Apple's own user space call (the demand side, new). The second
ranks the work:

```sh
python3 tools/xnu_coverage.py work/src/xnu work/src > docs/xnu-coverage.md
```

The last section of that report, "Missing and used by open-source user space", lists each
missing interface with the projects that name it. A name in a test or a table of names
(`system_cmds`' `fs_usage` names every fcntl) is not a call, so read each use.

### Tier 1: libraries every process loads, with no fallback or a bad one

| Gap | Who needs it, and what breaks | XNU source |
|---|---|---|
| **Done:** `hw.optional.arm.caps` sysctl, and 45 of the 69 `hw.optional.arm.FEAT_*` | All 69 names, the legacy names, `arm.caps`, `sme_max_svl_b`, `watchpoint`, `breakpoint` and `ucnormal_mem` now answer; device test `tests/guest/armcaps.c`. Was: dyld's `evaluateProcessorSpecificFunctionVariantFlags` reads `arm.caps`; on failure it returns 0, which clears even the "default is always true" bit, so function variants (iOS 26+ libsystem) resolve wrongly. Answer the 92-bit `CAP_BIT_*` bitmap from the host's HWCAPs. | `bsd/kern/kern_mib.c` (`sysctl_hw_caps`), `osfmk/arm/cpu_capabilities_public.h`, `osfmk/arm/arm_features.inc` |
| **Done:** `_kernelrpc_mach_task_is_self` (MIG 3455) | libmalloc's zone introspection (`magazine_malloc.c`, `nanov2_malloc.c`) asks it for any task port that is not `mach_task_self_`; leaks, heap, vmmap and malloc stack logging read other tasks. | `osfmk/kern/task.c`, `libsyscall/mach/task.c` |
| **Done** (`vm_region`, `vm_region_64`, `vm_region_recurse_64`, `vm_read`; `vm_purgable_control` already goes through its trap): the `vm_map` subsystem, 38xx. Device test `tests/guest/vmlegacy.c`. | Still called by IOKitUser, dyld, libpthread, lsof (`vm_region`), Libc (`vm_region_64`), CF and libmalloc (`vm_purgable_control`). On arm64 these are the 64-bit routines under the old ids: answer them like their `mach_vm_*` twins. | `osfmk/vm/vm_user.c` |
| **Done:** sysctls read at startup. Device test `tests/guest/startupsysctl.c`. | `security.codesigning.config` (`0xFC000000`: monitor on, every feature, no exemption) and `.monitor` (TXM on iOS, PPL on the M1 Mac); `kern.grade_cputype` (`ml_grade_binary` on an arm64e host: dyld ranks fat slices by it); `kern.wq_max_constrained_threads` (64); `kern.wq_limit_cooperative_threads` (write-only, 0 or -1). **Correction:** `vm.reclaim.enabled` and `vm.footprint_suspend` exist only on DEVELOPMENT/DEBUG kernels and `sysctl.proc_translated` only with Rosetta, so a release iPhone answers `ENOENT` for all three, as ikernel already did (libmalloc reads `vm.reclaim.enabled` only for `MallocReportConfig`). Shortcuts: `CS_CONFIG_REM_SUPPORTED` (TXM policy, unknown); the strict cooperative pool limit is accepted, not applied. | `bsd/kern/kern_codesigning.c`, `bsd/kern/kern_sysctl.c`, `bsd/dev/arm/kern_machdep.c`, `bsd/pthread/pthread_workqueue.c`, `bsd/vm/vm_unix.c` |
| **Done:** `TASK_SECURITY_CONFIG_INFO` (task_info 32). Device test `tests/guest/startupsysctl.c`. | Computed from the image as exec does: platform restrictions (3 for platform binaries, else the `-string` or integer entitlement), hardened heap, script restrictions, IPC containment vessel, guard objects, hardened process version. Shortcut: TPRO and the browser engines' level 1 (entitlement names unpublished). | `osfmk/kern/task.c`, `bsd/kern/kern_exec.c` (`imgact_setup_runtime_mitigations`), `bsd/kern/mach_loader.c` |
| **Nothing to do:** `host_get_multiuser_config_flags` (MIG 229) | `mach_host.defs` skips it in the kernel: iOS libsyscall answers from the commpage (`_COMM_PAGE_MULTIUSER_CONFIG`, 0 = not multi-user), so XNU never receives 229. | `osfmk/mach/mach_host.defs`, `libsyscall/mach/host.c` |
| **Done:** `mach_port_names` (3200), `mach_vm_page_query`, `mach_vm_page_range_query`. Device test `tests/guest/machquery.c`. | Names and types of the caller's or a controlled task's space (two OOL arrays). Page dispositions of the caller's own map: `PAGE_PRESENT` from mincore. Shortcuts: REF/DIRTY/PAGED_OUT bits; another task's pages (`KERN_INVALID_ARGUMENT`, `kMissing`). | `osfmk/ipc/mach_port.c`, `osfmk/vm/vm_user.c`, `osfmk/vm/vm_map.c` |
| **Done:** XNU's `nosys`. Device test `tests/guest/nosys.c`. | A number with no call in any configuration, or past the table, posts `SIGSYS` to the caller and returns `ENOSYS`; `enosys` numbers return `ENOSYS` alone. The census (below) found eight holes of 26.5 that iOS 27's stubs use (0, 214, 215, 246, 247, 249, 352, 519): they stay `ENOSYS` alone, logged `kMissing`. A default-action `SIGSYS` ends the process with status 12. Calls the kernel stood in for is built without are `nosys` too, whatever ikernel has for them: `vfork` (no configuration defines `CONFIG_VFORK`; Libc's `vfork()` is `fork()`), and on iOS the NFS server and System V IPC (`semsys`/`msgsys`/`shmsys`, `sem*`, `msg*`, `shm*`: `SYSV_*` are macOS's, so upstream's semaphores, #3635, serve macOS mode alone); in macOS mode `pid_hibernate` (embedded only). Known gap: a `SIGSYS` sent with `kill` arrives as host `SIGSYS`, the trap signal, and is taken for a syscall. | `bsd/kern/subr_xxx.c`, `syscalls.master` |

### Tier 2: tools users run (system_cmds, top, lsof, ps, netstat, ifconfig)

**Done first: what iOS 27 itself added** (the census's holes, named by `kernel_census.py
stubs` and confirmed against the iOS 27.2 SDK's `sys/syscall.h` with the `SDK lookup`
workflow):

| Number | Call | State |
|---|---|---|
| 214 | `fchflagsat(fd, path, flags, flag)` | **Done** (`tests/guest/ios27calls.c`). `AT_RESOLVE_BENEATH` is `ENOTSUP`, as for getattrlist. |
| 215 | `getumask(void)` | **Done** (`ios27calls.c`), from `/proc/self/status`. |
| 246, 247 | `aio_readv`, `aio_writev` (and `lio_listio` `LIO_READV` 3, `LIO_WRITEV` 4) | **Done** (`tests/host/aiotest.cpp`): `aio_iov`/`aio_iovcnt` in `aio_buf`/`aio_nbytes`'s places, at most 1024, total within `INT_MAX`. |
| 249 | `fsctlat` | `ENOSYS`: no public prototype (private header). |
| 352 | `guarded_ftruncate_np` | `ENOSYS`: no public prototype. |
| 519 | `register_uexc_handler` | `ENOSYS` (`enosys` in 26.5 too). |
| Mach 3, 4 | ARM clock traps | Already answered before the table. |
| Mach 108 | `thread_set_x86_64_compat` | Kept as before (Rosetta only); other empty Mach slots now raise `SIGSYS` (EXC_SYSCALL). |

**Done: sysctls the firmware reads** (startupsysctl.c): `machdep.virtual_address_size` (39
on iOS, 47 on the Mac), `kern.entropy.health.*` and `kern.entropy.filter.*_sample_count`
(startup done, counts 0), `vm.self_region_footprint` (the flag, not yet applied to
vm_region), `kern.corefile` (macOS only: an iPhone kernel has no CONFIG_COREDUMP). Of the
plan's other names, `kern.bootuuid`, `kern.apfsprebootuuid`, `kern.wake_abs_time`,
`kern.useractive_abs_time`, `vm.darkwake_mode`, `kern.total_corpses_count` and
`kern.msgbuf` do not appear in the shared cache's strings: lower priority.

**Done: the plan's remaining sysctls** (host test `tests/host/sysctltest.cpp`): `kern.msgbuf`
(16384 on iOS, 131072 on the Mac; root may set 1 byte to 1 MiB), `vm.darkwake_mode` (0 or 1),
`kern.wake_abs_time`, `kern.sleep_abs_time`, `kern.useractive_abs_time`,
`kern.userinactive_abs_time` and `kern.sleeptime` (0: the system never sleeps here, as
`kern.waketime` already said), `vm.get_owned_vmobjects` (always empty: no task owns
purgeable or tagged memory here). `kern.total_corpses_count` exists only on DEVELOPMENT
kernels, so `ENOENT` is right. Shortcut: msgbuf and darkwake values are per process.
**Done: the boot objects in `/chosen`** (host tests `sysctltest`, fwprep `bootobjects_test.go`):
`kern.bootuuid`, `kern.apfsprebootuuid`, `kern.targetsystemvolgroupuuid` and
`kern.bootobjectspath` are read from the registry's `/chosen` as XNU reads them (UUIDs checked,
`ENOENT` where iBoot left nothing, read only). On the phone that is `boot-manifest-hash` in
upper-case hex (fwprep's own SHA-384, as there is no personalized manifest), with
`/private/preboot/<hash>` and `/private/preboot/active` made beside the registry; `boot-uuid`
and `apfs-preboot-uuid` stay absent, as an iPhone's iBoot roots through `root-matching`, so
`kern.bootuuid` answers `ENOENT` there as on a real phone. In macOS mode `/chosen` also has
`boot-uuid` (the System volume), `apfs-preboot-uuid` (the volume group) and
`boot-objects-path` (`<volume group>/boot/<hash>`, made in the Preboot volume). A root
prepared before this has the zero placeholder until fwprep rebuilds its registry.


- **Done** (`tests/guest/psettasks.c`): `host_processor_set_priv`, `processor_set_tasks`,
  `processor_set_tasks_with_flavor`, `processor_set_info` (every flavor),
  `processor_set_default`, `host_kernel_version`: top's and lsmp's task walk. The set has a
  name and a control port; only the control port lists tasks. Shortcut: AMFI's expose policy
  (closed) is not applied, as for task_for_pid.
- **Done** (`tests/guest/psettasks.c`): `host_processors`, `processor_info` (basic, load,
  stat and stat64), `processor_get_assignment`: a port per CPU. Shortcut: the stat
  counters are 0, and `processor_start`/`exit`/`control`/`assign` are not answered.
- **Done** (`tests/guest/inspectinfo.c`): `task_get_exception_ports_info` (from a read
  port too), `thread_get_exception_ports_info` (handlers as opaque port and receiver ids),
  `mach_vm_page_info` (the caller's own task; object id, offset and depth are 0),
  `task_purgable_info` (all 0: nothing is ever volatile here).
- **Done** (`tests/guest/inspectinfo.c`): `thread_get_mach_voucher` and
  `thread_set_mach_voucher` (a thread holds its voucher; only the thread itself sets it),
  `thread_swap_mach_voucher` (KERN_NOT_SUPPORTED, as XNU), `task_generate_corpse`
  (KERN_NOT_SUPPORTED, as XNU with corpses off) and `task_map_corpse_info(_64)`
  (KERN_INVALID_ARGUMENT: no task is a corpse). Shortcut: no corpses are made.
- **Process and memory tools, still to do:** `mach_zone_info`, `mach_memory_info` and
  `mach_zone_info_for_zone` (zprint): left unanswered, since ikernel has no kernel zones
  to report and made-up counts would mislead.
- **Done: netstat's socket lists** (`tests/guest/pcblist.c`, and the firmware's own
  `/usr/sbin/netstat -an` reading them, on a phone as an app): `net.inet.{tcp,udp,raw}.pcblist_n`
  and `.pcbcount`, in XNU's records (`xinpgen`, `xinpcb_n`, `xsocket_n`, `xsockbuf_n`,
  `xsockstat_n`, `xtcpcb_n`) with `tcp4`/`tcp6`/`tcp46` as XNU sets `inp_vflag`. Android keeps
  Linux's socket tables from apps (`/proc/net/*` and `sock_diag` are refused), so the lists
  are of the guest's sockets: each guest process's descriptors, borrowed with `pidfd_getfd`.
  Shortcuts: Android's own sockets, closed `TIME_WAIT` connections and (before Android 12)
  other processes' sockets are missing.
- **Done: netstat's PF_SYSTEM lists** (`tests/guest/systmlist.c`, and `netstat -an -f systm`
  on a phone as an app): `net.systm.kctl.{reg_list,pcblist,stats,pcbcount}`,
  `net.systm.kevt.{pcblist,stats,pcbcount}` and `SIOCGKEVFILT`. `kernel/systm.h` keeps the
  controls and which sockets are control or event sockets (by inode) in the shared arena;
  the lists find the live ones in every guest process's descriptors. Each control has its
  own id (see below), and `connect` with unit 0 takes the lowest free unit, as `ctl_setup_kctl` does. The event socket
  without Wi-Fi is now a socket, not an eventfd. Left out: `kes_posted` and the failure
  counters (0), `autorcvbufmax`/`autorcvbufhigh`/`debug`. Known differences, marked
  `shortcut:` in `systm.h`: the size estimate leaves room for the headers that XNU's does not.
- **Done: the kernel controls an iOS kernel has.** The nine an iOS RELEASE kernel registers as
  it boots (`config/MASTER.arm64.iPhoneOS`: `tcp_ccdebug`, `flow-divert`, `netagent`,
  `content-filter`, `utun_control`, `ipsec_control`, `netsrc`, `network.statistics`,
  `network.advisory`) are registered at startup in `bsd_init`'s order, so each has XNU's id
  (statistics is 8) and its own flags and buffer sizes. `CTLIOCGINFO` answers `ENOENT` for any
  other name, and `connect` refuses a `sockaddr_ctl` of another size (`EINVAL`), an unknown id
  (`ENOENT`), a socket of the wrong type for the control (`EPROTOTYPE`: stream for
  `CTL_FLAG_REG_SOCK_STREAM`, datagram for any other) and a privileged control for a caller
  that is not root (`EPERM`), as `ctl_setup_kctl` does. `socket(PF_SYSTEM, ...)` takes
  `SOCK_RAW` alone for events and `SOCK_DGRAM` or `SOCK_STREAM` for controls (`EPROTOTYPE`
  otherwise, `EPROTONOSUPPORT` for another protocol, as `socreate` does), and `SO_TYPE` answers
  the type asked for; an event socket refuses `bind` and `connect` (`EOPNOTSUPP`, as the event
  protocol has neither). Test: `systmlist`, `socktest`. Shortcut: the controls kexts register are
  not known (none of the shared cache's strings names one).
- **Networking tools, still open:** `*.stats` (netstat -s: counters Linux keeps from apps;
  made-up zeros would mislead). configd's `SIOC*` (`SIOCSIFADDR`, `SIOCGIFVLAN`, `SIOCSIFORDER`,
  `SIOCSIFNAT64PREFIX`, `SIOCGCONNINFO`, ...) only after checking what configd does on
  failure: the network setup is iDroid's own.
- **Done: packet capture** (`/dev/bpf0` and up; `kernel/bpf.cpp`, `kernel/capture.cpp`, test:
  `tests/guest/bpf.c`): XNU's two buffers, every `BIOC*` request, the filter machine and its
  checks, the plain, extended and compressed headers, `select` and `kevent`. Android gives an
  app no packet socket, so the packets are made again from what the guest's own sockets send and
  receive: TCP with its connection's numbers, UDP and ping, on lo0 and en0. Shortcuts: nothing
  of other apps or of the link (ARP, DHCP), no bare acknowledgements, no FIN of a socket that is
  closed without `shutdown`; no frame is sent (`ENETDOWN`); the router's Ethernet address reads
  as zeros. A deliberate deviation: configd finds no device, since its DHCP client would ask for
  an address when the guest's is Android's.
- **The processor set and each processor have one port** (`psettasks` found a second name
  for the same set): asking again gives the port someone holds, as on XNU. `psettasks`,
  `inspectinfo` and `ttyioctl` pass on a phone as an app.
- **Done: ioctls of any descriptor, sockets, old terminals, disks and fsevents**
  (`tests/guest/fdioctl.c`, run on a phone as an app, and in macOS mode):
  - Every descriptor: the argument is copied in before the descriptor is looked at (`EFAULT`
    before `EBADF`). `FIOASYNC` and `F_SETFL`'s `O_ASYNC`, `FIOSETOWN`, `FIOGETOWN` (XNU copies
    nothing out for it), `FIONREAD` of a file or directory. `SIGIO` left at its default is now
    ignored, as on XNU: Linux's default ended the process, whoever sent it.
  - Sockets: `SIOCSPGRP`/`SIOCGPGRP`, `SIOCGASSOCIDS`, `SIOCGCONNIDS`, `CTLIOCGCOUNT`,
    `SIOCGKEVVENDOR`. A request the protocol does not know is `ENXIO` of an internet socket,
    `ENOTSUP` of a system one and `EOPNOTSUPP` of the rest, a terminal's requests included
    (so `isatty` of a socket no longer sets `ENOTTY`).
  - Terminals: 4.3BSD's `TIOCGETP`/`SETP`/`SETN`, `TIOCGETC`/`SETC`, `TIOCGLTC`/`SLTC`,
    `TIOCLGET`/`LSET`/`LBIS`/`LBIC` over termios, and `TIOCHPCL`, `TIOCIXON`/`TIOCIXOFF`,
    `TIOCCONS`, `TIOCSDRAINWAIT`/`TIOCGDRAINWAIT`. Shortcuts: old flags termios has no place for
    are not kept; root's `TIOCCONS` and `TIOCSDRAINWAIT` change nothing.
  - Disks (IOStorageFamily's `IOMediaBSDClient.cpp`): `DKIOCSYNCHRONIZE`, `DKIOCISWRITABLE` and
    the limits (0, for a property the media lacks). `FSIOC_SYNC_VOLUME` really syncs now when
    its caller asks to wait.
  - fsevents: a watcher's own requests, `EINVAL` for any other, and `FSEVENTS_CLONE` checks its
    list of events.
  - Pointers: every copy of `ioctl` and `fcntl` in `bsd.cpp` is checked, so memory that is not
    there or cannot be written is `EFAULT` and no crash. A request that only gives an answer
    looks at its descriptor first (`EBADF`, `ENOTTY`), as on XNU.
  - The same for folder listings, `openbyid_np`, `fsgetpath` and `bsdthread_register`
    (`tests/guest/dirfault.c`): a listing that cannot be handed over loses no entry, and
    `getdirentries64` keeps off the 4 bytes of flags that end a buffer of 1024 or more, which
    Libc's `readdir` reads.
  - The same for every call that takes a path or a name (`tests/guest/pathfault.c`): it is copied
    in once, as XNU's `copyinstr` does, so 1024 bytes without an end are `ENAMETOOLONG`. So are an
    attribute's name over 127 bytes, a shared memory object's over 31 and a semaphore's over 30.
  - The same for what was still read or answered in place (`tests/guest/iofault.c`): writes to a
    control socket, vectors, `getattrlist`'s answer, `sigaction`, `sigprocmask`, `sigaltstack`,
    `sigreturn`, and Mach messages: `MACH_SEND_INVALID_DATA`, before any right in a descriptor is
    taken. A request to the kernel is read from a copy, so another thread cannot change it
    half way. A signal whose frame does not fit the stack ends the process with `SIGILL`, as
    XNU's `sendsig` does. `sigaction` of `SIGKILL` or `SIGSTOP` is `EINVAL` even to ask.
  - Still open: `SIOCGCONNINFO`'s TCP data (`CIAUX_TCP`) and its answer for a socket not
    connected (`tests/guest/network.c` wants the error); `TIOCSTAT` (control-T's status line),
    `TIOCUCNTL`; `DKIOCGETPROVISIONSTATUS`, `DKIOCGETPHYSICALEXTENT`, `DKIOCGETFIRMWAREPATH`,
    `DKIOCGETTHROTTLEMASK`; the other `FSIOC_*`. `DIOC*` (pf) and PPP need what
    Android gives no app.
- **Done: terminal ioctls** (`tests/guest/ttyioctl.c`, run on a phone as an app):
  `TIOCDRAIN`, `TIOCFLUSH`, `TIOCSTOP`/`TIOCSTART`, `TIOCOUTQ`, `TIOCSTI`, `TIOCNOTTY`,
  `TIOCEXCL`/`TIOCNXCL`, `TIOCMGET`/`MSET`/`MBIS`/`MBIC`, `TIOCSDTR`/`TIOCCDTR`,
  `TIOCSBRK`/`TIOCCBRK`, `TIOCGSID`, `TIOCPKT`, `TIOCEXT`, `TIOCSIG`, `FIODTYPE`: each is
  Linux's request of the same meaning. Android's SELinux policy for apps refuses some
  (`TCSBRK`, `TCXONC`, `TIOCGSID`, `TIOCSTI`): `TIOCDRAIN` drains through `TCSETSW` instead,
  and `TIOCGSID` and `TIOCSTI`'s permission check find the controlling tty in
  `/proc/self/stat`. Shortcuts: `TIOCSTOP`/`TIOCSTART` and `TIOCSTI` give back the host's
  refusal (no other way exists); `TIOCGSID` of another session's tty is `ENOTTY` for an app;
  `TIOCUCNTL` (no Linux counterpart) is not answered.
- **Power (PowerManagement):** `kern.wake_abs_time`, `kern.useractive_abs_time`,
  `vm.darkwake_mode`.
- **Entropy (Security):** `kern.entropy.health.startup_done`,
  `kern.entropy.filter.*_sample_count`; `kern.bootuuid`, `kern.apfsprebootuuid` (Security,
  configd, libutil).

### Tier 3: old or rare calls

**Done: calls with a fixed answer** (`tests/guest/fixedcalls.c`): `mlockall`/`munlockall`
(`ENOSYS`), `setsgroups`/`getsgroups`/`setwgroups`/`getwgroups`, `undelete` and `swapon`
(`ENOTSUP`), `proc_trace_log` (`EPERM` unless root, `ENOENT` for no such pid and unique id,
else `EINVAL`), `delete` (the Carbon unlink; shortcut: a file open elsewhere is removed
where XNU says `EBUSY`), `__mach_bridge_remote_time` (0: no bridge coprocessor), `peeloff`
(a cancellation point, 0), `net_qos_guideline` (the default: no interface is in low-internet
mode), and `panic_with_data`, `oslog_coproc_reg`, `oslog_coproc` (`EPERM` without their
entitlements; shortcut: an entitled caller's panic or coprocessor log is not taken).
`pivot_root` (root, launchd and its entitlement), `graftdmg`, `ungraftdmg`, `fs_snapshot` and
`tracker_action` answer their gates as XNU's do (`EPERM`); shortcut: an entitled caller still
gets `ENOSYS`, logged, as the work past the gate is not done here. The NTP calls answer for
a clock nothing disciplines: `ntp_gettime` and `ntp_adjtime` report `STA_UNSYNC`
(`TIME_ERROR`) with XNU's starting errors and tolerance; `ntp_adjtime`'s modes and `adjtime`
take `settimeofday`'s check. Shortcuts: what the modes set is not kept, and `adjtime` steps
the delta at once instead of slewing it. `socket_delegate` is root's (`EACCES` otherwise,
`ESRCH` for an effective pid that is no process); shortcut: the effective pid is not kept.

**Done: one kernel for a Mac's programs** (`tests/guest/onekernel.c`). `loader::is_macos()` asks
the system, not the program: Mac Catalyst programs got the iOS kernel's answers on macOS, and
`UIKitSystem` aborted without an audit session, again and again. An iOS program there is told
`hw.machine` `iPad8,6` (`HW_MACHINE`), checked in `tests/host/sysctltest.cpp` alone.

**Done: audit on iOS.** An iOS kernel is built without `CONFIG_AUDIT` (`config_audit` is in
`MASTER.arm64.MacOSX` and `MASTER.x86_64` alone), so in iOS mode `audit`, `auditon`,
`getauid`, `setauid`, `getaudit_addr`, `setaudit_addr`, `auditctl` and
`audit_session_self`/`join`/`port` are its `ENOSYS` stubs (no signal), and a spawn's
`PSPA_AU_SESSION` port action is `EINVAL`; macOS mode keeps the sessions. iOS mode and macOS
mode each follow their own kernel's configuration, never the other's.

**Done: the other options iOS is built without.** Comparing the release option sets of
`MASTER.arm64.iPhoneOS` and `MASTER.arm64.MacOSX`: in iOS mode `identitysvc`
(`CONFIG_EXT_RESOLVER`) and `sendfile` (`SENDFILE`) are `nosys`; `csrctl` (`CONFIG_CSR`) and
`grab_pgo_data` (`PGO`) are `enosys`; `kas_info` and `searchfs` answer `ENOTSUP` and
`quotactl` `EOPNOTSUPP`; and exec leaves the ids alone for a set-ID image (no
`CONFIG_SETUID`), which still taints the process. In macOS mode `kas_info` is the
superuser's (`EPERM` otherwise) and `quotactl` looks the path up and then answers `ENOTSUP`
as a file system without `vfs_quotactl` does (shortcuts, marked: APFS's vfsops are closed).
`sendfile` in macOS mode follows `uipc_syscalls.c`: a regular file open for reading to a
connected stream socket, headers and trailers, the bytes sent written back whatever the
outcome, its argument checks, and `EPIPE` without SIGPIPE (its file part skips `sosend`;
the headers and trailers go by `writev`, which raises it). The transfer is upstream's: a
signal, `SO_SNDTIMEO` or a `dup2` onto either descriptor ends its wait. Test
`tests/guest/sendfile.c`, run in macOS mode by hand (its iOS build checks for `ENOSYS`). `searchfs` in macOS mode takes
XNU's front end (`vfs_syscalls.c`) and has the volume do what `searchfs(2)` says, APFS's
`VNOP_SEARCHFS` being closed: the whole volume walked (the Data volume's firmlinks under
their visible names), matches by name, kind, `FNDRINFO` mask and attribute ranges, packed
as `getattrlist` packs them, `EAGAIN` with a resumable state at `maxmatches`, the time limit
or 200,000 objects, `ENOBUFS` when the first match does not fit; macOS volumes now report
`VOL_CAP_INT_SEARCHFS`. Test `tests/guest/searchfs.c` (macOS mode, by hand). Shortcuts: no
`EBUSY` for a changed volume, `SKIPPACKAGES` not applied, names compared bytewise.

**Done: a local stream's peer that closes with data unread.** Linux gives the other end
`ECONNRESET` (`unix_release_sock`); XNU gives it the end of the stream. Reads of a local
stream or seqpacket socket (`read`, `readv`, `recvfrom`, `recvmsg`, peeks included) now turn
that reset into EOF. sudo reads its child's exec status this way and reported
`unable to execute ...: Connection reset by peer` after `installer` had succeeded (Homebrew's
XQuartz cask in macOS mode). Test: `fixedcalls`.

**Done: the older file calls** (`tests/guest/oldfscalls.c`). `getdirentries` is
`getdirentries64`'s read in the file system's plain records (a 32-bit `d_ino`, 4-byte
aligned); `getdirentries`/`getdirentries64` on anything but a directory are `EINVAL`, as
`getdirentries_common` says (Linux's `ENOTDIR` before). `getdirentriesattr` follows its
front end and `getdirentriesattr(2)`: up to `*count` entries packed as `getattrlist` packs
them, `*newstate`, `*basep` (8 bytes, the start offset) and 1 at the end. `exchangedata`
and `copyfile` make their checks and then answer `ENOTSUP`: APFS has no `VNOP_EXCHANGE` or
`VNOP_COPYFILE`. `revoke` answers its device and owner rules; `acct` and `chroot` are
root's, with `vn_open`'s and `change_dir`'s checks. Shortcuts: `revoke` cuts off no open
descriptor, `acct` writes no records, and `chroot` refuses (`EPERM`) any root but the one
there is, as ikernel has one root for every process.

**Done: the MAC label calls** (`tests/guest/maclabels.c`): `__mac_get_proc`, `_pid`,
`_fd`, `_file`, `_link`, `_mount`, `__mac_set_proc`, `_fd`, `_file`, `_link`, `__mac_execve`,
`__mac_mount` and `__mac_getfsstat` follow `security/mac_base.c`: struct mac's checks
(`m_buflen` 1 to 8192, the string within it), the target's lookup, ENOSYS for a descriptor
that is no vnode, `*` and `?name` read as `""`, a set element `EINVAL` without `/`, vnode
labels `ENOSYS` on iOS (macOS's `CONFIG_MACF_LAZY_VNODE_LABELS` turns them on), and
`__mac_getfsstat`'s one `struct mac` a `statfs`. Shortcut: the label policies are closed,
so none is taken to externalize or internalize an element (a named one is `ENOENT` to read,
`ENOPOLICY` to set); a label on a mount that succeeds is not checked.

**Done: rare calls** (`tests/guest/rarecalls.c`). `disconnectx` is a cancellation point,
then the protocol's `pru_disconnectx`: TCP and UDP of either family take `SAE_ASSOCID_ANY`
or `_ALL` (`EINVAL` else), TCP disconnects, UDP drops its peer (`ENOTCONN` without one;
a private loopback socket's kept peer too), every other protocol `EOPNOTSUPP`.
`vm_pressure_monitor` waits, if asked, for memorystatus's warning level and reports no page
wanted or reclaimed (shortcut: none is counted). `mremap_encrypted` checks its range and
cryptid; app, model and null encryption need FairPlay's crypter, which there is none of
(`ENOTSUP`). `netagent_trigger` answers its uuid checks, then `ENOENT` (no agent
registers). `__nexus_get_opt` and `__channel_get_opt` are `ENODEV` on any open descriptor
(no Skywalk objects). The calls `compiled_out` and `ios_enosys` answer are now named, not
numbered.

**Done: host, clock and processor MIG routines** (`tests/guest/hostmig.c`), as a release
kernel answers them: zone and memory info need `com.apple.private.memoryinfo` (and root for
the full answer) and list no zones (shortcut); zone info by name or largest wants a
debugger, zone logging is off; lock groups are none (shortcut); anonymous memory objects
come from `mach_memory_object_memory_entry(_64)`; boot info is empty; `host_priv_statistics`
is `host_statistics` on the control port; there is no default memory manager to give;
`vm_wire`/`mach_vm_wire` lock the caller's own pages; the UND server is the host's special
port 10; clock attributes are the system clock's 10 ms; arm64 cannot start or stop CPUs;
`host_reboot` fails (shortcut: only launchd's `reboot(2)` ends the system).
`host_create_mach_voucher` by message is the trap's. The user-space-only routines and the
`host_security` and `clock_priv` subsystems, which the kernel does not serve, stay MIG_BAD_ID.

**Done: the rest of the VM MIG routines** (`tests/guest/vmmig.c`). `read_list` copies
each range into new memory at the same page offset, the last non-empty range's result is
the call's; `write` overwrites (`KERN_INVALID_ADDRESS` for a hole, `KERN_PROTECTION_FAILURE`
for a page that cannot be written); `msync` refuses ASYNC with SYNC and a hole only with
`VM_SYNC_CONTIGUOUS` (the reuse hints are not taken: shortcut); `machine_attribute` knows
only `MATTR_CACHE`; `task_wire` is `KERN_NOT_SUPPORTED`; the `vm_debug.c` region and page
info is `KERN_FAILURE` in a release kernel; the 32-bit `vm_region_recurse` narrows the 64-bit
submap info; there is no MTE, so pointer tags are `KERN_FAILURE`. `vm_map_exec_lockdown`
refuses every later executable mapping or protection, and write on an executable one
(`EACCES` from `mmap`/`mprotect`), until exec or in a fork child. `vm_reallocate` checks as
XNU does, grows in place where it can and otherwise copies the pages (shortcut: a shared
source is not shared after). `vm_purgable_control` (trap and message) checks the control,
state and entry; every object still answers as purgeable and nonvolatile (shortcut). Memory
entries: purgeable control only for a `MAP_MEM_PURGABLE` object, access tracking is a debug
kernel's, page counts are the pages written. An error reply is now the RetCode alone, so a
caller's in-out arguments stay as they were, as MIG's.

**Done: sysctls by platform, and the rest of `fcntl`** (`tests/guest/startupsysctl.c`,
`tests/guest/fcntlcmds.c`, and `tests/guest/macosonly.c` in macOS mode by hand). The names a
release iPhone's and a release Mac's kernel do not share come from evaluating the sources'
`#if`s with each `MASTER.arm64.*` configuration: each `kEntries` row says which kernel has it,
and the other answers `ENOENT`, to a write too. Added: macOS's core dump, System V limit and code
signing names, iOS's freezer, secluded memory and phantom cache ones. This hides
`vm.malloc_ranges` from macOS mode and `kern.osproductversioncompat` from iOS. Not there yet:
`kern.procargs`, `net.*.pcblist64`, `debug.iokit_statistics`,
`net.link.generic.system.dlil_input_sanity_check` and `kern.coredump_encryption_key` (macOS).
Every public `fcntl` command has an answer; one XNU does not know is the file system's `ENOTTY`,
or `EBADF` off a file. File leases are macOS's alone. Shortcuts: `F_LOG2PHYS` has the host's
holes but a made-up device address (SELinux gives an app no `FIEMAP`); `F_GETPROTECTIONLEVEL`'s 5 is
a guess.

**Done: the last MIG routines** (`tests/guest/threadmig2.c`), 345 of 345 with an answer.
`thread_create` makes a suspended thread for `thread_set_state` and `thread_resume` (shortcut:
not in another task, and no NEON state before it runs). `thread_suspend2` gives a token that
`thread_resume2`, or its last send right going, takes back (shortcut: only when that right goes
in the thread's own process). `thread_convert_thread_state` copies: states are unsigned here.
`task_dyld_process_info_notify_register`, `_deregister` and the `_get` trap keep up to eight
ports and show them in `dyld_all_image_infos`. A task registers one hardened exception handler,
on an `MPO_EXCEPTION_PORT` port, which its threads adopt. `mach_port_space_info` lists the whole
name table (shortcut: `iin_next` and `iin_hash` are 0). `task_map_kcdata_object_64` and
`arcade_register_new_upcall` are always `KERN_INVALID_ARGUMENT`: no such objects exist here.
With them, `mach_port_type` tells a dead-name or send-possible request, and setting exception
ports refuses an unknown state flavor.

**Done: task state, footprint limit and voucher routines** (`tests/guest/taskmig2.c`).
`task_terminate` of a process is `KERN_FAILURE`; `task_set_info` has no flavor
(`TASK_TRACE_MEMORY_INFO` is `KERN_NOT_SUPPORTED`). `task_get_state` gives an empty
`ARM_DEBUG_STATE64`; `task_set_state` takes one that enables nothing (shortcut: one that does
is `KERN_NOT_SUPPORTED` where XNU keeps it). `task_set_phys_footprint_limit` is root's and
exchanges the limit (shortcut: kept, not enforced). A task has no voucher, as in XNU: get is
null, set succeeds, swap is `KERN_NOT_SUPPORTED`. `mach_voucher_extract_attr_content`,
`_attr_recipe` and `_all_attr_recipes` give the bank attribute, the only one kept.

**Done: thread_act routines** (`tests/guest/threadmig.c`). `thread_set_state` (and
`act_set_state`, `act_get_state`, which refuse the caller's own thread) writes
`ARM_THREAD_STATE64`, the unified `ARM_THREAD_STATE` or `ARM_NEON_STATE64` into a thread of
this process, stopping another thread meanwhile; only the condition flags of `cpsr` are
taken. `thread_get_special_port` gives the thread's port (shortcut: the read and inspect
flavors are that control port too); `thread_set_special_port` is `KERN_NO_ACCESS` for
`THREAD_KERNEL_PORT` without `CSR_ALLOW_KERNEL_DEBUGGER`; `thread_raise_exception` is a
Rosetta routine: `MIG_BAD_ID` on iOS, `KERN_FAILURE` on macOS (nothing is translated).
`thread_abort` and `_safely` check the thread (shortcut: its wait is not interrupted).
A thread in `sigreturn`, which changes every register, counts as stopped only once it has
(`tests/guest/sigstate.c`): before, a register change made meanwhile was lost and
`thread_get_state` could answer half of each. `thread_set_state` waits for a call that still
runs, as XNU's `thread_stop` does, and every suspender waits, not the first alone.

A signal that finds a thread in the fast system call trampoline puts it back at its call first
(`loader::leave_svc_trampoline`, `tests/guest/sigcall.c`): before, a call the handler made
replaced the interrupted one's number, and a `read` ran as the handler's `write` (755 of 50
million calls under a storm of signals, now none).

Android denies apps hard links. `path::link_fallback` gives a file a second name in its own folder
itself, with one inode and a link count of 2 (`path.h link_body`, `tests/guest/hardlink.c`; `shlock`,
and with it Terminal's saved sessions). shortcut: two names, one folder; an inode table if a program
needs more.

What `ifconfig` and `configd` set of lo0 and en0 is kept for every process (`kernel/if_settings.cpp`,
`tests/guest/ifsettings.c`): flags, MTU, metric, description, throttle, log level, link quality,
QoS and L4S modes, network signature, NAT64 prefixes and the on/off settings, with XNU's privileges
and errors, and the link events of those that have one. Event sockets hear them without the Wi-Fi
bridge too. Shortcuts: an interface that is down only says so, as its traffic is Android's; with the
Wi-Fi bridge on `wifi.cpp` still accepts en0's flags and addresses without keeping them; there are no
cloners, so `ifconfig bridge0 create` is EINVAL. Not there: the link address, multicast membership
by request.

Addresses are added to lo0 and en0 and removed again (`kernel/if_address.cpp`,
`tests/guest/ifaddress.c`), IPv4's and IPv6's, with XNU's checks, their events and the interface
lists; lo0 has `::1` and `fe80::1` too. The guest's programs reach each other at an added address:
one of 127/8 is the host's already (and cannot be bound before it is added, as on XNU), for any
other a 127.254.1.n stands, or for an IPv6 one `::ffff:127.254.2.n`, which sockets never show. A
client that chose no address comes from the one it reaches, as on XNU. Shortcuts: an address Android
gave en0 can be neither changed nor removed (EOPNOTSUPP); nothing outside the guest reaches an added
one; at an IPv6 one a client finds a server on 0.0.0.0 too, but none on `::` with `IPV6_V6ONLY`; a
socket with a port and no address connects from 127.0.0.1; 64 addresses of each family an interface.

Routing sockets hear of those (`kernel/route_socket.cpp`, `tests/guest/routemsg.c`), so
`route monitor` follows them: `RTM_NEWADDR` and `RTM_DELADDR`, `RTM_ADD` and `RTM_DELETE` of the
address's own route and its prefix's, with XNU's bytes, order and filter by family; `RTM_IFINFO` when
an interface goes up or down or has another MTU; the answers to each other's requests; and en0's IPv4
address when Android changes it. `RTM_GET` (`route get`, `tests/guest/routeget.c`) answers with the
route XNU's `rt_lookup_common` finds among those it and configd have for the phone's addresses and
gateways, by mask, scope and family, with its errors. Shortcuts: routes are Android's, so a request
to add, change or delete one is acknowledged as it came; a host met on the link matches its
subnet's route, not one of its own; no message of Android's IPv6 addresses or of multicast
memberships; an IPv6 prefix's route goes with its last address, not a moment later, and stays silent
when that address expires; 128 routing sockets.

`netstat -rn` lists those same routes: `NET_RT_DUMP`, `NET_RT_DUMP2`, `NET_RT_FLAGS` and
`NET_RT_FLAGS_PRIV` give each with its addresses, in the order XNU walks its table. Not kept: a
route's use, its reference count and when it expires.

`ping6` works, to the guest's own addresses and out: `ICMP6_FILTER`, `IPV6_USE_MIN_MTU` as a control
message, and `IPV6_RECVPATHMTU`. The host gives an app echo replies alone, so the filter decides only
whether those pass. Shortcuts: `::1` stands for an added address pinged, which `getsockname`,
`getpeername` and `IPV6_PKTINFO` show (the answer's sender is right); node information queries
(`ping6 -w`) and lo0's multicast (`ff02::1%lo0`) are the host's to refuse.

`netstat -s`, `-m`, `-i` and `-a` of both systems run to their end (`tests/guest/netstats.c`): the
statistics of each protocol have XNU's sizes, names and numbers, and are 0, as Android shows an app
none of the host's counters; there are no network buffers, but their classes; the interface MIB has
its supplemental parts; `net.local.{stream,dgram}.pcblist_n` and `net.route.pcblist` list the
guest's sockets (shortcut: a peer is told by its name alone). Not there: `net.link.droptap.drop_stats`
(newer than these sources), `kern.ipc.mb_tag_stats`, the multicast nodes (`net.inet.igmp.ifinfo`,
`net.inet6.mld.ifinfo`, `mcast.filters`). `getsockname` of a local socket bound through a symlink
gives the real path, XNU's the one given to `bind`.

A pty's mode is kept beside its owner (0620 until its owner changes it, `tests/guest/ttyioctl.c`),
Seatbelt patterns may have groups, and `mkdir`, `mknod`, `mkfifo` and `clonefile` say `EEXIST`
before the policy or a read-only volume is asked. Homebrew's post-install steps need all three.

**Done: task routines of the release kernel** (`tests/guest/taskmig.c`). The dyld
registration routines succeed as `kdebug_trace_dyld` does while kdebug does not trace dyld
(`KERN_INVALID_ADDRESS` for no infos); the shared-cache one wants the caller's own task;
`task_get_dyld_image_infos`, `_set_dyld_state`, `_get_process_state` and the routines only
DEVELOPMENT/DEBUG kernels have (`task_test_sync_upcall`, `_async_upcall_propagation`,
`task_set_corpse_forking_behavior`) are `KERN_NOT_SUPPORTED`. `task_inspect` answers
`TASK_INSPECT_BASIC_COUNTS` (shortcut: instructions and cycles 0, no PMU). The exc-guard
behavior is kept per task, inherited by fork and reset by exec to
`task_set_exc_guard_default`'s (launchd `MP_CORPSE | VM_FATAL`, a platform binary all fatal,
other code none; shortcut: the platform-restrictions entitlements are not read), and a set
may only upgrade it (`KERN_DENIED`).

**Done: port space routines** (`tests/guest/portmig.c`). `mach_port_allocate_name`,
`_qos` and `_full` make a receive right or port set at the name asked (`KERN_NAME_EXISTS`
where one is) or at one picked, with XNU's order of checks (a name given to `_qos`, a proto
port, prealloc only for a receive right and taken back); a dead name takes any name.
A name may be of any generation and keeps it; an entry in use under another generation's
name is `KERN_FAILURE`. `set_mscount`, `set_seqno` and `get_srights` work on a receive right
(`KERN_INVALID_NAME` / `KERN_INVALID_RIGHT` as `ipc_port_translate_receive` answers);
`dnrequest_info` checks the right and counts no requests (shortcut); `task_set_port_space`
succeeds on a task. `mach_port_guard_with_flags` and `mach_port_swap_guard` keep the
guard in the port's context, as the guard traps do (shortcut: no strict guard, flags not
kept); `mach_port_get_set_status` lists a port set's members; `mach_port_kobject` and
`_kobject_description` give `ipc_info_object_type_t` for this task's names with address 0 and
an empty description, as a release kernel does (shortcut: no description; another task's
names are `IPC_OTYPE_UNKNOWN`); `mach_port_get_service_port_info` answers
`KERN_INVALID_CAPABILITY` (shortcut: no port carries a service label);
`mach_port_special_reply_port_reset_link` is `KERN_NOT_SUPPORTED` (DEVELOPMENT/DEBUG only).

**Done: the dyld shared-region calls** (`tests/guest/rarecalls.c`).
`shared_region_map_and_slide_2_np` makes XNU's count, copyin and per-file checks; the
cache is mapped at exec here, so a valid request ends as XNU's does on a mapped region
(`KERN_FAILURE`: `EINVAL`). `map_with_linking_np` is `EINVAL`, as every failure of it is:
there is no dyld pager (shortcut), and dyld links those pages itself.

**Done: NECP policy sessions** (`tests/guest/necpsession.c`). `necp_session_open` needs a
platform binary and root or `com.apple.private.necp.policies` (`EACCES`), and gives a
close-on-exec, close-on-fork descriptor whose state lives in a memfd, so duplicates share
it. `necp_session_action` answers all 18 actions: policies are added with XNU's TLV and
result checks, ordered, got, listed, deleted and applied; priority, lock, domain filters
and tries are kept. A client descriptor is `EINVAL`, any other `ENODEV`.
`necp_match_policy` checks its buffers and answers the routing table: no policy result and
the default route's interface. Shortcuts: no policy is enforced, `POLICY_DUMP_ALL` lists
no kernel policy, conditions are checked only for size and the default condition, filter
and trie ids are per session.

**Open: `openlock` is intermittent on a loaded phone.** While a macOS session ran beside
it, it failed at `redirect_last_slot` (line 606, before this work too: `68ce777`) or died of
SIGPIPE in `independent_close`; with the same build it later passed every run. The SIGPIPE
came from this process (`si_pid` its own) and was taken where `threads::start` restores the
signal mask after `pthread_create`: Linux sends an EPIPE's SIGPIPE to the whole thread group,
so a write that fails while the writer blocks it lands on another thread, where XNU would
signal the writer alone. The write itself was not found. Tests: `fixedcalls`,
`spawnpolicy`, `auditsession` (its sessions in macOS mode). Not boot-tested.

Syscalls: SysV IPC is done (below). fcntl: `F_LOG2PHYS*`, `F_CHKCLEAN`, `F_GETPROTECTIONLEVEL`,
`F_GETSIGSINFO` (dyld, check its use), `F_SETLEASE`/`F_GETLEASE`, `F_TRANSFEREXTENTS`.
AIO completion by kevent: XNU's `aio_*` accept `SIGEV_KEVENT` (4) and post an
`EVFILT_AIO` event to the given kqueue (`kern_aio.c`); a knote user space registers itself
gets `EPERM`. `kernel/bsd_aio.cpp` rejects `SIGEV_KEVENT` with `EINVAL`.

### dyld paths that fall back on their own

`__map_with_linking_np` (dyld links in-process when it fails), `mremap_encrypted`
(FairPlay, out of scope: answer XNU's errno), `shared_region_map_and_slide_2_np` (check
whether the firmware's dyld reaches it, or `kernel/loader` covers the shared region),
and the `task_register_dyld_*` / `task_dyld_process_info_notify_*` routines that dyld
calls through its syscall table (they feed debuggers and `dyld_process_info`; read what
dyld does on failure before deciding).

### Behavior audits (handlers exist, answers to check)

- Done: **`setgroups`/`initgroups`** as `setgroups_internal`: `EPERM` unless the process is
  root, the list kept as given with its first entry the egid (`{0}` when empty), a change
  taints the process; `getgroups` refuses a negative size; `kern.proc`'s `e_ucred` carries
  the whole list. Test: `groups`, `proccredtest`.
- Done: **`posix_spawn` credentials and exception ports**: `POSIX_SPAWN_RESETIDS` (every id
  the real one, one group) and `posix_spawnattr_set_{uid,gid,groups}_np` (gid, groups, uid,
  in XNU's order, with its `ERANGE`/`EPERM`/`EINVAL`/`ENOTSUP`), and the `PSPA_EXCEPTION` port
  action. Test: `spawncred`, `proccredtest`.
- Done: **`posix_spawn` jetsam, `PCONTROL` and role**: `psa_pcontrol` sets the process
  control state (shown in `pbi_flags`/`pbsi_flags`, set again by `PROC_SELFSET_PCONTROL`, which
  refuses past `P_PCMAX` and other pids), `posix_spawnattr_setjetsam_ext` the band (XNU's
  reading of -1, the kernel's bands and past 210), the active/inactive limits with their fatal
  bits (default when not given, `HIWATER_BACKGROUND`) and the relaunch behavior,
  `psa_darwin_role` the task role. `memorystatus_control` answers `GET_PRIORITY_LIST`(`_V2`)
  for one pid or all, and `GET_MEMLIMIT_PROPERTIES`; `SET_PRIORITY_PROPERTIES` keeps the user
  data and refuses bands XNU refuses. Limits are reported, not enforced (footprint here is
  RSS). Test: `spawnpolicy`, `procpathtest`.
- Done: **`posix_spawn` port actions** are copied in and checked before anything else, as
  XNU does: `EINVAL` for fewer bytes than one action, more than a 16 KB page, a `pspa_count`
  that disagrees with the size, a type past `PSPA_PTRAUTH_TASK_PORT`, and more than 14
  exception, 128 watch, 3 registered or 1 PAC task port actions. Test: `spawnpolicy`.
- **Done: `posix_spawn` defaults and port rights.** Every new process (spawn or fork) starts
  in `JETSAM_PRIORITY_DEFAULT` (180) as `forkproc` puts it, until `JETSAM_SET` or
  `memorystatus_control` moves it; a port action naming a valid port the caller holds no send
  right for (a receive right alone, a name not in its space) is `EINVAL`, as
  `ipc_typed_port_copyin_send` refuses it. Test: `spawnpolicy`.
- **`posix_spawn`**, still open: QoS clamp and thread limit (not kept), RunningBoard
  assertions for the active state, `POSIX_CRED_LOGIN` (no login name is kept). `SETSCHEDPARAM`/`SETSCHEDULER` are
  ignored as XNU ignores them; `DISABLE_ASLR`/`RESLIDE`/`HIGH_BITS_ASLR` cannot be honored on
  the host's mappings.
- Done: **`hw.optional.*`** checked by hand against `kern_mib.c` and `arm_features.inc`: every
  RELEASE arm64 name answers; `hw.optional.floatingpoint` (always 1) was the one missing.
  Test: `armcaps`.

## Firmware census (iOS 27, closed code)

There is no source for iOS 27, launchd, libxpc, Sandbox or AMFI, so read what the firmware
itself asks for. A new `fw/kernel_census.py`, run on the prepared shared cache:

1. Every quoted sysctl name in the cache's C strings, against `kernel/bsd_sysctl.cpp`.
2. Every MIG `msgh_id` the client stubs in `libsystem_kernel` send (the routines user
   space can reach), against the handled set.
3. Per image, the `libsystem_kernel` exports it imports: which programs and frameworks
   call which syscall wrappers. launchd, xpcproxy, SpringBoard, backboardd and
   runningboardd first.
4. The syscall numbers in `libsystem_kernel`'s `svc #0x80` stubs, to catch iOS 27 syscalls
   26.5 lacks (as `pipe2` and `dup3` were).

**First run** (`python3 fw/kernel_census.py CACHE_DIR`, 24B156): 458 BSD numbers and 64 Mach
trap numbers in `svc #0x80` stubs. iOS 27 holes in 26.5's BSD table: 0 (indirect), 214, 215,
246, 247, 249, 352, 519; in the Mach trap table: 3, 4, 108. These are the first Tier 2 items:
find what each stub's caller is. 529 sysctl-shaped strings, 446 not found as literals in
`kernel/` (generated families such as `hw.optional.arm.FEAT_*` count as missing, so the list
is leads, not gaps).

Then boot with `--log missing` and compare: the census says what can be asked, the log what
is asked during boot.

**launchd** in particular: its kernel interface is the bootstrap and special ports, posix_spawn
attributes (above), `memorystatus_control`, coalitions, personas, `proc_info`,
`kevent` `NOTE_EXIT_DETAIL`, audit sessions, `reboot` and `host_reboot` (MIG 401, missing;
libdarwin includes its header), and `csops`. Check each against XNU with the census
and the boot log.

## XNU's own test suite

`work/src/xnu/tests` has 868 C and Objective-C tests (ipc, vm, vfs, signals, workq,
memorystatus, sched, kevent, ulock, spawn, ...), the best available statement of what XNU
does. They use `<darwintest.h>`, which Apple does not publish. Plan: a clean-room
`darwintest.h` (GPL, our own: `T_DECL`, `T_ASSERT_*`, `T_EXPECT_*`, `T_LOG`, `T_META_*`), build
the tests for arm64e iOS on a Mac with the SDK, push them to `files/dev/`, and run them under
ikernel. The tests stay in `work/` (APSL, never committed); a failing test becomes a
guest or ABI test of our own that pins the behavior. Start with `tests/signals`,
`tests/ipc`, `tests/vfs`, `tests/workq` and the ulock and kevent tests.

## Phase 0: finish the WIP commit `bf85241`

Checked against xnu 26.5 already: `waitid` argument validation matches `kern_exit.c`;
`gettimeofday`'s `uint32_t` seconds cast matches `kern_time.c`;
`mach_vm_reclaim_update_kernel_accounting_trap` has 3 arguments in `syscall_sw.c`.

Done: `settimeofday` now checks the entitlement, then Seatbelt's `system-set-time`, and
normalizes `usec` like `timeval_fixusec`. Root is still required on iOS, standing in for the
closed platform policy.

Still to check or fix, each against the cited source:

| Item | Concern | Reference |
|---|---|---|
| `semaphore_wait` and `semaphore_signal_thread` | New `waiting_on` field on thread ports. A waiter with a thread key no longer returns `KERN_ABORTED` when interrupted (`!thread_key && interrupted`), and every Mach semaphore wait passes a key. Confirm or fix the signal-interruption semantics. | `osfmk/kern/sync_sema.c` |
| `clock_sleep_trap` | Error order, the `KERN_ABORTED` path, and which clock `TIME_RELATIVE` uses. | `osfmk/kern/clock_oldops.c` |
| `mach_voucher_extract_attr_recipe_trap` | The hard-coded "Bank Context" text and size limits. | `osfmk/ipc/ipc_voucher.c`, `osfmk/bank/bank.c` |
| `setprivexec` | A function-static flag: inherited across fork, never reset at exec. Check what XNU does at exec. | `bsd/kern/kern_prot.c`, `kern_exec.c` |
| `debug_control_port_for_pid` | Only answers for the caller itself. Check XNU's permission rules. | `osfmk/kern/task.c`, `bsd/kern/kern_proc.c` |
| `psynch_rw_upgrade`, `_downgrade`, `_unlock2`, `_longrdlock`, `_yieldwrlock` | Answers taken from the pthread shims; confirm against the current kext. | `bsd/pthread/pthread_shims.c`, libpthread `kern/` |
| `macx_swapon` and the other `macx_*` traps | Return BSD `ENOTSUP` through a Mach trap; confirm. | `bsd/vm/dp_backing_file.c` |
| Seatbelt | See Phase 2. The WIP enforces only `sandbox-exec -p` on a macOS guest. | |

Then **run on the device**: `tests/guest/bootfixes.c`, `clock_traps.rb`, `seatbelt.rb` (macOS
guest with portable Ruby), `scripts/test-abi.sh`, and the full `scripts/test-host.sh`.
Last, turn `bf85241` into topic commits with real messages and sign-off. It is already
pushed (the fork's `main` and this branch), so **ask the user before rewriting history**;
otherwise add follow-up commits.

## Phase 1: blocker-first loop (repeat per program)

1. Pick a real program that should run: portable Ruby, Python, git, Homebrew bottles
   (`brew` itself), the firmware's own `system_cmds` and `file_cmds` tools, a shell
   running a test suite (Ruby's `make test-all`, Python's `-m test`).
2. Run it with `scripts/run.sh --log missing,trap ...` (`docs/development.md`) and collect
   every `kMissing` line and every errno the program reports.
3. For each: read the XNU source, write the handler or fix the answer, and add a guest or
   ABI test that pins XNU's behavior (`tests/abi/README.md`; record on a real Mac or
   iPhone where possible).
4. Rerun until the program's own test suite passes, or fails only on things out of scope.

## Phase 2: Seatbelt and MAC

- **Hook coverage.** List every MAC hook a policy can deny in
  `security/mac_framework.h` (`mac_vnode_check_*`, `mac_socket_check_*`,
  `mac_proc_check_*`, `mac_iokit_check_*`, `mac_file_check_*`, `mac_system_check_*`, and so on).
  Map each to the ikernel call site that must ask `sandbox::` and the SBPL operation
  name. Today only open, stat, the fd operations, `mmap`, `exec` and some socket calls ask.
- **Profiles.** Add `sandbox-exec -f FILE` and `-n NAME` (Homebrew uses `-f`), and
  `sandbox_init` with named profiles read from the firmware at runtime. Keep rejecting
  clauses the evaluator does not understand (`ENOTSUP`), so nothing runs less restricted
  than it asked.
- **Performance.** `sandbox::check_profile` re-parses another process's profile on every
  query (launchd asks on each bootstrap lookup). Cache it by process generation.
- **iOS containers.** The app container profile is compiled into the closed kext.
  Approximate it with the existing container rules; match observed `sandbox_check`
  answers from a real iPhone, not guesses.
- **`__mac_syscall`.** The WIP now returns `ENOPOLICY` for unknown policies, as
  `security/mac_base.c` does. Check every `Sandbox`, `AMFI` and `Quarantine` call number
  the firmware's libraries make against the xnu 26.5 call tables.

## Phase 3: interfaces with no handler

Totals against xnu-12377.121.6 (`docs/xnu-coverage.md`):

| Interface | Handled | Missing |
|---|---|---|
| BSD syscalls | 377 of 455 | 78 |
| Mach traps | 62 of 62 | 0 |
| MIG routines (served by the kernel) | 204 of 345 | 141 |
| fcntl commands | 62 of 84 | 22 (a few are flags, not commands) |
| proc_info flavors (public, private) | 29 of 31, 32 of 43 | 2, 11 |
| memorystatus_control commands | 23 of 39 | 16 |
| ulock operations | 5 of 11 | 6 (most are debug-only) |
| task_info, thread_info, host_info flavors | 24 of 30, 6 of 7, 9 of 10 | 6, 1, 1 |
| kevent filters, csops operations | 11 of 13, 17 of 18 | 2, 1 |
| sysctl names (x86 and `debug.*` left out) | 125 of 2471 | 2346, mostly `net.*` and `vm.*` internals |
| ioctl requests (by name) | 184 of 640 | 456; some are served by number with no name beside it |

Found while building the report, worth doing early:

- **`kernel/gen/mig_names.inc` is older than xnu 26.5,** while `trap_names.inc` is newer
  (it has iOS 27's `pipe2` and `dup3`). 26.5 adds `thread_suspend2`, `thread_resume2`,
  `vm_reallocate`, `mach_vm_reallocate` and `mach_memory_info_redacted`, and drops
  `processor_set_threads` and `processor_set_stack_usage`. Done: regenerated with
  `tools/gen_mig_names.py`. The five new routines still answer `MIG_BAD_ID`, as an older
  kernel would. No library in the open sources calls them, so implement them only once
  the firmware is shown to (`thread_suspend2` hands out a send right to a resume port, and
  dropping it resumes the thread; `mach_vm_reallocate` moves a range in place).
- **ulock (done):** rewritten after `bsd/kern/sys_ulock.c`: flag masks, `EDOM`,
  `EOWNERDEAD`, `ENOENT`, `EALREADY`, `ULF_DEADLINE`, `ULF_WAKE_THREAD`, and the
  remaining-waiter return value. `UL_COMPARE_AND_WAIT64` was already handled; the coverage
  tool had missed it. Device test: `tests/guest/threadsig.c`.
- **fcntl (done):** `F_GETOWN`/`F_SETOWN`, `F_PREALLOCATE`, `F_SETSIZE`, `F_FLUSH_DATA`,
  `F_GETLKPID`, `F_NOCACHE_EXT`, `F_NODIRECT`, `F_SINGLE_WRITER`, `F_GLOBAL_NOCACHE`.
  Device test: `tests/guest/fcntlcmds.c`. The rest and the private commands are done below.
- **MIG:** `host_kernel_version`, `mach_zone_info` and the `mach_memory_info` family (used
  by `zprint`, `vmmap` and `footprint`), `processor_info`, `clock_get_attributes`,
  `thread_abort`, `thread_get_special_port_from_user`, `mach_port_names` and
  `mach_port_space_info_from_user` (used by `lsmp`). For debuggers and crash tools:
  `mach_vm_write`, `mach_vm_read_list`, `mach_vm_page_info`, `mach_vm_page_range_query`,
  `task_get_state`/`task_set_state`, `thread_abort`, `thread_abort_safely` and
  `task_generate_corpse`. The 32-bit-era `vm_map` subsystem (`vm_read`, `vm_region`, and so on)
  is still called (see Tier 1): answer it like the `mach_vm_*` twins.

The 81 BSD syscalls, grouped, most likely blockers first:

1. **Threads and signals:** `vfork`. Done: `__pthread_markcancel`, `__pthread_canceled`,
   `__disable_threadsignal`, and cancellation points (every syscall with a `_nocancel` twin).
   `__pthread_kill` and `__sigwait` were stubs that answered success; they now deliver and
   consume signals as `bsd/kern/kern_sig.c` does.
2. **Old filesystem calls still used by Unix tools:** `getdirentries`, `getdirentriesattr`,
   `exchangedata`, `searchfs`, `copyfile`, `delete`, `undelete`, `revoke`, `chroot`,
   `fhopen`, `getfh`, `fs_snapshot`, `__mac_getfsstat`, `__mac_mount`, `quotactl`, `acct`.
3. **SysV IPC:** `sem*`, `msg*`, `shm*`, `semsys`, `msgsys`, `shmsys`. Done, on the shared
   arena: Android apps cannot use host SysV IPC (SELinux).
4. **Time:** `adjtime`, `ntp_adjtime`, `ntp_gettime`, `__mach_bridge_remote_time`.
5. **Memory:** `mlockall`, `munlockall`, `vm_pressure_monitor`, `mremap_encrypted`,
   `map_with_linking_np`, `shared_region_map_and_slide_2_np` (check whether dyld reaches
   it or the loader covers it).
6. **MAC labels:** `__mac_get_*`, `__mac_set_*`, `__mac_execve`. Answer what XNU answers
   when no policy keeps labels.
7. **Networking:** `disconnectx`, `peeloff`, `socket_delegate`, `necp_match_policy`,
   `necp_session_open`, `necp_session_action`, `netagent_trigger`, `__nexus_get_opt`,
   `__channel_get_opt`, `net_qos_guideline`.
8. **Rest:** `audit`, `auditctl`, `proc_trace_log`, `oslog_coproc*`, `panic_with_data`,
   `tracker_action`, `pid_hibernate`, `swapon`, `nfssvc`, `pivot_root`, `graftdmg`,
   `ungraftdmg`. Usually a correct errno is enough.

Stubs to revisit (they answer success without doing the work): `minherit`, `mlock`,
`munlock`, `workq_open`, `kdebug_trace*`, `macx_triggers`.

Done: the multiplexed calls' tables. `proc_info` answers every public and private flavor and
call, with XNU's order of checks (flavor, buffer size, process), pid 0 as the kernel, file
ports, how a child ended (`terminate_with_payload` and `abort_with_payload` leave their
reason), kqueue contents and signals by audit token (`tests/guest/procinfo.c`).
`memorystatus_control` asks for root or the entitlement, keeps limits, managed and freezable
states and lenient mode, and refuses what a release kernel does; before, unknown commands
succeeded (`tests/guest/memstat.c`). The band itself, assertions and the manager are upstream's
`MemoryStatus`, by which it ends idle processes. `DIRTYCONTROL` keeps what a daemon says of itself: tracked, may
exit when idle, launching, dirty (`proc::dirty_control`, `tests/guest/procinfo.c`). Pid 1 ends the
clean ones after XNU's 10 s when Android is about to kill for memory (`proc::host_tight`), and one at
work goes last, once memory is critical (upstream's `DirtyState`, `tests/guest/dirtytrack.c`). Gaps:
`proc_terminate` does not ask it, and `SHUTDOWN_ON_CLEAN` ends nothing.
On a Mac whose host is about to kill for memory (`host_tight`), daemons that are not busy go from
17% available on an 8 GB phone, not 9%, and programs start 200 ms apart (`start_slot`); XNU has
neither, macOS being built without jetsam.
`SIGEV_KEVENT` tells a kqueue of a finished aio request,
and filters XNU refuses are refused (`tests/guest/kqaio.c`). `csops` has
`CS_OPS_CDHASH_WITH_INFO`. `host_statistics` had been answering with `host_info`'s flavors, so
`HOST_LOAD_INFO` and `HOST_CPU_LOAD_INFO` were wrong; both now follow `host.c`, with
`vm.loadavg` (`tests/guest/hoststats.c`).

Shortcuts in it: another process's kqueues and workqueue read as empty, exit payloads and
reason strings are not kept, kill counts and expired-task
statistics are zero.

`EVFILT_VNODE` (what `DISPATCH_SOURCE_TYPE_VNODE` watches files with) reports writes, growth,
attributes, links, renames and deletions of files and directories, from every process, with the
notes `kpi_vfs.c` posts; `EVFILT_READ` and `EVFILT_WRITE` work on regular files, and refuse a
directory (`tests/guest/vnwatch.c`). The changes come from one host inotify instance a process.
Shortcuts in it: a file renamed over also reports `NOTE_LINK`, a truncation also `NOTE_WRITE`,
a write through `mmap` nothing, `NOTE_FUNLOCK` reaches only the unlocking process, and
`NOTE_REVOKE` is never posted. Android allows a user 128 inotify instances: a process past
that has its notes registered and quiet (`kernel/kevent.cpp` logs it).

Every filter now answers as XNU's (`tests/guest/kqexcept.c`, `keventidletest`). `EVFILT_EXCEPT`
is `EVFILT_READ` for sockets alone, and `NOTE_OOB` has either fire for out-of-band data;
`EVFILT_NW_CHANNEL` refuses every descriptor, as none here is a Skywalk channel. `EVFILT_FS`
tells every process of a disk image's volume mounted or unmounted (`proc::fs_changed`). Gaps:
the free space notes (`VQ_LOWDISK` and the like) are APFS's own, which has no source, and are
not posted; a `mount` that is only pretended posts nothing; the count of bytes past the
out-of-band mark is 0 until the reader is at it.

`NOTE_LOWAT` holds a read or write note on a pipe or a socket until there is that much, held to
the buffer's size (`tests/guest/kqlowat.c`, `kevent::below_mark`), and a pipe's write note tells
the room there is. Gaps: any datagram wakes its reader, as Linux tells the size of the first one
alone; a socket's read mark stops at half of XNU's most; more room to write is looked for every
20 ms, as Linux does not tell of it.

The event for a TCP connection that ended tells its error: `fflags` of `EVFILT_READ` and
`EVFILT_WRITE`, `data` of `EVFILT_SOCK` (`tests/guest/kqsockerr.c`, `trap::socket_event_error`).
Linux tells an error once, so it is kept for the program's next read, connect or `SO_ERROR`. Gaps:
another process that shares the socket reads the end of the stream in its place. A write on such a
connection is `EPIPE` and leaves the error too (`trap::ended_socket_write`), and `SO_NOSIGPIPE` is
kept: off at first, a socket's own or its listener's, and it goes with a stream passed to another
process (`trap::adopt_socket`). `send`, `sendmsg` and `sendmsg_x` send `SIGPIPE` too, but for that
option and `MSG_NOSIGNAL`, and are `ENOTCONN` on a TCP socket never connected
(`trap::never_connected`). Gaps: a write that finds a reset which came after the peer's `FIN` leaves
no error; `write` on a TCP socket never connected is `EPIPE` with Linux's own `SIGPIPE`; a write or
send on one still connecting is `EAGAIN`, XNU's `ENOTCONN`; a datagram socket loses the option when
passed.

The interface requests `ifconfig` and `configd` make answer for lo0 and en0 as a new interface does
(`tests/guest/ifioctl.c`, `net_ioctl`): settings nothing changed are 0, there are no agents, NAT64
prefixes or network signature, and what neither interface has is `EOPNOTSUPP`, as is a request no
interface knows (it was `ENOTTY`; configd's source tells neither from other failures). Settings are
root's to change, `EPERM` for others. Not answered:
`SIOCGIFLINKPARAMS`, `SIOCGIFQUEUESTATS`, `SIOCGIFNEXUS`, `SIOCGIFLLADDR`, `SIOCGIFOPPORTUNISTIC`,
`SIOCGIFGETRTREFCNT`, network agents' data.

`kill(2)` asks `cansignal` (`proc::may_signal` answers it for the other calls that signal): init
is refused even to root, others need a matching user, and `SIGCONT` passes within a session. A
group or a broadcast (-1, once a stub) reaches the processes the caller may signal, with
`killpg1`'s `EPERM` or `ESRCH` when there are none, and a zombie is a success
(`tests/guest/killperm.c`). A Seatbelt profile's `signal` rule is asked for any process but the
caller; a rule with a `(target ...)` filter is not understood, so its profile is refused.

**Done: the numbers Apple's programs ask for** (`tests/guest/sysctlnumbers.c`): scanning both
systems' programs and shared caches for sysctl names found 330 that XNU has and this kernel did not
answer. 218 names were added, their neighbours among them: the TCP tunables, `kern.aio*`, the compressor's counts, `hw.cachesize`,
`machdep.cpu.*_count`, `vfs.generic.nfs.server.*` (macOS), a process's own switches
(`vfs.nspace.prevent_materialization`, which `ls` and `du` set) and what `launchd` leaves for others
(`kern.iossupportversion`, `kern.userspacereboot*`). They are `num()` rows of
`kernel/bsd_sysctl.cpp`, kept in memory every process shares, and they refuse a write as XNU does:
`EPERM` for a read-only name, another user or a missing entitlement, `EINVAL` or `ERANGE` out of
range. Older rows still accept any write and ignore it. Defaults come from the published source;
about 50 names (`net.inet.tcp.rbbr_*`, `vm.compressor.swapper.wakeups.*`, ...) are only in the shipped
kernel, so they stay unanswered. Shortcut: a tunable is kept, while Android's kernel does the work
its own way. Left: `kern.skywalk.*` lists, `net.aop.*`, `kern.memacct`, live vnode counts, `kern.procname`,
the wake, boot and shutdown reasons, and netstat's `igmp`, `mld` and `mcast` lists.

**Done: `vfs.generic`** (`tests/guest/vfsgeneric.c`; `vfs_generic` in `kernel/bsd_fs.cpp`): the file
systems a kernel has, by number (`maxtypenum`, `conf`: `lsvfs`, `df -T`, `getvfsbyname`), and the
mounted ones by fsid (`vfsidlist`, `ctlbyfsid`: `umount`, `KernelEventAgent`), with `noremotehang`.
An iPhone's are devfs, routefs, bindfs and apfs, a Mac's devfs, nullfs and apfs. `ctlbyfsid` does
both statfs forms and the unmount, which ejects a disk image's volume as `unmount(2)` does; like XNU
it is root's alone, and finds no root volume. Shortcuts: `VFS_CTL_QUERY` of an apfs volume, whose
driver is not published, always finds nothing wrong; hfs, msdos, autofs and smbfs, which a Mac
loads as drivers, are not listed; `vfs.<file system>` nodes (`vfs_sysctl_node`) are not there.

**Done: macOS's System V IPC** (`tests/guest/sysvipc.c`; `kernel/sysv_ipc.cpp`, with the semaphores
of `kernel/sysv_sem.cpp`): shared memory and message queues beside the semaphores that were there,
the calls that take the others by number (`shmsys`, `msgsys`, `semsys`), `kern.sysv.shm*` with
its writes, and `kern.sysv.ipcs.*`, which `ipcs` reads. An iPhone's kernel has none of it: `SIGSYS`
and `ENOENT`, as before. A segment is a file of this boot's, shared by who attaches it; a fork is
attached as its parent is, an exec and an end let go. `semop` now takes at most 5 operations, as
XNU's does, and `IPC_STAT` of a semaphore set shows `SEM_ALLOC` in the mode. Shortcuts: at most 256
segments and 1024 attachments, whatever `shmmni` and `shmseg` are raised to; 128 semaphore sets of
64, and `kern.sysv.sem*` cannot be changed; no `ipc-sysv-*` Seatbelt rule is asked.

**Done: sysctl groups** (`tests/guest/sysctlgroups.c`): every name has a number for each of its
parts, so a group (`kern.sysv`, `vfs.generic`, `hw`) has one too: `sysctl.name2oid`, `sysctl.name`
and `sysctl.oidfmt` answer for it, and `sysctl.next` walks what is under it, which is how `sysctl`
lists a group and `sysctl -a` everything. The numbers are XNU's where its headers give one; the
rest count up from 100, as `OID_AUTO` does, but not to the same numbers. Numbers past a
variable's are `EISDIR`. Only the names ikernel has are listed.

Left: `kern.proc`, `net.routetable` and the other groups that take arguments have no name.

**Done: the private `fcntl` commands and the rest of `ulock`** (`tests/guest/fcntlprivate.c`,
`tests/guest/ulock.c`). The coverage tool read only the public `fcntl.h`; `fcntl_private.h` has 17
more, and 13 of them had no answer. `F_OPENFROM` and `F_UNLINKFROM` work.
`O_CLOFORK`, `FD_CLOFORK` and `F_SETCONFINED` are kept for every descriptor (`fd_clofork` in
`kernel/bsd_net.cpp`), guarded opens have them as in XNU, and a forked or spawned child is without
such a descriptor. A file's protection class is kept (`user.idroid.protect`) and read back by
`fcntl` and `getattrlist`; nothing is encrypted by it. `F_GETLKPID` looks for the lock of the
process it names. A command XNU hands to the device as an ioctl reaches it.
`ulock`: a shared wait answers how many still wait, counted by the host's own futex queue; a wake can
name a thread of a shared queue; private waiters wake as they came. The names left were flags of
other calls (`F_WAIT`, `F_FLOCK`, `F_PROV`, `UL_*_MASK`) and a debug kernel's commands.
Shortcuts: an unfair lock's late wake from a thread that no longer owns it still wakes a waiter, and
the order leaves the threads' priorities out; no fsync flushes the host's disk.

**Done: `fcntl` commands that only answered an error** (`tests/guest/fcntlprivate.c`,
`tests/guest/fcntlentitled.c`, signed with the entitlements XNU asks for). File leases are kept
(`kernel/leases.cpp`, macOS's alone): a lease belongs to an open file in whatever process, its holder is
told `NOTE_LEASE_DOWNGRADE` or `NOTE_LEASE_RELEASE`, the opener or changer waits until it is given back,
its holders have ended, or 60 seconds are over; a folder's is broken by every change XNU names.
`F_DIRLSEEK` seeks, `F_TRANSFEREXTENTS` moves allocated space, `F_TRIM_ACTIVE_FILE` gives blocks back,
`F_ATTRIBUTION_TAG` keeps a tag, `F_PATHPKG_CHECK` knows the extensions `FSIOC_SET_PACKAGE_EXTS` sets,
and a confined file is refused in a message, a file port and with a duplicate (`EAGAIN`).
`F_MOVEDATAEXTENTS` is `ENOTSUP` in XNU as well: APFS has no `VNOP_EXCHANGE`.
APFS is closed source, so the tag's hash and the errors of the tag and the trim are ikernel's own.
Left: `F_MAKECOMPRESSED` is `ENOTTY`. A compressed file keeps its data in a resource fork, which
ikernel does not have: forks, generation counts and `com.apple.decmpfs` come first.

**Done: `fsctl` and `ffsctl`** (`tests/guest/fsctlrequests.c`). A request ikernel does not know was
zeroes and success; it is `ENOTTY` now, logged under `--log missing` with its number and file, and a
missing file, a bad descriptor, a socket and a device have XNU's errors. New: whether a file is open
only once, a file system type's other name, `dmc`'s slowed disk, the volume's limits of free space and
its status (which `vfs.generic.ctlbyfsid` tells too), when it was mounted, and grafts (none).
APFS's private requests (the `J` group) are `ENOTTY` but for the few answered before: Apple publishes
neither their numbers nor what they answer. The limits, status and times follow Apple's hfs.
Shortcuts: a slowed disk slows cached reads too; the low-space status has no hysteresis; the time of
a volume's last change is its root folder's; no `FSE_ACCESS_GRANTED` event is sent.
Not tried in a booted system: a daemon that took the made-up success for real now sees the error.

**Done: names no kernel has** (`tests/guest/sysctlsettings.c`): `ENOENT` to read, to write and to look
up. Until now a value written to one was kept for the process that wrote it, which hid the settings
ikernel lacked. The ones Apple's programs write and Apple's source has are there now, with who may
write them: `hw.mempath`, `kern.workload_config`, `kern.preoslog`, `kern.progressoptions`,
`kern.consoleoptions`, `kern.memorypressure_manual_trigger` (`memory_pressure -S`: the level every
process is told), `net.necp.drop_dest_level`, `net.inet6.send.cga_parameters`, `ktrace.init_background`
and a few more; `kern.curproc_arch_affinity`, which `arch` gives up without, is macOS's alone.
Shortcuts: most are kept and checked, with nothing here to act on them; every process is told of a
manual pressure level, where XNU can tell one.

Left, `ENOENT` where a release kernel has them: `kperf.*`, `kpc.*` (profiling), `kern.procname`,
`kern.trial.*`, `kern.hibernatepreview`, `net.inet.tcp.{info,rbbr_*,lqm_*}` and
`net.stats.{metrics,progress}`.

## Android compatibility

Every host feature must work on Android 8 (API 26, the app's `minSdk`) through current
releases. Android's seccomp filter kills an app with `SIGSYS` on a syscall it does not
allow, so a host syscall newer than API 26 must be gated at run time with
`android_get_device_api_level()` (see `allowed(since)` in `kernel/pidfd.h`). A negative API
level means plain Linux, where the call is allowed. Without the call, fall back to what
works on API 26.

## Phase 4: behavior of existing handlers

Calls that already have a handler can still answer differently from XNU. Go area by area,
reading the XNU source and adding ABI tests: ulock/psynch, `kevent` and workloops,
`mach_msg2` and port rights, `mach_vm_*`, `proc_info`, `sysctl`, `fcntl` and `ioctl`, IOKit
user clients. Keep the iOS and macOS answers apart where XNU does (`XNU_TARGET_OS_OSX`).

## Build without the NDK (x86_64 container)

If the next session has no NDK, this cross build works for `kernel/` and `tests/host`:

```sh
apt-get install -y g++-aarch64-linux-gnu qemu-user-static libvulkan-dev
```

Make a fake NDK directory whose `toolchains/llvm/prebuilt/x/bin/clang` and `clang++` are
wrappers that run `/usr/bin/clang`/`clang++ "$@" --target=aarch64-linux-gnu`, then:

```sh
ANDROID_NDK=/path/to/fake-ndk sh scripts/test-host.sh build
qemu-aarch64-static build/host/sandboxtest
```

With a real NDK and `adb`, use the normal `scripts/build.sh` and `scripts/test-*.sh`
(AGENTS.md "Quick commands").
