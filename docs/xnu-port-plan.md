# Plan: match XNU 26 (iOS and macOS) in ikernel

Working plan for this fork. It is meant to be picked up by a new session that has `adb` and a
rooted device. This fork does not send pull requests upstream; upstream is only merged in.

The full gap list, generated from the XNU tree, is [xnu-coverage.md](xnu-coverage.md)
(`python3 tools/xnu_coverage.py work/src/xnu > docs/xnu-coverage.md`). Regenerate it after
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
         AvailabilityVersions:AvailabilityVersions-157.2; do
  git clone -q --depth 1 --branch "${p#*:}" "https://github.com/apple-oss-distributions/${p%%:*}.git" &
done; wait
```

**Limits of the sources:**

- **iOS 27 has no published source.** The firmware is iOS 27.2.1; xnu-12377.121.6 is
  iOS/macOS 26.5. `kernel/gen/trap_names.inc` already has two iOS 27 syscalls that 26.5
  lacks: `pipe2` (148) and `dup3` (149). For anything 27-only, the firmware's
  `libsystem_kernel` stubs and the ABI tests are the reference.
- **Seatbelt itself is closed source.** XNU has only the MAC framework (`security/`) and the
  hook points. Allow/deny decisions have to be matched by observation: the
  `tests/abi/` records from a real device or Mac, and the profiles the firmware ships
  (`/System/Library/Sandbox/Profiles/*.sb` on macOS; read at runtime, never committed).

## Done in the planning session

- Upstream `tiann/iDroid` main (`4dd8a9a`) is already merged. Re-check with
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
| BSD syscalls | 374 of 455 | 81 |
| Mach traps | 62 of 62 | 0 |
| MIG routines (served by the kernel) | 204 of 345 | 141 |
| fcntl commands | 53 of 84 | 31 (a few are flags, not commands) |
| proc_info flavors (public, private) | 29 of 31, 32 of 43 | 2, 11 |
| memorystatus_control commands | 23 of 39 | 16 |
| ulock operations | 5 of 11 | 6 (most are debug-only) |
| task_info, thread_info, host_info flavors | 24 of 30, 6 of 7, 9 of 10 | 6, 1, 1 |
| kevent filters, csops operations | 11 of 13, 17 of 18 | 2, 1 |
| sysctl names (x86 and `debug.*` left out) | 125 of 2471 | 2346, mostly `net.*` and `vm.*` internals |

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
  Device test: `tests/guest/fcntlcmds.c`. Still open: `F_SETLEASE`/`F_GETLEASE`,
  `F_TRANSFEREXTENTS`, `F_ATTRIBUTION_TAG`, `F_DIRLSEEK`, `F_LOG2PHYS*`.
- **MIG:** `host_kernel_version`, `mach_zone_info` and the `mach_memory_info` family (used
  by `zprint`, `vmmap` and `footprint`), `processor_info`, `clock_get_attributes`,
  `thread_abort`, `thread_get_special_port_from_user`, `mach_port_names` and
  `mach_port_space_info_from_user` (used by `lsmp`). For debuggers and crash tools:
  `mach_vm_write`, `mach_vm_read_list`, `mach_vm_page_info`, `mach_vm_page_range_query`,
  `task_get_state`/`task_set_state`, `thread_abort`, `thread_abort_safely` and
  `task_generate_corpse`. The 32-bit-era `vm_map` subsystem (`vm_read`, `vm_region`, and so on)
  matters less: modern callers use `mach_vm_*`.

The 81 BSD syscalls, grouped, most likely blockers first:

1. **Threads and signals:** `vfork`. Done: `__pthread_markcancel`, `__pthread_canceled`,
   `__disable_threadsignal`, and cancellation points (every syscall with a `_nocancel` twin).
   `__pthread_kill` and `__sigwait` were stubs that answered success; they now deliver and
   consume signals as `bsd/kern/kern_sig.c` does.
2. **Old filesystem calls still used by Unix tools:** `getdirentries`, `getdirentriesattr`,
   `exchangedata`, `searchfs`, `copyfile`, `delete`, `undelete`, `revoke`, `chroot`,
   `fhopen`, `getfh`, `fs_snapshot`, `__mac_getfsstat`, `__mac_mount`, `quotactl`, `acct`.
3. **SysV IPC:** `sem*`, `msg*`, `shm*`, `semsys`, `msgsys`, `shmsys`. Android apps cannot
   use host SysV IPC (SELinux), so build them on the shared arena.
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
