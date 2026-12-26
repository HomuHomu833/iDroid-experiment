# Contract: the platform interface inside `ikernel` (L0/L1)

How `ikernel` is divided between XNU's semantics and the mechanisms of the system
underneath. Overview: [../layers.md](../layers.md).

**Status: planned.** Nothing here is implemented. `kernel/` is one flat directory today and
calls Linux directly throughout. This document fixes the direction so that new code can be
written on the right side of the line before the line exists.

## Why

`ikernel` is not a server process. It is code inside every guest process that borrows five
things from Linux:

| Borrowed | Used for | Mostly in |
| --- | --- | --- |
| seccomp and signals | catching `svc #0x80`, delivering guest signals | `trap.cpp`, `signals.cpp` |
| `fork`, threads, address spaces | an iOS process is a Linux process | `proc.cpp`, `threads.cpp`, `vm.cpp`, `memobj.cpp` |
| futexes and shared mappings | the arena shared by all processes, and waits on it | throughout |
| the VFS and the network stack | a guest descriptor is a Linux descriptor | `bsd_fs.cpp`, `bsd_net.cpp` |
| `epoll`, `eventfd`, pidfds | `kqueue`, exit notices, passing descriptors | `kevent.cpp`, `fileport.cpp` |

Linux thus plays the part of XNU's BSD half. The Mach half is `ikernel`'s own, and it is
already nearly free of Linux: `mach.cpp` makes no Linux-specific call, `iokit.cpp` (7,751
lines) and `mig.cpp` a handful each, `ipc.cpp` (4,876 lines) about twenty. The binding is
concentrated in processes, memory, files, sockets and events.

Drawing the line gives two things whether or not `ikernel` ever leaves Linux:

- the semantic core can be unit-tested and fuzzed on any machine, with a fake platform, with
  no device and no firmware;
- a port to another system becomes a bounded experiment (implement the interface) instead
  of a fork.

## The division

| Part | Holds | Knows about |
| --- | --- | --- |
| **core** | Mach ports, rights, messages, port sets, MIG, `kqueue` semantics, workqueues, code signing, sandbox, sysctl, the process table | XNU and the firmware only |
| **dev** (L2) | IOKit registry and user clients, IOSurface, framebuffer, HID, battery, Wi-Fi, Bluetooth, cellular, sensors, torch, video, GPU client | XNU, the firmware, and the host links |
| **platform** | trap entry, guest memory access, wait/wake, the arena, process and thread creation, descriptors, timers, host signals | the substrate (Linux) |

Rules once the interface exists:

- **P1.** `core` and `dev` include no Linux header and make no system call. They call
  `platform`.
- **P2.** `platform` holds no XNU semantics. It does not know what a Mach port is.
- **P3.** Darwin's numbers and layouts (errno, signal numbers, `stat`, `sockaddr`) are
  translated at one boundary (`darwin.cpp`), not where they are used.
- **P4.** The interface is internal to the `ikernel` binary. It is a set of C++
  declarations, not an ABI, and has no version.

## The interface

A sketch of its extent: a few dozen functions in seven groups. Names are placeholders.

| Group | What `core` asks for | Linux implementation today |
| --- | --- | --- |
| Trap | "call me with the registers when the guest makes a system call", read and write that context, resume | seccomp `RET_TRAP`, `SIGSYS`, `ucontext_t` |
| Guest memory | `copy_in`, `copy_out`, range checks, map and protect in the guest's range | direct access (guest memory is the process's own), `mmap`, `mprotect` |
| Arena | allocate the shared state before the first process, attach to it after | `memfd_create`, `MAP_SHARED`, inherited across `fork` |
| Wait/wake | wait on a word in the arena with a timeout, wake one or all; interruptible by a guest signal | `futex` |
| Tasks | create a process as a copy, create a thread, exit, wait for exit, name of the current one | `fork`, `clone`, `waitpid`, pidfd |
| Descriptors | open, read, write, pass to another process, poll a set | Linux descriptors, `SCM_RIGHTS`, `pidfd_getfd`, `epoll` |
| Time | monotonic and wall clocks, timed waits | `clock_gettime`, timeouts on `futex` and `epoll` |

Files and sockets are the hard part. Today a guest `read` on a regular file is very nearly
the Linux `read`. Whether the interface sits above the VFS (the platform offers files) or
below it (the core implements a file system on blocks) decides most of the cost of any
port. It stays above: the platform offers POSIX files and sockets.

## Order of work

Smallest and most useful first. Each step leaves `ikernel` working and all tests passing.

1. **Trap and guest memory.** `copy_in`/`copy_out` already exist as functions; the trap
   context does not, and `ucontext_t` appears in nine files.
2. **Wait/wake and the arena.** One wrapper in place of raw `SYS_futex` calls in 26 files.
3. **Host unit tests of the core** on the build machine, with a fake platform: Mach IPC
   first. `tests/host` runs on a device today.
4. **Timers and descriptors.**
5. **Tasks, files, sockets.** Bound most deeply to Linux. Not started until a second
   implementation is actually being written, so that the interface is shaped by two users
   and not guessed from one.

Steps 1 to 3 are worth doing for testability alone.

## Without Linux

Whether `ikernel` could run with no Linux under it is an open question. What is known:

- **Natively on macOS.** The blocker is the trap: on macOS `svc #0x80` is the real system
  call and goes straight to the real XNU, where nothing can intercept it. A possible way is
  for `fwprep` to rewrite the shared cache's `svc` sites into branches, as it already
  rewrites `pacga` and thread-pointer reads. Much else is closer to the guest than Linux
  is (16 KiB pages, `kqueue`, APFS). Unverified, each needing a probe before any work:
  the guest and the host both use the thread-pointer register; the guest's commpage
  address is the host's own; whether unsigned pages may be mapped executable.
- **In WebAssembly.** There is no `fork`, no `mmap`, no signal, and a CPU emulator is
  required in any case. Implementing the platform there is rewriting what unkernel already
  is. The web stays on a Linux substrate.
- **On a bare hypervisor.** `ikernel` becomes an EL1 kernel with its own page tables,
  scheduler, file system and network stack. A different order of work, and what a microVM
  running Linux already provides.

None of these is planned ([../layers.md](../layers.md), "What is not planned"). The
interface keeps the first one possible.
