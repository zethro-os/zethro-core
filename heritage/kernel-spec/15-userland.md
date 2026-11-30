# 15 The system around the kernel

Specification chapter 15. Revision 2, 2026-10-11. Depends on: 09-capabilities, 10-ipc,
11-scheduling, 12-syscalls, 13-security.

The design of everything above the kernel: the servers of release 2.0, their protocols, the
process model, drivers, the data paths, POSIX and the C library, Linux compatibility, and the
base system of release 3.0. Everything this project writes of it is Zig and lives in the `base`
repository (D-02, D-12); applications are existing C software built from source (D-25, D-26).
This chapter fixes the structure and the interfaces between the parts; each server gets its own
specification chapter in `base/docs/spec` before its code starts (D-22).

## 1. Structure

```
 Linux binaries      C programs (nano, shell)     vendor stacks (4.0)
      |                      |                       |
 compatibility server   C library: POSIX       compatibility server
      |                 over service protocols       |
 +---------+ +---------+ +---------+ +---------+ +-----------+
 | process | | file    | | network | | buffer  | | telemetry |
 | manager | | service | | service | | and AIO | | daemon    |
 +---------+ +---------+ +---------+ +---------+ +-----------+
 +---------+ +---------+ +---------------------------------+
 | memory  | | device  | | drivers: one process per device |
 | manager | | manager | +---------------------------------+
 +---------+ +---------+   terminal, time and random services
 +--------------------------------------------------------+
 | system manager (root task): manifest, start, restart   |
 +--------------------------------------------------------+
 ================= kernel interface (12) ==================
 kernel: capabilities, threads, scheduling, IPC, interrupt
         and timer delivery, telemetry
```

| # | Rule |
|---|---|
| US-01 | Every box is one or more processes with their own address space and capability space. They share nothing they were not given. |
| US-02 | A server is reached only through an endpoint capability; who holds a capability to it, minted with which badge, is the whole access policy. There is no global name space of servers. |
| US-03 | Authority flows downward from the system manager according to the manifest and nowhere else (R-ARCH-16, R-USR-01). |
| US-04 | A server validates every request as untrusted input (boundary B12). A client treats a server it does not trust the same way. |
| US-05 | No server blocks on a client. Servers answer with `reply`, which never blocks (RP-02), and deliver events through notifications and rings. |
| US-06 | A server that fails is restarted by the system manager with the same capabilities; its clients see `aborted` or `deleted` and reconnect (R-ARCH-15). State a server must keep across a restart lives in memory owned by the system manager and handed back at start. |

## 2. System manager and manifest

The root task of releases 2.0 and later is the system manager. It reads the boot archive, a
`newc` cpio archive that the loader passed through unread, and in it the manifest
`system.zon`.

| Manifest entry | Content |
|---|---|
| Server | Name; image path in the archive; restart policy (`never`, `always`, a count per minute) |
| Scheduling | The parameter record of 11-scheduling sec. 8: priority, `mcp`, CPU, budget, period, hint |
| Memory | Budget in bytes: the untyped memory the server's process is built from and may ask for |
| Capabilities | A list of grants. Each names a source (an endpoint of another server, a device class, a control capability, a memory range) and the rights and badge of the capability to mint |
| Arguments | Strings passed to the program |

| # | Rule |
|---|---|
| MF-01 | The manifest is parsed by a bounds-checked, fuzzed parser; unknown keys are errors (SC-02). A manifest that does not validate stops the boot with a message on the console. |
| MF-02 | The graph of grants is checked before anything starts: every source exists, no cycle in start order, and no grant gives a server a capability the manifest does not list. |
| MF-03 | Only the system manager, the memory manager and the device manager ever hold `irq_control`, `ioport_control`, `sched_control`, `platform_control` or raw untyped memory. `trace_control` goes to the telemetry daemon alone (TR-05). |
| MF-04 | In the static configuration the manifest is the complete description of the system: after start-up the system manager creates nothing that is not in it (R-ARCH-16). Dynamic systems add a process manager that creates processes on request within the budgets the manifest gave it. |

## 3. Servers of release 2.0

| Server | Holds | Provides | Requirement |
|---|---|---|---|
| System manager | Everything at start | Start, supervision, restart, shutdown; the name table each process receives | R-USR-01 |
| Memory manager | Untyped memory | Address spaces for processes; anonymous and file-backed memory; page-fault handling as the supervisor of process threads; memory budgets; copy-on-write | R-USR-02 |
| Process manager | An endpoint to the memory manager; a pool of capability nodes | Process and thread creation, ELF loading, the process tree, exit status, signals for native programs | R-USR-03 |
| Device manager | `irq_control`, `ioport_control`, device untyped memory, ACPI tables | PCI Express enumeration; one driver process per device with exactly its registers, ports, interrupts and I/O space; hot-plug events | R-USR-04, R-DEV-06 |
| Drivers | Their device | A device protocol: block, network, character, display, input | R-USR-05 |
| File service | Block device endpoints | Files and directories through a virtual file system layer after FreeBSD's: memory, device, ext4 and FAT file systems; page cache shared with the memory manager | R-USR-06 |
| Network service | Network device endpoints | Sockets; IPv4, IPv6, TCP, UDP after the FreeBSD stack | R-USR-07 |
| Buffer service | Frames from the memory manager | Pinned shared buffers mapped into processes and I/O spaces. Together with the channel library of section 4 it is the asynchronous I/O framework. | R-ZC-03, R-AIO-04 |
| Terminal service | Serial, display and keyboard driver endpoints | Terminals and pseudo-terminals with the line discipline of termios: canonical and raw input, echo, control characters, window size, job-control signals (section 10) | R-PSX-04 |
| Time service | A timer object | Wall-clock time from the boot value of the root task information, time zones, timers for clients | - |
| Random service | CPU random sources, timing of interrupts | The system random source | R-SEC-10 |
| Telemetry daemon | `trace_control`, trace frames | Draining of trace buffers, percentile reports, a query protocol | R-TEL-06 |
| Linux compatibility server | Endpoints to the services above | Section 6 | R-LNX-01 to 08 |

Kernel additions that 2.0 needs, each specified in the kernel's own chapters before its code:
I/O address spaces (R-MEM-11, type codes 20 and 21), message-signalled interrupts (R-DEV-05,
type code 22), lending of scheduling contexts across a call (R-SCH-09), kernel address
randomization (R-SEC-08). The interface version becomes 2; version 1 programs keep working.

## 4. Service protocols

| # | Rule |
|---|---|
| PX-01 | Each protocol is one Zig file: a structure that lists the methods, each with a number, typed arguments, typed results and the capabilities it carries. Client stubs and the server dispatch are generated from it at compile time (R-USR-08). There is no interface definition language besides Zig. |
| PX-02 | The method number is the message label. Arguments are message words in declaration order; an argument larger than the message goes through a shared buffer. |
| PX-03 | The generated server dispatch checks: label known, length exact, every enumeration value and flag bit known, every length and offset inside the buffer it refers to. A request that fails a check is answered with the protocol's error `invalid` and never reaches the handler. |
| PX-04 | A protocol has a version; a server answers method 0, `version`, with the range it supports. Methods are only added. |
| PX-05 | Bulk and asynchronous operations use the channel of 10-ipc sec. 8.2: a call sets the channel up (rings, notifications, registered buffers), after which requests travel through the rings. One entry format serves storage, network and accelerator transfers (R-AIO-04). |
| PX-06 | Errors of a protocol are a fixed list per protocol; the common ones (`invalid`, `denied`, `not_found`, `busy`, `no_memory`, `io`) have the same numbers in every protocol. |

## 5. Processes, memory and drivers

| Topic | Design |
|---|---|
| Process | An address space, a capability node tree, one or more threads, each with a scheduling context; created by the process manager from memory the memory manager accounts to it |
| Start of a program | The process manager maps the ELF segments (W^X enforced by the kernel), a stack and the IPC buffers, puts the initial capabilities at fixed slots (its own endpoint to the process manager, memory manager, name table, standard streams), and resumes the first thread |
| Page faults | The memory manager is the fault endpoint of every process thread; it maps the page and replies `resume`, or delivers a signal through the process manager |
| Anonymous memory | Zeroed frames retyped on demand within the process's budget |
| Files in memory | Frames of the file service's page cache, mapped read only or copied on write |
| Reclaim | A process is destroyed by revoke on the untyped block its objects came from (ZB-07): one operation releases everything |
| Drivers | A driver process receives device frames for its registers, `irq_handler` capabilities, port ranges where needed, and an I/O space. DMA memory comes from the buffer service and is mapped into the I/O space; the device can reach nothing else (SG-09). |
| Driver interfaces | Block and network drivers speak the channel protocol (PX-05) with zero-copy buffers; a client with the capabilities may poll a device queue directly (R-AIO-05) |
| Firmware tables | The device manager parses the ACPI tables the kernel does not read; an interpreter for ACPI machine language is part of it and runs in user mode |

## 6. Linux compatibility

Unmodified Linux x86-64 programs run under a user-mode server (D-04). The kernel contributes
one mechanism: foreign threads (10-ipc sec. 6.1).

| Topic | Design |
|---|---|
| Environment | One server instance and the processes it supervises. An environment has its own file-system view, process identifiers, network view and device set; two environments share only what both were granted (R-LNX-04). A container is an environment (R-GPU-06). |
| Threads | Every thread of a Linux process is a foreign thread whose fault endpoint is the server, minted with a badge that identifies the thread. |
| System calls | The server receives `foreign_call` with the call number and six arguments, runs its implementation of the Linux x86-64 call table (baseline 7.0), and answers `resume_result`. Unknown numbers return the Linux error for a missing call (R-LNX-05). |
| Program memory | The server reads and writes the memory of its processes through its own mappings of their frames, obtained from the memory manager; pointer arguments are validated against the process's mappings before use (boundary B14). |
| Memory calls | `mmap`, `brk`, `mprotect` and page faults are served with the memory manager; `fork` by copy-on-write of the address space |
| Files, sockets | Translated to the file and network service protocols; descriptors are entries in the server's table that hold endpoint capabilities |
| Signals, futex, epoll, timers | Implemented in the server on notifications, timer objects and `thread.suspend`, `read_registers`, `write_registers` |
| Shared services | Files, terminals, sockets and processes are the same objects for C library programs and for Linux binaries: both reach the same servers, so a Linux program and a native program can share a pipe or a terminal. |
| `/proc`, `/sys`, `/dev` | Synthetic file systems of the server, by stage; the names and formats provided are listed in the server's specification chapter (R-LNX-03) |
| Time without a call | A vDSO image mapped into each process reads the TSC with the parameters of the root task information |
| Identity | `uname` reports `Linux` with a release compatible with the baseline (R-LNX-02) |
| Cost | Budget 1.5 microseconds for a call answered inside the server (R-PERF-05). From 3.0, frequent calls are handled by supervisor code inside the calling thread without a switch (R-LNX-08); that mechanism is specified before its code and needs no further change of the kernel interface than a second entry mode for foreign threads. |
| Stages | L0 to L6 of the requirements specification, section 7, each with its gate programs |
| Clean-room rule | Implemented from the Linux user-space interface documentation, constants and black-box tests; no kernel source is read (D-05) |

## 7. Data paths

| Path | How it avoids copies | Release |
|---|---|---|
| Process to process | Shared buffer; ownership passed by message (SB-03) | 0.6 primitives |
| Storage to process | The driver's DMA target is a buffer frame; the same frame is mapped into the file service's cache and the reader | 2.0 |
| Process to network | Buffers registered with the network service are mapped into the adapter's I/O space; headers are built in a separate small buffer | 2.0 |
| Storage to GPU, GPU to network | Peer-to-peer DMA between I/O spaces that map the same frames (R-GPU-05) | 4.0 |

The buffer service counts every copy a data path falls back to (R-ZC-05), so a regression is
visible in telemetry.

## 8. Base system of release 3.0

| Part | Design | Requirement |
|---|---|---|
| Init and service control | Zig programs driven by BSD-style startup scripts and the manifest; plain-text configuration under `/etc` | R-USR-09 |
| Shell, utilities, editor | Existing C software built from upstream source by the ports tree against the system C library: a POSIX shell, the core file, text and process utilities, nano with ncurses, make and the compiler tools. Nothing is rewritten to be ported. | R-USR-10, R-PSX-08 |
| Own tools in Zig | From 4.0: a shell, a package manager, a text editor, ports of small utilities | R-USR-13 |
| glibc | A package for software that needs it, run under the compatibility server | D-20 |
| Layout | FHS 3.0; root file system ext4 | D-20 |
| Packages | Ports tree, Debian-format packages installed by dpkg, hybrid signatures checked by a small Zig tool before installation | D-19, R-PKG-01 to 06, R-PQC-01 |
| Installer | Text mode, from ISO or USB | R-PKG-05 |
| Self-hosting | The Zig compiler runs on the system and rebuilds kernel and base | R-BLD-12 |

## 9. Layout of the `base` repository

```
base/
|-- build.zig
|-- docs/spec/          one chapter per server and protocol
|-- lib/
|   |-- zethro/         the user library, shared with the kernel repository
|   |-- proto/          protocol descriptions (section 4)
|   |-- c/              the C library, in Zig (section 10)
|   |-- include/        its C header files
|   `-- sys/            runtime for own Zig programs: start-up, heap, formatting
|-- sbin/
|   |-- sysmgr/         system manager
|   |-- memmgr/         memory manager
|   |-- procmgr/        process manager
|   |-- devmgr/         device manager
|   |-- fsd/            file service and file systems
|   |-- netd/           network service
|   |-- bufd/           buffer service
|   |-- ttyd/           terminal service
|   |-- timed/          time service
|   |-- randomd/        random service
|   |-- telemetryd/     telemetry daemon
|   `-- linuxd/         Linux compatibility server
|-- drivers/            one directory per driver
|-- bin/                own tools in Zig (4.0)
|-- etc/                manifest and default configuration
`-- tests/
```

## 10. POSIX and the C library

The application contract of Zethro is POSIX through the system C library (D-25, D-26): an
existing C program is compiled from its unmodified source against this library and runs. The
kernel takes no part in it beyond what chapters 05 to 14 already provide.

| # | Rule |
|---|---|
| PO-01 | The C library is own code in Zig that exports the C ABI. Its C header files are its interface. It lives in `base/lib/c` and `base/lib/include`. |
| PO-02 | A POSIX call is a function of the library that talks to a server by IPC, or needs no server at all. No POSIX concept exists in the kernel: no file descriptor, no process identifier, no signal, no terminal (R-PSX-02). |
| PO-03 | One library call is at most one round trip to one server. The library keeps what it can answer itself: the descriptor table, process identity, the current directory, clock parameters, buffered input and output. |
| PO-04 | Programs are built with the C compiler of the Zig toolchain against the library's headers and start files; the ports tools wrap this as the system's compiler driver. A program is a static executable at first; shared libraries follow with the dynamic linker of stage P3. |
| PO-05 | The library grows by gate programs (requirements specification sec. 7.1), not by implementing all of POSIX at once. Each stage lists its interfaces in the library's specification chapter before code. An interface not yet provided is absent from the headers, so a program that needs it fails to build instead of failing at run time. |
| PO-06 | musl is the reference for behaviour where POSIX leaves a choice. Its code is not copied without the attribution its license asks for (D-05). |
| PO-07 | Every pointer and length a program passes is the program's own business: the library runs in the program's address space with the program's authority. Validation happens in the servers, on what arrives by IPC (boundary B12). |

How each part of POSIX is carried:

| POSIX area | In the library | Server | Kernel mechanism underneath |
|---|---|---|---|
| Program start, `exit` | Start files set up the stack, arguments, environment, the initial descriptors 0 to 2 and thread-local storage | Process manager | Thread and address space objects; FS base |
| `open`, `read`, `write`, `close`, `lseek`, `stat`, directories | Descriptor table: one entry holds an endpoint capability and an offset; calls become messages of the file protocol; large transfers use shared buffers | File service | Endpoints, frames |
| `dup`, `pipe`, `fcntl`, `select`, `poll` | Descriptor table operations; readiness through notifications bound to the calling thread | File service, terminal service, network service | Notifications |
| Terminal: `/dev/tty`, termios, `ioctl` | `tcgetattr`, `tcsetattr` and the terminal requests of `ioctl` become messages of the terminal protocol | Terminal service: line discipline, echo, control characters, window size, foreground process group | Endpoints; interrupts of the keyboard and serial drivers |
| `fork` | Asks for a copy of the address space and of the descriptor table | Process manager with the memory manager: copy-on-write | Address spaces, frames with reduced rights, fault messages |
| `exec`, `posix_spawn`, `wait` | Messages of the process protocol; `posix_spawn` avoids the copy of `fork` and is what the library's own `system` and `popen` use | Process manager | Thread, address space, capability node objects |
| Signals | `sigaction` registers handlers with the process manager, which delivers a signal by suspending the thread, writing a signal frame and resuming it | Process manager | `thread.suspend`, `write_registers`, `resume` |
| `malloc`, `mmap`, `brk` | Allocator in the library on top of anonymous memory | Memory manager | Untyped memory, frames, page faults as messages |
| Threads, mutexes, condition variables | POSIX threads on kernel threads; uncontended locks stay in user mode; waiting uses a notification per thread | Process manager for creation | Threads, scheduling contexts, notifications |
| Time: `clock_gettime`, `nanosleep`, timers | Reads the TSC with the parameters of the root task information; sleeps on a timer object | Time service for the wall clock | Timer objects; kernel call `clock` where the TSC is not the clock |
| Sockets | Calls become messages of the network protocol | Network service | Endpoints, shared buffers |
| Users, groups, permissions | Identity is held by the process manager and checked by the file service | Process manager, file service | Badges identify the client to each server |

Terminal support that the first gate needs, by program:

| Program | Uses | Provided by |
|---|---|---|
| ncurses | `tcgetattr`, `tcsetattr`, `ioctl` with the window-size request, `read` with timeouts, the terminal description for the console | The library; the terminal service; a terminal description file for the Zethro console in the ports tree |
| nano | ncurses; `sigaction` for the window-change and interrupt signals; file calls; `getenv`; locale basics | The library |

| Stage | Gate | Release |
|---|---|---|
| P0 | C program with standard input and output, files, arguments | 2.0 |
| P1 | nano with ncurses on the console terminal | 2.0 |
| P2 | POSIX shell, core utilities, make | 3.0 |
| P3 | C compiler and tools; nano built on the system itself | 3.0 |
