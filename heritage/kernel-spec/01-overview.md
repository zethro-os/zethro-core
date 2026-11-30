# 01 Overview

Specification chapter 1. Revision 2, 2026-10-11. Depends on: none.

What the kernel is, how its modules depend on each other, what happens when something fails,
what it may cost, and what is assumed. Every other chapter relies on this one.

## 1. What the kernel is

| Property | Value | Decision |
|---|---|---|
| Kind | Capability-based microkernel. It provides address spaces, threads, scheduling, IPC, capabilities, delivery of interrupts and timers to user mode, and telemetry. Nothing else. | D-01 |
| Services | Drivers, file systems, network, process management and Linux compatibility are user-mode servers | D-01, D-04 |
| Applications | Not the kernel's concern: POSIX is provided by the system C library and the servers (15-userland sec. 10); the kernel has no POSIX call | D-25 |
| Authority | Every operation needs a capability; there are no global names | R-ARCH-02 |
| Memory | No kernel heap. Objects are created from untyped memory supplied by user mode | D-16 |
| Execution | Interrupts disabled in the kernel; one kernel stack per CPU; one kernel lock; long operations preemptible at marked points | D-15 |
| Scheduling | Fixed priorities, scheduling contexts with budget and period, no migration by the kernel | D-17 |
| Determinism | No randomness and no heuristics in kernel decisions | R-ARCH-08 |
| Size | At most 20,000 lines | R-ARCH-03 |
| Architecture | amd64 only; machine-dependent code isolated | D-09 |
| Boot | UEFI only, own loader | D-06 |
| Language | Zig 0.17.0 and assembly | D-02 |
| Binary | One kernel for all supported CPUs: x86-64-v2 integer instructions, no SIMD, no floating point | D-14 |
| Address space | 48-bit virtual, kernel in the upper half, linked at -2 GiB | R-MEM-04 |
| Processors | Up to 256 logical CPUs | R-SMP-03 |
| Safety | Zig runtime safety checks on in release builds | R-SEC-02 |

## 2. Where each question is answered

| Question | Chapter |
|---|---|
| Which processors, which features, which registers, which errata | 02-platform |
| How the machine gets from firmware to the kernel; the boot-info | 03-firmware |
| How to build, how the image is laid out, how tests run | 04-build-test |
| Address layout, physical memory, untyped memory, page tables, frames | 05-memory |
| Descriptor tables, exceptions, interrupt controllers, interrupt delivery | 06-interrupts |
| Timer sources, calibration, kernel time, timer objects | 07-time |
| Kernel lock, per-CPU data, processor start, messages between processors | 08-concurrency |
| Kernel objects, capabilities, capability spaces, derivation and revocation | 09-capabilities |
| Endpoints, notifications, message format, fast path, faults, rings and shared buffers | 10-ipc |
| Threads, their states, scheduling contexts, the scheduler | 11-scheduling |
| Kernel calls, object methods, registers, error codes, the root task information | 12-syscalls |
| Trust boundaries, hardening, security properties, the secure coding checklist applied | 13-security |
| Trace buffers, events, counters | 14-telemetry |
| The system around the kernel: servers, Linux compatibility, data paths | 15-userland |
| Module contracts and startup order | 16-contracts |
| Emerging directives: targets, reserved hooks, exit criteria | 17-emerging |
| Coding standard | `docs/HACKING.md` |

## 3. Modules and import rules

A module is one directory with one root file. Code in another directory sees only what the
root file exports (R-ARCH-05). The build creates exactly these modules; the lint tool checks
every `@import` against this table.

| Module | Directory | Root file | Role | May import |
|---|---|---|---|---|
| `lib` | `sys/lib` | `lib.zig` | Pure routines: memory routines, formatting, bit operations, intrusive lists, ELF parsing, the log front end. No hardware, no global state. The only user of `std` inside `sys/`. | `std`, `builtin` |
| `conf` | `sys/conf` | `conf.zig` | The selected kernel configuration as compile-time constants | `build_options` |
| `abi` | `sys/abi` | `abi.zig` | Everything two programs must agree on: the boot-info (loader and kernel), the kernel interface (kernel and user library), the root task information, trace records. Definitions only. | none |
| `md` | `sys/amd64` | `amd64.zig` | Machine-dependent code. The only code that touches hardware state. | `lib`, `conf`, `abi`, `kern` |
| `kern` | `sys/kern` | `kern.zig` | Machine-independent kernel: startup, console, log, panic, kernel lock, objects, capabilities, threads, scheduler, IPC, timers, telemetry | `lib`, `conf`, `abi`, `md` |
| root | `sys` | `kernel.zig` | Composition root: entry from assembly, startup order, the language's panic and log hooks | all of the above |
| loader | `boot/efi` | `main.zig` | UEFI loader, a separate program | `std`, `lib`, `abi`, `build_options` |
| `zethro` | `user/lib/zethro` | `zethro.zig` | User library: kernel call stubs, capability space management, IPC helpers, shared buffers, rings, trace reader | `abi`, `lib` |
| root task, tests | `user/root`, `user/tests` | `main.zig`, one file per suite | The test root task and its test suites | `zethro`, `abi`, `lib` |
| tools | `tools` | one per tool | Host programs | `std`, `lib`, `abi` |
| `hostmd` | `tests/hostmd` | `hostmd.zig` | Stands in for `md` when `kern` runs as unit tests on the build machine | `std`, `lib`, `conf`, `abi` |

| # | Rule | Reason |
|---|---|---|
| 1 | Layers, bottom to top: `lib`, `conf`, `abi`; then the core group `md` and `kern`; the root on top. A module imports only from its own group or below. | A change low in the stack cannot be broken from above. |
| 2 | `md` and `kern` import each other. This is the only cycle. | A trap handler calls the scheduler and IPC; the scheduler needs CPU primitives inlined. |
| 3 | `kern` names the machine-dependent module `md`, never `amd64`, and uses only the portable interface of 16-contracts section 6.1. | The split holds (R-ARCH-04); unit tests substitute `hostmd` (R-ARCH-14). |
| 4 | Inside a module, files import each other by relative path and never leave the module directory. | One public surface per module. |
| 5 | Inside `sys/` only `lib` imports `std`. The loader, the host tools and `hostmd` import it as the table says. User code under `user/` imports no `std`: it is freestanding and takes what it needs from `zethro` and from the pure routines of `lib`. | One directory absorbs standard-library changes (K-04); the user library defines the system's own base. |
| 6 | `abi` holds only types, constants and pure functions on them. | It is compiled into programs of different privilege; it must carry no behaviour that could differ. |

## 4. Error policy

Every failure the kernel meets has exactly one of four outcomes (R-ARCH-12). A fault of a user
thread is not a failure of the kernel: it becomes a message.

| Outcome | Meaning | Form |
|---|---|---|
| Return | A kernel call fails with one error code of 12-syscalls section 5 and changes nothing. Inside the kernel: a Zig error union. | `error.X`, translated to the code at the kernel boundary |
| Degrade | An optional hardware capability is missing or unusable; a named fallback takes over; logged once. | Feature record says which path is active |
| Refuse | The machine or the handoff misses a mandatory condition. One line naming it, then halt. | `refuse` of the loader or of `md` |
| Panic | Kernel state can no longer be trusted. Message, registers, backtrace, all CPUs stopped, halt. | `kern.panic` |

| Failure | Outcome | Detail |
|---|---|---|
| Invalid argument to a kernel call: capability address, type, rights, length, flag, range | Return | Validated before any state changes (R-SYS-03) |
| Not enough untyped memory, no free capability slot | Return | Never a panic; the kernel never allocates on its own behalf |
| A user thread faults (page fault, exception, foreign system call) | None of the four: a message to its fault endpoint | A thread without a fault endpoint becomes `inactive` and the event is traced |
| Operation on an object being destroyed | Return | Blocked threads are woken with an error |
| Optional CPU feature absent (SMEP, SMAP, UMIP, FSGSBASE, PCID, x2APIC, 1 GiB pages, TSC-deadline, XSAVEOPT) | Degrade | Fallback of 02-platform section 3; boot log says "absent" |
| Optional device absent (serial port, framebuffer, HPET, PIT) | Degrade | Remaining console or timer source |
| A CPU does not start | Degrade | Time limit, log line, boot continues without it |
| Erratum applies | Degrade | Workaround of the errata table, logged per CPU |
| Unknown word on the kernel command line or in the loader configuration | Degrade | Message; ignored |
| Mandatory CPU feature absent | Refuse | Names the feature |
| Boot-info invalid; kernel or root task file invalid or missing; firmware in 5-level paging | Refuse | Names the condition |
| No usable memory; RSDP or MADT missing or corrupt; no working timer source | Refuse | These are mandatory |
| Exception in kernel mode | Panic | The kernel executes no instruction that may fault (06-interrupts sec. 5). Includes double fault and machine check. |
| Failed assertion or invariant audit (INVARIANTS) | Panic | DEBUG configuration |
| Zig safety check: index out of bounds, integer overflow, null unwrap, reached `unreachable` | Panic | On in release builds |
| Corrupt kernel structure detected | Panic | Never continue on doubtful state |
| Panic while panicking | Panic | No second dump: one line if the console still works, then halt |

| # | Rule |
|---|---|
| 1 | Failure closes: a check that cannot finish counts as failed. |
| 2 | A failed kernel call has no partial effect. An operation that is preempted is restarted from user mode and resumes; it never leaves an object half built. |
| 3 | No user action can cause a kernel panic. A panic reachable from user mode is a defect of the highest severity. |
| 4 | A message names what failed and the value that was wrong, and nothing secret. |

### 4.1 Messages

The kernel prints during boot and when it panics. Once the root task runs it is silent: events
go to telemetry (14-telemetry).

| Level | Line format | Use |
|---|---|---|
| `info` | `subsystem: text` | Boot progress and facts |
| `warning` | `subsystem: warning: text` | Unexpected but handled; fails a boot test unless expected |
| `error` | `subsystem: error: text` | An operation failed; fails a boot test unless expected |
| `debug` | `subsystem: debug: text` | DEBUG configuration only |
| panic | `panic: text`, then the dump | Section 4 |
| refuse | `subsystem: boot refused: text` | Section 4 |

One line per message, ASCII, at most 160 characters. Subsystems: `loader`, `kernel`, `cpu`,
`cons`, `mem`, `acpi`, `apic`, `timer`, `smp`, `sched`, `root`, `selftest`. The test root
task prints with the prefixes `test` and `bench`. Bytes that came from outside
(firmware strings, command line, CPU brand) are shown with every byte outside 0x20 to 0x7E and
the backslash written as `\xNN`. The last line of a kernel boot is `kernel: boot complete`;
after it the root task prints through its own console path.

## 5. Budgets

Targets for the reference machines (classes A and B) unless stated. Each is measured by the
benchmark set (R-PERF-04) and reported per release.

| Budget | Target | Requirement | From |
|---|---|---|---|
| Kernel size | 20,000 lines; kernel image at most 512 KiB stripped | R-ARCH-03 | 0.1 |
| Loader image | At most 256 KiB | - | 0.1 |
| Boot in the emulator, loader start to `kernel: boot complete`, 4 CPUs | At most 10 s | - | 0.3 |
| Kernel-private memory (boot memory) | At most 2 MiB plus 128 KiB per CPU | R-ARCH-07 | 0.3 |
| Capability lookup and rights check, one level | At most 60 cycles | R-CAP-10 | 0.5 |
| IPC fast path, round trip, 4 words, same CPU | At most 500 ns | R-PERF-01 | 0.5 |
| IPC round trip, 8000-byte message | At most 1 microsecond | R-PERF-02 | 0.5 |
| Notification signal to a waiting thread on the same CPU | At most 300 ns | - | 0.5 |
| Fault message delivery and resume | At most 1 microsecond | - | 0.5 |
| Longest non-preemptible kernel path | At most 50 microseconds | R-VER-07 | 0.8 |
| Kernel lock hold time, 99.9th percentile | At most 5 microseconds | R-SMP-07 | 0.7 |
| Interrupt to signalled notification | At most 2 microseconds | - | 0.6 |
| Trace overhead on the IPC round trip | 1 percent disabled, 5 percent enabled | R-TEL-04 | 0.7 |
| Translation shootdown, one page, all CPUs | At most 50 microseconds | - | 0.4 |
| All CPUs online after the first start message | At most 100 ms plus 20 ms per CPU | - | 0.3 |
| Foreign system call answered without further IPC | At most 1.5 microseconds | R-PERF-05 | 2.0 |

No assembly is written to meet a budget before a measurement shows Zig misses it
(R-PERF-03).

## 6. Assumptions and unknowns

An assumption is relied on and checked at run time where the table says so. An unknown is not
yet confirmed; code must not depend on it without a fallback.

| ID | Kind | Statement | Handling |
|---|---|---|---|
| AU-01 | Assumption | Firmware is UEFI 2.0 or later for x64 and hands over as UEFI 2.11 section 2.3.4 says | Loader checks signature and revision; refuses otherwise |
| AU-02 | Assumption | Firmware provides an ACPI 2.0 or later RSDP with an XSDT and a MADT | Checked; refuse if absent |
| AU-03 | Assumption | A linear framebuffer from the Graphics Output Protocol stays usable after ExitBootServices | No framebuffer is not an error |
| AU-04 | Assumption | A serial port, when present, is a 16550 at I/O port `0x3F8` | Presence test |
| AU-05 | Assumption | Physical memory lies below 64 TiB | Loader refuses a map that reaches higher |
| AU-06 | Assumption | Memory of the firmware types BootServicesCode and BootServicesData is free after ExitBootServices | Treated as usable; a fallback reset path exists for firmware that still touches it |
| AU-07 | Assumption | Firmware does not hand over in 5-level paging mode | Checked; refuse if CR4.LA57 is set |
| AU-08 | Unknown | CPUID data of the class A and B machines | Recorded signatures built from documented family and model numbers until dumps exist |
| AU-09 | Unknown | Whether the dedicated machine offers hardware virtualization | Paths of finding F-07 stay unit-tested only until known |
| AU-10 | Unknown | Whether class A firmware gates the PIT | Timer fallback chain (07-time) |
| AU-11 | Unknown | Microcode revisions that fix the PCID erratum on class A are known only from a secondary source | PCID stays off on the listed models at any revision |
| AU-12 | Unknown | Section numbers of the Intel manual move between editions | Intel citations name volume and section title |
| AU-13 | Unknown | Behaviour of real floor machines | Emulated models only until such machines are available |
| AU-14 | Unknown | Whether one kernel lock meets the lock budget of section 5 under IPC load on 24 CPUs | Measured from 0.7; D-15 names the consequence |

## 7. Conventions

| Topic | Convention |
|---|---|
| Sizes | KiB, MiB, GiB, TiB are powers of 1024. A page is 4 KiB unless "large page" (2 MiB) or "huge page" (1 GiB) is said. A word is 64 bits. |
| Addresses | `PhysAddr` and `VirtAddr` are distinct types. Hexadecimal with `_` every four digits. |
| Bits | Bit 0 is the least significant. Ranges are written `[high:low]`. |
| Byte order | Little endian. |
| CPU | A logical processor. BSP: the one the firmware started. AP: any other. |
| Time | Nanoseconds since boot in a 64-bit unsigned integer. |
| Manuals | SDM: Intel 64 and IA-32 Architectures Software Developer's Manual. APM: AMD64 Architecture Programmer's Manual. Editions in 02-platform section 1. |
| Rule IDs | Chapters number their rules with a prefix (PT-01, EN-03, CP-04). Code cites them (R-VER-08). |
| Marks | V: read in the named document on the date of the chapter. E: observed on the emulator. K: written from working knowledge of the document; confirmed by a test or by reading the document before the increment that first depends on it is delivered. |
| Words | "Must" and "never" bind. "Should" needs a stated reason to deviate. |
