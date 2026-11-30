# Zethro Requirements Specification

Revision 9, 2026-10-11. Location: `docs/REQUIREMENTS.md`.

Zethro is an operating system for amd64 built around a capability-based microkernel. Kernel,
boot loader, system servers, C library and own tools are written in Zig and assembly. The
kernel is small, deterministic and designed to be formally verifiable; every service runs in
user mode and reaches hardware, memory and other services only through capabilities.

Applications meet the system through POSIX and the C library, as on the BSDs: existing C
software is compiled from its source against the system's C library and runs. It is not
rewritten. Unmodified Linux binaries run through a user-mode compatibility server. The system
is the base for hosting inference workloads, where isolation between tenants, predictable
latency and visibility into every critical path decide the design.

The kernel is the first step and is held to three measures: simplicity, efficiency, usability.

This document states what the system must do. How it does it is in `docs/spec/`; in what order
it is built is in `docs/execution_plan.md`.

## 0. Conventions

| Item | Rule |
|---|---|
| Identifiers | Permanent. A withdrawn item keeps its ID and gets state X. |
| Requirement | One sentence that can be checked. Each names the release by which it holds. |
| Traceability | Every requirement names its source (section 1) and, where one applies, its directive (section 2). Commits and plan increments cite requirement IDs. |
| Text | Plain ASCII. |

| Column | Values |
|---|---|
| Pri | M must, S should, C could |
| Rel | Release by which the requirement holds: 0.1 to 0.9, 1.0, 2.0, 3.0, 4.0, later (section 5) |
| Dir | Directive numbers of section 2 |
| Chk | T boot test in the emulator, U unit test on the build machine, B benchmark, H run on reference hardware, A unmodified Linux program runs, M model check, I inspection |
| St | O open, P in progress, D done, V verified, X withdrawn |
| Decision state | A accepted, P proposed default in force until changed |

ID lists are written `R-MEM-01/02` for R-MEM-01 and R-MEM-02.

## 1. Sources

Statements of the project owner, condensed. They are the origin of every requirement.

| ID | Statement |
|---|---|
| S-01 | An operating system kernel written in Zig end to end, with assembly only where hardware or measured speed requires it. It must cover at least UEFI boot, physical and virtual memory management, GDT, IDT, timers, a system call interface and several processors. |
| S-02 | Linux-like and Linux-compatible: unmodified Linux programs run, and the tools a Slackware system has are available. |
| S-03 | Hardware: amd64. Reference machines Intel Core i7 12th generation and AMD Ryzen 9 9900X. Supported range Intel Core 4th generation (Haswell) to Meteor Lake, AMD FX, AMD Zen to Zen 5; floor a Haswell Core i3 and an FX-6300; x86-64-v2 as the instruction floor. |
| S-04 | A distribution of its own, grown over time, inspired by Slackware: well modularized, easy to maintain, code commented thoroughly. |
| S-05 | Debian 2.0 "Hamm" is the long-term feature bar. apt comes later, not in the first distribution release. Compilers are available so new applications can be built on the system. |
| S-06 | The FreeBSD kernel is the best example for structure and engineering practice. |
| S-07 | The system is the base for hosting inference: Intel oneAPI first (OMIX stack on Arc Pro B50 to B70), then NVIDIA CUDA and AMD ROCm. Development branches must be easy to maintain. |
| S-08 | The owner builds the system and boots it from a USB stick or from an ISO in a virtual machine. |
| S-09 | Documentation comes before code: requirements, an execution plan, an architecture document in HTML, and a file and folder tree of the release. The documentation must be complete and specific enough to start development from it alone. |
| S-10 | Code is compact, efficient, well commented, minimal and free of redundancy, and follows the OWASP secure coding practices; injection flaws, SQL injection and cross-site scripting included, are mitigated wherever they can occur. |
| S-11 | Vendor differences and processor errata are handled by design; contracts, state machines, error policy and coding standards exist before code; tests are written before the code they test. |
| S-12 | Source lives in local git repositories on a dedicated machine. Branches and releases follow the FreeBSD model. |
| S-13 | The project is named Zethro. Its license is a BSD-style license. |
| S-14 | The sixteen directives of section 2 govern the architecture. Development starts with the proven ones; the emerging ones are targets from version 4.0 on. |
| S-15 | Versions: 0.x is the core kernel; 1.0 the first stable release; 2.0 the crucial elements next to the kernel; 3.0 a minimal release; from 4.0 on the emerging directives. |
| S-16 | Zig and assembly only for everything this project writes. No second implementation language. |
| S-17 | The application contract is POSIX and a C library, as on the BSDs. The system provides a C library, the POSIX calls that programs such as nano and ncurses use, a terminal interface (`/dev/tty`, termios, ioctl) and a file system with open, read and write; such C software is then compiled from its source and runs with almost no change. Software is not ported by rewriting it in Zig: C stays C. Zig is for the kernel and for new tools; own tools in Zig (shell, package manager, text editor, ports of small utilities) are taken up from 4.0. The kernel is the first step and must be state of the art in simplicity, efficiency and usability. |

## 2. Directives

The architectural directives (S-14). "Proven" means shipping or working systems demonstrate
the directive; "emerging" means credible prototypes exist and the open problem is bounded.
Proven directives shape the design from the first line of code. Emerging directives are
release targets from 4.0 on; until then the design keeps the hooks they need
(`docs/spec/17-emerging.md`) and takes on none of their risk.

| # | Directive | Status | Form in Zethro | First release | Requirements |
|---|---|---|---|---|---|
| 1 | Capability-based microkernel | Proven | The kernel provides address spaces, threads, scheduling, IPC, capabilities, interrupt and timer delivery, and telemetry. Every service runs in user mode. All access to memory, devices and IPC is authorized by unforgeable capabilities; isolation is enforced by the MMU, and for device DMA by the IOMMU. | 0.4 kernel; 2.0 services | R-ARCH-01/02, R-CAP-01 to 10, R-DEV-01 to 06 |
| 2 | Nanosecond-scale IPC | Proven | Synchronous IPC through endpoints with a register-only fast path; messages up to 8000 bytes copied inline; larger payloads through shared memory with a notification as doorbell. Latency is bounded and budgeted. | 0.5 | R-IPC-01 to 10, R-PERF-01/02 |
| 3 | Zero-copy default data path | Proven | Memory is shared by capability, pinned once, and mapped into processes and device I/O spaces; payloads above the inline limit are never copied by the kernel. One buffer abstraction serves storage, network, accelerators and tensor sharing between processes. | 0.6 kernel primitives; 2.0 buffer service; 4.0 GPU paths | R-ZC-01 to 05 |
| 4 | Asynchronous I/O framework | Proven | Submission and completion rings in shared memory between client and server, with notifications as doorbells and polling without system calls on the hot path. One interface for storage, network and accelerator transfers. | 0.6 kernel primitives and reference ring; 2.0 framework | R-AIO-01 to 05 |
| 5 | GPU as first-class citizen | Emerging | GPU memory, GPU work submission and GPU interrupts are mediated by capabilities; drivers run in user mode and submit work through doorbells; peer-to-peer DMA between devices is authorized by the kernel's I/O space objects. | 4.0 | R-GPU-01 to 08 |
| 6 | Cognitive scheduler | Emerging | The kernel scheduler stays a deterministic mechanism. A policy computed offline (decision tree or boosted trees, evaluated as a table) sets scheduling parameters per workload phase from user mode. | 4.0 | R-AIS-01 to 03 |
| 7 | Learning-based controllers | Emerging | Learning agents run in user mode, observe the system through telemetry and emit policy parameters through capability-protected interfaces. The kernel enforces; it never learns. | 4.0 | R-AIS-04 to 06 |
| 8 | Energy proportionality | Emerging | Energy is accounted per scheduling context and enforced as a budget; frequency and idle states follow policy set from user mode. | 4.0 | R-NRG-01 to 03 |
| 9 | Uncertainty-aware resource allocation | Emerging | Execution-time predictions with uncertainty bounds, computed in user mode in fixed-point arithmetic, drive budgets and deadlines of scheduling contexts. | 4.0 | R-UNC-01/02 |
| 10 | Neurosymbolic kernel interface | Emerging | Kernel mechanisms accept explicit parameters and policy hints through one formally specified parameter schema. The kernel runs no neural network. | 4.0; the parameter record exists from 0.4 and is frozen at 1.0 | R-NSI-01/02, R-SCH-08 |
| 11 | Formal verification readiness | Proven | A kernel of at most 20,000 lines; bounded loops; explicit state machines; no recursion; no dynamic allocation after boot; a small trusted computing base; models of the core mechanisms kept in step with the code. | 0.1 rules; 0.8 models | R-VER-01 to 08, R-ARCH-03/07 |
| 12 | Single implementation language | Proven | Zig and assembly for everything written in this project: kernel, loader, servers, C library, own tools. One compiler, one build tool, no foreign-language boundary inside the system. Applications are existing C software built from source against the C library (D-25). | 0.1 | R-BLD-01/02, D-02 |
| 13 | Instrument everything | Proven | Per-CPU lock-free trace buffers; timestamped events for IPC, faults, interrupts, context switches and kernel calls; a user-mode daemon drains them; no logging on the hot path. | 0.7 kernel; 2.0 tooling | R-TEL-01 to 07 |
| 14 | Post-quantum security | Emerging | Channels that leave the machine and every signature the system relies on use the NIST post-quantum standards ML-KEM (FIPS 203) and ML-DSA (FIPS 204), in hybrid with classical algorithms. Inside one machine, IPC is protected by capabilities, not by cryptography. | 3.0 signatures; 4.0 channels | R-PQC-01 to 03 |
| 15 | Hardware resource disaggregation | Emerging | Processor, memory and accelerator pools on separate machines, managed by monitors that exchange capability-protected messages over a fabric; remote memory is a second tier. | 4.0 and later | R-DIS-01/02 |
| 16 | Deterministic, verifiable kernel core | Emerging | From 0.4 the kernel takes no decision that depends on chance or on unspecified timing. From 4.0 a workload can have interrupt delivery aligned to its schedule. Proofs of the scheduler, IPC and capability logic against their models for the static system configuration are the long-term goal. | 0.4 determinism; 4.0 aligned delivery; proofs later | R-ARCH-08, R-DET-01/02 |

The unifying rule: the kernel is a deterministic, verifiable, capability-enforcing mechanism;
whatever adapts or learns runs above it with mediated access to hardware and telemetry.

## 3. Baselines

### 3.1 External references, checked 2026-10-10 and 2026-10-11

| Item | Value | Source |
|---|---|---|
| Zig | 0.17.0, released 2026-10-01; bundles clang 22.1.8; its standard library contains ML-KEM and ML-DSA | https://ziglang.org/download/index.json; `lib/std/crypto` of the release |
| Capability model reference | seL4: object model, capability derivation, IPC fast path, verification approach | https://sel4.systems/Info/Docs/seL4-manual-latest.pdf |
| Structure and practice reference | FreeBSD 15.1-RELEASE, 2026-06-16 | https://www.freebsd.org/releases/ |
| Linux ABI reference | Linux 7.0, shipped in Ubuntu 26.04 LTS; tracking 7.2 | https://discourse.ubuntu.com/t/26-04-lts-resolute-raccoon-shipping-with-the-final-7-0-linux-kernel/80838 |
| Debian 2.0 Hamm | 1998-07-24; libc6; over 1,500 binary packages | https://www.debian.org/News/1998/19980724 |
| Intel OMIX | Open Middleware Xe 0.4.0: user-space GPU stack with pinned versions; packages `intel-omix`, `intel-gpu`, `intel-gpu-compute`; validated by Intel on Ubuntu and RHEL kernels for Arc Pro B50, B60, B65, B70 | https://dgpu-docs.intel.com/installation-guides/installing-omix.html |
| NVIDIA open kernel modules | 615.71.09; Turing or later GPUs | https://github.com/NVIDIA/open-gpu-kernel-modules |
| AMD ROCm | 7.14.1 | https://rocm.docs.amd.com/en/docs-7.14.1/compatibility/compatibility-matrix.html |
| Post-quantum standards | FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) | https://csrc.nist.gov/pubs/fips/203/final; https://csrc.nist.gov/pubs/fips/204/final |
| OWASP | Top 10:2025; Secure Coding Practices Quick Reference Guide | https://top10.owasp.org/2025/ |
| Firmware and platform standards | UEFI 2.11; ACPI 6.6 | https://uefi.org/specifications |

### 3.2 Target machines

| Class | Machine | Role |
|---|---|---|
| A | Intel Core i7 12th generation (Alder Lake): hybrid cores, 20 logical CPUs on a desktop part | Reference |
| B | AMD Ryzen 9 9900X (Zen 5): 12 cores, 24 threads | Reference |
| C | Intel Core 4th generation (Haswell), down to a Core i3 | Floor |
| D | AMD FX-6300 (Piledriver) and the FX family | Floor |
| Range | Intel Haswell to Meteor Lake; AMD FX; AMD Zen to Zen 5 | Supported by one kernel binary |
| VM | QEMU q35 with OVMF | Test rig |
| Host | Dedicated machine, Slackware-current, local git | Build, test, repositories |

The feature matrix of these classes, and what the kernel does where a feature is absent, is
`docs/spec/02-platform.md` section 3.

### 3.3 Toolchain and rig findings

Measured with Zig 0.17.0, QEMU 8.2.2 and OVMF 2024.02. They bind the build design.

| ID | Finding |
|---|---|
| F-01 | Zig builds a PE32+ UEFI application that boots under OVMF. |
| F-02 | Zig builds a freestanding x86_64 ELF with the kernel code model, no red zone, soft float and no SIMD instruction, in ReleaseSafe and Debug, when the LLVM backend is used. |
| F-03 | The bundled compiler runtime does not build for x86_64 soft float. The kernel links without it and supplies `memcpy`, `memset`, `memmove`, `memcmp` and the stack probe routine itself. |
| F-04 | The self-hosted x86_64 backend cannot encode with SSE disabled. Kernel code uses the LLVM backend. |
| F-05 | Stack protection is refused for freestanding code. The kernel has no stack canaries. |
| F-06 | Assembly in Intel syntax assembles through the Zig toolchain: preprocessor include, 256 generated stubs, 16-bit code. A difference of two symbols inside a memory operand must first be named with `.set`. |
| F-07 | Software emulation lacks x2APIC, PCID, INVPCID, TSC-deadline, XSAVEC, XSAVES and AVX-512. These paths need hardware virtualization or hardware. |
| F-08 | The UEFI probe boots under the emulated CPU models Haswell, Skylake-Client, Opteron_G5 and EPYC. `qemu64` and Opteron_G3 lack SSE4.2 and XSAVE and are below the floor. |
| F-09 | At the entry of a UEFI application on the rig: CR0 = 8001_0033, CR4 = 0668 (4-level paging), EFER = 0D00 (NXE on), on every CPU model. The firmware routes its text console to the serial port. |
| F-10 | A static Linux program built with musl needs arch_prctl, set_tid_address, ioctl, writev, exit_group; one written in Zig needs arch_prctl, mmap, prlimit64, sigaltstack, write, exit_group; one built with glibc 2.39 needs in addition brk, fstat, getrandom, mprotect, readlinkat, rseq, set_robust_list. These define the first compatibility stage. |

## 4. Decisions

| ID | Decision | Reason | Source | State |
|---|---|---|---|---|
| D-01 | The kernel is a capability-based microkernel. Its object model follows seL4: typed kernel objects created from untyped memory, capability spaces, synchronous endpoints, notifications. Drivers, file systems, network, process management and Linux compatibility are user-mode servers. | Directive 1. Tenants of an inference host must be isolated by hardware-enforced boundaries, and a failing driver must not take the system down. seL4 is the verified reference for this model. | S-14 | A |
| D-02 | Everything written in this project is Zig 0.17.0 and assembly: kernel, loader, servers, C library, own tools, host tools. C is the language of applications built from upstream source, never of own code; the C header files of the C library are its interface and the only C text in own repositories. The Zig version is pinned exactly. Assembly is limited to entry and exit paths, context switch, processor start, single-instruction primitives and measured string operations. Third-party software is packaged from upstream source and is not own code. | Directive 12. One language gives one compiler, one build tool, one set of safety rules and no foreign-function boundary inside the trusted base. Zig keeps bounds and overflow checks in release builds, has no hidden allocation or control flow, and evaluates tables at compile time. | S-01, S-16 | A |
| D-03 | FreeBSD is the model for engineering practice and for the structure of services: split of machine-dependent and machine-independent code, page-table layer, ordered startup, assertion and lock-order checking, source layout, style, release engineering, ports. User-mode servers follow the FreeBSD design of their subsystem (VFS, network stack, device framework). The kernel object model follows D-01. | S-06 applied where directive 1 allows: FreeBSD's kernel is monolithic, its engineering discipline is not tied to that. | S-06, S-14 | A |
| D-04 | Linux compatibility is a user-mode server. The kernel's native interface is the Zethro capability interface (`docs/spec/12-syscalls.md`). A thread can be marked as foreign: its SYSCALL instructions are then delivered as messages to its supervisor, which implements the Linux x86-64 ABI (baseline Linux 7.0). Linux programs run unmodified. | Directive 1 forbids an ABI personality inside the kernel; S-02 requires Linux programs. Trap reflection keeps both. | S-02, S-14 | A |
| D-05 | No GPL code enters own repositories. Linux behaviour is implemented from its documentation, its user-space interface constants and black-box tests. BSD-licensed code may be translated to Zig with attribution. | Keeps the license of D-10 clean. | S-13 | A |
| D-06 | UEFI boot only, with an own loader in Zig. No BIOS path. Secure Boot stays off until a signing chain exists. | Every target machine has UEFI; the handoff contract stays ours. | S-01, S-08 | A |
| D-07 | `zig build` is the only build tool. No make, no external assembler, linker or image tool, no scripts. | The owner builds the system; one tool to install; reproducible builds. | S-08, S-16 | A |
| D-08 | Releases: 0.1 to 0.9 build the core kernel; 1.0 is the first stable kernel release with a frozen kernel interface; 2.0 adds the crucial elements next to the kernel; 3.0 is the minimal distribution release; 4.0 and later take up the emerging directives (section 5). | S-15. | S-15 | A |
| D-09 | amd64 only. The split of machine-dependent and machine-independent code is enforced so other architectures can follow. | S-03. | S-03 | A |
| D-10 | License: BSD-2-Clause for every file of own code and documentation. | S-13; matches the FreeBSD exemplar and D-05. | S-13 | A |
| D-11 | The project is named Zethro. The name is defined in one place, `build.zig`, from which banners, system identification and file names of images (lower case) take it. | S-13. | S-13 | A |
| D-12 | Repositories are local git repositories on the dedicated machine: `kernel` first; `base`, `ports`, `packages`, `infra` when their releases start. Branches: `main`, `stable/N`, `releng/N.M`, `vendor/*`, and one branch per plan increment. Changes land on `main` first. Release tags are signed. | S-12. | S-12 | A |
| D-13 | Standalone assembly is written in Intel syntax and assembled by the Zig toolchain; inline assembly only for single-instruction primitives. Structure offsets reach assembly through a generated include. | D-07; finding F-06. | S-01 | A |
| D-14 | One kernel binary for all supported CPUs, built for the x86-64-v2 integer instructions without SIMD and floating point; optional features are selected at run time. The loader refuses a CPU below this set before it loads the kernel. | The floor machines lack newer instructions. A kernel that never uses SIMD registers need not save them on entry. | S-03 | A |
| D-15 | Kernel execution model for 0.x and 1.x: the kernel runs with interrupts disabled on one stack per CPU, under one kernel lock; long operations have preemption points and are restartable. Finer locking is introduced only when a measurement on the reference machines shows the lock limits a budget of `docs/spec/01-overview.md`. | The simplest model that is correct on several processors, and the one the verified reference uses; kernel calls are short, so the lock is held for fractions of a microsecond. | S-14 | P |
| D-16 | The kernel has no heap. Every kernel object lives in memory its creator supplies through an untyped-memory capability; memory private to the kernel is sized once at boot. | Directive 11: no dynamic allocation in critical paths, and kernel memory use is accounted to whoever caused it. | S-14 | A |
| D-17 | Scheduling: fixed priorities with round robin inside a priority; each thread runs on a scheduling context that carries budget, period and processor; threads change processor only by explicit request. No load balancing and no heuristics in the kernel. | Directive 16; gives the parameter interface directives 6 to 10 need. | S-14 | A |
| D-18 | Kernel modules are layered: `lib`, `conf`, `abi` at the bottom; the core group of machine-dependent code and `kern`; `sys/kernel.zig` on top. The two core modules may import each other. Inside `sys/` only `sys/lib` imports the Zig standard library. | A trap handler needs the scheduler and the scheduler needs CPU primitives; everything else stays strictly layered and is checked by the lint tool. | S-04 | A |
| D-19 | Packaging: a ports tree in the FreeBSD form is the single maintained source; builds produce Debian-format source and binary packages with a signed index. At 3.0 they are installed by dpkg built from upstream source; a native package tool in Zig with Slackware-style commands and import of Slackware packages follows from 4.0; apt follows without repackaging. | Unifies the Slackware, Debian and FreeBSD models named in S-04 to S-06; S-17 puts own Zig tools at 4.0. | S-04, S-05, S-06, S-17 | P |
| D-20 | Userland: the base system of 3.0 is existing C software built from upstream source by the ports tree against the system C library: a POSIX shell, the core utilities, nano with ncurses, the compiler tools. Own tools in Zig follow from 4.0. BSD-style startup scripts; FHS 3.0 layout; root file system ext4. glibc is a package for software that needs it and runs under the Linux compatibility server. | S-17: the contract is POSIX and the C library, not the language; this is how the BSDs share software. | S-04, S-07, S-17 | A |
| D-21 | GPU compute: vendor Linux kernel drivers are hosted in a user-mode driver host that provides the Linux driver interfaces on Zethro services. Order: Intel (xe driver, OMIX stack), then NVIDIA, then AMD. | Vendor user space talks only to vendor Linux drivers; directive 1 keeps drivers out of the kernel; directive 5 makes this a 4.0 target. | S-07, S-14 | P |
| D-22 | Development is led by documents kept in the repository: this specification, `docs/spec/` as the technical contract, the plan, the coding standard and `AGENTS.md` as working instructions. A fact or an interface is specified before it is coded. | S-09, S-11. | S-09 | A |
| D-23 | Emerging directives are not implemented before 4.0. Until then each has reserved hooks, listed in `docs/spec/17-emerging.md`, that cost nothing when unused. Two parts of emerging directives are proven technology and arrive earlier, as section 2 states: determinism of the kernel (directive 16, from 0.4) and hybrid post-quantum signatures (directive 14, with the package tools of 3.0). | S-14: start with what is proven; do not let research risk into the core. | S-14 | A |
| D-24 | Post-quantum algorithms come from the Zig standard library (ML-KEM, ML-DSA), used in hybrid with X25519 and Ed25519. No own cryptographic algorithm is written. | Directive 14; SC-07 of the security checklist. | S-14 | P |
| D-25 | The system C library is own code written in Zig. It exports the C ABI, ships C header files, and implements the C standard library and the POSIX interfaces by calling the system servers through IPC. POSIX is a property of the library and the servers; the kernel has no POSIX call, no file and no terminal. musl is the reference for behaviour. C programs are compiled with the C compiler of the Zig toolchain against the library's headers and start files. The alternative on record is a port of musl. | S-17. Directive 1 keeps every ABI personality out of the kernel. A library call that goes straight to its server by IPC is the short path: no trap reflection, one hop. Zig exports the C ABI directly, so the library stays inside the one-language rule for own code. | S-16, S-17 | P |
| D-26 | Two ways to run existing software, in this order of preference: built from source against the system C library (D-25); as an unmodified Linux binary under the compatibility server (D-04), for software that exists only as a Linux binary or depends on Linux-specific interfaces, vendor GPU stacks first. | S-17 makes source compatibility the main road; S-02 and S-07 still need Linux binaries. | S-02, S-07, S-17 | A |

## 5. Releases

One deliverable and one exit criterion per release. Work on a release starts when the previous
one met its criterion.

| Release | Deliverable | Exit criterion |
|---|---|---|
| 0.1 | Boot | The loader starts the kernel; the kernel reaches `kernel: boot complete` on the serial console under the Haswell, EPYC, Opteron_G5 and max CPU models; a CPU below the floor is refused by name; every processor exception is reported. |
| 0.2 | Kernel memory | The kernel runs on its own page tables; physical memory is inventoried into untyped regions; kernel objects are created from untyped memory and returned; page-table and frame objects map and unmap; self-tests pass. |
| 0.3 | Interrupts, time, processors | Interrupt controllers and timers work with every fallback; all processors of the machine are online under the kernel lock; inter-processor messages and translation shootdown pass their self-tests. |
| 0.4 | Capabilities, threads, user mode | The root task runs in user mode with the initial capabilities; capability copy, mint, move, delete and revoke work; threads are scheduled by priority and budget on all processors. |
| 0.5 | IPC | Endpoints, notifications, capability transfer, fault delivery and foreign system call reflection work; the fast path meets the IPC budget on the reference machines. |
| 0.6 | Devices and shared memory | User-mode drivers receive interrupts, I/O ports and device memory by capability; kernel timers exist; the reference ring and shared buffer of the user library move data between two processes without a kernel copy. |
| 0.7 | Telemetry | Per-CPU trace buffers record IPC, faults, interrupts, context switches and kernel calls; overhead is within budget; a user-mode reader reports latency percentiles of the IPC benchmark. |
| 0.8 | Verification readiness | Kernel size, loop bounds and state machines are audited; models of capability derivation, IPC and scheduling are checked; kernel call fuzzing and multi-processor stress run without a kernel fault. |
| 0.9 | Release candidate | Boot media build reproducibly; the full test matrix and the hardware checklist pass on both reference machines; the kernel interface is reviewed for freezing. |
| 1.0 | Stable kernel | Kernel interface frozen and documented; all requirements of 1.0 verified; side-channel mitigations selected per CPU; signed release. |
| 2.0 | System services and POSIX | In user mode, all in Zig: system manager, memory and process managers, device manager with I/O memory protection and the first drivers, file and network services, a terminal service, the buffer service and the asynchronous I/O framework, telemetry tooling, the C library with the POSIX interfaces, and the Linux compatibility server. The system boots to a mounted file system and a terminal; nano and ncurses, compiled from unmodified source against the C library, edit a file there; static and dynamic Linux programs run. |
| 3.0 | Minimal distribution | Installable from ISO or USB; a base system of existing C software built from source by the ports tree: POSIX shell, core utilities, nano, compiler tools; signed packages installed by dpkg; Linux programs of the base set run unmodified; the system rebuilds its own kernel. |
| 4.0 | Emerging directives and own tools | GPU inference on the Intel stack with capability-mediated GPU memory; scheduling policy tables and user-mode controllers; energy accounting; post-quantum channels; own tools in Zig: shell, package manager, text editor, small utilities. Each directive has its own exit criterion in `docs/spec/17-emerging.md`. |
| later | Growth | Remaining emerging directives; NVIDIA and AMD stacks; apt; software at Hamm scale. |

## 6. Requirements

### 6.1 ARCH: architecture

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-ARCH-01 | The kernel implements only: address spaces, threads, scheduling, IPC, capabilities, delivery of interrupts and timers to user mode, and telemetry. Device drivers (other than the interrupt controllers, the timers and the boot console the kernel itself needs), file systems, network protocols, process management and foreign ABIs are not in the kernel. | M | 0.5 | 1 | S-14 | I | O |
| R-ARCH-02 | No operation on a kernel object succeeds without a capability to that object in the caller's capability space carrying the rights the operation needs. The kernel has no global names and no ambient authority. | M | 0.4 | 1 | S-14 | T, M | O |
| R-ARCH-03 | The kernel is at most 20,000 lines of code: non-blank, non-comment lines of Zig and assembly under `sys/`, test blocks excluded. The build counts them and `check` fails above the limit. | M | 0.1 | 11 | S-14 | T | O |
| R-ARCH-04 | Machine-independent code never touches hardware or registers. All such access goes through the public interface of `sys/amd64`. | M | 0.1 | - | S-04, S-06 | T | O |
| R-ARCH-05 | Each kernel subsystem is one Zig module with one public root file. Modules are layered as D-18 says, and the lint tool checks every import. | M | 0.1 | - | S-04 | T | O |
| R-ARCH-06 | Mechanism and policy are separate: the kernel offers mechanisms with explicit parameters; every policy choice is made in user mode and reaches the kernel through a capability-protected call. | M | 0.4 | 6, 7, 10, 16 | S-14 | I | O |
| R-ARCH-07 | After boot the kernel allocates no memory for itself. Every kernel object occupies memory supplied through an untyped capability; kernel-private memory is sized once at boot from the number of processors and the amount of memory. | M | 0.2 | 11 | S-14 | I, T | O |
| R-ARCH-08 | Kernel decisions are deterministic: no random numbers, no load balancing, no decision that depends on anything but the kernel state and the order of events. | M | 0.4 | 16 | S-14 | I, M | O |
| R-ARCH-09 | Kernel configuration is a named compile-time value in `sys/conf` (GENERIC, DEBUG). A disabled option leaves no code and no data in the image. | M | 0.1 | - | S-04 | I | O |
| R-ARCH-10 | INVARIANTS option: assertions on kernel invariants, on in DEBUG. | M | 0.1 | 11 | S-06 | T | O |
| R-ARCH-11 | Kernel log ring and panic path with register dump and symbolized backtrace, on serial port and framebuffer. | M | 0.1 | - | S-04 | T | O |
| R-ARCH-12 | Error policy: a kernel call fails with an error code and leaves no partial effect; a missing optional hardware feature degrades to a named fallback; a missing mandatory condition refuses the boot with one line; only untrustworthy kernel state panics. The table is in `docs/spec/01-overview.md`. | M | 0.1 | - | S-11 | I, T | O |
| R-ARCH-13 | Kernel startup is an ordered registry of stages: boot order is data, not call order. | M | 0.1 | - | S-06 | T | O |
| R-ARCH-14 | Machine-independent kernel code builds and runs as unit tests on the build machine against a stand-in for the machine-dependent module. | M | 0.2 | 11 | S-04 | U | O |
| R-ARCH-15 | A crash of a user-mode server or driver leaves the kernel and every unrelated server running; the system manager can restart it. | M | 2.0 | 1 | S-14 | T | O |
| R-ARCH-16 | The system supports a static configuration: the set of servers and the capabilities each receives are described in one manifest evaluated at boot, and nothing outside it is created. | M | 2.0 | 11, 16 | S-14 | T | O |

### 6.2 BLD: build and toolchain

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-BLD-01 | The toolchain is Zig 0.17.0 exactly; the build refuses any other version. A Zig upgrade is its own branch. | M | 0.1 | 12 | S-16 | T | O |
| R-BLD-02 | Own repositories contain no source in any language but Zig and assembly, no build script in another language and no generated file. Linker scripts, data files in Zig object notation, expectation files, documents (including the models under `docs/models`) and, in the `base` repository, the C header files of the C library are the only other file types; the lint tool rejects anything outside this list. | M | 0.1 | 12 | S-16 | T | O |
| R-BLD-03 | One entry point: `zig build` (all artifacts), `run`, `test`, `check`, later `iso`, `usb`, `docs`. | M | 0.1 | - | S-08 | T | O |
| R-BLD-04 | Building needs nothing but Zig. Boot image writers are host tools in the tree. The emulator and its firmware are needed only to run boot tests. | M | 0.9 | - | S-08 | T | O |
| R-BLD-05 | The kernel is built as `docs/spec/04-build-test.md` section 2.1 says: freestanding, x86-64-v2 integer set, kernel code model, no red zone, no SIMD, no floating point, LLVM backend, own runtime routines, stack probing kept (findings F-02 to F-05). | M | 0.1 | - | S-01 | T | O |
| R-BLD-06 | ReleaseSafe is the default optimize mode; Debug is supported. Runtime safety checks are on in both. | M | 0.1 | - | S-10 | T | O |
| R-BLD-07 | Same source and same Zig give bit-identical images. | S | 0.9 | - | S-04 | T | O |
| R-BLD-08 | The kernel file keeps its symbol table; a copy with debug information is produced for the debugger. | S | 0.1 | - | S-04 | I | O |
| R-BLD-09 | A lint tool in the tree enforces the mechanical rules of `docs/HACKING.md`, including the import rules and the verification rules that can be checked textually. It runs inside `check`. | M | 0.1 | 11 | S-11 | T | O |
| R-BLD-10 | `run` can start the emulator halted with a debugger port bound to the loopback address. | S | 0.1 | - | S-11 | T | O |
| R-BLD-11 | Standalone assembly follows D-13; every routine has a comment block (inputs, outputs, clobbers, effects), a Zig declaration and a test. | M | 0.1 | - | S-11 | T | O |
| R-BLD-12 | The system rebuilds its own kernel and base from source. | M | 3.0 | 12 | S-05 | T | O |

### 6.3 BOOT: boot and media

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-BOOT-01 | UEFI x86_64 loader written in Zig, installed as `\EFI\BOOT\BOOTX64.EFI`. | M | 0.1 | - | S-01 | T | O |
| R-BOOT-02 | The loader reads the kernel, the root task, the optional boot archive and a text configuration from the boot medium and validates every header and bound of what it interprets before use. | M | 0.1 | - | S-01, S-10 | T, U | O |
| R-BOOT-03 | The loader passes one versioned boot-info structure: memory map, framebuffer, ACPI root pointer, root task image, boot archive, command line, firmware runtime table, wall-clock time. | M | 0.1 | - | S-01 | T | O |
| R-BOOT-04 | The loader calls ExitBootServices and retries once on a stale map key. The kernel never calls boot services. | M | 0.1 | - | S-01 | T | O |
| R-BOOT-05 | The kernel runs in the upper half on page tables built by the loader from its first instruction, and on its own page tables from 0.2. | M | 0.2 | - | S-01 | T | O |
| R-BOOT-06 | Boot console on COM1 and on the firmware framebuffer, usable before memory management is up. After the root task starts, the kernel prints only when it panics. | M | 0.1 | - | S-01 | T, H | O |
| R-BOOT-07 | The loader refuses a CPU below the build-time instruction set and firmware in 5-level paging, naming the reason on the firmware console. The kernel refuses a CPU that lacks a mandatory feature. | M | 0.1 | - | S-03 | T | O |
| R-BOOT-08 | Boots under the emulated floor models (Haswell, Opteron_G5) and on real floor machines when available. | M | 0.1 | - | S-03 | T, H | O |
| R-BOOT-09 | Two media: an ISO9660 image with UEFI El Torito boot and a raw GPT disk image with a FAT32 system partition. Both boot in the emulator. | M | 0.9 | - | S-08 | T | O |
| R-BOOT-10 | Boots on both reference machines from USB with Secure Boot disabled. | M | 0.9 | - | S-08 | H | O |
| R-BOOT-11 | Reset and power-off through the firmware runtime service, with a fallback. | S | 0.9 | - | S-08 | T, H | O |
| R-BOOT-12 | Secure Boot with a signed loader and kernel; measured boot. | S | 3.0 | 14 | S-10 | H | O |

### 6.4 CPU: processor

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-CPU-01 | GDT with kernel and user segments in the order SYSCALL and SYSRET require; one GDT and one TSS per CPU. | M | 0.1 | - | S-01 | T | O |
| R-CPU-02 | IDT with 256 vectors, generated entry stubs, one trap-frame layout. | M | 0.1 | - | S-01 | T | O |
| R-CPU-03 | Separate stacks for double fault, NMI and machine check; an unmapped guard page under every kernel stack. | M | 0.2 | - | S-01 | T | O |
| R-CPU-04 | Every processor exception is decoded and reported. In kernel mode it panics; in user mode it becomes a fault message to the thread's supervisor. | M | 0.5 | 1 | S-01 | T | O |
| R-CPU-05 | Features are detected from CPUID at boot per CPU. A missing mandatory feature refuses the boot by name. Nothing else is assumed at build time. | M | 0.1 | - | S-03 | T, H | O |
| R-CPU-06 | Enabled when present: NX, write protection, SMEP, SMAP, UMIP, global pages, FSGSBASE, PCID. | M | 0.1 | - | S-10 | T, H | O |
| R-CPU-07 | Vendor differences live in per-vendor modules behind one interface; common code never tests the vendor. | M | 0.1 | - | S-11 | T, U | O |
| R-CPU-08 | Errata table keyed by vendor, family, model, stepping and microcode revision, applied per CPU and logged; each entry cites its vendor source and has a test. | M | 0.1 | - | S-11 | T, U | O |
| R-CPU-09 | MSR and CPUID are reached only through the wrappers of `sys/amd64`; numbers and bit layouts are named and cite their source. | M | 0.1 | - | S-11 | T | O |
| R-CPU-10 | User floating-point and vector state is saved and restored eagerly on a thread switch with the best XSAVE-family instruction the CPU and the errata table allow; the save area is sized from CPUID and lives in the thread object. | M | 0.4 | - | S-01 | T, H | O |
| R-CPU-11 | Per-CPU data through the GS base in kernel mode; FS and GS bases of user threads are saved and restored. | M | 0.4 | - | S-01 | T | O |
| R-CPU-12 | Topology per CPU: core type on hybrid processors, thread, core, package, cache sharing; reported to the root task. | S | 0.3 | - | S-03 | T, H | O |
| R-CPU-13 | Side-channel mitigations are chosen at boot from CPUID, the capability MSRs and the errata table: page-table isolation on affected CPUs, branch-predictor barriers on a switch between address spaces, buffer clearing where enumerated. | M | 1.0 | 1 | S-10 | H, T | O |

### 6.5 MEM: memory

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-MEM-01 | The kernel inventories physical memory from the boot-info: sorted, merged, overlap and wrap rejected; reserved, ACPI and firmware runtime regions are never handed out as memory. | M | 0.2 | - | S-01 | T, U | O |
| R-MEM-02 | All physical memory the kernel does not use itself is handed to the root task as untyped capabilities; device memory as device untyped capabilities. | M | 0.4 | 1 | S-14 | T | O |
| R-MEM-03 | Kernel objects are created only by retyping untyped memory. Retyping zeroes the memory, is bounded and preemptible, and can be undone by revoking the untyped capability. | M | 0.2 | 1, 11 | S-14 | T, U, M | O |
| R-MEM-04 | Four-level page tables; the kernel in the upper half; a direct map of physical memory with 2 MiB pages, and 1 GiB pages when the CPU has them. | M | 0.2 | - | S-01 | T | O |
| R-MEM-05 | No mapping is writable and executable, in the kernel or through any user mapping the kernel installs. | M | 0.4 | - | S-10 | T | O |
| R-MEM-06 | Address spaces are built from page-table objects and frame objects by capability invocation; the kernel half of every address space is identical and never visible to user mode. | M | 0.4 | 1 | S-14 | T | O |
| R-MEM-07 | Frames exist in 4 KiB, 2 MiB and 1 GiB sizes; a frame can be mapped in several address spaces, each mapping with its own rights not exceeding the capability's. | M | 0.4 | 3 | S-14 | T | O |
| R-MEM-08 | Removing a mapping or reducing its rights takes effect on every CPU before the call returns (translation shootdown), using process-context identifiers where the CPU and the errata table allow. | M | 0.4 | - | S-01 | T | O |
| R-MEM-09 | A kernel fault on a guard page or unmapped address panics with a diagnosis. A user fault becomes a fault message carrying address, instruction pointer and cause. | M | 0.5 | 1 | S-01 | T | O |
| R-MEM-10 | Limits by design: 52-bit physical addresses, 48-bit virtual addresses, 64 TiB of physical memory in the direct map. No structure is sized for a fixed amount of memory. | M | 0.2 | - | S-07 | I | O |
| R-MEM-11 | I/O address spaces: IOMMU page tables (Intel VT-d, AMD-Vi) as kernel objects, so a device reaches only frames mapped into its I/O space. | M | 2.0 | 1, 3, 5 | S-14 | T, H | O |
| R-MEM-12 | Memory given to user mode never carries old content: untyped memory is zeroed when retyped. | M | 0.2 | - | S-10 | T | O |

### 6.6 CAP: capabilities and objects

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-CAP-01 | Kernel object types of 1.0: untyped, capability node, thread, scheduling context, endpoint, notification, address space, page table (three levels), frame (three sizes), interrupt handler, I/O port range, timer; and the control capabilities for interrupts, I/O ports, scheduling, tracing and the platform (reset, power-off). Two further capability types are internal: reply and zombie. | M | 0.6 | 1 | S-14 | T | O |
| R-CAP-02 | A capability is two machine words; a capability slot adds two words of derivation links. An object has no kernel overhead besides its own state. | M | 0.4 | 1 | S-14 | I | O |
| R-CAP-03 | Capability addresses are resolved through at most four capability nodes; the lookup is bounded and takes no lock other than the kernel lock. | M | 0.4 | 1, 11 | S-14 | U, B | O |
| R-CAP-04 | Operations on capabilities: copy, mint (reduce rights, set a badge), move, delete, revoke. Rights can only be reduced. | M | 0.4 | 1 | S-14 | T, U, M | O |
| R-CAP-05 | Revoke removes every capability derived from the revoked one, on all CPUs, before the memory of the object can be reused; it is preemptible and restartable. | M | 0.4 | 1, 11 | S-14 | T, M | O |
| R-CAP-06 | A capability cannot be forged, guessed or altered from user mode: capabilities are stored only in kernel memory and named by address in the caller's own capability space. | M | 0.4 | 1 | S-14 | T, M | O |
| R-CAP-07 | Deleting the last capability to an object destroys the object and releases what it held; threads blocked on it are woken with an error. A capability node or thread found inside one that is being destroyed is detached and releases its content when its memory is revoked. Destruction never recurses. | M | 0.5 | 1 | S-14 | T, U | O |
| R-CAP-08 | Endpoint and notification capabilities carry a 64-bit badge set at mint time and delivered to the receiver, so a server identifies its clients without a kernel name space. | M | 0.5 | 1 | S-14 | T | O |
| R-CAP-09 | The root task starts with capabilities to all untyped memory, its own objects, and the control capabilities; nothing else in the system has authority that was not handed down from these. | M | 0.4 | 1 | S-14 | T, I | O |
| R-CAP-10 | Capability lookup plus rights check costs at most 60 cycles for a one-level capability space on the reference machines. | S | 0.5 | 1 | S-14 | B | O |

### 6.7 IPC

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-IPC-01 | Synchronous IPC through endpoints: send, receive, call, reply, and reply-and-receive as one kernel call. | M | 0.5 | 2 | S-14 | T | O |
| R-IPC-02 | A message is a label, up to 1000 words (8000 bytes) and up to 4 capabilities. The first 4 words travel in registers; the rest in the per-thread IPC buffer. | M | 0.5 | 2 | S-14 | T, U | O |
| R-IPC-03 | Fast path: a call or reply-and-receive of at most 4 words without capabilities, to a waiting partner on the same CPU, switches directly to the partner without entering the scheduler. | M | 0.5 | 2 | S-14 | T, B | O |
| R-IPC-04 | Notifications: a 64-bit word of flags; signalling never blocks and is safe from interrupt context; a thread can wait on a notification alone or together with an endpoint. | M | 0.5 | 2, 4 | S-14 | T | O |
| R-IPC-05 | Capabilities are transferred through an endpoint only if the sender's endpoint capability carries the grant right. | M | 0.5 | 1 | S-14 | T, M | O |
| R-IPC-06 | Faults of a thread (page fault, exception, foreign system call) are delivered as messages to its fault endpoint; the reply resumes or modifies the thread. | M | 0.5 | 1 | S-14 | T | O |
| R-IPC-07 | Every IPC operation is bounded: the longest non-preemptible section is the copy of one maximal message. No IPC path allocates. | M | 0.5 | 2, 11 | S-14 | I, B | O |
| R-IPC-08 | Non-blocking variants of send and receive exist; a blocked IPC ends with an error when the endpoint is deleted. | M | 0.5 | 4 | S-14 | T | O |
| R-IPC-09 | IPC to a thread on another CPU completes the transfer under the kernel lock, makes the partner ready on its own CPU and requests a reschedule there; correctness does not depend on CPU placement. | M | 0.5 | 2 | S-14 | T | O |
| R-IPC-10 | Payloads larger than the inline limit are passed as frame capabilities or through memory shared beforehand; the kernel provides no other bulk copy. | M | 0.5 | 2, 3 | S-14 | I | O |

### 6.8 SCH: threads and scheduling

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-SCH-01 | Threads are kernel objects with an explicit state machine; every transition is listed in `docs/spec/11-scheduling.md`. | M | 0.4 | 11 | S-14 | U, M | O |
| R-SCH-02 | 256 fixed priorities; the highest-priority runnable thread of a CPU runs; round robin among equals. | M | 0.4 | 16 | S-14 | T, U | O |
| R-SCH-03 | A thread runs only while bound to a scheduling context that has budget; a scheduling context carries budget, period and CPU, and is configured only with the scheduling control capability of that CPU. | M | 0.4 | 6, 16 | S-14 | T, U | O |
| R-SCH-04 | A thread may set priorities only up to its own maximum controlled priority. | M | 0.4 | 1 | S-14 | T | O |
| R-SCH-05 | Preemption by the timer at budget end and by a higher-priority wake-up; one-shot timer programming, no periodic tick when a CPU is idle. | M | 0.4 | 8 | S-14 | T | O |
| R-SCH-06 | A thread changes CPU only when its scheduling context is reconfigured. The kernel never migrates threads on its own. | M | 0.4 | 16 | S-14 | T, I | O |
| R-SCH-07 | Consumed time is accounted per scheduling context and readable through its capability. | M | 0.4 | 7, 8 | S-14 | T | O |
| R-SCH-08 | Scheduling parameters form a versioned parameter record (priority, budget, period, CPU, and reserved hint fields that the kernel validates and otherwise ignores until 4.0). | M | 1.0 | 6, 10 | S-14 | I | O |
| R-SCH-09 | Budget donation across IPC, so a server without its own scheduling context runs on its client's. | S | 2.0 | 2 | S-14 | T | O |

### 6.9 TMR: time

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-TMR-01 | The TSC frequency is taken from CPUID where enumerated, else calibrated against the PIT, then the HPET, then the ACPI timer; a dead reference timer is detected and skipped. | M | 0.3 | - | S-01 | T, H | O |
| R-TMR-02 | Kernel time is a monotonic count of nanoseconds since boot derived from the TSC when it is invariant, else from the fallback counter. | M | 0.3 | - | S-01 | T | O |
| R-TMR-03 | The LAPIC timer of each CPU is the kernel's only timer interrupt, in TSC-deadline mode when available, else in one-shot count-down mode. | M | 0.3 | - | S-01 | T, H | O |
| R-TMR-04 | Timer objects: a user thread arms a deadline and receives a notification at or after it. | M | 0.6 | 4 | S-14 | T | O |
| R-TMR-05 | The root task is told the TSC frequency and the boot wall-clock time; reading time needs no kernel call where the clock is the TSC, and one kernel call elsewhere. | M | 0.4 | 2 | S-14 | T | O |

### 6.10 SMP: processors

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-SMP-01 | CPUs are enumerated from the ACPI MADT, both LAPIC and x2APIC entries. | M | 0.3 | - | S-01 | T, H | O |
| R-SMP-02 | Other CPUs start by INIT and start-up messages through a trampoline below 1 MiB; each gets its own stacks, GDT, TSS, per-CPU data, LAPIC and timer. | M | 0.3 | - | S-01 | T, H | O |
| R-SMP-03 | All CPUs the MADT reports come online on both reference machines; design limit 256; a CPU that does not start is logged and left out. | M | 0.3 | - | S-01 | T, H | O |
| R-SMP-04 | The kernel execution model is D-15: one kernel lock, taken on every entry and released on every exit. | M | 0.3 | 11, 16 | S-14 | T, M | O |
| R-SMP-05 | Inter-processor messages: reschedule, translation shootdown, release of a running thread, stop for panic (by NMI). | M | 0.3 | - | S-01 | T | O |
| R-SMP-06 | LAPIC in xAPIC and x2APIC mode, x2APIC preferred; IOAPIC; legacy controllers masked. | M | 0.3 | - | S-01 | T, H | O |
| R-SMP-07 | The time the kernel lock is held is recorded by telemetry; its 99.9th percentile on the reference machines is reported at every release. | M | 0.7 | 13 | S-14 | B | O |

### 6.11 SYS: kernel interface

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-SYS-01 | Entry by SYSCALL and return by SYSRET, or by IRET when the return address is not canonical; SWAPGS discipline on every path. | M | 0.4 | - | S-01 | T | O |
| R-SYS-02 | The kernel interface has fewer than 16 kernel calls (nine at release 1.0); everything else is an invocation of a capability. Numbers, registers and error codes are defined once in `sys/abi` and compiled into kernel and user library. | M | 0.5 | 1, 11 | S-14 | I, U | O |
| R-SYS-03 | Every argument of every call is validated before any state changes: capability type and rights, lengths, addresses, flag bits (unknown bits are an error). | M | 0.4 | - | S-10 | U, T | O |
| R-SYS-04 | A failed call returns one error code of a fixed list and changes nothing. | M | 0.4 | 11 | S-11 | U, M | O |
| R-SYS-05 | The kernel never follows a user pointer. It touches memory that user mode can also reach only in the IPC buffers of the threads taking part in a transfer and in trace buffers, each through frames registered beforehand by capability. | M | 0.5 | 1 | S-10 | I, T | O |
| R-SYS-06 | Foreign threads: a thread marked foreign has every SYSCALL delivered as a fault message with the call number and its six arguments; the supervisor reads and writes the other registers through the thread capability and resumes the thread by the reply. | M | 0.5 | 1 | S-02 | T | O |
| R-SYS-07 | The kernel interface carries a version; the root task information page states it; from 1.0 on a released interface never changes incompatibly within a major version. | M | 1.0 | - | S-04 | I | O |
| R-SYS-08 | A debug console call exists only in the DEBUG configuration. | M | 0.4 | - | S-10 | T | O |

### 6.12 DEV: device access from user mode

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-DEV-01 | An interrupt is delivered as a notification to the holder of its interrupt handler capability; the source stays masked until the holder acknowledges. | M | 0.6 | 1 | S-14 | T | O |
| R-DEV-02 | I/O ports are reached through I/O port capabilities that name a range. | M | 0.4 | 1 | S-14 | T | O |
| R-DEV-03 | Device memory is mapped from device frames, never executable, with the cache attribute the driver asks for. | M | 0.6 | 1 | S-14 | T | O |
| R-DEV-04 | The kernel itself drives only: LAPIC, IOAPIC, the timers it calibrates with, and the boot console. It parses only the ACPI tables these need. | M | 0.3 | 1 | S-14 | I | O |
| R-DEV-05 | Message-signalled interrupts (MSI, MSI-X) are allocated and delivered by capability. | M | 2.0 | 1, 5 | S-07 | T, H | O |
| R-DEV-06 | A driver for a DMA-capable device runs with an I/O space (R-MEM-11) where the machine has an IOMMU; where it has none the boot log says that such drivers are part of the trusted base. | M | 2.0 | 1 | S-14 | T, H | O |

### 6.13 ZC and AIO: data paths

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-ZC-01 | The kernel copies message payloads only up to the inline limit of R-IPC-02. Everything larger moves by mapping frames. | M | 0.5 | 3 | S-14 | I | O |
| R-ZC-02 | The user library provides a shared buffer: frames allocated once, shared by capability with per-holder rights, with explicit ownership transfer. | M | 0.6 | 3 | S-14 | T | O |
| R-ZC-03 | The buffer service pins buffers once and maps them into processes and device I/O spaces; storage to user, user to network and process to process transfers of bulk data perform no copy. | M | 2.0 | 3 | S-14 | T, B | O |
| R-ZC-04 | Zero-copy paths storage to GPU, GPU to CPU and GPU to network. | M | 4.0 | 3, 5 | S-07 | H, B | O |
| R-ZC-05 | Every copy of bulk data on a data path is counted by telemetry, so a regression from zero-copy is visible. | S | 2.0 | 3, 13 | S-14 | B | O |
| R-AIO-01 | Ring convention: a submission ring and a completion ring in shared memory, single producer and single consumer each, with a notification per direction as doorbell; layout in `docs/spec/10-ipc.md`. | M | 0.6 | 4 | S-14 | T, U | O |
| R-AIO-02 | Submitting and completing take no kernel call while the peer is running; a doorbell is signalled only when the peer declared that it sleeps. | M | 0.6 | 4 | S-14 | T, B | O |
| R-AIO-03 | The reference ring of the user library passes its tests under contention on all CPUs. | M | 0.6 | 4 | S-14 | T | O |
| R-AIO-04 | One asynchronous interface serves storage, network and accelerator transfers; no blocking call lies on its hot path. | M | 2.0 | 4 | S-14 | T, B | O |
| R-AIO-05 | A latency-critical client may poll a device queue directly through mapped device memory when its capabilities allow it. | S | 2.0 | 4 | S-14 | T | O |

### 6.14 TEL: telemetry

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-TEL-01 | One trace buffer per CPU, written only by that CPU with interrupts disabled, without locks, in a frame supplied through the trace control capability; user mode reads it through its own read-only mappings of that frame. | M | 0.7 | 13 | S-14 | T | O |
| R-TEL-02 | Events: kernel entry and exit, IPC send and receive, fast-path IPC, fault, interrupt, context switch, capability operation, kernel lock hold time. Each record carries a TSC timestamp, CPU and thread identity. | M | 0.7 | 13 | S-14 | T | O |
| R-TEL-03 | Event classes are switched at run time through the trace control capability; a disabled class costs one test of a per-CPU word. | M | 0.7 | 13 | S-14 | B | O |
| R-TEL-04 | Overhead on the IPC round-trip benchmark: at most 1 percent with tracing built in and disabled; at most 5 percent with IPC events enabled. | M | 0.7 | 13 | S-14 | B | O |
| R-TEL-05 | Counters per CPU (kernel calls, interrupts, faults, context switches, lost trace records) are readable without stopping the system. | M | 0.7 | 13 | S-14 | T | O |
| R-TEL-06 | A user-mode daemon drains the buffers; tools report 50th, 99th and 99.9th percentile latency for every critical path. | M | 2.0 | 13 | S-14 | B | O |
| R-TEL-07 | Trace records never contain message contents or memory contents. | M | 0.7 | 13 | S-10 | I | O |

### 6.15 VER: verification readiness

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-VER-01 | Every loop in the kernel has a bound stated in a comment; a loop whose bound depends on user-controlled size has a preemption point. | M | 0.1 | 11 | S-14 | T, I | O |
| R-VER-02 | No recursion in the kernel. | M | 0.1 | 11 | S-14 | T | O |
| R-VER-03 | Every kernel object with states has its state machine in `docs/spec`: states, transitions, the event of each transition. Code names the same states. | M | 0.4 | 11 | S-14 | I, M | O |
| R-VER-04 | The kernel's global invariants are listed in `docs/spec` and checked by an audit function under INVARIANTS after every kernel call in DEBUG test runs. | M | 0.8 | 11 | S-14 | T | O |
| R-VER-05 | TLA+ models of capability derivation and revocation, of IPC, and of scheduling are kept in `docs/models`, model-checked, and reviewed against the code at every release. | M | 0.8 | 11, 16 | S-14 | M | O |
| R-VER-06 | Kernel calls are fuzzed from user mode with random capability addresses, labels and arguments without a kernel fault or invariant violation. | M | 0.8 | 11 | S-10 | T | O |
| R-VER-07 | Longest execution path of each kernel call between preemption points is measured and reported per release. | S | 0.8 | 11, 16 | S-14 | B | O |
| R-VER-08 | Every specification rule that code implements is cited in the code by chapter and rule ID, so a reviewer or a prover can trace it. | M | 0.1 | 11 | S-11 | I | O |

### 6.16 SEC: security

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-SEC-01 | The OWASP secure coding practices apply to every component through the checklist SC-01 to SC-13 of `docs/execution_plan.md` section 3. Injection classes are mitigated on every interface; SQL injection and cross-site scripting wherever SQL or HTML is produced or consumed. | M | 0.1 | - | S-10 | I | O |
| R-SEC-02 | Release kernels keep runtime safety checks (bounds, overflow, null, unreachable). An exception needs a measured reason in a comment. | M | 0.1 | - | S-10 | T | O |
| R-SEC-03 | Parsers of outside input (kernel and root image, configuration, boot archive, ACPI tables, later file systems, packages, network) are bounds-checked, unit tested and fuzzed. | M | 0.1 | - | S-10 | U | O |
| R-SEC-04 | The only data that crosses from user mode into the kernel is register contents and the calling thread's IPC buffer; both are validated before use (R-SYS-03, R-SYS-05). | M | 0.5 | 1 | S-10 | I, T | O |
| R-SEC-05 | Confinement: a thread can affect only objects it holds capabilities to; the model of R-VER-05 states and checks this property. | M | 0.8 | 1 | S-14 | M | O |
| R-SEC-06 | No kernel address and no content of kernel memory is observable from user mode through any kernel call, fault message or trace record, except what the root task information states (and limit L-06). | M | 0.5 | 1 | S-10 | I, T | O |
| R-SEC-07 | Test hooks that force faults exist only in the DEBUG configuration. | M | 0.1 | - | S-10 | T | O |
| R-SEC-08 | Kernel address randomization. | S | 2.0 | - | S-10 | T | O |
| R-SEC-09 | Package, repository and release signatures are verified before use and are hybrid signatures (R-PQC-01). | M | 3.0 | 14 | S-05 | T | O |
| R-SEC-10 | The system random source combines CPU sources with timing entropy in a user-mode service; the kernel itself uses no randomness (R-ARCH-08). | M | 2.0 | 16 | S-10 | U | O |

### 6.17 PERF: performance

Budgets with their numbers are in `docs/spec/01-overview.md` section 5.

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-PERF-01 | Fast-path IPC round trip (call and reply-and-receive, 4 words, same CPU) on the reference machines: at most 500 ns. | M | 0.5 | 2 | S-14 | B | O |
| R-PERF-02 | IPC round trip with a full inline message of 8000 bytes: at most 1 microsecond. | M | 0.5 | 2 | S-14 | B | O |
| R-PERF-03 | Assembly is written only where hardware requires it or a measurement justifies it; each file says which. | M | 0.1 | - | S-01 | I | O |
| R-PERF-04 | A benchmark set in the tree measures IPC, notification, capability operations, mapping, fault delivery and context switch; results are recorded per release for both reference machines. | M | 0.5 | 2, 13 | S-14 | B | O |
| R-PERF-05 | A foreign system call answered by the compatibility server without further IPC completes in at most 1.5 microseconds on the reference machines. | S | 2.0 | 2 | S-02 | B | O |

### 6.18 QA: verification by test

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-QA-01 | Every increment ends with automated boot tests in the emulator that assert on the serial log. | M | 0.1 | - | S-11 | T | O |
| R-QA-02 | Boot test matrix: CPU counts 1 to 16; small and large memory; CPU models of both vendors at floor and current level; below-floor models that must be refused; timer variants; Debug and ReleaseSafe; GENERIC and DEBUG. Paths the emulator cannot offer run under hardware virtualization on the dedicated machine. | M | 0.9 | - | S-03, S-11 | T | O |
| R-QA-03 | In-kernel self-tests run at boot under a configuration option. | M | 0.2 | - | S-04 | T | O |
| R-QA-04 | A user-mode test suite, started by the test root task, exercises every kernel call and every object method, with negative cases for every error code. | M | 0.9 | 11 | S-11 | T | O |
| R-QA-05 | Tests are committed before the code they test. | M | 0.1 | - | S-11 | I | O |
| R-QA-06 | A hardware checklist is executed on both reference machines per release; results go to `docs/HARDWARE.md`. | M | 0.9 | - | S-03 | H | O |
| R-QA-07 | Every branch offered for merge passes build, lint, unit tests and the quick boot matrix; the full matrix runs nightly on the dedicated machine. | M | 0.9 | - | S-12 | T | O |
| R-QA-08 | Defects are tracked as files in the repository; every fixed defect gets a regression test. | S | 1.0 | - | S-12 | I | O |

### 6.19 DOC: documentation and code standard

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-DOC-01 | Each source file starts with the SPDX line and a header: purpose, FreeBSD or seL4 counterpart, specifications used. | M | 0.1 | - | S-04 | T | O |
| R-DOC-02 | Each public function documents its contract: context, errors, preconditions, postconditions. | M | 0.1 | 11 | S-04 | T, I | O |
| R-DOC-03 | Comments explain why. Hardware constants are named and cite manual and section. | M | 0.1 | - | S-04 | I | O |
| R-DOC-04 | Code is `zig fmt` clean, at most 100 columns, snake_case functions and variables, PascalCase types. | M | 0.1 | - | S-10 | T | O |
| R-DOC-05 | Each subsystem directory has a README: scope, interfaces, invariants, tests. | M | 0.1 | - | S-04 | T | O |
| R-DOC-06 | `docs/` holds this specification, the execution plan, the architecture page, the coding standard and the specification chapters; from 0.9 also the build guide and the hardware record. The kernel interface manual is a build product (`zig build docs`). | M | 0.9 | - | S-09 | I | P |
| R-DOC-07 | The source tree of the release is shown as a tree diagram in this document and kept current with the plan. | M | 0.1 | - | S-09 | I | D |
| R-DOC-08 | `docs/execution_plan.md` divides the work into increments with files, tasks, evidence and the requirements each closes. | M | 0.1 | - | S-09 | I | D |
| R-DOC-09 | `docs/ARCHITECTURE.html` explains the whole design to a reader new to the project and is revised with the design. | M | 0.1 | - | S-09 | I | D |
| R-DOC-10 | `docs/spec/` is the technical contract in chapters. The chapters an increment reads are complete before its code starts. | M | 0.1 | 11 | S-09, S-11 | I | D |
| R-DOC-11 | `AGENTS.md`, `CONTRIBUTING.md` and `docs/HACKING.md` hold the working instructions, the change workflow and the coding standard. | M | 0.1 | - | S-09 | I | D |
| R-DOC-12 | The kernel interface manual documents every kernel call, object method, error code and structure of the frozen interface; it is generated from the interface definitions, which the build also checks against the specification. | M | 1.0 | - | S-09 | I | O |
| R-DOC-13 | Install guide and user guide. | M | 3.0 | - | S-09 | I | O |

### 6.20 PRC: process

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-PRC-01 | Work proceeds one increment at a time; each is reviewed and accepted by the project owner before it merges. | M | 0.1 | - | S-09 | I | P |
| R-PRC-02 | Branch model D-12. `main` always builds and passes `check`. Release tags are signed. | M | 0.1 | - | S-12 | T | O |
| R-PRC-03 | Commit subject `area: summary`, imperative, at most 50 characters; the body says why and cites requirement IDs. | M | 0.1 | - | S-12 | I | O |
| R-PRC-04 | Every delivery explains each section of the code it adds. | M | 0.1 | - | S-10 | I | O |
| R-PRC-05 | MAINTAINERS maps directories to owners; UPDATING records changes that need user action. | S | 1.0 | - | S-06 | I | O |
| R-PRC-06 | After 1.0: a point release every 3 months, a major release every 12 months. | S | 1.0 | - | S-12 | I | O |

### 6.21 USR: system services

All in user mode, all in Zig, in the `base` repository. Design: `docs/spec/15-userland.md`.

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-USR-01 | System manager: the root task. Starts the servers named in the manifest, hands each exactly the capabilities the manifest lists, restarts a server that fails. | M | 2.0 | 1, 11 | S-14 | T | O |
| R-USR-02 | Memory manager: owns untyped memory, serves address space construction and page faults, enforces memory budgets per client. | M | 2.0 | 1 | S-14 | T | O |
| R-USR-03 | Process manager: creates and destroys processes and threads, loads ELF programs, keeps the process tree. | M | 2.0 | 1 | S-14 | T | O |
| R-USR-04 | Device manager: enumerates PCI Express through the ACPI tables, starts one driver process per device with exactly its device memory, interrupt and I/O space capabilities. | M | 2.0 | 1 | S-14 | T, H | O |
| R-USR-05 | Drivers of 2.0: serial console, framebuffer console, PS/2 and USB keyboard, xHCI, NVMe, AHCI, virtio block and network, one family of Ethernet adapters present in the reference machines. | M | 2.0 | 1 | S-07 | T, H | O |
| R-USR-06 | File service with a file-system layer after the FreeBSD VFS: memory, device and ext4 file systems, FAT for the system partition. | M | 2.0 | 3, 4 | S-06 | T | O |
| R-USR-07 | Network service after the FreeBSD stack: IPv4, IPv6, TCP, UDP, sockets. | M | 2.0 | 3, 4 | S-06 | T | O |
| R-USR-08 | Every service interface is declared once as a Zig protocol description from which client and server stubs are generated at compile time. | M | 2.0 | 10, 11 | S-14 | U | O |
| R-USR-09 | Init and service control written in Zig; BSD-style startup scripts; FHS 3.0 layout; plain-text configuration. | M | 3.0 | - | S-04 | T | O |
| R-USR-10 | Base system from existing C software, built from upstream source by the ports tree against the system C library: a POSIX shell, core utilities, nano with ncurses, the compiler tools; functionally the Slackware `a` and `ap` series over time. | M | 3.0 | - | S-04, S-17 | A | O |
| R-USR-11 | The base system is free software; non-free vendor stacks live in a separate `nonfree` section. | M | 3.0 | - | S-05 | I | O |
| R-USR-12 | UTF-8 by default in console and tools. | S | 3.0 | - | S-05 | A | O |
| R-USR-13 | Own tools written in Zig: a shell, a package manager with Slackware-style commands and import of Slackware packages, a text editor, ports of small utilities. | S | 4.0 | 12 | S-17 | T, A | O |

### 6.22 PSX: POSIX and the C library

Stages in section 7.1. Design: `docs/spec/15-userland.md` section 10.

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-PSX-01 | The system C library provides the C17 standard library and the POSIX.1-2024 interfaces its stages name, with C header files; it is own code in Zig (D-25). | M | 2.0 | 12 | S-17 | A, U | O |
| R-PSX-02 | POSIX calls are implemented in the C library by IPC to the system servers. The kernel has no POSIX call and knows no file, process identifier, signal or terminal (R-ARCH-01). | M | 2.0 | 1 | S-14, S-17 | I | O |
| R-PSX-03 | Files: open, close, read, write, lseek, the stat family, directories, dup, pipes, fcntl, select and poll, through the library's descriptor table and the file service. | M | 2.0 | - | S-17 | A | O |
| R-PSX-04 | Terminal: `/dev/tty`, `/dev/console` and pseudo-terminals; termios with canonical and raw input, the control characters, output processing and window size; the terminal requests of ioctl; job-control signals. | M | 2.0 | - | S-17 | A | O |
| R-PSX-05 | Processes: fork, the exec family, posix_spawn, the wait family, exit, signals with sigaction, process groups and controlling terminals, the environment. | M | 2.0 | - | S-17 | A | O |
| R-PSX-06 | Memory, threads and time: malloc, the mmap family, POSIX threads with thread-local storage, clocks, timers and sleep. | M | 2.0 | - | S-17 | A | O |
| R-PSX-07 | Gate: nano and ncurses build from unmodified upstream source with the ports tools and run on the console terminal: open, edit, search, save, resize. | M | 2.0 | - | S-17 | A | O |
| R-PSX-08 | Gate: a POSIX shell, the core utilities of the base set and make build from upstream source, run, and pass their own test suites where they have them. | M | 3.0 | - | S-17 | A | O |
| R-PSX-09 | A library call costs one round trip to its server and no more: a write of one byte to the terminal completes in at most 2 microseconds on the reference machines; process identity and clock reads need no IPC. | S | 2.0 | 2 | S-17 | B | O |
| R-PSX-10 | Conformance is measured per release by named subsets of open test suites for the C library and for POSIX; results are recorded. | M | 3.0 | - | S-17 | A | O |

### 6.23 LNX: Linux compatibility

Stages in section 7. Design: `docs/spec/15-userland.md` section 6.

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-LNX-01 | Linux x86-64 ELF programs run unmodified, without recompilation and without added libraries, under the compatibility server. | M | 2.0 | 1 | S-02 | A | O |
| R-LNX-02 | The server implements Linux call numbers, structures, flags and error codes of baseline 7.0, and reports the system as `Linux` with a compatible release. | M | 2.0 | - | S-02 | A | O |
| R-LNX-03 | Names and formats under `/proc`, `/sys` and `/dev` that programs depend on are provided by the server per stage and listed in its specification chapter in the `base` repository. | M | 2.0 | - | S-02 | A | O |
| R-LNX-04 | Each compatibility environment is its own server instance with its own capabilities; two environments share nothing they were not both given. | M | 2.0 | 1 | S-07, S-14 | T | O |
| R-LNX-05 | Calls that programs probe first are either implemented or fail with exactly the Linux error for a missing call. | M | 2.0 | - | S-02 | A | O |
| R-LNX-06 | A behaviour shipped in a release never changes incompatibly. | M | 3.0 | - | S-05 | A | O |
| R-LNX-07 | Each stage is measured by its gate programs and a named subset of the Linux Test Project. | M | 2.0 | - | S-02 | A | O |
| R-LNX-08 | In-thread reflection: foreign system calls are handled by supervisor code running in the same thread without an IPC round trip. | S | 3.0 | 2 | S-02 | B | O |

### 6.24 PKG and DST: packages and distribution

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-PKG-01 | Ports tree in the FreeBSD form, one directory per port: `build.zig`, `distinfo`, `pkg-descr`, `pkg-plist`, `patches/`, dependency list. | M | 3.0 | - | S-06 | I | O |
| R-PKG-02 | Builds produce Debian-format binary packages and, for each, a source package; a signed repository index with the sections `main` and `nonfree`. | M | 3.0 | - | S-05 | T | O |
| R-PKG-03 | Packages are installed, removed and upgraded with dependency checks by dpkg built from upstream source; signatures are verified before dpkg sees a package (R-SEC-09). | M | 3.0 | - | S-05, S-17 | T | O |
| R-PKG-04 | Metapackages pin exact versions of their parts through their dependencies, so a combination that is not listed cannot be installed. | M | 3.0 | - | S-07 | T | O |
| R-PKG-05 | Text-mode installer from ISO or USB to disk. | M | 3.0 | - | S-08 | T, H | O |
| R-PKG-06 | Development set: gcc, binutils, make and Zig run natively and build programs. | M | 3.0 | - | S-05 | A | O |
| R-PKG-07 | apt and dpkg-compatible tools on the existing packages. | M | later | - | S-05 | A | O |
| R-PKG-08 | Software at Hamm scope and scale: web and SQL servers, X, scripting languages; 1,500 binary packages. | S | later | - | S-05 | A | O |

### 6.25 Emerging directives

Targets from 4.0 on (D-23). Each is refined into a design and an exit criterion in
`docs/spec/17-emerging.md` before its work starts.

| ID | Requirement | Pri | Rel | Dir | Src | Chk | St |
|---|---|---|---|---|---|---|---|
| R-GPU-01 | GPU memory is represented by kernel-mediated objects: device frames and I/O space mappings held by capability; no process reaches GPU memory of another without a capability. | M | 4.0 | 5 | S-07, S-14 | T, H | O |
| R-GPU-02 | GPU drivers run in user mode in a driver host and submit work through doorbell registers mapped by capability. | M | 4.0 | 5 | S-14 | H | O |
| R-GPU-03 | The driver host provides the Linux driver interfaces needed by pinned vendor kernel drivers, built from their unmodified source. | M | 4.0 | 5 | S-07 | H | O |
| R-GPU-04 | Intel: the xe driver serves Arc Pro B50 to B70; the OMIX user space at one pinned release runs unmodified in a compatibility environment; `clinfo`, `xpu-smi discovery` and `sycl-ls` list the GPU; a SYCL program prints from it. | M | 4.0 | 5 | S-07 | A, H | O |
| R-GPU-05 | Peer-to-peer DMA between devices is possible only between frames mapped into both I/O spaces by capability. | M | 4.0 | 3, 5 | S-14 | H | O |
| R-GPU-06 | Inference runs in containers: one compatibility environment per container with device capabilities injected by manifest. | M | 4.0 | 1, 5 | S-07 | A | O |
| R-GPU-07 | NVIDIA (open kernel modules, CUDA user space), then AMD (amdgpu with KFD, ROCm user space), each with its own gate. | M | later | 5 | S-07 | A, H | O |
| R-GPU-08 | Published performance figures are own measurements per card. | M | 4.0 | 13 | S-07 | B | O |
| R-AIS-01 | Scheduling policy for inference workloads is computed offline from traces and deployed as a table evaluated in user mode in bounded time. | M | 4.0 | 6 | S-14 | B | O |
| R-AIS-02 | The policy distinguishes prefill and decode phases, places thread groups on cores together, and ranks latency-sensitive inference above background work, only by setting scheduling context parameters. | M | 4.0 | 6 | S-14 | B | O |
| R-AIS-03 | No learned model executes in the kernel. | M | 4.0 | 6, 16 | S-14 | I | O |
| R-AIS-04 | Controllers run in user mode, read telemetry through shared memory and write parameters through capability invocations; the kernel validates every parameter against bounds. | M | 4.0 | 7 | S-14 | T | O |
| R-AIS-05 | A failing or absent controller leaves the system on the static default policy. | M | 4.0 | 7 | S-14 | T | O |
| R-AIS-06 | Controller overhead on a compute benchmark is at most 2 percent. | S | 4.0 | 7 | S-14 | B | O |
| R-NRG-01 | Energy is accounted per scheduling context from CPU and GPU power counters. | M | 4.0 | 8 | S-14 | H | O |
| R-NRG-02 | An energy budget can be attached to a scheduling context and is enforced like a time budget. | M | 4.0 | 8 | S-14 | T, H | O |
| R-NRG-03 | Frequency and idle-state control (Intel HWP, AMD CPPC, MWAIT states) is a mechanism driven by user-mode policy; target: 15 percent energy saved on the reference inference workload at no more than 5 percent latency loss. | S | 4.0 | 8 | S-14 | B, H | O |
| R-UNC-01 | A user-mode predictor estimates remaining execution time with an uncertainty interval, in fixed-point arithmetic, and sets budgets and deadlines from the upper bound. | M | 4.0 | 9 | S-14 | B | O |
| R-UNC-02 | Deadline misses of a latency-critical workload stay below a stated rate under input-dependent execution times; the rate is measured by telemetry. | S | 4.0 | 9 | S-14 | B | O |
| R-NSI-01 | Every policy-facing kernel parameter belongs to one versioned schema with type, unit, range and default; the kernel rejects values outside the range. | M | 4.0 | 10 | S-14 | U | O |
| R-NSI-02 | Hints are advisory: any value of any hint leaves every kernel invariant intact. This is part of the model of R-VER-05. | M | 4.0 | 10, 16 | S-14 | M | O |
| R-PQC-01 | Signatures of releases, packages and repository indexes are hybrid: Ed25519 and ML-DSA-65. | M | 3.0 | 14 | S-14 | T | O |
| R-PQC-02 | Channels between machines are established with hybrid key exchange (X25519 and ML-KEM-768) and authenticated with hybrid signatures. | M | 4.0 | 14, 15 | S-14 | T | O |
| R-PQC-03 | Capabilities exported to another machine are tokens authenticated with these algorithms; inside one machine no cryptography lies on the IPC path. | M | 4.0 | 14 | S-14 | T, B | O |
| R-DIS-01 | A monitor per resource pool (processors, memory, accelerators) exports objects to other machines through authenticated channels; remote memory is a second tier chosen by the memory manager. | S | later | 15 | S-14 | T | O |
| R-DIS-02 | The kernel needs no change for disaggregation: remote objects are served by user-mode proxies. | M | 4.0 | 15, 1 | S-14 | I | O |
| R-DET-01 | For the static configuration (R-ARCH-16) the scheduler decision function, IPC and capability derivation are proven against their models. | S | later | 16 | S-14 | M | O |
| R-DET-02 | Interrupt delivery to user mode can be aligned to scheduling boundaries on request, so a deterministic workload sees no asynchronous preemption. | S | 4.0 | 16 | S-14 | T | O |

## 7. Linux compatibility stages

A stage passes when its gate programs, taken as unmodified Linux binaries, run correctly under
the compatibility server.

| Stage | Gate programs | Needs | Rel |
|---|---|---|---|
| L0 | Static hello programs: C with musl, C with glibc, Zig (finding F-10) | Program loading, memory calls, console write | 2.0 |
| L1 | Static BusyBox as a test program: shell, tools, editor | Processes, signals, pipes, files, terminals | 2.0 |
| L2 | Dynamically linked glibc programs: bash, GNU coreutils, tar, xz | File mapping for the dynamic linker, threads, futex, epoll, pseudo-terminals, local sockets | 2.0 |
| L3 | gcc, binutils, make, the Zig compiler, gdb | Large address spaces, ptrace, core dumps | 3.0 |
| L4 | DHCP client, OpenSSH, curl, a web server | Internet sockets, socket options, routing messages | 3.0 |
| L5 | Container runtime, Python with CPU inference frameworks | Environments as containers, resource limits, huge pages | 4.0 |
| L6 | Vendor GPU tools and samples | Vendor device nodes and controls through the driver host | 4.0 |

### 7.1 POSIX stages

A stage passes when its gate programs, built from unmodified upstream C source against the
system C library, run correctly.

| Stage | Gate programs | Needs | Rel |
|---|---|---|---|
| P0 | A C program with standard input and output, files and arguments | Start files, stdio, malloc, file calls | 2.0 |
| P1 | nano with ncurses on the console terminal | termios, the terminal requests of ioctl, signals, select or poll, the terminal description database | 2.0 |
| P2 | A POSIX shell, core utilities, make | fork, exec, wait, pipes, job control, directories, file attributes | 3.0 |
| P3 | A C compiler and its tools; the build of nano on the system itself | Large address spaces, temporary files, process limits | 3.0 |

## 8. Debian 2.0 Hamm parity

The long-term feature bar (S-05).

| Hamm, 1998 | Zethro equivalent | Requirement | Rel |
|---|---|---|---|
| Linux 2.0.x kernel | Zethro microkernel with the Linux 7.0 ABI served in user mode | D-01, D-04, R-LNX-01 | 2.0 |
| libc6 (glibc 2) | The system C library with the POSIX interfaces; glibc as a package under the compatibility server | D-25, R-PSX-01 | 2.0 |
| dpkg with dependency handling | Debian-format packages installed by dpkg | D-19, R-PKG-02/03 | 3.0 |
| dselect | Text-mode package selection in the installer; in the native tool from 4.0 | R-PKG-05, R-USR-13 | 3.0 |
| apt-get | Remote install from the signed repository first; apt later | R-PKG-03, R-PKG-07 | later |
| alien | Slackware packages imported by the native tool | R-USR-13 | 4.0 |
| Over 1,500 binary packages | Same scale as growth target | R-PKG-08 | later |
| i386 and m68k | amd64, other architectures kept possible | D-09, R-ARCH-04 | 0.1 |
| 100% free software | Free base, separate `nonfree` section | R-USR-11 | 3.0 |
| FSSTND 1.2 | FHS 3.0 | D-20, R-USR-09 | 3.0 |
| Floppy-less CD install | UEFI ISO and USB image; text installer | R-BOOT-09, R-PKG-05 | 3.0 |
| gcc and egcs | gcc, binutils, make, Zig | R-PKG-06 | 3.0 |
| Web servers, SQL servers, XFree86, GIMP, scripting languages | Packaged from ports | R-PKG-08 | later |
| Multibyte and Japanese support as an add-on set | UTF-8 by default | R-USR-12 | 3.0 |
| Largest pre-release test program; public bug tracker | Automated boot and compatibility tests; defect files | R-QA-01, R-LNX-07, R-QA-08 | 2.0 |

## 9. Known limits of release 1.0

| ID | Limit |
|---|---|
| L-01 | 1.0 is a kernel with a test root task. It runs no drivers beyond its own, no file system, no network and no Linux programs; these arrive with 2.0. |
| L-02 | Secure Boot must be disabled in firmware. |
| L-03 | No I/O memory protection before 2.0: a user-mode driver of a DMA-capable device is part of the trusted base until then. |
| L-04 | One kernel lock (D-15): kernel calls on different CPUs do not run in parallel. |
| L-05 | Paths the emulator cannot offer (finding F-07) are verified only under hardware virtualization and on hardware. |
| L-06 | Class C lacks SMAP; class D lacks SMEP and SMAP; both lack UMIP, so user code on them can read the addresses of the descriptor tables. The boot log says so. |
| L-07 | No stack canaries in kernel code (finding F-05); compensated by safety checks, guard pages and stack probing. |
| L-08 | No power management: idle CPUs halt; frequencies stay as firmware left them. |
| L-09 | The firmware may gate the PIT on some Intel boards; the timer fallback chain covers it, pending confirmation on class A. |

## 10. Risks

| ID | Risk | Response |
|---|---|---|
| K-01 | Scope: a microkernel, a full set of services, Linux compatibility and a distribution form a multi-year program. | One exit criterion per release; every release usable by itself; nothing of a later release starts early. |
| K-02 | Linux compatibility in user mode costs IPC per system call. | Budget R-PERF-05; fast path; in-thread reflection (R-LNX-08) as the planned optimization; measured from 2.0. |
| K-03 | Vendor GPU drivers assume Linux kernel internals, and vendors validate their stacks only on Linux kernels. | Driver host with the Linux driver interfaces (D-21) as its own 4.0 work package with its own gate; own validation on the reference cards. |
| K-04 | Zig is pre-1.0; releases rename and remove library parts. | Exact pin; standard-library use confined to `sys/lib` in the kernel; one upgrade branch per Zig release. |
| K-05 | One kernel lock may limit IPC-heavy loads on many cores. | R-SMP-07 measures it from 0.7; D-15 names the trigger for finer locking; the fast path keeps the hold time to a fraction of a microsecond. |
| K-06 | Firmware variance: memory maps, x2APIC state, PIT gating, ACPI quirks. | Defensive parsing; fallbacks; hardware record per release. |
| K-07 | Bare-metal debugging without a serial port. | Framebuffer log and panic screen; emulator-first workflow. |
| K-08 | Single maintainer. | Small kernel, module boundaries, tests first, documentation rules. |
| K-09 | A new kernel is unaudited. | Verification readiness from the first line; models; fuzzing; no exposure claims before external review. |
| K-10 | Floor machines widen errata and mitigation work and lack hardware protections. | Errata table from 0.1; mitigations at 1.0; limits stated in the boot log. |
| K-11 | Emerging directives rest on research results that may not transfer. | D-23: hooks only before 4.0; each directive has its own exit criterion and can slip without touching the kernel. |
| K-12 | Vendor terms for redistributing GPU user space and firmware. | `nonfree` section; legal review before distribution. |
| K-13 | An own C library is a large surface, and programs depend on details of its behaviour. | Grown by gate programs (section 7.1), not by listing all of POSIX; musl as the reference for behaviour; open conformance suites per release; a port of musl stays the recorded alternative (D-25). |

## 11. Repositories and source tree

| Repository | Content | Starts |
|---|---|---|
| `kernel` | Loader, kernel, kernel interface definitions, user library, test root task, host tools, tests, documents | 0.1 |
| `base` | System services, drivers, the C library, Linux compatibility server, installer, own tools | 2.0 |
| `ports` | Build recipes for third-party software | 3.0 |
| `packages` | Built packages and the repository index | 3.0 |
| `infra` | Release tooling, public keys | 3.0 |

### 11.1 Kernel repository at release 1.0

Drawn in the style of the `tree` command. The middle column is the plan increment that creates
the file; `doc` marks the documentation baseline that exists before the first increment.

```
kernel/
|-- README.md                 doc    What the repository is; how to build and test
|-- LICENSE                   doc    BSD-2-Clause
|-- AGENTS.md                 doc    Working instructions for implementing an increment
|-- CONTRIBUTING.md           doc    Change workflow, commits, review
|-- MAINTAINERS               S10.2  Directories and their owners
|-- UPDATING                  S10.2  Changes that need user action
|-- .gitignore                S01.1  Build output and caches
|-- build.zig                 S01.1  The build: name, version, artifacts, tests, media
|-- build.zig.zon             S01.1  Package manifest; no dependencies
|-- boot/
|   `-- efi/
|       |-- README.md         S01.1  Scope, interfaces, tests of the loader
|       |-- main.zig          S01.1  Entry and loader sequence
|       |-- uefi.zig          S01.1  UEFI tables, protocols, constants
|       |-- console.zig       S01.1  Text output through the firmware console
|       |-- loader.conf       S01.2  Default loader configuration
|       |-- fs.zig            S01.2  Volume and file reading
|       |-- config.zig        S01.2  Configuration parser
|       |-- gop.zig           S01.2  Framebuffer description
|       |-- memmap.zig        S01.2  Memory map, ExitBootServices
|       |-- loadelf.zig       S01.3  Placement of kernel and root task segments
|       |-- paging.zig        S01.3  Page tables for the handoff
|       `-- handoff.S         S01.3  CPU check and jump into the kernel
|-- sys/
|   |-- README.md             S01.3  Kernel overview and module map
|   |-- kernel.zig            S01.3  Composition root: entry, startup table, panic and log hooks
|   |-- abi/
|   |   |-- abi.zig           S01.2  Root of the shared definitions
|   |   |-- bootinfo.zig      S01.2  Boot-info contract between loader and kernel
|   |   |-- objects.zig       S02.3  Object type codes, sizes, rights
|   |   |-- syscall.zig       S04.2  Kernel interface: calls, methods, status codes, messages
|   |   |-- rootinfo.zig      S04.2  Root task information
|   |   `-- trace.zig         S07.1  Trace buffer header, record, events
|   |-- conf/
|   |   |-- conf.zig          S01.3  Selected configuration as compile-time constants
|   |   |-- GENERIC.zig       S01.3  Release configuration
|   |   |-- DEBUG.zig         S01.3  Assertions, self-tests and test hooks on
|   |   `-- ldscript.amd64    S01.3  Kernel linker script
|   |-- lib/
|   |   |-- lib.zig           S01.3  Root of the pure routines; only user of the standard library
|   |   |-- string.zig        S01.3  memcpy, memset, memmove, memcmp
|   |   |-- fmt.zig           S01.3  Bounded formatting and escaping
|   |   |-- elf.zig           S01.3  ELF64 validation
|   |   |-- bits.zig          S02.1  Bit and alignment helpers, checked arithmetic
|   |   |-- rbtree.zig        S03.3  Intrusive red-black tree
|   |   `-- list.zig          S04.4  Intrusive queues
|   |-- amd64/
|   |   |-- README.md         S01.3  Scope and rules of machine-dependent code
|   |   |-- amd64.zig         S01.3  Root: the portable interface and the file exports
|   |   |-- locore.S          S01.3  Kernel entry
|   |   |-- support.S         S01.3  Stack probe
|   |   |-- cpufunc.zig       S01.3  Single-instruction primitives
|   |   |-- vmparam.zig       S01.3  Address layout and address types
|   |   |-- machdep.zig       S01.3  Boot-info validation, refuse
|   |   |-- uart.zig          S01.4  Serial console (16550)
|   |   |-- stack.zig         S01.6  Checked frame-pointer walk
|   |   |-- specialreg.zig    S01.7  Control registers, flags, MSR numbers
|   |   |-- identcpu.zig      S01.7  CPU identification and feature record
|   |   |-- cpu_intel.zig     S01.7  Intel vendor hooks
|   |   |-- cpu_amd.zig       S01.7  AMD vendor hooks
|   |   |-- errata.zig        S01.7  Errata table
|   |   |-- initcpu.zig       S01.7  Control register setup
|   |   |-- gdt.zig           S01.8  GDT and TSS
|   |   |-- idt.zig           S01.8  IDT
|   |   |-- frame.zig         S01.8  Register frame
|   |   |-- exception.S       S01.8  Entry stubs, common entry, restore_user
|   |   |-- trap.zig          S01.8  Exception and interrupt dispatch
|   |   |-- genassym.zig      S01.8  Generator of structure offsets for assembly
|   |   |-- pcpu.zig          S01.9  Machine-dependent per-CPU data
|   |   |-- pte.zig           S02.2  Page-table entry format
|   |   |-- pmap.zig          S02.2  Kernel page tables; entry operations for user page tables
|   |   |-- tlb.zig           S02.4  Translation cache: flush, process-context identifiers
|   |   |-- acpi.zig          S03.1  ACPI tables the kernel reads
|   |   |-- i8259.zig         S03.2  Legacy interrupt controllers: remap and mask
|   |   |-- lapic.zig         S03.2  Local APIC
|   |   |-- ioapic.zig        S03.2  I/O APIC
|   |   |-- tsc.zig           S03.3  TSC calibration and clock scaling
|   |   |-- i8254.zig         S03.3  PIT as calibration reference
|   |   |-- hpet.zig          S03.3  HPET as reference and fallback clock
|   |   |-- acpi_timer.zig    S03.3  PM timer as reference and fallback clock
|   |   |-- mpboot.S          S03.4  Processor start trampoline
|   |   |-- mp.zig            S03.4  Processor start
|   |   |-- ipi.zig           S03.5  Messages between processors
|   |   |-- topology.zig      S03.5  Processor topology
|   |   |-- syscall.S         S04.2  SYSCALL entry
|   |   |-- switch.zig        S04.4  Context switch
|   |   |-- fpu.zig           S04.4  Processor state save and restore
|   |   |-- efirt.zig         S09.2  Firmware runtime services: reset and power-off
|   |   `-- mitigations.zig   S10.1  Selection of speculative-execution mitigations
|   `-- kern/
|       |-- README.md         S01.4  Scope and rules of machine-independent code
|       |-- kern.zig          S01.4  Root of the machine-independent kernel
|       |-- cons.zig          S01.4  Console fan-out
|       |-- printf.zig        S01.4  Kernel messages
|       |-- init_main.zig     S01.4  Startup, banner, command line
|       |-- fbcons.zig        S01.5  Framebuffer text console
|       |-- font.zig          S01.5  8 by 16 bitmap font
|       |-- msgbuf.zig        S01.6  Log ring
|       |-- shutdown.zig      S01.6  Panic and assertions
|       |-- ksym.zig          S01.6  Symbol lookup for backtraces
|       |-- pcpu.zig          S01.9  Per-CPU data
|       |-- sysinit.zig       S01.9  Ordered startup registry
|       |-- klock.zig         S01.9  The kernel lock
|       |-- physmem.zig       S02.1  Inventory of physical memory
|       |-- selftest.zig      S02.1  In-kernel self-test registry
|       |-- bootmem.zig       S02.2  Boot memory allocator
|       |-- cap.zig           S02.3  Capability words and slots
|       |-- object.zig        S02.3  Object types and sizes
|       |-- untyped.zig       S02.3  Retype
|       |-- vspace.zig        S02.4  Address spaces, page tables, frames
|       |-- clock.zig         S03.3  Kernel time
|       |-- deadline.zig      S03.3  Deadline queue
|       |-- smp.zig           S03.4  Processor states and requests between processors
|       |-- cnode.zig         S04.1  Capability lookup; copy, mint, move
|       |-- derive.zig        S04.1  Derivation list and parent predicate
|       |-- delete.zig        S04.1  Delete, revoke, finalisation, zombies
|       |-- thread.zig        S04.2  Thread objects
|       |-- syscall.zig       S04.2  Kernel call dispatch and validation
|       |-- rootinit.zig      S04.2  Creation of the root task
|       |-- ioport.zig        S04.2  I/O port capabilities
|       |-- invoke.zig        S04.2  Object method tables
|       |-- sched.zig         S04.4  Run queues and scheduler
|       |-- schedctx.zig      S04.4  Scheduling contexts
|       |-- endpoint.zig      S05.1  Endpoints
|       |-- ipc.zig           S05.1  Message transfer
|       |-- notification.zig  S05.2  Notifications
|       |-- fault.zig         S05.4  Fault delivery and foreign threads
|       |-- fastpath.zig      S05.5  IPC fast path
|       |-- irq.zig           S06.1  Interrupt sources and handlers
|       |-- timer.zig         S06.2  Timer objects
|       |-- trace.zig         S07.1  Trace buffers, events, counters
|       |-- audit.zig         S08.1  Invariant audit
|       `-- platform.zig      S09.2  Reset and power-off
|-- user/
|   |-- README.md             S01.3  User-mode code of the kernel repository
|   |-- lib/
|   |   `-- zethro/
|   |       |-- zethro.zig    S04.2  Root of the user library
|   |       |-- start.S       S04.2  Program entry
|   |       |-- syscall.zig   S04.2  Kernel call stubs
|   |       |-- debug.zig     S04.2  Test output
|   |       |-- objects.zig   S04.3  Typed wrappers of object methods
|   |       |-- cspace.zig    S04.3  Slot allocation in a capability space
|   |       |-- vspace.zig    S04.3  Mapping helper
|   |       |-- ipc.zig       S05.1  Message helpers
|   |       |-- buffer.zig    S06.3  Shared buffers
|   |       |-- ring.zig      S06.3  Reference ring
|   |       `-- trace.zig     S07.2  Trace reader and percentiles
|   |-- root/
|   |   `-- main.zig          S01.3  Root task: stub until S04.2, then the test root task
|   `-- tests/
|       |-- README.md         S04.2  How suites are written and selected
|       |-- smoke.zig         S04.2  First kernel calls
|       |-- caps.zig          S04.3  Capability operations
|       |-- memory.zig        S04.3  Retype, mapping, faults on bad mappings
|       |-- threads.zig       S04.4  Threads, priorities, budgets
|       |-- smp.zig           S04.5  Scheduling and shootdown across CPUs
|       |-- ipc.zig           S05.1  Endpoints, call and reply
|       |-- notification.zig  S05.2  Notifications
|       |-- transfer.zig      S05.3  Capability transfer and badges
|       |-- fault.zig         S05.4  Fault messages and foreign threads
|       |-- bench.zig         S05.5  Benchmarks
|       |-- irq.zig           S06.1  Interrupt delivery
|       |-- device.zig        S06.2  Device frames and I/O ports
|       |-- timer.zig         S06.2  Timer objects
|       |-- ring.zig          S06.3  Shared buffer and ring
|       |-- trace.zig         S07.1  Trace buffers and counters
|       |-- fuzz.zig          S08.3  Kernel call fuzzing
|       `-- stress.zig        S08.3  Multiprocessor stress
|-- tools/
|   |-- README.md             S01.1  Host tools
|   |-- boottest.zig          S01.1  Boot test runner
|   |-- klint.zig             S01.1  Lint for the rules of HACKING.md
|   |-- kloc.zig              S01.3  Kernel size count
|   |-- mkfat.zig             S09.1  FAT32 image writer
|   |-- mkgpt.zig             S09.1  GPT disk image writer
|   |-- mkiso.zig             S09.1  ISO9660 image writer with El Torito
|   |-- sums.zig              S09.2  SHA256SUMS writer
|   |-- nightly.zig           S09.3  Full matrix runner and report
|   `-- ifdoc.zig             S09.4  Interface manual generator; check of the specification
|-- tests/
|   |-- README.md             S01.1  Kinds of test and where they live
|   |-- boot/                 S01.1  Expectation files, one per boot test
|   |-- cpuid/
|   |   `-- signatures.zon    S01.7  Recorded CPU signatures and feature sets
|   |-- hostmd/
|   |   `-- hostmd.zig        S02.1  Stand-in for machine-dependent code in unit tests
|   `-- acpi/
|       `-- tables.zon        S03.1  Captured ACPI tables
`-- docs/
    |-- REQUIREMENTS.md       doc    Requirements specification
    |-- execution_plan.md     doc    Execution plan
    |-- ARCHITECTURE.html     doc    Architecture overview
    |-- HACKING.md            doc    Coding standard
    |-- spec/                 doc    Technical specification, chapters 01 to 17
    |-- BUILD.md              S01.1  Build and test guide
    |-- models/
    |   |-- capability.tla    S04.1  Model: derivation, deletion, revocation
    |   |-- ipc.tla           S08.2  Model: endpoints, replies, notifications
    |   `-- sched.tla         S08.2  Model: thread states, scheduler
    |-- HARDWARE.md           S09.4  Hardware record
    `-- defects/
        `-- README.md         S10.2  Defect file format
```

## 12. Glossary

| Term | Meaning |
|---|---|
| Badge | A 64-bit value stored in an endpoint or notification capability and delivered to the receiver |
| Capability | An unforgeable reference to a kernel object together with rights, held in kernel memory and named by an address in the holder's capability space |
| Capability node | A kernel object that is a table of capability slots |
| Deadline queue | The per-CPU queue of armed timers and depleted scheduling contexts, ordered by time |
| Derivation | The relation between a capability and the capabilities copied or minted from it; revocation follows it |
| Direct map | The range of kernel addresses through which every physical address is reached by adding a constant |
| Endpoint | A kernel object through which threads exchange messages synchronously |
| Foreign thread | A thread whose system calls are reflected to a supervisor instead of being served by the kernel |
| Frame | A kernel object that is one page of physical memory of a fixed size |
| IPC buffer | Two pages per thread through which message words beyond the register words and capability addresses pass |
| MD, MI | Machine dependent, machine independent |
| Notification | A kernel object holding a word of flags that can be signalled without blocking and waited for |
| Retype | Creating kernel objects from untyped memory |
| Root task | The first user-mode program; it receives all initial capabilities |
| Scheduling context | A kernel object that carries budget, period and CPU, on which a thread runs |
| Supervisor | The thread that receives the fault messages of another thread |
| Untyped memory | A kernel object that is a range of physical memory not yet used for anything |
| W^X | No memory is both writable and executable |
| Zombie | The capability that stands for a capability node or thread while it is being destroyed |

## 13. Revision history

| Rev | Date | Change |
|---|---|---|
| 9 | 2026-10-11 | The application contract is POSIX and the system C library (S-17, D-25, D-26, R-PSX-01 to 10); the base system of 3.0 is existing C software built from source (D-20); own tools in Zig from 4.0 (R-USR-13). |
| 8 | 2026-10-11 | The architecture is a capability-based microkernel (D-01). Directives 1 to 16 mapped to requirements and releases. Releases 0.1 to 4.0 (D-08). License BSD-2-Clause (D-10). Zig and assembly only (D-02). Requirements renumbered by area; earlier revisions are superseded. |
