# 13 Security

Specification chapter 13. Revision 2, 2026-10-11. Depends on: 01-overview, 02-platform,
03-firmware, 05-memory, 09-capabilities, 10-ipc, 12-syscalls.

What the system protects, what must be trusted, where data crosses a trust boundary and what
guards each crossing, the hardware protections and their absence on older processors, the
mitigations for speculative execution, and how the secure coding checklist binds each
component.

The checklist itself (SC-01 to SC-13, mapped to the OWASP Secure Coding Practices and the
OWASP Top 10:2025) is section 3 of `docs/execution_plan.md`.

## 1. Security goals

| # | Goal | Mechanism | Verified by |
|---|---|---|---|
| SG-01 | Authority: a thread can act only on objects it holds capabilities to, with the rights they carry (R-ARCH-02) | Capabilities in kernel memory; lookup and rights check on every call | Model (CI-12); negative tests of every method |
| SG-02 | Confinement: authority spreads only by derivation inside a capability space the giver can invoke, or through an endpoint with the grant right (R-SEC-05) | 09-capabilities sec. 5 and 6; 10-ipc sec. 3.1 | Model |
| SG-03 | Revocation: after revoke returns, no derived capability and no mapping made through one exists on any CPU (R-CAP-05) | Derivation list; unmap and shootdown before return | Model; stress tests |
| SG-04 | Memory isolation: a thread reads and writes only frames mapped into its address space by capability; kernel memory is never mapped for user mode | Page tables, rules PT-01 to PT-11 | Audit walk; forced-fault tests |
| SG-05 | No residue: memory and registers given to a thread hold nothing of a previous user (R-MEM-12) | Zeroing at retype; full save and restore of processor state; preserved or defined out registers | Tests that read fresh memory and registers |
| SG-06 | Kernel integrity: no input from user mode makes the kernel fault, hang or break an invariant (01-overview sec. 4 rule 3) | Validation before effect; bounded loops; invariant audit | Fuzzing (R-VER-06); audit |
| SG-07 | Kernel confidentiality: no kernel address or kernel memory content reaches user mode (R-SEC-06) | No pointer in any result; fault messages and trace records defined field by field | Review; tests that scan results for kernel-half values |
| SG-08 | Bounded interference: a thread can delay others only within its priority and budget | Scheduling contexts; preemption points; bounded kernel paths | Benchmarks (R-VER-07) |
| SG-09 | Device isolation: a driver reaches only its device's registers, ports and interrupts, and from 2.0 its device reaches only memory mapped into its I/O space | Device frames, I/O port and interrupt capabilities; I/O space objects (R-MEM-11) | Tests; hardware runs |

Not goals of release 1.0, stated so that nobody relies on them:

| Topic | State |
|---|---|
| Timing and cache side channels between user threads | Reduced by the mitigations of section 5, not eliminated. Covert channels between cooperating threads are not addressed. |
| DMA by a device whose driver is in user mode | No protection before I/O spaces exist (2.0); limit L-03 |
| Physical access, firmware compromise | Outside the model. Secure Boot and measured boot follow at 3.0 (R-BOOT-12). |
| Denial of service by the holder of a resource against its own dependants | By design: whoever owns untyped memory can revoke it |

## 2. Trusted computing base

| Release | Trusted for all goals | Trusted for its own function only |
|---|---|---|
| 1.0 | Processor and microcode; firmware up to the handoff and in its runtime services; the loader; the kernel | The root task: it starts with all authority and is trusted to hand it down as intended |
| 2.0 | As 1.0 | System manager, memory manager, process manager: for the authority the manifest gives them. Drivers: for their device; with an IOMMU a driver is not trusted for memory outside its I/O space (R-DEV-06). File and network services: for the data they carry. The Linux compatibility server: by the programs it serves, by nobody else. |
| 3.0 | As 2.0, with loader and kernel verified by Secure Boot | Package tools and the signing keys: for the integrity of installed software |

The kernel's part of the base is at most 20,000 lines (R-ARCH-03). Nothing in user mode can
extend it: there are no loadable kernel modules and no kernel call that installs code.

## 3. Trust boundaries

Data crosses a boundary only through the named gate. The gate validates a private copy, by
allow-list, with overflow-checked arithmetic (SC-01 to SC-03). What it lets through is trusted
afterwards.

| # | From | To | What crosses | Gate | From |
|---|---|---|---|---|---|
| B1 | Boot medium | Loader | Configuration file | `boot/efi/config.zig` | S01.2 |
| B2 | Boot medium | Loader | Kernel file, root task file | `sys/lib/elf.zig` through `boot/efi/loadelf.zig` | S01.3 |
| B3 | Boot medium | Root task | Boot archive: passed through unread by loader and kernel | The root task's archive reader | 2.0 |
| B4 | Firmware | Loader | System table, protocol data, memory map, graphics mode, time, vendor string | The loader function that reads each; strings are escaped before display | S01.1 |
| B5 | Loader | Kernel | Boot-info and everything it points to | `sys/amd64/machdep.zig` (03-firmware sec. 7) | S01.3 |
| B6 | Operator | Kernel | Command line | `sys/kern/init_main.zig`; a fixed list of names | S01.4 |
| B7 | Boot medium | Kernel | Symbol table of the kernel file | `sys/kern/ksym.zig` | S01.6 |
| B8 | Processor | Kernel | CPUID results, MSR contents, microcode revision, brand string | `sys/amd64/identcpu.zig`: values are range-checked before they size or index anything | S01.7 |
| B9 | Firmware | Kernel | ACPI tables RSDP, XSDT, MADT, HPET, FADT | `sys/amd64/acpi.zig` | S03.1 |
| B10 | Timer and interrupt hardware | Kernel | Counter values, register contents | The driver of each; a device value never indexes or sizes without a bound; every polling loop has a bound (CA-01) | S03.2 |
| B11 | User mode | Kernel | Kernel call number, registers, the IPC buffer | `sys/kern/syscall.zig`, `sys/kern/invoke.zig` (12-syscalls sec. 3) | S04.2 |
| B12 | User program | User program | Messages, shared buffers, rings | Each server's protocol stubs; rules SB-05 and RG-05 | S05.1, S06.3 |
| B13 | Devices | Drivers | Register contents, DMA data | Each driver | 2.0 |
| B14 | Network, package files, foreign programs | Services | Packets, archives, executables, system call arguments of foreign threads | The service that parses each | 2.0, 3.0 |

What is not a boundary: calls between kernel modules. A kernel function trusts its kernel
caller; it asserts its preconditions under INVARIANTS and does not validate again.

Until Secure Boot exists, whoever can write the boot medium controls the machine. Gates B1,
B2 and B7 still parse defensively, so a damaged medium yields a clean refusal and never
undefined behaviour.

## 4. Hardware protections

| Feature | What it stops | Classes with it | When absent | Set in |
|---|---|---|---|---|
| NX (EFER.NXE) | Executing data | All (mandatory) | - | Handoff, S01.3 |
| Write protect (CR0.WP) | Kernel writes to read-only pages | All | - | Handoff, S01.3 |
| W^X mappings (PT-01) | Code injection into kernel or user mappings | All | - | Loader tables S01.3; kernel tables S02.2; map method S04.3 |
| Guard pages below kernel stacks | Silent stack overflow | All | - | Boot stack S01.3; all stacks S02.2 |
| Stack probing | Stepping over a guard page with a large frame | All (compiler) | - | Build |
| Zig safety checks in release builds | Out-of-bounds access, integer overflow, null use, invalid enum values | All (compiler) | - | Build |
| No user pointers in the kernel (KI-02) | Confused-deputy access to memory | All (design) | - | S04.2 |
| SMEP (CR4.SMEP) | Kernel executing user pages | A, B, C | Class D: none. The kernel never jumps to an address from user mode in any case. | S01.7 |
| SMAP (CR4.SMAP) | Kernel touching user pages | A, B | Classes C, D: none. The kernel has no code that touches a user address, so EFLAGS.AC is never set and SMAP is a second line only. | S01.7 |
| UMIP (CR4.UMIP) | User code reading descriptor-table addresses | A, B | Classes C, D: the addresses of GDT and IDT are readable from user mode. This is the one known breach of SG-07 and is stated in the boot log. | S01.7 |
| No I/O privilege, no I/O bitmap | User code touching ports | All | - | S01.8 |
| Null guard: lowest 64 KiB unmappable | Null dereference reaching user-controlled memory | All | - | S04.3 |
| Stack canaries | Stack buffer overflow reaching a return address | None: not available for freestanding code (finding F-05) | Compensated by safety checks, guard pages, stack probing | - |
| Kernel address randomization | Guessing kernel addresses | None until 2.0 (R-SEC-08) | Fixed addresses; no result ever shows one (SG-07) | 2.0 |
| IOMMU | DMA outside a driver's memory | Where the machine has one, from 2.0 | Drivers of DMA devices are trusted; the boot log says so (R-DEV-06) | 2.0 |

The boot log states each optional feature as `enabled` or `absent` per CPU, so the protection
level of a machine is visible (limit L-06).

## 5. Speculative execution

Mitigations are selected per CPU at boot from CPUID, the MSR `arch_capabilities` and the
errata table (R-CPU-13). They arrive with increment S10.1; the object layouts they need exist
from the start. S10.1 completes this section from the vendors' guidance current at that time
before its code is written (R-DOC-10).

| Issue | Affected in the supported range | Mitigation | Selected when |
|---|---|---|---|
| Rogue data cache load (Meltdown) | Intel before `RDCL_NO`: classes C and Skylake-era | Page-table isolation, rules MI-01 to MI-03 | `RDCL_NO` clear on Intel |
| Branch target injection (Spectre v2) | All | Kernel built with return trampolines for indirect branches; enhanced IBRS set once where enumerated; return stack filled on a switch between threads | Always; IBRS by CPUID |
| Cross-process branch injection | All | Indirect branch predictor barrier (IBPB) on a switch between address spaces when either thread is isolated (rule MI-04) | CPUID reports IBPB |
| Microarchitectural data sampling and related buffer leaks | Intel before `MDS_NO` and listed variants | VERW buffer clear on return to user mode | Enumerated by CPUID and `arch_capabilities` |
| Bounds check bypass (Spectre v1) | All | No kernel array is indexed by a user-controlled value without a masked or clamped index on the path after the bounds check; the list of such sites is kept in this section | Always |
| Return predictor issues on AMD (Retbleed, SRSO) | Zen generations per AMD's bulletins | As AMD's guidance for the family: IBPB on kernel entry or safe return sequences | Errata table |
| Speculative store bypass | All | Not applied by the kernel; a user-mode service may request it for its sandboxes in a later release | - |

| # | Rule |
|---|---|
| MI-01 | An address space object is 8 KiB: two top-level tables. The first is the full table. The second, the user table, holds the user half and only the kernel mappings needed to enter the kernel: entry code, the per-CPU entry stack, GDT, TSS, IDT. It is filled and used only when page-table isolation is selected. |
| MI-02 | With isolation selected, user mode runs on the user table; the entry code switches to the full table (the two differ in one bit of CR3) before it touches anything else, and the exit path switches back last. The five words the CPU pushes land on the per-CPU entry stack and are copied into the thread's register frame; without isolation they land in the frame directly (EN-02). |
| MI-03 | With isolation selected and PCID available, each address space uses two process-context identifiers, one per table. |
| MI-04 | Every thread has the attribute `isolated`, set by default and cleared with `thread.set_isolated`. A switch between two threads of different address spaces issues the barrier unless both have cleared it. Servers and clients that trust each other clear it; the IPC budgets of 01-overview are stated for such pairs. |
| MI-05 | The boot log names every mitigation selected and every issue left open on this CPU. |
| MI-06 | A mitigation is never selected by a build option: one kernel binary serves all CPUs (D-14). The DEBUG command line name `debug.mitigations` (`off`, `all`) exists for measurement and test only. |

## 6. The checklist applied

How each rule of the secure coding checklist binds the components of releases up to 1.0.
Increments name the rules they must answer with evidence.

| Rule | Loader | Kernel | User library and host tools |
|---|---|---|---|
| SC-01 one validation point, private copy | Gates B1, B2, B4 | Gates B5 to B11. The boot-info, region array and command line are copied into kernel memory and the copies validated. Kernel call arguments are register values, private by nature; values from the IPC buffer are read once (MS-07). | Ring and buffer rules RG-05, SB-05; tools validate every command-line argument |
| SC-02 allow-list | Configuration keys, ELF segment types, memory types, pixel formats | Command-line names, kernel call numbers, method numbers, type codes, flag bits: anything not listed is rejected (R-SYS-03) | Expectation file keywords; tool options |
| SC-03 checked arithmetic | Every size, offset and count from a file or the firmware | The same for boot-info, ACPI, CPUID, and every kernel call argument that is a size, count, index or address | Ring indexes; image writers |
| SC-04 output escaping | Firmware vendor string and configuration values shown on the console | Command line, CPU brand, ACPI identifiers, `debug_put` bytes: through the escaping writer (01-overview sec. 4.1) | Test reports escape log bytes; the HTML document is static |
| SC-05 no interpreter on data | Paths from the configuration cannot leave the volume root | Log formats are compile-time constants; no kernel call takes a format, a path or a name | Tools start the emulator with an argument vector, never through a shell |
| SC-06 privilege boundary | - | Section 4, switched on as early as the table says; none assumed. Capability check on every operation; default is deny. | - |
| SC-07 cryptography | - | None in the kernel (R-ARCH-08, R-SEC-10) | Checksums of images by `std.crypto`; signatures from 3.0 (D-24) |
| SC-08 errors and logging | Refuse with one line; return to the firmware | Error policy of 01-overview sec. 4: fail closed, no partial effect, bounded and non-recursive panic path, no secret in any message | Tools exit non-zero with a message; no error is discarded |
| SC-09 data protection | Zeroed pages for everything it loads | SG-05, SG-07; trace records carry no payload (R-TEL-07) | - |
| SC-10 configuration | - | Hardening on by default; `isolated` set by default; test hooks only in DEBUG (section 7); toolchain pinned; no third-party code; reproducible images | Debugger port bound to the loopback address |
| SC-11 files | Reads only the configured paths | The kernel reads no file | Tools read only their inputs and write only under the output directory; image writers validate names and sizes |
| SC-12 memory safety | Safety checks on | Safety checks on; `@ptrFromInt` only in machine-dependent code; every address from outside goes through the checked direct-map conversion; W^X; guard pages | Safety checks on |
| SC-13 shared state | - | One lock, taken on every entry (KL-01); per-CPU data listed (08-concurrency sec. 3); check and use happen under the same lock hold | Ring rules for memory shared with a peer |

### 6.1 Injection classes

SQL injection and cross-site scripting are cases of one fault: data executed as code or as
control. The fault is excluded on every interface of the system; where SQL or HTML actually
appear, the literal mitigations apply (R-SEC-01).

| Where | Release | Rule |
|---|---|---|
| Kernel, loader | All | Neither SQL nor HTML exists. The classes that do exist are covered: format strings (SC-05), console escape sequences (SC-04), paths (SC-11), and capability addresses, which are indexes checked against a radix and never interpreted. |
| `docs/ARCHITECTURE.html` | All | A static page: no script, no form, no external resource, no text taken from input; it carries a Content-Security-Policy that forbids script. |
| Generated interface manual | 1.0 | Produced from doc comments of this tree by the Zig toolchain; no outside text enters doc comments. |
| Test reports of host tools | 0.1 | Plain text. Bytes from the serial log are escaped before they are shown. |
| Text from firmware and hardware shown at boot | 0.1 | Escaped before display (SC-04). |
| Service protocols | 2.0 | Generated stubs validate every field (R-USR-08); no service builds a command, path or query by concatenating client data. |
| Package descriptions, repository index pages | 3.0 | Third-party text passes one HTML encoder; no raw insertion; a Content-Security-Policy on every page. |
| Package database | 3.0 | Text files in the dpkg format. No SQL engine in the package tools. |
| Any native tool that talks to an SQL server | 3.0 or later | Parameterized statements only; never a statement built by concatenation; least-privilege accounts. |
| Packaged web and database servers | 3.0 or later | Shipped with reviewed defaults and no default password. |

## 7. Test hooks

| # | Rule |
|---|---|
| HK-01 | A hook that forces a fault, hides a device, shortens a limit or switches a mitigation off is compiled only when the configuration option `debug_hooks` is on, which only DEBUG sets (R-SEC-07). |
| HK-02 | A hook is selected by a command-line name that starts with `debug.`. In GENERIC such a name is unknown to the kernel, is ignored with the usual message, and is passed on to the root task like the rest of the command line. |
| HK-03 | No hook weakens a check silently: using one prints a `warning` line that names it. Tests that use a hook allow that line. |
| HK-04 | `debug_put` and the self-test vector exist only in DEBUG. The GENERIC image contains neither the names nor the code; the build checks this by scanning the image for the hook names. |
