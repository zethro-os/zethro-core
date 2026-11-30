# 06 Interrupts and exceptions

Specification chapter 6. Revision 2, 2026-10-11. Depends on: 01-overview, 02-platform,
05-memory. Related: 08-concurrency (messages between processors), 10-ipc (fault messages,
notifications), 12-syscalls (the kernel call entry).

Descriptor tables, vectors, exceptions, the register frame, how the kernel is entered and left,
the interrupt controllers, and how device interrupts reach user mode.

Sources: SDM 3A "Interrupt and Exception Handling", "Protected-Mode Memory Management", "Task
Management in 64-bit Mode", "Advanced Programmable Interrupt Controller (APIC)"; APM 2 sec. 4.8
"Long-Mode Segment Descriptors", ch. 8 "Exceptions and Interrupts", sec. 12.2
"Task-Management Resources", ch. 16 "Advanced Programmable Interrupt Controller"; Intel 82093AA
I/O APIC data sheet. Mark K; confirmed by the forced-fault tests of S01.8 and the controller
self-tests of S03.2, which fail if a layout, vector or register is wrong.

## 1. Segment descriptors (GDT)

One GDT per CPU (R-CPU-01). The order is what SYSCALL and SYSRET require: SYSCALL loads CS from
STAR[47:32] and SS from that value plus 8; SYSRET to 64-bit code loads CS from STAR[63:48] plus
16 and SS from STAR[63:48] plus 8.

| Selector | Index | Descriptor | Encoding (access byte, flags) |
|---|---|---|---|
| `0x00` | 0 | Null | All zero |
| `0x08` | 1 | Kernel code, 64-bit | Access `0x9A`; flag L |
| `0x10` | 2 | Kernel data | Access `0x92` |
| `0x18` | 3 | Unused: place of 32-bit user code in the SYSRET arithmetic | Not present |
| `0x20` | 4 | User data | Access `0xF2` |
| `0x28` | 5 | User code, 64-bit | Access `0xFA`; flag L |
| `0x30` | 6 and 7 | Task state segment, 16 bytes | Type `0x9`, present, limit 103 |

STAR is `0x0018_0008` in its upper 32 bits. User selectors are used with RPL 3: `0x23` and
`0x2B`. User threads always run with exactly these selectors; a register frame with any other
value is rejected (section 6).

A code or data descriptor is 8 bytes: limit [15:0], base [15:0], base [23:16], access byte,
flags and limit [19:16] (flags in the high nibble: G bit 7, D bit 6, L bit 5), base [31:24]. The
TSS descriptor adds base [63:32] and a reserved word.

## 2. Task state segment

One per CPU. 104 bytes, packed, no I/O bitmap (the I/O map base is 104, beyond the limit), so
user code can execute no port instruction.

| Offset | Size | Field | Use |
|---|---|---|---|
| 0 | 4 | Reserved | 0 |
| 4 | 8 | RSP0 | Where the CPU pushes on an interrupt from ring 3: the end of the register frame of the thread this CPU runs (section 7). Rewritten at every thread switch. |
| 12 | 16 | RSP1, RSP2 | Unused, 0 |
| 28 | 8 | Reserved | 0 |
| 36 | 8 | IST1 | Double fault stack top |
| 44 | 8 | IST2 | NMI stack top |
| 52 | 8 | IST3 | Machine check stack top |
| 60 | 32 | IST4 to IST7 | Unused, 0 |
| 92 | 10 | Reserved | 0 |
| 102 | 2 | I/O map base | 104 |

In S01.8 the three stacks are static memory of the boot CPU; from S02.2 every CPU has them in
its stack area with guard pages (05-memory sec. 2).

## 3. Interrupt descriptor table

One IDT, shared by all CPUs, 256 gates of 16 bytes: handler address [15:0] (2 bytes); code
selector `0x08` (2); IST index in bits [2:0] (1); type and attributes `0x8E`: present, ring 0,
interrupt gate (1); handler address [31:16] (2); handler address [63:32] (4); reserved (4).

Every gate is an interrupt gate, so the CPU clears IF on entry. Every gate has privilege level
0 except vector 3, whose gate has privilege level 3 (type and attributes `0xEE`): the
breakpoint instruction in user mode raises a breakpoint, which a debugger needs. Any other INT
instruction in user mode raises a general protection fault, which becomes a fault message like
any other.

## 4. Vector map

| Vectors | Use | From |
|---|---|---|
| 0 to 31 | Processor exceptions (section 5) | S01.8 |
| 32 to 47 | Where the legacy interrupt controllers are remapped to before they are masked for good; only their spurious interrupts (39 and 47) can still arrive and are counted | S03.2 |
| 48 to 238 | Device interrupts, allocated when an interrupt handler capability is issued | S06.1 |
| 239 | Self-test vector, DEBUG configuration only | S03.2 |
| 240 | Local APIC timer | S03.3 |
| 241 | Reschedule message | S03.5 |
| 242 | Request message: shootdown, drop, release (08-concurrency sec. 5) | S03.5 |
| 243 to 253 | Reserved | - |
| 254 | Local APIC error | S03.2 |
| 255 | Local APIC spurious interrupt | S03.2 |

All 256 gates are filled in S01.8. A vector without a use is counted as a stray interrupt and
traced; it never jumps into nothing. The stop message for a panic is an NMI, not a vector.

## 5. Exceptions

| Vector | Mnemonic | Name | Error code | Stack | From kernel mode | From user mode |
|---|---|---|---|---|---|---|
| 0 | #DE | Divide error | no | - | Panic | Fault message |
| 1 | #DB | Debug | no | - | Panic | Fault message |
| 2 | NMI | Non-maskable interrupt | no | IST2 | Stop request during a panic; otherwise counted and traced | Same |
| 3 | #BP | Breakpoint | no | - | Panic | Fault message |
| 4 | #OF | Overflow | no | - | Panic | Fault message |
| 5 | #BR | Bound range | no | - | Panic | Fault message |
| 6 | #UD | Invalid opcode | no | - | Panic | Fault message |
| 7 | #NM | Device not available | no | - | Panic | Panic: CR0.TS is never set |
| 8 | #DF | Double fault | yes, 0 | IST1 | Panic; reported as a stack overflow when the stack pointer lies in a guard page | Panic |
| 9 | - | Reserved | no | - | Panic | Panic |
| 10 | #TS | Invalid TSS | yes | - | Panic | Panic |
| 11 | #NP | Segment not present | yes | - | Panic | Fault message |
| 12 | #SS | Stack segment fault | yes | - | Panic | Fault message |
| 13 | #GP | General protection | yes | - | Panic | Fault message |
| 14 | #PF | Page fault | yes | - | Panic with the decoded cause | Fault message with address and cause |
| 15 | - | Reserved | no | - | Panic | Panic |
| 16 | #MF | x87 floating-point error | no | - | Panic | Fault message |
| 17 | #AC | Alignment check | yes, 0 | - | Panic | Fault message |
| 18 | #MC | Machine check | no | IST3 | Panic: hardware reported an error | Panic |
| 19 | #XM | SIMD floating-point error | no | - | Panic | Fault message |
| 20 | #VE | Virtualization exception | no | - | Panic | Panic |
| 21 | #CP | Control protection | yes | - | Panic | Fault message |
| 22 to 27 | - | Reserved | no | - | Panic | Panic |
| 28 | #HV | Hypervisor injection (AMD) | no | - | Panic | Panic |
| 29 | #VC | VMM communication (AMD) | yes | - | Panic | Panic |
| 30 | #SX | Security exception (AMD) | yes | - | Panic | Panic |
| 31 | - | Reserved | no | - | Panic | Panic |

The CPU pushes an error code for vectors 8, 10, 11, 12, 13, 14, 17, 21, 29 and 30. For all
others the entry stub pushes 0, so every frame has the same shape.

The kernel has no recovery entries: it executes no instruction that is allowed to fault. It
never follows a user pointer (R-SYS-05), reads or writes an MSR only when its gate holds
(02-platform sec. 6), and validates every register frame before it is loaded (section 6). Any
exception in kernel mode is therefore a defect and panics.

Page-fault error code: bit 0 P (the page was present: a protection violation); bit 1 W (write);
bit 2 U (from user mode); bit 3 RSVD (a reserved bit was set in an entry: the tables are
corrupt); bit 4 I (instruction fetch); bit 5 PK; bit 6 SS. The faulting address is in CR2 and
is read before anything else can fault.

A panic from an exception prints: name and vector, error code decoded, RIP with symbol, CR2 for
page faults, all general registers, RFLAGS, CS and SS, the CPU number, then the backtrace of
the interrupted code.

## 6. Register frame

One layout for exceptions, interrupts and kernel calls (R-CPU-02), declared in
`sys/amd64/frame.zig` as an `extern struct`. It is at once the frame the entry code builds and
the saved user context inside a thread object. Offsets reach assembly through `assym.inc`.

| Offset | Field | Written by |
|---|---|---|
| 0 | `r15` | Entry code |
| 8 | `r14` | Entry code |
| 16 | `r13` | Entry code |
| 24 | `r12` | Entry code |
| 32 | `r11` | Entry code |
| 40 | `r10` | Entry code |
| 48 | `r9` | Entry code |
| 56 | `r8` | Entry code |
| 64 | `rbp` | Entry code |
| 72 | `rdi` | Entry code |
| 80 | `rsi` | Entry code |
| 88 | `rdx` | Entry code |
| 96 | `rcx` | Entry code |
| 104 | `rbx` | Entry code |
| 112 | `rax` | Entry code |
| 120 | `vector` | Entry code; 256 for a kernel call |
| 128 | `error` | CPU, or 0 by the entry code |
| 136 | `rip` | CPU; for a kernel call the entry code, from RCX |
| 144 | `cs` | CPU; for a kernel call the entry code |
| 152 | `rflags` | CPU; for a kernel call the entry code, from R11 |
| 160 | `rsp` | CPU; for a kernel call the entry code |
| 168 | `ss` | CPU; for a kernel call the entry code |

Size 176 bytes. A thread object additionally stores the user FS base and GS base and the
processor state save area (11-scheduling sec. 2).

A frame that will be loaded into user mode satisfies, checked whenever user mode supplies
register values (thread write, fault reply):

| # | Rule |
|---|---|
| RF-01 | `cs` is `0x2B` and `ss` is `0x23`. |
| RF-02 | `rip` and `rsp` are canonical and below `0x0000_8000_0000_0000`. |
| RF-03 | `rflags`: bit 1 set; IF (bit 9) set; IOPL, NT, RF, VM, AC, VIF, VIP clear; only CF, PF, AF, ZF, SF, TF, DF, OF and ID are taken from the caller. |
| RF-04 | FS base and GS base are canonical. |

## 7. Entering and leaving the kernel

The kernel is entered at the top of the CPU's kernel stack and never keeps anything on that
stack across a return to user mode. A thread that blocks has no kernel stack: its whole state
is its register frame and its thread object.

| # | Rule | Reason |
|---|---|---|
| EN-01 | 256 stubs are generated by the assembler in `sys/amd64/exception.S`, one per vector, all the same size. A stub pushes 0 if the CPU pushed no error code, pushes its vector and jumps to the common path. | One shape of frame |
| EN-02 | Interrupt or exception from user mode: the CPU switches to TSS.RSP0, which points at the end of the current thread's register frame, so its five words and then the stub's and the common path's pushes fill the frame in place. The common path executes SWAPGS, clears the direction flag, loads the CPU's kernel stack, zeroes RBP and calls `trap_dispatch(frame)`. | The user context is saved exactly once, where it must end up |
| EN-03 | Kernel call: the SYSCALL entry executes SWAPGS, takes the address of the current thread's register frame from per-CPU data, stores the user registers into it (RIP from RCX, RFLAGS from R11, the selectors as constants, `vector` 256), loads the kernel stack and calls `syscall_dispatch(frame)`. | Same frame, same exit |
| EN-04 | Interrupt or exception from kernel mode (only possible from the idle loop, or as a defect): no SWAPGS and no stack switch except for the IST vectors; the frame lies on the kernel stack. | CS RPL of the pushed frame decides |
| EN-05 | The three IST vectors can arrive between a mode switch and its SWAPGS, and user mode can load any canonical value into the GS base (WRGSBASE). Their handlers therefore trust neither the CS RPL nor the GS base: the address of the CPU's `Pcpu` is stored in the top word of each IST stack; the handler saves the GS base it finds, loads the stored address, and restores the saved value before it returns. They never execute SWAPGS. | An NMI must find its per-CPU data whatever user mode did |
| EN-06 | The kernel leaves through one routine, `restore_user(frame)`, which never returns: it restores the general registers and returns with SYSRET when the frame came from a kernel call and was not modified by anyone else, else with IRETQ. | One exit path to audit |
| EN-07 | The dispatch functions do not return to the entry code after an entry from user mode: every path ends in the scheduler choosing a thread and `restore_user` of that thread, or in the idle loop. | The kernel stack is empty at every entry |
| EN-08 | Interrupts are disabled from the entry instruction until user mode or the idle loop resumes. The kernel never executes STI except inside the idle loop. | D-15 |
| EN-09 | The kernel lock is taken after the frame is complete and released in `restore_user` and before the idle loop halts (08-concurrency sec. 2). The fast path of IPC takes it like any other path. | D-15 |
| EN-10 | CR2 is read first in the page-fault path. | A second fault would overwrite it |
| EN-11 | No handler allocates, blocks or loops without a stated bound. | R-VER-01 |
| EN-12 | Before S01.8 no IDT exists: any exception resets the machine. Code of states K0 to K3 is minimal and covered by boot tests on every CPU model. | - |
| EN-13 | SFMASK clears IF, DF, TF, AC and NT on SYSCALL. | The kernel must not start with a user-chosen flag |

## 8. Interrupt controllers

The kernel drives the local APIC of each CPU and the I/O APICs, and nothing else (R-DEV-04).

### 8.1 Legacy controllers

Both 8259 controllers are remapped to vectors 32 to 47 and then masked completely: command
ports `0x20` and `0xA0`, data ports `0x21` and `0xA1`; initialization words `0x11`, the vector
base (`0x20`, `0x28`), the cascade wiring (4, 2), `0x01`; then mask `0xFF` on both data ports.
Done even when the MADT says no legacy controllers exist, unless writing has no effect.

### 8.2 Local APIC

Register offsets for xAPIC mode (memory mapped at the base in MSR `apic_base`, default
`0xFEE0_0000`). In x2APIC mode register `r` is MSR `0x800 + r / 16`.

| Offset | Register | Use |
|---|---|---|
| `0x020` | ID | xAPIC: ID in bits [31:24]. x2APIC: 32-bit ID. |
| `0x030` | Version | Logged |
| `0x080` | Task priority | 0: accept all |
| `0x0B0` | End of interrupt | Write 0 after every interrupt except NMI and spurious |
| `0x0F0` | Spurious vector | Bits [7:0] vector 255; bit 8 software enable |
| `0x280` | Error status | Write 0, then read; logged by the error handler |
| `0x300`, `0x310` | Interrupt command, low and high | xAPIC: destination in bits [63:56] of the pair; write high first, then low; bit 12 of low is delivery status. x2APIC: one 64-bit MSR `0x830`, destination in bits [63:32]; no delivery status. |
| `0x320` | LVT timer | Bits [7:0] vector 240; bit 16 mask; bits [18:17] mode: 0 one-shot, 2 TSC-deadline |
| `0x350`, `0x360` | LVT LINT0, LINT1 | As the MADT says: NMI on the pin it names; the other masked |
| `0x370` | LVT error | Vector 254 |
| `0x380` | Timer initial count | One-shot mode |
| `0x390` | Timer current count | Read during calibration |
| `0x3E0` | Timer divide configuration | `0xB`: divide by 1 |

Interrupt command fields: vector [7:0]; delivery mode [10:8] (0 fixed, 4 NMI, 5 INIT, 6
start-up); level [14]; trigger [15]; shorthand [19:18] (0 none).

| # | Rule |
|---|---|
| LA-01 | x2APIC mode is used when CPUID reports it; it is entered by setting bit 10 of `apic_base` and never left. If the firmware already enabled it, it stays. Otherwise xAPIC mode through one page mapped in the kernel device area. |
| LA-02 | APIC IDs are 32-bit values everywhere. In xAPIC mode an ID above 254 cannot be addressed: such a CPU is not started and the fact is logged. |
| LA-03 | Every CPU programs its own LAPIC in its startup stage: task priority 0, spurious vector with enable, LINT pins, error vector, timer masked until the scheduler starts. |
| LA-04 | In xAPIC mode a sender waits for the delivery status bit to clear before and after writing the command, with a bound of 1 ms; a timeout is a `warning` and the message counts as not sent. |

### 8.3 I/O APIC

Each I/O APIC named by the MADT is mapped in the kernel device area. Access is indirect: write
the register number to offset `0x00`, then read or write offset `0x10`.

| Register | Content |
|---|---|
| `0x01` | Version; bits [23:16] the number of the last pin |
| `0x10 + 2n`, `0x11 + 2n` | Redirection entry of pin `n`, low and high half: vector [7:0]; delivery mode [10:8] (0 fixed); polarity [13] (1 active low); trigger [15] (1 level); mask [16]; destination APIC ID [63:56] |

| # | Rule |
|---|---|
| IO-01 | At startup every pin of every I/O APIC is masked. |
| IO-02 | A pin is identified by its global system interrupt number: the I/O APIC's base number from the MADT plus the pin index. |
| IO-03 | Polarity and trigger of a pin come from the MADT interrupt source overrides for the legacy interrupts 0 to 15 (default: edge, active high) and from the caller for all others (section 9). |
| IO-04 | A redirection entry is written high half first, then low half with the mask bit as the last change. |

## 9. Device interrupts in user mode

A device interrupt is a kernel object only in the sense of its capability (R-DEV-01). The
kernel keeps one table of 256 interrupt sources, indexed by vector, in its image.

| State of a source | Meaning |
|---|---|
| `free` | No capability exists for this vector |
| `issued` | An interrupt handler capability exists; no notification is bound; the pin is masked |
| `armed` | A notification is bound; the pin is unmasked; the next interrupt will be delivered |
| `pending` | An interrupt was delivered and the pin masked; waiting for the holder to acknowledge |

| Event | From | To | Action |
|---|---|---|---|
| `irq_control.issue(node, index, gsi, flags)` | `free` | `issued` | Lowest free vector from 48 to 238; redirection entry written, masked, with trigger, polarity and destination CPU from `flags` (12-syscalls sec. 4.7). Fails if the pin already has a vector. |
| Handler `bind(notification)` | `issued` | `armed` | Notification and its badge recorded; pin unmasked |
| Interrupt arrives | `armed` | `pending` | Pin masked; end of interrupt written; notification signalled with the badge; traced |
| Handler `ack` | `pending` | `armed` | Pin unmasked |
| Handler `unbind` | `armed`, `pending` | `issued` | Pin masked; notification forgotten |
| Last handler capability deleted | any | `free` | Pin masked; redirection entry cleared; vector free |
| Interrupt arrives | `free`, `issued`, `pending` | unchanged | Counted as stray; pin masked if it has one |

| # | Rule |
|---|---|
| IR-01 | The kernel does no work for a device beyond this table: it never reads or writes a device register. |
| IR-02 | Delivery is bounded: mask, end of interrupt, one notification signal. The woken driver thread runs when the scheduler selects it by its priority. |
| IR-03 | The global system interrupts 0 to 15 can be issued like any other; the kernel reserves none, since it uses no legacy device interrupt. |
| IR-04 | Message-signalled interrupts follow at release 2.0 through the same states, with the message address and data returned to the driver instead of a pin being programmed (R-DEV-05). |
| IR-05 | While a pin is masked an I/O APIC does not latch edges. A driver of an edge-triggered device therefore checks its device once more after every `ack`. |
| IR-06 | The redirection entry addresses a CPU by an 8-bit APIC ID. `issue` for a CPU whose APIC ID is above 254 fails with `bad_argument`; interrupts for such CPUs need the remapping hardware that arrives with I/O spaces in release 2.0. |
