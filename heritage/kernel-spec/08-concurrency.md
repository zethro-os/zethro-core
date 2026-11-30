# 08 Concurrency

Specification chapter 8. Revision 2, 2026-10-11. Depends on: 01-overview, 05-memory,
06-interrupts, 07-time. Related: 11-scheduling.

How the kernel runs on several processors: execution contexts, the kernel lock, per-CPU data,
preemption points, processor start, messages between processors, atomics.

## 1. Execution model

Decision D-15. The kernel is an event handler: it is entered by a kernel call, a fault or an
interrupt, runs to the end of that event with interrupts disabled, and leaves.

| Context | What runs | Interrupts | Kernel lock |
|---|---|---|---|
| Boot | Startup stages on the BSP, then each AP's startup | Disabled | Not needed until APs start; from then on held by whoever runs a stage |
| Kernel event | Handling of one kernel call, fault or interrupt, on the CPU's kernel stack | Disabled | Held from entry to exit |
| Idle loop | `sti; hlt; cli` on the kernel stack of a CPU with nothing to run | Enabled only across the halt | Not held while halted |
| NMI, machine check, double fault | Their handlers on IST stacks | Disabled | Never taken |
| Panic | The panic path | Disabled | Ignored |
| User mode | Threads | Enabled | - |

| # | Rule |
|---|---|
| EX-01 | There are no kernel threads and no kernel stacks per thread. A thread that blocks is a state in its thread object, nothing more. |
| EX-02 | A kernel event never waits: not for a lock other than the kernel lock, not for another CPU except in the bounded handshakes of section 5, not for a device. |
| EX-03 | The kernel stack of a CPU is empty at every entry from user mode and is 32 KiB (05-memory sec. 2). Kernel code uses no recursion and no stack array above 512 bytes, so the depth is bounded; the DEBUG configuration fills the stack with a pattern and reports the high-water mark. |
| EX-04 | NMI and machine-check handlers touch only: the panic flag, per-CPU stop state, and the console in a panic. |

## 2. The kernel lock

One lock, `klock`, protects all kernel state except what section 3 lists as per-CPU.

| Property | Definition |
|---|---|
| Kind | Ticket lock: two 32-bit counters (`next`, `owner`) in one cache line. Acquire takes a ticket with an atomic add and spins with `pause` until `owner` equals it; while it spins it serves the requests addressed to its CPU (rule IP-06). Release increments `owner`. |
| Fairness | First come, first served. No CPU can be starved, and the waiting time is bounded by the number of CPUs times the longest hold time. |
| Acquire | In the entry path, after the register frame is complete (rule EN-09) |
| Release | In `restore_user`, and before the idle loop halts |
| Holder | Recorded under INVARIANTS (CPU number); acquire by the holder and release by a non-holder panic |
| In a panic | The panicking CPU proceeds without the lock; all other CPUs are stopped by NMI |
| Telemetry | Wait time and hold time of every acquisition are available as trace events (R-SMP-07) |

| # | Rule |
|---|---|
| KL-01 | Every kernel event holds the lock for its whole duration. The fast path of IPC is not an exception. |
| KL-02 | The lock is never held when a CPU halts or returns to user mode. |
| KL-03 | The hold time is bounded by the longest path between preemption points (budget: 50 microseconds; section 6). |
| KL-04 | No other lock exists in the kernel. Anything that looks like it needs one is either per-CPU data or protected by `klock`. |
| KL-05 | The trigger for finer locking is stated in D-15: the lock budget of 01-overview sec. 5 missed on a reference machine under the IPC benchmark on all CPUs. A change of the locking model is a change of this chapter first. |

## 3. Per-CPU data

| Item | Rule |
|---|---|
| Structure | `Pcpu`, declared in `sys/kern/pcpu.zig`, with the machine-dependent part of `sys/amd64/pcpu.zig` embedded as `md`. One per CPU, cache-line aligned, in boot memory, never moved. |
| Location | In kernel mode the GS base holds the address of the CPU's `Pcpu`; its first field `self` holds the same address. |
| GS base | Written with WRGSBASE where CR4.FSGSBASE is set, else through the MSR. SWAPGS exchanges it with the user value on entry and exit (rules EN-02, EN-03). |
| Content | `self`; `cpu_id` (dense index, 0 for the BSP); `curthread`; the address of the current register frame; kernel stack top; the run queues and the deadline queue of this CPU (11-scheduling, 07-time); the published priority; the trace slot; the pending deadline; PCID table; trace buffer state; counters; `md`: APIC ID, feature record, GDT and TSS addresses |
| Access | By the owning CPU without the lock: `cpu_id`, `curthread`, the frame address, the stack top, trace state, counters. Everything else under `klock`. |
| Other CPUs' data | Read and written only under `klock`, and only by the scheduler, the deadline queues and the message protocols of section 5. |
| Before it exists | Until S01.9 there is no `Pcpu`; code of states K0 to K4 must not call `curcpu()`. |

## 4. Processor start

One AP at a time, by the BSP, after state K7; when the last one is online the kernel is in
state K8. Sources: SDM 3A "Multiple-Processor (MP)
Initialization"; APM 2 sec. 15.27 and 16.5; K, confirmed by S03.4 on every CPU count of the
matrix.

State of an AP as the BSP sees it:

| State | Meaning |
|---|---|
| `absent` | Not in the MADT, or disabled there, or not addressable (rule LA-02) |
| `stopped` | In the MADT and enabled; not yet started |
| `starting` | Start messages sent; waiting for the alive flag |
| `online` | Alive flag seen; the AP runs its idle loop |
| `failed` | No alive flag within the time limit |

| Step | Who | Action |
|---|---|---|
| 1 | BSP | Allocate from boot memory: per-CPU data, GDT, TSS, stack area mappings. Once, before the first AP: take four pages of the withheld first 1 MiB (rule PM-04): one for the trampoline (`sys/amd64/mpboot.S`), three for the temporary root, a top-level table whose upper half is the kernel's and whose entry 0 leads, through one table of each lower level, to a 2 MiB mapping of physical address 0, readable and executable. Fill the trampoline's parameter block: address of the temporary root; address of the kernel's own root; the AP's kernel stack top; its `Pcpu` address; the 64-bit entry address. |
| 2 | BSP | Send INIT (delivery mode 5, level assert) to the AP's APIC ID. Wait 10 ms. |
| 3 | BSP | Send the start-up message (delivery mode 6, vector = trampoline page number). Wait 200 microseconds. Send it a second time. State `starting`. |
| 4 | AP | Trampoline: real mode; load a temporary GDT; enable protected mode; enable PAE, load the root, set EFER.LME and NXE, enable paging; jump to 64-bit code; load the stack; jump to the kernel's AP entry at its link address. |
| 5 | AP | AP entry, at the kernel's link address: load the kernel's own root into CR3, so the temporary root is no longer in use; load GDT, TSS, IDT; set the GS base; identify the CPU, apply errata, set control registers exactly as the BSP did (02-platform); refuse nothing: an AP that lacks a feature the BSP enabled is marked `failed`. Program the LAPIC. Compare its TSC with the BSP's (07-time sec. 4). Set the alive flag. Take the kernel lock, run the per-CPU startup stages, release, enter the idle loop. |
| 6 | BSP | Poll the alive flag for at most 100 ms. Seen: `online`. Not seen: `failed`, logged as a `warning`; continue with the next. |
| 7 | BSP | After the last AP: zero the four pages of step 1. They stay withheld. |

| # | Rule |
|---|---|
| MP-01 | The delays of steps 2 and 3 are kept in both APIC modes: they are the time a processor needs, not a delivery handshake. |
| MP-02 | The BSP is identified by its own APIC ID, not by its position in the MADT. |
| MP-03 | Dense CPU numbers are assigned in MADT order, the BSP first. A failed AP keeps its number and stays `failed`; nothing is renumbered. |
| MP-04 | The temporary root holds the only one-to-one mapping an AP ever uses. No CPU has it loaded after its step 5, and its pages are zeroed before state K9. The kernel's own tables never contain a one-to-one mapping. |
| MP-05 | The boot completes with one CPU if every AP fails. |
| MP-06 | The DEBUG command line name `debug.apfail=N` makes the start of CPU `N` time out, to test step 6. |

## 5. Messages between processors

| Message | Vector | Sent when | Receiver does | Sender waits |
|---|---|---|---|---|
| Reschedule | 241 | A thread became runnable on another CPU with a priority above what that CPU runs, or that CPU's running thread must stop | Enters the kernel, takes the lock, runs the scheduler | No |
| Shootdown | 242 | A translation that the CPU may hold was removed or reduced (05-memory sec. 9) | Reads its request word (per-CPU: kind `flush`, address space, address or "all"), flushes, clears the word | Yes: until every target cleared its word |
| Drop | 242 | The last capability to an address space is deleted (09-capabilities sec. 7) | Reads its request word (kind `drop`, address space): if that address space is loaded, loads the kernel's own root; forgets its process-context identifier; clears the word | Yes: until every target cleared its word |
| Release | 242 | The kernel must change, read or destroy a thread that is `running` on that CPU (rule TS-05) | Reads its request word (kind `release`), saves the processor state of its current thread into the thread object, sets `curthread` to none, clears the word | Yes: until the target cleared its word |
| Stop | NMI | Panic | Records that it stopped, halts forever | Up to 100 ms, then proceeds anyway |

| # | Rule |
|---|---|
| IP-01 | The sender of a shootdown, drop or release holds the kernel lock while it waits. The receivers therefore handle the message without taking the lock: the handler touches only its own request word, its own translation cache and, for a release, the thread object of the thread it is running, which the sender leaves alone until the word is clear. |
| IP-02 | The wait of IP-01 is bounded: a target that does not answer within 100 ms is a panic (`smp: cpu N did not acknowledge a request`). |
| IP-03 | A CPU in the idle loop receives messages like any other: the interrupt ends its halt. |
| IP-04 | A reschedule message carries no data. The receiver finds out what to do from the run queues under the lock. |
| IP-05 | Messages are sent only to CPUs in state `online`. |
| IP-06 | A CPU that waits for the kernel lock has interrupts disabled and cannot take the interrupt of vector 242. It therefore checks its request word in every iteration of the wait and serves it there. Without this rule the sender, which holds the lock while it waits (IP-01), and the waiting CPU would block each other. |

| IP-07 | A CPU that serves a release while it waits for the lock has an event of that thread pending. It hands the event to the thread object: for a kernel call it sets the instruction pointer in the thread's frame back to the SYSCALL instruction, so the call is made again; for an exception it records the fault (label and words of 10-ipc sec. 6) as the thread's pending fault, which is raised when the thread next becomes runnable, so no trap is lost; an interrupt is handled as an interrupt without a current thread. After a release the CPU has no current thread and runs the scheduler when it gets the lock. |
| IP-08 | One request word per CPU holds one request. The sender owns the kernel lock, so no second sender exists. |

## 6. Preemption points

A kernel call whose work depends on a size chosen by user mode must not run unbounded with
interrupts disabled (R-VER-01).

| Operation | Unit of work between points | State that records progress |
|---|---|---|
| Retype: zeroing object memory | 256 KiB | Zeroed-up-to offset in the untyped capability |
| Revoke: deleting derived capabilities | 64 capabilities, or one whose deletion sent a request to other CPUs (OP-07) | The derivation list itself: what is deleted is gone |
| Delete of a capability node or thread: emptying its slots | 64 slots | The `count` of the zombie capability (09-capabilities sec. 7.1) |
| Unmap of a page table: clearing its entries | 512 entries: one unit, no point needed | - |
| Emptying a kernel-held slot: `thread.clear`, `timer.unbind`, `irq_handler.unbind`, `trace_control.detach` | As delete: the slot is deleted by `delete_exposed` | The slot itself |
| Delete of an endpoint or notification: waking blocked threads | 64 threads | The queue itself; the object is `closed` and takes no new waiters |

| # | Rule |
|---|---|
| PP-01 | At a point the kernel reads the clock. The call ends with the result `preempted` if any of these holds: more than 20 microseconds have passed since this kernel event began; the deadline programmed for this CPU has passed; a reschedule or a request is pending for this CPU; another CPU waits for the kernel lock. The calling thread's instruction pointer is left on the kernel call instruction, so the call repeats when the thread runs again; interrupts that became pending meanwhile are taken as soon as the kernel is left. |
| PP-02 | Every object is consistent at every point: all invariants of 09-capabilities sec. 9 and 11-scheduling sec. 9 hold. |
| PP-03 | A repeated call finds the state left by the earlier attempt and continues; it never starts over in a way that could prevent completion. |
| PP-04 | No other kernel call has a loop whose bound depends on user-chosen sizes. The bound of every loop is written in a comment (R-VER-01). |

## 7. Atomics and barriers

Sources: SDM 3A "Memory Ordering"; APM 2 sec. 7.1 "Memory-Access Ordering". K.

| # | Rule |
|---|---|
| AT-01 | x86-64 keeps the order of stores and of loads; only a store followed by a load of another location can be reordered. Kernel code states the ordering of every atomic operation and justifies anything weaker than sequentially consistent in a comment. |
| AT-02 | Atomic state in the kernel: the two words of `klock`; the alive flag of an AP; the shootdown request words; the panic flag; trace buffer write positions. Everything else is ordinary memory under the lock. |
| AT-03 | `pause` is used in every spin loop. |
| AT-04 | MFENCE, LFENCE and SFENCE appear only for the purposes 02-platform names: serializing a TSC read. |
| AT-05 | Shared memory between user programs (rings, buffers) is their concern; the conventions are in 10-ipc sec. 8. |
