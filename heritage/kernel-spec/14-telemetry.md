# 14 Telemetry

Specification chapter 14. Revision 1, 2026-10-11. Depends on: 01-overview, 08-concurrency,
09-capabilities, 12-syscalls.

How the kernel makes its behaviour observable: trace buffers, events, counters, and the rules
that keep observation cheap and safe (directive 13). After boot the kernel prints nothing;
what happens inside it is visible only through this chapter.

## 1. Principles

| # | Rule |
|---|---|
| TR-01 | The kernel records; it never formats, filters by content, aggregates or stores. Everything beyond writing a fixed record is done in user mode. |
| TR-02 | Each CPU writes only its own buffer, with interrupts disabled, without a lock and without waiting (R-TEL-01). |
| TR-03 | A disabled event class costs one test of a per-CPU word on the path (R-TEL-03). |
| TR-04 | A record never contains message words, memory content or a kernel address (R-TEL-07, R-SEC-06). It may contain a label, a badge, a message length, a user virtual address and a thread's trace identifier. |
| TR-05 | The trace control capability shows the activity of every thread in the system. It is handed only to the telemetry service. |
| TR-06 | Tracing changes no kernel decision: with any mask and with or without buffers the kernel takes the same decisions in the same order (R-ARCH-08). |

## 2. Trace buffers

A trace buffer is a frame that user mode supplies: `trace_control.attach(cpu, frame)`. The
frame is 4 KiB or 2 MiB, not device memory, and the capability needs the write right. The
kernel keeps a copy of the capability in the CPU's trace slot and writes through the direct
map. The supplier keeps its own capability and maps the frame read only wherever a reader
needs it.

| # | Rule |
|---|---|
| TB-01 | Attach writes the header, then enables recording on that CPU. Detach, or revocation of the frame, disables it first; the kernel stops writing before the frame can be reused (the trace slot is an ordinary entry of the derivation list). |
| TB-02 | The kernel never reads the buffer. Its write position is per-CPU kernel data. A reader that corrupts the buffer harms only readers. |
| TB-03 | The buffer is a ring: when full, the oldest record is overwritten. Nothing blocks and nothing is dropped while a buffer is attached. |
| TB-04 | Events of an enabled class that occur on a CPU without a buffer are counted in `dropped`. |

Header, the first 64 bytes of the frame; `sys/abi/trace.zig`:

| Offset | Size | Field | Content |
|---|---|---|---|
| 0 | 4 | `magic` | The bytes `TRCB` |
| 4 | 4 | `version` | 1 |
| 8 | 4 | `record_size` | 32 |
| 12 | 4 | `capacity` | Records the ring holds: 126 in a 4 KiB frame, 65,534 in a 2 MiB frame |
| 16 | 4 | `cpu` | CPU number |
| 20 | 4 | `reserved` | 0 |
| 24 | 8 | `tsc_hz` | For converting timestamps |
| 32 | 8 | `written` | Total number of records written since attach; stored after each record with release ordering |
| 40 | 24 | `reserved2` | 0 |

Record `n` (counting from 0 since attach) lies at offset `64 + 32 * (n mod capacity)`.

Record, 32 bytes:

| Offset | Size | Field | Content |
|---|---|---|---|
| 0 | 8 | `tsc` | Time-stamp counter at the event |
| 8 | 2 | `event` | Event number (section 3) |
| 10 | 1 | `cpu` | CPU number |
| 11 | 1 | `flags` | Bit 0: the event happened in kernel context without a current thread |
| 12 | 4 | `thread` | Trace identifier of the current thread (`thread.set_trace_id`); 0 if never set |
| 16 | 8 | `a0` | By event |
| 24 | 8 | `a1` | By event |

Reader protocol, implemented in `user/lib/zethro/trace.zig`: load `written` as `w1`; copy the
records wanted; load `written` as `w2`; discard every copied record whose number is at or below
`w2 - capacity`: those below were overwritten, and the one at that number shares its place
with the record the kernel may be writing now. The number of records lost between two reads is
the gap in record numbers.

## 3. Events

Classes are bits of the mask set with `trace_control.set_mask`. Event numbers never change;
new events take new numbers.

| Class bit | Class | No. | Event | `a0` | `a1` |
|---|---|---|---|---|---|
| 0 | `kernel` | 1 | Kernel entry | 0 kernel call, 1 exception, 2 interrupt | Call number or vector |
| 0 | `kernel` | 2 | Kernel exit | Status of a kernel call, else 0 | TSC cycles spent in the kernel |
| 1 | `ipc` | 16 | Message sent (general path) | Badge | Message information |
| 1 | `ipc` | 17 | Message received (general path) | Badge | Message information |
| 1 | `ipc` | 18 | Fast-path transfer | Trace identifier of the partner | Message information |
| 1 | `ipc` | 19 | Notification signalled | Badge | 0 from a thread, 1 from an interrupt, 2 from a timer |
| 1 | `ipc` | 20 | Call aborted | 0 | 0 |
| 2 | `fault` | 32 | Fault raised | Fault label (10-ipc sec. 6) | Faulting address, vector or call number |
| 2 | `fault` | 33 | Thread stopped without a fault handler | Fault label | As above |
| 3 | `irq` | 48 | Device interrupt delivered | Vector | 0 |
| 3 | `irq` | 49 | Stray or spurious interrupt | Vector | 0 |
| 4 | `sched` | 64 | Thread switched in | Priority | Reason: 0 chosen, 1 preemption, 2 round robin, 3 fast path |
| 4 | `sched` | 65 | Budget exhausted | Consumed in this window, ns | 0 |
| 4 | `sched` | 66 | Budget refilled | Budget, ns | 0 |
| 4 | `sched` | 67 | CPU idle | 0 | 0 |
| 5 | `cap` | 80 | Object method invoked | Type code in bits [15:8], method number in bits [7:0] | Status |
| 5 | `cap` | 81 | Call preempted and restarted | Type code and method as above | 0 |
| 6 | `lock` | 96 | Kernel lock released | TSC cycles waited for it | TSC cycles held |
| 7 | `timer` | 112 | Timer delivered | Lateness, ns | 0 |
| 8 | `mem` | 128 | Shootdown, drop or release completed | Number of CPUs addressed | TSC cycles waited |

Class bits 9 to 31 are reserved; setting one is `bad_argument`. Bits 16 to 23 are set aside
for the events of the emerging directives (17-emerging).

## 4. Cost

| # | Rule |
|---|---|
| TC-01 | Writing a record is: read the TSC, store 32 bytes, advance the position, store `written`. No branch depends on the content. |
| TC-02 | Budget (R-TEL-04), on the IPC round-trip benchmark of S05.5: at most 1 percent slower with every class disabled than a kernel built from the same commit with the build option `-Dtrace=false`, which compiles the trace sites out; at most 5 percent slower with class `ipc` enabled. Measured in S07.2 and at every release. |
| TC-03 | The `kernel` and `lock` classes add two TSC reads per kernel event and are outside the 5 percent budget; they are for diagnosis. |
| TC-04 | Telemetry is compiled into every kernel that is tested or released, so what is measured is what is shipped. The option `-Dtrace=false` exists only for the measurement of TC-02; a kernel built with it says so in its banner and is never released. |

## 5. Counters

Per CPU, 64 bits each, incremented in kernel context of that CPU, never reset.
`trace_control.read_counters(cpu)` returns them in this order (R-TEL-05):

| Word | Counter |
|---|---|
| 0 | Kernel calls |
| 1 | Faults and exceptions from user mode |
| 2 | Device interrupts delivered |
| 3 | Stray and spurious interrupts |
| 4 | Timer interrupts |
| 5 | Thread switches |
| 6 | Fast-path transfers |
| 7 | General-path transfers |
| 8 | Calls preempted and restarted |
| 9 | Shootdown and release requests sent |
| 10 | Reschedule messages sent |
| 11 | Trace records written |
| 12 | Events dropped for lack of a buffer |
| 13 | Longest kernel lock hold so far, TSC cycles |
| 14 | Longest kernel lock wait so far, TSC cycles |
| 15 | Idle time, ns |

Counters are available whether or not a buffer is attached and whatever the mask.

## 6. What is built on it

| Use | Where | Release |
|---|---|---|
| Latency percentiles (50th, 99th, 99.9th) of the IPC benchmark | `user/tests/bench.zig` with the trace reader | 0.7 |
| Kernel lock hold time, 99.9th percentile, reported per release (R-SMP-07) | The same | 0.7 |
| Longest path between preemption points (R-VER-07) | Class `kernel`, event 2, under the stress tests | 0.8 |
| Telemetry daemon, stores and tools (R-TEL-06) | `base` repository | 2.0 |
| Copy counters of the data paths (R-ZC-05) | Buffer service, in user mode | 2.0 |
| Input of user-mode controllers and policy tables | 17-emerging | 4.0 |
