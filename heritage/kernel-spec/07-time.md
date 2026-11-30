# 07 Time

Specification chapter 7. Revision 1, 2026-10-11. Depends on: 01-overview, 02-platform,
03-firmware, 06-interrupts. Related: 11-scheduling (budgets), 12-syscalls (timer objects).

Timer hardware, calibration, kernel time, the deadline queue and timer objects.

Sources: SDM 3B "Time-Stamp Counter", "Invariant TSC"; SDM 3A "APIC Timer"; APM 2 sec. 16.4.1
"APIC Timer Interrupt"; Intel 8254 data sheet; IA-PC HPET Specification 1.0a; ACPI 6.6 sec.
4.8.2.1 "Power Management Timer". Mark K; confirmed by the calibration self-tests of S03.3,
which compare the sources with each other.

## 1. Sources

| Source | What it is | Rate | Kernel use |
|---|---|---|---|
| TSC | 64-bit cycle counter per CPU, read by RDTSC | CPU dependent | The clock, when invariant (CPUID 8000_0007H EDX[8]) |
| Local APIC timer | One-shot timer per CPU | Bus clock, or the TSC in deadline mode | The only timer interrupt (vector 240) |
| PIT (8254) | Three 16-bit down counters, input 1,193,182 Hz; ports `0x40` to `0x43` | Fixed | Calibration reference, polled |
| HPET | Memory-mapped up counter | Period in femtoseconds read from the device | Calibration reference, polled; fallback clock |
| ACPI PM timer | 24 or 32-bit up counter at an I/O port from the FADT | 3,579,545 Hz | Calibration reference, polled; last fallback clock |

The kernel never takes an interrupt from the PIT, the HPET or the PM timer: it reads their
counters during calibration and, on a CPU without an invariant TSC, as its clock.

## 2. Registers

### 2.1 PIT

| Port | Use |
|---|---|
| `0x43` | Mode and command: `0x34` selects channel 0, low then high byte, mode 2 (rate generator); `0x00` latches channel 0 for reading |
| `0x40` | Channel 0 data: write the reload value low byte then high byte; read the latched count low byte then high byte |

Liveness: program channel 0 with reload 65,535 in mode 2, read the count twice 100
microseconds of polling apart (bounded by TSC cycles using the lowest plausible frequency of
500 MHz); if the two readings are equal the PIT is dead (gated by firmware) and is skipped.

### 2.2 HPET

Base address from the ACPI HPET table (03-firmware sec. 10); one page mapped in the kernel
device area.

| Offset | Register | Use |
|---|---|---|
| `0x000` | Capabilities and ID | Bits [63:32]: counter period in femtoseconds, valid if not 0 and at most 100,000,000; bit 13: counter is 64 bits wide |
| `0x010` | Configuration | Bit 0: counter enable. The kernel sets it and leaves the legacy replacement bit (bit 1) clear. |
| `0x0F0` | Main counter | Read; a 32-bit counter is extended by the reader |

### 2.3 PM timer

I/O port from FADT offset 76, or the extended address at offset 208 when present; width 32
bits when FADT flags bit 8 is set, else 24. Read with one 32-bit port read; wrap is handled by
the reader, which must sample at least twice per wrap period (4.7 s at 24 bits).

## 3. Calibration

Result: `tsc_hz`, the TSC frequency in Hz, one value for the machine, taken on the BSP.

| Step | Action |
|---|---|
| 1 | If CPUID leaf 15H gives numerator, denominator and a crystal frequency that are all non-zero: `tsc_hz = crystal * numerator / denominator`. Done. |
| 2 | Choose the reference: the PIT if alive, else the HPET if present and valid, else the PM timer if the FADT has one. None: refuse the boot (`timer: boot refused: no reference timer`). |
| 3 | Take 5 samples. One sample: read TSC (serialized, 02-platform sec. 7) and reference; poll until the reference advanced by 10 ms; read both again; frequency = TSC difference divided by the elapsed reference time. |
| 4 | `tsc_hz` is the median. If the largest and smallest sample differ by more than 0.5 percent, log a `warning` with both. |
| 5 | Plausibility: 500 MHz to 10 GHz. Outside: try the next reference; none left: refuse. |
| 6 | If leaf 16H gives a base frequency, log the difference to the measured value; it is not used. |

The LAPIC timer in one-shot count-down mode is calibrated the same way against `tsc_hz`:
`lapic_hz` is the count rate with divider 1. In TSC-deadline mode it needs no calibration.

| # | Rule |
|---|---|
| CA-01 | Every polling loop is bounded by a TSC cycle count derived from the highest plausible frequency, so a dead reference cannot hang the boot. |
| CA-02 | Calibration runs with interrupts disabled (as all kernel code) and before other CPUs start. |
| CA-03 | DEBUG command line names `debug.hide=pit`, `debug.hide=hpet` and `debug.hide=cpuid15` force each fallback so that every path is tested. |
| CA-04 | The chosen reference, the five samples, `tsc_hz` and `lapic_hz` are logged. |

## 4. Kernel time

| Item | Definition |
|---|---|
| Unit | Nanoseconds since the BSP took its first clock reading, as `u64` (wraps after 584 years) |
| Clock, invariant TSC | `ns = (tsc - tsc0) * mult >> shift`, with `mult` and `shift` computed once from `tsc_hz` so that the product does not overflow 128 bits and the error is below 1 part in 10^7 |
| Clock, no invariant TSC | The fallback counter (HPET, else PM timer) scaled the same way; logged as `timer: clock source hpet` |
| TSC across CPUs | Each CPU's TSC is compared with the BSP's at start (08-concurrency sec. 4). A CPU whose TSC differs by more than 1 microsecond is logged; the machine then uses the fallback clock on all CPUs. |
| User mode | The root task information gives `tsc_hz`, `tsc0`, `mult`, `shift`, the clock source and the boot wall-clock time. When the clock source is the TSC, user mode reads kernel time by RDTSC without a kernel call; otherwise the kernel call `clock` returns it (R-TMR-05). |
| Wall clock | Not kept by the kernel. The boot value is passed on; a user-mode service maintains it. |

## 5. Timer interrupt

Each CPU has one pending deadline: the earlier of the end of the running thread's budget
(11-scheduling sec. 5) and the head of the CPU's deadline queue (section 6).

| # | Rule |
|---|---|
| TI-01 | Mode: TSC-deadline when CPUID reports it (write the absolute TSC value to MSR `tsc_deadline`; writing 0 disarms). Otherwise one-shot count-down: write the initial count; a deadline further away than the 32-bit counter allows is re-armed when it fires early. |
| TI-02 | The deadline is reprogrammed on kernel exit only when it changed. A deadline in the past fires at once. |
| TI-03 | An idle CPU with an empty deadline queue has its timer disarmed and halts until an interrupt arrives (R-SCH-05). |
| TI-04 | The handler reads the clock, charges the running thread's scheduling context, serves the entries of the deadline queue that are due, bounded by TQ-03, and lets the scheduler decide. |
| TI-05 | When the clock is a counter that wraps (PM timer, a 32-bit HPET), the boot CPU always keeps a deadline no further away than a third of the wrap period and reads the counter when it fires, so no wrap is missed while every CPU idles. TI-03 does not apply to the boot CPU then. |

## 6. Deadline queue and timer objects

Each CPU has one deadline queue. It holds the armed timer objects of that CPU and its depleted
scheduling contexts (rule BG-07), ordered by deadline.

A timer object lets user mode ask for a notification at a deadline (R-TMR-04). It is 128
bytes and holds one capability slot for the notification to signal.

| State | Meaning |
|---|---|
| `idle` | Not armed |
| `armed` | In the deadline queue of one CPU |

| Event | From | To | Action |
|---|---|---|---|
| `timer.bind(notification)` | `idle`, slot empty | `idle` | A copy of the notification capability, with its badge, is placed in the timer's slot |
| `timer.unbind` | Any | `idle` | Removed from the queue if armed; the slot is deleted (preemptible, PP table of 08-concurrency sec. 6) |
| `timer.arm(deadline_ns, period_ns, flags)` | `idle`, `armed` | `armed` | Needs a bound notification. Removed if queued; inserted into the queue of the calling CPU. `period_ns` 0 means one shot. With bit 0 of `flags` set, `deadline_ns` is an interval from now instead of a point in kernel time. |
| Deadline reached | `armed` | `idle`, or `armed` again if periodic | The notification is signalled with the badge of the capability in the slot; a periodic timer is queued again at `deadline + period` |
| `timer.cancel` | `armed` | `idle` | Removed |
| The capability in the slot is revoked | `armed` | `idle` | Removed from the queue |
| Last capability to the timer deleted | Any | Destroyed | Removed; the slot is deleted |

| # | Rule |
|---|---|
| TQ-01 | The queue is an intrusive red-black tree whose nodes lie in the timer objects and scheduling contexts themselves: no memory is allocated. The key is the deadline, then a per-CPU insertion count, so the order is total and equal deadlines are served first in, first out. The earliest node is cached. |
| TQ-02 | Insert and remove walk at most the height of the tree, which is at most twice the logarithm of the number of nodes. The largest memory holds fewer than 2^40 such objects, which gives a height of at most 80; the loop bound written in the code is 96 (R-VER-01). No rebalancing step recurses. |
| TQ-03 | One timer interrupt serves at most 16 due entries; if more are due the interrupt is re-armed at once, so the non-preemptible path stays bounded. |
| TQ-04 | A timer stays on the CPU where it was armed. A deadline in the past is delivered at the next kernel exit. A period below 10 microseconds is refused with `bad_argument`. |
| TQ-05 | Delivery is never early. Lateness is traced (14-telemetry). |
