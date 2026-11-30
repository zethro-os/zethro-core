# 11 Threads and scheduling

Specification chapter 11. Revision 1, 2026-10-11. Depends on: 01-overview, 06-interrupts,
07-time, 08-concurrency, 09-capabilities, 10-ipc. Related: 12-syscalls (methods), 17-emerging
(what later releases build on the parameters of this chapter).

Thread objects and their states, priorities, scheduling contexts, the scheduler, the context
switch. The scheduler is a mechanism with explicit parameters and no policy of its own (D-17,
R-ARCH-06).

## 1. Principles

| # | Rule |
|---|---|
| SP-01 | The scheduling decision is a function of the run queues, the current thread and the state of the scheduling contexts of one CPU. It uses no randomness, no load figures and no history (R-ARCH-08). |
| SP-02 | Every parameter is set from user mode through a capability: priority through the thread, budget, period and CPU through the scheduling control capability of that CPU. |
| SP-03 | The kernel never moves a thread to another CPU on its own (R-SCH-06). |
| SP-04 | Every scheduler operation is constant time: insert, remove, choose. |

## 2. Thread object

4 KiB, created by retype in state `inactive` with priority 0, no scheduling context and empty
slots. Layout in `sys/kern/thread.zig`; the offsets assembly needs reach it through
`assym.inc`.

| Part | Content |
|---|---|
| Register frame | The first 176 bytes of the object (06-interrupts sec. 6). TSS.RSP0 points at its end while the thread runs; offset 176 of a page-aligned object is 16-byte aligned, as the processor requires of the stack pointer it takes from the TSS. |
| Segment bases | User FS base and GS base |
| Scheduling | `state`, `priority`, `mcp` (maximum controlled priority), the bound scheduling context, queue links |
| IPC | The object the thread is blocked on; `call` and `fault` flags of a pending send; the slot that holds the reply capability to this thread; the pending fault (kind and four words) |
| Identity | `foreign` flag; `trace_id`, a 32-bit value set by user mode that names the thread in trace records |
| Slots | Seven capability slots (09-capabilities sec. 4.1) |
| Processor state | The save area for x87, SSE, AVX and AVX-512 state, 64-byte aligned, sized from CPUID at boot, at most 2,688 bytes (R-CPU-10) |

A thread is in at most one queue at a time (run queue, endpoint queue or notification queue),
so one pair of links serves all three.

## 3. Thread states

| State | Meaning |
|---|---|
| `inactive` | Not schedulable: new, suspended, stopped by a fault reply, or faulted without a handler |
| `ready` | In the run queue of its CPU |
| `running` | The current thread of its CPU |
| `parked` | Would run, but has no scheduling context, or its context is depleted or not configured |
| `blocked_send` | Queued on an endpoint with a message or a fault message to deliver |
| `blocked_recv` | Queued on an endpoint to receive |
| `blocked_reply` | Its call or fault message was received; waiting for the reply |
| `blocked_notification` | Queued on a notification |

"Runnable" below means: `ready` if the thread's scheduling context is `active`, else `parked`.

| Event | From | To |
|---|---|---|
| Retype | - | `inactive` |
| `thread.resume` | `inactive` | Runnable |
| `thread.suspend`; fault without a usable fault endpoint; fault reply `stop`; the capability in slot `vspace` is deleted or revoked | Any | `inactive` |
| Chosen by the scheduler | `ready` | `running` |
| Preempted by a higher priority, round robin, `yield` | `running` | `ready` |
| Budget exhausted; scheduling context unbound or deleted | `running`, `ready` | `parked` |
| Budget refilled; scheduling context bound and configured | `parked` | `ready` |
| Send or call without a waiting receiver; fault raised | `running` | `blocked_send` |
| Receive without a waiting sender | `running` | `blocked_recv` |
| Call or fault message taken by a receiver | `running`, `blocked_send` | `blocked_reply` |
| Wait on a notification that is not `active` | `running` | `blocked_notification` |
| Message delivered to or taken from the thread; reply arrives; notification signalled; the object it waits on is closed; its reply capability disappears | `blocked_send`, `blocked_recv`, `blocked_reply`, `blocked_notification` | Runnable |
| Last capability deleted | Any | Destroyed |

| # | Rule |
|---|---|
| TS-01 | No transition exists that the table does not list. The model `docs/models/sched.tla` has the same states and events (R-VER-03, R-VER-05). |
| TS-02 | `thread.resume` needs an address space in slot `vspace` and a register frame that satisfies RF-01 to RF-04, else it fails with `busy`. |
| TS-03 | Suspending a thread that is `blocked_send`, `blocked_recv` or `blocked_notification` removes it from the queue and sets its instruction pointer back to the kernel call, so the call is made again after `resume`. If what it was sending is a fault message, the fault stays recorded in the thread and is raised again after `resume`. |
| TS-04 | Suspending a thread that is `blocked_reply` deletes the reply capability: the call is over and yields `aborted` when the thread is resumed (RP-04). |
| TS-05 | Before the kernel changes a thread that is `running` on another CPU (suspend, destroy, a change of its priority queue or scheduling context, loss of its address space), it makes that CPU release the thread and waits for the acknowledgement (08-concurrency sec. 5). |
| TS-06 | A thread that is not `running` has no kernel stack and no state outside its thread object (EX-01). |
| TS-07 | A thread never runs without an address space. Losing the capability in slot `vspace` acts as `thread.suspend`; `resume` fails until a new one is configured (TS-02). |
| TS-08 | A thread with a pending fault that becomes runnable raises that fault first (10-ipc sec. 6) instead of running. |

## 4. Priorities

| # | Rule |
|---|---|
| PR-01 | 256 priorities, 0 to 255; a larger number is more urgent (R-SCH-02). |
| PR-02 | Every thread has a maximum controlled priority, `mcp`. `thread.set_priority(p, m)` succeeds only if `p` and `m` are both at most the `mcp` of the calling thread, else `denied` (R-SCH-04). |
| PR-03 | A new thread has priority 0 and `mcp` 0. The root task starts with both at 255. |
| PR-04 | Changing the priority of a `ready` thread moves it to the tail of the new priority's queue; of a `running` thread, the scheduler runs on its CPU at the next kernel exit, by a reschedule message if it is another CPU. |
| PR-05 | Endpoint and notification queues are not ordered by priority (EP-01). A server that must serve urgent clients first offers them a separate endpoint. |

## 5. Scheduling contexts

A thread runs only while it is bound to a scheduling context that has budget (R-SCH-03). The
context says how much processor time, how often, and on which CPU.

| Field | Meaning |
|---|---|
| `cpu` | The CPU whose run queue the bound thread uses; none until configured |
| `budget`, `period` | Nanoseconds. The context may consume `budget` in each window of `period`. `budget` equal to `period` is a full context: it is never depleted. |
| `remaining` | Budget left in the current window |
| `refill_at` | Kernel time at which the window ends |
| `consumed` | Total time charged since creation, readable by `sched_context.read` (R-SCH-07) |
| `hint` | One word reserved for policy hints (section 8) |
| `thread` | The bound thread, or none |

| State | Meaning |
|---|---|
| `unconfigured` | No CPU, budget or period yet |
| `active` | `remaining` is at least 10 microseconds |
| `depleted` | Waiting in the deadline queue of its CPU for `refill_at` |

| Event | From | To | Action |
|---|---|---|---|
| `sched_control.configure(context, budget, period, hint)` | Any | `active` | Removed from the deadline queue of its old CPU if it was `depleted`. `cpu` is the control capability's; `remaining` = `budget`; `refill_at` = now + `period`. A bound thread that is `running` is released by its CPU; if it is `running`, `ready` or `parked` it becomes `ready` on the new CPU. |
| Charge leaves `remaining` below 10 microseconds, full context | `active` | `active` | `remaining` = `budget`; the thread goes to the tail of its priority's queue: round robin |
| Charge leaves `remaining` below 10 microseconds, other context | `active` | `depleted` | Queued with key `refill_at`; the bound thread, which was `running`, becomes `parked` |
| Kernel time reaches `refill_at` | `depleted` | `active` | `remaining` = `budget`; `refill_at` advances by `period`, or to now + `period` if that is still in the past; the bound thread, if there is one and it is `parked`, becomes `ready` |
| The bound thread becomes runnable and now is at or past `refill_at` | `active` | `active` | New window: `remaining` = `budget`, `refill_at` = now + `period` |
| Last capability deleted | Any | Destroyed | Removed from the deadline queue; unbound; the thread, if `running` (released first), `ready` or `parked`, becomes `parked` |

| # | Rule |
|---|---|
| BG-01 | Limits: 10 microseconds at least for `budget`; `budget` at most `period`; `period` at most 3,600 seconds. Outside: `bad_argument`. |
| BG-02 | Time is charged to the scheduling context of the current thread from the moment it is switched in to the moment it is switched out, kernel time on its behalf and interrupt handling during it included. The clock is read once per kernel event that switches threads or handles the timer. |
| BG-03 | When a thread is switched in, the CPU's deadline is the earlier of now + `remaining` and the head of the deadline queue (07-time sec. 5). |
| BG-04 | A window opens when the context is configured, when it is refilled, or when its thread becomes runnable after the window has passed. Within one window the context consumes at most `budget`. Over an arbitrary interval of length `period` it can consume up to twice `budget`, when the end of one window and the start of the next fall into it. A user of the mechanism that needs a strict sliding bound chooses half the budget. |
| BG-05 | `sched_context.bind(thread)` needs both unbound, else `busy`; a `parked` thread becomes `ready` if the context is `active`. `unbind` makes a `running` (released first) or `ready` thread `parked`. Blocked and `inactive` threads keep their state in both cases. |
| BG-06 | In releases 1.x every thread that runs has its own scheduling context. Lending a context to a server for the duration of a call (R-SCH-09) is a 2.0 extension that changes no rule of this chapter for threads that do not use it. |
| BG-07 | Depleted contexts and armed timers share the CPU's deadline queue (07-time sec. 6). |

## 6. Run queues and the scheduler

Each CPU has 256 first-in, first-out queues of `ready` threads and a bitmap of 256 bits that
marks the non-empty ones. The highest ready priority is found with at most four word tests
and one bit scan.

The scheduler runs at every kernel exit where something changed: a thread became ready or
stopped being runnable on this CPU, the budget ran out, `yield` was called, or a reschedule
message arrived.

| # | Rule |
|---|---|
| SD-01 | Choose: if the current thread is still `running`, its context `active`, and no `ready` thread has a higher priority, it continues. Otherwise the head of the highest non-empty queue runs. If nothing is ready the CPU idles. |
| SD-02 | A thread that becomes `ready` is appended at the tail of the queue of its priority on the CPU of its scheduling context. |
| SD-03 | A thread preempted by a higher priority returns to the head of its queue: it has not used its turn. A thread that used up its window, or called `yield`, goes to the tail. |
| SD-04 | If the thread became `ready` on another CPU and its priority is above that CPU's current priority, that CPU gets a reschedule message (IP-04). Each CPU publishes its current priority in its per-CPU data; an idle CPU publishes "none". |
| SD-05 | `yield` gives the turn to the next thread of the same priority; it does not change the budget. With no other thread of that priority it has no effect. |
| SD-06 | Idle: the CPU arms its timer for the head of the deadline queue, or disarms it if the queue is empty, releases the kernel lock and executes `sti; hlt; cli` in a loop until an interrupt gives it work (TI-03, R-SCH-05). No thread object stands for idling. |
| SD-07 | All run queues are protected by the kernel lock. A CPU changes another CPU's run queue directly under the lock and then sends the message of SD-04 if needed. |
| SD-08 | Hand-over: a thread that blocks in `call`, or in the receive part of `reply_recv`, in the same kernel call in which it made its partner `ready` on this CPU, gives its turn to the partner: the partner is placed at the head of the queue of its priority, not at the tail. With the choose rule this means the partner runs next unless a thread of higher priority is ready. |

## 7. Context switch

Done by `sys/amd64/switch.zig` when the scheduler chose a thread other than the current one.

| Step | Action |
|---|---|
| 1 | Charge the outgoing thread's scheduling context (BG-02). |
| 2 | Save the outgoing thread's processor state into its save area, and its FS base and GS base. |
| 3 | If the incoming thread's address space differs from the active one: load CR3 (AS-05). |
| 4 | Restore the incoming thread's processor state and segment bases. |
| 5 | Set TSS.RSP0 and the per-CPU frame address to the incoming thread's register frame; set `curthread` and the published priority. |
| 6 | Set the deadline (BG-03). |

| # | Rule |
|---|---|
| CX-01 | General registers need no save or restore here: they were stored into the outgoing thread's frame on kernel entry and are loaded from the incoming thread's frame by `restore_user`. |
| CX-02 | Processor state is saved and restored eagerly on every switch between threads, with the best instruction the CPU and the errata table allow, in this order: XSAVES, XSAVEC, XSAVEOPT, XSAVE (02-platform sec. 3 and 8). CR0.TS is never set. |
| CX-03 | A new thread's save area holds the initial state: x87 control word `0x037F`, MXCSR `0x1F80`, everything else zero. |
| CX-04 | The kernel itself uses no x87 or vector register (D-14), so entering and leaving the kernel without a thread switch touches no such state. |
| CX-05 | When a CPU goes idle it keeps the last address space loaded and saves the outgoing thread's processor state first; the released thread can then be changed or destroyed by another CPU. |
| CX-06 | The user GS base lives in the MSR `kernel_gs_base` while the kernel runs; step 2 and step 4 read and write it there. |

## 8. Parameter record

All scheduling parameters of a thread form one versioned record, `SchedParams`, defined in
`sys/abi/syscall.zig` (R-SCH-08). The user library applies it with `thread.set_priority` and
`sched_control.configure`.

| Offset | Size | Field | Range |
|---|---|---|---|
| 0 | 2 | `version` | 1 |
| 2 | 1 | `priority` | 0 to 255, at most the caller's `mcp` |
| 3 | 1 | `mcp` | 0 to 255, at most the caller's `mcp` |
| 4 | 4 | `cpu` | An online CPU; selects the scheduling control capability |
| 8 | 8 | `budget` | Nanoseconds, rule BG-01 |
| 16 | 8 | `period` | Nanoseconds, rule BG-01 |
| 24 | 8 | `hint` | Bits [3:0] workload class: 0 none, 1 interactive, 2 batch, 3 prefill, 4 decode. Bits [63:4] zero. |

| # | Rule |
|---|---|
| PA-01 | The record is the form in which the user library and policy services hold the parameters. The library checks `version` and selects the scheduling control capability by `cpu`; the kernel validates every value it then receives (priority, `mcp`, budget, period, hint) against its range and rejects the call otherwise. |
| PA-02 | `hint` is stored in the scheduling context, returned by `sched_context.read`, and has no effect on any kernel decision in releases before 4.0. Whatever its value, every invariant of the kernel holds (R-NSI-02). |
| PA-03 | A later version of the record only adds fields and hint values; the methods keep accepting what a version 1 record produces. |

## 9. Invariants

Checked by the audit function (A) and stated in `docs/models/sched.tla` (M).

| # | Invariant | Check |
|---|---|---|
| SI-01 | A thread is in a run queue exactly when its state is `ready`, and then in the queue of its priority on the CPU of its scheduling context, whose state is `active`. | A, M |
| SI-02 | Each CPU has at most one `running` thread, and it is that CPU's `curthread`. | A, M |
| SI-03 | A bit of the run-queue bitmap is set exactly when the queue is not empty. | A |
| SI-04 | A thread in a `blocked` state is in the queue of exactly the object it records, and that object's state matches the kind of thread queued (EP and NT tables of 10-ipc). | A, M |
| SI-05 | A scheduling context is in a deadline queue exactly when it is `depleted`; `remaining` never exceeds `budget`. | A |
| SI-06 | Thread and scheduling context point at each other or both at nothing. | A |
| SI-07 | At a kernel exit to user mode, no `ready` thread of the CPU has a higher priority than the thread it resumes. | A, M |
