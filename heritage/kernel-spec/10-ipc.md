# 10 IPC

Specification chapter 10. Revision 1, 2026-10-11. Depends on: 01-overview, 05-memory,
08-concurrency, 09-capabilities. Related: 11-scheduling (thread states), 12-syscalls
(registers and numbers).

Messages, endpoints, the reply mechanism, notifications, fault delivery, foreign threads, the
fast path, and the conventions for memory shared between programs: rings and buffers.

## 1. Messages

A message is a label, up to 1000 words and up to 4 capabilities (R-IPC-02).

Message information word, passed in a register on every IPC call and returned to the
receiver:

| Bits | Field | Meaning |
|---|---|---|
| [9:0] | `length` | Number of message words, 0 to 1000 |
| [12:10] | `caps` | Number of capabilities, 0 to 4 |
| [13] | `move` | Sender: capabilities are moved instead of copied |
| [14] | `truncated` | Receiver only: words were dropped because the receiver has no IPC buffer |
| [15] | - | 0 |
| [63:16] | `label` | 48 bits, free for the protocol. For an invocation: the method number. |

Words 0 to 3 travel in registers (12-syscalls sec. 2). Words 4 and up travel in the IPC
buffer.

IPC buffer: two 4 KiB frames per thread, registered with `thread.set_ipc_buffer`, held in the
thread's slots `ipc0` and `ipc1`, and mapped by user mode wherever it likes, contiguously.
Layout, defined in `sys/abi/syscall.zig`:

| Offset | Size | Field | Written by |
|---|---|---|---|
| 0 | 32 | Unused by the kernel: the place of words 0 to 3 if the library spills them | User |
| 32 | 7968 | `words[4]` to `words[999]` | Sender's user code; kernel on receive |
| 8000 | 32 | `caps[0]` to `caps[3]`: capability addresses to send | User |
| 8032 | 8 | `recv_node`: address of the capability node that takes received capabilities | User |
| 8040 | 8 | `recv_index`: first of the consecutive slots in that node | User |
| 8048 | 144 | Free for the user library (thread-local data) | User |

| # | Rule |
|---|---|
| MS-01 | The kernel reaches an IPC buffer only through the direct map of its two frames, never through a user address (AS-06, R-SYS-05). The frames must be 4 KiB, not device memory, with read and write rights, when they are registered. |
| MS-02 | A length above 1000, a capability count above 4 or a set reserved bit fails the call with `bad_length` before anything happens. |
| MS-03 | A sender with a length above 4 or with capabilities needs an IPC buffer, else `no_buffer`. |
| MS-04 | A receiver without an IPC buffer receives the first 4 words; `length` is set to what was delivered and `truncated` is set. The same happens when a sender that queued with a longer message has lost its IPC buffer by the time of the transfer: the words it still has, those in its registers, are delivered. |
| MS-05 | The copy of the words is one bounded operation of at most 7968 bytes in at most three pieces (the frame boundary of each side). It is the longest non-preemptible section of IPC (R-IPC-07). |
| MS-06 | The kernel copies message payloads and nothing else: no bulk copy call exists (R-ZC-01, R-IPC-10). |
| MS-07 | The values the kernel reads from an IPC buffer (`caps`, `recv_node`, `recv_index`) are read once into kernel variables and validated there. |

## 2. Endpoints

An endpoint is a rendezvous point with a queue. It holds no message: a message goes from the
sender's registers and buffer to the receiver's when both are present.

| State | Meaning |
|---|---|
| `idle` | No thread is queued |
| `sending` | The queue holds threads blocked in a send or a call |
| `receiving` | The queue holds threads blocked in a receive |
| `closed` | The last capability is being deleted (rule DL-02) |

| Event | From | To | Action |
|---|---|---|---|
| Send or call, no receiver queued | `idle`, `sending` | `sending` | The caller blocks (`blocked_send`) at the tail |
| Send or call, receiver queued | `receiving` | `receiving` or `idle` | Transfer to the first receiver; it becomes `ready` |
| Receive, no sender queued | `idle`, `receiving` | `receiving` | The caller blocks (`blocked_recv`) at the tail |
| Receive, sender queued | `sending` | `sending` or `idle` | Transfer from the first sender; a plain sender becomes `ready`; a caller becomes `blocked_reply` |
| Non-blocking send or receive, nobody queued on the other side | any | unchanged | `would_block` |
| A queued thread is suspended or destroyed; a queued receiver is taken by its bound notification (NT-03) | any | by queue content | Removed from the queue |
| Last capability deleted | any | `closed` | Rule DL-02 |
| Any operation | `closed` | `closed` | `deleted` |

| # | Rule |
|---|---|
| EP-01 | The queue is first in, first out, linked through the thread objects. Insert and remove are constant time. |
| EP-02 | Send and call need the write right, receive the read right. |
| EP-03 | The receiver gets the badge of the capability the sender used (R-CAP-08) and the sender's message information with `caps` set to the number of capabilities delivered. |
| EP-04 | The partner may be on any CPU. The transfer is done by the CPU that completes the rendezvous, under the kernel lock; the partner is made `ready` in the run queue of its own CPU, and that CPU gets a reschedule message when the partner's priority is above what it runs (R-IPC-09). |
| EP-05 | A thread suspended while `blocked_send` or `blocked_recv` leaves the queue and its instruction pointer is set back to the kernel call, so the call starts again when the thread is resumed. |

## 3. Transfer

| Step | Action |
|---|---|
| 1 | Words 0 to `min(length, 4) - 1` are copied from the sender's register frame to the receiver's. |
| 2 | The remaining words are copied between the IPC buffers (MS-04, MS-05). |
| 3 | Capabilities are transferred (section 3.1). |
| 4 | The receiver's badge register is set, its message information, and its status `ok`. |

### 3.1 Capability transfer

| # | Rule |
|---|---|
| CT-01 | At the time of the send call, with `caps` above 0: the sender's endpoint capability must have the grant right, else `no_rights`; each address in `caps[]` must name a non-empty slot whose capability can be copied, or with `move` set can be moved, else the error of the lookup with the index as detail. Nothing has happened when the call fails. |
| CT-02 | At the time of the transfer each address is looked up again. Capability `i` goes to slot `recv_index + i` of the receiver's `recv_node`. |
| CT-03 | The transfer stops at the first capability whose source no longer resolves or whose destination does not exist or is not empty. What was transferred stays transferred; the receiver's `caps` says how many arrived. The message words are delivered in every case. |
| CT-04 | Copy mode derives a copy with the same rights and badge (rule of copy, 09-capabilities sec. 5). Move mode moves. |
| CT-05 | A receiver without an IPC buffer receives no capabilities. |
| CT-06 | A reply carries capabilities under the same rules; the grant right is the `grant` bit of the reply capability (RT-05). |
| CT-07 | Capabilities are never transferred through a notification or a fault message. |

## 4. Call and reply

`call` sends a message and waits for the answer in one kernel call. When a receiver takes the
message, a `reply` capability that refers to the caller is placed in the receiver's thread
slot `reply`, and the caller becomes `blocked_reply`.

| # | Rule |
|---|---|
| RP-01 | `reply` (the kernel call) sends through the capability in the caller's own slot `reply` and consumes it. Sending to a `reply` capability saved in a capability space does the same. The replied-to thread becomes `ready` with the reply as the result of its call. |
| RP-02 | A reply never blocks: the caller is by definition waiting. |
| RP-03 | Exactly one `reply` capability exists per waiting caller; it cannot be copied (CP-04). The caller's thread object records the slot that holds it. |
| RP-04 | If the `reply` capability disappears unused (deleted, overwritten by the next receive of the same thread, its holder destroyed), the call ends with the error `aborted`. A caller never waits forever on a server that has lost the means to answer. |
| RP-05 | `reply_recv` replies and then receives on the named endpoint as one kernel call. An empty `reply` slot skips the reply part, so a server loop can begin with `reply_recv`. |
| RP-06 | A receive that finds a caller overwrites slot `reply`; a server that wants to answer an earlier caller later saves its reply capability first (`cnode.save_reply`). |
| RP-07 | Suspending a thread that is `blocked_reply` deletes the reply capability; the thread sees `aborted` as the result of its call when it is resumed (TS-04). |

## 5. Notifications

A notification is a 64-bit word of flags that can be signalled without blocking (R-IPC-04).

| State | Meaning |
|---|---|
| `idle` | Not signalled, nobody waits |
| `active` | Signalled and not yet collected; the word holds the OR of the badges signalled |
| `waiting` | Threads are queued |
| `closed` | The last capability is being deleted |

| Event | From | To | Action |
|---|---|---|---|
| Signal | `idle`, `active` | `active` | Word OR badge |
| Signal, a bound thread is `blocked_recv` on an endpoint | `idle` | `idle` | That thread leaves the endpoint queue and returns from its receive with status `notified` and the badge |
| Signal | `waiting` | `waiting` or `idle` | The first waiter becomes `ready` with the badge |
| Wait or poll | `active` | `idle` | Returns the word; word 0 |
| Wait | `idle`, `waiting` | `waiting` | The caller blocks (`blocked_notification`) |
| Poll | `idle`, `waiting` | unchanged | `would_block` |
| A waiting thread is suspended or destroyed | `waiting` | `waiting` or `idle` | Removed from the queue |
| Signal, wait or poll | `closed` | `closed` | `deleted` |
| Last capability deleted | any | `closed` | Rule DL-02 |

| # | Rule |
|---|---|
| NT-01 | Signal is `send` or `nb_send` on a notification capability with the write right; wait is `recv`, poll is `nb_recv`, both with the read right. The message is ignored: a signal carries only the badge of the capability used. |
| NT-02 | Signal is constant time and is what interrupt and timer delivery use (06-interrupts sec. 9, 07-time sec. 6). |
| NT-03 | A notification can be bound to one thread (`thread.bind_notification`). A receive of that thread on any endpoint first collects an `active` bound notification and returns `notified`; so one server loop handles messages and signals. |
| NT-04 | Signalling through a capability without a badge makes the notification `active` with nothing added to the word. |
| NT-05 | Signals are not counted: several signals before a wait are collected as one word. |

## 6. Faults

A fault of a user thread becomes a message to the endpoint in the thread's slot `fault`
(R-IPC-06), sent as if the faulting thread had made a call: the handler receives a reply
capability with the `fault` bit, and the faulting thread is `blocked_send`, then
`blocked_reply`.

| Label | Fault | Word 0 | Word 1 | Word 2 | Word 3 | Buffer words |
|---|---|---|---|---|---|---|
| 1 | `page_fault` | Faulting address | Instruction pointer | Cause: bit 0 present, bit 1 write, bit 2 instruction fetch | 0 | - |
| 2 | `exception` | Vector | Error code | Instruction pointer | Stack pointer | - |
| 3 | `foreign_call` | RAX | RDI | RSI | RDX | 4: R10; 5: R8; 6: R9 |

Reply to a fault, by the label of the reply message:

| Label | Name | Effect |
|---|---|---|
| 0 | `resume` | The thread becomes `ready` with its registers as they are. After a page fault or exception the faulting instruction runs again; after a foreign call execution continues behind the SYSCALL instruction. |
| 1 | `resume_result` | As `resume`, with RAX set to word 0 of the reply |
| 2 | `stop` | The thread becomes `inactive` |

| # | Rule |
|---|---|
| FT-01 | The badge the handler sees is the badge of the fault endpoint capability in the thread's slot; a supervisor mints one per thread to tell its threads apart. That capability needs the write right. |
| FT-02 | A handler that must change other registers uses `thread.write_registers` before it replies `resume`. Every register value from user mode passes rules RF-01 to RF-04. |
| FT-03 | A thread that faults with an empty `fault` slot, or whose fault endpoint is `closed`, becomes `inactive`; the fault is traced and can be read with `thread.read_fault`. |
| FT-04 | A fault message never carries kernel addresses or kernel state (R-SEC-06). |
| FT-05 | A reply with an unknown label, or `resume_result` to a fault other than `foreign_call`, fails the reply call with `bad_argument`; the faulting thread stays `blocked_reply` and the reply capability stays. |
| FT-06 | Labels 4 to 15 are reserved for fault kinds of later releases. |

### 6.1 Foreign threads

A thread marked foreign (`thread.set_foreign`) makes no kernel calls: every SYSCALL instruction
it executes is the fault `foreign_call` (R-SYS-06, D-04). Its supervisor implements whatever
system call interface the program expects, answers with `resume_result`, and reads or writes
further registers through the thread capability when a call needs them. The kernel knows
nothing about the foreign interface.

## 7. Fast path

The frequent case of IPC is a short call to a waiting server and the server's reply. For
these the kernel switches directly from one thread to the other without touching the run
queues (R-IPC-03).

| Call | Conditions, all required |
|---|---|
| `call` | The capability is an endpoint with the write right. `length` at most 4, `caps` 0. The endpoint is `receiving`. The first receiver's slot `reply` is empty. Its scheduling context is on this CPU and has budget. Its priority is not below the highest priority in this CPU's run queue. |
| `reply_recv` | Slot `reply` holds a reply capability without the `fault` bit. `length` at most 4, `caps` 0. The caller's scheduling context is on this CPU and has budget, and its priority is not below the highest in the run queue. The named capability is an endpoint with the read right, in state `idle` or `receiving`, and the server's bound notification is not `active`. |

| # | Rule |
|---|---|
| FP-01 | The fast path is taken only when every condition holds; otherwise the general path runs and gives the same result: by the hand-over rule SD-08 the general path, too, runs the partner next under these conditions. The model `docs/models/ipc.tla` states that both paths are equivalent in their effect on thread states and messages. |
| FP-02 | Steps: charge the consumed time to the current scheduling context; set both thread states; copy the register words, badge and message information between the register frames; switch address space, processor state, FS and GS base and TSS.RSP0; set the deadline; leave through `restore_user`. |
| FP-03 | It takes the kernel lock like every path (KL-01) and emits its own trace event (14-telemetry). |
| FP-04 | It is written in Zig. Assembly is considered only if the measurement of S05.5 misses the budget (R-PERF-03). |

Budgets (01-overview sec. 5): round trip of `call` and `reply_recv` with 4 words on one CPU at
most 500 ns; with 8000 bytes at most 1 microsecond.

## 8. Shared memory conventions

Bulk data does not travel in messages. Programs share frames and coordinate through rings;
notifications are the doorbells (directives 3 and 4). The kernel provides only frames,
mappings and notifications; everything in this section is a convention of the user library
(`user/lib/zethro`), specified here because every server follows it.

### 8.1 Shared buffers

| # | Rule |
|---|---|
| SB-01 | A buffer is a set of frames allocated once by its owner. The owner keeps the capabilities retype returned and hands out copies with the rights each holder needs (R-ZC-02). |
| SB-02 | A buffer is described by a fixed structure sent in a message: number of frames, frame size, length in bytes, and the frame capabilities as the message's capabilities; more than 4 frames are sent in several messages. |
| SB-03 | Ownership of the content passes explicitly, by a message that names the buffer. A holder must not read or write a buffer it has passed on until it is passed back. |
| SB-04 | The owner takes a buffer back by force with revoke on its original capabilities: every mapping of every holder disappears before the call returns (AS-04). |
| SB-05 | A holder treats the content of a shared buffer as untrusted input unless it trusts every other holder with write access: it copies what it must validate, validates the copy, and uses the copy. |

### 8.2 Rings

One ring carries fixed-size entries from one producer to one consumer (R-AIO-01). A channel
is a submission ring from client to server, a completion ring back, and one notification per
direction.

Ring header, 192 bytes, followed by `capacity` entries; defined in
`user/lib/zethro/ring.zig`:

| Offset | Size | Field | Writer |
|---|---|---|---|
| 0 | 4 | `magic`, the bytes `RING` | Creator |
| 4 | 4 | `version`, 1 | Creator |
| 8 | 4 | `entry_size`, a multiple of 8 | Creator |
| 12 | 4 | `capacity`, a power of two | Creator |
| 64 | 4 | `head`: count of entries produced, modulo 2^32 | Producer |
| 128 | 4 | `tail`: count of entries consumed, modulo 2^32 | Consumer |
| 132 | 4 | `sleeping`: 1 while the consumer intends to block | Consumer; cleared by the producer |

The three groups lie in different cache lines.

| # | Rule |
|---|---|
| RG-01 | Produce: if `head - tail` equals `capacity` the ring is full. Else write the entry at index `head & (capacity - 1)`, then store `head + 1` with release ordering. |
| RG-02 | Consume: if `tail` equals `head` (loaded with acquire ordering) the ring is empty. Else copy the entry out, then store `tail + 1` with release ordering. |
| RG-03 | Sleep: the consumer stores 1 to `sleeping` with a sequentially consistent exchange, checks the ring once more, and only if it is still empty waits on its notification. |
| RG-04 | Wake: after publishing, the producer exchanges `sleeping` with 0, sequentially consistent; if it was 1 it signals the consumer's notification. While the consumer is running, producing costs no kernel call (R-AIO-02). |
| RG-05 | Each side treats the other's fields as untrusted: it reads `head` or `tail` once, rejects a difference above `capacity`, masks every index, and copies an entry to private memory before validating it. A violation closes the channel. |
| RG-06 | `capacity` and `entry_size` are read once when the ring is attached, checked against the size of the shared memory, and kept in private memory. |
| RG-07 | A polling consumer never sets `sleeping` (R-AIO-05). |

Entry formats of the reference ring, used by the tests of S06.3 and as the base of the 2.0
services:

| Entry | Size | Fields |
|---|---|---|
| Submission | 64 | `op` (u16), `flags` (u16), `reserved` (u32, 0), `user_data` (u64), `buffer` (u32: index of a registered buffer), `reserved2` (u32, 0), `offset` (u64), `length` (u64), `arg` (3 times u64) |
| Completion | 16 | `user_data` (u64), `result` (i64: a count, or a negative error code of the service) |

Operations are defined by each service protocol (15-userland sec. 4). Every field of an entry
is validated by the service against the client's registered buffers before use (RG-05).
