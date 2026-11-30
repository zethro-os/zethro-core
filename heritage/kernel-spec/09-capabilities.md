# 09 Capabilities and objects

Specification chapter 9. Revision 1, 2026-10-11. Depends on: 01-overview, 05-memory,
08-concurrency. Related: 10-ipc, 11-scheduling, 12-syscalls (the methods named here).

Kernel objects, the capability that names an object, capability spaces, how capabilities are
derived from each other, and how they and their objects are destroyed. The model follows seL4
(D-01): typed objects made from untyped memory, capabilities in kernel memory, a derivation
relation that revocation follows.

## 1. Objects

Every kernel object is one of the types below (R-CAP-01). An object with memory lives inside
an untyped block and is created by retype (05-memory sec. 7). The type code is the value of the
`type` field of a capability and of the `type` argument of retype; codes are defined once in
`sys/abi/objects.zig`.

| Code | Type | Memory | Created by | State machine or rules |
|---|---|---|---|---|
| 0 | `null` | - | - | An empty slot |
| 1 | `untyped` | `2^n` bytes, n 12 to 36 | Boot; retype | 05-memory sec. 7 |
| 2 | `cnode` (capability node) | `2^(radix+5)` bytes | Retype | Section 4 |
| 3 | `thread` | 4 KiB | Retype | 11-scheduling sec. 2 |
| 4 | `sched_context` | 128 bytes | Retype | 11-scheduling sec. 4 |
| 5 | `endpoint` | 64 bytes | Retype | 10-ipc sec. 2 |
| 6 | `notification` | 64 bytes | Retype | 10-ipc sec. 5 |
| 7 | `reply` | - | A received call | 10-ipc sec. 4 |
| 8 | `vspace` (address space) | 8 KiB | Retype | 05-memory sec. 8 |
| 9 | `page_table` | 4 KiB | Retype, with level 3, 2 or 1 | 05-memory sec. 8 |
| 10 | `frame` | 4 KiB, 2 MiB or 1 GiB | Retype | 05-memory sec. 8 |
| 11 | `timer` | 128 bytes | Retype | 07-time sec. 6 |
| 12 | `irq_control` | - | Boot, one | Issues interrupt handlers |
| 13 | `irq_handler` | - | `irq_control` | 06-interrupts sec. 9 |
| 14 | `ioport_control` | - | Boot, one | Issues I/O port ranges |
| 15 | `ioport` | - | `ioport_control` | Section 8 |
| 16 | `sched_control` | - | Boot, one per CPU | Configures scheduling contexts of its CPU |
| 17 | `trace_control` | - | Boot, one | 14-telemetry |
| 18 | `platform_control` | - | Boot, one | Reset and power-off (12-syscalls sec. 4) |
| 19 | `zombie` | - | Destruction of a `cnode` or `thread` | Section 7 |
| 20 to 23 | Reserved for 2.0 | - | - | I/O address spaces, message-signalled interrupts |
| 24 to 31 | Reserved for 4.0 | - | - | 17-emerging |

| # | Rule |
|---|---|
| OB-01 | An object has no name, no owner field and no reference count. It exists as long as a capability refers to it. |
| OB-02 | The kernel reaches an object only through the direct map, at the physical address its capability holds. |
| OB-03 | Each type with states has its state machine in the chapter the table names; the code uses the same state names (R-VER-03). |
| OB-04 | A type code not in the table, and a reserved code, is rejected wherever user mode supplies one. |

## 2. Capability format

A capability is two 64-bit words (R-CAP-02), a `packed struct` in `sys/kern/cap.zig`.

Word 0, the same for every type:

| Bits | Field | Meaning |
|---|---|---|
| [5:0] | `type` | Code of section 1 |
| [9:6] | `rights` | Bit 6 read, bit 7 write, bit 8 grant, bit 9 execute (section 3) |
| [10] | `original` | This capability was created by retype, by a control capability, at boot, or by a mint that set a badge (section 5) |
| [17:11] | - | 0 |
| [63:18] | `object` | Physical address of the object divided by 64; 0 for types without memory |

Word 1, by type. Fields not listed are 0.

| Type | Bits | Field |
|---|---|---|
| `untyped` | [5:0] | `size_bits` |
| | [6] | `device` |
| | [37:7] | `watermark`, in units of 64 bytes |
| | [62:38] | `clean`, in pages |
| `cnode` | [4:0] | `radix`, 1 to 20 |
| `endpoint`, `notification` | [63:0] | `badge`; 0 means no badge |
| `reply` | [0] | `fault`: the reply answers a fault message |
| | [1] | `grant`: the reply may carry capabilities |
| `vspace` | [15:0] | `asid` |
| `page_table` | [1:0] | `level`, 3 (PDPT), 2 (PD) or 1 (PT) |
| | [2] | `mapped` |
| | [18:3] | `asid` |
| | [54:19] | Virtual address of the mapping divided by 4096 |
| `frame` | [1:0] | `size`: 0 for 4 KiB, 1 for 2 MiB, 2 for 1 GiB |
| | [2] | `device` |
| | [3] | `mapped` |
| | [19:4] | `asid` |
| | [55:20] | Virtual address of the mapping divided by 4096 |
| `irq_handler` | [7:0] | Vector |
| `ioport` | [15:0], [31:16] | First and last port of the range |
| `sched_control` | [7:0] | CPU number |
| `zombie` | [20:0] | `count`: slots of the object not yet emptied |
| | [21] | `kind`: 0 capability node, 1 thread |

| # | Rule |
|---|---|
| CP-01 | Capabilities exist only in slots (section 4), all of which are kernel memory. User mode names a capability by an address in its own capability space and never sees the two words (R-CAP-06). |
| CP-02 | The mutable state some types keep in the capability (untyped watermark, mapping of a frame or page table) belongs to that one capability. Types whose state must be unique cannot be copied (CP-04). |
| CP-03 | All capabilities to the same object have the same `type` and `object`. For types without memory, "the same object" means: the same vector (`irq_handler`), the same range (`ioport`), the same CPU (`sched_control`), or simply the same type. |
| CP-04 | `untyped`, `page_table`, `reply` and `zombie` capabilities cannot be copied or minted, only moved. Exactly one capability exists for each such object. |
| CP-05 | A frame capability made by copying records no mapping. |

## 3. Rights

| Right | `endpoint` | `notification` | `frame` |
|---|---|---|---|
| read | Receive | Wait | Map readable |
| write | Send and call | Signal | Map writable |
| grant | Send capabilities with a message | - | - |
| execute | - | - | Map executable |

| # | Rule |
|---|---|
| RT-01 | Rights are only ever reduced: a derived capability has a subset of its source's rights (R-CAP-04). |
| RT-02 | For types other than the three above the field is all ones at creation and is not consulted; holding the capability is the whole authority. Mint cannot change it. |
| RT-03 | A device frame never has the execute right. A frame capability with write and execute can exist; one mapping can use only one of the two (rule PT-01). |
| RT-04 | A call needs the write right. The reply flows back to the caller without any right of the caller's: the receiver decides whether to reply. A channel that must be one-way is a notification. |
| RT-05 | Each side's own endpoint capability governs what it may send: capabilities in a request are transferred only if the sender's capability has grant; capabilities in a reply only if the capability the receiver received on had grant (recorded in the reply capability). |

## 4. Slots, capability nodes and capability spaces

A slot is 32 bytes: the capability (16 bytes) and two links of the derivation list (section 5).

| Where slots exist | Count | Purpose |
|---|---|---|
| Capability node objects | `2^radix` each | The capability spaces of user mode |
| Thread objects | 7 each | Section 4.1 |
| Timer objects | 1 each | The notification to signal |
| Interrupt source table (kernel image) | 256 | The notification bound to each vector |
| Per-CPU data | 1 each | The frame that holds this CPU's trace buffer |
| Boot slot array (boot memory) | 2048 | The untyped capabilities from their creation until the root task is created; they are moved into its capability node and the array stays empty |

### 4.1 Slots of a thread

| Index | Name | Holds | Set by |
|---|---|---|---|
| 0 | `cspace` | Capability node: the root of the thread's capability space | `thread.configure` |
| 1 | `vspace` | Address space | `thread.configure` |
| 2, 3 | `ipc0`, `ipc1` | The two 4 KiB frames of the IPC buffer | `thread.set_ipc_buffer` |
| 4 | `fault` | Fault endpoint | `thread.configure` |
| 5 | `notification` | Bound notification | `thread.bind_notification` |
| 6 | `reply` | The reply capability of the call this thread received last | Receive |

Slots 0 to 5 hold copies derived from the capabilities the caller named; they are ordinary
entries of the derivation list, so revoking the source removes them.

### 4.2 Capability addresses

A capability address is a 32-bit value. Bits [31:30] hold the number of capability nodes on
the path minus one (1 to 4 levels, R-CAP-03); bits [29:0] hold the slot indexes, the root
node's in the lowest bits. An address of a one-level capability space is therefore the slot
index itself.

Lookup of address `a` in the capability space of a thread:

| Step | Action |
|---|---|
| 1 | `node` = the capability in thread slot `cspace`. Not a capability node: fail `bad_address`. `bits` = `a[29:0]`, `levels` = `a[31:30] + 1`. |
| 2 | `index` = the lowest `radix` bits of `bits`; `bits` = `bits` shifted right by `radix`. `slot` = slot `index` of `node`. |
| 3 | Last level: if `bits` is not 0 fail `bad_address`; the result is `slot`. |
| 4 | Otherwise `slot` must hold a capability node capability, else fail `bad_address`; it becomes `node`; continue at step 2. |

| # | Rule |
|---|---|
| CS-01 | The loop runs at most four times. Lookup takes no lock besides the kernel lock and allocates nothing. Budget for one level: 60 cycles including the rights check (R-CAP-10). |
| CS-02 | Lookup returns a slot. Whether the slot may be empty and which type and rights it must hold is checked by the operation that asked. |
| CS-03 | A lookup failure reports the level at which it failed as the error detail (12-syscalls sec. 5). |
| CS-04 | Slot 0 of a root node is conventionally left empty so that address 0 names nothing; the kernel does not enforce this. |
| CS-05 | A thread without a capability node in `cspace` can make no kernel call that names a capability. It can still be the target of operations and receive a reply. |

## 5. Derivation

Every capability except `reply` is an entry of one doubly linked list, the derivation list,
through the two links of its slot. The list is ordered so that the capabilities derived from a
capability follow it directly. Whether one entry is derived from another is decided by a
predicate on the two capabilities, as in seL4's mapping database.

`covers(a, b)` holds when `a` and `b` are the same object by rule CP-03, or `a` is an untyped
capability and the memory of `b`'s object lies inside its block, or `a` is the control
capability that issues `b`'s type.

`is_parent(a, b)` holds when `a.original` is set, `covers(a, b)` holds, and the row for the
type of `a` holds:

| Type of `a` | Further condition |
|---|---|
| `untyped`, a control capability | None |
| `endpoint` or `notification` without a badge | None |
| `endpoint` or `notification` with a badge | `b` has the same badge and `b.original` is clear |
| Any other type | `b.original` is clear |

In words: an untyped capability is the parent of everything made inside its block, at any
depth. The capability retype returned for an object is the parent of every copy. For endpoints
and notifications a badged capability made by mint is a child of the unbadged one and the
parent of its own copies.

| Operation | New entry | Position | `original` |
|---|---|---|---|
| Boot | The initial capabilities | Untyped capabilities in slot order; each object of the root task directly after the untyped capability it was retyped from; control capabilities and the frames of the loaded image and archive, which have no parent, in slot order (12-syscalls sec. 6.1) | Set |
| Retype | One per object made | Directly after the untyped capability | Set |
| Issue by a control capability | The `irq_handler` or `ioport` | Directly after the control capability | Set |
| Copy | The copy | Directly after the source | Clear |
| Mint that sets a badge | The badged capability | Directly after the source | Set |
| Mint that only reduces rights | As copy | Directly after the source | Clear |
| Move | None: the moved capability keeps its place in the list | - | Kept |

| # | Rule |
|---|---|
| DV-01 | The descendants of an entry `a` are exactly the entries that follow it for which `is_parent(a, b)` holds, and they are contiguous. |
| DV-02 | All capabilities to one object are contiguous in the list. A capability is therefore the last one to its object exactly when neither list neighbour refers to the same object (rule CP-03). The test costs two comparisons. |
| DV-03 | A badge can be set once: mint with a badge needs a source without one. The badge 0 cannot be minted. |
| DV-04 | Removing an entry never changes the order of the others. Children of a removed entry stay descendants of its ancestors. |
| DV-05 | The list has no length field and is never walked in full by a kernel call. Only revoke walks it, a bounded number of entries per preemption unit. |

## 6. Operations

The methods of a capability node (12-syscalls sec. 4) are the only way user mode changes
capabilities, besides retype and capability transfer by IPC. `dst` names a slot of the invoked
node by index; `src` is a capability address in the caller's capability space.

| Operation | Precondition | Effect |
|---|---|---|
| `copy(dst, src, rights)` | `dst` empty; `src` not empty and of a type that can be copied; `rights` a subset of the source's | New capability to the same object in `dst` |
| `mint(dst, src, rights, badge)` | As copy; `badge` not 0 only for an `endpoint` or `notification` without a badge | As copy, with the badge |
| `move(dst, src)` | `dst` empty; `src` not empty | The capability leaves `src` and appears in `dst`, links and state unchanged |
| `delete(index)` | - | Section 7. An empty slot is not an error. |
| `revoke(index)` | Slot not empty | Every descendant is deleted; the capability itself stays. For an untyped capability the watermark and `clean` return to 0 when the last child is gone (UT-05). |
| `save_reply(dst)` | `dst` empty; the caller's thread slot `reply` not empty | The reply capability moves to `dst` |

| # | Rule |
|---|---|
| OP-01 | Every precondition is checked before any slot changes (R-SYS-03). A failed operation changes nothing. |
| OP-02 | Copy, mint, move and `save_reply` are bounded by a constant. |
| OP-03 | Revoke is the loop: while the entry after the slot is a descendant, delete that entry. After every 64 entries it has a preemption point (PP-01). Progress is the list itself. |
| OP-04 | Revoke on a capability with no descendants succeeds and changes nothing. |
| OP-05 | Moving a `reply` capability updates the pointer the calling thread keeps to it (10-ipc sec. 4). |
| OP-06 | If the slot being revoked becomes empty during the loop, because its capability lay inside an object the revoke destroyed, revoke ends successfully. |
| OP-07 | A deletion inside revoke that sent a shootdown or release request to other CPUs is followed directly by a preemption point, whatever the count (PP-01). |

## 7. Deleting capabilities and destroying objects

Deleting a capability that is not the last to its object removes that capability and what it
alone records. Deleting the last one destroys the object (R-CAP-07).

| Type | Deleting any capability | Additionally when it is the last |
|---|---|---|
| `untyped` | Removed. Its children are not destroyed: they stay descendants of the enclosing untyped capabilities. | - |
| `cnode` | Removed | The node is emptied through a zombie (section 7.1) |
| `thread` | Removed | The thread is released by its CPU if running (08-concurrency sec. 5), leaves every queue, becomes `inactive`, loses its scheduling context. If it was `blocked_reply`, the reply capability that refers to it is cleared through the slot the thread records. Its own slot `reply` is emptied, which ends that caller's call with `aborted`. Then its remaining slots are emptied through a zombie. |
| `sched_context` | Removed | Unbound from its thread, which becomes `parked`; removed from the deadline queue |
| `endpoint` | Removed | State `closed`; every blocked thread is woken with the error `deleted`, 64 per preemption unit |
| `notification` | Removed | State `closed`; every waiting thread is woken with `deleted`, 64 per preemption unit |
| `reply` | The calling thread's call ends with the error `aborted` | - |
| `vspace` | Removed. A thread whose slot `vspace` loses its capability becomes `inactive` (rule TS-07). | Every CPU in the address space's CPU set drops it (request `drop`, 08-concurrency sec. 5) and acknowledges; then its entry in the address space table is cleared |
| `page_table` | - | Unmapped from its parent table and flushed; all its entries cleared |
| `frame` | Its recorded mapping is unmapped and flushed | - |
| `timer` | Removed | Cancelled; its slot is deleted |
| `irq_handler` | Removed | The source's slot is deleted; pin masked; source `free` |
| `ioport`, control capabilities | Removed | - |
| `zombie` | Section 7.1 | - |

| # | Rule |
|---|---|
| DL-01 | Destroying an object does not free memory. Memory returns only when revoke on the untyped capability has removed every child (UT-05). Until then the bytes of a destroyed object are unreachable and unused. |
| DL-02 | A `closed` endpoint or notification refuses every new blocking operation with `deleted`, so draining it always ends. |
| DL-03 | An operation that drains or empties in preemption units keeps the capability in its slot until the work is complete; the repeated call continues (PP-03). |
| DL-04 | A thread that deletes the last capability to itself stops running at that point; the call does not return. |
| DL-05 | Memory under a deleted untyped capability that had no enclosing untyped capability is lost until reboot. A memory manager revokes before it deletes. |

### 7.1 Zombies

A capability node or a thread holds slots, and a slot may hold the last capability to another
such object. Destroying them must not recurse (R-VER-02). The kernel uses two functions and a
tombstone capability, the zombie.

When the last capability to a capability node or thread is deleted, the capability in that
slot is replaced by a zombie: same `object`, `count` set to the number of slots (`2^radix` or
7). The object can no longer be invoked or looked up through; only deletion continues.

`delete_exposed(S)`, for a slot user mode named or revoke reached:

| Step | Action |
|---|---|
| 1 | If `S` is empty: done. |
| 2 | Finalise the capability by the table above; finalising a zombie does nothing. If no zombie results: unlink `S` from the derivation list, clear it, done. Otherwise `S` now holds a zombie with `count` n. |
| 3 | If n is 0, or n is 1 and `S` is slot 0 of the zombie's own object: unlink, clear, done. |
| 4 | `T` = slot n - 1 of the object. If `T` is not `S`: `delete_inner(T)`. |
| 5 | If `S` still holds the same zombie with the same `count`: `count` becomes n - 1. |
| 6 | Preemption point after every 64 passes; then continue at step 1. |

`delete_inner(T)`, for a slot inside an object under destruction. It never calls
`delete_exposed` or itself:

| Step | Action |
|---|---|
| 1 | If `T` is empty: done. |
| 2 | Finalise the capability; finalising a zombie does nothing. If no zombie results: unlink, clear, done. Otherwise `T` now holds a zombie of an object `Y`. |
| 3 | If the zombie's `count` is 0, or `count` is 1 and `T` is slot 0 of `Y`: unlink, clear, done. |
| 4 | If `T` is slot 0 of `Y`: done; the zombie stays where it is. |
| 5 | Exchange the contents of `T` and of slot 0 of `Y`. `Y`'s zombie now lies in `Y` itself; `T` holds what `Y`'s first slot held. |
| 6 | Preemption point after every 64 passes; then continue at step 1. |

| # | Rule |
|---|---|
| ZB-01 | The call depth is two: `delete_exposed` calls `delete_inner`, which calls only finalisation. Both loops are bounded per preemption unit and record their progress in slots. |
| ZB-02 | A container found inside a container under destruction is detached, not emptied: its zombie ends up in its own first slot and its remaining slots keep their capabilities. They are released when revoke on the untyped memory of that container reaches the zombie and `delete_exposed` finishes the work. |
| ZB-03 | A zombie stays in the derivation list at the place of the capability it replaced, so revoke on an enclosing untyped capability finds it (DV-01 with `covers`). |
| ZB-04 | A zombie cannot be copied, minted or invoked. It can be deleted and is removed by revoke. |
| ZB-05 | A container that holds the last capability to itself in slot `S` is emptied completely: step 4 skips `S`, and `S` is cleared last. |
| ZB-06 | Termination of both functions, also for containers that hold each other's last capability in any slots, and the invariants of section 9 across them are properties of the model `docs/models/capability.tla`, which is written and checked before the code (increment S04.1). |
| ZB-07 | Consequence of ZB-02 for user mode: to release everything at once, a manager deletes inner containers before outer ones, or revokes the untyped block that holds them. The system servers of 15-userland always reclaim by revoke. |
| ZB-08 | The exchange of step 5 swaps the two slots' contents and their places in the derivation list, and updates the pointer of a `reply` capability that moves (OP-05). No capability is copied or lost by it. |
| ZB-09 | A `reply` capability saved inside a detached capability node is deleted, and its caller's call ended with `aborted`, only when that node is emptied (ZB-02). A thread's own `reply` slot is emptied when the thread is destroyed, detached or not. |

## 8. Capabilities without object memory

| Capability | Method that issues it | What it authorizes |
|---|---|---|
| `irq_control` | Boot | `issue(node, index, gsi, flags)`: creates the `irq_handler` for a global system interrupt (06-interrupts sec. 9) |
| `irq_handler` | `irq_control.issue` | `bind`, `ack`, `unbind` on one vector |
| `ioport_control` | Boot | `issue(node, index, first, last)`: creates an `ioport` capability for a range. Ranges issued may overlap; the device manager is the one holder and keeps them apart. |
| `ioport` | `ioport_control.issue` | `in8`, `in16`, `in32`, `out8`, `out16`, `out32` on a port inside the range. The kernel executes the instruction; user mode has no I/O privilege (06-interrupts sec. 2). |
| `sched_control` | Boot, one per CPU | `configure` of a scheduling context for that CPU (11-scheduling sec. 4) |
| `trace_control` | Boot | Attach trace buffers, set event classes, read counters (14-telemetry) |
| `platform_control` | Boot | `reset`, `poweroff` |

Ports the kernel depends on are never issued: the legacy interrupt controllers (`0x20`, `0x21`,
`0xA0`, `0xA1`) and the PM timer block when it is the kernel's clock. A range that touches one
of them is refused with `denied`. The reset control port `0xCF9` lies inside the 32-bit PCI
configuration address port `0xCF8`, so a range may contain it; the kernel refuses only a write
of one byte to `0xCF9` itself, with `denied`. The serial port can be issued; the kernel writes
to it again only in a panic, after setting the port up anew.

## 9. Invariants

They hold whenever the kernel lock is released, including at every preemption point (PP-02).
The audit function `sys/kern/audit.zig` checks those marked A after every kernel call in DEBUG
test runs (R-VER-04); the model `docs/models/capability.tla` states those marked M
(R-VER-05).

| # | Invariant | Check |
|---|---|---|
| CI-01 | Every slot is empty or holds a capability with a valid type code, zero reserved bits and fields in range. | A |
| CI-02 | The derivation list is consistent: `a.next.prev` is `a` for every entry; an empty slot has no links; a `reply` capability has no links. | A |
| CI-03 | The descendants of every entry are contiguous behind it (DV-01), and all capabilities to one object are contiguous (DV-02). | A, M |
| CI-04 | The memory of two objects overlaps only if one is an untyped block that contains the other. | A, M |
| CI-05 | Every object with memory lies below the watermark of every untyped capability that covers it; `clean` is never below the watermark. | A |
| CI-06 | At most one capability exists for each `untyped`, `page_table`, `reply` and `zombie`. | A, M |
| CI-07 | A derived capability never has a right its source lacked at the time of derivation. | M |
| CI-08 | For a frame or page-table capability with `mapped` set, the entry it names either points at its object or does not: because a table above it was unmapped, the address space was destroyed, or its identifier was reused. Unmap therefore checks the entry before clearing it (AS-03), and no entry reachable from the root of a live address space points at memory that no capability names. | A |
| CI-09 | No capability refers to memory of class Kernel or Withheld (05-memory sec. 3). | A |
| CI-10 | A thread is in state `blocked_reply` exactly when one `reply` capability refers to it. | A, M |
| CI-11 | A zombie's `count` never exceeds the slot count of its object, and every slot of that object at index `count` or above is empty or holds that zombie. | A |
| CI-12 | Authority only flows along derivation and IPC with grant: a thread holds a capability to an object only if it was created with it, retyped it, received it by a move, copy or mint within a capability space it could invoke, or received it through an endpoint (R-SEC-05). | M |
