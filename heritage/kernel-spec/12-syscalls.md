# 12 Kernel interface

Specification chapter 12. Revision 1, 2026-10-11. Depends on: 05-memory to 11-scheduling.

The whole interface between user mode and the kernel: how the kernel is called, the kernel
calls, the methods of every object type, the error codes, and what the root task is given at
start. Every number in this chapter is defined once in `sys/abi/` and compiled into the kernel
and into the user library (R-SYS-02). The kernel interface manual of release 1.0 (R-DOC-12) is
built from those files by `zig build docs`, and the build checks the numbers of this chapter
against them.

## 1. Form of the interface

| # | Rule |
|---|---|
| KI-01 | The interface has nine kernel calls, and one more in the DEBUG configuration (R-SYS-02, R-SYS-08). Everything else the kernel can do is a method of an object, invoked by `call` on a capability to it. |
| KI-02 | No kernel call takes a pointer. Arguments are register values, capability addresses and, for long messages, the caller's registered IPC buffer (R-SYS-05, R-SEC-04). |
| KI-03 | Every argument is validated before any state changes, in the order of section 3; the first failure is the result (R-SYS-03). |
| KI-04 | A failed call returns one error code of section 5 and has changed nothing (R-SYS-04). |
| KI-05 | A call that was preempted (PP-01) is repeated transparently: user mode sees only the final result. |
| KI-06 | Interface version 1 is frozen at release 1.0. Within a major release the kernel only adds: methods, error-free uses of reserved fields, object types. Numbers are never reused (R-SYS-07). |

## 2. Calling convention

Entry is the SYSCALL instruction from 64-bit user code (R-SYS-01). INT and SYSENTER are not
entries; they fault.

| Register | In | Out |
|---|---|---|
| RAX | Kernel call number | Status: `ok`, `notified` or an error code |
| RDI | Capability address | Receive: badge. Error: detail (section 5). |
| RSI | Message information (10-ipc sec. 1) | Message information of what was received or returned |
| RDX, R10, R8, R9 | Message words 0 to 3 | Message words 0 to 3 |
| RCX, R11 | - | Destroyed by the instruction |
| All others | - | Preserved |

Out registers that an operation does not define are preserved, not zeroed and not filled with
anything else.

| # | Rule |
|---|---|
| CC-01 | The MSRs `star`, `lstar` and `sfmask` are set per CPU as 06-interrupts says (sections 1 and 7). `cstar` is 0: no 32-bit code segment exists (06-interrupts sec. 1), so the compatibility-mode entry cannot be reached. |
| CC-02 | Return is by SYSRET when the register frame was not written by anyone but the entry code and the call itself; otherwise by IRETQ. A frame loaded by SYSRET satisfies RF-01 to RF-03, so the return address is canonical and below the user limit. |
| CC-03 | Bits [63:32] of the capability address and of the kernel call number must be 0. |
| CC-04 | A thread marked foreign never reaches the dispatch of this chapter: its SYSCALL is a fault (10-ipc sec. 6.1). |

## 3. Kernel calls

| No. | Name | Capability in RDI | Effect |
|---|---|---|---|
| 0 | `send` | Endpoint, notification, reply | Send the message; block until a receiver takes it. Signal a notification. Reply through a saved reply capability. |
| 1 | `nb_send` | Endpoint, notification | As `send`, but `would_block` instead of blocking |
| 2 | `call` | Endpoint; any object with methods | Endpoint: send and wait for the reply. Other objects: invoke the method named by the label (section 4). |
| 3 | `recv` | Endpoint, notification | Receive a message, or wait for a signal |
| 4 | `nb_recv` | Endpoint, notification | As `recv`, but `would_block` instead of blocking |
| 5 | `reply` | None; RDI ignored | Reply through the thread's slot `reply` |
| 6 | `reply_recv` | Endpoint | `reply`, then `recv` on the endpoint |
| 7 | `yield` | None | Give the turn to the next thread of the same priority |
| 8 | `clock` | None | Returns kernel time in nanoseconds as word 0 (07-time sec. 4). Needed only where the clock source is not the TSC. |
| 9 to 14 | - | - | `bad_call` |
| 15 | `debug_put` | None | DEBUG configuration only: RSI holds a count of 0 to 32, the message words hold that many bytes, lowest byte first. They are written to the kernel console, each byte outside 0x20 to 0x7E except line feed as `\xNN`. In GENERIC: `bad_call`. |

Order of validation, for every call:

| Step | Check | Error |
|---|---|---|
| 1 | Kernel call number | `bad_call` |
| 2 | Lookup of the capability address (09-capabilities sec. 4.2) | `bad_address`; `empty_slot` |
| 3 | The capability's type allows the kernel call | `bad_type` |
| 4 | Rights | `no_rights` |
| 5 | Message information | `bad_length` |
| 6 | For an invocation: the method exists | `bad_method` |
| 7 | The method's argument count, then each argument in order, then the state of the objects involved | The error named by the method |

## 4. Object methods

An invocation is `call` on a capability; the label is the method number; arguments are the
message words in order; an argument written as a capability is a capability address looked up
in the caller's capability space. The result is the status and, where stated, message words.
A method's argument count must match exactly (`bad_length`). Unknown bits in any flag argument
are `bad_argument` with the argument's index as detail.

Errors common to all methods and not repeated below: those of section 3; `bad_address`,
`empty_slot`, `bad_type` for a capability argument, with its index as detail.

### 4.1 `untyped`

| No. | Method | Arguments | Effect and errors |
|---|---|---|---|
| 1 | `retype` | 0: `type` in bits [7:0], `size` in bits [15:8], `count` in bits [31:16]; 1: capability node; 2: index of the first destination slot | Creates `count` objects (1 to 256) and puts their capabilities into consecutive slots (05-memory sec. 7). `size` is: the size in bits of a new untyped block; the radix of a capability node; 12, 21 or 30 for a frame; the level 3, 2 or 1 of a page table; 0 for other types. Errors: `bad_argument` (type that cannot be made, size, count); `no_memory`; `slot_occupied`; `not_supported` (1 GiB frame without the CPU feature); `limit` (address space table full); `bad_type` (anything but frames from device memory). |

### 4.2 `cnode`

| No. | Method | Arguments | Effect and errors |
|---|---|---|---|
| 1 | `copy` | 0: destination index; 1: source capability; 2: rights mask | 09-capabilities sec. 6. `slot_occupied`; `bad_type` (source cannot be copied); `no_rights` (mask not a subset) |
| 2 | `mint` | 0 to 2 as `copy`; 3: badge | As `copy`; `bad_argument` (badge on a type without badges, or on a badged source) |
| 3 | `move` | 0: destination index; 1: source capability | `slot_occupied` |
| 4 | `delete` | 0: index | 09-capabilities sec. 7 |
| 5 | `revoke` | 0: index | `empty_slot` |
| 6 | `save_reply` | 0: destination index | `slot_occupied`; `empty_slot` (no reply capability) |

An index outside the node is `bad_argument`.

### 4.3 `thread`

| No. | Method | Arguments | Effect and errors |
|---|---|---|---|
| 1 | `configure` | 0: capability node; 1: address space; 2: fault endpoint | Puts copies into the slots `cspace`, `vspace` and `fault`. The address 0 for an argument leaves that slot as it is. `busy` if the thread is not `inactive` or a slot to be filled is not empty: it is emptied first with `clear`. |
| 2 | `set_ipc_buffer` | 0, 1: the two frames | MS-01. `busy` if the thread has a buffer: it is removed first with `clear`. `bad_argument` (frame size, device memory); `no_rights` |
| 3 | `set_priority` | 0: priority; 1: `mcp` | PR-02. `bad_argument` (above 255); `denied` |
| 4 | `write_registers` | 0 to 19: RIP, RSP, RFLAGS, RAX, RBX, RCX, RDX, RSI, RDI, RBP, R8 to R15, FS base, GS base | Rules RF-01 to RF-04; `bad_argument` with the index of the offending word. `busy` unless the thread is `inactive` or `blocked_reply` on a fault. |
| 5 | `read_registers` | - | Returns the 20 words in the same order. `busy` as for `write_registers`. |
| 6 | `resume` | - | TS-02. `busy` |
| 7 | `suspend` | - | TS-03, TS-04. Suspending an `inactive` thread succeeds. |
| 8 | `bind_notification` | 0: notification | NT-03. `busy` if the thread or the notification is already bound |
| 9 | `clear` | 0: mask: bit 0 `cspace`, bit 1 `vspace`, bit 2 the IPC buffer, bit 3 `fault`, bit 4 `notification`, bit 5 `reply` | Empties the named slots, one after the other, each as a delete (09-capabilities sec. 7); preemptible and repeatable. Clearing `vspace` makes the thread `inactive` (TS-07); clearing `notification` unbinds it. |
| 10 | `set_foreign` | 0: 0 or 1 | 10-ipc sec. 6.1. `busy` unless `inactive` |
| 11 | `set_trace_id` | 0: a 32-bit value | 14-telemetry |
| 12 | `read_fault` | - | Returns the pending fault: its kind as the label, its four words as words 0 to 3; label 0 if none (FT-03) |
| 13 | `set_isolated` | 0: 0 or 1 | MI-04. A new thread is isolated. |

### 4.4 `sched_context` and `sched_control`

| Type | No. | Method | Arguments | Effect and errors |
|---|---|---|---|---|
| `sched_context` | 1 | `bind` | 0: thread | BG-05. `busy` |
| `sched_context` | 2 | `unbind` | - | - |
| `sched_context` | 3 | `read` | - | Returns 8 words: 0 `consumed`; 1 `remaining`; 2 `budget`; 3 `period`; 4 `hint`; 5 CPU number, or all ones if unconfigured; 6 and 7 are 0, reserved (17-emerging sec. 2) |
| `sched_control` | 1 | `configure` | 0: scheduling context; 1: `budget`; 2: `period`; 3: `hint` | 11-scheduling sec. 5 and 8. `bad_argument` (BG-01, PA-01) |

### 4.5 `page_table` and `frame`

| Type | No. | Method | Arguments | Effect and errors |
|---|---|---|---|---|
| `page_table` | 1 | `map` | 0: address space; 1: virtual address | Links the table at the entry that covers the address at the level above. `bad_argument` (address not aligned to the table's reach, or outside user space); `no_table` (detail: the missing level); `mapped` (entry in use, or this table already mapped) |
| `page_table` | 2 | `unmap` | - | Clears the entry above the table if it points at it, flushes, and clears all 512 entries of the table in every case (05-memory sec. 8). Not mapped: succeeds. |
| `frame` | 1 | `map` | 0: address space; 1: virtual address; 2: rights (bit 0 read, bit 1 write, bit 2 execute); 3: cache attribute (0 write back, 1 write combining, 3 uncacheable) | AS-01, AS-02. `bad_argument`; `no_rights`; `no_table`; `mapped` |
| `frame` | 2 | `unmap` | - | AS-03. Not mapped: succeeds. |
| `frame` | 3 | `get_address` | - | Returns the physical address of the frame, for drivers that program devices |

Cache attributes other than write back are accepted only for device frames.

### 4.6 `timer`

| No. | Method | Arguments | Effect and errors |
|---|---|---|---|
| 1 | `bind` | 0: notification | 07-time sec. 6. `busy` if the slot is occupied |
| 2 | `unbind` | - | Empties the slot as a delete; preemptible and repeatable |
| 3 | `arm` | 0: deadline; 1: period, or 0; 2: flags: bit 0 the deadline is an interval from now, else a point in kernel time | `busy` if no notification is bound; `bad_argument` (period below 10 microseconds) |
| 4 | `cancel` | - | Not armed: succeeds |

### 4.7 Device access

| Type | No. | Method | Arguments | Effect and errors |
|---|---|---|---|---|
| `irq_control` | 1 | `issue` | 0: capability node; 1: destination index; 2: global system interrupt; 3: bit 0 level triggered, bit 1 active low, bits [15:8] CPU | 06-interrupts sec. 9. `slot_occupied`; `bad_argument` (no such interrupt, CPU not online); `bad_argument` also for a CPU whose APIC ID is above 254 (IR-06); `busy` (the interrupt already has a handler); `limit` (no vector free) |
| `irq_handler` | 1 | `bind` | 0: notification | `busy` if one is bound |
| `irq_handler` | 2 | `ack` | - | Not `pending`: succeeds without effect |
| `irq_handler` | 3 | `unbind` | - | Empties the source's slot as a delete; preemptible and repeatable |
| `ioport_control` | 1 | `issue` | 0: capability node; 1: destination index; 2: first port; 3: last port | 09-capabilities sec. 8. `slot_occupied`; `bad_argument`; `denied` |
| `ioport` | 1, 2, 3 | `in8`, `in16`, `in32` | 0: port | Returns the value. `bad_argument` if any byte of the access lies outside the range |
| `ioport` | 4, 5, 6 | `out8`, `out16`, `out32` | 0: port; 1: value | As above; `denied` for `out8` to port `0xCF9` |

### 4.8 `trace_control` and `platform_control`

| Type | No. | Method | Arguments | Effect and errors |
|---|---|---|---|---|
| `trace_control` | 1 | `attach` | 0: CPU; 1: frame | 14-telemetry sec. 2. `bad_argument`; `no_rights`; `busy` (a buffer is attached) |
| `trace_control` | 2 | `detach` | 0: CPU | Stops recording on that CPU, then empties its trace slot as a delete |
| `trace_control` | 3 | `set_mask` | 0: CPU, or all ones for every CPU; 1: event class mask | `bad_argument` |
| `trace_control` | 4 | `read_counters` | 0: CPU | Returns the counters of 14-telemetry sec. 5 |
| `platform_control` | 1 | `reset` | - | Does not return (03-firmware sec. 12). From S09.2; before it: `not_supported`. |
| `platform_control` | 2 | `poweroff` | - | As `reset` |

Types without methods: `endpoint`, `notification`, `reply`, `vspace`, `zombie`. A `vspace`
capability is used only as an argument.

## 5. Status and error codes

One list, `sys/abi/syscall.zig`. Numbers never change.

| No. | Name | Meaning | Detail in RDI |
|---|---|---|---|
| 0 | `ok` | Done | - |
| 1 | `notified` | A receive returned the word of the bound notification instead of a message | The word |
| 2 | `bad_call` | Unknown kernel call number, or set upper bits | - |
| 3 | `bad_address` | A capability address does not resolve | Level reached; for an argument, its index in bits [15:8] |
| 4 | `empty_slot` | The slot named holds no capability | Argument index |
| 5 | `bad_type` | The capability's type does not fit the operation | Argument index |
| 6 | `no_rights` | A needed right is missing | Argument index |
| 7 | `bad_method` | The type has no method with this number | - |
| 8 | `bad_length` | Message length or capability count out of range or wrong for the method | - |
| 9 | `bad_argument` | A value is out of range, misaligned, or has unknown bits set | Argument index |
| 10 | `slot_occupied` | A destination slot is not empty | Slot index |
| 11 | `no_memory` | The untyped block has too little free memory | Free bytes |
| 12 | `no_table` | A page table of the level above is missing | The missing level |
| 13 | `mapped` | The entry is in use or the capability already records a mapping | - |
| 14 | `busy` | The object is in a state that forbids the operation | - |
| 15 | `would_block` | A non-blocking call found no partner | - |
| 16 | `deleted` | The endpoint or notification is being destroyed | - |
| 17 | `aborted` | The call cannot be answered: its reply capability is gone | - |
| 18 | `no_buffer` | The operation needs an IPC buffer and the thread has none | - |
| 19 | `limit` | A fixed kernel table is full | - |
| 20 | `not_supported` | The processor lacks the feature | - |
| 21 | `denied` | Authority other than a capability right is missing: priority above `mcp`, a port the kernel keeps | - |

Codes 22 to 255 are reserved. The user library maps the codes to a Zig error set, one error
per code.

## 6. Start of the root task

The kernel creates the root task from the image the loader placed (03-firmware sec. 5), with
the same retype and map functions user mode uses, from the first untyped block large enough.
The objects of the root task are therefore ordinary children of an untyped capability the
root task holds.

| Item | Value at the first instruction |
|---|---|
| RIP | The entry point of the image |
| RDI | Virtual address of the root task information |
| RSP | 0: the root task sets up its own stack from its data segment |
| Other registers | 0; RFLAGS has only IF and bit 1 set |
| Address space | The image segments with their permissions; the root task information, read only; the IPC buffer; the boot archive, read only, if there is one |
| Thread | Priority 255, `mcp` 255; a full scheduling context on the boot CPU with a period of 10 ms |
| Fault endpoint | None: a fault of the root task makes it `inactive` and the kernel logs `root: fault` with the fault words. In the test configuration this ends a boot test. |

### 6.1 Initial capability space

One capability node. Its radix is the smallest, at least 12, that leaves half of the slots
free.

| Slot | Capability |
|---|---|
| 0 | Empty |
| 1 | The node itself |
| 2 | Root thread |
| 3 | Root address space |
| 4 | Root scheduling context |
| 5 | `irq_control` |
| 6 | `ioport_control` |
| 7 | `trace_control` |
| 8 | `platform_control` |
| 9, 10 | The frames of the IPC buffer |
| 11 to 15 | Empty |
| 16 to 271 | `sched_control` of CPU 0 to 255; empty for CPUs that are not online |
| 272 and up | Ranges stated in the root task information, in this order: information frames, image frames, page tables, archive frames, untyped, device untyped |

Nothing else in the system holds authority at this point (R-CAP-09).

### 6.2 Root task information

A read-only area of whole pages, `sys/abi/rootinfo.zig`. Offsets inside it are relative to its
start.

| Offset | Size | Field | Content |
|---|---|---|---|
| 0 | 8 | `magic` | The bytes `ROOTINFO` |
| 8 | 4 | `version` | Kernel interface version: 1 |
| 12 | 4 | `size` | Bytes of the whole area |
| 16 | 4 | `cpu_count` | Entries in the CPU array |
| 20 | 4 | `clock_source` | 1 TSC, 2 HPET, 3 PM timer |
| 24 | 8 | `tsc_hz` | 07-time sec. 3 |
| 32 | 8 | `tsc0` | TSC value at kernel time 0 |
| 40 | 8 | `mult` | 07-time sec. 4 |
| 48 | 4 | `shift` | 07-time sec. 4 |
| 52 | 4 | `phys_bits` | Physical address width |
| 56 | 16 | `time` | Wall clock at boot (03-firmware sec. 7.3) |
| 72 | 8 | `features` | Bit 0: 1 GiB pages; 1: invariant TSC; 2: x2APIC; 3: PCID; 4: SMEP; 5: SMAP; 6: UMIP; 7: FSGSBASE; 8: RDRAND; 9: RDSEED |
| 80 | 8 | `xsave_mask` | State components enabled in XCR0 |
| 88 | 4 | `xsave_size` | Bytes of the processor state save area |
| 92 | 4 | `cnode_radix` | Radix of the initial capability node |
| 96 | 8 | `acpi_rsdp` | Physical address of the RSDP |
| 104 | 48 | `fb` | Framebuffer (03-firmware sec. 7.2); its memory is among the device untyped blocks |
| 152 | 8 | `ipc_buffer` | Virtual address of the IPC buffer |
| 160 | 8 | `archive_base` | Virtual address of the boot archive, 0 if none |
| 168 | 8 | `archive_size` | Bytes |
| 176 | 4 | `cmdline_offset` | Offset of the command line bytes |
| 180 | 4 | `cmdline_len` | Their count |
| 184 | 48 | `ranges` | Six pairs of u32 (first slot, count): information frames, image frames, page tables, archive frames, untyped, device untyped |
| 232 | 4 | `first_free` | First slot after all ranges |
| 236 | 4 | `untyped_offset` | Offset of the untyped array |
| 240 | 4 | `untyped_entry_size` | 16 |
| 244 | 4 | `cpu_offset` | Offset of the CPU array |
| 248 | 4 | `cpu_entry_size` | 16 |
| 252 | 4 | `reserved` | 0 |

Untyped entry, one per capability of the two untyped ranges, in slot order: `paddr` (u64),
`size_bits` (u8), `device` (u8), `reserved` (u16, 0), `free_bytes` (u32, saturating: what is
left of the block the root task's own objects were made from; the full size otherwise).

CPU entry, indexed by CPU number: `apic_id` (u32), `package` (u16), `core` (u16), `thread`
(u8), `core_type` (u8: 0 unknown, 1 performance, 2 efficiency), `l2_group` (u16), `l3_group`
(u16: CPUs with the same value share that cache), `state` (u8: 1 online, 2 failed to start),
`reserved` (u8) (R-CPU-12).

| # | Rule |
|---|---|
| RI-01 | The area holds no kernel virtual address and nothing of kernel memory (R-SEC-06). |
| RI-02 | The command line is passed as the loader gave it; names the kernel understands (`debug.*` in DEBUG) are not removed. |
| RI-03 | A newer kernel may append fields and raise `size`; `version` changes only with the interface version. |
