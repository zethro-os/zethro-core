# 05 Memory

Specification chapter 5. Revision 2, 2026-10-11. Depends on: 01-overview, 02-platform,
03-firmware. Related: 09-capabilities (objects and their capabilities), 12-syscalls (the
methods that operate on the objects of this chapter).

Address layout, physical memory, the kernel's own memory, untyped memory, page tables, address
spaces and frames.

## 1. Address types

| Type | Meaning | Rule |
|---|---|---|
| `PhysAddr` | Physical address, at most 52 bits | Distinct type. Never dereferenced. |
| `VirtAddr` | Virtual address, 48 bits sign-extended to 64 (canonical) | Distinct type. Turned into a pointer only in machine-dependent code. |

| Conversion | Function (in `sys/amd64/vmparam.zig`) | Valid when |
|---|---|---|
| Physical to direct-map virtual | `phys_to_dmap(pa)` | `pa` below the direct map size |
| Direct-map virtual to physical | `dmap_to_phys(va)` | `va` inside the direct map |
| Kernel image virtual to physical | By page-table walk only | The image has no fixed physical address |

Both direct-map functions check their range when INVARIANTS is on. The kernel reaches every
kernel object and every frame through the direct map, never through a user address.

## 2. Virtual address layout

Four-level paging: 48-bit addresses, 512 top-level entries of 512 GiB each. Constants live in
`sys/amd64/vmparam.zig`; those the loader needs are defined once in `sys/abi/bootinfo.zig`.

| Range | Size | Top-level entries | Use |
|---|---|---|---|
| `0x0000_0000_0000_0000` to `0x0000_0000_0000_FFFF` | 64 KiB | 0 | Never mapped: a null pointer faults in every address space |
| `0x0000_0000_0001_0000` to `0x0000_7FFF_FFFF_EFFF` | 128 TiB | 0 to 255 | User space |
| `0x0000_7FFF_FFFF_F000` to `0xFFFF_7FFF_FFFF_FFFF` | - | - | Last user page left unmapped, then the non-canonical hole. The unmapped page keeps SYSRET away from the canonical boundary. |
| `0xFFFF_8000_0000_0000` to `0xFFFF_BFFF_FFFF_FFFF` | 64 TiB | 256 to 383 | Direct map: physical address `p` at `dmap_base + p` |
| `0xFFFF_C000_0000_0000` to `0xFFFF_C000_3FFF_FFFF` | 1 GiB | 384 | Kernel device mappings: LAPIC, IOAPICs, HPET, boot framebuffer |
| `0xFFFF_C000_4000_0000` to `0xFFFF_C000_43FF_FFFF` | 64 MiB | 384 | Per-CPU stack areas: 256 KiB per CPU, 256 CPUs |
| `0xFFFF_C000_4400_0000` to `0xFFFF_FFFF_7FFF_FFFF` | - | 384 to 511 | Reserved, unmapped |
| `0xFFFF_FFFF_8000_0000` to `0xFFFF_FFFF_BFFF_FFFF` | 1 GiB | 511 | Kernel image, linked at the start |
| `0xFFFF_FFFF_C000_0000` to `0xFFFF_FFFF_FFFF_FFFF` | 1 GiB | 511 | Never mapped: small negative values used as pointers fault |

Per-CPU stack area of CPU `n`, at `0xFFFF_C000_4000_0000 + n * 256 KiB`:

| Offset | Size | Content |
|---|---|---|
| 0 | 4 KiB | Guard, unmapped |
| 4 KiB | 32 KiB | Kernel stack |
| 36 KiB | 4 KiB | Guard |
| 40 KiB | 16 KiB | Double fault stack (IST1) |
| 56 KiB | 4 KiB | Guard |
| 60 KiB | 16 KiB | NMI stack (IST2) |
| 76 KiB | 4 KiB | Guard |
| 80 KiB | 16 KiB | Machine check stack (IST3) |
| 96 KiB | 160 KiB | Unmapped |

| Limit | Value | Consequence |
|---|---|---|
| Physical memory reachable | 64 TiB | Loader refuses a machine with memory above it |
| Kernel image | 1 GiB window; 64 MiB accepted by the loader | - |
| User space per address space | 128 TiB | - |
| 5-level paging | Not used | Handoff with CR4.LA57 set is refused |

## 3. Physical memory

The kernel learns physical memory only from the boot-info region array (03-firmware sec. 7.1).
It normalizes the array (sorted, merged, clipped inward to page bounds; overlap, zero length
and wrap rejected) and then divides all of physical address space into five classes.

| Class | What | Fate |
|---|---|---|
| Kernel | Kernel image; the kernel file as the loader read it, kept for symbol lookup; boot memory (section 6): kernel page tables, per-CPU areas, address space table | Stays with the kernel forever. Never visible to user mode. |
| Untyped | Every `usable` region, and every `loader` region the kernel no longer needs: loader image, loader page tables, boot-info and its arrays | Given to the root task as untyped capabilities (R-MEM-02) |
| Root | The root task's segments and the boot archive (`loader` regions) | Given to the root task as frame capabilities, the segments already mapped |
| Device | Everything else below the CPU's physical address limit: `mmio`, `reserved`, `acpi_reclaim`, `acpi_nvs`, `persistent`, the framebuffer, and all address ranges no region names | Given to the root task as device untyped capabilities |
| Withheld | `efi_runtime_code`, `efi_runtime_data`, `unusable`; the first 1 MiB; the LAPIC, IOAPIC and HPET register pages the kernel drives | No capability exists for them. Runtime regions are mapped only while the kernel calls a firmware runtime service. |

| # | Rule |
|---|---|
| PM-01 | Untyped capabilities are handed out as aligned power-of-two blocks: each region is cut into the largest blocks whose address is a multiple of their size. Block sizes range from 4 KiB to 64 GiB. |
| PM-02 | At most 1024 untyped and 1024 device untyped capabilities are created at boot. If a machine needs more, the smallest blocks are dropped and the loss is logged. |
| PM-03 | Physical address 0 is never used: a zero physical address means "none". |
| PM-04 | The first 1 MiB is withheld: firmware data lives there and processor start needs four pages of it (08-concurrency sec. 4). The four pages are the lowest four of a `usable` region that lies wholly between 4 KiB and 1 MiB; if no such region exists the machine starts with one CPU and a `warning`. |
| PM-05 | Device untyped memory can be retyped only into frames, is never zeroed, and its frames are never executable. |
| PM-06 | The kernel reads untyped memory only to zero it, and never reads or writes device memory, with one exception: during startup it reads the ACPI tables of 03-firmware sec. 10 through read-only mappings in the kernel device area. Device memory under a device untyped capability may contain what firmware left there; whoever holds the capability is trusted with it (15-userland rule MF-03). |

## 4. Page-table entries

Sources: SDM 3A "Paging", "4-Level Paging and 5-Level Paging"; APM 2 sec. 5.3 "Long-Mode Page
Translation". Mark K; confirmed by S01.3 (the loader builds tables from this section and the
kernel runs on them) and by the forced-fault tests of S02.2.

| Level | Name here | Index bits | One entry maps | Large mapping |
|---|---|---|---|---|
| 4 | PML4 | [47:39] | 512 GiB | - |
| 3 | PDPT | [38:30] | 1 GiB | 1 GiB page when bit 7 is set (needs the CPU feature) |
| 2 | PD | [29:21] | 2 MiB | 2 MiB page when bit 7 is set |
| 1 | PT | [20:12] | 4 KiB | - |

Entry format, 64 bits, a `packed struct` in `sys/amd64/pte.zig`:

| Bit | Name | Meaning |
|---|---|---|
| 0 | P | Present. If 0 the rest is ignored by the CPU. |
| 1 | RW | Writable. With CR0.WP = 1 it binds the kernel too. |
| 2 | US | User accessible |
| 3 | PWT | Cache attribute selector, low bit |
| 4 | PCD | Cache attribute selector, middle bit |
| 5 | A | Accessed, set by the CPU |
| 6 | D | Dirty, set by the CPU on a leaf |
| 7 | PS | In PDPT and PD entries: this entry is a large page. In a PT entry: PAT, high bit of the cache attribute selector. |
| 8 | G | Global: survives a CR3 reload when CR4.PGE = 1. Leaf entries only. |
| 9 to 11 | - | Free for software; the kernel keeps them 0 |
| 12 | PAT | In large-page entries only: high bit of the cache attribute selector |
| [51:12] | Address | Physical address of the next table or of the page |
| 52 to 62 | - | Free for software or protection key; kept 0 |
| 63 | NX | No execute. Needs EFER.NXE = 1. |

Effective permission is the AND of RW and of US, and the OR of NX, over all levels.

Cache attributes (PAT). The kernel programs the PAT so that the selector means:

| Selector (PAT, PCD, PWT) | Type | Used for |
|---|---|---|
| 0 | Write back | Memory |
| 1 | Write combining | Framebuffers and other device memory that asks for it |
| 3 | Uncacheable | Device registers |

Other selectors are not used. Source: SDM 3A "Page Attribute Table (PAT)"; K.

## 5. Page-table rules

| # | Rule | Check |
|---|---|---|
| PT-01 | W^X: no leaf mapping is writable and executable, in the kernel half or in any user mapping (R-MEM-05). | Audit walk in DEBUG; map method rejects the combination |
| PT-02 | Intermediate entries carry P and RW, plus US in the user half; never NX. Leaves carry the real permission. | Audit walk |
| PT-03 | No kernel mapping has US set. No user mapping lies in the upper half: the map method rejects addresses outside the user range of section 2. | Audit walk; negative tests |
| PT-04 | Every table page is zeroed before it is linked into a tree. Page-table objects are zeroed by retype. | Review |
| PT-05 | An entry is made present only after everything below it is complete. An entry is cleared and the translation flushed on all CPUs before what it pointed to can be reused. | Review; stress tests |
| PT-06 | After a permission is reduced or a mapping removed, the affected translations are flushed on every CPU that may hold them before the kernel call returns (R-MEM-08). | Self-tests; user tests |
| PT-07 | The direct map is never executable and maps only memory of classes Kernel, Untyped and Root. Device memory is never in the direct map. | Audit walk |
| PT-08 | The upper half of every address space is the same and never changes after boot: the kernel's top-level entries 256 to 511 are filled once (state K6) and copied into every address space object when it is created. | S02.2, S02.4 |
| PT-09 | The G bit is set on every kernel leaf mapping and on no user mapping. | Audit walk |
| PT-10 | The kernel's own tables come from boot memory and are never freed. User page tables are objects created from untyped memory by user mode. The kernel never allocates a page table on behalf of a mapping: a map call that lacks an intermediate table fails. | Review; negative tests |
| PT-11 | User mode cannot observe or alter the kernel half: no capability names it. | 09-capabilities |

## 6. The kernel's own memory

The kernel has no heap (D-16). Its memory comes from three places only.

| Kind | Content | Size fixed | Lifetime |
|---|---|---|---|
| Image | Code, constants, static data: startup tables, log ring (64 KiB), boot copies of the boot-info, the IDT, interrupt source table (256 entries), symbol lookup state | At link time | Forever |
| Boot memory | Kernel page tables (direct map, device area, stack areas); per-CPU stack areas and per-CPU data; GDT and TSS per CPU; the address space table (65,536 entries; an entry is 8 bytes plus 8 bytes per 64 CPUs of the machine); the PCID tables | At boot, from the number of CPUs and the amount of memory | Forever |
| Object memory | Every capability node, thread, scheduling context, endpoint, notification, address space, page table, frame and timer | By the user thread that retypes untyped memory | Until the object is destroyed |

Boot memory:

| # | Rule |
|---|---|
| BM-01 | Boot memory is taken by a bump allocator from the largest `usable` region, in whole pages, zeroed. It exists from the stage `vm` until the stage `objects` closes it (16-contracts sec. 1). |
| BM-02 | The stage `objects` makes the last allocation (the address space table), closes the allocator, and only then cuts the untyped blocks, so no block overlaps kernel memory. A later call is a panic under INVARIANTS and cannot be reached otherwise: no code path outside startup stages refers to the allocator. |
| BM-03 | The total is logged: `mem: kernel private 1432 KiB`. Budget: 2 MiB plus 128 KiB per CPU (01-overview sec. 5). |
| BM-04 | Nothing in boot memory is sized by a user-controlled value. |

## 7. Untyped memory

An untyped object is a block of physical memory of `2^size_bits` bytes that is not yet anything.
Kernel objects exist only inside untyped blocks (R-MEM-03).

State of an untyped object, kept in its capability (09-capabilities sec. 2), not in the block:

| Field | Meaning |
|---|---|
| `base` | Physical address of the block |
| `size_bits` | 12 to 36 |
| `watermark` | Offset of the first byte not yet given to a child object, in units of 64 bytes |
| `clean` | Offset up to which the memory above the watermark has been zeroed, in pages; never below the watermark |
| `device` | Device memory: only frames may be made, nothing is zeroed |

| # | Rule |
|---|---|
| UT-01 | Retype makes `count` objects of one type from the free part of the block. Each object is aligned to its own size; the watermark moves past the last one. Objects never overlap. |
| UT-02 | Retype fails without effect if the free part is too small, if the destination capability slots are not all empty, or if the type is not allowed for the block. |
| UT-03 | The new capabilities are children of the untyped capability in the derivation tree. |
| UT-04 | The memory of a non-device object other than an untyped block is zeroed before its capability appears. A new untyped block is not zeroed and starts with `watermark` and `clean` 0; its memory is zeroed when objects are made from it. A retype first zeroes from `clean` to the end of the objects it will make, in pieces of at most 256 KiB with a preemption point between pieces, advancing `clean`; only when that is complete does it create the objects and move the watermark. A preempted retype is repeated by user mode and continues at `clean`. |
| UT-05 | An untyped block can be reused only after revoke on its capability destroyed every child: revoke then resets `watermark` and `clean` to 0. |
| UT-06 | An untyped block can be retyped into smaller untyped blocks, which lets a manager hand out memory with exact accounting. |
| UT-07 | The kernel keeps no free lists and no reference counts for memory. What is free is what lies above a watermark; what is in use is what a capability names. |

Object sizes. `size_bits` is fixed per type except where the caller chooses it.

| Type | Size | Note |
|---|---|---|
| Untyped | `2^n`, n = 12 to 36, chosen | - |
| Capability node | `2^(radix + 5)` bytes for `2^radix` slots of 32 bytes; radix 1 to 20, chosen | - |
| Thread | 4 KiB | Holds the register frame, seven capability slots and the processor state save area (up to 2,688 bytes with AVX-512) |
| Scheduling context | 128 bytes | - |
| Endpoint | 64 bytes | - |
| Notification | 64 bytes | - |
| Timer | 128 bytes | Holds one capability slot |
| Address space | 8 KiB | Two top-level tables: the full table, upper half filled at creation, and the user table of rule MI-01 (13-security sec. 5) |
| Page table: PDPT, PD, PT | 4 KiB each | - |
| Frame | 4 KiB, 2 MiB, 1 GiB | 1 GiB frames only on CPUs with 1 GiB pages |

Interrupt handlers and I/O port ranges need no object memory: their capabilities are issued by
the control capabilities (09-capabilities sec. 8).

## 8. Address spaces, page tables, frames

| Object | State | Rules |
|---|---|---|
| Address space | The top-level tables; an address space identifier (ASID), index into the kernel's address space table | Created by retype; the table entry holds the object's address and the CPU set of TL-01. At most 65,535 address spaces exist at once; retype fails when the table is full. Destroying it clears the table entry, so stale references from frame capabilities are detected. |
| Page table | One 4 KiB table of level 3, 2 or 1 | Mapped into an address space at a virtual address by its `map` method; a table is in at most one place. Unmapping it clears the entry above it if that still points at the table, flushes the range on all CPUs of the address space, and clears all 512 entries of the table in every case, so a table never carries mappings to a new place. Capabilities of frames and tables that were mapped below keep stale records, which rule AS-03 makes harmless. |
| Frame | The memory itself | Each frame capability records at most one mapping: ASID and virtual address. To map a frame twice, in the same or another address space, copy the capability first. |

| # | Rule |
|---|---|
| AS-01 | `map` of a frame needs: the frame capability, an address space capability, an aligned user address, rights no greater than the capability's, and a cache attribute. It fails if the table of the level above is missing (error `no_table`, with the missing level reported), if the entry is in use, or if the capability already records a mapping. |
| AS-02 | Rights of a mapping: read; read and write; read and execute. Write and execute together are refused (PT-01). Device frames are never executable. |
| AS-03 | `unmap` of a frame clears the entry if it still points at this frame, flushes on all CPUs that run this address space, and clears the record in the capability. |
| AS-04 | Deleting or revoking a frame capability unmaps its mapping first. A frame's memory is therefore never reachable through a mapping once no capability names it. |
| AS-05 | An address space is activated by loading its PML4 address into CR3 with its process-context identifier where the CPU has PCID and the errata table allows it. Each CPU keeps a table of 64 identifiers assigned in order of first use; when the table is full the CPU flushes all user translations and starts over. |
| AS-06 | The kernel never touches a user mapping to read or write data. IPC copies between the IPC buffer frames of two threads through the direct map (10-ipc sec. 3). |
| AS-07 | A user page fault is not resolved by the kernel. It becomes a fault message; the thread's supervisor maps a frame and replies (10-ipc sec. 6). Demand paging, copy-on-write and swapping are policies of user-mode memory managers built on this. |

## 9. Translation caches

| # | Rule |
|---|---|
| TL-01 | The kernel records, per address space, the set of CPUs on which it is loaded or has a live PCID: one bit per CPU in the address space table entry. A bit is set when a CPU loads the address space and cleared when that CPU drops its PCID for it. |
| TL-02 | A flush for one page uses INVLPG on the current CPU and a shootdown message to the other CPUs of the set (08-concurrency sec. 5). The caller waits until all have acknowledged. |
| TL-03 | A flush of a whole address space reloads CR3 without the no-flush bit, or drops the PCID on CPUs where it is not current. |
| TL-04 | Kernel mappings never change after state K8, so the kernel half needs no shootdown. Between K6 and K8 only entries below the top level are added (device registers, ACPI tables, stack areas of APs), each before the CPU that uses it runs. |
| TL-05 | On the CPUs of the `intel-pcid-invlpg` erratum PCID is not used (02-platform sec. 8); TL-02 then needs no special case. |
