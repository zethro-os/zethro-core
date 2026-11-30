# 16 Module contracts

Specification chapter 16. Revision 2, 2026-10-11. Depends on: all earlier chapters.

The public interface of every source file of the kernel repository at release 1.0, and the
order in which the kernel starts. A contract binds both sides: the file must provide it and
callers may rely on nothing else. An interface changes in this chapter before the code
changes (D-22); the doc comment of each function repeats its contract (R-DOC-02). The column
"From" names the increment of `docs/execution_plan.md` that creates the file or the function.

Notation: `!T` is an error union whose error set is listed. Unless a row says otherwise a
function runs in kernel event context with the kernel lock held (08-concurrency sec. 1),
allocates nothing and is bounded by a constant.

## 1. Startup order

The kernel starts through a table of stages (R-ARCH-13). A stage is `{ subsystem, name,
func }`; the table is assembled at compile time from the `stages` declarations of `md` and
`kern`, sorted by subsystem, declaration order kept inside one subsystem. Until S01.9 the
order is the code of `kmain`.

| # | Subsystem | What its stages do | Done by | State after | From |
|---|---|---|---|---|---|
| 1 | - | Check the boot-info magic, load the boot stack, call `kmain` | `locore.S` | K1 | S01.3 |
| 2 | - | Copy and validate the boot-info; on failure attach the serial console and refuse | `md.machdep.early_init` | K1 | S01.3 |
| 3 | `console` | Serial console, then framebuffer console; banner | `md.uart`, `kern.fbcons`, `kern.init_main` | K2 | S01.4, S01.5 |
| 4 | `diag` | Log ring replay, symbol tables of the kernel file for backtraces | `kern.msgbuf`, `kern.ksym` | K3 | S01.6 |
| 5 | `cpu` | Identify the CPU, apply errata, refuse if a mandatory feature is missing, set control registers | `md.identcpu`, `md.errata`, `md.initcpu` | - | S01.7 |
| 6 | `traps` | GDT, TSS, IDT | `md.gdt`, `md.idt` | K4 | S01.8 |
| 7 | `pcpu` | Per-CPU data of the BSP; kernel lock | `md.pcpu`, `kern.pcpu`, `kern.klock` | K5 | S01.9 |
| 8 | `mitigations` | Select mitigations for this CPU | `md.mitigations` | - | S10.1 |
| 9 | `physmem` | Inventory of physical memory | `kern.physmem` | - | S02.1 |
| 10 | `vm` | Boot memory; kernel page tables; switch to them; guarded stacks | `kern.bootmem`, `md.pmap` | K6 | S02.2 |
| 11 | `acpi` | RSDP, XSDT, MADT, HPET, FADT, read through mappings in the device area | `md.acpi` | - | S03.1 |
| 12 | `intr` | Legacy controllers masked; LAPIC of the BSP; I/O APICs | `md.i8259`, `md.lapic`, `md.ioapic` | - | S03.2 |
| 13 | `clock` | Calibration, kernel time, deadline queue, timer interrupt | `md.tsc`, `kern.clock`, `kern.deadline` | K7 | S03.3 |
| 14 | `smp` | Start the other CPUs; topology | `md.mp`, `kern.smp`, `md.topology` | K8 | S03.4, S03.5 |
| 15 | `objects` | Address space table, the last boot allocation; boot memory closed; untyped blocks cut into the boot slot array | `kern.vspace`, `kern.bootmem`, `kern.untyped` | - | S02.3, S02.4 |
| 16 | `selftest` | Self-tests, when the configuration has them | `kern.selftest` | - | S02.1 |
| 17 | `root` | Create the root task; `kernel: boot complete`; enter user mode | `kern.rootinit`, `kern.sched` | K9 | S04.2 |

The order of the subsystems is fixed from the start; a release that does not have a subsystem
yet simply has no stage for it. Boot memory is used by stages 10 to 15 only, and nothing is
cut into untyped blocks before it is closed (rule BM-02).

Before S04.2 the last stage prints `kernel: boot complete` and halts. A stage that cannot
proceed calls `md.refuse` or `kern.panic` itself. With the option `log_debug` each stage name
is logged before the call. Stages that every CPU must run are marked `per_cpu` and run again
on each AP in its start path (08-concurrency sec. 4).

## 2. Loader (`boot/efi`)

A separate program. Its files import each other directly.

| File | Public interface | Contract | From |
|---|---|---|---|
| `main.zig` | `efi_main(image, system_table) usize`, exported as `EfiMain` | Runs the sequence of 03-firmware sec. 6. Returns an EFI error status on refusal; never returns after ExitBootServices. | S01.1 |
| `uefi.zig` | Types and constants | 03-firmware sec. 3. Every `extern struct` has a size check. | S01.1 |
| `console.zig` | `init(st)`; `print(comptime fmt, args)`; `Escaped` | Output through the firmware console; silent if there is none. A line is formatted into a fixed buffer of 255 bytes, longer text is cut and marked `...`. `Escaped` wraps outside bytes for display. Not callable after step 12 of the sequence. | S01.1 |
| `fs.zig` | `open_volume(image) !Volume`; `Volume.read_file(path, max_size) !File` | Errors: `NoVolume`, `NotFound`, `TooLarge`, `ReadFailed`, `OutOfMemory`. The file is read whole into zeroed pages. `path` was validated by the caller. | S01.2 |
| `config.zig` | `parse(text) Config`; `default` | Pure, unit tested and fuzzed. Never fails: a refused line yields defaults plus up to 8 diagnostics (line number, reason). Rules of 03-firmware sec. 4.1. | S01.2 |
| `gop.zig` | `query(st) bootinfo.Framebuffer` | Never fails: `format` is 0 when no usable framebuffer exists. Does not change the mode. | S01.2 |
| `memmap.zig` | `Buffers.alloc(st) !Buffers`; `top_address(buffers) !u64`; `exit_boot_services(image, st, buffers) !FirmwareMap`; `translate(map, out) []MemoryRegion` | 03-firmware sec. 6 steps 10, 11, 13, 14. `translate` is pure and unit tested. Errors: `OutOfMemory`, `MapFailed`, `ExitFailed`, `TooManyRegions`, `MemoryTooHigh`. | S01.2 |
| `loadelf.zig` | `place(file, window, st) !Placed` | Validates with `lib.elf.parse`, allocates and fills the segments. `Placed`: up to 16 segments (virtual address, physical address, pages, permissions) and the entry. Used for the kernel and for the root task. | S01.3 |
| `paging.zig` | `build(kernel, dmap_size, fb, handoff_range, pages) !u64` | Builds the tables of 03-firmware sec. 8; returns the physical address of the root. Takes its page source as a parameter and is unit tested with a fake one. | S01.3 |
| `handoff.S` | `cpu_check() u32`; `handoff(root, entry, bootinfo) noreturn` | `cpu_check`: bit n set means the n-th loader feature of 02-platform sec. 3 is missing; bit 31: CR4.LA57 is set. `handoff`: 03-firmware sec. 9. Both are declared in Zig with the System V calling convention named explicitly (rule AM-04). | S01.3 |

## 3. `abi` (`sys/abi`)

Definitions only: types, constants and pure functions on them. Every layout has compile-time
size and offset checks against the tables of the chapter named.

| File | Content | Specified in | From |
|---|---|---|---|
| `bootinfo.zig` | `BootInfo`, `MemoryRegion`, `RegionKind`, `Framebuffer`, `WallClock`, `RootSegment`; `magic`, `version`, `dmap_base`, kernel and root task windows, `max_regions` (4096), `max_cmdline` (1023) | 03-firmware sec. 7 | S01.2 |
| `objects.zig` | `ObjectType`, `Rights`, object sizes, frame sizes, limits of radix and untyped size | 09-capabilities sec. 1 to 3; 05-memory sec. 7 | S02.3 |
| `syscall.zig` | `Call`, register assignment, `MessageInfo`, `IpcBuffer`, `Status`, method numbers per type, fault labels and reply labels, `SchedParams`, `version` | 10-ipc sec. 1 and 6; 11-scheduling sec. 8; 12-syscalls | S04.2 |
| `rootinfo.zig` | `RootInfo`, `UntypedEntry`, `CpuEntry`, fixed slot numbers | 12-syscalls sec. 6 | S04.2 |
| `trace.zig` | `Header`, `Record`, `Event`, class bits, counter indexes | 14-telemetry | S07.1 |

## 4. `lib` (`sys/lib`)

Pure code: no hardware, no global state, no allocation. Callable from any context. Everything
is unit tested on the build machine.

| File | Public interface | Contract | From |
|---|---|---|---|
| `lib.zig` | Re-exports the files below and, from the standard library, exactly: `log`, checked integer operations, `mem` helpers on slices, `atomic`, `testing` | The list is the kernel's whole view of the standard library (D-18). | S01.3 |
| `string.zig` | `memcpy`, `memset`, `memmove`, `memcmp` with C linkage | The semantics of the C functions; overlap handled by `memmove` only. Written so the compiler cannot turn a body into a call to itself. Linked into kernel and user programs. | S01.3 |
| `fmt.zig` | `Sink`; `format(sink, comptime fmt, args)`; `buf_print(buf, comptime fmt, args) []u8`; `escaped(bytes)` | Bounded formatting. Format strings are compile-time values. Text that does not fit is cut and ends in `...`. `escaped` renders every byte outside 0x20 to 0x7E, and the backslash, as `\xNN`. No floating point. | S01.3 |
| `elf.zig` | `parse(file, window) Error!Image`; `symbols(file) ?SymbolTables` | 03-firmware sec. 5. Reads only inside `file`. Returns the entry and up to 16 load segments. Errors: `Truncated`, `BadMagic`, `BadClass`, `BadEncoding`, `BadVersion`, `BadType`, `BadMachine`, `BadHeaderSize`, `BadSegmentCount`, `UnknownSegmentType`, `BadAlignment`, `SegmentOutsideFile`, `SegmentOutsideWindow`, `SegmentOverlap`, `WritableExecutable`, `BadEntry`, `NoLoadSegment`, `TooLarge`. | S01.3 |
| `bits.zig` | `align_up`, `align_down`, `is_aligned`, `log2_floor`, `log2_ceil`, `add`, `mul` (checked), `bit_scan_reverse` on a bitmap of 256 bits | Checked operations return `error.Overflow`; none wraps silently. | S02.1 |
| `rbtree.zig` | `Tree(Node, less)`: `insert`, `remove`, `first`, `validate` | Intrusive red-black tree without recursion; each loop bounded by 96 (TQ-02). `validate` checks the colour and order rules for tests and the audit. | S03.3 |
| `list.zig` | `Queue(T)`: `push_tail`, `push_head`, `pop_head`, `remove`, `is_empty` | Intrusive doubly linked queue; all operations constant time. | S04.4 |

## 5. `conf` (`sys/conf`)

| Item | Contract |
|---|---|
| `Config` | Options: `name`; `invariants` (assertions, audit); `debug_hooks` (13-security sec. 7); `log_debug`; `selftest`. |
| `GENERIC.zig`, `DEBUG.zig` | Each a `Config` value. GENERIC leaves every option off; DEBUG turns all on. |
| `conf.zig` | `config`: the selected value, a compile-time constant. `build`: project name, version string and optimize mode. Code tests `conf.config.<option>` in a plain `if`; the untaken branch is not compiled (R-ARCH-09). |
| `ldscript.amd64` | 04-build-test sec. 3 |

## 6. `md` (`sys/amd64`)

### 6.1 Portable interface

What `kern` may use from `md` (01-overview sec. 3 rule 3). Another architecture, and the
stand-in `tests/hostmd`, provide exactly this.

| Name | Contract | From |
|---|---|---|
| `PhysAddr`, `VirtAddr`, `page_size`, `user_limit` | 05-memory sec. 1 and 2 | S01.3 |
| `phys_to_dmap(pa)`, `dmap_ptr(T, pa)` | Direct-map access. Pre: the address, and the object, inside the direct map; checked under INVARIANTS. | S01.3 |
| `halt_forever() noreturn`, `cpu_relax()` | Stop this CPU for good; spin-wait hint | S01.3 |
| `refuse(comptime fmt, args) noreturn` | Prints `subsystem: boot refused: text` and halts. Boot context only. | S01.3 |
| `bootinfo() *const BootInfo` | The kernel's validated copy | S01.3 |
| `console_write(bytes)` | Raw bytes to the serial port, polling, callable in any context including panic | S01.4 |
| `StackIterator`, `current_frame()`, `stack_bounds()` | Return addresses of a frame-pointer chain; every frame address is checked (inside the bounds, aligned, strictly rising); ends instead of faulting on a damaged stack | S01.6 |
| `Frame`, `print_frame(frame)` | The register frame; opaque to `kern` except through the accessors below | S01.8 |
| `curcpu() *Pcpu` | Per-CPU data of this CPU (08-concurrency sec. 3) | S01.9 |
| `cpu_count()`, `cpu_online(n)` | Dense CPU numbers | S03.4 |
| `pmap`: `kernel_map_device(pa, len, cache) VirtAddr` | Boot context: maps registers into the kernel device area | S02.2 |
| `pmap`: `init_vspace(root)`, `entry_lookup(root, va, level)`, `link_table(root, va, level, table_pa) !void`, `unlink_table(root, va, level)`, `map_leaf(root, va, pa, size, rights, cache, device) !void`, `unmap_leaf(root, va, size, expect_pa) bool` | Operations on user page tables for 05-memory sec. 8. Errors: `NoTable` (with the level), `InUse`. `unmap_leaf` clears only if the entry points at `expect_pa`. None allocates. | S02.2, S02.4 |
| `tlb`: `flush_page(asid, va)`, `flush_space(asid)`, `activate(vspace)`, `drop(asid)` | Local translation cache and CR3 (AS-05, TL-01 to TL-05). `drop` loads the kernel's own root if the address space is loaded and forgets its process-context identifier. Requests to other CPUs are `kern.smp`. | S02.4 |
| `intr`: `mask(gsi)`, `unmask(gsi)`, `route(gsi, vector, trigger, polarity, cpu) !void`, `unroute(gsi)`, `eoi()` | I/O APIC pins and LAPIC acknowledgement for 06-interrupts sec. 9. `route` fails for a CPU it cannot address (IR-06). | S03.2 |
| `clock_read() u64` | Kernel time in ns (07-time sec. 4) | S03.3 |
| `timer_set(deadline_ns)`, `timer_disarm()`, `timer_deadline() ?u64` | LAPIC timer of this CPU (TI-01); the deadline now programmed, for the test of PP-01 | S03.3 |
| `ipi_reschedule(cpu)`, `ipi_request(cpu)`, `ipi_stop_all()` | Messages of 08-concurrency sec. 5 | S03.5 |
| `frame_init(frame, entry)`, `frame_valid(regs) ?usize`, `frame_get_regs`, `frame_set_regs`, `call_args(frame)`, `call_set_result(frame, status, detail, info, words)`, `call_rewind(frame)` | Access to a thread's register frame for kernel calls, faults and `thread.read_registers`, `write_registers`. `frame_valid` returns the index of the first word that breaks RF-01 to RF-04. `call_rewind` sets the instruction pointer back to the SYSCALL instruction. | S04.2 |
| `fault_decode(frame) Fault` | Turns an exception from user mode into the label and words of 10-ipc sec. 6. Uses only the frame and CR2; callable without the kernel lock (IP-07). | S05.4 |
| `fpu_init(area)`, `switch_to(old, new)` | CX-01 to CX-06 | S04.4 |
| `restore_user(frame) noreturn`, `idle() ` | Leave the kernel (EN-06); idle until the next interrupt (SD-06) | S04.2 |
| `port_in(port, width) u32`, `port_out(port, width, value)` | For `ioport` methods; the range was checked by the caller | S04.2 |
| `port_reserved(first, last) bool`, `port_write_denied(port, width) bool` | The ports of 09-capabilities sec. 8 | S04.2 |
| `platform_reset() noreturn`, `platform_poweroff() noreturn` | 03-firmware sec. 12 | S09.2 |

### 6.2 Files

| File | Public interface | Contract | From |
|---|---|---|---|
| `locore.S` | `kernel_entry` | Entry state of 03-firmware sec. 9. Wrong magic: halt. Loads the boot stack, zeroes RBP, calls `kmain(bootinfo_phys)`. | S01.3 |
| `support.S` | `__zig_probe_stack` | Touches each page between the old and the new stack pointer; register convention of the compiler, stated in its comment block. | S01.3 |
| `cpufunc.zig` | Port I/O; `rdmsr`, `wrmsr`; `cpuid`; control register access; `xgetbv`, `xsetbv`; `rdtsc`; `lfence`, `mfence`; `read_rflags`; `cli`, `sti`, `hlt`, `pause`; `lgdt`, `lidt`, `ltr`; `invlpg`, `invpcid`; `rdgsbase`, `wrgsbase`, `rdfsbase`, `wrfsbase`; `swapgs`; `xsave`, `xsaveopt`, `xsavec`, `xsaves`, `xrstor`, `xrstors`, `fxrstor`; `verw` | One instruction each, added by the increment that first needs it. No checks: the caller owns the precondition. | S01.3 on |
| `vmparam.zig` | Constants and address types of 05-memory; `phys_to_dmap`, `dmap_to_phys`, `dmap_ptr` | - | S01.3 |
| `machdep.zig` | `early_init(bootinfo_phys) EarlyError!void`; `bootinfo()`; `refuse` | Copies the boot-info, the region array, the root segment array and the command line into kernel memory and validates the copies (03-firmware sec. 7). Errors: `BadMagic`, `BadVersion`, `BadSize`, `BadDirectMap`, `BadRegions`, `BadCommandLine`, `BadRootTask`, `BadArchive`. Prints nothing. | S01.3 |
| `uart.zig` | `attach() bool`; `write(bytes)` | 02-platform sec. 10.1. `attach` returns false when the presence test fails. | S01.4 |
| `stack.zig` | Section 6.1 | - | S01.6 |
| `specialreg.zig` | `Cr0`, `Cr4`, `Efer`, `Xcr0`, `Rflags` as packed structures; `Msr` enum | 02-platform sec. 5 and 6 | S01.7 |
| `identcpu.zig` | `identify() *const CpuInfo`; `check_mandatory(info)`; `report(info)` | Fills the record of the calling CPU from CPUID and the vendor hooks, then applies the errata that clear features. `check_mandatory` refuses with the list of missing names. | S01.7 |
| `cpu_intel.zig`, `cpu_amd.zig` | One `VendorOps` value each | Hooks of 02-platform sec. 7 | S01.7 |
| `errata.zig` | `table`; `apply(info)`; `matches(entry, signature) bool` | 02-platform sec. 8. `matches` is pure and unit tested with recorded signatures. | S01.7 |
| `initcpu.zig` | `init(info)` | Sets CR0, CR4, EFER, XCR0 and the PAT for the features present; logs each optional feature as `enabled` or `absent`. Once per CPU. | S01.7 |
| `gdt.zig` | `init(cpu)`; selectors | 06-interrupts sec. 1 and 2 | S01.8 |
| `idt.zig` | `init()`; `load()` | Fills all 256 gates; `load` is per CPU | S01.8 |
| `frame.zig` | `Frame` and the accessors of section 6.1 | 06-interrupts sec. 6 | S01.8 |
| `exception.S` | `exception_stubs`; common entry; the entry of the three IST vectors; `restore_user` | 06-interrupts sec. 7; EN-05 | S01.8, S04.2 |
| `trap.zig` | `trap_dispatch(frame)`, exported for assembly | Decodes per 06-interrupts sec. 4 and 5; from kernel mode panics; from user mode takes the kernel lock and calls `kern.fault`, `kern.irq`, the timer or the message handlers | S01.8 |
| `genassym.zig` | Build-time program | Prints `assym.inc`: offsets and constants used by assembly | S01.8 |
| `pcpu.zig` | Machine-dependent part of `Pcpu`; `init(cpu)`; `curcpu()` | 08-concurrency sec. 3 | S01.9 |
| `pte.zig` | `Pte` packed structure; cache attribute selectors | 05-memory sec. 4 | S02.2 |
| `pmap.zig` | Section 6.1; `init()` builds the kernel tables | 05-memory sec. 5; PT-01 to PT-11 | S02.2 |
| `tlb.zig` | Section 6.1; PCID tables | 05-memory sec. 8 and 9 | S02.4 |
| `acpi.zig` | `init() !void`; `madt()`, `hpet()`, `fadt()` iterators and records | 03-firmware sec. 10. Every table is bounds-checked and checksummed before use. Errors refuse the boot for RSDP, XSDT and MADT; a bad HPET or FADT is a `warning` and the table is ignored. | S03.1 |
| `i8259.zig` | `disable()` | 06-interrupts sec. 8.1 | S03.2 |
| `lapic.zig` | `init_cpu()`; `id()`; `eoi()`; `send(dest, command)`; `timer_*` | 06-interrupts sec. 8.2 | S03.2 |
| `ioapic.zig` | `init()`; the `intr` functions of section 6.1 | 06-interrupts sec. 8.3 | S03.2 |
| `tsc.zig` | `calibrate()`; `scale` | 07-time sec. 3 and 4 | S03.3 |
| `i8254.zig`, `hpet.zig`, `acpi_timer.zig` | `probe() bool`; `read() u64`; `hz() u64` | One reference counter each (07-time sec. 2); `probe` includes the liveness test | S03.3 |
| `mpboot.S` | `mpboot_start`, `mpboot_end`, parameter block | 08-concurrency sec. 4 | S03.4 |
| `mp.zig` | `start_all()`; `ap_entry()` | 08-concurrency sec. 4 | S03.4 |
| `ipi.zig` | Section 6.1; the handlers of vectors 241 and 242 and of the stop NMI | 08-concurrency sec. 5 | S03.5 |
| `topology.zig` | `detect(cpu) CpuEntry` | CPUID leaves 0BH, 1FH, 04H, 1AH, 8000_001DH, 8000_001EH (02-platform sec. 4 and 7) | S03.5 |
| `syscall.S` | `syscall_entry` | EN-03, EN-13 | S04.2 |
| `switch.zig`, `fpu.zig` | Section 6.1 | 11-scheduling sec. 7 | S04.4 |
| `efirt.zig` | `init()`; `reset(kind) noreturn` | 03-firmware sec. 12 | S09.2 |
| `mitigations.zig` | `select(info)`; hooks called by `switch_to` and `restore_user` | 13-security sec. 5 | S10.1 |

## 7. `kern` (`sys/kern`)

| File | Public interface | Contract | From |
|---|---|---|---|
| `cons.zig` | `Console`; `register(console)`; `write(bytes)` | Fan-out to up to 4 consoles; carriage return before each line feed. `register` replays the log ring to the new console. After state K9 only the panic path writes. | S01.4 |
| `printf.zig` | `log_fn`; `printf(comptime fmt, args)` | Formats one message into a 256-byte stack buffer, prefixes it per 01-overview sec. 4.1, appends it to the log ring and writes it to the consoles. | S01.4 |
| `init_main.zig` | `mi_startup() noreturn`; `cmdline_has(name)`, `cmdline_get(name)` | Runs the startup table. The command-line functions search the validated copy; names are compared exactly; section 10 lists them. | S01.4 |
| `fbcons.zig`, `font.zig` | `attach(fb)`; `glyph(c)` | Text grid on the boot framebuffer, formats 1 to 3 with 32-bit pixels; every drawing operation clips. Bytes outside 0x20 to 0x7E show the replacement glyph. | S01.5 |
| `msgbuf.zig` | `append(level, text)`; `Reader` | Ring of 64 KiB in static storage with a sequence number per message; never blocks | S01.6 |
| `shutdown.zig` | `panic(comptime fmt, args) noreturn`; `panic_from_trap(frame, ...)`; `kassert(ok, comptime fmt, args)` | 01-overview sec. 4. Order: detect a nested panic and halt; stop the other CPUs; message; registers; backtrace; halt. `kassert` compiles to nothing without `invariants`. Any context. | S01.6 |
| `ksym.zig` | `init(tables)`; `lookup(address) ?Symbol` | Checks the tables before use; a failed check disables lookup with one `warning`. | S01.6 |
| `pcpu.zig` | `Pcpu`; `bsp` | 08-concurrency sec. 3 | S01.9 |
| `sysinit.zig` | `Subsystem`; `Stage`; `run(stages)` | Section 1 | S01.9 |
| `klock.zig` | `acquire()`; `release()`; `held() bool` | 08-concurrency sec. 2. `acquire` serves requests while it waits (IP-06). | S01.9 |
| `physmem.zig` | `init(regions) !void`; `regions()`; `classify(pa) Class`; `take_boot(pages) PhysAddr` | 05-memory sec. 3; PM-01 to PM-06. Errors refuse the boot. | S02.1 |
| `selftest.zig` | `Test`; `run_all()` | Each test prints `selftest: name ok`; a failure panics with the name. | S02.1 |
| `bootmem.zig` | `alloc(pages) []u8`; `close()`; `total() usize` | BM-01 to BM-04 | S02.2 |
| `cap.zig` | `Cap` (two packed words with typed views per type); `Slot`; `same_object(a, b)` | 09-capabilities sec. 2 and 4 | S02.3 |
| `object.zig` | `size_bits(type, size_arg) !u6`; `init(type, memory, arg)` | Sizes of 05-memory sec. 7; initial state of each object type | S02.3 |
| `untyped.zig` | `retype(ut: *Slot, type, size_arg, dst: []Slot) !void`; `boot_blocks()` | UT-01 to UT-07. Errors: `Preempted`, `NoMemory`, `SlotOccupied`, `BadArgument`, `BadType`, `NotSupported`, `Limit`. | S02.3 |
| `vspace.zig` | `map_table`, `unmap_table`, `map_frame`, `unmap_frame`, `finalise_vspace`; the address space table | 05-memory sec. 8; AS-01 to AS-07. Flushes on all CPUs through `smp.shootdown` before returning. | S02.4 |
| `clock.zig` | `now() u64`; `init()` | 07-time sec. 4 | S03.3 |
| `deadline.zig` | `Node`; `insert(cpu, node, key)`; `remove(node)`; `expire(cpu, now, limit)`; `next(cpu) ?u64` | 07-time sec. 6; TQ-01 to TQ-05 | S03.3 |
| `smp.zig` | CPU states; `shootdown(set, asid, va)`; `drop_space(set, asid)`; `release_thread(thread)`; `stop_others()`; `serve_request()`; `preempt_due() bool` | 08-concurrency sec. 4 to 6; IP-01 to IP-08; PP-01 | S03.4, S03.5 |
| `cnode.zig` | `lookup(thread, address) LookupError!*Slot`; `copy`, `mint`, `move` | 09-capabilities sec. 4.2 and 6. `lookup` reports the level reached. | S04.1 |
| `derive.zig` | `insert_after(src, new)`; `unlink(slot)`; `replace(old, new)`; `is_parent(a, b)`; `is_last(slot)` | 09-capabilities sec. 5; DV-01 to DV-05 | S04.1 |
| `delete.zig` | `delete_exposed(slot) !void`; `revoke(slot) !void`; `finalise(cap, last)` | 09-capabilities sec. 7. Error: `Preempted`. | S04.1 |
| `thread.zig` | `Thread`; `configure`, `set_ipc_buffer`, `clear`, `set_priority`, `resume`, `suspend`, `read_registers`, `write_registers`, `bind_notification`, `set_foreign`, `set_isolated`, `set_trace_id`, `read_fault`; `current()` | 11-scheduling sec. 2 to 4; TS-01 to TS-08 | S04.2, S04.4 |
| `syscall.zig` | `syscall_dispatch(frame)`, exported for assembly | 12-syscalls sec. 3: validation order, the calls `yield`, `clock` and `debug_put`, restart on `Preempted`, translation of errors to status codes | S04.2 |
| `rootinit.zig` | `create()` | 12-syscalls sec. 6 | S04.2 |
| `ioport.zig` | `issue`, `access` | 09-capabilities sec. 8 | S04.2 |
| `invoke.zig` | `invoke(thread, slot, label, args) !Result` | One table per object type: method number, argument count, handler (12-syscalls sec. 4). Starts with the I/O port types and grows with each increment that adds a type. | S04.2 on |
| `sched.zig` | `make_ready(thread)`; `block(thread, state)`; `choose(cpu) ?*Thread`; `schedule() noreturn`; `yield()` | 11-scheduling sec. 6; SD-01 to SD-07 | S04.4 |
| `schedctx.zig` | `configure`, `bind`, `unbind`, `read`, `charge(now)`, `refill(context, now)` | 11-scheduling sec. 5; BG-01 to BG-07 | S04.4 |
| `endpoint.zig` | `send(ep, thread, blocking, is_call)`; `recv(ep, thread, blocking)`; `cancel(thread)`; `close(ep) !void` | 10-ipc sec. 2 and 4 | S05.1 |
| `ipc.zig` | `transfer(from, to, badge)`; `reply(thread, slot)`; `check_send(thread, cap, info) !void` | 10-ipc sec. 3; MS-01 to MS-07, CT-01 to CT-07 | S05.1, S05.3 |
| `notification.zig` | `signal(ntfn, badge)`; `wait(ntfn, thread, blocking)`; `close(ntfn) !void` | 10-ipc sec. 5. `signal` is callable from interrupt and timer delivery. | S05.2 |
| `fault.zig` | `raise(thread, fault)`; `handle_reply(thread, label, words) !void` | 10-ipc sec. 6; FT-01 to FT-06 | S05.4 |
| `fastpath.zig` | `try_call(frame) bool`; `try_reply_recv(frame) bool` | 10-ipc sec. 7. Returns false without any effect when a condition fails. | S05.5 |
| `irq.zig` | The source table; `issue`, `bind`, `ack`, `unbind`, `deliver(vector)` | 06-interrupts sec. 9; IR-01 to IR-04 | S06.1 |
| `timer.zig` | `bind`, `unbind`, `arm`, `cancel`, `fire(timer)` | 07-time sec. 6 | S06.2 |
| `trace.zig` | `event(class, id, a0, a1)` (inline, tests the mask first); `attach`, `detach`, `set_mask`, `read_counters`; `count(index)` | 14-telemetry | S07.1 |
| `audit.zig` | `run()` | Checks the invariants marked A in 09-capabilities sec. 9 and 11-scheduling sec. 9, the page-table rules marked "audit walk" in 05-memory sec. 5, and the queue rules; panics with the rule ID on the first violation. Compiled only with `invariants`. | S08.1 |
| `platform.zig` | `reset()`, `poweroff()` | Stops the other CPUs, then calls `md` | S09.2 |

## 8. Root (`sys/kernel.zig`)

| Declaration | Contract |
|---|---|
| `kmain(bootinfo_phys: u64) callconv(.c) noreturn`, exported | Called once by `locore.S` on the boot stack with interrupts disabled. Runs steps 2 and following of section 1. |
| `panic` | The language's panic hook: routes safety-check failures and `@panic` to `kern.shutdown.panic`. |
| `std_options` | Sets the log sink to `kern.printf.log_fn` and the log level from `conf`. |
| `stages` | The startup table, assembled at compile time; two stages with the same name are a compile error. |

## 9. User library and test root task (`user/`)

Freestanding programs for the kernel's own tests; from 2.0 the library is shared with the
`base` repository.

| File | Public interface | Contract | From |
|---|---|---|---|
| `lib/zethro/start.S` | `_start` | Loads the stack the program's data segment provides, passes RDI on, calls `main`; a return from `main` stops the thread. | S04.2 |
| `lib/zethro/syscall.zig` | `send`, `nb_send`, `call`, `recv`, `nb_recv`, `reply`, `reply_recv`, `yield`, `clock`, `debug_put` | One inline function per kernel call with the register assignment of 12-syscalls sec. 2; returns status, badge or detail, message information and four words. | S04.2 |
| `lib/zethro/debug.zig` | `print(comptime fmt, args)` | Formats with `lib.fmt` and writes through `debug_put` in DEBUG, else through an `ioport` capability to the serial port given by the root task. | S04.2 |
| `lib/zethro/objects.zig` | One wrapper type per object type with one function per method | Packs arguments exactly as 12-syscalls sec. 4 says; maps status codes to a Zig error set. | S04.3 |
| `lib/zethro/cspace.zig` | `SlotAllocator`: `alloc`, `alloc_range`, `free` | Bitmap allocator over the free slots named by the root task information | S04.3 |
| `lib/zethro/vspace.zig` | `Mapper`: `map`, `unmap` | Creates missing page tables from a given untyped capability, driven by the `no_table` detail | S04.3 |
| `lib/zethro/ipc.zig` | `Message`; `Buffer` access; `Server` loop helper | 10-ipc sec. 1 | S05.1 |
| `lib/zethro/buffer.zig` | `SharedBuffer`: `create`, `share`, `pass`, `reclaim` | SB-01 to SB-05 | S06.3 |
| `lib/zethro/ring.zig` | `Ring(Entry)`: `init`, `attach`, `produce`, `consume`, `sleep`, `wake`; `Channel` | RG-01 to RG-07 | S06.3 |
| `lib/zethro/trace.zig` | `Reader`; `Histogram`: `add`, `percentile` | 14-telemetry sec. 2; integer arithmetic only | S07.2 |
| `root/main.zig` | `main(info: *const RootInfo)` | Until S04.2 a stub that is loaded and never run. Then: validates the root task information, runs the suites named by `test=` on the command line (all if absent), prints `test: name ok` per case and `test: all ok` at the end. | S01.3, S04.2 |
| `tests/*.zig` | `pub const suite` | One suite per file: a name and a list of cases. Every case leaves no object behind: it revokes what it created. Each error code of 12-syscalls sec. 5 has at least one case that provokes it (R-QA-04). | S04.2 on |

## 10. Host tools (`tools/`)

Every tool validates each argument, reads only what it is given, writes only under the
directory it is given, and starts other programs with an argument vector (SC-05, SC-11).

| Tool | Command line | Contract | From |
|---|---|---|---|
| `boottest` | `boottest --qemu PATH --ovmf-code PATH --ovmf-vars PATH --esp DIR --expect FILE --name NAME --cpu MODEL --smp N --mem SIZE --work DIR [--accel tcg or kvm] [--boot usb or cdrom --image FILE]` | 04-build-test sec. 7. Exit status 0 passed, 1 failed, 2 could not run. `MODEL` and `SIZE` match `[A-Za-z0-9_,.+=-]`; `N` is 1 to 256. Everything that varies per test (command line, machine option, display, screen dump) comes from the expectation file. | S01.1; `--boot` S09.1 |
| `klint` | `klint ROOT` | Checks every source file under `ROOT` against the rules of `docs/HACKING.md` marked L, the import table of 01-overview sec. 3 and the allow-list of file types. Prints `path:line: rule: message`; exit status 1 on any finding. | S01.1 |
| `kloc` | `kloc DIR LIMIT` | Counts non-blank, non-comment lines of `.zig` and `.S` files under `DIR`, test blocks excluded; prints the count; exit status 1 above `LIMIT` (R-ARCH-03). | S01.3 |
| `mkfat`, `mkgpt`, `mkiso` | `TOOL --out FILE --root DIR ...` | Image writers of 03-firmware sec. 4; deterministic output: fixed timestamps and identifiers (R-BLD-07). | S09.1 |
| `sums` | `sums --out FILE FILES...` | Writes `SHA256SUMS` | S09.2 |
| `nightly` | `nightly --matrix full --report DIR` | Runs every cell of the full matrix through `boottest`; writes a dated report | S09.3 |
| `ifdoc` | `ifdoc --out FILE` or `ifdoc --check FILE` | Writes the kernel interface manual from the definitions of `sys/abi`; with `--check`, compares every call, method and status number tabulated in 12-syscalls with those definitions and fails on any difference | S09.4 |

## 11. Kernel command line names

Names the kernel understands. Everything else is passed to the root task untouched. In
GENERIC the `debug.` names are unknown to the kernel (HK-02).

| Name | Values | Configuration | Effect | From |
|---|---|---|---|---|
| `debug.panic` | `bounds` | DEBUG | Forces an out-of-bounds access after the banner | S01.6 |
| `debug.fault` | `divide`, `opcode`, `breakpoint`, `pagefault`, `wtext`, `stack` | DEBUG | Forces the named exception in kernel mode at the end of startup | S01.8 |
| `debug.assert` | - | DEBUG | Forces a failed assertion | S01.9 |
| `debug.physmem` | `overlap`, `wrap` | DEBUG | Damages the kernel's copy of the region array before the inventory | S02.1 |
| `debug.acpi` | `madt` | DEBUG | Treats the checksum of the MADT as wrong | S03.1 |
| `debug.hide` | `pit`, `hpet`, `pmtimer`, `cpuid15`, `x2apic`, `pcid`, `tscdeadline` | DEBUG | Treats the device or feature as absent; may be given several times (CA-03) | S02.4, S03.2, S03.3 |
| `debug.apfail` | CPU number | DEBUG | The start of that CPU times out (MP-06) | S03.4 |
| `debug.noack` | CPU number | DEBUG | That CPU does not acknowledge requests, to test the bound of IP-02 | S03.5 |
| `debug.audit` | `runqueue`, `derivation` | DEBUG | Breaks the named invariant once after the root task starts, to test the audit | S08.1 |
| `debug.reset` | `fallback` | DEBUG | Skips the firmware call of 03-firmware sec. 12 | S09.2 |
| `debug.mitigations` | `off`, `all` | DEBUG | Selects none, or every mitigation the CPU can run, for measurement and test (MI-06) | S10.1 |
| `selftest` | `off` | DEBUG | Skips the self-tests | S02.1 |

The loader's own test hook is the configuration key `debug.bootinfo` (03-firmware sec. 4.1).
