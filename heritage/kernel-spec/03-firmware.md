# 03 Firmware handoff

Specification chapter 3. Revision 2, 2026-10-11. Depends on: 01-overview, 02-platform.

From the moment the firmware starts the loader to the first instruction of the kernel: what the
firmware guarantees, what the loader does, what the kernel receives, and in which state. Marks
V, E, K are those of 02-platform sec. 1.

## 1. Trust

| Party | Trusted for | Still checked |
|---|---|---|
| Firmware | Integrity: it ran before us and could do anything | Every structure it hands over is checked for sanity (signatures, sizes, bounds), because firmware defects are common (K-06) |
| Boot medium (ESP files) | Nothing until Secure Boot exists (R-BOOT-12): whoever can write the ESP controls the machine | Every file is parsed as hostile input: bounds, limits, allow-lists (SC-01 to SC-03) |
| Loader | By the kernel: integrity | The kernel checks the boot-info again before use; it costs little and catches a mismatched loader |

## 2. What the firmware guarantees

At the entry of a UEFI application on x64 (UEFI 2.11 sec. 2.3.4; V) and observed on the test
rig (E, finding F-09):

| Item | State | Rig value |
|---|---|---|
| Mode | Long mode, 64-bit, one processor running | - |
| Paging | Enabled; every range of the memory map identity mapped | CR0 = `8001_0033`: PG, WP, NE, ET, MP, PE |
| Paging depth | Not stated by the specification | CR4 = `0668`: 4-level; LA57 clear even on the `max` model |
| EFER | Not stated | `0D00`: LME, LMA, NXE; SCE clear |
| Interrupts | Enabled; firmware timer runs | - |
| Stack | At least 128 KiB, 16-byte aligned | - |
| Direction flag | Clear | - |
| Calling convention | Microsoft x64: arguments in RCX, RDX, R8, R9; 32 bytes of shadow space; RBX, RBP, RDI, RSI, R12 to R15 preserved (sec. 2.3.4.2) | - |
| Entry | `EFI_STATUS entry(EFI_HANDLE image, EFI_SYSTEM_TABLE *st)` (sec. 4.1.1) | - |
| Watchdog | A 5 minute watchdog is armed (sec. 7.5.1; K) | - |

## 3. UEFI structures and services in use

Layouts are declared in `boot/efi/uefi.zig`, only what is used, each citing its section. A unit
test compares every layout with the declarations of the Zig standard library as an independent
second source. All rows V (read in UEFI 2.11 on 2026-10-11) unless marked.

### 3.1 Tables

| Structure | Section | Fields in order (type) |
|---|---|---|
| EFI_TABLE_HEADER | 4.2.1 | Signature (u64), Revision (u32), HeaderSize (u32), CRC32 (u32), Reserved (u32) |
| EFI_SYSTEM_TABLE | 4.3.1 | Hdr; FirmwareVendor (pointer to UCS-2 string); FirmwareRevision (u32); ConsoleInHandle; ConIn; ConsoleOutHandle; ConOut; StandardErrorHandle; StdErr; RuntimeServices; BootServices; NumberOfTableEntries (usize); ConfigurationTable. Signature `0x5453_5953_2049_4249`. |
| EFI_BOOT_SERVICES | 4.4.1 | Hdr, then 44 function pointers in the order of the specification. Signature `0x5652_4553_544F_4F42`. Used, with their position after Hdr counted from 0: AllocatePages (2), FreePages (3), GetMemoryMap (4), HandleProtocol (16), ExitBootServices (26), SetWatchdogTimer (29), LocateProtocol (37). The declaration lists all 44 so no position is computed by hand. |
| EFI_RUNTIME_SERVICES | 4.5.1 | Hdr, then 14 function pointers. Signature `0x5652_4553_544E_5552`. Used: GetTime (0), ResetSystem (10, from S09.2). |
| EFI_CONFIGURATION_TABLE | 4.6.1 | VendorGuid (16 bytes), VendorTable (pointer) |

| GUID | Value | Section |
|---|---|---|
| ACPI 2.0 or later RSDP | `8868e871-e4f1-11d3-bc22-0080c73c8881` | 4.6.1.1 |
| ACPI 1.0 RSDP | `eb9d2d30-2d88-11d3-9a16-0090273fc14d` | 4.6.1.1 |
| Loaded Image Protocol | `5b1b31a1-9562-11d2-8e3f-00a0c969723b` | 9.1 (K) |
| Simple File System Protocol | `964e5b22-6459-11d2-8e39-00a0c969723b` | 13.4 |
| File Info | `09576e92-6d3f-11d2-8e39-00a0c969723b` | 13.5.16 |
| Graphics Output Protocol | `9042a9de-23dc-4a38-96fb-7aded080516a` | 12.9 (K) |

A GUID is stored as u32, u16, u16 in little endian followed by 8 bytes in the order written.

### 3.2 Services

| Service | Section | Use and rule |
|---|---|---|
| ConOut.OutputString | 12.4.3 | All loader messages while boot services run. Text is UCS-2 with carriage return and line feed. ConOut may be null on a headless machine: then the loader is silent. |
| SetWatchdogTimer | 7.5.1 | Called once with timeout 0 to disarm the watchdog, so a slow medium cannot reset the machine mid-load. |
| HandleProtocol | 7.3.7 | Loaded Image Protocol of our image, then Simple File System Protocol of its DeviceHandle. |
| OpenVolume, Open, Read, GetInfo, Close | 13.4.2, 13.5.2, 13.5.5, 13.5.13, 13.5.3 | Read-only access to the volume the loader came from. Open mode `EFI_FILE_MODE_READ` (1). File size from EFI_FILE_INFO.FileSize (offset 8). |
| AllocatePages | 7.2.1 | Type AllocateAnyPages (0), memory type EfiLoaderData (2). Every loader allocation uses this one memory type, which every firmware handles. |
| LocateProtocol | 7.3.16 | Graphics Output Protocol. Absent is not an error. |
| GetTime | 8.3.1 (K) | Wall-clock time for the boot-info. Failure is not an error: the time is marked invalid. |
| GetMemoryMap | 7.2.3 | Section 6. Entries are stepped by the returned DescriptorSize, never by the size of our declaration. |
| ExitBootServices | 7.4.6 | Section 6. |

| Structure | Section | Fields in order |
|---|---|---|
| EFI_MEMORY_DESCRIPTOR | 7.2.3 | Type (u32), padding (u32), PhysicalStart (u64), VirtualStart (u64), NumberOfPages (u64), Attribute (u64) |
| EFI_LOADED_IMAGE_PROTOCOL | 9.1 (K) | Revision (u32), ParentHandle, SystemTable, DeviceHandle, FilePath, Reserved, LoadOptionsSize (u32), LoadOptions, ImageBase, ImageSize (u64), ImageCodeType, ImageDataType, Unload |
| EFI_GRAPHICS_OUTPUT_PROTOCOL | 12.9 (K) | QueryMode, SetMode, Blt, Mode (pointer) |
| Mode | 12.9 (K) | MaxMode (u32), Mode (u32), Info (pointer), SizeOfInfo (usize), FrameBufferBase (u64), FrameBufferSize (usize) |
| Mode information | 12.9 (K) | Version (u32), HorizontalResolution (u32), VerticalResolution (u32), PixelFormat (u32), PixelInformation (4 masks, u32 each: red, green, blue, reserved), PixelsPerScanLine (u32) |
| EFI_TIME | 8.3.1 (K) | Year (u16), Month, Day, Hour, Minute, Second, Pad1 (u8 each), Nanosecond (u32), TimeZone (i16, minutes; 2047 means unspecified), Daylight (u8), Pad2 (u8) |

Pixel formats (12.9; K): 0 red-green-blue-reserved, 8 bits each, red in the lowest byte; 1
blue-green-red-reserved; 2 bit mask; 3 no framebuffer (blit only).

Memory types (7.2.3): 0 Reserved, 1 LoaderCode, 2 LoaderData, 3 BootServicesCode, 4
BootServicesData, 5 RuntimeServicesCode, 6 RuntimeServicesData, 7 Conventional, 8 Unusable, 9
ACPIReclaim, 10 ACPIMemoryNVS, 11 MemoryMappedIO, 12 MemoryMappedIOPortSpace, 13 PalCode, 14
Persistent, 15 Unaccepted. Attribute bit 63 is EFI_MEMORY_RUNTIME.

Status codes are usize with the top bit set for errors: 0 success; error 2 invalid parameter,
5 buffer too small, 14 not found (app. D; K).

## 4. The boot medium

| Path on the ESP | Content | Limit |
|---|---|---|
| `\EFI\BOOT\BOOTX64.EFI` | Loader | - |
| `\boot\loader.conf` | Loader configuration, optional | 4096 bytes |
| `\boot\kernel` | Kernel, ELF64 | 16 MiB |
| `\boot\root` | Root task, ELF64 | 64 MiB |
| `\boot\archive` | Boot archive: files the root task needs before a file service exists. Optional; passed through untouched. Used from release 2.0. | 1 GiB, and it must fit in memory |

### 4.1 Loader configuration

Text, ASCII. One `key=value` per line. `#` starts a comment line. Blank lines are ignored.

| Key | Meaning | Default | Value rule |
|---|---|---|---|
| `kernel` | Path of the kernel | `/boot/kernel` | Path rule below |
| `root` | Path of the root task | `/boot/root` | Path rule below |
| `archive` | Path of the boot archive | empty: none | Path rule below |
| `cmdline` | Command line, given to the kernel and passed on to the root task | empty | Bytes 0x20 to 0x7E, at most 1023 |
| `debug.bootinfo` | Test hook: the loader damages the named boot-info field before the handoff. Exists only in a loader built for the DEBUG configuration; otherwise an unknown key. | empty | `magic`, `version` or `size` |

| Rule | Detail |
|---|---|
| Limits | File at most 4096 bytes; line at most 1100 bytes; a longer line or file is refused as a whole and defaults are used |
| Bytes | Only 0x20 to 0x7E, tab, carriage return and line feed. Any other byte: the file is refused, defaults are used |
| Paths | Start with `/`; components of `A-Z a-z 0-9 . _ -`; no empty component, no `.` or `..` component; at most 255 bytes. `/` is converted to `\` for the firmware. |
| Unknown key, repeated key, missing `=` | One message naming the line number; the line is ignored |
| Missing file | Not an error: defaults |
| Messages | Values are echoed escaped (01-overview sec. 4.1) |

### 4.2 Command line

Space-separated words, each `name` or `name=value`. The kernel knows a fixed list of names
(16-contracts sec. 11); a word it does not know is not an error for the kernel, because the
whole line is also given to the root task. Names starting with `debug.` belong to the kernel
and exist only in the DEBUG configuration; an unknown `debug.` name gives one `warning` line.

## 5. Kernel and root task images as the loader sees them

Both are ELF64 executables (04-build-test sec. 3 for the kernel). The loader accepts an image
only if every row holds (R-BOOT-02; ELF gABI ch. 4 and 5; K, confirmed by the parser's unit
tests against the real files):

| Check | Accept |
|---|---|
| Identification | Magic `7F 45 4C 46`; class 64-bit (2); data little endian (1); version 1 |
| Type, machine | ET_EXEC (2); EM_X86_64 (62) |
| Header sizes | e_ehsize = 64; e_phentsize = 56; 1 to 16 program headers; the program header table lies inside the file |
| Segment types | PT_LOAD (1) is loaded. PT_NULL (0), PT_NOTE (4), PT_PHDR (6), PT_GNU_STACK (`6474_E551`), PT_GNU_RELRO (`6474_E552`) and PT_GNU_EH_FRAME (`6474_E550`) are ignored. Any other type: refuse. |
| Each PT_LOAD | Alignment 4096; address and file offset equal modulo 4096; file size at most memory size; file range inside the file; address range inside the window of the image without wrap. Kernel window: `0xFFFF_FFFF_8000_0000` to `0xFFFF_FFFF_C000_0000`. Root task window: `0x0000_0000_0001_0000` to `0x0000_7FFF_FFFF_F000`. |
| Between segments | Page ranges do not overlap |
| Permissions | No segment is both writable and executable |
| Entry | Inside an executable PT_LOAD |
| Totals | At least one PT_LOAD; sum of memory sizes at most 64 MiB for the kernel, 256 MiB for the root task |

Placement: each PT_LOAD gets freshly allocated, zeroed pages at any physical address. The file
bytes are copied; the rest stays zero. The kernel's segments are mapped at their link addresses
with 4 KiB pages and exactly their permissions: read and execute, read only, or read and write
without execute. Gaps between segments stay unmapped: the gap below the boot stack segment is
its guard page (04-build-test sec. 3). The root task's segments are not mapped by the loader:
their placement is recorded in the boot-info (section 7.4) and the kernel maps them into the
root task's address space (12-syscalls sec. 6).

## 6. Loader sequence

Messages have the form `loader: text`. A failure in steps 1 to 12 prints
`loader: boot refused: reason` and returns an error status to the firmware, which continues
with its next boot option.

| Step | Action | Refuses when |
|---|---|---|
| 1 | Check the system table signature and that the revision is at least 2.0. Take ConOut. | Signature wrong |
| 2 | Disarm the watchdog. Print the banner: name, version, firmware vendor (escaped) and revision. | - |
| 3 | CPU check (`cpu_check` in `handoff.S`): the loader rows of 02-platform sec. 3, and CR4.LA57. | A feature is missing (the message lists them); 5-level paging is active |
| 4 | Open the volume of our own image. Read and parse the configuration (section 4.1). | The volume cannot be opened |
| 5 | Read the kernel file and the root task file into allocated pages. Validate both (section 5). The kernel file stays in memory and is passed on in the boot-info: the kernel reads its symbol tables from it. | Missing, too large, invalid |
| 6 | Read the boot archive if one is configured. | Too large; read error; a configured archive that is missing |
| 7 | Graphics: record the current mode (section 7.2). Never changes the mode. | - |
| 8 | Find the RSDP: ACPI 2.0 GUID first, else ACPI 1.0. Read the wall clock. | - |
| 9 | Place the kernel segments and the root task segments (section 5). | Out of memory |
| 10 | Take a first memory map to learn the highest address. Build the page tables (section 8). | Memory above 64 TiB; out of memory |
| 11 | Allocate the boot-info page, the command line copy, the buffer for the final firmware memory map (reported size plus 8 descriptors) and the buffer for its translation. | Out of memory |
| 12 | Print `loader: entering kernel at <entry>`. Nothing is printed after this line: output could change the memory map. | - |
| 13 | GetMemoryMap, then ExitBootServices with its key. If that returns invalid parameter: GetMemoryMap once more into the same buffer and ExitBootServices once more (UEFI 2.11 sec. 7.4.6). | Second failure: halt. No boot service may be called any more. |
| 14 | Translate the memory map (section 7.1). Fill the boot-info (section 7). | - |
| 15 | `handoff` (section 9). | - |

Between step 13 and the kernel's first message nothing can be printed. The line of step 12 is
the marker: if it is the last line on the screen, the fault lies in steps 13 to 15 or in the
kernel's first instructions.

The loader does not touch the serial port. While boot services run the port belongs to the
firmware, which routes ConOut to it when configured to (the emulator's firmware does). After
ExitBootServices the kernel's console driver owns it.

## 7. Boot-info

One structure, defined once in `sys/abi/bootinfo.zig` and compiled into both loader and kernel
(R-BOOT-03). All fields are fixed width and little endian. All addresses are physical. A field
that does not apply is zero.

| Offset | Size | Field | Content |
|---|---|---|---|
| 0 | 8 | `magic` | `0x4F46_4E49_544F_4F42`, the bytes `BOOTINFO` |
| 8 | 4 | `version` | 1. Raised by every change of this table. |
| 12 | 4 | `size` | Bytes of this structure: 200 |
| 16 | 8 | `dmap_base` | Virtual address at which physical address 0 is mapped: `0xFFFF_8000_0000_0000` |
| 24 | 8 | `dmap_size` | Bytes of physical address space mapped there, a multiple of 2 MiB |
| 32 | 8 | `memmap` | Address of the region array (section 7.1) |
| 40 | 4 | `memmap_count` | Number of regions, 1 to 4096 |
| 44 | 4 | `memmap_entry_size` | 24 |
| 48 | 8 | `acpi_rsdp` | Address of the RSDP |
| 56 | 8 | `efi_runtime_services` | Address of EFI_RUNTIME_SERVICES |
| 64 | 8 | `root_entry` | Virtual address of the root task's entry point |
| 72 | 8 | `root_segments` | Address of the root task segment array (section 7.4) |
| 80 | 4 | `root_segment_count` | 1 to 16 |
| 84 | 4 | `root_segment_entry_size` | 32 |
| 88 | 8 | `archive_base` | Address of the boot archive, page aligned; 0 if none |
| 96 | 8 | `archive_size` | Its size in bytes |
| 104 | 8 | `cmdline` | Address of the command line bytes |
| 112 | 4 | `cmdline_len` | Their count, at most 1023; no terminator is relied on |
| 116 | 4 | `reserved0` | 0 |
| 120 | 48 | `fb` | Framebuffer (section 7.2) |
| 168 | 16 | `time` | Wall clock (section 7.3) |
| 184 | 8 | `kernel_file` | Address of the kernel file as read from the boot medium, page aligned |
| 192 | 8 | `kernel_file_size` | Its size in bytes |

The kernel refuses to boot unless: `magic`, `version` and `size` are exactly these; `dmap_base`
equals its own constant; the entry sizes are 24 and 32; the counts are in range; the structure,
both arrays, the command line, the archive, the kernel file and every root task segment lie
inside `dmap_size` without wrap; the root task segments lie inside the root task window, do not
overlap and are not writable and executable; the entry lies in an executable segment. It checks
before it uses, on its own copy of the structure (SC-01).

### 7.1 Memory regions

Entry: `base` (u64, page aligned), `pages` (u64, 4 KiB pages, not 0), `kind` (u32), `attr` (u32;
bit 0: the firmware needs the region at run time).

| Kind | Name | From firmware types | Kernel treats it as |
|---|---|---|---|
| 1 | `usable` | Conventional, BootServicesCode, BootServicesData | Free memory (AU-06) |
| 2 | `loader` | LoaderCode, LoaderData | In use at boot: loader image, kernel image, kernel file, root task image, boot archive, boot-info, page tables. What the kernel no longer needs becomes untyped memory for the root task (05-memory sec. 3). |
| 3 | `acpi_reclaim` | ACPIReclaim | ACPI tables: kept, read only |
| 4 | `acpi_nvs` | ACPIMemoryNVS | Never touched by the kernel; device memory for user mode |
| 5 | `efi_runtime_code` | RuntimeServicesCode | Kept for runtime services |
| 6 | `efi_runtime_data` | RuntimeServicesData | Kept for runtime services |
| 7 | `reserved` | Reserved, PalCode, Unaccepted, any unknown type | Never touched by the kernel; device memory for user mode, since firmware marks memory-mapped devices this way |
| 8 | `unusable` | Unusable | Never touched |
| 9 | `persistent` | Persistent | Device memory: left to user mode |
| 10 | `mmio` | MemoryMappedIO, MemoryMappedIOPortSpace | Never part of memory |

The loader translates entry by entry and does not sort or merge. The kernel does that, and
rejects overlap, zero length and wrap (S02.1).

### 7.2 Framebuffer

| Offset | Size | Field | Content |
|---|---|---|---|
| 0 | 8 | `base` | Physical address of the first pixel |
| 8 | 8 | `size` | Bytes |
| 16 | 4 | `width` | Visible pixels per line |
| 20 | 4 | `height` | Lines |
| 24 | 4 | `stride` | Pixels per scan line, at least `width` |
| 28 | 4 | `format` | 0 none; 1 RGBX, red in the lowest byte; 2 BGRX; 3 bit masks |
| 32 | 16 | `red_mask`, `green_mask`, `blue_mask`, `reserved_mask` | For format 3 |

`format` is 0 when there is no Graphics Output Protocol, the mode is blit only, a mask is not
contiguous, a pixel is not 32 bits, or `stride * height * 4` exceeds `size`. The loader maps
the framebuffer at `dmap_base + base` (section 8).

### 7.3 Wall clock

`year` (u16), `month`, `day`, `hour`, `minute`, `second` (u8 each), `flags` (u8: bit 0 time
valid, bit 1 time zone known), `nanosecond` (u32), `tz_minutes` (i16), `reserved` (u16, 0).
Copied from EFI_TIME after range checks; out of range clears bit 0.

### 7.4 Root task segments

Entry: `vaddr` (u64, page aligned), `paddr` (u64, page aligned), `pages` (u64, not 0),
`flags` (u32: bit 0 read, bit 1 write, bit 2 execute), `reserved` (u32, 0). Entries are sorted
by `vaddr`.

## 8. Page tables built by the loader

The kernel runs on these tables from its first instruction until it builds its own (S02.2).
Entry format: 05-memory sec. 4.

| Mapping | Virtual range | Page size | Permissions |
|---|---|---|---|
| Kernel segments | Link addresses (section 5) | 4 KiB | Per segment; NX on everything not executable; global bit clear |
| Direct map | `dmap_base` + [0, `dmap_size`) | 2 MiB | Read, write, NX |
| Framebuffer, when it lies above `dmap_size` | `dmap_base + fb.base`, rounded outward to 2 MiB | 2 MiB | Read, write, NX |
| Handoff code | The pages holding `handoff`, at their physical address | 4 KiB | Read, execute |

`dmap_size` is the highest end address of any region except kinds `reserved` and `mmio`,
rounded up to 2 MiB. Holes below it are mapped too; the kernel's own tables (S02.2) map only
real memory. The loader uses 2 MiB pages only, so it needs no feature test beyond section 6
step 3. No mapping is both writable and executable. Page-table pages are zeroed LoaderData.

## 9. Entry into the kernel

`handoff(root, entry, bootinfo)` in `boot/efi/handoff.S`, in this order:

| # | Action | Reason |
|---|---|---|
| 1 | Disable interrupts | The firmware's handlers are about to disappear |
| 2 | Load an IDT of limit 0 | Any exception now resets the machine at once instead of running stale firmware code; the emulator runs with reset disabled, so a test ends immediately |
| 3 | Set EFER.NXE; set CR0.WP | The new tables use NX and read-only kernel pages |
| 4 | Load CR3 with the new root | The handoff page is mapped at the same address in both |
| 5 | Load the boot-info address into RDI and jump to the entry | No return address: the kernel never returns |

State the kernel may rely on at its entry point (`e_entry`):

| Item | State |
|---|---|
| RDI | Physical address of the boot-info |
| RSP | Undefined. The kernel loads its own boot stack before it touches memory through RSP. |
| Interrupts | Disabled. IDT limit 0. |
| Paging | 4-level, loader tables of section 8, CR0.WP = 1, EFER.NXE = 1, CR4.LA57 = 0 |
| Segments | The firmware's flat 64-bit code and data selectors, usable until the kernel loads its GDT (S01.8). Their descriptor table lies in memory the kernel has not handed out yet. |
| CPU | Has every feature the loader checks (02-platform sec. 3) |
| Other registers, CR4, FS and GS base | Undefined |
| Direction flag | Clear |
| Other processors | Halted by the firmware, waiting for a start IPI |

## 10. ACPI tables in use

The kernel reads RSDP, XSDT, MADT, HPET and FADT from release 0.3 and nothing else
(R-DEV-04); every other table is the business of the user-mode device manager. Section numbers
are those of ACPI 6.6. RSDP, header and XSDT are V; the others K, confirmed in S03.1 against
tables captured from the emulator.

| Table | Section | Layout (offset: field, size in bytes) |
|---|---|---|
| RSDP | 5.2.5.3 | 0: signature `RSD PTR ` (8); 8: checksum (1), bytes 0 to 19 sum to 0; 9: OEM ID (6); 15: revision (1), 2 or more for the fields below; 16: RSDT address (4); 20: length (4); 24: XSDT address (8); 32: extended checksum (1), all `length` bytes sum to 0; 33: reserved (3) |
| Table header | 5.2.6 | 0: signature (4); 4: length (4), whole table; 8: revision (1); 9: checksum (1), whole table sums to 0; 10: OEM ID (6); 16: OEM table ID (8); 24: OEM revision (4); 28: creator ID (4); 32: creator revision (4). 36 bytes. |
| XSDT | 5.2.8 | Header, then 8-byte physical addresses of tables, (length - 36) / 8 of them |
| MADT, signature `APIC` | 5.2.12 | 36: local interrupt controller address (4); 40: flags (4), bit 0: legacy PICs present; 44: entries, each starting with type (1) and length (1) |
| MADT type 0, processor local APIC | 5.2.12.2 | 2: processor UID (1); 3: APIC ID (1); 4: flags (4), bit 0 enabled, bit 1 online capable. Length 8. |
| MADT type 1, I/O APIC | 5.2.12.3 | 2: ID (1); 3: reserved (1); 4: address (4); 8: first global interrupt (4). Length 12. |
| MADT type 2, interrupt source override | 5.2.12.5 | 2: bus (1); 3: source IRQ (1); 4: global interrupt (4); 8: flags (2): bits [1:0] polarity (1 high, 3 low), bits [3:2] trigger (1 edge, 3 level). Length 10. |
| MADT type 4, local APIC NMI | 5.2.12.7 | 2: processor UID (1), FFH for all; 3: flags (2); 5: LINT pin (1). Length 6. |
| MADT type 5, local APIC address override | 5.2.12.8 | 2: reserved (2); 4: address (8). Length 12. |
| MADT type 9, processor local x2APIC | 5.2.12.12 | 2: reserved (2); 4: x2APIC ID (4); 8: flags (4), as type 0; 12: processor UID (4). Length 16. |
| MADT type 10, local x2APIC NMI | 5.2.12.13 | 2: flags (2); 4: processor UID (4), FFFF_FFFFH for all; 8: LINT pin (1); 9: reserved (3). Length 12. |
| FADT, signature `FACP` | 5.2.9 | 76: PM timer block port (4); 91: PM timer length (1); 109: boot architecture flags (2); 112: flags (4), bit 8: PM timer is 32 bits wide; 208: extended PM timer block address (12, generic address) |
| HPET | HPET specification 1.0a sec. 3.2.4 | 36: event timer block ID (4); 40: base address (12, generic address); 52: HPET number (1); 53: minimum tick (2); 55: page protection (1) |

Generic address structure (5.2.3.2): address space ID (1; 0 memory, 1 I/O port), bit width (1),
bit offset (1), access size (1), address (8).

Rules for every table (S03.1): the header is mapped and checked before the body; `length` is
bounded below by the header size and above by 1 MiB; the checksum must hold; an entry length of
0 or one that runs past the table ends the walk with an error; unknown MADT entry types are
skipped by their length.

## 11. Boot states

What exists at each point. A function may rely only on what its state provides. A state is
reached when the stages named with it have completed; "in state Kn" means from then until the
next state is reached.

| State | Reached | Provides | Does not exist yet |
|---|---|---|---|
| L1 | Loader entry | Boot services, firmware console | - |
| L2 | After ExitBootServices | Loader's own memory only | Any console |
| K0 | Kernel entry (`locore.S`) | Section 9 | Stack |
| K1 | First Zig code (S01.3) | Boot stack, loader page tables, direct map, boot-info | Console, own GDT and IDT: any exception resets |
| K2 | Console (S01.4, S01.5) | Serial console, framebuffer console | Log ring |
| K3 | Diagnostics (S01.6) | Log ring, panic with backtrace | Exception handlers |
| K4 | CPU set up (S01.7, S01.8) | Feature record, own GDT, TSS and IDT: exceptions are reported | Per-CPU data |
| K5 | Startup registry (S01.9) | Per-CPU data, ordered stages, kernel lock | Own page tables |
| K6 | Kernel memory (S02.1, S02.2) | Inventory of physical memory, boot memory, own page tables, guarded stacks | Interrupt controllers |
| K7 | Interrupts and time (S03.1 to S03.3) | Interrupt controllers programmed, clock, deadline queue | Other CPUs |
| K8 | Processors (S03.4, S03.5) | All CPUs online, each in its idle loop | User mode |
| K9 | Objects and root task (S02.3, S02.4, S04.2) | Boot memory closed; untyped blocks cut; address space table; root task created with the initial capabilities; `kernel: boot complete`; the BSP enters user mode | - |

Interrupts are never enabled while kernel code runs. They are taken only from user mode and
from the idle loop (08-concurrency sec. 1). From K9 on the kernel acts only when entered: by a
kernel call, a fault or an interrupt.

## 12. Reset and power-off

From S09.2 (R-BOOT-11). Reached only through `platform_control` (12-syscalls sec. 4.8) and,
in the test configuration, at the end of a test run.

| Step | Action |
|---|---|
| 1 | Stop all other CPUs with the stop message (08-concurrency sec. 5). |
| 2 | Switch to the firmware table: a page-table root built at boot in boot memory that maps the kernel half as usual and, one to one, every region the memory map marks as needed at run time (attribute bit 0 of 03-firmware sec. 7.1) with the permissions of its kind. |
| 3 | Call `ResetSystem` of the firmware runtime services with the Microsoft x64 calling convention on the kernel stack: reset type 0 (cold) or 2 (shutdown), status 0, no data. |
| 4 | If the call returns, or no runtime table was given: for a reset, write `0x06` to port `0xCF9`; then load an IDT of limit 0 and raise an exception, which resets the processor. For a power-off: print `kernel: power-off not available, halted` and halt. |

| # | Rule |
|---|---|
| RS-01 | The kernel never calls `SetVirtualAddressMap`; runtime services are called only in step 3, on the one-to-one mapping they were loaded with. |
| RS-02 | Runtime regions are mapped nowhere else and at no other time (05-memory sec. 3, class Withheld). |
| RS-03 | The runtime services table and the `ResetSystem` pointer are checked before the call: table signature, pointer inside a runtime code region. A failed check goes to step 4. |
| RS-04 | Step 3 runs with interrupts disabled and the kernel lock held; nothing returns from it into normal operation. |

## 13. Boot media layouts

What the image writers of S09.1 produce (R-BOOT-09). Sources: UEFI 2.11 sec. 5 "GUID
Partition Table (GPT) Disk Layout" and sec. 13.3 "File System Format"; Microsoft "FAT32 File
System Specification" 1.03; ECMA-119 (ISO 9660); "El Torito Bootable CD-ROM Format
Specification" 1.0. Mark K; confirmed in S09.1 by booting both images in the emulator and by
independent readers of each format. Integers are little endian unless "both" is said, which
means the little-endian value followed by the big-endian value.

### 13.1 Disk image with GPT

Sector size 512. Layout: protective MBR in sector 0; primary header in sector 1; 128 partition
entries in sectors 2 to 33; the system partition from sector 2048; backup entries in the 33
sectors before the last; backup header in the last sector.

| Structure | Offset: field (size) |
|---|---|
| Protective MBR | 446: one partition record: status 0 (1), first CHS `00 02 00` (3), type `0xEE` (1), last CHS `FF FF FF` (3), first sector 1 (4), sector count: disk sectors minus 1, capped at `0xFFFF_FFFF` (4). 510: signature `55 AA`. Everything else 0. |
| GPT header, 92 bytes, rest of the sector 0 | 0: signature `EFI PART` (8); 8: revision `0x0001_0000` (4); 12: header size 92 (4); 16: CRC32 of the header with this field as 0 (4); 20: 0 (4); 24: sector of this header (8); 32: sector of the other header (8); 40: first usable sector, 34 (8); 48: last usable sector (8); 56: disk GUID (16); 72: first sector of this header's entry array (8); 80: number of entries, 128 (4); 84: entry size, 128 (4); 88: CRC32 of the entry array (4) |
| Partition entry, 128 bytes | 0: type GUID (16); 16: partition GUID (16); 32: first sector (8); 40: last sector, inclusive (8); 48: attributes, 0 (8); 56: name in UTF-16, `EFI system partition` (72) |

| Item | Value |
|---|---|
| Type GUID of the system partition | `c12a7328-f81f-11d2-ba4b-00a0c93ec93b`, stored as 03-firmware sec. 3.1 says |
| CRC32 | Polynomial `0xEDB8_8320` reflected, initial value all ones, final inversion |
| Disk and partition GUID | Bytes 0 to 15 and 16 to 31 of the SHA-256 of the file system image, with the version and variant bits of a version 4 identifier: equal content gives equal images (R-BLD-07) |
| System partition | FAT32; 64 MiB, or larger when the files need it |

### 13.2 FAT32

512-byte sectors, 1 sector per cluster, 32 reserved sectors, 2 tables. A volume of 64 MiB or
more has more than the 65,525 clusters FAT32 requires.

| Structure | Offset: field (size) |
|---|---|
| Boot sector | 0: jump `EB 58 90` (3); 3: system name, 8 spaces (8); 11: bytes per sector, 512 (2); 13: sectors per cluster, 1 (1); 14: reserved sectors, 32 (2); 16: number of tables, 2 (1); 17: 0 (2); 19: 0 (2); 21: media `0xF8` (1); 22: 0 (2); 24: sectors per track, 63 (2); 26: heads, 255 (2); 28: sectors before the partition (4); 32: total sectors (4); 36: sectors per table (4); 40: flags 0 (2); 42: version 0 (2); 44: first cluster of the root directory, 2 (4); 48: information sector, 1 (2); 50: backup boot sector, 6 (2); 52: 0 (12); 64: drive `0x80` (1); 65: 0 (1); 66: `0x29` (1); 67: volume serial (4); 71: label, 11 bytes `ZETHRO` padded with spaces; 82: `FAT32` padded with spaces to 8 bytes; 510: `55 AA` |
| Information sector | 0: `0x4161_5252` (4); 484: `0x6141_7272` (4); 488: free clusters (4); 492: next free cluster (4); 508: `0xAA55_0000` (4) |
| Table entry | 32 bits, of which 28 count. Entry 0: `0x0FFF_FFF8`; entry 1: `0x0FFF_FFFF`; free: 0; last cluster of a chain: `0x0FFF_FFFF`; otherwise the number of the next cluster |
| Directory entry, 32 bytes | 0: name, 8 bytes and 3 bytes, upper case, padded with spaces (11); 11: attributes: `0x10` directory, `0x20` file (1); 12: 0 (1); 13: 0 (1); 14: creation time (2) and date (2); 18: access date (2); 20: first cluster, high half (2); 22: write time (2) and date (2); 26: first cluster, low half (2); 28: size in bytes, 0 for a directory (4) |
| Long name entry, 32 bytes, placed before its directory entry, last part first | 0: sequence number, with `0x40` added on the part that holds the end of the name (1); 1: characters 1 to 5 in UTF-16 (10); 11: `0x0F` (1); 12: 0 (1); 13: checksum of the short name (1); 14: characters 6 to 11 (12); 26: 0 (2); 28: characters 12 and 13 (4). After the name: one 0 character, then `0xFFFF`. |

| Rule | Detail |
|---|---|
| Names | A name that fits 8 and 3 upper-case characters gets a directory entry only. Any other name, `loader.conf` among them, gets long name entries and the short name formed from its first six characters, `~1` and the first three characters of its extension. |
| Short-name checksum | Over the 11 name bytes: rotate the sum right by one bit, then add the byte, in 8 bits |
| Times, serial | The date 2026-01-01 00:00 for every time field; the serial from the SHA-256 of the file data: equal content gives equal images |
| Directories | Every directory but the root starts with the entries `.` and `..` |

### 13.3 ISO 9660 with El Torito

Sector size 2048. Sectors 0 to 15 are zero. The image holds a minimal ISO 9660 file system
and, as the boot image, a FAT32 file system image built as in section 13.2.

| Sector | Structure | Offset: field (size) |
|---|---|---|
| 16 | Primary volume descriptor | 0: type 1 (1); 1: `CD001` (5); 6: version 1 (1); 8: system identifier, spaces (32); 40: volume identifier `ZETHRO`, padded with spaces (32); 80: volume size in sectors, both (8); 120: set size 1, both (4); 124: sequence number 1, both (4); 128: sector size 2048, both (4); 132: path table size in bytes, both (8); 140: sector of the little-endian path table (4); 148: sector of the big-endian path table, big endian (4); 156: directory record of the root directory (34); 190 to 812: identifiers, spaces; 813: four dates, each 16 digits `0` and one zero byte (68); 881: file structure version 1 (1) |
| 17 | Boot record | 0: type 0 (1); 1: `CD001` (5); 6: version 1 (1); 7: `EL TORITO SPECIFICATION`, padded with zero bytes to 32 bytes; 71: sector of the boot catalog (4) |
| 18 | Terminator | 0: type 255 (1); 1: `CD001` (5); 6: version 1 (1) |
| Catalog | Validation entry, 32 bytes | 0: 1 (1); 1: platform `0xEF`, EFI (1); 2: 0 (2); 4: identifier, zero bytes (24); 28: checksum: the 16-bit words of the entry sum to 0 (2); 30: `55 AA` |
| Catalog | Default entry, 32 bytes | 0: bootable `0x88` (1); 1: no emulation, 0 (1); 2: load segment 0 (2); 4: system type 0 (1); 5: 0 (1); 6: size of the boot image in 512-byte sectors, or 0 if it exceeds 65,535 (2); 8: first sector of the boot image (4) |
| Any | Directory record | 0: record length (1); 1: 0 (1); 2: first sector, both (8); 10: data length, both (8); 18: date, 7 bytes: years since 1900, month, day, hour, minute, second, zone; 25: flags, 2 for a directory (1); 26: 0 (2); 28: sequence number 1, both (4); 32: name length (1); 33: name; padded to even length |
| Any | Path table record | 0: name length (1); 1: 0 (1); 2: first sector of the directory (4); 6: number of the parent directory (2); 8: name, padded to even length |

The root directory holds its own record under the name of one zero byte, its parent under the
name of one byte 1, and one file, `README.TXT;1`, which says what the disc is.
