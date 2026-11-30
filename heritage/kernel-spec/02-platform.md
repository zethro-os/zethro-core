# 02 Platform reference

Specification chapter 2. Revision 2, 2026-10-11. Depends on: 01-overview.

Every processor fact the kernel uses: machines, features, CPUID leaves, registers, MSRs, vendor
differences, errata. Code takes these numbers from here and nowhere else.

## 1. Sources and how they are cited

| Short name | Document | Cited as |
|---|---|---|
| SDM | Intel 64 and IA-32 Architectures Software Developer's Manual, combined volumes, order number 325462 | Volume and section title: `SDM 3A "4-Level Paging"`. Intel renumbers chapters between editions, so the title governs. |
| APM | AMD64 Architecture Programmer's Manual: Vol. 2 System Programming (24593), Vol. 3 Instructions (24594) | Volume, section number and title: `APM 2 sec. 3.1.7 "EFER"`. If a number moved, the title governs. |
| UEFI | UEFI Specification 2.11 | `UEFI 2.11 sec. 7.4.6` |
| ACPI | ACPI Specification 6.6 | `ACPI 6.6 sec. 5.2.5` |
| SysV ABI | System V Application Binary Interface, AMD64 Architecture Processor Supplement, version 1.0 | `SysV ABI sec. 3.2` |
| ELF | System V ABI, generic part, chapters 4 and 5 (object files, program loading) | `ELF gABI ch. 5` |
| PE | Microsoft PE Format specification | `PE "Optional Header"` |
| 16550 | PC16550D UART with FIFOs data sheet (Texas Instruments SNLS378) | `16550 "Registers"` |

Each fact carries a mark that says how far it was checked.

| Mark | Meaning |
|---|---|
| V | Read in the named document on the date of this revision |
| E | Observed on the emulator of the test rig (04-build-test sec. 7) |
| K | Written from working knowledge of the named document. Must be confirmed by a test or by reading the document before the increment that first depends on it is delivered; the increment's report says which. |

## 2. Machines

| Class | Machine | CPUID family, model | Vendor string | Role |
|---|---|---|---|---|
| A | Intel Core i7 12th generation (Alder Lake) | 6, 97H (desktop); 6, 9AH (mobile) | `GenuineIntel` | Reference |
| B | AMD Ryzen 9 9900X (Zen 5, Granite Ridge) | 1AH, 44H | `AuthenticAMD` | Reference |
| C | Intel Core 4th generation (Haswell) | 6, 3CH (desktop); 6, 45H and 46H (mobile); 6, 3FH (server) | `GenuineIntel` | Floor |
| D | AMD FX-6300 (Piledriver, Vishera) | 15H, 02H | `AuthenticAMD` | Floor |
| Range | Intel family 6 from Haswell to Meteor Lake (6, AAH); AMD family 15H; AMD families 17H, 19H, 1AH | - | - | Supported |

Family and model numbers are mark K except where the emulator defines them (section 9). They
are used only by the errata table and by test signatures, never to decide a feature.

Display family and model (SDM 2A "CPUID", leaf 01H; APM 3 app. E "Fn0000_0001_EAX"; K):

| Value | Rule |
|---|---|
| Stepping | EAX[3:0] |
| Base model, base family | EAX[7:4], EAX[11:8] |
| Extended model, extended family | EAX[19:16], EAX[27:20] |
| Family | Base family; plus extended family when the base family is 0FH |
| Model | Base model; plus extended model shifted left by 4 when the base family is 06H or 0FH |

## 3. Features: mandatory and optional

The kernel is compiled for the x86-64-v2 integer instructions, so a v2 instruction may execute
anywhere. The loader therefore checks the build-time set before it loads the kernel; the kernel
checks the whole mandatory set again when it identifies the CPU (R-CPU-05).

| Feature | CPUID | Checked by | If absent |
|---|---|---|---|
| Long mode | 8000_0001H EDX[29] | Firmware (we would not run) | - |
| NX | 8000_0001H EDX[20] | Loader, kernel | Refuse |
| SSE3 | 01H ECX[0] | Loader, kernel | Refuse |
| SSSE3 | 01H ECX[9] | Loader, kernel | Refuse |
| CMPXCHG16B | 01H ECX[13] | Loader, kernel | Refuse |
| SSE4.1 | 01H ECX[19] | Loader, kernel | Refuse |
| SSE4.2 | 01H ECX[20] | Loader, kernel | Refuse |
| POPCNT | 01H ECX[23] | Loader, kernel | Refuse |
| LAHF and SAHF in long mode | 8000_0001H ECX[0] | Loader, kernel | Refuse |
| FPU, TSC, MSR, PAE, CX8, APIC, PGE, CMOV, PAT, FXSR, SSE, SSE2 | 01H EDX[0], [4], [5], [6], [8], [9], [13], [15], [16], [24], [25], [26] | Kernel | Refuse |
| SYSCALL and SYSRET | 8000_0001H EDX[11] | Kernel | Refuse |
| XSAVE | 01H ECX[26] | Kernel | Refuse |
| AVX state in XCR0 | 0DH sub-leaf 0, EAX[2] | Kernel | Refuse (both floor classes have it) |

The loader checks only what a compiled instruction or its own page tables need. Everything else
is the kernel's check, which prints the missing names:
`cpu: boot refused: missing features: xsave`.

Optional features. Each has a fallback, and both paths are tested (rule MD-05).

| Feature | CPUID | Classes with it | Used for | Without it |
|---|---|---|---|---|
| 1 GiB pages | 8000_0001H EDX[26] | C D A B (emulated Haswell: no) | Direct map | 2 MiB pages |
| SMEP | 07H.0 EBX[7] | C A B | CR4.SMEP | Not enabled; logged absent |
| SMAP | 07H.0 EBX[20] | A B | CR4.SMAP, always on: the kernel never reads or writes through a user address (R-SYS-05), so no access window exists | Nothing depends on it |
| UMIP | 07H.0 ECX[2] | A B | CR4.UMIP | Logged absent |
| FSGSBASE | 07H.0 EBX[0] | C A B | Fast FS and GS base switch | MSR writes |
| PCID | 01H ECX[17] | C A B | Tagged TLB (from S02.4) | Full flush on address space switch |
| INVPCID | 07H.0 EBX[10] | C A B | Targeted flush with PCID | CR3 reload |
| x2APIC | 01H ECX[21] | C A B | LAPIC by MSR | xAPIC by memory-mapped registers |
| TSC-deadline | 01H ECX[24] | C A (B unknown) | LAPIC timer | LAPIC count-down timer |
| Invariant TSC | 8000_0007H EDX[8] | C D A B (emulator: no) | Clock source | Fallback timer as clock |
| XSAVEOPT | 0DH.1 EAX[0] | C A B | State save | XSAVE |
| XSAVEC, XSAVES | 0DH.1 EAX[1], EAX[3] | A B | Compact state save | XSAVEOPT or XSAVE; see errata |
| AVX2, AVX-512 state | 0DH.0 EAX[2], EAX[7:5] | varies | User state size | Smaller save area |
| RDRAND | 01H ECX[30] | C A B | Reported to the root task; the kernel uses no randomness (R-ARCH-08) | - |
| RDSEED | 07H.0 EBX[18] | A B | Reported to the root task, after the errata table | - |
| ERMS, FSRM | 07H.0 EBX[9], EDX[4] | C A B; A B | String operations | Same instructions, slower |
| CPUID leaf 15H, 16H | Maximum basic leaf | A | TSC frequency | Calibration |
| Hybrid, leaf 1AH | 07H.0 EDX[15] | A | Core type per CPU | All cores equal |
| RDTSCP | 8000_0001H EDX[27] | all | CPU number readable in user mode | - |
| Hypervisor present | 01H ECX[31] | emulator | Log line; leaf 4000_0000H names it | - |

## 4. CPUID leaves in use

Source for Intel: SDM 2A "CPUID-CPU Identification", table "Information Returned by CPUID
Instruction". For AMD: APM 3 app. E "Obtaining Processor Information Via the CPUID
Instruction". Bits of leaves 01H, 07H and 8000_0001H listed in section 3 are mark E: the
emulator reports them as its model definitions say (finding F-07). Other rows are mark K.

| Leaf, sub-leaf | Register | Content used | First used |
|---|---|---|---|
| 00H | EAX; EBX, EDX, ECX | Maximum basic leaf; vendor string in the order EBX, EDX, ECX | S01.7 |
| 01H | EAX | Stepping, model, family (section 2) | S01.7 |
| 01H | EBX | [15:8] CLFLUSH line size in units of 8 bytes; [31:24] initial APIC ID | S01.7 |
| 01H | ECX, EDX | Feature bits of section 3 | S01.3 (loader), S01.7 |
| 07H, 0 | EAX; EBX, ECX, EDX | Maximum sub-leaf; feature bits of section 3 | S01.7 |
| 0BH, n | EAX, EBX, ECX, EDX | x2APIC ID in EDX; level type in ECX[15:8]; shift in EAX[4:0] | S03.5 |
| 0DH, 0 | EAX, EDX; EBX; ECX | State components XCR0 may enable; save area size for the enabled set; size for all supported | S01.7 (read), S04.4 |
| 0DH, 1 | EAX | XSAVEOPT [0], XSAVEC [1], XGETBV with ECX=1 [2], XSAVES [3] | S01.7 |
| 15H | EAX, EBX, ECX | TSC to crystal ratio: denominator, numerator; crystal frequency in Hz | S03.3 |
| 16H | EAX | Processor base frequency in MHz | S03.3 |
| 04H, n | EAX | Intel cache parameters: [4:0] type (0 ends the list), [7:5] level, [25:14] logical processors sharing the cache minus 1 | S03.5 |
| 1AH | EAX | [31:24] core type: 20H efficiency core, 40H performance core | S03.5 |
| 1FH, n | EAX, EBX, ECX, EDX | As leaf 0BH with more level types; used instead of 0BH when present | S03.5 |
| 4000_0000H | EBX, ECX, EDX | Hypervisor vendor string, when leaf 01H ECX[31] is set | S01.7 |
| 8000_0000H | EAX | Maximum extended leaf | S01.7 |
| 8000_0001H | ECX, EDX | Feature bits of section 3 | S01.3 (loader), S01.7 |
| 8000_0002H to 8000_0004H | EAX, EBX, ECX, EDX | Brand string, 48 bytes, shown escaped | S01.7 |
| 8000_0007H | EDX | [8] invariant TSC | S01.7 |
| 8000_0008H | EAX | [7:0] physical address bits; [15:8] linear address bits | S01.7 |
| 8000_0008H | EBX (AMD) | [2] x87 error pointers restored by XRSTOR (RstrFpErrPtrs) | S01.7 |
| 8000_001DH, n | EAX (AMD) | Cache parameters in the layout of leaf 04H; needs 8000_0001H ECX[22] | S03.5 |
| 8000_001EH | EAX, EBX (AMD) | Extended APIC ID; EBX[7:0] core ID, EBX[15:8] threads per core minus 1 | S03.5 |
| 8000_0021H | EAX (AMD) | [2] LFENCE always serializing | S01.7 |
| 07H, 0 | EDX | Mitigation enumeration: [10] buffer clear by VERW, [26] IBRS and IBPB, [27] STIBP, [29] MSR `arch_capabilities` exists, [31] SSBD | S10.1 |
| 8000_0008H | EBX (AMD) | Mitigation enumeration: [12] IBPB, [14] IBRS, [15] STIBP, [24] SSBD | S10.1 |

Rules for reading CPUID:

| # | Rule |
|---|---|
| 1 | A leaf above the maximum (basic or extended) is not read; its content counts as zero. |
| 2 | Sub-leaf ECX is always set explicitly. |
| 3 | The result is stored once per CPU in the feature record. Code tests the record, never the instruction again. |
| 4 | Features are compared across CPUs when APs start; a difference in a feature the kernel enabled is logged and the common subset is used (R-CPU-05). |
| 5 | An erratum may clear a bit in the record (section 8). |

## 5. Control registers and flags

Sources: SDM 3A "Control Registers", "Extended Control Registers (Including XCR0)", "System
Flags and Fields in the EFLAGS Register"; APM 2 sec. 3.1 "System-Control Registers". Mark K;
the bits the handoff sets are confirmed by the boot tests of S01.3 (a wrong bit resets the
machine).

| Register | Bit | Name | Kernel sets it to | Where |
|---|---|---|---|---|
| CR0 | 0 | PE | 1 (firmware) | - |
| CR0 | 1 | MP | 1 | S01.7 |
| CR0 | 2 | EM | 0 | S01.7 |
| CR0 | 3 | TS | 0 (state is saved eagerly) | S01.7 |
| CR0 | 5 | NE | 1 | S01.7 |
| CR0 | 16 | WP | 1 | Handoff (S01.3) |
| CR0 | 18 | AM | 1 | S01.7 |
| CR0 | 29, 30 | NW, CD | 0 | Left as firmware set |
| CR0 | 31 | PG | 1 (firmware) | - |
| CR3 | [51:12] | Page-table root | Loader tables, then kernel tables | S01.3, S02.2 |
| CR3 | [11:0] | PCID when CR4.PCIDE is 1 | 0 until address space objects exist | S02.4 |
| CR4 | 5 | PAE | 1 (firmware) | - |
| CR4 | 6 | MCE | 1 after the machine-check handler exists | S01.8 |
| CR4 | 7 | PGE | 1 | S01.7 |
| CR4 | 9 | OSFXSR | 1 | S01.7 |
| CR4 | 10 | OSXMMEXCPT | 1 | S01.7 |
| CR4 | 11 | UMIP | 1 if present | S01.7 |
| CR4 | 12 | LA57 | Must be 0 at handoff; never changed | S01.3 |
| CR4 | 16 | FSGSBASE | 1 if present | S01.7 |
| CR4 | 17 | PCIDE | 0 in release 0.1; then 1 if present and allowed by errata | S02.4 |
| CR4 | 18 | OSXSAVE | 1 | S01.7 |
| CR4 | 20 | SMEP | 1 if present | S01.7 |
| CR4 | 21 | SMAP | 1 if present | S01.7 |
| XCR0 | 0, 1, 2 | x87, SSE, AVX | 1 | S01.7 |
| XCR0 | 5, 6, 7 | AVX-512 opmask, ZMM high halves, high ZMM | 1 if all three are supported | S01.7 |
| RFLAGS | 9 | IF | 0 whenever kernel code runs; 1 only across the halt of the idle loop and in user mode | S01.3, S03.2 |
| RFLAGS | 10 | DF | 0 whenever Zig code runs | Rule AM-10 |
| RFLAGS | 18 | AC | 0 always in kernel mode: no user-copy routines exist | S04.2 |
| RFLAGS | 12 to 14, 17 | IOPL, NT, VM | 0 | S04.2 |

CR0.MP, NE and CR4.OSFXSR, OSXMMEXCPT, OSXSAVE and XCR0 are set although the kernel itself
executes no floating-point or SIMD instruction: user threads do from release 0.4, and the
save area size is part of the thread object size.

## 6. Model-specific registers in use

Sources: SDM 4 "Model-Specific Registers"; APM 2 app. A "MSR Cross-Reference". Access is only
through `rdmsr` and `wrmsr` of `sys/amd64/cpufunc.zig`; numbers are members of the `Msr` enum in
`sys/amd64/specialreg.zig` (R-CPU-09). An MSR is read or written only when its gate holds.
Mark K unless noted.

| Number | Enum name | Manual name | Vendor | Gate | Use | First used |
|---|---|---|---|---|---|---|
| 0000_001BH | `apic_base` | IA32_APIC_BASE | both | CPUID 01H EDX[9] | Bit 8 BSP, bit 10 x2APIC enable, bit 11 APIC enable, [51:12] base | S03.2 |
| 0000_008BH | `ucode_rev` | IA32_BIOS_SIGN_ID; AMD patch level | both | Not under a hypervisor | Microcode revision (section 7) | S01.7 |
| 0000_00FEH | `mtrr_cap` | IA32_MTRRCAP | both | CPUID 01H EDX[12] | Read only, for the log | S02.2 |
| 0000_0277H | `pat` | IA32_PAT | both | CPUID 01H EDX[16] | Entry for write-combining | S02.2 |
| 0000_06E0H | `tsc_deadline` | IA32_TSC_DEADLINE | Intel, AMD if present | CPUID 01H ECX[24] | LAPIC timer | S03.3 |
| 0000_0800H to 0000_08FFH | `x2apic(reg)` | x2APIC registers | both | x2APIC mode on | LAPIC | S03.2 |
| 0000_0048H | `spec_ctrl` | IA32_SPEC_CTRL | both | CPUID bits of section 4 | Bit 0 IBRS, bit 1 STIBP, bit 2 SSBD | S10.1 |
| 0000_0049H | `pred_cmd` | IA32_PRED_CMD | both | CPUID bits of section 4 | Bit 0: write 1 for a predictor barrier (IBPB) | S10.1 |
| 0000_010AH | `arch_capabilities` | IA32_ARCH_CAPABILITIES | Intel | CPUID 07H.0 EDX[29] | Bit 0 RDCL_NO, bit 1 enhanced IBRS, bit 5 MDS_NO; further bits per S10.1 | S10.1 |
| C000_0080H | `efer` | IA32_EFER | both | Long mode | Bit 0 SCE, bit 8 LME, bit 10 LMA, bit 11 NXE | S01.3 (NXE), S04.2 (SCE) |
| C000_0081H | `star` | IA32_STAR | both | SYSCALL | Segment selectors for SYSCALL and SYSRET | S04.2 |
| C000_0082H | `lstar` | IA32_LSTAR | both | SYSCALL | 64-bit SYSCALL entry address | S04.2 |
| C000_0083H | `cstar` | IA32_CSTAR | both | SYSCALL | Compatibility entry: written as 0; unreachable, since no 32-bit code segment exists | S04.2 |
| C000_0084H | `sfmask` | IA32_FMASK | both | SYSCALL | RFLAGS bits cleared on SYSCALL | S04.2 |
| C000_0100H | `fs_base` | IA32_FS_BASE | both | Long mode | User thread pointer | S04.2 |
| C000_0101H | `gs_base` | IA32_GS_BASE | both | Long mode | Per-CPU pointer in kernel mode | S01.9 |
| C000_0102H | `kernel_gs_base` | IA32_KERNEL_GS_BASE | both | Long mode | Value SWAPGS exchanges | S04.2 |
| C000_0103H | `tsc_aux` | IA32_TSC_AUX | both | CPUID 8000_0001H EDX[27] | CPU number for RDTSCP | S03.4 |
| C001_1029H | `amd_de_cfg` | DE_CFG | AMD | Families 10H and later; not under a hypervisor | Bit 1: LFENCE serializing (section 8; V) | S03.3 |

Rules:

| # | Rule |
|---|---|
| 1 | A write to an MSR outside its gate is a programming error; `wrmsr` of a missing MSR raises a general-protection fault. |
| 2 | No access relies on catching the fault. Gates are decided from CPUID, the vendor and the hypervisor bit before the instruction runs. |
| 3 | Under a hypervisor (CPUID 01H ECX[31]) every row is still gated by its CPUID bit, as on hardware. In addition `ucode_rev` and `amd_de_cfg` are not accessed, and the microcode revision counts as unknown. |
| 4 | Reserved bits are preserved: read, change the named bits, write back. |

## 7. Vendor differences and the vendor interface

Common code never tests the vendor (R-CPU-07). It calls the hooks below through one table that
`identcpu.zig` selects from the vendor string. An unknown vendor gets the generic column and
one `warning` line.

| Hook | Intel (`cpu_intel.zig`) | AMD (`cpu_amd.zig`) | Generic | From |
|---|---|---|---|---|
| `microcode_revision` | Write 0 to MSR 8BH, execute CPUID leaf 01H, read MSR 8BH: revision is the high 32 bits (SDM 3A "Microcode Update Facilities"; K) | Read MSR 8BH: revision is the low 32 bits (K) | 0 | S01.7 |
| `fixup_features` | None | Reads leaves 8000_0008H EBX and 8000_0021H EAX into the record | None | S01.7 |
| `tsc_frequency` | Leaves 15H and 16H when present | None: always calibrated | None | S03.3 |
| `serialize_tsc` | LFENCE before RDTSC (SDM 2B "RDTSC"; K) | LFENCE, after the erratum entry made it serializing; MFENCE otherwise | MFENCE | S03.3 |
| `topology` | Leaf 1FH, else 0BH; leaf 1AH core type | Leaf 0BH, else 8000_001EH; family 15H compute units count as sibling pairs | Leaf 01H EBX | S03.5 |
| `mitigations` | From IA32_ARCH_CAPABILITIES | From leaves 8000_0008H and 8000_0021H | None | S10.1 |

Differences that common code must respect without a hook:

| Topic | Intel | AMD | Common code does |
|---|---|---|---|
| SYSCALL in compatibility mode | Not supported | Supported | Offers no 32-bit code segment, so no compatibility-mode entry can occur |
| SYSRET with a non-canonical return address | Faults in ring 0 | Faults in ring 3 | Returns through IRET when the address is not canonical (R-SYS-01) |
| x87 error pointers on save | Saved | Saved only if an exception is pending, unless leaf 8000_0008H EBX[2] | Applies the errata entry |
| TSC frequency | Enumerated on class A | Not enumerated | Always able to calibrate |
| 1 GiB pages, FSGSBASE, x2APIC, SMEP on the floor class | Present on C | Absent on D except 1 GiB pages | Tests the feature record |

## 8. Errata

The table `sys/amd64/errata.zig` holds one entry per row. An entry matches on vendor, family,
model range, stepping range and microcode revision, names its source, and says where its
action is applied. Matching entries are logged per CPU: `cpu0: erratum intel-pcid-invlpg`.
Entries are chosen by what the kernel's own code touches. Each row was
read in its source on 2026-10-11 unless marked K.

| ID | Matches | Problem | Action | Applied | Source |
|---|---|---|---|---|---|
| `intel-pcid-invlpg` | Intel family 6, models 97H, 9AH, BEH, B7H, BAH, BFH, any stepping, any microcode | INVLPG may leave global translations in the TLB when PCID is enabled | Clear PCID in the feature record: CR4.PCIDE stays 0 | `identcpu`, before `initcpu` | Intel specification updates, errata ADL063 and RPL042. Fixed microcode revisions (2EH, 42CH, 11H, 118H, 4117H, 2EH in model order) are known only through the Linux mailing list, so they are not relied on (AU-11). Model numbers K. |
| `amd-zen5-rdseed` | AMD family 1AH, any model, any microcode | RDSEED with a 16-bit or 32-bit operand can return 0 with the carry flag set | Clear RDSEED in the feature record | `identcpu` | AMD security bulletin AMD-SB-7055, CVE-2025-62626 |
| `amd-f17-xsaves` | AMD family 17H, any model | XSAVES may fail to save XMM registers | Clear XSAVES in the feature record; XSAVEC or XSAVE is used | `identcpu` | AMD erratum 1386, as described in the revision guides for family 17H |
| `amd-fxsave-leak` | AMD, any family, when leaf 8000_0008H EBX[2] is 0 | Save and restore skip the x87 error pointers unless an exception is pending, so one program's pointers can reach another | Set the flag `fxsave_leak`; the restore path first loads clean pointers | Flag in `identcpu`; action at S04.4 | AMD processor behaviour described with CVE-2006-1056; CPUID bit from APM 3 app. E (K) |
| `amd-lfence` | AMD families 10H and later, when leaf 8000_0021H EAX[2] is 0 | LFENCE does not serialize until MSR C001_1029H bit 1 is set | On hardware set the bit; under a hypervisor leave it and use MFENCE. The record says which instruction serializes | Flag in `identcpu`; MSR write at S03.3 | AMD white paper "Software Techniques for Managing Speculation on AMD Processors", 90343 |

Rules:

| # | Rule |
|---|---|
| 1 | A workaround that only clears a feature is applied before any code can use the feature. |
| 2 | An entry that cannot read the microcode revision (hypervisor) matches as if the revision were the oldest. |
| 3 | Every entry has a unit test with a recorded signature that must match and one that must not (R-CPU-08). |
| 4 | A new entry needs its vendor source in this table first. |

## 9. Emulator CPU models

Read from the emulator's model definitions (QEMU 8.2.2, `query-cpu-model-expansion`; mark E).
Software emulation removes x2APIC, PCID, INVPCID, TSC-deadline, XSAVEC and XSAVES from every
model (finding F-07).

| Model | Vendor, family, model, stepping | Stands for | Notable |
|---|---|---|---|
| `Haswell` | Intel, 6, 3CH, 1 | Class C | No 1 GiB pages, no SMAP, has SMEP, FSGSBASE, AVX2 |
| `Skylake-Client` | Intel, 6, 5EH, 3 | Mid-range Intel | SMAP, no 1 GiB pages |
| `Opteron_G5` | AMD, 15H, 02H, 0 | Class D | 1 GiB pages; no SMEP, SMAP, FSGSBASE, XSAVEOPT, AVX2 |
| `EPYC` | AMD, 17H, 01H, 2 | Zen | SMEP, SMAP, FSGSBASE, 1 GiB pages; matches `amd-f17-xsaves` |
| `max` | Reported at run time | Everything the emulator can do | UMIP, 5-level paging offered, FSRM |
| `qemu64` | AMD, 0FH, 6BH, 1 | Below the floor | Lacks SSSE3, SSE4.1, SSE4.2, POPCNT, XSAVE: the loader refuses it |
| `Opteron_G3` | AMD, 10H, 02H, 3 | Below the floor | Lacks SSSE3, SSE4.1, SSE4.2, XSAVE: the loader refuses it |
| `Haswell,-xsave` | As Haswell with XSAVE removed | Kernel refusal test | Passes the loader, refused by the kernel |

## 10. Platform devices the kernel drives

### 10.1 Serial port (16550)

Base I/O port `0x3F8` (COM1). Source: 16550 "Registers". Mark K; confirmed by every boot test,
which reads the console through this port.

| Offset | DLAB | Read | Write |
|---|---|---|---|
| 0 | 0 | Receiver buffer | Transmitter holding |
| 0 | 1 | Divisor low byte | Divisor low byte |
| 1 | 0 | Interrupt enable | Interrupt enable |
| 1 | 1 | Divisor high byte | Divisor high byte |
| 2 | - | Interrupt identification | FIFO control: bit 0 enable, bit 1 clear receiver, bit 2 clear transmitter |
| 3 | - | Line control | Line control: `0x03` is 8 data bits, no parity, 1 stop bit; bit 7 is DLAB |
| 4 | - | Modem control | Bit 0 DTR, bit 1 RTS, bit 3 OUT2 |
| 5 | - | Line status: bit 0 data ready, bit 5 transmitter holding empty | - |
| 7 | - | Scratch | Scratch |

| Topic | Rule |
|---|---|
| Speed | Divisor 1 gives 115200 baud from the 1.8432 MHz clock (115200 divided by the divisor). |
| Setup order | Interrupts off (offset 1 = 0); DLAB on; divisor; line control `0x03`; FIFO control `0x07`; modem control `0x03`. |
| Presence | Write `0x5A` then `0xA5` to the scratch register and read each back. A port that is not there reads `0xFF`. Absent means no serial console, not an error. |
| Transmit | Wait for line status bit 5 with a bounded number of polls, then write. If the bound is hit the byte is dropped and the port is marked dead, so a stuck port cannot hang the kernel. |
| Line ends | The console layer sends carriage return before line feed. |
