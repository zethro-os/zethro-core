# 04 Build and test

Specification chapter 4. Revision 2, 2026-10-11. Depends on: 01-overview, 02-platform,
03-firmware.

How the artifacts are built, how the kernel image is laid out, and how every kind of test runs.
`docs/BUILD.md` is the user's guide to the same commands; this chapter is the contract.

## 1. Toolchain

| Item | Rule | Source |
|---|---|---|
| Compiler, assembler, linker, build system | Zig 0.17.0, exactly. `build.zig` compares the running compiler's version with this one and stops with `this tree needs Zig 0.17.0, found X` on any difference. | R-BLD-01 |
| Other tools to build | None. No make, no shell, no external assembler or linker, no image tool. | D-07, R-BLD-04 |
| Tools to test | QEMU 8.2 or newer (`qemu-system-x86_64`) and OVMF firmware files. Paths are build options. | R-BLD-04 |
| Tools to cross-check | `objdump`, `readelf`, `gdb`, filesystem and ISO readers when present. Never needed to build or to pass `check`. | Section 9 |
| Dependencies | `build.zig.zon` lists none. | D-05 |

## 2. Artifacts and targets

| Artifact | Target | Optimize | Notes |
|---|---|---|---|
| Loader `BOOTX64.EFI` | `x86_64-uefi-msvc`, baseline CPU | ReleaseSafe; Debug on request | PE32+, subsystem EFI application; entry symbol `EfiMain`, the function `efi_main` |
| Kernel `kernel` | `x86_64-freestanding-none`, CPU of section 2.1 | ReleaseSafe; Debug on request | ELF64 executable, linked by `sys/conf/ldscript.amd64` |
| User library, root task, test suites | `x86_64-freestanding-none`, CPU `x86_64_v2` | ReleaseSafe; Debug on request | ELF64 executables linked at `0x0000_0000_0040_0000`; user code may use SIMD, its state is saved per thread |
| Host tools | Native | ReleaseSafe | `boottest`, `klint`, `kloc`; image writers from S09.1 |
| Unit tests | Native | Debug | `lib`, loader parsers, tools; `kern` against `tests/hostmd` from S02.1 |

### 2.1 Kernel compile settings

Each row follows from a finding of the requirements specification (F-02 to F-05) or from a
decision.

| Setting | Value | Why |
|---|---|---|
| CPU features added | `cx16`, `popcnt`, `sahf` | x86-64-v2 integer instructions (D-14); the loader guarantees them (03-firmware sec. 6) |
| CPU features removed | `mmx`, `sse`, `sse2` | No SIMD in the kernel: user state is never clobbered and need not be saved on kernel entry |
| Floating point | `soft_float`; no float appears in kernel code (rule ZG-06) | Same |
| Code model | `kernel` | The image lives in the top 2 GiB; 32-bit sign-extended addresses |
| Red zone | Off | Interrupts push on the running stack |
| Backend | LLVM | The self-hosted backend cannot encode without SSE (F-04) |
| Runtime library | Bundled compiler_rt off; `sys/lib/string.zig` exports `memcpy`, `memset`, `memmove`, `memcmp`; `sys/amd64/support.S` provides the stack probe | F-03 |
| C sanitizer runtime | Off | F-03 |
| Stack probing | On | Guard pages work for large frames (F-03) |
| Stack protector | Off | Not available for freestanding code (F-05) |
| Frame pointers | Kept | Backtrace by frame-pointer walk (S01.6) |
| Position independence | Off; fixed link address | Address randomization is R-SEC-08 (2.0) |
| Runtime safety | On in ReleaseSafe and Debug | R-SEC-02 |
| Single binary | The same flags for every CPU class | D-14 |

After every kernel build the check of section 9 confirms: no SIMD instruction, no undefined
symbol, no segment both writable and executable.

## 3. Kernel image layout

Linker script `sys/conf/ldscript.amd64`. Every section is placed explicitly; anything not
named is an error or discarded. Segments are page aligned (4 KiB).

| Order | Segment (flags) | Sections | Content |
|---|---|---|---|
| 1 | PT_LOAD (R, X) | `.text` | Code, starting at `0xFFFF_FFFF_8000_0000` |
| 2 | PT_LOAD (R) | `.rodata` | Constants, strings, tables |
| 3 | PT_LOAD (R, W) | `.data`, `.bss` | Initialized data, then zero-filled data (memory size exceeds file size) |
| - | no segment | one page | Guard page: unmapped, so a boot stack overflow faults |
| 4 | PT_LOAD (R, W) | `.bootstack` | 64 KiB, zero-filled: stack of the boot CPU until it gets a guarded stack from boot memory (S02.2) |
| - | not loaded | `.symtab`, `.strtab`, debug sections | Kept in the file; debug sections removed from the staged copy (R-BLD-08) |
| - | discarded | `.comment`, `.eh_frame`, `.eh_frame_hdr`, `.note.*` except the stack note | Not used |

| Symbol | Meaning |
|---|---|
| `kernel_entry` | Entry point (`e_entry`), in `sys/amd64/locore.S` |
| `__kernel_start`, `__kernel_end` | First byte and one past the last byte of the loaded image |
| `__text_start`, `__text_end` | Bounds of `.text`; likewise `__rodata_*`, `__data_*`, `__bss_*` |
| `__bootstack_bottom`, `__bootstack_top` | Bounds of the boot stack; the guard page lies just below the bottom |

Rules: the entry is `kernel_entry`; no segment is writable and executable; `.bss` and
`.bootstack` occupy no file space; the loader zeroes them (03-firmware sec. 5); the image must
fit in `0xFFFF_FFFF_8000_0000` to `0xFFFF_FFFF_C000_0000`.

## 4. Build output

| Path under `zig-out/` | Content | From |
|---|---|---|
| `esp/EFI/BOOT/BOOTX64.EFI` | Loader | S01.1 |
| `esp/boot/loader.conf` | Loader configuration | S01.2 |
| `esp/boot/kernel` | Kernel: symbols kept, debug sections removed | S01.3 |
| `esp/boot/root` | Root task. Until release 2.0 this is the test root task of `user/root` | S04.2 |
| `kernel.debug` | Kernel with debug sections, for the debugger | S01.6 |
| `bin/` | Host tools | S01.1 |
| `test/` | Logs of boot tests | S01.1 |
| `*.img`, `*.iso`, `SHA256SUMS` | Media | S09.1 |

`zig-out/esp` is a complete EFI system partition tree: copied to a FAT32 USB stick it boots a
real machine.

## 5. Commands and options

| Command | Does |
|---|---|
| `zig build` | Builds loader, kernel and tools; stages `zig-out/esp` |
| `zig build run` | Boots the staged tree in QEMU; serial console on the terminal |
| `zig build test` | Host unit tests |
| `zig build check` | `zig fmt --check`, lint, kernel size count, host unit tests, quick boot matrix (section 8) |
| `zig build iso`, `usb` | Boot media (S09.1) |
| `zig build docs` | The kernel interface manual, written to `zig-out/docs/` from `sys/abi` by `tools/ifdoc.zig`; the same tool checks that every number in 12-syscalls equals its definition (S09.4) |

| Option | Values | Default | Applies to |
|---|---|---|---|
| `-Dconfig=` | `GENERIC`, `DEBUG` | `GENERIC` | Kernel configuration for `zig build` and `run` |
| `-Doptimize=` | `ReleaseSafe`, `Debug` | `ReleaseSafe` | Loader and kernel |
| `-Dqemu=` | Path of `qemu-system-x86_64` | Looked up in `PATH` | `run`, `check` |
| `-Dovmf-code=`, `-Dovmf-vars=` | Paths of the firmware image and its variable store template | `/usr/share/OVMF/OVMF_CODE_4M.fd`, `/usr/share/OVMF/OVMF_VARS_4M.fd` | `run`, `check` |
| `-Dcpu=`, `-Dsmp=`, `-Dmem=` | Emulated CPU model, CPU count, memory | `max`, `4`, `1G` | `run` |
| `-Dgdb` | Start halted with the debugger port open | off | `run` (R-BLD-10) |
| `-Dgdb-port=` | TCP port, bound to 127.0.0.1 only | `1234` | `run` with `-Dgdb` |

`check` ignores `-Dconfig`, `-Doptimize`, `-Dcpu`, `-Dsmp` and `-Dmem`: it builds and boots what
the matrix says.

## 6. Kinds of test

| Kind | What | Where it lives | Runs in |
|---|---|---|---|
| Unit (U) | Pure logic and MI code on the host | `test` blocks beside the code | `zig build test` |
| Fuzz (F) | Parsers fed random and mutated input for a fixed number of rounds from a fixed seed, so a failure repeats | `test` blocks named `fuzz ...` | `zig build test` |
| Boot (T) | The staged tree boots in the emulator; the serial log is checked | `tests/boot/*.expect` | `zig build check` |
| Negative (N) | A boot or unit test with a forced fault or corrupt input; the expected refusal or panic is the pass | Same places | Same |
| Self-test | Code inside the kernel that exercises what cannot be reached from user mode yet or at all: page tables, untyped memory, timers, messages between processors. Each prints `selftest: name ok`. | Registered with `sys/kern/selftest.zig` (S02.1) | Boot tests of the DEBUG configuration |
| User-mode suite | The test root task runs suites that exercise every kernel call and object method, with a negative case for every error code. Each prints `test: name ok`; a failure prints `test: name: error: reason`. | `user/tests/` (from S04.2) | Boot tests |
| Benchmark (B) | The test root task measures the budgets of 01-overview sec. 5 and prints `bench: name value unit` | `user/tests/bench.zig` (S05.5) | Boot tests on hardware; in the emulator only for function, not for numbers |
| Model (M) | TLA+ models checked with the TLC model checker | `docs/models/` (from S04.1) | Dedicated machine; not part of `check` |
| Matrix | The boot tests over CPU models, CPU counts, memory sizes, configurations, modes | Section 8 | `check` (quick), nightly (full) |
| Hardware (H) | Checklist on the reference machines | `docs/HARDWARE.md` (S09.4) | By hand |
| Cross-check (X) | An independent tool confirms a property of an artifact | Section 9 | Each increment, nightly |

Tiers: E is the emulator in software mode, everywhere; V is hardware
virtualization on the dedicated machine; H is bare metal. A path only V and H can run also has
unit tests with recorded data.

## 7. Boot test runner

`tools/boottest.zig`. One run: one emulator, one expectation file, one verdict.

### 7.1 Emulator command

Built as an argument vector; no shell is involved (SC-05). Confirmed on the rig (E).

| Arguments | Purpose |
|---|---|
| `-machine q35` | Chipset with PCI Express, as real machines have |
| `-accel tcg` (tier E) or `-accel kvm` with `-cpu host` (tier V) | Tier |
| `-cpu <model>`, `-smp <n>`, `-m <size>` | Matrix cell |
| `-drive if=pflash,format=raw,readonly=on,file=<firmware code>` | Firmware |
| `-drive if=pflash,format=raw,file=<private copy of the variable store>` | Each run gets its own copy under `zig-out/test/`, so runs do not affect each other |
| `-drive format=raw,file=fat:rw:<copy of the staged tree>` | The ESP, presented from a directory; each run uses its own copy |
| `-serial file:<work>/<test>.raw` | The serial console goes to a file that the runner follows; emulator messages go to `<test>.qemu.txt` |
| `-display none`, `-monitor none`, `-net none` | Nothing else is exposed |
| `-machine q35,<option>` | Only for a test with a `machine` directive |
| `-device VGA`, `-qmp unix:<work>/<test>.qmp,server=on,wait=off` | Only for a test with a `screendump` directive: the runner asks for the dump over this socket |
| `-device qemu-xhci -device usb-storage,drive=<id>` or `-cdrom <image>` in place of the directory drive | When the runner is given `--boot usb` or `--boot cdrom` with `--image` (S09.1) |
| `-no-reboot` | A reset ends the emulator, so a triple fault ends the test at once |

### 7.2 Expectation file

Text, ASCII, one directive per line. `#` starts a comment line.

| Directive | Meaning |
|---|---|
| `expect TEXT` | A log line containing TEXT must appear after the line that satisfied the previous `expect` |
| `end TEXT` | As `expect`; when it is satisfied the runner stops the emulator and the test ends |
| `forbid TEXT` | No log line may contain TEXT |
| `allow TEXT` | A line containing TEXT is exempt from all `forbid` rules, built-in ones included |
| `timeout N` | Seconds until the run fails; default 60, at most 600 |
| `cmdline TEXT` | Kernel command line of this test: the runner writes it as the `cmdline` key of `loader.conf` in the test's private copy of the boot tree. Bytes 0x20 to 0x7E. |
| `loader KEY=VALUE` | A further line for that `loader.conf`; only keys of 03-firmware sec. 4.1 |
| `machine OPTION` | One machine option from the fixed list `hpet=off`, `pit=off` |
| `display WIDTHxHEIGHT` | Gives the emulated machine a display of that size; without it there is none |
| `screendump` | After the `end` line is seen the runner takes a screen dump into `<test>.ppm`. The test fails unless the dump has the size of the `display` directive and more than one colour. What the picture shows is judged by a person. |

| Rule | Detail |
|---|---|
| Matching | Plain substring, case sensitive. No patterns: the runner contains no pattern engine to attack or to get wrong. TEXT runs to the end of the line; leading and trailing blanks are dropped. |
| Lines | The log is split at line feeds; carriage returns are dropped; terminal escape sequences and every byte outside 0x20 to 0x7E are shown as `\xNN` before matching and in reports (SC-04). |
| Built-in forbids | `panic:`, `warning:`, `error:`, `boot refused:`. A test that wants one of them says `allow`. |
| Pass | Every `expect` and the `end` were satisfied in order, no forbidden line appeared, and the time limit held. |
| Fail | Anything else: time limit, emulator ended early, forbidden line, emulator could not start. |
| Without `end` | The run lasts until the emulator ends by itself; then the same conditions decide. |
| Limits | File at most 64 KiB, at most 256 directives, TEXT at most 200 bytes; the log is cut at 4 MiB. |

### 7.3 Report and exit status

One line per run when it passes; on failure the reason, the first unsatisfied directive and the
last 40 log lines. The whole log is always written to `zig-out/test/<test>.log`.

| Exit status | Meaning |
|---|---|
| 0 | Passed |
| 1 | Failed |
| 2 | Could not run: emulator or firmware not found, bad expectation file. Never reported as passed or skipped. |

## 8. Matrix

Axes (R-QA-02):

| Axis | Values |
|---|---|
| CPU model | `max`, `Haswell`, `Skylake-Client`, `Opteron_G5`, `EPYC`; refusal tests `qemu64`, `Opteron_G3`, `Haswell,-xsave` |
| CPUs | 1, 2, 4, 8, 16 |
| Memory | 128 MiB, 256 MiB, 1 GiB, 6 GiB |
| Configuration | GENERIC, DEBUG |
| Optimize | ReleaseSafe, Debug |
| Timer variants (from S03.3) | default, `hpet=off`, `pit=off` |

Quick matrix, run by `check`. Six cells that contain every value of the four
quick axes and every pair of values:

| Cell | CPU model | CPUs | Configuration | Optimize |
|---|---|---|---|---|
| 1 | `max` | 4 | GENERIC | ReleaseSafe |
| 2 | `max` | 1 | DEBUG | Debug |
| 3 | `Haswell` | 1 | GENERIC | ReleaseSafe |
| 4 | `Haswell` | 4 | DEBUG | Debug |
| 5 | `Opteron_G5` | 4 | GENERIC | Debug |
| 6 | `Opteron_G5` | 1 | DEBUG | ReleaseSafe |

Memory is 256 MiB in the quick matrix. Negative tests named by an increment run once, in cell 2
unless they need another. The full matrix (all axes crossed, plus tier V) runs nightly on the
dedicated machine from S09.3.

## 9. Image checks

| Property | In `check` | Cross-check (X) |
|---|---|---|
| No segment both writable and executable; segments inside the kernel window; entry in an executable segment | The loader's own ELF validation runs on the built kernel and root task as a unit test (S01.3, S04.2) | `readelf -lW` |
| No undefined symbol | The link fails | `readelf -sW` shows no `UND` entry besides the null symbol |
| No SIMD or x87 instruction | The target has those features off, so the compiler cannot emit them; assembly is covered by rule AM-08 | `objdump -d` searched for register names `xmm`, `ymm`, `zmm`, `mm0` to `mm7`, `st(` |
| Loader is a PE32+ EFI application | Unit test on the header: machine `8664`, optional header magic `20B`, subsystem 10 (S01.1) | `objdump -p` |
| Same source, same bytes | Two builds compared (S09.2, R-BLD-07) | `sha256sum` |
| Kernel size within 20,000 lines (R-ARCH-03) | `tools/kloc.zig` counts non-blank, non-comment lines of `.zig` and `.S` files under `sys/`, test blocks excluded, and fails above the limit; the count is printed (S01.3) | - |

## 10. Debugging

| Step | Command |
|---|---|
| Start halted | `zig build run -Dgdb` (the emulator waits; port 127.0.0.1:1234) |
| Attach | `gdb zig-out/kernel.debug -ex "target remote 127.0.0.1:1234"` |
| Before the kernel has its own tables | Breakpoints on kernel symbols work once the loader has switched page tables; `hbreak kernel_entry` stops at the first kernel instruction |
| Log only | `zig build run` prints the serial console; the same text is in `zig-out/test/*.log` for tests |

The debugger port is bound to the loopback address only (SC-10).

## 11. Checks before merge and nightly

| When | What | Where |
|---|---|---|
| Every increment | `zig build check`; the cross-checks of section 9 that the host can run; the negative tests the increment names | Where the increment is developed |
| Before merge | `zig build check` | Dedicated machine (R-QA-07) |
| Nightly, from S09.3 | Full matrix, tiers E and V; result written to a dated report file | Dedicated machine |
| Per release | Hardware checklist | Reference machines (R-QA-06) |
