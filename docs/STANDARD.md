# Zethro Core Standard

Revision 4, 2026-10-29. Applies to every own file: the daemon, the command, the library,
the model gateway, profiles, tests, packaging. The Zethro kernel standard is the parent;
this file states what differs for a user-space supervisor on Linux.

| Check | Meaning |
|---|---|
| L | `tools/lint.zig`, part of `zig build check` |
| V | The consumer of the file validates it (`nft -c`, the profile schema, `dpkg-deb --build` with lintian) |
| T | A test fails |
| R | Review |

## 1. Language

| ID | Rule | Check |
|---|---|---|
| LG-01 | Zig 0.17.0 exactly, installed under `/opt/zig` by checksum, for the daemon, the command, the library and the model gateway. Binaries target x86-64-v3 (`-Dcpu=x86_64_v3`). | L |
| LG-02 | Dependencies outside the Zig standard library are only Debian 13 C libraries, linked dynamically, each named in the chapter that uses it with the package name and the reason: `libcurl4` for the gateway's provider calls, `libssl3` for TLS under `libcurl4`, `libseccomp2` for filters. The cell firewall is not linked: `libnftables` is GPL-2.0-only and cannot be linked into the Apache-2.0 Core, so `/usr/sbin/nft` (package `nftables`) is invoked as a subprocess with an argument vector (06-network, docs/dependencies.md). No vendored C, no patched C, no C source in this repository beyond what `zig translate-c` translates (Zig 0.17 replaces `@cImport` with the `translate-c` build step). | L |
| LG-03 | No shell in the product. No Python in the product. The only scripts are the package maintainer scripts Debian requires, under 30 lines, passing `shellcheck`. | L |
| LG-04 | No Makefile. `zig build` is the only entry point. A Zig version change or a new C library is its own increment with the matrix green before and after. | L |

## 2. Trust boundaries

| ID | Rule | Check |
|---|---|---|
| TB-01 | Code that holds a privilege (the cell builder) lives in its own executable, `zcore-worker`, started by the daemon with an argument vector, and drops `CAP_SYS_ADMIN` before it executes anything of the cell. | T |
| TB-02 | Every message on the daemon socket, every profile, every ledger segment and every gateway response is parsed into a typed struct by a validator that rejects unknown fields; nothing is used before validation. | L |
| TB-03 | Secrets are read from a file descriptor passed at start or from the host keyring; never from an argument, an environment variable or a profile. A test greps every log of a full run for the test secrets. | T |
| TB-04 | A cell's writable overlay and its ledger stream are owned by the daemon's user; the cell's processes cannot open them. | T |
| TB-05 | Escape tests (R-CELL-03) are in `tests/escape/`, one file per technique, each with the upstream reference that documented it. | T |

## 3. Zig code

The kernel standard's rules for layout, naming, errors, comments and tests apply (ZG, ER,
CM, TE sections), with these changes:

| ID | Rule | Check |
|---|---|---|
| ZC-01 | The standard library is used freely; the kernel's `lib` restriction does not apply. | - |
| ZC-02 | Every executable takes an explicit allocator at `main` and passes it down; no global allocator. | R |
| ZC-03 | Processes are started with argument vectors through `std.process`; never a shell string. | L |
| ZC-04 | Every path, host name, port, hash and version from a profile, the socket or the network is validated against an allow-list before use. | L |
| ZC-05 | Files are written to a temporary name in the same directory, synced, validated, then renamed over the target. | L |
| ZC-06 | A ledger segment is appended, synced and acknowledged in that order; a test kills the daemon between each step and verifies the invariant of R-ARCH-05. | T |
| ZC-07 | Kernel interfaces (Landlock, seccomp, cgroups, namespaces) are wrapped once in `src/daemon/linux/` with the kernel version and documentation reference in a comment; nothing else calls them directly. | L |

## 4. Profiles and tests

| ID | Rule | Check |
|---|---|---|
| PF-01 | A `cell.zon` profile has one comment per capability naming the reason and the requirement or chapter rule that allows it. | L |
| PF-02 | The three shipped profiles under `profiles/` are tested in the matrix on every commit. | T |
| PF-03 | An expectation file per matrix cell states the ledger entries a run must produce and the operations it must deny. | T |

## 5. Commits and increments

As the kernel repository: tests before code; subject `area: summary` with areas `build`,
`daemon`, `worker`, `zc`, `lib`, `zmodel`, `profiles`, `tests`, `pkg`, `docs`; body cites
requirement IDs; one increment per branch `dev/<increment>`.

## 6. Code style, binding for every own file

| ID | Rule | Check |
|---|---|---|
| CS-01 | Comments in the kernel manner: a header block per file stating purpose, the chapter rule it implements and its invariants; a doc comment per public function stating contract, failure modes and ownership of memory; inline comments explain why, never what the code already says. | R |
| CS-02 | Comments and identifiers are publicly agnostic: no person, machine name, path of a private host, date of a conversation, or reference to who wrote it. Only the repository, its documents and upstream references are cited. | L |
| CS-03 | OWASP secure coding on every line: allow-list validation of all external input, bounded buffers, no format strings from data, no shell interpretation, no secret in a log, every error handled or propagated, never swallowed. | R |
| CS-04 | Concise: a file is at most 400 lines and a function at most 60; one responsibility per file; no dead code, no speculative abstraction, no option nobody asked for. A longer file is split by responsibility, not by line count. | L |
| CS-05 | No boilerplate: no wrapper that forwards without adding a check, no getter for a public field, no comment that repeats the signature. | R |

## Revisions

| Rev | Date | Change |
|---|---|---|
| 4 | 2026-10-29 | LG-02: `zig translate-c` replaces `@cImport` (removed in Zig 0.17) |
| 3 | 2026-10-23 | LG-02: `libssl3` is for TLS only; ML-DSA-65 comes from the Zig standard library (requirements revision 4, D-12) |
| 2 | 2026-10-18 | The file is `docs/STANDARD.md`; the process is `docs/PROCESS.md` |
