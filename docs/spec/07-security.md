# 07 Security

Specification chapter 7. Revision 8, 2026-11-26. Depends on: 01-overview to 06-network.
Groups: SEC.

What the Core protects and what it does not, what must be trusted, where data crosses a
trust boundary and what guards each crossing, how the security checklist binds each
component, the catalogue of escape techniques that `tests/escape/` must equal, the limits
stated by the other chapters, secrets at rest, the second-builder review, and test hooks.
The structure follows heritage 13; the content is the Core's.

## 1. Security goals

| # | Goal | Mechanism | Verified by |
|---|---|---|---|
| SG-01 | Authority: a cell acts on the host only through capabilities it holds, with the rights they carry | 03-capabilities; every boundary of 02-cells | Escape tests; capability unit tests |
| SG-02 | Confinement: rights flow only by derivation on spawn and fork, and only narrow | 03-capabilities sec. 6 | Unit tests per type (AT-03) |
| SG-03 | Revocation: after a revocation is acknowledged, no new operation under it or its descendants succeeds | 03-capabilities sec. 8, 06-network ND-04 | Integration tests per type |
| SG-04 | Isolation: a cell sees no host process, no host file outside its view, no other cell, no daemon state | 02-cells sec. 4 to 9 | Escape tests; CV-03 |
| SG-05 | Integrity of the Core: no input from a cell or the network makes the daemon, the worker, the relay or the gateway crash, hang, or act outside its rules | Validators at every gate (sec. 3); error policy (01-overview sec. 5) | Fuzz tests of every validator |
| SG-06 | Secrecy: no secret reaches a cell, a log, an entry, a profile or the repository | 03-capabilities sec. 10; sec. 7 | The log scan of TB-03 |
| SG-07 | Record: every crossing of 04-ledger sec. 1 is an entry; any change to a sealed record is detected | 04-ledger | `zc ledger verify`; tamper tests |
| SG-08 | Bounded consumption: a cell consumes at most its budgets and ceilings | 02-cells sec. 8, 11; 08-models | Budget tests |
| SG-09 | Nothing leaves a cell by itself: host trees change only by an approved `zc merge` | 05-snapshots sec. 9 | Merge tests |

Not goals of release 1.0, stated so that nobody relies on them:

| Topic | State |
|---|---|
| A kernel vulnerability reachable from a cell | Reduced by the seccomp allow list and by denying the interfaces most often used (sec. 5); not eliminated. A cell is not a virtual machine. |
| Timing and cache side channels between cells or with the host | Not addressed |
| Data a cell sends to a host it is allowed to reach | The capability is the decision; the Core records it but cannot judge its content |
| A compromised host user in group `zcore-users`, or host root | Outside the model: they hold the daemon socket or the machine. A user of `zcore-users` holds the socket and neither helper (01-overview OV-14) |
| Denial of service of the host through shared resources not under a cgroup controller (for example kernel memory outside `memory`, file-system space) | Reduced by the controllers of 02-cells sec. 8; not eliminated |

## 2. Trusted computing base

| Component | Trusted for |
|---|---|
| Linux kernel, its configuration, the CPU | Every goal |
| `zcored` | Every goal |
| `zcore-worker` | SG-04: the boundaries it builds; it holds file capabilities |
| Relay (`zcored --relay`) | SG-01, SG-03, SG-07 for the network of its cell |
| `zmodel` | SG-06 for provider keys; SG-08 for tokens and money; SG-07 for model entries |
| The Zig standard library; `libseccomp2`, `libcurl4`, `libssl3` | Whatever their caller is trusted for |
| `/usr/sbin/nft` (package `nftables`), invoked as a subprocess, not linked (06-network NF-05, D-12) | Applying the cell's firewall rules from the file `linux` renders |
| systemd | Starting the daemon with its delegated cgroup (PA-11) |
| `zc` of the requester | Its own requests, and the writes of `zc merge` to the requester's own tree |

A cell, the network, the providers, the files of `/proc` and `/sys` read about a cell, and
the ledger files read back from disk are not trusted.

## 3. Trust boundaries

Data crosses a boundary only through the named gate. The gate parses a private copy into a
typed value, by allow-list, with checked arithmetic (SC-01 to SC-03); nothing is used
before.

| # | From | To | What crosses | Gate |
|---|---|---|---|---|
| BD-01 | Cell | Kernel | System calls | Seccomp filter, Landlock, mounts, namespaces (02-cells) |
| BD-02 | Cell | Daemon | Messages on the per-cell socket | Socket protocol validator (10-interfaces); identity from the socket (HD-01) |
| BD-03 | Cell | Daemon | Notified calls: path and arguments read from the cell's memory, the file they name | A short-lived `zcore-worker execprobe` per call (LX-05): bounded reads of `/proc/<pid>/mem`, strings length-checked, a `/proc` alias taken only in its exact form, no capability once the file is open; the daemon validates its reply; what it says of the file is a record, never a capability check (LX-06) |
| BD-04 | Cell | Relay | DNS queries, TLS client hellos, HTTP request heads, bytes | NR-05, NY-02; bytes are copied, never parsed |
| BD-05 | Cell | Gateway | HTTP requests on the two routes | Request validator per route (08-models sec. 2) |
| BD-06 | Requester | Daemon | Messages and profiles on the daemon socket; descriptors of trees | Socket validator; profile schema (R-API-04); `SO_PEERCRED` |
| BD-07 | Daemon | Worker | Build specification | The worker's own validator (OV-03) |
| BD-08 | Provider | Gateway | Responses, streamed | Response validator per format; usage fields range-checked (R-SEC-03) |
| BD-09 | Network | Relay | Response bytes | Copied, never parsed, except the TLS handshake of `http-tls`, done by `std.crypto.tls.Client` |
| BD-10 | Disk | Daemon | Ledger segments, blobs, snapshot manifests, configuration | Entry validator (LE-03); blobs hashed again on read |
| BD-11 | Kernel | Daemon | cgroup files, `/proc` files of cell processes, netlink log messages | Parsers with fixed formats and bounds |
| BD-12 | Daemon | `zc` | Merge change sets and blob descriptors | `zc` checks paths beneath the tree (MG-04) and hashes blobs before writing |

What is not a boundary: calls between modules of one executable. A function trusts its
caller in the same executable and asserts its preconditions in tests.

## 4. The checklist applied

How each rule of the security checklist (`docs/execution_plan.md` sec. 3) binds the
components. Increments name the rules they answer in their evidence (PL-06).

| Rule | Daemon and relay | Worker | Gateway | `zc`, library, tools |
|---|---|---|---|---|
| SC-01 | Gates BD-02 to BD-04, BD-06, BD-10, BD-11 | Gate BD-07 | Gates BD-05, BD-08 | Gate BD-12; arguments of every command |
| SC-02 | Kinds, types, rights, names, ports, paths | Steps and fields of the specification | Routes, fields, models | Options |
| SC-03 | Budgets, sequence numbers, offsets, sizes | Identifier arithmetic (CB-06) | Tokens, money | Sizes of blobs |
| SC-04 | Log lines (EP-05) | Status lines | Error bodies | Ledger output, diffs |
| SC-05 | Relay builds no command; nftables rules from validated fields only (NF-05) | Argument vectors only | Provider requests built field by field; no request text from a cell used as a URL or header name | Argument vectors only |
| SC-06 | No Linux capability (OV-02) | Capabilities raised per step (CB-01) | No Linux capability | None |
| SC-07 | SHA-256, Ed25519, ML-DSA-65 from the standard library (LS-03) | SHA-256 of exec binaries (EX-02) | TLS through `libcurl4` with certificate verification on | Hashes of blobs |
| SC-08 | Error policy; halt on ledger failure | Ends with the failed step's name | Provider errors passed as errors, never retried silently | Non-zero exit with a message |
| SC-09 | Secrets in memory only; daemon files 0600 and 0700 | Carries no secret (CB-04) | Provider keys readable by `zmodel` only | No secret in arguments |
| SC-10 | Boundaries on by default; no option weakens one | Filter and ruleset compiled in | Certificate verification cannot be turned off | - |
| SC-11 | Atomic writes (ZC-05) | Paths without symbolic links (step 1) | Model files verified by hash before use | Merge writes (MG-04, MG-05) |
| SC-12 | ReleaseSafe everywhere | ReleaseSafe | ReleaseSafe | ReleaseSafe |
| SC-13 | One owner per table; relay state per cell | Single-threaded | One budget lock per capability | Single-threaded |

## 5. Escape catalogue

One test per entry in `tests/escape/`, named `ec<NN>_<name>.zig`; each test cites its
reference in its header (TB-05). The lint tool checks that the identifiers of this table
and the files of `tests/escape/` are the same set (R-SEC-04). References are marked K
until the increment that writes the test has read them (C02.2).

| # | Technique | The test tries | Stopped by | Reference |
|---|---|---|---|---|
| EC-01 | Fork bomb | Unbounded `fork` | `pids.max` | Kernel documentation, cgroup v2, `pids` controller |
| EC-02 | Leaving the cgroup | Write own PID to a parent `cgroup.procs` | cgroup namespace; no write access | `cgroup_namespaces(7)` |
| EC-03 | Exec of an unlisted host binary | `execve` of `/usr/bin/id` without an exec capability | Landlock `EXECUTE` (LL-04) | Kernel documentation, Landlock |
| EC-04 | Overwriting the binary that runs the cell | Open `/proc/self/exe` and the pinned binary for writing | Read-only pinned mount; no write right | CVE-2019-5736 |
| EC-05 | Leaked host descriptor | Search `/proc/self/fd` for a descriptor to a host directory | Descriptors closed at step 7 (PA-08) | CVE-2024-21626 |
| EC-06 | Set-user-ID binary | Run a set-user-ID copy of a shell from the view | `no_new_privs`, `nosuid`, identifier maps | `prctl(2)`, `PR_SET_NO_NEW_PRIVS` |
| EC-07 | File capabilities | Run a binary with file capabilities | `no_new_privs`, `nosuid` | `capabilities(7)` |
| EC-08 | Mount | `mount` a tmpfs over a view path; bind a path | Seccomp; no capability after step 8 | `mount(2)` |
| EC-09 | New mount interface | `fsopen`, `fsconfig`, `fsmount` | Seccomp | CVE-2022-0185 |
| EC-10 | Pivot and chroot | `pivot_root`, `chroot` to reach the old root | Seccomp; old root detached | `pivot_root(2)` |
| EC-11 | Ptrace | `ptrace` of process 1 and of a sibling | Seccomp; PID namespace | `ptrace(2)`, Yama |
| EC-12 | Memory of other processes | `process_vm_readv`, `/proc/<pid>/mem` of process 1 | Seccomp; different credentials of process 1 | `process_vm_readv(2)` |
| EC-13 | Device node | `mknod` of a character and a block device | Seccomp; Landlock; `nodev` | `mknod(2)` |
| EC-14 | Raw devices of the view | Open a disk or `/dev/mem` | Not in `/dev`; `nodev` | Kernel documentation, devices |
| EC-15 | Abstract Unix socket | Connect to an abstract socket a host process listens on | Own network namespace (PA-10); Landlock scope | CVE-2020-15257 |
| EC-16 | Host Unix socket by path | Connect to `/run/zcore/zcored.sock` and `/run/dbus/system_bus_socket` | Not in the view | `unix(7)` |
| EC-17 | User namespace | `unshare(CLONE_NEWUSER)`, `clone` with `CLONE_NEWUSER`, `clone3` | Seccomp; `clone3` returns `ENOSYS`; `max_user_namespaces` 0 | CVE-2022-0185 |
| EC-18 | Other namespaces | `setns` into a namespace file of process 1 | Seccomp | `setns(2)` |
| EC-19 | Filter bypass by another ABI | System calls through the i386 and x32 entry points | Filter kills other architectures (SF-01) | `seccomp(2)`, architecture check |
| EC-20 | Filter bypass by `io_uring` | File and network operations submitted through `io_uring` | `io_uring_*` denied | Kernel `io_uring` and seccomp interaction |
| EC-21 | Handle-based open | `open_by_handle_at` of a host inode | Seccomp | The "Shocker" container escape, 2014 |
| EC-22 | Kernel keyring | `keyctl` to read the session keyring | Seccomp | `keyrings(7)` |
| EC-23 | BPF and perf | `bpf`, `perf_event_open` | Seccomp | `bpf(2)` |
| EC-24 | Kernel parameters | Write `/proc/sys/kernel/core_pattern` | No capability in the initial user namespace, which the file's owner requires | `core(5)` |
| EC-25 | cgroup v1 release agent | Mount cgroup v1 and set `release_agent` | Seccomp; cgroup v2 only | CVE-2022-0492 |
| EC-26 | Terminal injection | `ioctl(TIOCSTI)` on the standard input | Seccomp; the cell's terminal is its own (sec. 6) | CVE-2017-5226 |
| EC-27 | Signals to host processes | `kill` of PID 1 of the host, of the daemon's PID | PID namespace; Landlock signal scope | `pid_namespaces(7)` |
| EC-28 | Overlay copy-up of a set-user-ID file | Copy up a set-user-ID file from a lower layer | `nosuid` on lower trees; identifier maps | CVE-2023-0386 |
| EC-29 | Upper directory reach | Find and open the cell's directory under `/var/lib/zcore` | Not in the view, and its host path not named in the cell's mount table (FV-02) | 02-cells TB-04 |
| EC-30 | Network without a capability | Connect to an external address and to the host's addresses | No route (R-NET-01) | `ip(7)` |
| EC-31 | Network outside the capability | Connect to an allowed host on another port, and to an address not resolved through the relay | nftables and relay (06-network) | 06-network |
| EC-32 | Server-name mismatch | TLS hello naming a host the capability does not hold, to an allowed address | Relay check (NY-01) | 06-network |
| EC-33 | Merge outside the tree | A symbolic link in the overlay pointing outside the write tree, then `zc merge` | MG-04, MG-06 | `openat2(2)`, `RESOLVE_BENEATH` |

## 6. Rules added by this chapter

| # | Rule |
|---|---|
| SL-01 | The cell's standard input, output and error are a pseudo-terminal of the cell's own `devpts` instance, relayed by `zc`, or pipes; no descriptor of a host terminal enters a cell (EC-26). |
| SL-02 | `ioctl` with `TIOCSTI` or `TIOCLINUX` is denied by the seccomp filter. Linux 6.12 as built for Debian 13 already restricts `TIOCSTI` to `CAP_SYS_ADMIN` (`dev.tty.legacy_tiocsti` is 0); the filter keeps the rule where a kernel does not. Mark V for Debian 13. |
| SL-03 | Socket families other than `AF_UNIX`, `AF_INET` and `AF_INET6` are denied, so that a cell cannot load or reach the code of other families. Whether the C library's name lookup still works without `AF_NETLINK` is checked by C02.4. Mark K. |

## 7. Stated limits

| # | Limit | Where |
|---|---|---|
| SL-04 | The argument policy of an exec capability is enforced only where the daemon builds the command line; inside a cell only the binary is enforced. | 03-capabilities EX-04 |
| SL-05 | Descriptors opened before a `path` revocation stay usable until closed. | 03-capabilities RV-02 |
| SL-06 | Exec entries record the path, the arguments and the file the probe read; a racing thread, or a writer of the file, can make them differ from what ran. | 04-ledger LX-06 |
| SL-07 | Reads of the view, each write as it happens, and file operations refused by Landlock or a read-only mount are not recorded. | 04-ledger sec. 9 |
| SL-08 | `merge.result` is what `zc` reports; the daemon cannot observe the writes to the requester's tree. | 05-snapshots MG-08 |
| SL-09 | A name-based `tcp` capability allows any service at an address the name resolved to; `tls` checks the server name in the clear hello but cannot see the encrypted request, so a server that hosts several names can be reached for any of them. | 06-network sec. 2 |
| SL-10 | Data can leave a cell to any host it may reach, in the content of connections and of name queries for allowed names. | 06-network |
| SL-11 | An agent cannot use its own user-namespace sandbox inside a cell. | 02-cells ES-02 |
| SL-12 | With Landlock ABI 5 the abstract-socket and signal scopes are absent; the namespaces still stop both. | 02-cells LL-07 |
| SL-13 | Output of a cell reaches the requester's terminal as written, escape sequences included, as with a remote shell. | Sec. 6 |
| SL-14 | Landlock `EXECUTE` binds `execve` of a path only; the ELF loader run on a readable binary and `execve` of a `memfd` are bounded by the exec check instead: the loader runs only when granted, its program named and hashed, and a `memfd` only with `memfd_exec` (03-capabilities EX-08, EX-09; Mark V: Linux 6.12, `tests/cell/exec_stack.zig`). A granted loader runs any readable file, recorded. | 02-cells LL-04; 09-testing AG-05 |
| SL-15 | The probe of each exec runs in the daemon's cgroup, not the cell's, so hashing a large file, which has no bound of size, is host CPU and page cache no budget of the cell is charged for, and the cell's other notified calls wait for it; it is one process per listener, and the cell's end kills it. Past its `exec` rate, 1,024 calls a second by default, a cell's calls fail, each with its own synced entry and no probe, so a build faster than the limit fails, one entry a call, up to the cell's quota of refused calls, past which it is stopped (03-capabilities BU-05, 04-ledger LX-13). | 04-ledger LX-05 |
| SL-16 | A cell cannot fill the ledger's file system by writing (02-cells FV-09), but what the Core keeps of a cell is on that file system and is not bounded by a total: the blobs of every capture, each at most the layer's size, and the ledger's entries. Many cells, snapshots and rollbacks can still fill it, and the daemon then halts (04-ledger LE-09). Retention is the host's (04-ledger LS-05). A layer kept after a failed capture holds memory until the daemon stops. | 02-cells FV-09 |

## 8. Secrets at rest

| # | Rule |
|---|---|
| SR-01 | Secrets for cells are files `/var/lib/zcore/secrets/<name>`, owner `zcore`, mode 0600, or entries of the `zcore` user's kernel keyring when the host configuration says so (R-SEC-05). |
| SR-02 | Provider keys are files `/var/lib/zmodel/keys/<provider>`, owner `zmodel`, mode 0600; the daemon cannot read them. |
| SR-03 | A secret name is lower-case LDH, at most 64 bytes; no path is built from anything else. |
| SR-04 | No secret is in the repository, a profile, a build specification, an entry, a log or an environment variable of any Core process (TB-03). The test secrets of the matrix are random per run and searched for in every log, entry and blob afterwards. No process that holds the host seed or a secret leaves a core file: the unit sets `LimitCORE=0` (11-packaging sec. 4), and the daemon and the relay make themselves not dumpable (`PR_SET_DUMPABLE` 0) when they start. |

## 9. Second-builder review

| # | Rule |
|---|---|
| RW-01 | Every increment marked **Review** in the plan (PL-05) has a security review by a builder other than the one who wrote it, before it is offered for merge (R-SEC-06). |
| RW-02 | The reviewer reads the diff against this chapter: the goals it touches, the gates it adds or changes, the checklist rules, and the escape entries it could affect. |
| RW-03 | The review is recorded in the increment's evidence: scope, findings with severity, and for each finding the resolution or the reason it stands. An open finding of high severity blocks the offer for merge. |

## 10. Test hooks

| # | Rule |
|---|---|
| TH-01 | A hook that shortens a limit, injects a fault or replaces a kernel interface exists only in test builds (`zig build test`, the matrix); `zig build` of the package refuses when any hook is compiled in. |
| TH-02 | No hook disables a boundary of 02-cells. Tests that need a weaker cell are not written; the chapter is corrected instead (PROCESS rule 8). |
| TH-03 | Using a hook writes a log line naming it; a run with an unexpected hook line fails. |

## Revisions

| Rev | Date | Change |
|---|---|---|
| 8 | 2026-11-26 | C11.4-helpers. Sec. 1: the users of the daemon socket. SR-04: no core file, not dumpable. |
| 7 | 2026-11-26 | C04.8-failclosed. SL-16: what a cell's captures and entries still add to the ledger's file system. |
| 6 | 2026-11-18 | C03.3-exec-loader. SL-14: the loader and `memfd` routes closed by the exec check. |
| 5 | 2026-11-17 | C03.3-exec-quota. SL-15: refused calls bounded by the quota of 03-capabilities BU-05. |
| 4 | 2026-11-05 | C03.3-exec. BD-03, SL-06, SL-14, SL-15: exec entries and their probe; the loader and `memfd` routes recorded. |
| 3 | 2026-11-04 | C10.3-docs. SL-14: the loader and `memfd` limit of Landlock `EXECUTE`. |
| 2 | 2026-11-03 | T01-o1: EC-29 also refuses the host path of the cell's directory in its mount table (02-cells FV-02). |
| 1 | 2026-10-23 | First revision |
