# 01 Overview

Specification chapter 1. Revision 10, 2026-11-30. Depends on: none. Groups: ARCH.

What the Core is, which executable holds which privilege, how the source is divided, what
happens when something fails, what the Core may cost, what it assumes of Linux, how the
kernel heritage maps onto it, and how it differs from the tools nearest to it. Every other
chapter relies on this one.

## 1. What the Core is

| Property | Value | Decision |
|---|---|---|
| Kind | A user-space supervisor for software agents on Linux. No kernel module. | D-01 |
| Unit of isolation | The cell: a process tree under every boundary Linux offers, applied together (02-cells) | D-02 |
| Authority | Every right of a cell is a capability held by the daemon on its behalf; there is no implicit right and no global name (03-capabilities) | D-03 |
| Delegation | A cell with a spawn capability creates sub-cells; rights and budgets only narrow down the tree | D-04, D-09 |
| Record | Every boundary crossing is an entry of an append-only, hash-chained, signed ledger (04-ledger) | D-05 |
| State | A cell's writable state is an overlay that can be snapshotted, rolled back, forked and replayed (05-snapshots) | D-06, D-07 |
| Models | Reached through a model capability to the gateway, with token and money budgets (08-models) | D-08 |
| Policy | A cell's rights and budgets are data: one `cell.zon` file per profile | D-11 |
| Determinism | No decision of the daemon depends on chance or on unspecified timing | R-ARCH-04 |
| Platform | Linux 6.12 or later, amd64, x86-64-v3; packaged for Debian 13 | R-ARCH-01, D-12 |
| Privilege | The daemon holds no Linux capability; the cell builder is a separate executable | TB-01, R-SEC-02 |
| Language | Zig 0.17.0, linked dynamically against four Debian 13 C libraries | D-12, LG-01, LG-02 |
| Safety | ReleaseSafe builds: bounds, overflow and null checks stay on | STYLE A7 |

## 2. Components and privilege

| Component | Executable | Runs as | Linux capabilities | Role |
|---|---|---|---|---|
| Daemon | `zcored` | System user and group `zcore` | None | Holds the capability tables, the ledger, the snapshots and the budgets; decides every request |
| Relay | `zcored --relay <id>`, one per cell with `net` capabilities | User `zcore` | None | Carries a cell's network traffic under the rules the daemon gives it (06-network) |
| Worker | `zcore-worker` | User `zcore`, started by the daemon, one per cell | Permitted set from file capabilities, raised only for the steps of 02-cells sec. 3, then cleared | Builds one cell from a build specification; stays as process 1 of the cell with no capability |
| Command | `zc` | Any user in group `zcore-users` | None | Client of the library (R-ARCH-06) |
| Library | `libzcore.so`, `zcore.h` | The caller | None | The whole API: daemon socket for `zc`, per-cell socket for agents in cells |
| Gateway | `zmodel` | System user `zmodel` | None | Serves and routes model calls under the budgets the daemon gives it (08-models) |

| # | Rule |
|---|---|
| OV-01 | The daemon decides; the worker executes. The worker takes no decision beyond validating its build specification and refusing one that does not validate. |
| OV-02 | The daemon holds no Linux capability (TB-01, R-SEC-02). The only executable with file capabilities is `zcore-worker`, installed mode 0750, owner root, group `zcore`, so that only the daemon's group can start it, and that group holds the daemon only. |
| OV-03 | The more privileged side never trusts the less privileged one: the worker validates the build specification it receives as untrusted input (SC-01), although the daemon validated the profile it came from. |
| OV-04 | No process of the Core runs as user 0 of the host. Inside a cell, user 0 of the cell's user namespace exists only while the worker builds the cell; no code of the cell runs as it (02-cells sec. 3). |
| OV-05 | The daemon socket is `/run/zcore/zcored.sock`, mode 0660, group `zcore-users`, the group of the people who use `zc`; no member of it is a member of `zcore` by that. A cell reaches the daemon only through its own per-cell socket, which carries its identity (R-API-03, 03-capabilities sec. 4). |
| OV-15 | The daemon serves several runs at once. A run is a top-level cell and its tree, from its `run` or `fork` to the end of its top-level cell; each run has its own tree, requester, budgets, ledger streams, per-cell sockets and monitor loop (02-cells DL-22), on a thread of its own. The accept loop only accepts: each connection is served on a thread of its own, so a new run is taken while others are live, and a connection that sends nothing holds no other. Runs share no state but the daemon's cell cap, `--max-cells`, across every run (02-cells DL-22), and the host stream (04-ledger LC-02). One lock orders the daemon's work, the ledger's appends among it: a run's loop holds it but while it waits in `poll`, and a thread but while it reads from or writes to its client, so a run's blocking work delays the others as DL-22 states. An op that changes a cell (`stop`, `grant`, `revoke`, `snap`, `rollback`) is handed to the loop of the run that holds the cell, which answers it in its next turn (10-interfaces CM-11); nothing of one run names, lists, reads or stops a cell of another. A run that ends leaves the others running; a ledger halt freezes the cells of every run (04-ledger LE-09); a stop ends every run (11-packaging US-04). |

## 3. Where each question is answered

| Question | Document |
|---|---|
| What the Core must be; sources, decisions, requirements | `docs/REQUIREMENTS.md` |
| Components, layout, error policy, assumptions, heritage, comparators | 01-overview |
| The cell: construction, boundaries, life cycle, budgets enforced, sub-cells | 02-cells |
| Capability types, records, attenuation, revocation | 03-capabilities |
| Ledger entries, chain, segments, signatures, verification | 04-ledger |
| Snapshots, rollback, fork, replay, diff | 05-snapshots |
| Net capabilities, nftables, name resolution | 06-network |
| Trust boundaries, the security checklist applied, the escape catalogue | 07-security |
| Model gateway, routes, providers, local serving | 08-models |
| Test kinds, the matrix, the reference tasks of release 0.9 | 09-testing |
| Socket protocol, `cell.zon` format, `zc` commands, telemetry export | 10-interfaces |
| Build, package, documentation rules | 11-packaging |
| Order of construction, the security checklist SC-01 to SC-13 | `docs/execution_plan.md` |
| How code is written | `docs/STANDARD.md`, `docs/STYLE.md` |
| How an increment is built and accepted | `docs/PROCESS.md` |

## 4. Source layout and import rules

A module is one directory with one root file; other modules see only what the root file
exports (heritage 01 sec. 3). The lint tool checks every `@import` against this table.

| Module | Directory | Role | May import |
|---|---|---|---|
| `abi` | `src/lib/abi/` | Definitions two executables must agree on: socket protocol, build specification, profile types, capability record, ledger entry. Types, constants and pure functions only. | `std` |
| `linux` | `src/daemon/linux/` | The one wrapper per kernel interface: namespaces, mounts, Landlock, seccomp, cgroups, and the cell firewall (rules rendered here and applied by running `/usr/sbin/nft`, not linked) (ZC-07) | `std`, `abi`, the `translate-c` C binding `cseccomp` |
| `daemon` | `src/daemon/` | `zcored` | `std`, `abi`, `linux` |
| `worker` | `src/worker/` | `zcore-worker` | `std`, `abi`, `linux` |
| `lib` | `src/lib/` | `libzcore` and `zcore.h` | `std`, `abi` |
| `zc` | `src/zc/` | The command | `std`, `lib` |
| `zmodel` | `src/zmodel/` | The gateway | `std`, `abi`, the `translate-c` C binding `ccurl` |
| `tools` | `tools/` | Host programs: the lint tool, the matrix runner | `std`, `abi` |

| # | Rule | Reason |
|---|---|---|
| OV-06 | The daemon and the worker never import each other; they share only `abi`. | One format crosses the privilege boundary, and it is validated on both sides (OV-03). |
| OV-07 | `zc` imports `std` and `lib`, never `abi` or `linux`; every operation reaches the daemon through `lib`, and kernel interfaces stay behind the daemon. | `zc` is a client of the library (R-ARCH-06); anything it does, another programme can do. `std` gives it its entry point and its I/O. |
| OV-08 | C libraries by module: `libseccomp2` only in `linux`; `libcurl4`, and through it `libssl3`, only in `zmodel` (LG-02). Each is bound with `zig translate-c` (Zig 0.17 replaces `@cImport`) into one module, imported only there: `cseccomp` in `linux`, `ccurl` in `zmodel`. The cell firewall is not a linked library: `libnftables` is GPL-2.0-only and cannot be linked into the Apache-2.0 Core, so `linux` renders the rules and applies them by running `/usr/sbin/nft` as a subprocess (06-network NF-05). Ledger signatures and the relay's TLS use the Zig standard library (04-ledger LS-03, 06-network NY-03). | Each C library has one owner and one reason. |
| OV-09 | `abi` carries no behaviour that could differ between its users: no allocation, no I/O, no global state (heritage 01 sec. 3 rule 6). | It is compiled into executables of different privilege. |

## 5. Error policy

Every failure the Core meets has exactly one of five outcomes (heritage 01 sec. 4, adapted
to a supervisor).

| Outcome | Meaning | Form |
|---|---|---|
| Return | A request fails with one error code of 10-interfaces and changes nothing. A request of a cell is ledgered with outcome `refused`. | Zig error union inside; error code at the socket |
| Degrade | An optional kernel or file-system feature is missing; a named fallback takes over; logged once at start and recorded in the host stream of the ledger | Feature record of the daemon |
| Refuse | A mandatory condition of sec. 8 is not met, or the daemon has no host keys or cannot open the host stream (04-ledger LE-10). The daemon logs one line naming it and exits non-zero. | Start of `zcored` |
| Stop cell | A cell can no longer run as specified: budget exhausted, build step failed, integrity of its state in doubt. The cell is killed, its ledger stream records the cause, its upper directory is kept. | 02-cells sec. 2 |
| Halt | The daemon's own state can no longer be trusted, or the ledger cannot be written. Every cell is frozen, a last line is logged, the daemon exits; systemd restarts it (sec. 6). | `zcored` |

| Failure | Outcome |
|---|---|
| Invalid socket message, unknown field, value outside its allow-list | Return |
| Request without the capability for it, widening on derivation | Return, ledgered |
| Landlock ABI 6 scoping absent; reflinks or btrfs absent | Degrade |
| Kernel older than 6.12, Landlock below ABI 5, no cgroup v2, user namespaces disabled | Refuse |
| Profile does not validate at `zc run` | Return, with the line and the reason (R-API-04) |
| Budget exhausted; worker reports a failed build step; cell's stream fails verification on restart | Stop cell |
| Ledger append, sync or seal fails; an invariant check fails; a Zig safety check fires | Halt |

| # | Rule |
|---|---|
| EP-01 | Failure closes: a check that cannot finish counts as failed. |
| EP-02 | A failed request has no partial effect. A cell whose build fails is torn down completely: processes killed, cgroup removed; the namespaces go with the processes. |
| EP-03 | No request of a cell can halt the daemon. A halt reachable from a cell is a defect of the highest severity. |
| EP-04 | A message names what failed and the value that was wrong, never a secret (TB-03). |
| EP-05 | Log lines are ASCII, one per message, at most 160 characters: `component: text`, `component: warning: text`, `component: error: text`. Bytes from outside the process are shown with every byte outside 0x20 to 0x7E and the backslash written as `\xNN` (SC-04). |
| EP-06 | A record operation that cannot complete is not passed over. A ledger write that fails halts the daemon (04-ledger LE-09); a capture that fails is itself an entry, and its cell is stopped (05-snapshots SN-11). As built the unit does not restart a daemon that halted; its next start reconciles as after a crash (OV-13). |

## 6. Mediation, determinism and crash safety

| # | Rule |
|---|---|
| OV-10 | Every operation the daemon performs for a cell passes one check point in `src/daemon/` that looks up the cell's capability by handle and checks type and rights before any effect (R-ARCH-03). Nothing else in the daemon reads a file, starts a process or opens a connection on a cell's behalf. |
| OV-11 | A decision depends only on the profile, the capability table, the ledger and the request. The clock is read once per request, and the value is recorded in the entry. Identifiers are serial counters, never random numbers (R-ARCH-04). |
| OV-12 | Append, sync, acknowledge: a request that produces a ledger entry is answered only after the entry is on stable storage (ZC-06, R-ARCH-05). |
| OV-13 | While the daemon is down, running cells keep their kernel boundaries; every operation that needs the daemon blocks. On start the daemon verifies the tail of every stream, rebuilds the capability tables from the ledger, re-adopts cells whose state verifies and stops the others with the cause recorded. |
| OV-14 | Only the daemon starts the helpers. The worker, in every mode, and the gateway refuse a real user other than the daemon's, whom they read from `/etc/zcore/zcored.env`, a regular file of root that no other user may write (11-packaging sec. 2); without it they run nothing. The worker maps only the identifiers that file names, and writes only under the state root `/var/lib/zcore`: a specification's state directory, and the cell and blob directories of a capture, a restore, a release and a blob store, are the root or beneath it. Neither takes these from its caller. No string of a specification holds a NUL byte, which would end a path short of what was checked, and a specification that does not pass the worker's check writes nothing. The one write outside the root is a server cell's markers, in the socket directory its checked specification names, a numbered directory of `/run/zmodel` (02-cells SV-01, SV-03). |

## 7. Performance targets

Measured on the reference box with ReleaseSafe builds by the benchmarks of 09-testing. The
daemon has no data path of a cell (D-12): the targets are on the control path only.

| Target | Value | Requirement | Release |
|---|---|---|---|
| Cell start, request to first instruction of the cell's command | Under 150 ms | R-CELL-05 | 0.4 |
| Snapshot of 1 GiB of changes | Under 2 s | R-SNP-01 | 0.4 |
| Ledger entry, cost to the cell | Under 50 microseconds | R-LED-06 | 0.9 |

The reference box is the build host class of `docs/PROCESS.md` sec. 4: Intel Core
i7-14650HX, 32 GB memory, NVMe storage, Debian 13. A target is reported per release; a
missed target is a finding, not a reason to weaken a boundary (PROCESS rule 8).

## 8. Platform assumptions

An assumption is relied on and, where the table says so, checked when the daemon starts.
Marks are explained in sec. 11.

| ID | Statement | Handling | Mark |
|---|---|---|---|
| PA-01 | Linux 6.12 or later | Refuse below | V |
| PA-02 | Landlock is in the active LSM list with ABI 5 or later; on Linux 6.12 the ABI is 6 (`landlock_create_ruleset` with `LANDLOCK_CREATE_RULESET_VERSION`) | Refuse below 5; the ABI 6 scopes are used when present, degrade otherwise | V |
| PA-03 | cgroup v2 is mounted at `/sys/fs/cgroup` with the controllers `cpu`, `memory`, `io`, `pids`, and the files `cgroup.kill`, `cgroup.freeze`, `memory.peak`, `memory.events`, `cpu.stat` | Refuse without | V |
| PA-04 | An unprivileged user namespace can be created (`kernel.unprivileged_userns_clone` is 1 on Debian 13); overlayfs can be mounted inside one, and writes copy up into the upper directory while the lower directory is unchanged | Refuse without | V |
| PA-05 | Writing 0 to `/proc/sys/user/max_user_namespaces` inside a user namespace makes further user namespace creation in it fail with `ENOSPC` | Used by 02-cells | V |
| PA-06 | Seccomp filter mode is available | Refuse without | V |
| PA-07 | The `nft` command is present and 1.1 or later (package `nftables`, `/usr/sbin/nft`; invoked as a subprocess, not linked) | Refuse without, from release 0.5 | V |
| PA-08 | Landlock does not restrict file descriptors opened before the ruleset is enforced | Every descriptor the worker holds is closed before enforcement, except those 02-cells names | V |
| PA-09 | Mapping an identifier other than the caller's own into a user namespace needs `CAP_SETUID` or `CAP_SETGID` in the parent namespace | 02-cells sec. 3 | V |
| PA-10 | The abstract Unix socket namespace belongs to the network namespace | 02-cells sec. 9 | K |
| PA-11 | systemd hands a service a cgroup subtree it may manage with `Delegate=yes` | 02-cells sec. 8 | K |
| PA-12 | Ubuntu LTS restricts unprivileged user namespaces through AppArmor (`kernel.apparmor_restrict_unprivileged_userns`); the worker may need an AppArmor profile there | Settled by the first increment that runs the matrix on Ubuntu | K |
| PA-13 | An idmapped mount of a host tree needs `CAP_SYS_ADMIN` in the user namespace that owns the tree's mount, which for host file systems is the initial one; ext4, btrfs, xfs and tmpfs support idmapped mounts on 6.12, and overlayfs accepts an idmapped lower layer, attached in the cell's mount namespace (Linux 6.12.115, Debian 13) | 02-cells sec. 3, step 1a | V |
| PA-14 | In a network namespace owned by an unprivileged user namespace: a dummy device and routes can be created; an `inet` nftables table with a `nat output` redirect loads; `SO_ORIGINAL_DST` returns the original IPv4 destination; `log group` and `reject` refuse other connections | 06-network | V |
| PA-15 | Overlayfs mounted with `userxattr` in a user namespace records a removed lower file as a character device 0:0 in the upper directory and a replaced directory with `user.overlay.opaque` set to `y` | 05-snapshots | V |
| PA-16 | ext4 has no `FICLONE`; xfs and btrfs have it | 05-snapshots sec. 4 | K |
| PA-17 | The Zig 0.17.0 standard library provides ML-DSA-65 (`std.crypto.sign.mldsa.MLDSA65`), Ed25519 and a TLS client (`std.crypto.tls.Client`) | 04-ledger, 06-network | V |
| PA-18 | Seccomp user notification lets a supervisor answer a call with an error or let it continue; a notified call waits while a listener descriptor is open and no answer is given | 04-ledger sec. 7 | K |

V marks were checked on a Debian 13 system with Linux 6.12.38: PA-01 by `uname -r`; PA-02
by the system call and `/sys/kernel/security/lsm`, the rights per ABI in the kernel's
Landlock user-space documentation; PA-03 in the cgroup file system; PA-04 and PA-05 with
`unshare` and an overlay mount; PA-06 in `/proc/self/status`; PA-07 by `nft --version`;
PA-08 in the kernel's Landlock documentation. The evidence is in `evidence/C01.1.md`. PA-14,
PA-15 and PA-17 were checked the same way for C01.2; the evidence is in `evidence/C01.2.md`.
PA-09 was measured for C02.3 by building a cell on `core-dev` (an incus VM, Debian 13, Linux
6.12.113) and mapping cell identifiers 0 and 1000; the evidence is in `evidence/C02.3.md`.

## 9. Heritage map

The sixteen directives of the Zethro kernel (heritage `kernel-REQUIREMENTS.md` sec. 2), each
with its form in the Core or marked out of scope (R-DOC-04).

| # | Directive | Form in the Core | Where |
|---|---|---|---|
| 1 | Capability-based microkernel | Capabilities held by the daemon and rendered into namespaces, Landlock, seccomp, cgroups and nftables. The microkernel itself is out of scope. | D-02, D-03, 02, 03 |
| 2 | Nanosecond-scale IPC | Out of scope. The daemon socket is a control path, never a cell's data path. | R-LED-06 |
| 3 | Zero-copy data path | Reflinks for snapshots; DMABUF or shared memory for local model responses at 2.0 | D-07, R-MDL-07 |
| 4 | Asynchronous I/O framework | Out of scope. `io_uring` is denied to cells (02-cells sec. 7). | - |
| 5 | GPU as first-class citizen | GPUs are reached only by the gateway's local servers, through the model capability; cells hold no device node | D-08, 08 |
| 6 | Cognitive scheduler | Out of scope. cgroup weights come from the profile. | - |
| 7 | Learning-based controllers | Policy controllers at 2.0, through the same parameter interface; the daemon enforces and never learns | D-11, L-06 |
| 8 | Energy proportionality | Out of scope: no requirement | - |
| 9 | Uncertainty-aware allocation | Out of scope: no requirement | - |
| 10 | One parameter interface for policy | Policy is data: `cell.zon`, one schema, validated | D-11, R-API-04 |
| 11 | Formal verification readiness | Kept as manner: explicit state machines in the chapters, bounded loops, a small privileged executable. No model is required. | 02 sec. 2 |
| 12 | Single implementation language | Zig 0.17.0 for all own code; Debian C libraries underneath | D-12 |
| 13 | Instrument everything | Per-cell telemetry from cgroups and eBPF; per-CPU trace buffers in the heritage format for the daemon's own events | D-10, R-TEL-01, R-TEL-02 |
| 14 | Post-quantum security | Ledger segments signed with ML-DSA-65 in hybrid with Ed25519. Channels: what `libssl3` negotiates; no own work. | D-05, R-LED-03 |
| 15 | Hardware resource disaggregation | Cells across hosts at 2.0 | D-14, L-01 |
| 16 | Deterministic, verifiable core | The daemon's decisions are deterministic (OV-11) | R-ARCH-04 |

## 10. Comparators

The three tools nearest to the Core, as their upstream documentation describes them on
2026-10-23 (mark V). "Not documented" means the documentation read does not describe it; it
is not a claim that the feature cannot be built with the tool.

| Property | NVIDIA OpenShell | systemd-nspawn | Firejail |
|---|---|---|---|
| Purpose | Runtime for fleets of autonomous agents in policy-enforced sandboxes; Apache 2.0 | Lightweight namespace container for an OS tree, registered with `systemd-machined` | SUID sandbox programme that restricts the running environment of untrusted applications |
| Mechanisms | Workload as one non-root identity with no Linux capabilities; Landlock; seccomp user notification to stage network operations; Docker, Podman, Kubernetes or VM back ends | Namespaces; system call allow list; capability set; user namespaces optional, and documented as easily circumvented without them | Namespaces, seccomp-bpf, capabilities, AppArmor or SELinux; Landlock experimental in the development version 0.9.81 |
| Policy | Declarative YAML; file system and process rules fixed at creation, network rules reloadable at run time | Command-line options and `.nspawn` files | More than 1,000 per-application profiles in `/etc/firejail` |
| Network | All egress relayed by a supervisor that checks policy per calling binary | Private network with veth, bridge, macvlan or ipvlan | Own network namespace with iptables filters |
| Credentials | Injected by the supervisor at approved endpoints; the sandbox never holds them | Not documented | Not documented |
| Record | Security events (network and HTTP decisions, process life cycle) as OCSF shorthand, JSON lines or OTLP; tamper evidence not documented | Journal forwarding; no record of operations documented | Tracing of system calls, exec and fork, access to blacklisted files |
| Snapshots | Not documented | `--template` (btrfs snapshot or copy) and `--ephemeral`; no rollback or fork of a running container | Not documented |
| Delegation | Not documented | Nested containers through delegated user identifier ranges; narrowing of rights across nesting not documented | Not documented |
| Budgets | Not documented | Resource limits through unit properties | Monitoring of CPU, memory and bandwidth |

What the Core adds that none of the three documents:

| Addition | What it means | Decisions and requirements |
|---|---|---|
| Attenuating delegation | A cell passes rights to a sub-cell only as subsets of its own; the daemon checks every derivation and records a refused widening; the sub-cell is a child in the cgroup tree and in the ledger | D-04, D-09, R-CAP-03, R-DEL-01 to R-DEL-04 |
| A signed, replayable ledger | Every boundary crossing, allowed or denied, is a hash-chained entry in segments signed with ML-DSA-65 and Ed25519; a stream with its snapshots reproduces the cell's file state at any point | D-05, D-06, R-LED-01 to R-LED-03, R-SNP-04 |
| Snapshots with fork | A running cell's writable state is captured, rolled back, or forked into a sibling cell with the same or narrower capabilities | D-07, R-SNP-01 to R-SNP-03 |
| Budgets as rights | CPU time, memory, wall time, tokens and money are capabilities: allocated from the parent, returned when a child ends, enforced by stopping the cell with the cause recorded | D-03, R-CELL-04, R-DEL-02, R-MDL-02 |

What the Core does not do that they do: run desktop applications with display isolation
(Firejail), boot an OS tree as a container (systemd-nspawn), manage sandboxes across a
cluster (OpenShell, until release 2.0 of the Core). The Core is not a container runtime
(K-05): it has no image format and no registry.

Sources, read on 2026-10-23:

| Tool | Documents |
|---|---|
| OpenShell | `https://docs.nvidia.com/openshell/about/overview`, `.../about/architecture`, `.../observability`, `.../how-it-works/inference`; `https://github.com/NVIDIA/OpenShell` (licence) |
| systemd-nspawn | `https://www.freedesktop.org/software/systemd/man/latest/systemd-nspawn.html` |
| Firejail | `https://firejail.wordpress.com/features-3/`; `https://github.com/netblue30/firejail` (README) |

## 11. Conventions

| Topic | Convention |
|---|---|
| Sizes | KiB, MiB, GiB are powers of 1024. |
| Time | Durations in nanoseconds in a 64-bit unsigned integer; wall-clock time in ledger entries as 04-ledger states. |
| Marks | V: read in the named document or measured on a Linux 6.12 system on the date of the chapter. E: observed in the test matrix. K: written from working knowledge; confirmed by a test or by reading the document before the increment that first depends on it is accepted. |
| Words | "Must" and "never" bind. "Should" needs a stated reason to deviate. |
| Rule IDs | Each chapter numbers its rules with prefixes of its own, listed below. Code cites them in comments (rule 5 of `docs/PROCESS.md`). A rule ID is never reused. |
| Heritage citations | "heritage NN sec. M" is `heritage/kernel-spec/NN-*.md` section M. Nothing is copied: what still holds is restated for the Core and cited. |

| Chapter | Rule prefixes |
|---|---|
| 01-overview | OV, EP, PA |
| 02-cells | CL, CB, FV, LL, SF, CG, BE, ES, DL, CV |
| 03-capabilities | CA, CR, TY, HD, AT, CK, RV, EX, SE, BU, KV |
| 04-ledger | LX, LE, LC, LS, LB, LK, LV |
| 05-snapshots | SN, SB, RB, FK, RP, DF, MG |
| 06-network | NC, NF, NR, NY, ND |
| 07-security | SG, BD, EC, SL, SR, RW, TH |
| 08-models | GW, MR, MM, MB, MP, ML |
| 09-testing | TK, XF, TL, MX, BM, RF |
| 10-interfaces | SP, PZ, HZ, CM, EE, JX, TM, TT |
| 11-packaging | BL, PK, MS, US, RE, DR |
| `docs/execution_plan.md` | PL, SC |

## Revisions

| Rev | Date | Change |
|---|---|---|
| 10 | 2026-11-30 | C02.15-parallel. OV-15, new: several runs at once, a thread a run and a connection, the cell cap and the host stream shared, one lock, an op that changes a cell handed to its run. |
| 9 | 2026-11-26 | C11.4-helpers. OV-02, OV-05: group `zcore` for the daemon alone, `zc`'s users in `zcore-users`. OV-14: only the daemon starts the helpers, with the one write outside the state root. |
| 8 | 2026-11-26 | C04.8-failclosed. Sec. 5: Refuse without keys or a host stream; a seal that fails halts; EP-06. |
| 7 | 2026-10-29 | OV-08 and the module table: C libraries bound with `zig translate-c` (`cseccomp`, `cnft`, `ccurl`); `@cImport` is removed in Zig 0.17 |
| 6 | 2026-10-29 | PA-09 marked V (the cell identifier map was built on core-dev for C02.3) |
| 5 | 2026-10-23 | OV-07 and the module table: `zc` may import `std` and `lib`, by the owner's decision on the findings of C02.1 |
| 4 | 2026-10-23 | Rule prefixes of 10 and 11 |
| 3 | 2026-10-23 | Rule prefixes of 07 to 09 |
| 2 | 2026-10-23 | Relay process (06-network); OV-08: signatures and relay TLS from the Zig standard library, `libssl3` only through `libcurl4` in `zmodel`; PA-14 to PA-18; rule prefixes of 04 to 06 |
| 1 | 2026-10-23 | First revision |
