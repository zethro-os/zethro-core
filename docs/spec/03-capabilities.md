# 03 Capabilities

Specification chapter 3. Revision 14, 2026-11-28. Depends on: 01-overview. Related:
02-cells (how capabilities become kernel state), 04-ledger, 06-network, 08-models,
10-interfaces (the `cell.zon` format). Groups: CAP.

What a capability is in the Core, the record that holds it, the eight types and their
rights, how a cell names a capability without being able to forge one, how capabilities
are derived and narrowed, how an operation is checked, how a capability is revoked, and
the rules particular to exec, secret and budget capabilities. The model follows the
heritage capability system (heritage 09) mapped onto a supervisor: the daemon's tables take
the place of kernel memory, Linux objects the place of kernel objects.

## 1. Model

| Heritage (heritage 09) | Core | Kept because |
|---|---|---|
| Capability in kernel memory, never seen by user mode (heritage 09 CP-01) | Record in the daemon's table, never seen by the cell | The holder cannot alter what it holds |
| Capability space of a thread | The capability table of a cell | Authority is per principal |
| Capability address | Handle: an index into the cell's own table | Naming without forging |
| Rights reduced only (heritage 09 RT-01) | Attenuation (sec. 6) | S-02, S-05 |
| Derivation list and revoke (sec. 5, 6) | Derivation tree; revoke removes every descendant | Revocation is complete |
| Untyped memory: the resource others are made from | Budget capability: what consumption is charged to | Resources are accounted to whoever caused them |
| Invariants checked by audit (sec. 9) | Invariants of sec. 12, checked by tests and by replay | Same discipline |

What the heritage had and the Core drops: badges, capability transfer through endpoints,
zombies, and object memory. A cell passes rights only by spawning (sec. 6).

| # | Rule |
|---|---|
| CA-01 | A capability exists only as a record in the daemon's table. A cell names it by handle and never holds its content (R-CAP-02). |
| CA-02 | Every right of a cell is a capability, including the runtime view of 02-cells sec. 5, which is issued at cell request as path capabilities with origin `runtime` and recorded like any other. Nothing is implicit (S-02, R-SEC-01). |
| CA-03 | A capability has one holder. Two cells never share a record; a sub-cell holds derived records of its own. |

## 2. Record

| Field | Content |
|---|---|
| `cell` | Identity of the holder (02-cells sec. 1) |
| `handle` | 32-bit serial within the holder's table, from 1 |
| `type` | One of the eight types of sec. 3 |
| `resource` | Typed by `type`: a tree, a binary, a set of hosts, a secret name, a role, budget amounts, a spawn ceiling, a stream selector |
| `rights` | A set of the rights the type defines |
| `origin` | `profile`, `runtime`, `grant` (an operator's `zc grant`), `derived` (spawn or fork) |
| `parent` | For `derived`: the `cell` and `handle` of the source |
| `state` | `live` or `revoked` |
| `issued` | Sequence number of the ledger entry that created the record |

| # | Rule |
|---|---|
| CR-01 | A record is created only at cell request (from the profile and the runtime view), by `zc grant`, by derivation on spawn, or by fork (05-snapshots). |
| CR-02 | A record never changes except its `state`, once, from `live` to `revoked`. A narrower right is a new, derived record. |
| CR-03 | Every creation and every revocation is a ledger entry; the tables of all cells can be rebuilt from the ledger alone, and are, when the daemon starts (OV-13, R-ARCH-04). |

## 3. Types and rights

| Type | Resource | Rights | Rendered by, or checked at | Release |
|---|---|---|---|---|
| `path` | A tree: a canonical absolute path | `read`, `write`, `exec` | Mounts and Landlock (02-cells sec. 5, 6) | 0.2 |
| `exec` | A binary: canonical path, SHA-256 of its content, an argument policy | `run` | Landlock `EXECUTE` on its file and the probe's hash (sec. 9) | 0.2 |
| `net` | Hosts (names or address prefixes), ports, protocols | `connect`, `listen` | nftables, the relay and its resolver (06-network) | 0.5 |
| `secret` | The name of a secret held by the host | `fd`, `proxy` | The daemon, the gateway, the network proxy (sec. 10) | 0.5 |
| `model` | A role (planner, coder, embedder) and the handle of the budget it draws from | `call` | The gateway (08-models) | 0.6 |
| `budget` | Amounts per dimension: CPU nanoseconds, memory bytes, wall nanoseconds, tokens, money, network bytes | `consume`, `allocate` | cgroups, the daemon, the gateway (02-cells sec. 8, sec. 11) | 0.2 |
| `spawn` | Ceiling: depth and count of sub-cells | `create` | The daemon (02-cells sec. 10) | 0.2 (check), 0.8 (sub-cells) |
| `ledger` | Stream selector: `own` or `descendants` | `read` | The daemon (04-ledger) | 0.3 |

| # | Rule |
|---|---|
| TY-01 | Every type, right and resource field is a closed set in `abi`; a value outside it is refused at validation (SC-02, R-CAP-01). |
| TY-02 | A `path` capability with `write` writes into the cell's overlay, never into the host tree; it is also the bound of `zc merge`, which copies approved changes only under such paths (02-cells FV-01, FV-05). |
| TY-03 | A `path` capability with `exec` lets the cell execute any file in the tree, including files it wrote; the profile comment names the reason (PF-01). Host binaries the cell needs are named by `exec` capabilities instead, each of which grants the run of its file alone (EX-10). |
| TY-04 | Money is an integer count of millionths of the one currency named in the host configuration (08-models); no floating point is used for any amount. |
| TY-05 | Each cell but a server cell holds exactly one `ledger` capability with selector `own`, issued at request; a cell with a `spawn` capability also holds one with `descendants` (02-cells DL-28). |

## 4. Handles and unforgeability

| # | Rule |
|---|---|
| HD-01 | Each cell has its own listening socket, bound into its view at `/run/zcore/cell.sock`. The daemon takes the cell's identity from the socket that accepted the connection, never from the content of a message (R-API-03). |
| HD-02 | A handle is looked up only in the table of the cell whose socket carried it. The same number from another cell names that cell's own record or nothing, so a handle cannot be replayed across cells (R-CAP-02). |
| HD-03 | Unforgeability comes from per-cell tables, not from secret values: handles are serial and guessing one gains nothing (OV-11). |
| HD-04 | A handle is never reused within a cell. A revoked handle stays in the table and fails with `revoked`, so it never names a different capability. |
| HD-05 | A cell cannot pass a capability to another cell except by derivation on spawn. Descriptors a cell sends over a socket carry kernel rights only, which its own boundaries already bound. |

## 5. From profile to capabilities

| # | Rule |
|---|---|
| CA-04 | A profile is validated against the schema of 10-interfaces before any record is made; a profile that does not validate makes none (R-API-04, EP-02). |
| CA-05 | Each capability entry of a profile has a comment naming the reason and the requirement or rule that allows it (PF-01). |
| CA-06 | A cell's `path` capabilities are limited to trees the requesting user can reach: the worker opens each tree for reading with the requester's `SO_PEERCRED` user and group as its filesystem identity and no supplementary group, so a tree that only `zcore` or another group can reach fails the build, naming the tree (`step 1a <tree>`), and no descriptor is taken from a client. |
| CA-07 | A sub-cell's profile is checked against its parent's records by the rules of sec. 6; it cannot name a right the parent lacks (DL-04). |

## 6. Derivation and attenuation

A derived record's resource and rights are a subset of its source's, by the rule of its
type. The daemon checks every derivation; a widening is refused and recorded with both
records named (R-CAP-03).

| Type | The derived record is a subset when |
|---|---|
| `path` | Its tree is the source's tree or lies beneath it, compared component by component on canonical paths, and its rights are a subset |
| `exec` | Path and hash are equal, and every argument vector its policy accepts is accepted by the source's policy |
| `net` | Every host is equal to or beneath a source name, or inside a source prefix; its ports, protocols and rights are subsets |
| `secret` | The name is equal and its delivery rights are a subset |
| `model` | Its roles are a subset; its budget handle names a budget derived for the same cell |
| `budget` | Every amount is at most the source's remainder; it is subtracted from the source (allocation, sec. 11) |
| `spawn` | Its depth is less than the source's and its count at most the source's |
| `ledger` | Not derived: a sub-cell gets fresh `ledger` records for its own stream (TY-05) |

| # | Rule |
|---|---|
| AT-01 | A derived record never has a right or resource its source lacked at the time of derivation (heritage 09 CI-07). |
| AT-02 | A widening is refused with outcome `refused` and an entry `cap.widen` naming the requested record and the source; nothing is created (R-CAP-03, EP-02). |
| AT-03 | The subset checks are pure functions in `abi`, unit-tested with a negative case per type and per field. |
| AT-04 | Derivation forms a tree through `parent`. Revoking a record revokes its descendants (sec. 8). |

## 7. Checking an operation

Two kinds of capability use. Rendered: the kernel enforces the capability on every
operation, from state the daemon derived from the table. Mediated: the daemon or the
gateway performs the operation after a check.

| Kind | Types | Enforcement |
|---|---|---|
| Rendered | `path`, `exec`, `net`, `budget` ceilings | Mounts, Landlock, nftables, cgroup limits |
| Mediated | `secret`, `model`, `spawn`, `ledger`, `budget` allocation, every request on the per-cell socket | The check point of OV-10 |

| # | Rule |
|---|---|
| CK-01 | Rendered kernel state is computed from the table only; nothing else feeds it. |
| CK-02 | A change of the table that affects rendered state is applied to the kernel before the request that caused it is acknowledged. |
| CK-03 | A mediated operation is checked for type, rights and state of the record on every use; nothing is cached across requests (R-ARCH-03). |

## 8. Revocation

| Type | Effect, immediate for new operations (R-CAP-04) | Mark |
|---|---|---|
| `path`, `exec` | A short-lived worker enters the cell's user and mount namespaces and detaches the mount (`umount2` with `MNT_DETACH`); new opens and execs fail | K |
| `net` | The rules are removed from the cell's nftables table and the relay closes the capability's open connections (06-network ND-04) | K |
| `secret`, `model`, `spawn`, `ledger`, `budget` | The daemon's or the gateway's next check fails | - |

| # | Rule |
|---|---|
| RV-01 | `zc revoke`, or a parent revoking what it derived, revokes the record and all its descendants in one ledgered step (heritage 09 sec. 6, revoke). |
| RV-02 | Descriptors opened before a `path` revocation stay usable until closed, (PA-08); connections opened under a revoked `net` capability are closed (06-network ND-04); the ledger entry says so. A capability marked `strict` in the profile stops the cell when revoked instead. As built, no connection is closed by itself: revoking a `net` capability stops the cell (06-network ND-04, plan row C06.7-netrevoke). |
| RV-03 | Revocation never widens: removing a mount or a rule only ever removes access. |
| RV-04 | A revocation entry names the handle, the descendants revoked and the effect applied. |

## 9. Exec capabilities

Status: EX-01's record and EX-06 to EX-10 are built: an entry's file runs, and no other file
of its tree; a granted program whose bytes changed does not run, within EX-06's limit; the
loader runs only granted, and a `memfd` only with `memfd_exec`. EX-02's pinned bind mount,
EX-03 and the argument policy of SP-09 are not, and the command is named by `zc run`, not
checked against the entries; they stay with C03.6-exec.

| # | Rule |
|---|---|
| EX-01 | An `exec` capability names a binary by canonical path and SHA-256, and an argument policy (R-CAP-06). The policy's form is in 10-interfaces. |
| EX-02 | The daemon hashes the binary at validation. The worker opens it, hashes it again from the open descriptor, and bind-mounts that descriptor's file into the view, so the inode that was hashed is the one the cell runs. A changed binary fails the build (R-CAP-06). |
| EX-03 | A change made in place to the pinned file by the host during the cell's life is not seen by the kernel. The daemon hashes again before every exec it mediates; the matrix tests the case. |
| EX-04 | Limit: the argument policy is enforced only where the daemon builds the command line, that is the cell's command and exec requests through the library. Inside a cell only the binary is enforced (LL-04); the arguments of an `execve` there are not checked, because Linux offers no sound check of them (a seccomp filter sees only pointers; seccomp user notification is documented as unsafe for this). R-CAP-06 states this limit since requirements revision 4. |
| EX-06 | At every `execve` and `execveat` of a cell, the file the call names, opened as the caller would by the `exec` probe (04-ledger LX-05), is hashed before the program runs. When the opened file's path in the cell is the path of one of the cell's live `exec` capabilities and its SHA-256 is none of theirs, the call fails with `EACCES` and its `exec` entry has outcome `refused` and the flag `hash`. A file at no granted path is not checked here: Landlock bounds what runs (02-cells LL-04, TY-03). Limit: the probe opens the path, not the file the kernel goes on to open, so a cell that puts another file at the path between the two runs it unchecked (04-ledger LX-06). |
| EX-08 | The ELF loader is a program like any other. A call that reads as the loader (04-ledger LX-11) runs only when the loader's path is one of the cell's live `exec` capabilities, as EX-06 checks it; its first argument is then resolved as the caller would, as the program run, and hashed and checked by EX-06, and the entry names both, the loader's path and the program's. A first argument that is no path (none, or one that begins with `-`) or that cannot be opened fails the call. A call refused here fails with `EACCES` and its entry has the flag `ungranted`. The loader is known by its file, by any path or descriptor. A static position-independent program reads the same; when a live `exec` capability names its path with its SHA-256, it runs as a direct exec and is never a loader call: its entry has `via` `path` and no program, and its arguments are its own. The loader at its own path in the runtime view (EX-05) stays a loader call when an entry names it. A static program that is not position independent never reads as the loader. The first argument must contain a `/`: a bare name the loader searches for in its library path. Granting the loader lets a cell run with it any file it can read, as an interpreter does (EX-05), and so does an entry that names a copy of the loader at another path. Limit: the probe resolves the argument when the call is made, the loader when it runs, so a cell that changes either between them runs another file. |
| EX-09 | A call that runs a file with no name left, a `memfd` or an unlinked file (04-ledger LX-11), fails with `EACCES`, flag `ungranted`, unless the profile sets `memfd_exec = true`, a top-level cell's only: a sub-cell's profile that sets it is refused. A `memfd` named as a loader's program is refused the same way. |
| EX-07 | Every `exec` entry of a profile has its `sha256`, and one without is refused at its line, unless the profile sets `fill_hashes = true`: the daemon then hashes each path without one at the request, as the daemon's user, and a path it cannot read fails the request. So no path is granted without a hash. |
| EX-10 | An `exec` capability grants the run of exactly its file: the worker adds a Landlock rule with `EXECUTE` on that file alone, at its path in the view (02-cells LL-04), and EX-06 checks its hash at every start. A program under `/usr/bin` runs when an entry names it with its hash, and no tree under `/usr` is needed or allowed (10-interfaces PZ-05). A path that holds no regular file in the view, a directory among them, gets no rule, nor does a file in a tree the cell can write, a path tree with `write`, `/tmp` or `/home/agent`: the rule holds the file, not its path, and there the cell could move it and write its own program into it, so such a file runs only from a tree with `exec`. A rule cannot be taken back: after a revocation EX-06 refuses the file at its path, but a hard link to it at another path still runs. A tree's `exec` right is unchanged (TY-03). A path with a symbolic link in it is refused at the request, and the reason names the path it resolves to: `/bin` is a link to `/usr/bin`, and `/usr/bin/sh` a link to the shell, so a profile names the shell by its target. Every file an entry names can run, so a profile that names a file it does not mean to run lets the cell run it. |
| EX-05 | The ELF interpreter and the shared libraries of the runtime view are readable; `EXECUTE` for the interpreter is part of the runtime view. An `exec` capability for an interpreter (a shell, Python, Node) lets the cell run any script with it; the profile comment says so. |

## 10. Secret capabilities

| # | Rule |
|---|---|
| SE-01 | A secret is held by the host in its keyring or in a file readable only by the daemon (R-SEC-05); its name is the only part a profile or the ledger contains. |
| SE-02 | With `fd`, the daemon answers a request on the per-cell socket with a sealed memory file descriptor holding the secret. With `proxy`, the gateway or the network proxy adds the secret to requests to the destinations the cell's capabilities allow (06-network, 08-models). |
| SE-03 | A secret never appears in a cell's environment, arguments, profile, build specification or ledger content (R-CAP-05, TB-03). |
| SE-04 | A derived `secret` capability has the same name and a subset of the delivery rights. |

## 11. Budgets as rights

| # | Rule |
|---|---|
| BU-01 | A `budget` capability's dimensions and units: CPU nanoseconds, memory bytes, wall nanoseconds, tokens, money (TY-04), and network bytes (`net_bytes`, R-NET-05, consumable). An absent dimension is zero, not unlimited, except `net_bytes`, which is not enforced when absent. |
| BU-02 | Consumable dimensions (CPU, tokens, money, network bytes) are allocated to a sub-cell by subtraction and returned when it ends on its own; wall time is a deadline, not allocated (02-cells DL-23); ceiling dimensions (memory) bound the sub-cell's ceiling (02-cells sec. 11). |
| BU-03 | `consume` lets the holder's own processes and model calls be charged to the budget; `allocate` lets the holder derive budgets for sub-cells. |
| BU-04 | A `model` capability names the budget it draws from; a call that would exceed the remainder is refused, and the exhaustion stops the cell with the dimension named (R-CELL-04, R-MDL-02). |
| BU-05 | A cell has a quota of refused calls: at most `refused_rate` a one-second window, its `exec` calls refused past its rate (04-ledger LX-13) and its `sys.deny` calls (02-cells SF-02) counted together; 1,024 by default, 1 to 65,536 in the profile (10-interfaces sec. 2). The call past the quota fails with `EPERM` and makes no entry, and the cell is stopped: the overrun writes no entry of its own beyond the cell's `cell.end`, cause `budget:quota`. A server cell's calls are counted on its own listener, and its overrun stops the run. A sub-cell's quota is its profile's, never above its parent's, or with none its parent's. |

## 12. Invariants

| # | Invariant | Check |
|---|---|---|
| KV-01 | Every live derived record is a subset of its source by sec. 6. | Unit test; replay |
| KV-02 | Every record has exactly one holder, and every handle is unique within its cell. | Unit test |
| KV-03 | A revoked record has no live descendant. | Unit test |
| KV-04 | The tables equal the result of replaying the ledger. | Unit test, with each record's origin and parent; as built nothing is replayed at a daemon's start, where no table is live |
| KV-05 | After every acknowledged request, rendered kernel state matches the table. | Test |
| KV-06 | For every budget, allocations to descendants plus own consumption never exceed the amount granted. | Unit test |

## Revisions

| Rev | Date | Change |
|---|---|---|
| 14 | 2026-11-28 | C03.8-execright. EX-10, new: an `exec` entry grants the run of its file alone; TY-03 and the type table say so. EX-08: a static position-independent program an entry names runs as itself. |
| 13 | 2026-11-26 | C04.7-format. KV-04: how it is checked as built. |
| 12 | 2026-11-25 | C11.2-docs. The status of sec. 9 names EX-08 and EX-09 as built; RV-02 states what the code does for a `net` capability; no rule changed. |
| 11 | 2026-11-18 | C03.3-exec-loader. EX-08: the loader granted by path, its program hashed; EX-09: `memfd` refused unless `memfd_exec`. |
| 10 | 2026-11-18 | C03.3-exec-enforce. EX-06: a granted program's hash checked at every exec; EX-07: every path hashed, or filled by the daemon on `fill_hashes`. |
| 9 | 2026-11-17 | C03.3-exec-quota. BU-05: the quota of refused calls, past it the cell stopped with `budget:quota`. |
| 8 | 2026-11-04 | C02.9-map. CA-06: the worker opens each tree as the requester. |
| 7 | 2026-11-04 | C10.3-docs. Sec. 9 and TY-03: exec capabilities are records only; enforcement is planned as C03.6-exec. |
| 6 | 2026-11-03 | C09.2. TY-05: a server cell holds no `ledger` capability. |
| 5 | 2026-11-03 | C09.1. BU-02: wall time is a deadline, not allocated; a sub-cell ended by its ancestor returns nothing (02-cells DL-23, DL-24). |
| 4 | 2026-10-23 | EX-04 cites R-CAP-06 as amended by requirements revision 4 |
| 3 | 2026-10-23 | From C01.2: `net` right `listen`; budget dimension `net_bytes` (R-NET-05); `net` revocation closes connections |
| 2 | 2026-10-23 | EX-04 states the argument-policy limit plainly; TY-02 names the bound of `zc merge` |
| 1 | 2026-10-23 | First revision |
