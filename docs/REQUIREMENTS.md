# Zethro Core Requirements Specification

Revision 4, 2026-10-23. Location: `docs/REQUIREMENTS.md`.

## Scope

Zethro Core is a supervisor for software agents on Linux. A software agent is a programme
that reads and writes files, runs commands, uses the network, calls models and spawns
helpers on its own initiative. On a conventional system it does so with the full rights
of the user who started it; its actions are not recorded in a replayable form; the rights
it passes to a helper are not narrowed; and its access to models is configured outside
any policy. The Core addresses each of these.

Under the Core an agent runs in a cell: a process tree that holds no rights at creation
and acquires each one as an explicit, attenuable and recorded capability. Every operation
that crosses the boundary of the cell (a file written, a host contacted, a command run, a
model called, a sub-agent created) is appended to a signed ledger that supports audit,
replay and comparison. The file state of a cell can be snapshotted, rolled back and
forked. Models, local or remote, are reached through the same capability and budget
mechanism as every other resource. The Core runs on any Linux with kernel 6.12 or later
and is a first-class component of Zethro OS. The first agent it hosts is the reference
coding agent: a command-line coding agent that talks to the model gateway in the messages
format (R-MDL-02).

This document states what the Core must be. The means are specified in `docs/spec/`; the
order of construction in `docs/execution_plan.md`. The capability model, the ledger and
the telemetry derive from the Zethro kernel design kept in `heritage/`, mapped onto Linux
mechanisms where such a mapping exists.

## 0. Conventions

| Item | Rule |
|---|---|
| Identifiers | Permanent. A withdrawn item keeps its ID and gets state X. |
| Requirement | One sentence that can be checked. Each names the release by which it holds. |
| Traceability | Every requirement names its source. Commits and increments cite requirement IDs. |
| Text | Plain ASCII. |

| Column | Values |
|---|---|
| Pri | M must, S should, C could |
| Rel | Release by which the requirement holds: 0.1 to 0.9, 1.0, 2.0 |
| Chk | U unit test, T integration test in a container or VM, H run on hardware, I inspection, A audit tool |
| St | O open, P in progress, D done, V verified, X withdrawn |

## 1. Sources

Sources are the stated intentions from which every decision and requirement derives. An
item that cannot be traced to a source is out of scope.

| ID | Statement |
|---|---|
| S-01 | Agents are first-class principals of the system, not processes that happen to run a model: they have identity, rights, budgets and a record. |
| S-02 | An agent has only the rights it was given, each right can be narrowed when passed on, and nothing is implicit. |
| S-03 | Everything an agent does to the world is recorded so that it can be audited, replayed and undone. |
| S-04 | An agent's work can be snapshotted, rolled back and forked to try alternatives. |
| S-05 | Agents delegate to agents; rights and budgets flow down the tree and never widen. |
| S-06 | Models are served locally when possible, remotely when needed, behind one interface, with cost and token budgets. |
| S-07 | Intel GPU stack first, AMD ROCm second, NVIDIA not a target. |
| S-08 | Runs on any current Linux; packaged for Debian; first class on Zethro OS. |
| S-09 | The first milestone that matters: the reference coding agent runs under the Core, end to end, with less rights than it has today and no loss of function. |
| S-10 | Own code in Zig; compact, commented, minimal, OWASP-compliant; tests before code; documents before code; one increment at a time. |
| S-11 | The design heritage of the Zethro kernel is kept where Linux can carry it: capabilities, zero-copy paths, instrumentation, deterministic policy interfaces, post-quantum signatures. |
| S-12 | A product any company that runs agents would want: the thing between the agent and the machine. |

## 2. Decisions

Decisions fix the shape of the system. Each records its rationale so that a later change
is made against the reason, not only against the text.

| ID | Decision | Reason | Src |
|---|---|---|---|
| D-01 | The Core is a user-space supervisor on Linux: one daemon (`zcored`) with a privileged worker (`zcore-worker`) that it starts to build each cell, one command (`zc`), one library (`libzcore`, Zig with a C header), one model gateway (`zmodel`). No kernel module. | Runs everywhere; the kernel's own mechanisms are enough (D-03); the worker keeps `CAP_SYS_ADMIN` out of the daemon (STANDARD TB-01). | S-08 |
| D-02 | The unit of isolation is the cell: a process tree in its own user, mount, PID, IPC, UTS and (by policy) network namespace, in its own cgroup v2 subtree, under a Landlock ruleset, a seccomp filter and an nftables egress policy, with a private writable overlay over a read-only view of the host. | Every boundary Linux offers, applied together, by default. | S-01, S-02 |
| D-03 | Rights are capabilities: typed, unforgeable tokens held by the daemon on behalf of a cell, naming a resource and a right set. Types: path (a tree, read/write/exec), exec (a binary and argument policy), net (hosts, ports, protocols), secret (a named secret, delivered by file descriptor or proxy, never by environment), model (a model and a budget), budget (CPU seconds, memory, wall time, tokens, money, network bytes), spawn (the right to create sub-cells with an attenuation ceiling), ledger (read of one's own record). | The seL4 model of the heritage, mapped to Linux objects. | S-02, S-11 |
| D-04 | Attenuation only: a capability passed to a sub-cell is a subset of the giver's; the daemon checks it; a widening is refused and recorded. | S-05. | S-05 |
| D-05 | The ledger is append-only, hash-chained, one per host, with one stream per cell: every grant, exec, file write (as a content-addressed blob), network connection, model call (prompt and response hashes always, content by policy), spawn, snapshot and policy decision. Signed per segment with ML-DSA in hybrid with Ed25519. | S-03; directive 14 of the heritage. | S-03, S-11 |
| D-06 | Replay: a ledger stream plus the snapshots it references reproduces the cell's file state at any point; a diff between two points is a first-class command. | S-03, S-04. | S-03 |
| D-07 | Snapshots are of the cell's overlay upper directory, content-addressed; rollback replaces the upper directory; fork creates a sibling cell from a snapshot with the same or narrower capabilities. Btrfs or overlayfs with reflinks when available, plain copy otherwise. | S-04 without a file-system requirement. | S-04 |
| D-08 | Model access is a capability to the model gateway (`zmodel`), which serves local models (llama.cpp server and vLLM, Intel first through oneAPI and OpenVINO, ROCm second) and routes to remote APIs (the messages-format provider first, R-MDL-02) with the same request record, token counting and budget enforcement. | S-06, S-07; one interface, one ledger entry format. | S-06, S-07 |
| D-09 | Delegation is spawning: a cell with a spawn capability creates sub-cells, each a child in the cgroup tree and the ledger; budgets are allocated from the parent's; a parent sees its children's ledgers; a child never sees its parent's. | S-05. | S-05 |
| D-10 | Telemetry per cell from cgroups and eBPF: CPU, memory, I/O, network bytes, syscall counts, model tokens and cost; per-host lock-free trace buffers in the heritage format for the daemon's own events. `zc top` shows the tree live. | Directive 13 of the heritage. | S-11 |
| D-11 | Policy is data: a cell's rights and budgets are a `cell.zon` file; a policy controller (2.0) may rewrite parameters through the same interface; the daemon enforces and never learns. | Directives 6 to 10 of the heritage, kept in user mode. | S-11 |
| D-12 | Own code is Zig 0.17.0, built for x86-64-v3, linked dynamically against Debian 13 C libraries where the standard library is not yet mature (`libcurl4` and `libssl3` for the model gateway's provider calls, `libseccomp2`); each library is named in its chapter, never vendored, never patched; no C source of our own. The Core is Apache-2.0 (see `LICENSE`), so a dependency whose licence forbids linking into an Apache-2.0 binary is not linked: the cell firewall is applied by invoking `/usr/sbin/nft` (Debian package `nftables`, GPL-2.0-only) as a subprocess with an argument vector, not through `libnftables` (06-network, docs/dependencies.md). No shell in the product; Python nowhere in the product. The Debian package is built by `zig build`. The daemon runs as a system user with the capabilities it needs (`CAP_SYS_ADMIN` for namespaces and mounts, dropped in the worker that runs the cell) and nothing else runs as root. | S-10. One language for the trusted code; Debian carries the C underneath. Chosen for safety, the C ABI and a single toolchain, not for speed: the daemon has no hot path. | S-10 |
| D-13 | The first hosted agent is the reference coding agent: a cell profile that gives it its working tree, its tools, its network egress to the messages-format provider and the package registries it needs, a model budget, and nothing else; the profile is a document in the repository and a test in the matrix. | S-09. | S-09 |
| D-14 | Releases 0.1 to 0.9 build the Core on one host; 1.0 is public with the reference coding agent hosted; 2.0 adds cells across hosts, policy controllers and the GPU buffer path. | Same cadence as the OS. | S-12 |
| D-15 | Name: Zethro Core. Its mark is the three-blade turbine of `theme/mark/core` in the OS repository. | Decided 2026-10-16. | - |

## 3. Releases

Eleven releases, each defined by a demonstrable condition. A release is complete when its
condition is met in the test matrix, not when its work is declared finished.

| Rel | Name | Done when |
|---|---|---|
| 0.1 | Cell | `zc run -- sh` starts a shell in a cell with every boundary of D-02 and no rights; it cannot read the home directory, reach the network or see other processes; the cell dies with its budget. |
| 0.2 | Capabilities | A `cell.zon` grants paths, exec and budgets; the shell in the cell can do exactly that and nothing more; a widening on spawn is refused. |
| 0.3 | Ledger | Every boundary crossing of 0.2 is in the ledger; `zc ledger` prints it; segments verify; a tampered byte is detected. |
| 0.4 | Snapshots | `zc snap`, `zc rollback`, `zc fork`, `zc diff` work on a cell's overlay; replay from the ledger reproduces a snapshot byte for byte. |
| 0.5 | Network | Net capabilities with host, port and protocol; nftables per cell; DNS through the daemon; a denied connection is ledgered. |
| 0.6 | Model gateway | `zmodel` routes to a remote API with token and money budgets; every call ledgered; a budget overrun stops the cell cleanly. |
| 0.7 | Local models | `zmodel` serves a local model on an Intel GPU and on CPU; the same cell profile works local and remote. |
| 0.8 | Delegation | Spawn trees with attenuation and budget allocation; `zc top` shows the tree; a parent reads its children's ledgers. |
| 0.9 | Reference coding agent | The reference coding agent runs under the Core on Zethro OS and on Debian 13 with the profile of D-13, completes the reference tasks of `docs/spec/09-testing.md`, and its ledger is complete. |
| 1.0 | Public release | Debian package in the `zethro` repository; documents and website; the reference coding agent's profile and two more agent profiles. |
| 2.0 | Fabric | Cells across hosts; policy controllers; DMABUF buffer path for local models; ledger streams merged across hosts. |

## 4. Requirements

A requirement is a single verifiable statement. The groups follow the structure of the
system: architecture, the cell, capabilities, ledger, snapshots, network, models,
delegation, telemetry, interface, security, pipeline and documentation.

### 4.1 ARCH: architecture

The product consists of a daemon holding all authority, a command-line client and a
library exposing the same interface to programmes.

| ID | Requirement | Pri | Rel | Src | Chk | St |
|---|---|---|---|---|---|---|
| R-ARCH-01 | The Core runs on Linux 6.12 or later with cgroups v2, user namespaces, Landlock ABI 5, seccomp and nftables, without a kernel module. | M | 0.1 | S-08 | T | O |
| R-ARCH-02 | One Debian package installs the daemon with its worker, the command, the library and the gateway; its only dependencies are Debian 13 packages (the C libraries of D-12). | M | 0.1 | S-08 | I | O |
| R-ARCH-03 | The daemon never executes a command, reads a file or opens a connection on a cell's behalf outside a capability check. | M | 0.2 | S-02 | U | O |
| R-ARCH-04 | The daemon takes no decision that depends on chance or unspecified timing; the same ledger and profile give the same decisions. | M | 0.3 | S-11 | U | O |
| R-ARCH-05 | A daemon crash loses no ledger segment that was acknowledged to a cell. | M | 0.3 | S-03 | T | O |
| R-ARCH-06 | The library exposes the whole API with a C header; `zc` is a client of the library. | M | 0.2 | S-10 | I | O |

### 4.2 CELL: cells

A cell is the isolation unit. It holds no rights at creation; each right is added by a
capability granted through the daemon, which retains the authority to use it.

| ID | Requirement | Pri | Rel | Src | Chk | St |
|---|---|---|---|---|---|---|
| R-CELL-01 | A new cell has no rights: no readable path outside its runtime view, no network, no visible host process, no secret. | M | 0.1 | S-02 | T | O |
| R-CELL-02 | A cell's view of the host is read-only and limited to the paths its capabilities name; writes go to a private overlay. | M | 0.2 | S-02 | T | O |
| R-CELL-03 | A cell's processes cannot escape the cell by any of: fork, exec, setuid binaries, mounts, ptrace, device nodes, abstract sockets, user namespace creation. | M | 0.1 | S-02 | T | O |
| R-CELL-04 | A cell stops when any of its budgets is exhausted; its ledger says which. | M | 0.2 | S-01 | T | O |
| R-CELL-05 | Starting a cell takes under 150 ms on the reference box. | S | 0.4 | S-12 | T | O |
| R-CELL-06 | A cell has a stable identity (host, id, parent, profile hash) that appears in every ledger entry it causes. | M | 0.3 | S-01 | U | O |

### 4.3 CAP: capabilities

A capability is a typed token naming a resource and a set of rights. It is held by the
daemon on behalf of the cell; the cell can exercise it but cannot copy or forge it. A
capability passed to a sub-cell is a subset of the original.

| ID | Requirement | Pri | Rel | Src | Chk | St |
|---|---|---|---|---|---|---|
| R-CAP-01 | Capability types path, exec, net, secret, model, budget, spawn and ledger exist with the rights of D-03. | M | 0.2 | S-02 | U | O |
| R-CAP-02 | A capability cannot be forged, guessed or replayed from one cell in another. | M | 0.2 | S-02 | U | O |
| R-CAP-03 | Passing a capability to a sub-cell can only narrow it; the daemon refuses and records a widening. | M | 0.2 | S-05 | U | O |
| R-CAP-04 | A capability can be revoked at any time; the effect is immediate for new operations and recorded. | M | 0.3 | S-02 | T | O |
| R-CAP-05 | Secrets reach a cell as a file descriptor or through a proxy that adds them to a request; they never appear in the cell's environment, arguments or ledger content. | M | 0.5 | S-02 | T | O |
| R-CAP-06 | Exec capabilities name a binary by path and content hash and an argument policy; a changed binary is refused. The argument policy is enforced where the daemon builds the command line; inside a cell only the binary is enforced. | M | 0.2 | S-02 | U | O |

### 4.4 LED: ledger

The ledger is the authoritative record of cell activity: append-only, hash-chained so that
alteration is detectable, and signed so that the chain can be verified independently of
the host that produced it.

| ID | Requirement | Pri | Rel | Src | Chk | St |
|---|---|---|---|---|---|---|
| R-LED-01 | Every boundary crossing of a cell is a ledger entry with time, cell identity, capability used, operation, outcome and content hash. | M | 0.3 | S-03 | U | O |
| R-LED-02 | The ledger is hash-chained; `zc ledger verify` detects any change, deletion or reordering. | M | 0.3 | S-03 | U | O |
| R-LED-03 | Segments are signed with ML-DSA-65 (FIPS 204) in hybrid with Ed25519; Ed25519 comes from the Zig standard library, ML-DSA-65 from `libssl3` (OpenSSL 3.5) until the standard library provides it; no own cryptographic algorithm is written. | M | 0.3 | S-11 | U | O |
| R-LED-04 | File writes are recorded as content-addressed blobs so that any written file can be recovered from the ledger alone. | M | 0.4 | S-03 | T | O |
| R-LED-05 | Model calls record the prompt hash, response hash, model, tokens and cost always, and the content when the profile says so. | M | 0.6 | S-06 | U | O |
| R-LED-06 | Writing an entry costs the cell under 50 microseconds on the reference box; the ledger is never on the cell's data path. | S | 0.9 | S-11 | T | O |
| R-LED-07 | `zc ledger` prints, filters and exports (JSON lines) a stream; `zc diff` shows the file changes between two points. | M | 0.4 | S-03 | T | O |

### 4.5 SNP: snapshots

A snapshot captures the writable state of a cell at a point in time. Snapshots and the
ledger together provide rollback, forking and comparison between points.

| ID | Requirement | Pri | Rel | Src | Chk | St |
|---|---|---|---|---|---|---|
| R-SNP-01 | `zc snap` captures a cell's overlay as a content-addressed snapshot in under 2 seconds for 1 GiB of changes on the reference box. | M | 0.4 | S-04 | T | O |
| R-SNP-02 | `zc rollback` returns a cell to a snapshot; the cell's processes are stopped first and the ledger records both. | M | 0.4 | S-04 | T | O |
| R-SNP-03 | `zc fork` creates a sibling cell from a snapshot with the same or narrower capabilities and its own ledger stream. | M | 0.4 | S-04 | T | O |
| R-SNP-04 | Replaying a ledger stream from a snapshot reproduces the later snapshot byte for byte. | M | 0.4 | S-03 | T | O |
| R-SNP-05 | Snapshots use reflinks or btrfs when the host offers them and plain copies otherwise, with the same results. | M | 0.4 | S-08 | T | O |

### 4.6 NET: network

A cell has no network access by default. Access is granted per host, port and protocol,
and every denied attempt is recorded.

| ID | Requirement | Pri | Rel | Src | Chk | St |
|---|---|---|---|---|---|---|
| R-NET-01 | A cell without a net capability has no network namespace route out, not even loopback to the host. | M | 0.1 | S-02 | T | O |
| R-NET-02 | A net capability names hosts (names or prefixes), ports and protocols; the daemon renders it to nftables in the cell's namespace. | M | 0.5 | S-02 | T | O |
| R-NET-03 | Name resolution goes through the daemon, which answers only for names a capability allows and records every query. | M | 0.5 | S-03 | T | O |
| R-NET-04 | A denied connection is recorded with the destination and the capability that would have allowed it. | M | 0.5 | S-03 | T | O |
| R-NET-05 | Bytes in and out per cell are counted and count against a budget when one is set. | S | 0.9 | S-01 | T | O |

### 4.7 MDL: models

Models are resources: reached through a gateway, charged to a budget, recorded in the
ledger. A cell requests a role; the host configuration maps the role to a local or remote
model.

| ID | Requirement | Pri | Rel | Src | Chk | St |
|---|---|---|---|---|---|---|
| R-MDL-01 | `zmodel` presents one HTTP listener to cells with two routes, `/v1/messages` (the messages format) and `/v1/chat/completions` (the chat completions format); the cell never holds a provider key. | M | 0.6 | S-06 | T | O |
| R-MDL-02 | Remote routing to the messages-format provider, the provider that defines the messages format (Anthropic Messages API), with token and money budgets per capability; an overrun stops the cell cleanly with a ledger entry. | M | 0.6 | S-06 | T | O |
| R-MDL-03 | Local serving through llama.cpp server on CPU and on Intel GPU (oneAPI, OpenVINO); the model file is pinned by hash in the profile. | M | 0.7 | S-07 | H | O |
| R-MDL-04 | vLLM serving on Intel GPU as a second backend with the same interface. | S | 0.7 | S-07 | H | O |
| R-MDL-05 | ROCm backends for both servers. | C | 2.0 | S-07 | H | O |
| R-MDL-06 | A cell profile names a model by role (planner, coder, embedder) and the host maps roles to local or remote models; the cell does not change. | M | 0.7 | S-06 | T | O |
| R-MDL-07 | Model responses to a cell pass through a DMABUF or shared-memory path without a copy in the daemon when local. | C | 2.0 | S-11 | T | O |

### 4.8 DEL: delegation

Delegation is the creation of a sub-cell by a cell. Rights and budgets of the sub-cell are
derived from the parent's. Visibility in the resulting tree is downward only.

| ID | Requirement | Pri | Rel | Src | Chk | St |
|---|---|---|---|---|---|---|
| R-DEL-01 | A cell with a spawn capability creates sub-cells up to its ceiling in depth and count; each is a child in the cgroup tree and the ledger. | M | 0.8 | S-05 | T | O |
| R-DEL-02 | A sub-cell's budgets are allocated from the parent's and returned when it ends. | M | 0.8 | S-05 | T | O |
| R-DEL-03 | A parent reads its children's ledgers and snapshots; a child cannot read its parent's or siblings'. | M | 0.8 | S-05 | T | O |
| R-DEL-04 | Ending a parent ends its subtree; the ledger records the cause. | M | 0.8 | S-05 | T | O |
| R-DEL-05 | `zc top` shows the live tree with budgets, rates and the last ledger entry per cell. | M | 0.8 | S-01 | T | O |

### 4.9 TEL: telemetry

Resource consumption per cell is measured from kernel accounting and exported only to
destinations named by a capability.

| ID | Requirement | Pri | Rel | Src | Chk | St |
|---|---|---|---|---|---|---|
| R-TEL-01 | Per cell: CPU time, memory peak, I/O bytes, network bytes, syscalls by class, model tokens and cost, from cgroups and eBPF. | M | 0.9 | S-11 | T | O |
| R-TEL-02 | The daemon's own events go to per-CPU lock-free trace buffers in the heritage record format; a disabled class costs one test. | S | 0.9 | S-11 | U | O |
| R-TEL-03 | Telemetry is exported as JSON lines and as OpenMetrics; nothing is sent anywhere unless a capability names the destination. | M | 0.9 | S-02 | T | O |

### 4.10 API: command and library

One command-line client, one versioned socket protocol, one profile format.

| ID | Requirement | Pri | Rel | Src | Chk | St |
|---|---|---|---|---|---|---|
| R-API-01 | `zc run`, `zc ls`, `zc grant`, `zc revoke`, `zc ledger`, `zc snap`, `zc rollback`, `zc fork`, `zc diff`, `zc merge`, `zc top`, `zc stop` cover every function; each has `--json`. | M | 0.8 | S-10 | T | O |
| R-API-02 | The daemon's socket protocol is versioned and documented in a chapter; a client of version N works with daemon N and N+1. | M | 0.3 | S-10 | U | O |
| R-API-03 | The socket is reachable only by the daemon's group; a cell talks to the daemon through a per-cell socket that carries only its own identity. | M | 0.2 | S-02 | T | O |
| R-API-04 | A cell profile is a `cell.zon` file that validates against a schema; an invalid profile is refused with the line and the reason. | M | 0.2 | S-10 | U | O |

### 4.11 SEC: security

Default deny applies to every resource class. Boundaries are tested on every commit. The
daemon holds the minimum privilege required to construct a cell.

| ID | Requirement | Pri | Rel | Src | Chk | St |
|---|---|---|---|---|---|---|
| R-SEC-01 | Default deny everywhere: paths, exec, network, secrets, models, spawn. | M | 0.2 | S-02 | T | O |
| R-SEC-02 | The daemon runs as its own user; `CAP_SYS_ADMIN` is used only to build a cell and dropped in the worker that runs it. | M | 0.1 | S-10 | I | O |
| R-SEC-03 | Every input that crosses a trust boundary (profile, socket message, ledger segment, model response) is validated against a schema before use. | M | 0.2 | S-10 | U | O |
| R-SEC-04 | The escape tests of R-CELL-03 run in the matrix on every commit; `tests/escape/` holds one test per entry of the escape catalogue in `docs/spec/07-security.md`, and the two lists are equal. | M | 0.1 | S-02 | T, I | O |
| R-SEC-05 | Secrets at rest are in the host's keyring or a file readable by the daemon only; never in the repository, the ledger or a profile. | M | 0.5 | S-02 | I | O |
| R-SEC-06 | A security review by a second agent of every increment that touches cell construction, capabilities or the ledger, recorded in the increment. | M | 0.1 | S-10 | I | O |

### 4.12 PIPE: build, package, test

One build entry point, one test matrix, one package, reproducible output.

| ID | Requirement | Pri | Rel | Src | Chk | St |
|---|---|---|---|---|---|---|
| R-PIPE-01 | `zig build` builds daemon, command, library and package; `zig build check` runs lint, unit tests and the container matrix. | M | 0.1 | S-10 | T | O |
| R-PIPE-02 | The matrix runs cells on Debian 13, Ubuntu LTS and Zethro OS in containers and in a VM, with and without btrfs, with and without a GPU. | M | 0.8 | S-08 | T | O |
| R-PIPE-03 | The Debian package installs the daemon as a systemd service and `zc` on the path; removal leaves no cell running. | M | 0.9 | S-08 | T | O |
| R-PIPE-04 | Reproducible builds: same inputs, same bytes. | M | 0.9 | S-10 | T | O |

### 4.13 DOC: documentation and agents

Documentation is part of the product and is kept current with the code at every release.

| ID | Requirement | Pri | Rel | Src | Chk | St |
|---|---|---|---|---|---|---|
| R-DOC-01 | Each chapter of `docs/spec/` is current with the code at every release; `zig build check` fails on an unreferenced rule ID. | M | 0.1 | S-10 | A | O |
| R-DOC-02 | The reference coding agent's profile is documented with every capability and the reason for it. | M | 0.9 | S-09 | I | O |
| R-DOC-03 | Two more agent profiles (a shell agent and a custom Zig agent using the library) ship with 1.0. | M | 1.0 | S-12 | T | O |
| R-DOC-04 | A heritage document maps every kernel directive to its Linux form or marks it out of scope. | M | 0.1 | S-11 | I | O |

## 5. Limits of release 1.0

Scope exclusions of release 1.0.

| ID | Limit |
|---|---|
| L-01 | One host; cells do not span machines. |
| L-02 | Linux only, amd64 only; no macOS or Windows host. |
| L-03 | No GUI; `zc top` is a terminal tool; a web view is 2.0. |
| L-04 | Local models through llama.cpp and vLLM only; no own inference code. |
| L-05 | The ledger is per host and is not replicated; backup is the host's. |
| L-06 | Policy controllers (learning agents that tune budgets) are 2.0; 1.0 enforces static profiles. |

## 6. Risks

Identified risks and their mitigations.

| ID | Risk | Mitigation |
|---|---|---|
| K-01 | Linux isolation has gaps; a cell escapes. | Every boundary applied together (D-02); escape tests in the matrix (R-SEC-04); a cell is never root; the daemon's privileges are minimal. |
| K-02 | The reference coding agent needs rights the profile does not foresee and fails silently. | The denied-operation ledger entries say exactly what was missing; the profile is grown from the ledger, not guessed. |
| K-03 | Ledger volume on a busy agent. | Hashes by default, content by policy; segments compressed and rotated; the cost budget of R-LED-06. |
| K-04 | Intel GPU stacks move fast and break. | Pinned versions in the matrix; CPU backend always present; ROCm second. |
| K-05 | The Core becomes a container runtime by accident. | The cell is for agents: capability types are agent-shaped (model, budget, spawn); no image format, no registry. |
| K-06 | Two repositories drift (OS and Core). | The OS matrix runs the Core's smoke test from 0.9; the Core's package list is in the OS package list. |

## 7. Repository

| Path | Content |
|---|---|
| `build.zig` | Everything: daemon, command, library, package, matrix |
| `src/daemon/` | `zcored`: cells, capabilities, ledger, snapshots, network, spawn |
| `src/worker/` | `zcore-worker`: the privileged cell builder of TB-01 |
| `src/zc/` | The command |
| `src/lib/` | `libzcore` and `zcore.h` |
| `src/zmodel/` | The model gateway |
| `profiles/` | `coding-agent.zon`, `shell-agent.zon`, `zig-agent.zon` |
| `tests/` | Unit tests, escape tests, matrix cells and expectation files |
| `heritage/` | The kernel design documents that the Core inherits from, read-only |
| `docs/` | This document, `spec/01-overview.md` to `spec/11-packaging.md`, `execution_plan.md`, `STANDARD.md`, `STYLE.md`, `PROCESS.md` |

Chapters of `docs/spec/`, each the means for the requirement groups it names:

| Chapter | Groups |
|---|---|
| `01-overview.md` | ARCH |
| `02-cells.md` | CELL, DEL |
| `03-capabilities.md` | CAP |
| `04-ledger.md` | LED |
| `05-snapshots.md` | SNP |
| `06-network.md` | NET |
| `07-security.md` | SEC, the escape catalogue of R-SEC-04 |
| `08-models.md` | MDL |
| `09-testing.md` | the matrix, the reference tasks of release 0.9 |
| `10-interfaces.md` | API, TEL |
| `11-packaging.md` | PIPE, DOC |

## 8. Revision history

| Rev | Date | Change |
|---|---|---|
| 4 | 2026-10-23 | Amendments decided on the findings of C01.1 and C01.2: R-CAP-06 states where the argument policy is enforced; `zc merge` in R-API-01; D-12 no longer gives ML-DSA as a reason for `libssl3`; network bytes in the budget of D-03. Rename: the hosted agent is the reference coding agent, its profile `profiles/coding-agent.zon`; the provider is the messages-format provider, the format named once in R-MDL-02. |
| 3 | 2026-10-18 | Second review round: D-12 names Debian packages; R-LED-03 sources ML-DSA from `libssl3`; R-MDL-01 names the two routes; R-SEC-04 made checkable against a catalogue; layout lists `src/worker/` and the spec chapters. |
| 2 | 2026-10-18 | D-01 names the worker and the gateway; R-ARCH-02 states the package and its dependencies (independent review finding). |
| 1 | 2026-10-16 | First revision: sources, 15 decisions, releases 0.1 to 2.0, 68 requirements, limits, risks, layout. |
