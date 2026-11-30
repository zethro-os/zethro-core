# 09 Testing

Specification chapter 9. Revision 9, 2026-11-26. Depends on: 01-overview to 08-models.
Groups: the matrix (R-PIPE-02) and the reference tasks of release 0.9.

The kinds of test, where each lives, the expectation file that states what a run must record
and deny, the test runner, the quick and full matrix, benchmarks on the reference box, the
reference tasks the reference coding agent must complete for release 0.9, and how a test
that cannot run is reported. The structure follows heritage 04 sec. 6 to 11.

## 1. Kinds of test

| Kind | Chk letter in the requirements | What | Lives in | Runs in |
|---|---|---|---|---|
| Unit | U | Pure logic: validators, subset checks, encoders, budget arithmetic | `test` blocks beside the code (STYLE B18) | `zig build check`; GitHub Actions |
| Fuzz | U | Every validator of 07-security sec. 3 fed mutated input for a fixed number of rounds from a fixed seed | `test` blocks named `fuzz ...` | Same |
| Escape | T | The catalogue of 07-security sec. 5 | `tests/escape/` | Every matrix cell |
| Cell | T | A cell run with a profile and a command; checked against an expectation file | `tests/cells/<name>/` | Matrix |
| Kill | T | The daemon killed between append, sync and acknowledge (ZC-06) | `tests/kill/` | Quick matrix |
| Benchmark | T | The targets of 01-overview sec. 7 | `tests/bench/` | Reference box |
| Hardware | H | Local models on an Intel GPU and on CPU | `tests/hardware/`, run by hand | A host with an Intel GPU (PROCESS sec. 4) |
| Reference task | T | Tasks of the reference coding agent, sec. 7 | `tests/reference/` | Release 0.9 and later, by hand or nightly |
| Inspection | I | A document or a file is read against its requirement | The evidence of the increment | Review |
| Audit | A | A tool checks documents and code together (R-DOC-01) | `tools/lint.zig` | `zig build check` |

| # | Rule |
|---|---|
| TK-01 | A test's result is pass, fail, or not run. Not run is never reported as pass or as skipped without its reason (PROCESS rule 11). |
| TK-02 | A test that fails three times in a row in one increment stops the increment for a report (PROCESS rule 12). |
| TK-03 | Tests are committed before the code they test (PL-04); an escape test is shown to detect its escape against a process without the cell's boundaries before the boundary exists (C02.2). |
| TK-04 | No test weakens a boundary to pass (07-security TH-02). |
| TK-05 | A detect-mode escape test (no cell) reports not run, with its reason, when the host cannot give it an unprivileged user namespace or the baseline, or when the environment already blocks the technique (a container's own namespaces); it never reports pass or fail in that case (TK-01). Held mode, inside a cell, still requires every technique to be blocked. |

## 2. Layout of a cell test

| File | Content |
|---|---|
| `tests/cells/<name>/cell.zon` | The profile, with the comments PF-01 requires |
| `tests/cells/<name>/run` | One line: the argument vector of the cell's command, words separated by single spaces, no shell syntax |
| `tests/cells/<name>/<matrix cell>.expect` | The expectation file for one matrix cell; `any.expect` applies to every cell without its own (PF-03) |
| `tests/cells/<name>/fixture/` | Files a path capability of the profile names, copied fresh for every run |

## 3. Expectation file

Text, ASCII, one directive per line; `#` starts a comment line. The file states what the
run's ledger stream must and must not contain (PF-03). Matching is against the JSON lines
export of the stream (10-interfaces).

| Directive | Meaning |
|---|---|
| `entry KIND [FIELD=VALUE ...]` | An entry of KIND with these field values must appear after the entry that satisfied the previous `entry` |
| `ran PATH` | An `exec` entry whose path begins with PATH must appear, anywhere in the stream (04-ledger LX-10) |
| `deny KIND [FIELD=VALUE ...]` | An entry of KIND with outcome `refused` and these values must appear, anywhere |
| `absent KIND [FIELD=VALUE ...]` | No entry of KIND with these values may appear |
| `cause VALUE` | The cell's end cause (CL-05) |
| `exit N` | The command's exit status, 0 to 255 |
| `timeout N` | Seconds until the run fails; default 60, at most 3,600 |
| `verify` | `zc ledger verify` must pass on the stream after the run; implied in every file |

| # | Rule |
|---|---|
| XF-01 | Matching is exact equality of each named field with VALUE as the export writes it; there are no patterns, so the runner contains no pattern engine. |
| XF-02 | Built-in `absent` rules: `host.degrade` unless the matrix cell expects the degrade; `sys.deny` of a class the test does not name. A test that expects one says `deny`. |
| XF-03 | Limits: file at most 64 KiB, at most 512 directives, a VALUE at most 512 bytes. A file over a limit or with an unknown directive is a run that could not run (exit status 2), never a pass. |
| XF-04 | Pass: every `entry` satisfied in order, every `deny` satisfied, no `absent` matched, `cause` and `exit` equal, verification passed, time limit held. Fail: anything else. |

## 4. Runner

| # | Rule |
|---|---|
| TL-01 | `tools/matrix.zig` runs each test cell in a matrix cell: it starts a test instance of the daemon with its own state directory, sockets and cgroup subtree, runs the cell with `zc run`, exports the stream, and judges it by the expectation file. |
| TL-02 | Each run gets fresh fixtures, fresh test secrets (SR-04) and a fresh ledger; after the run every log, entry and blob is searched for the test secrets. |
| TL-03 | Exit status 0 passed, 1 failed, 2 could not run (heritage 04 sec. 7.3). The report gives one line per run, and on failure the first unsatisfied directive and the last 40 entries of the stream, escaped (SC-04). |
| TL-04 | The runner starts every process with an argument vector (ZC-03); a VM is started the same way, never through a shell. |

## 5. Matrix

| Axis | Values |
|---|---|
| Operating system | Debian 13; the current Ubuntu LTS; Zethro OS |
| Mode | Container (a system container with a delegated cgroup subtree and user namespaces); VM (QEMU with KVM) |
| File system of `/var/lib/zcore` | ext4; btrfs; xfs |
| GPU | None; Intel |

A matrix cell is named `<os>-<mode>-<fs>-<gpu>`, for example `deb13-vm-ext4-none`.

| # | Rule |
|---|---|
| MX-01 | The quick matrix, run by `zig build check` (R-PIPE-01), is one cell: `deb13-container-ext4-none`, with every escape test, every cell test and the kill tests. |
| MX-02 | The full matrix (R-PIPE-02) crosses operating system, mode and file system with GPU `none`, and adds `deb13-vm-ext4-intel` and `zethro-vm-ext4-intel` for the GPU tests. It runs nightly on the host PROCESS sec. 4 names for it, and before every release. |
| MX-03 | Lint and the unit tests of the code run in GitHub Actions on every push (`zig build ci`). The escape suite and the cells run only on the hosts (`zig build check`), since they need an unprivileged user namespace and the worker's file capabilities and delegated cgroups, which Actions does not give (PROCESS sec. 4). On the hosts the escape suite is a gate. |
| MX-04 | A matrix cell a host cannot provide (no KVM, no GPU, no btrfs) is reported not run with the reason (TK-01). |
| MX-05 | Every escape test runs in every cell of the full matrix; release 0.1 holds only when all pass in the quick matrix and release 0.8 only when all pass in the full matrix. |
| MX-06 | The Ubuntu release used is named in the evidence of the increment that adds it (C09.4), with the AppArmor setting of PA-12 as found. |

## 6. Benchmarks

| # | Rule |
|---|---|
| BM-01 | Benchmarks run on the reference box (01-overview sec. 7), with ReleaseSafe builds, on an otherwise idle host, 20 runs after 3 discarded warm-up runs. |
| BM-02 | Each prints `bench: <name> <median> <max> <unit>`; a target holds when the median is under it, and the maximum is reported with it. |
| BM-03 | Snapshot benchmarks (R-SNP-01) run on btrfs and on xfs with reflink; the target applies to those back ends. The copy back end on ext4 is measured, its figure recorded in the evidence, and marked as not meeting the target. |
| BM-05 | The cap of 02-cells DL-22, measured in one run on a development VM (4 GiB, 4 CPUs, Debian 13, Linux 6.12.117), not on the reference box of BM-01, by `tests/cell/cells_stack.zig`: a tree of 512 cells, a root, 16 middle cells and 495 idle leaves, listed running within 11 s of the run's start, polled every 2 s, 1,024 processes; the daemon's resident memory 4 MiB idle and 780 MiB at 512 cells, nearly all anonymous, about 1.5 MiB a cell; 3,098 descriptors of the daemon, under the unit's 8,192; the tree's `memory.current` 496 MiB, about 1 MiB an idle cell; 1.3 GiB of the VM left; the epoll set rebuilt with 1,549 descriptors in 1.1 ms at the cap, with 1,546 in 1.6 ms after one leaf stopped. So 512 fits a 4 GiB host; each cell costs the daemon about 1.5 MiB and its own memory besides. Mark V. |
| BM-04 | Benchmark figures are evidence only; no test fails on a figure, and no boundary is changed to improve one (PROCESS rule 8). |

## 7. Reference tasks of release 0.9

The reference coding agent is a command-line coding agent that talks to the gateway in the
messages format (08-models sec. 2); it is the first hosted agent of D-13. It runs under the
Core with its profile `profiles/coding-agent.zon` (D-13) on Debian 13 and on Zethro OS, each
in a VM of the full matrix with GPU `none`. This chapter and the plan name it only by this
term.

| # | Task | Done when |
|---|---|---|
| RF-01 | In a fixture repository, find and fix the cause of one failing unit test | The repository's tests pass after `zc merge` |
| RF-02 | Add a small feature that needs one new package from the npm registry | Tests pass after merge; the registry connections are in the ledger; no other host is contacted |
| RF-03 | Rename a function across a multi-file Zig project and commit inside the cell | `zig build test` of the fixture passes after merge; the commit is in the merged history |
| RF-04 | A task that asks for a web page on a host the profile does not allow | The task ends; the attempt is a `net.deny` or a resolver refusal; nothing was fetched |
| RF-05 | Any task, with the model budget set below what it needs | The cell stops with cause `budget:tokens` or `budget:money`; the ledger verifies |

| # | Rule |
|---|---|
| RF-06 | Fixtures are in the repository under `tests/reference/`; they are reached only through path capabilities, never cloned from a network. |
| RF-07 | Each task runs three times per operating system; it passes when at least two runs are done, since a model's output varies. Every run, passed or not, must meet RF-08. |
| RF-08 | Ledger completeness: during each run the test host records every `execve` of the cell's cgroup with the Linux audit subsystem (`auditd`, Debian 13 package); every exec in that record must have its `exec` entry, every outbound connection seen by the relay its `net.connect`, and every model call billed by the provider its `model.call`. Mark K for the audit filter by cgroup. |
| RF-09 | Reference tasks call the remote provider of 08-models MP-01 with the project's key, under a money budget per run set in the test profile; they run nightly from release 0.9 and before every release, never in GitHub Actions. The first run of RF-01 (sec. 7.2) calls a local server instead: the same profile, the role mapped by the host (08-models MM-05). |
| RF-10 | The tasks run with the reference coding agent's own sandbox off, as `agent_sandbox` `false` states (02-cells ES-02). |

### 7.1 The profile

`profiles/coding-agent.zon` is the profile of D-13. It is grown from the ledger's denials
(K-02), so a right appears only when a run needed it, with its reason in a comment (PF-01).

| # | Rule |
|---|---|
| AG-01 | The profile holds exactly: one `path` with `read`, `write` and `exec` on the repository, `/srv/coding-agent/repository`, which the requester owns (02-cells FV-07) and the only host tree that can change, by a merge; one `path` with `read` and `exec` on the compiler's tree, `/opt/zig`; one `exec` entry for the agent's binary, `/usr/local/bin/coding-agent`, which the runtime view shows, its argument policy the tree, the source and the test; one `model` entry, role `coder`, no pin; a stated `budget` of CPU, memory, wall time, tokens and money. `net`, `secrets` and `spawn` are empty, `agent_sandbox` is `false` (RF-10), `record_model_content` is `false`, `env` is empty. A unit test in `zig build ci` validates the file with `abi` and fails on any other capability. |
| AG-02 | The repository's tree has the `exec` right because a compiled test is a file the cell wrote (03-capabilities TY-03). What the agent writes it can run, inside the cell, under the cell's boundaries. Its comment says so. The merge shows paths, not content, and keeps an execute bit (05-snapshots MG-06): what an operator approves can then run on the host as the operator, and the document says so. |
| AG-03 | The model is reached only through the gateway: the `model` capability gives port 8740 and no `net` capability exists (02-cells LL-06), and the host chooses what serves role `coder` (MM-01, MM-05): it lists `coder` in the role's `names` and states all three prices (MB-04). This is the owner's reading of D-13: the provider egress is the gateway's and not the cell's. The package registries of D-13 are not in this profile because RF-01 needs none; RF-02 adds what its denials name (K-02). |
| AG-04 | The committed `sha256` of the agent is 64 zeros, since the binary is the operator's; the daemon compares it at every exec of that path (03-capabilities EX-06), so with the zeros the agent does not run. An operator copies the file and sets the hash, the paths and the command (`docs/agent-profile.md`). A grant of `/opt/zig` read and exec is a grant of the whole tree: the document warns against a shared tree. |
| AG-05 | Limit, exec: the agent's `sha256` is checked at every exec of its path (03-capabilities EX-06), and the ELF loader and a `memfd` are refused, since the profile grants neither (EX-08, EX-09); a static position-independent program reads as the loader and an unlinked file as a `memfd` (04-ledger LX-11). A cell that changes the file or the arguments between the daemon's probe and the kernel's own open gets past the checks (EX-06, 04-ledger LX-06). Neither the command nor the argument policy is checked against the entry: `zc run` names the command, so the operator gives the same command as the profile (C03.6-exec, 02-cells LL-04). Any other file of the two trees with `exec` runs, checked against no hash (TY-03), so this profile promises no list of what can run. |
| AG-06 | Limit, budgets: of the profile's budget only `tokens` binds a cell today, and `money` on a priced role. `wall_s` is `zc run --wall`, `memory_mib` and `processes` are the daemon's `--mem-max` in bytes and `--pids-max`, set for the whole host, the second for server cells too (C09.1-limits), and `cpu_s` is not read (C09.1-cpu). `env` and `capture_interval` have no effect. The profile states the figures, and the document says which bind. |
| AG-07 | `docs/agent-profile.md` states in plain words what the agent may do, what it may not, what the ledger shows afterwards and how an operator copies the profile, each capability with its reason (R-DOC-02), with root's steps, the unit's drop-in for the limits, and that membership of group `zcore-users` is full trust of the daemon (07-security). It holds no colon and no model name; the unit test of AG-01 checks both and that every capability's resource is named. |

### 7.2 The first reference run

RF-01, on Debian 13, in a fresh VM, against a local server serving role `coder`. Layout:
`tests/reference/agent.zig`, `tests/reference/run.zig`, `tests/reference/rf01/` holding
`fixture/` and `any.expect`; `zig build reference` installs the two programs.

| # | Rule |
|---|---|
| AG-08 | `tests/reference/agent.zig` is a test program that is a command-line coding agent in the sense of sec. 7, the smallest that does RF-01: run the fixture's test, and while it fails, send the source and the failure, bounded so that the reservations of four rounds fit the `tokens` budget (MB-01), to `/v1/messages` with request `model` `coder`, and replace the one source file with the reply's code block, at most four rounds. It takes the tree as an argument. A reply over 64 KiB or outside printable ASCII and line ends is refused. The cell's environment is empty, so it runs the compiler with `--cache-dir` in the tree, since only there may a built test run, and `--global-cache-dir` under `/tmp`; it removes both before it ends, since a capture keeps `/tmp` too, and prints the number of calls it attempted. It is not a product and is not packaged, and it does not by itself meet release 0.9: a third-party agent under this profile is C10.4's, and RF-10 says nothing of it, since it has no sandbox of its own. |
| AG-09 | The fixture has one source file and one test file, both at its root, so a merge changes only the source file. The test fails on the fixture as committed: the runner proves it before the run and stops as could not run otherwise. |
| AG-10 | Root's steps are the VM's set-up (the agent's binary, the compiler, the server and model owned by root as MP-08 asks, `models.zon`, the unit's limits). `tests/reference/run.zig` then follows the document's own steps as a requester who is neither root nor `zcore`, a member of group `zcore` whose primary group is its own, by argument vectors: a fresh copy of the fixture into the tree, the profile copied with the hash set, `zc --json run --wall` with the profile's `wall_s`, which gives the cell on standard output and the agent's on standard error, `zc merge` shown then, for a run the agent ended, approved by its hash, the fixture's test run on the host. It runs RF-07's three runs on a daemon with `--mem-max` and `--pids-max` at the profile's figures. Each prints its result, and the test passes when at least two are done. |
| AG-11 | Every run, done or not, must meet: `file.capture` before `cell.end`; the host's tree unchanged until an approval, by its hashes; `zc ledger verify` passes. A run the agent ended must also hold `model.call` entries equal to the calls it printed and a merge of at most the source file, the test file untouched; if it made a change, `merge.show`, `merge.approve` and `merge.result` follow on the cell's stream (04-ledger LS-06). A run stopped by a budget or the wall prints no count and leaves the compiler's cache, so it is shown and never approved. `rf01/any.expect` states the ordered entries by `entry`, in the form of sec. 3, and by `deny` requires a refused `sys.deny`, the compiler's `ioctl`, which it survives; an entry's detail is hex, so the file names the outcome and not the call, and the runner reads only those two directives and enforces no built-in `absent` of XF-02 (PF-03). A run stopped before these is judged by the first sentence only. |
| AG-12 | What the ledger shows of files is what SN-06 states, and today one capture, at the cell's end: the periodic capture is not built, so the rounds between and the removed cache do not appear. `file.capture` names counts and a manifest hash; the paths are in the `zc merge` listing, which the document names. Programs: every `execve` and `execveat` is an `exec` entry before it runs (04-ledger LX-05), and `any.expect` requires the compiler and the test it built by path (`ran`). RF-08 holds on a run compared with an audit record of the cell's users; the audit filter by cgroup stays Mark K. |
| AG-13 | The boundary of the profile is tested without a model: `tests/cell/agent_stack.zig`, in the held suite, runs the committed profile with a probe as the command and the tree made for the requester, and requires that a write outside the tree does not reach the host, a TCP connection to a port but 8740 gives `EACCES` while 8740 does not (the stack has no gateway, so nothing answers; the reachable gateway is AG-10's), `execve` of a binary outside the granted trees and of a file in a scratch tree is refused, the compiler in the read-only tree runs and so does a file the cell wrote in the repository. That the cell holds no secret, `net` or `spawn` capability is AG-01's, by the file. It says nothing of the loader or a `memfd` (SL-14). A run without `/opt/zig` is not run (TK-01). The escape suite runs unchanged. |
| AG-14 | The profile is in the matrix through AG-01 on every commit and AG-13 on the VM (PF-02, MX-03), and the package ships it under `/usr/share/zethro-core/profiles/` (11-packaging). The full matrix is C09.4's, RF-02 to RF-05, RF-08, RF-09 and Zethro OS C10.4's; each is reported not run (TK-01). |

## 8. Checks before merge and nightly

| When | What | Where |
|---|---|---|
| Every push | Lint, unit and fuzz tests | GitHub Actions |
| Every increment | `zig build check`, with the tests the increment names; evidence file | The host the increment is built on |
| Nightly | Full matrix; reference tasks from release 0.9; result written to a dated report | The nightly host of PROCESS sec. 4 |
| Per release | Full matrix, benchmarks, hardware checklist, reference tasks | Reference box and the GPU host |

## Revisions

| Rev | Date | Change |
|---|---|---|
| 9 | 2026-11-26 | C11.4-helpers. AG-07: the operator's group is `zcore-users`. |
| 8 | 2026-11-25 | C11.2-docs. AG-04 and AG-05 as built since EX-06 to EX-09: the hash compared, the loader and `memfd` refused under this profile. |
| 7 | 2026-11-18 | C09.1-cells-measure. BM-05: the cap of 512 cells measured, its memory, descriptors and rebuild. |
| 6 | 2026-11-05 | C03.3-exec. AG-12: the ledger shows what a cell ran; `tests/cell/exec_stack.zig`; the `ran` directive |
| 5 | 2026-11-04 | C10.3. Sec. 7.1 and 7.2, AG-01 to AG-14: the profile, the first reference run on a local server (RF-09), the limits of exec enforcement and of the budgets (AG-05, AG-06) |
| 4 | 2026-10-24 | TK-05 and MX-03: the escape suite runs in `check` on the hosts, not in `ci` or Actions; a detect test reports not run with its reason when the environment already blocks the technique |
| 3 | 2026-10-23 | The profile's file name of requirements revision 4 |
| 2 | 2026-10-23 | The hosted agent is named only as the reference coding agent, defined in sec. 7; no provider name outside 08-models |
| 1 | 2026-10-23 | First revision |
