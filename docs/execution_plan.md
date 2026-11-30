# Zethro Core Execution Plan

Revision 124, 2026-11-30. Location: `docs/execution_plan.md`.

The order in which the Core is built, from the documents to release 1.0. Each increment
names what to read, which requirements it closes, its tasks and the evidence that ends it.
The process that builds an increment is `docs/PROCESS.md`; the work to do next is the first
row of section 1 that is not `accepted`.

## 1. Status

| Increment | Title | Release | State |
|---|---|---|---|
| C01.1 | Plan; chapters 01 to 03 | docs | accepted |
| C01.2 | Chapters 04 to 06 | docs | in review |
| C01.3 | Chapters 07 to 09 | docs | in review |
| C01.4 | Chapters 10 and 11 | docs | in review |
| C02.1 | Build skeleton, lint, unit test harness, CI | 0.1 | in review |
| C02.2 | Escape tests and matrix runner, before the cell | 0.1 | in review |
| C02.3 | Worker: namespaces, identifiers, file view | 0.1 | in review |
| C02.4 | Worker: Landlock, seccomp, no network | 0.1 | in review |
| C02.5 | Daemon, cgroups, budgets, `zc run` | 0.1 | accepted-pending |
| C02.6 | Licensing: Apache-2.0, dependency compliance | 0.1 | accepted-pending |
| C02.7 | Debian package of release 0.1 | 0.1 | in review |
| C02.7-key | A purge keeps the public half of the host's keys beside the ledger (MS-04, LK-02) | 0.1 | in review |
| C02.7-purgeblobs | A purge keeps the blobs the kept streams refer to (LB-03, LB-04, MS-04) | 0.9.1 | accepted |
| C02.8-unit | The daemon under `zcored.service`, its cgroup tree in the unit's (US-03, US-04, CG-02) | 0.1 | in review |
| C02.8-stop | The unit's stop ends every running cell with `stop:host` before the daemon exits (US-04) | 0.1 | in review |
| C02.8-tidy | A cut-off capture leaves no temporary file; a request off its hello's version refused (US-04, SP-12) | 0.1 | in review |
| C03.1 | `cell.zon` schema and validator | 0.2 | accepted-pending |
| C03.2 | Capability tables, handles; path, exec, budget | 0.2 | accepted-pending |
| C03.3 | Rendering path and exec capabilities | 0.2 | accepted-pending |
| C03.4 | Attenuation and the spawn check | 0.2 | accepted-pending |
| C03.5 | Library, per-cell socket, `zc` client | 0.2 | accepted-pending |
| C04.1 | Ledger entries, chain, verification | 0.3 | accepted-pending |
| C04.2 | Segment signatures | 0.3 | accepted-pending |
| C04.3 | Crash safety and determinism | 0.3 | accepted-pending |
| C04.4 | Revocation; protocol versioning | 0.3 | accepted-pending |
| C05.1 | Content-addressed blobs of file writes | 0.4 | accepted-pending |
| C05.2 | Snapshot and rollback | 0.4 | accepted-pending |
| C05.3 | Fork, replay, diff, ledger export | 0.4 | accepted-pending |
| C05.4 | Cell start time | 0.4 | accepted-pending |
| C06.1 | Net capabilities rendered to nftables | 0.5 | accepted-pending |
| C06.2 | Resolver in the daemon; denied connections | 0.5 | planned |
| C06.3 | Secrets by descriptor and proxy | 0.5 | accepted-pending |
| C07.1 | Gateway listener and routes | 0.6 | accepted-pending |
| C07.2 | Remote provider routing, budgets, model ledger entries | 0.6 | accepted-pending |
| C08.1 | llama.cpp server on CPU and Intel GPU | 0.7 | in review |
| C08.1-sf02 | `sys.deny` ledger entries from the seccomp listener (SF-02) | 0.7 | in review |
| T01-o1 | Upper layer path disclosed in the cell's mount table (EC-29) | 0.7 | in review |
| T01-o2 | Merge of a symbolic link that stays beneath the tree (EC-33, MG-06) | 0.7 | in review |
| C08.1-srvmem | Per-server memory bound from the server cell's configuration | 0.7 | in review |
| C08.1-sf02-held | The held tests of `tests/cell/held.zig` on a private state directory | 0.7 | in review |
| C08.4-te | A request carrying `Transfer-Encoding` refused (MR-06) | 0.7 | in review |
| C08.5-gwrace | Intermittent gateway tests GW-04 and ML-02 | 0.7 | planned |
| C06.3-idle | Relay idle bound on every connection (NY-08) | 0.7 | in review |
| C06.3-duplex | `http-tls` keep-alive and full duplex (NY-09) | 0.7 | in review |
| C06.2-aaaa | An AAAA query answered without a slow host lookup (NR-06) | 0.7 | in review |
| C06.1-netbytes | Network bytes charged to `net_bytes`, the relay in the cell's cgroup (NY-05, NY-10) | 0.7 | in review |
| C06.1-ipv6 | IPv6 relay: the relay and the resolver serve IPv6 peers as IPv4 (NF-02, NY-11, ND-01) | 0.7 | in review |
| C06.1-dst | The relay's destination refusal: not redirected, loopback, link-local, multicast, IPv4-mapped (NY-11) | 0.7 | in review |
| C06.4-relayorder | A cell starts only once its relay listens (NY-12) | 0.7 | in review |
| C08.2 | Roles mapped by the host | 0.7 | in review |
| C08.3 | vLLM on Intel GPU | 0.7 | planned |
| C09.1 | Sub-cells, ceilings, budget allocation | 0.8 | in progress |
| C09.1-b | Sub-cells built and run: the spawn request, the tree, the ordered end of a subtree (DL-14 to DL-26) | 0.8 | in review |
| C09.1-cpu | CPU enforced for sub-cells: `cpu.max` from the parent's, throttled, not stopped; no row yet stops a cell on CPU seconds (DL-18, BE-01) | 0.8 | in review |
| C09.1-burst | The burst bound as a measured figure: the lateness a burst of subtree ends causes the tree's other deadlines (DL-22) | 0.9.1 | planned |
| C09.1-cells | The sixteen-cell cap of a run's tree lifted by an epoll set (DL-22); branch `dev/C09.1-cap` | 0.8 | in review |
| C09.1-limits | A top-level cell's memory and process limits from its profile, capped by the daemon's (DL-20) | 0.9.1 | planned |
| C09.1-restart | Restart recovery walks the ledger back, not a fixed window (DL-26, OV-13); branch `dev/C02.10-recover` | 0.8 | in review |
| C09.1-order | Sub-cells ended before server cells, when sub-cells gain model rights (DL-17, DL-25) | 0.9.1 | planned |
| C09.1-cells-measure | The cell cap measured at 512 cells, with the daemon heap figure (DL-22) | 0.8 | accepted |
| docs-rule17 | PROCESS rule 17, the code rules; the four rows above | docs | in review |
| C09.2 | Visibility of descendants | 0.8 | in review |
| C09.3 | `zc top` and the full command set | 0.8 | in progress |
| C09.3-b | Every command one record; `stop`, `top`, `grant`, `ledger keys`; the requester's slot; the ledger commands through the daemon (CM-04 to CM-12) | 0.8 | in review |
| C09.4 | Full matrix | 1.0 | planned |
| C10.1 | Per-cell telemetry and export; audit pass 3 sec. 4, TM-02 | 1.0 | planned |
| C10.2 | Daemon trace buffers | 0.9 | in review |
| C03.6-exec | Exec capabilities enforced: the hash, the command against the entries, the argument policy (EX-01 to EX-03, R-CAP-06); audit pass 3 sec. 4, SP-09 | 0.9.1 | planned |
| C07.3-loader | What a cell runs bounded past `execve`: the loader and `memfd` (07-security SL-14) | 0.9.1 | planned |
| C03.3-exec-enforce | A granted program whose bytes changed does not run: its hash checked at every exec (03-capabilities EX-06, EX-07) | 0.9 | accepted |
| C03.3-exec-loader | The loader and `memfd` run only what `execve` would: the loader granted by name, its first argument hashed; `memfd` refused unless granted (07-security SL-14) | 0.9 | accepted |
| C10.3-docs | Chapters 02, 03 and 07 state the exec and loader limits; RF-01 moved to C10.3 | 0.9 | in review |
| C06.5-mergestream | An ended cell's merge on its own stream, sealed again, and on the host stream (LS-06) | 0.9 | in review |
| C02.9-map | A requester's files mapped into the cell, ownership honoured (PA-13, FV-06 to FV-08, CA-06) | 0.9 | in review |
| C10.3 | Reference coding agent profile and its document | 0.9 | in review |
| C10.4 | Reference tasks; ledger completeness; entry cost | 1.0 | planned |
| C10.5 | systemd service, reproducible package | 0.9 | in review |
| C03.3-exec-quota | A quota on refused `exec` entries, so a storm of refused calls cannot fill the ledger (04-ledger LX-13) | 0.9 | accepted |
| C03.3-exec-cause | A stopped cell's cause is the stop that came first, and a rollback does not carry a server listener's quota mark (03-capabilities BU-05) | 0.9.1 | planned |
| C03.3-exec | Exec entries: every program a cell starts on its stream before it runs (04-ledger LX-04, LX-05, LX-10 to LX-13) | 0.9 | in review |
| C02.8-silent | A client that connects and sends nothing holds neither the accept nor a stop (US-04); audit M5 | 0.9.1 | planned |
| C02.8-rest | What a stop and a start leave: captures, one latch, server cells, signals, temporaries; audit L19 | 0.9.1 | planned |
| C05.5 | Snapshot items carried from C05.1 to C05.3 (SN-04, SN-10, RB-03, DF-02); audit pass 2 sec. 4, a capture at a merge | 0.9.1 | planned |
| C06.6-net | Network items carried from C06.1 to C06.4 (NR-01, NR-02, ND-03, NY-11); audit L23, D14 | 0.9.1 | planned |
| C07.4-gw | Gateway items carried from C02.7, C07.1, C07.2, C08.4-te (MB-01, MR-02, MR-06, MS-03); audit L24 | 0.9.1 | planned |
| C08.6-srv | Server cell items carried from C08.1, C08.1-srvmem, C08.2 | 0.9.1 | planned |
| C09.1-refrate | The spawn refusal rate per cell, not per tree; the identifier skip forward (DL-15, DL-19); audit L15 | 0.9.1 | planned |
| T01-o3 | Separators refused in a write path source; a host link at a merged file's path kept (MG-05); audit L21 a, b, c | 0.9.1 | planned |
| C10.6-tools | The lint's full forbidden word list; the package's epoch on every staged file | 0.9.1 | planned |
| C03.3-exec-review | The second-builder review of `evidence/C03.3-exec.md` sec. 11, the exec rate (LX-13) | 0.9.1 | planned |
| C06.7-netrevoke | A revoked `net` capability's rules removed and its connections closed before the answer; a sub-cell's strict or `net` revocation stops that sub-cell only (ND-04, RV-02); audit pass 3 sec. 4, ND-04 | 0.9.1 | planned |
| C04.5-verifykey | `ledger verify` holds the host key to the exported public keys, and each seal's stream and segment to its own (LV-03, LK-03) | 0.9.1 | accepted |
| C04.5-verifyrest | `ledger verify` says what is not sealed, and verifies a ledger of two host keys (LV-02, LK-04); audit pass 2 sec. 4, LK-04 | 0.9.1 | planned |
| C07.5-gwconf | The gateway takes no configuration and no key directory from its arguments (PK-05) | 0.9.1 | accepted |
| C07.6-gwwait | The gateway's provider socket and its connections from the cell bounded by timeouts | 0.9.1 | planned |
| C04.6-nofollow | A ledger stream's directory, segment and seal temporary opened without following a link (SC-11) | 0.9.1 | planned |
| C05.6-snapwait | A `snap`'s capture bounded by a deadline (DL-22) | 0.9.1 | planned |
| DL-20-tidy | Every carried item given a taker; PROCESS rules 18 to 21 | docs | accepted |
| C11.2-scrub | No host, place, address or work figure in the tree; the lint's words as hashes | 1.0 | accepted |
| C11.2-review | The whole tree's security review before C10.1; escapes and widenings fixed | 1.0 | accepted |
| C11.2-package | The 0.9.0 package, its signing request, the public squash rehearsed | 0.9 | accepted |
| C11.2-docs | The packaged documents true of what is built | 0.9 | accepted |
| C11.2-notes | The release notes of 0.9.0 and the launch runbook | 0.9 | accepted |
| C11.2-fixes | The two medium faults of the review fixed before 0.9.0 is published | 0.9 | accepted |
| C11.3-audit | The verification audit of `dd086bc` in the tree, every finding given a row | docs | accepted |
| C04.7-format | The ledger format of 0.9.0 settled before the release (audit L11, L16, L17, L18, L20, D9, D10; pass 2 sec. 5 a to d) | 0.9 | accepted |
| C04.8-failclosed | The ledger fails closed, and what a cell writes is bounded (audit H1, H2, D2, D4, D5, D6, D7) | 0.9 | accepted |
| C11.4-helpers | Only the daemon starts the worker and the gateway (audit M1 a, b, c, M2, M7, M8, L25, D12) | 0.9 | accepted |
| C02.11-requester | The worker reads the requester's identity itself (audit M1 d, D1) | 0.9.1 | planned |
| C02.12-boundary | The cell boundary's second mechanisms (audit L1, L2, L3, L6, L7, L8, L9, L10, D3) | 0.9.1 | planned |
| C02.13-cgroup | The io controller, and a cgroup write that fails (audit L4, L5) | 0.9.1 | planned |
| C04.9-record | The record of a secret's delivery and of a cell's start (audit L13, L14) | 0.9.1 | planned |
| C04.9-mergeexit | `zc merge --approve` with a hash that matches nothing exits non-zero with a reason | 0.9.1 | accepted |
| C05.7-restore | Captures and restores that cannot be steered (audit M3, M4, M6, L12, L21 d) | 0.9.1 | planned |
| C06.8-secrets | A secret has an owner (audit M9, L26, D13) | 0.9.1 | planned |
| C06.9-waits | No unbounded wait, and no unbounded host work at a cell's asking (audit M10, L22, D8) | 0.9.1 | planned |
| C06.10-relayuser | The relay under a user of its own (audit D11) | 0.9.1 | planned |
| C06.11-cellsock | A cell's socket checks its peer when it accepts (C11.4-helpers review) | 0.9.1 | planned |
| C09.5-tests | The tests the audit found missing, and its property tests (audit sec. 4 and 7) | 0.9.1 | planned |
| C11.5-unbuilt | Rules the audit found without code that no other row takes (audit sec. 4) | 0.9.1 | planned |
| C11.3-questions | The questions the audit did not settle (audit Q1 to Q21) | 0.9.1 | planned |
| C11.2-rebuild | The 0.9.0 package and its request rebuilt after the audit's increments, the notes and the runbook at it | 0.9 | accepted |
| C11.2-publish | What 0.9.0 waits for before it is published: two decisions of the owner and the signed download | 0.9 | in progress |
| C11.2-rebuild2 | The 0.9.0 package and its request rebuilt with the faults of C05.7-snapbusy fixed | 0.9 | accepted |
| C11.2-rebuild3 | The 0.9.0 package and its request rebuilt with the revert, the reinstall and the exit status | 0.9 | in progress |
| C11.5-brief | A brief of 0.9.0 for the website walkthrough, its facts from the code and from real runs | docs | accepted |
| C11.5-brief2 | The brief of 0.9.0 in the nine sections the owner names, its transcripts rerun on the 0.9.0 package | docs | accepted |
| C11.5-brief3 | The brief of 0.9.0 with every transcript rerun on the build of 8383eab, the revert shown | docs | in review |
| C03.7-trees | A profile whose trees nest, or name `/usr`, refused by the validator with its line | 0.9.1 | accepted |
| C05.8-snapstart | A snapshot while a cell starts a program neither fails nor stops the cell (SN-11) | 0.9.1 | accepted |
| C10.7-reasons | Refusals that give no reason on the terminal say why (EP-02) | 0.9.1 | planned |
| C11.6-chapters | Chapters 06 and 10 as the validator and `models.zon` are built | 0.9.1 | accepted |
| C05.7-snapbusy | A snapshot of a cell that is starting a program completes; a profile the worker cannot build refused by the validator; chapters 06 and 10 as built | 0.9.1 | accepted |
| C02.14-treeprop | A mount the worker makes over a requester's tree stays in the cell's namespace (FV-01) | 0.9.1 | planned |
| C05.9-revert | A merge reverted from the record alone, whole or one path (MV-01 to MV-16); takes C04.9-mergeexit | 0.9.1 | accepted |
| C04.10-reinstall | A purge keeps the key seed; a reinstall starts over the kept ledger, and a merge made before reverts (MV-14, MS-04) | 0.9.1 | accepted |
| C11.7-purgeroot | A purge hands the kept tree to root, so a uid given again owns nothing of it (C04.10-reinstall C1) | 0.9.1 | planned |
| C11.1-trial | Two third-party agents run in a cell on the brief's task, what happened written in the brief | docs | accepted |
| C03.8-execright | An `exec` entry grants the run of its file alone, hash checked; a static program it names runs as itself (TY-03, EX-08, EX-10) | 0.9 | accepted |
| C11.2-rebuild4 | The 0.9.0 package and its request rebuilt with C03.8-execright, the notes and the runbook at it | 0.9 | accepted |
| C02.15-parallel | The daemon serves more than one `zc run` at a time (DL-22, DL-26) | 0.9.1 | accepted |
| C11.2-rebuild5 | The 0.9.0 package and its request rebuilt with C02.15-parallel, the notes and the runbook at it | 0.9 | accepted |
| C02.16-daemonmem | The daemon's resident memory bounded under load; it grows with the cells it serves (C02.15-parallel F-1) | 0.9.1 | planned |
| C11.1-opencode | The package ships an OpenCode profile and its configuration under `/usr/share/zcore/profiles` | 0.9 | in review |
| C11.2-rebuild6 | The 0.9.0 package and its request rebuilt with C11.1-opencode, the notes and the runbook at it | 0.9 | in review |
| C11.1 | Shell-agent and Zig-agent profiles | 1.0 | planned |
| C11.2 | Public release | 1.0 | planned |

## 2. Increments

| # | Rule |
|---|---|
| PL-01 | An increment is `C<phase>.<n>`. Phase 01 is the documents; phases 02 to 10 build releases 0.1 to 0.9; phase 11 builds 1.0. |
| PL-02 | States: `planned`, `in progress` (its branch `dev/<increment>` exists), `in review` (pushed, evidence complete, pull request open or to be opened), `accepted-pending` (the builder judges it ready and has moved on to the next increment without waiting for the merge; the owner has not yet confirmed), `accepted` (merged by the project owner). Only the owner sets `accepted`. |
| PL-03 | Each entry of section 4 has: **Read** (chapters and heritage beyond PROCESS sec. 1), **Closes** (requirement IDs whose state it moves to D), **Tasks**, **Done when**. An increment does its tasks and nothing else (PROCESS rule 1). |
| PL-04 | In a code increment, the first commit holds the tests and expectation files; the code follows (PROCESS rule 2). |
| PL-05 | An increment marked **Review** touches cell construction, capabilities or the ledger; its evidence includes the security review by a second builder (R-SEC-06). |
| PL-06 | Every increment ends with `evidence/<increment>.md` (PROCESS rule 13) and answers, in it, the checklist rules of section 3 that its tasks touch. |
| PL-07 | A requirement is closed by exactly one increment. Requirements of release 2.0 and the limits of release 1.0 are outside this plan (section 5). |
| PL-08 | A chapter written by a documents increment may be corrected by a later increment only with a revision line naming the reason; a correction that changes a rule some code cites names that code. |

## 3. Security checklist

Every line of own code answers these rules (PROCESS rule 7). They restate for the Core the
checklist of the kernel heritage (heritage 13 sec. 6) and follow the sections of the OWASP
Secure Coding Practices quick reference.

| Rule | Requirement | OWASP section | Where it binds |
|---|---|---|---|
| SC-01 one validation point | Every input that crosses a trust boundary is parsed once into a typed struct by a validator that rejects unknown fields; nothing is used before (TB-02, R-SEC-03). The more privileged side validates again (OV-03). | Input validation | Socket messages, profiles, build specifications, ledger segments, gateway responses, files read from `/proc` and `/sys` |
| SC-02 allow-list | Paths, host names, ports, hashes, versions and enumerations are checked against an allow-list; anything not listed is refused (ZC-04). | Input validation | Every validator |
| SC-03 checked arithmetic | Sizes, counts, offsets and budget amounts use overflow-checked arithmetic; no amount wraps or saturates silently. | General coding practices | Budgets, ledger offsets, parsers |
| SC-04 output escaping | Bytes from outside the process are escaped before they reach a log or a terminal (EP-05); JSON output is encoded by one encoder. | Output encoding | Logs, `zc` output, exports |
| SC-05 no interpreter on data | Processes start with argument vectors (ZC-03); no shell (LG-03); no format string from data; no path, rule or command built by concatenating unvalidated data. | Input validation | Worker, daemon, gateway, nftables rendering |
| SC-06 privilege boundary | The daemon holds no Linux capability; the worker raises one only for its step and clears it (OV-02, CB-01); every right is a capability, default deny (R-SEC-01). | Access control | Daemon, worker |
| SC-07 cryptography | No own algorithm. SHA-256 and Ed25519 from the Zig standard library; ML-DSA-65 from `libssl3` (R-LED-03). A checksum is verified before anything downloaded is unpacked or run. | Cryptographic practices | Ledger, exec hashes, toolchain, model files |
| SC-08 errors and logging | The error policy of 01-overview sec. 5: fail closed, no partial effect; no error swallowed (STYLE B9); no secret in any log, tested (TB-03). | Error handling and logging | Everything |
| SC-09 data protection | Secrets only as 03-capabilities sec. 10 states; daemon data mode 0700 or 0600, owner `zcore`; ledger content by policy (R-LED-05). | Data protection | Daemon, gateway |
| SC-10 configuration | Every boundary on by default; no build option or flag weakens one in a release build; toolchain pinned by checksum (LG-01); reproducible output (R-PIPE-04). | System configuration | `build.zig`, package |
| SC-11 files | Atomic validated writes (ZC-05); paths from outside opened without following symbolic links; operations on a checked file use its descriptor, never its path again. | File management | Daemon, worker, tools |
| SC-12 memory safety | ReleaseSafe; bounded buffers; allocator passed explicitly (ZC-02); `@ptrCast` only with a soundness comment (STYLE A7). | Memory management | Everything |
| SC-13 shared state | The minimum concurrency (STYLE A6); every shared item documented at its declaration (STYLE A5); check and use under one hold of the same lock. | General coding practices | Daemon, gateway |

## 4. Increment entries

### C01.1 Plan; chapters 01 to 03

**Read:** `docs/REQUIREMENTS.md`; heritage `kernel-REQUIREMENTS.md` sec. 2; heritage
01, 09, 11, 13, 14, 17. **Closes:** R-DOC-04.

| Tasks |
|---|
| This plan: status, increment rules, security checklist, every increment to release 1.0 |
| `docs/spec/01-overview.md`, with the heritage map and the comparators |
| `docs/spec/02-cells.md`, cells and delegation |
| `docs/spec/03-capabilities.md` |
| Kernel facts the chapters rely on checked on a Linux 6.12 system and marked V or K |

**Done when:** documents ASCII, tables well formed, every requirement and rule ID cited
exists, rule IDs unique; evidence file complete.

### C01.2 Chapters 04 to 06

**Read:** 01 to 03; heritage 13, 14, 17 sec. 9. **Closes:** none.

| Tasks |
|---|
| `04-ledger.md`: entry format, chain, segments, ML-DSA-65 and Ed25519 signatures, verification, rotation, which denials are entries (SF-02) |
| `05-snapshots.md`: snapshot, rollback, fork, replay, diff, merge; reflink and copy back ends; the merge decision below |
| `06-network.md`: net capability syntax, nftables per cell, resolver, egress path, revocation of connections |

Owner decision for chapter 05, 2026-10-23: nothing leaves a cell by itself. A new command,
`zc merge`, copies the cell's overlay changes into the requester's tree, only under paths
where the cell holds a `path` capability with `write`, after the owner has seen the diff;
the ledger records the diff hash and the approval. `zc merge` is added to R-API-01 at the
next revision of `docs/REQUIREMENTS.md`, together with the amendment of R-CAP-06
(03-capabilities EX-04). Until that revision, chapter 05 specifies `zc merge` against this
decision.

**Done when:** as C01.1.

### C01.3 Chapters 07 to 09

**Read:** 01 to 06; heritage 04, 13. **Closes:** none.

| Tasks |
|---|
| `07-security.md`: trust boundaries, checklist applied per component, escape catalogue (R-SEC-04), stated limits (EX-04, RV-02, LX-06, 04-ledger sec. 9) |
| `08-models.md`: gateway routes, providers, budgets, local back ends, role mapping |
| `09-testing.md`: test kinds, expectation files (PF-03), quick and full matrix, reference box, reference tasks of 0.9 |

**Done when:** as C01.1.

### C01.4 Chapters 10 and 11

**Read:** 01 to 09. **Closes:** none.

| Tasks |
|---|
| `10-interfaces.md`: socket protocol and its versions, `cell.zon` schema with the fields named by 02 to 09 (`agent_sandbox`, `capture_interval`, `record_model_content`, pinned model hashes, the process ceiling of BE-02), the `models.zon` schema (08-models sec. 5), `zc` commands with `zc merge`, error codes, the JSON lines export, telemetry formats |
| `11-packaging.md`: `build.zig` targets, Debian package, maintainer scripts, users `zcore` and `zmodel`, subordinate identifiers (CB-06), netfilter modules loaded at boot (NF-06), documentation rules |

**Done when:** as C01.1; every chapter named in `docs/REQUIREMENTS.md` sec. 7 exists.

### C02.1 Build skeleton, lint, unit test harness, CI

**Read:** 01, 09, 11. **Closes:** R-DOC-01.

| Tasks |
|---|
| `build.zig` with the steps of PROCESS sec. 3, empty executables of 01-overview sec. 4 |
| `tools/lint.zig`: the L checks of STANDARD, import rules of 01-overview sec. 4, unreferenced rule IDs (R-DOC-01) |
| GitHub Actions: lint and unit tests on every push |

**Done when:** `zig build` and `zig build check` pass on a clean clone; lint fails on a
seeded violation of each check.

### C02.2 Escape tests and matrix runner, before the cell

**Read:** 02, 07, 09. **Closes:** R-SEC-04, R-SEC-06, R-PIPE-01. **Review.** R-SEC-06 is
the review record that every later Review increment repeats; R-PIPE-01 adds the quick matrix
to `zig build check` here, by the owner's decision on the findings of C02.1.

| Tasks |
|---|
| `tests/escape/`: one test per catalogue entry of 07-security, each citing its upstream reference (TB-05) |
| Matrix runner in `tools/` and the quick container matrix of `zig build check` |
| Expectation files of release 0.1 (PF-03) |

**Done when:** the catalogue and `tests/escape/` are equal (lint); every escape test reports
the escape when run against a process without the cell's boundaries, showing it detects it.

### C02.3 Worker: namespaces, identifiers, file view

**Read:** 02 sec. 1 to 5, 9. **Closes:** R-SEC-02. **Review.**

| Tasks |
|---|
| `src/daemon/linux/` wrappers for namespaces, mounts, identifier maps |
| `zcore-worker` steps 1 to 8 of 02-cells sec. 3; process 1 duties (CB-03) |
| Verify PA-09, PA-13 and CB-02 on Linux 6.12; update the marks |

**Done when:** escape tests for mounts, setuid, device nodes and user namespaces pass; the
worker holds no capability after step 3a.

### C02.4 Worker: Landlock, seccomp, no network

**Read:** 02 sec. 6, 7, 9. **Closes:** R-ARCH-01, R-CELL-01, R-CELL-03, R-NET-01.
**Review.**

| Tasks |
|---|
| Landlock and seccomp wrappers; steps 9 and 10 (step 11 exec moves to C02.5) |
| Filter table of 02-cells sec. 7 with reasons |
| Step 6: loopback up in the cell's network namespace |
| The worker raises a permitted capability into its effective set per step and clears it after (CB-01) |
| Verify PA-10: the cell's network namespace has its own abstract-socket namespace, shown by EC-15 held |

Step 3a (idmapped requester mounts, PA-13), step 11 (exec), and the CB-02 non-root
verification moved to C02.5, accepted as scoped by the owner.

**Done when:** every escape test passes; a cell cannot read the home directory, reach the
network or see host processes; held mode runs in the build VM.

### C02.5 Daemon, cgroups, budgets, `zc run`

**Read:** 01 sec. 5, 6; 02 sec. 2, 8. **Closes:** R-CELL-04. **Review.**

| Tasks |
|---|
| `zcored` with the life cycle of 02-cells sec. 2, cgroup layout and budget enforcement of sec. 8 |
| Minimal `zc run -- <command>` over the daemon socket |
| Step 3a: the idmapped mounts of requester trees (PA-13) and the write overlay for a `path` capability; the worker raises `CAP_SYS_ADMIN` for it (CB-01); carried from C02.4 |
| Step 11: exec of the cell's command, with Landlock `EXECUTE` on the command's binary and the ELF interpreter (LL-04, EX-05); carried from C02.4 |
| Verify CB-02: the worker's file-capability set `cap_setuid,cap_setgid,cap_sys_admin+p` suffices, run non-root with a delegated cgroup; carried from C02.4 |
| The worker builds the cell's new root under the cell directory `/var/lib/zcore/cells/<id>` (FV-02), not a predictable `/tmp` path; carried from C02.3 |
| Verify PA-11 and PA-13 |

**Done when:** release 0.1 holds in the quick matrix: `zc run -- sh` runs with no rights and
dies with its budget; step 3a, step 11 and CB-02 are verified held in the build VM.

The daemon, the cgroup budget enforcement (memory, pids, wall), `zc run`, step 11 and the
CB-02 non-root run (daemon capless, worker file-capped, cgroup delegated, PA-11) are
built and verified in `core-dev`. Step 3a (idmapped requester mounts, PA-13) and FV-02 are a
no-op for the hardcoded no-rights spec (no `path` capabilities): they move to C03.3 with the
rendering of path and exec capabilities, where requester trees and the write overlay first
exist. Proposed accepted as scoped, pending the owner.

### C02.6 Licensing: Apache-2.0, dependency compliance

**Read:** 01 sec. 2; 11; STANDARD LG-02. **Closes:** D-12.

| Tasks |
|---|
| The Core is Apache-2.0: `LICENSE` (Apache-2.0), `NOTICE` (owner the copyright holder), `CONTRIBUTING` with the Developer Certificate of Origin, `docs/dependencies.md` listing every linked library with its licence |
| `libnftables` is GPL-2.0-only and cannot be linked into an Apache-2.0 binary: chapter 06 and D-12 change to invoking `/usr/sbin/nft` with a rules file as a subprocess, no linking; `libnftables-dev`/`libnftables1` removed from the dependencies and CI, the package depends on `nftables` at runtime |

**Done when:** `LICENSE`, `NOTICE`, `CONTRIBUTING` and `docs/dependencies.md` are present
and consistent; no own target links `libnftables`; the spec, `build.zig` and CI name
`nftables` as a subprocess dependency, not a linked library; `zig build ci` is green.

### C02.7 Debian package of release 0.1

**Read:** 11. **Closes:** R-ARCH-02.

| Tasks |
|---|
| `zig build` produces the package: executables, file capabilities of the worker, user `zcore`, subordinate identifiers |
| Maintainer scripts under 30 lines, `shellcheck` clean (LG-03) |

**Done when:** the package installs and removes cleanly on Debian 13 in the matrix; lintian
clean.

### C02.7-key The public half of the host's keys kept

Built on the owner's direction after C02.7. **Read:** 11 MS-04; 04 LK-02. **Closes:** none.

| Tasks |
|---|
| The daemon writes the public half of its keys beside the private half; a purge keeps it with the ledger and removes the private half; the rules in the chapters first |

**Done when:** on a fresh VM, not core-dev, a purge leaves the ledger and `keys/public` and
no private key, unit-tested.

### C02.7-purgeblobs The blobs of a kept ledger

Opened from the install test of 0.9.0, `evidence/C11.2-package.md` sec. 7: the purge of the
package first signed kept the streams and the public keys and deleted `blobs/`.
**Read:** 04 LB-03, LB-04; 11 MS-04.
**Closes:** none.

| Tasks |
|---|
| By the owner: a purge keeps `blobs/` with the streams that refer to them (LB-04); MS-04 reworded to say so; the limit out of the release notes |

**Done when:** after a purge a file a capture recorded is read from the kept ledger and
blobs, VM test.

### C02.8-unit The daemon under its unit

Carried from `evidence/C02.7.md` sec. 6, built on the owner's direction. **Read:** 11
sec. 4; 02 CG-02; 01 OV-13. **Closes:** none.

| Tasks |
|---|
| `zcored.service` runs the daemon; the daemon's cgroup tree sits under the unit's; start, stop and restart work; a restart ends the cells as the crash recovery does; the rules in the chapters first |

**Done when:** on a fresh VM the package installs, the unit starts, a cell runs, a restart
ends a running cell in the ledger, the unit stops and the package purges.

### C02.8-stop The unit's stop ends the cells

Carried from `evidence/C02.8-unit.md` sec. 6, built on the owner's direction. **Read:** 11
US-04; 02 sec. 2, CL-05; 06 NY-12. **Closes:** none.

| Tasks |
|---|
| The unit's stop ends every running cell in order, the server cells before the model cell, each with an end entry whose cause is `stop:host`, not `failed`, before the daemon exits, within the stop timeout; US-04 rewritten first |

**Done when:** on a fresh VM a restart with a cell running ends it with a `stop:host` end
entry well within the stop timeout, and the ledger verifies.

### C02.8-tidy A cut-off capture's temporaries; the request version

Carried from `evidence/C02.8-stop.md` sec. 4b, #3 and #5, built on the owner's direction.
**Read:** 11 US-04; 10 SP-04, SP-11. **Closes:** none.

| Tasks |
|---|
| A capture cut off at the stop's deadline removes its partial temporary file from the blob store; a request frame whose version differs from the handshake's is refused with the reason; the rules first |

**Done when:** two unit tests, one per rule, pass in a clean worktree.

### C03.1 `cell.zon` schema and validator

**Read:** 03 sec. 5; 10. **Closes:** R-API-04, R-SEC-03.

| Tasks |
|---|
| Schema and validator in `abi`; refusal names the line and the reason |
| Fuzz test of the validator from a fixed seed |

**Done when:** every invalid case of the schema's test set is refused with its line.

The schema and the validator are built; the validator walks the ZON intermediate
representation so every refusal, semantic ones included, names the line. The `net` and
`secrets` entries are checked for shape and count; their field grammars (host names, port
ranges, protocol and right vocabularies) are validated where C03.2 and C06 build them.
Proposed accepted, pending the owner.

### C03.2 Capability tables, handles; path, exec, budget

**Read:** 03. **Closes:** R-CAP-01, R-CAP-02, R-CAP-06. **Review.**

| Tasks |
|---|
| Records, tables, handles (03-capabilities sec. 2 to 4) |
| Exec pinning and hashing (sec. 9) |

**Done when:** handles cannot be replayed across cells; a changed binary is refused.

The record, the eight closed-set types, the pure attenuation rules (sec. 6) and the per-cell
tables (handles not replayable across cells, revocation of descendants) are built, with the
exec content hash. Second-builder review applied (a `net_bytes` attenuation widening fixed).
The review recommends PZ-01 (the `.none` argument-policy subset rule) be revised; the
attenuation here takes the sound rule. `net`/`secret`/`model` deep matching and the exec
rendering move with their later increments. Proposed accepted, pending the owner.

### C03.3 Rendering path and exec capabilities

**Read:** 02 sec. 5, 6; 03 sec. 7. **Closes:** R-CELL-02. **Review.**

| Tasks |
|---|
| Build specification from the table (`render.zig`); the write overlay for a `path` capability (lower is the host tree, the writable layer is in the cell's directory); read-only path binds; scratch overlays; Landlock rules per capability (LL-02 to LL-04) |
| The worker builds the cell's new root under `/var/lib/zcore/cells/<id>` (FV-02), not a predictable `/tmp` path; carried from C02.5 |
| Step 3a (idmapped mounts of requester trees, PA-13) and its verification: the primitives are built (`fsops.zig`); wiring to a requester's tree and the verification move to C03.5, where a requester's capability first flows through the socket protocol |

**Done when:** the shell in a cell can do exactly what its profile grants and nothing more.

### C03.4 Attenuation and the spawn check

**Read:** 03 sec. 6. **Closes:** R-CAP-03. **Review.**

| Tasks |
|---|
| Subset functions per type with negative tests; refusal and record of a widening |
| Wire the pure attenuation of C03.2 (`abi.cap.attenuates`) into derivation on spawn and `zc grant`; a widening is refused with a `cap.widen` entry naming both records (AT-02) |
| A derived `model` capability's budget handle must name a budget derived for the same cell; checked by the table at derivation (not by `attenuates`); carried from C03.2 |

**Done when:** every widening case of the test set is refused and recorded.

The pure per-type subset functions (AT-03) and their negative tests are built in C03.2
(`abi.cap`); C03.4 wires them into derivation and adds the widening record and the spawn and
model-budget-handle checks.

### C03.5 Library, per-cell socket, `zc` client

**Read:** 01 sec. 2, 6; 03 sec. 4, 7; 10. **Closes:** R-ARCH-03, R-ARCH-06,
R-API-03, R-SEC-01. **Review.**

| Tasks |
|---|
| `libzcore` and `zcore.h`; `zc` rebuilt on the library |
| Per-cell sockets; the check point of OV-10 |
| The idmapped mount of a requester's tree (step 3a, PA-13) and its verification, wired when a requester's path capability first flows through the socket protocol; the step 3a primitives are in `fsops.zig`; carried from C03.3 |
| Validate the build specification when it is wire-decoded (absolute paths, no `..`, no overlapping or read-only-nested targets, `state_dir`); carried from C03.3 |
| The `/dev` tmpfs with the standard nodes and the generated `/etc` files (02-cells sec. 5), the rest of the file view; carried from C03.3 |

**Done when:** release 0.2 holds in the quick matrix.

### C04.1 Ledger entries, chain, verification

**Read:** 04. **Closes:** R-LED-01, R-LED-02, R-CELL-06. **Review.**

| Tasks |
|---|
| Entry format, chain, streams; `zc ledger verify` |

**Done when:** a changed, deleted or reordered byte is detected.

### C04.2 Segment signatures

**Read:** 04. **Closes:** R-LED-03. **Review.**

| Tasks |
|---|
| ML-DSA-65 through `libssl3` and Ed25519 from the standard library; host keys |

**Done when:** a segment verifies with both signatures and fails with either altered.

### C04.3 Crash safety and determinism

**Read:** 01 sec. 6; 04. **Closes:** R-ARCH-04, R-ARCH-05. **Review.**

| Tasks |
|---|
| Append, sync, acknowledge; restart and re-adoption (OV-13) |
| Kill tests between each step (ZC-06); replay determinism test |

**Done when:** no acknowledged segment is lost in any kill test; the same ledger and profile
give the same decisions.

### C04.4 Revocation; protocol versioning

**Read:** 03 sec. 8; 10. **Closes:** R-CAP-04, R-API-02. **Review.**

| Tasks |
|---|
| Revocation per type (03-capabilities sec. 8) |
| Versioned socket protocol; client N against daemon N and N+1 |

**Done when:** release 0.3 holds in the quick matrix.

### C05.1 Content-addressed blobs of file writes

**Read:** 04, 05. **Closes:** R-LED-04. **Review.**

| Tasks |
|---|
| Blob store; written files recorded and recoverable from the ledger alone |

**Done when:** every file written in a test run is recovered byte for byte.

### C05.2 Snapshot and rollback

**Read:** 05. **Closes:** R-SNP-01, R-SNP-02, R-SNP-05.

| Tasks |
|---|
| `zc snap`, `zc rollback`; reflink, btrfs and copy back ends |

**Done when:** the same results on every back end; 1 GiB snapshot target met on the
reference box.

### C05.3 Fork, replay, diff, ledger export

**Read:** 05. **Closes:** R-SNP-03, R-SNP-04, R-LED-07. **Review.**

| Tasks |
|---|
| `zc fork`, `zc diff`, `zc merge` (decision recorded under C01.2), replay; `zc ledger` filters and JSON lines export |

**Done when:** replay reproduces a later snapshot byte for byte.

### C05.4 Cell start time

**Read:** 01 sec. 7; 09. **Closes:** R-CELL-05.

| Tasks |
|---|
| Benchmark of cell start; any change needed to meet the target, without weakening a boundary |

**Done when:** release 0.4 holds in the quick matrix and the target is met or reported.

### C06.1 Net capabilities rendered to nftables

**Read:** 06. **Closes:** R-NET-02. **Review.**

| Tasks |
|---|
| Rendering the rules to a file applied by `/usr/sbin/nft -f` as a subprocess (no linking, D-12); validation with `nft -c` in tests |

**Done when:** a cell reaches exactly the hosts, ports and protocols its capability names.

### C06.2 Resolver in the daemon; denied connections

**Read:** 06. **Closes:** R-NET-03, R-NET-04. **Review.**

| Tasks |
|---|
| Resolver answering only for allowed names; every query and every denied connection ledgered |

**Done when:** denied connections appear with destination and the capability that would have
allowed them.

### C06.3 Secrets by descriptor and proxy

**Read:** 03 sec. 10; 06; 07. **Closes:** R-CAP-05, R-SEC-05. **Review.**

| Tasks |
|---|
| Host secret store; sealed descriptor delivery; proxy delivery |

**Done when:** release 0.5 holds; the test secrets appear in no log, environment, argument
or ledger content.

### C07.1 Gateway listener and routes

**Read:** 08. **Closes:** R-MDL-01.

| Tasks |
|---|
| `zmodel` with `/v1/messages` and `/v1/chat/completions`; cells hold no provider key |

**Done when:** both routes answer a cell through its model capability.

### C07.2 Remote provider routing, budgets, model ledger entries

**Read:** 08; 04. **Closes:** R-MDL-02, R-LED-05. **Review.**

| Tasks |
|---|
| Remote routing; token and money budgets; model call entries |

**Done when:** release 0.6 holds; an overrun stops the cell cleanly with its entry.

### C08.1 llama.cpp server on CPU and Intel GPU

**Read:** 08. **Closes:** R-MDL-03.

| Tasks |
|---|
| Local back end; model files pinned by hash and verified before use |

**Done when:** a cell's calls are served locally on CPU and on an Intel GPU (hardware check
H).

### C08.1-sf02 `sys.deny` ledger entries

Opened by the owner after C08.1: C08.1-sockopt found that the entries do not exist.
**Read:** 02 sec. 3, 7; 04 sec. 7. **Closes:** none (SF-02 is a rule of 02-cells; the
telemetry count is C10.1's).

| Tasks |
|---|
| The seccomp notification listener of step 10, handed to the daemon; a denied call is a `sys.deny` entry (SF-02, LX-07) |

**Done when:** a call the filter denies in a cell is a `sys.deny` entry on the cell's
stream, with the call's name, VM-verified.

### T01-o1 Upper layer path in the mount table

Opened by the owner from the escape suite, `evidence/T01.md` sec. 5, O-1. **Read:** 02 sec.
5, FV-02; 07 EC-29. **Closes:** none (a finding of T01).

| Tasks |
|---|
| A cell reads the host path of its own upper layer in `/proc/self/mountinfo`; it cannot open it, so EC-29 is refused, but the path is disclosed. The chapter says whether the path is hidden, then the Core follows it |

**Done when:** the chapter rule holds in a cell, measured by the EC-29 test of
`tests/cell/escape_real.zig`, VM-verified.

### T01-o2 Merge of a symbolic link beneath the tree

Opened by the owner from the escape suite, `evidence/T01.md` sec. 5, O-2. **Read:** 05
MG-06; 07 EC-33. **Closes:** none (a finding of T01).

| Tasks |
|---|
| `zc merge` refuses every symbolic link, including one that stays within the tree; MG-06's "created only if its target stays beneath the tree" is unbuilt. The vector in `tests/cell/escape_merge.zig` is ready for it |

**Done when:** a link whose target stays beneath the tree is merged, a link leaving it is
refused and reported, by the EC-33 vector, VM-verified.

### C08.1-srvmem Per-server memory bound

Opened by the owner, carried from C08.1. **Read:** 08 MP-07. **Closes:** none.

| Tasks |
|---|
| A server cell's memory bound taken from the server cell's configuration; the daemon flag `--server-mem-max` stays as the ceiling; carried from C08.1 |

**Done when:** a server cell's cgroup holds its configured bound, never above the daemon's
ceiling, VM-verified.

### C08.1-sf02-held The held tests on a private state directory

Opened by the owner from C08.1-sf02, `evidence/C08.1-sf02.md` sec. 3. **Read:** 09-testing
TK-05; 02-cells FV-02. **Closes:** none.

| Tasks |
|---|
| Three tests of `tests/cell/held.zig` (the escape techniques, the command and its exit status, path capabilities) build cells under the shared `/var/lib/zcore`, so a `cells/` directory another identity left there (a packaged daemon's, mode 0700) fails them at step 4 with `EACCES`. They take a private state directory of their own, made and removed by the test, as the T01 suite does (`/var/lib/zcore-t01`) |

**Done when:** the three pass on a build VM with a foreign-owned
`/var/lib/zcore/cells` present, VM-verified.

### C08.4-te Transfer-Encoding refused

Opened and closed by the owner's direction. **Read:** 08 MR-05, MR-06. **Closes:** none.

| Tasks |
|---|
| One chapter 08 line (MR-06); the gateway refuses a request carrying `Transfer-Encoding` as a bad body, with or without `Content-Length`; one test for the case with both |

**Done when:** a request with both headers is refused as a bad body, its entry recorded.

### C08.5-gwrace Intermittent gateway tests

Opened by the owner from `evidence/C08.1-srvmem.md` sec. 6. **Read:** 08 GW-04,
ML-02. **Closes:** none.

| Tasks |
|---|
| Two tests of `src/zmodel/gateway_test.zig`, "a call is proxied, settled, and completed only after its entry is accepted (GW-04)" and "recorded content travels with the report as the two bodies (ML-02)", fail together on core-dev in 2 of 6 uncached runs of the base tree `0564db2` (`expected .allowed, found .failed`). Find the cause and remove it; no expectation is weakened |

**Done when:** both pass in every one of at least 20 uncached runs on core-dev, VM-verified.

### C06.3-idle Relay idle bound

Carried from `evidence/C06.3.md` sec. 7, built on the owner's direction.
**Read:** 06 sec. 5. **Closes:** none.

| Tasks |
|---|
| A relay connection with no byte moving in either direction, or a read or write blocked, for the idle bound is closed with its `net.close`, on the `tcp`, `tls` and `http-tls` paths; the bound is named in the chapter first (NY-08) |

**Done when:** a silent connection is closed after the bound and counted, unit-tested and
VM-verified with the T01 escape suite still refusing all thirty-three.

### C06.3-duplex `http-tls` keep-alive and full duplex

Carried from `evidence/C06.3.md` sec. 5 and 7, built on the owner's direction. **Read:** 06
sec. 5 and 6. **Closes:** none.

| Tasks |
|---|
| An `http-tls` connection carries several requests on one TLS session, each checked and rewritten as the first; the response is relayed while the cell still sends; the rule is named in the chapter first (NY-09) |

**Done when:** two requests on one cell connection reach the host, each with the proxy
header, and a response streams to the cell before its request body ends, unit-tested and
VM-verified with the T01 escape suite still refusing all thirty-three.

### C06.2-aaaa AAAA answered without a slow host lookup

Carried from `evidence/C06.3.md` sec. 7, built on the owner's direction. **Read:** 06
sec. 4. **Closes:** none.

| Tasks |
|---|
| The resolver answers an AAAA query for a name the host knows by IPv4 only with no data, at once, by the same lookup as the A query; the rule is named in the chapter first (NR-06) |

**Done when:** with the host's DNS server silent and the name in its hosts file, an AAAA
query from a cell is answered with no data in under a second and the name is reached,
VM-verified with the T01 escape suite still refusing all thirty-three.

### C06.1-netbytes Network bytes charged, the relay in the cell's cgroup

Carried from `evidence/C06.1.md` "Carries" and `evidence/C06.3.md` sec. 7, built on the
owner's direction. **Read:** 06 sec. 5, 02 sec. 8. **Closes:** none.

| Tasks |
|---|
| Each relay connection reports its bytes as they move; the daemon charges them to the cell's `net_bytes` and stops the cell when it is exhausted; the relay and its copiers run in the cell's cgroup leaf `relay/`; the rules are named in the chapters first (NY-10, 02 sec. 8) |

**Done when:** a cell sending past its `net_bytes` is stopped with cause `budget:net_bytes`
within 64 KiB of the bound, a cell within it is not, and the relay is in the cell's cgroup,
unit-tested and VM-verified with the T01 escape suite still refusing all thirty-three.

### C06.1-ipv6 IPv6 relay

Carried from `evidence/C06.1.md` review M1 and `evidence/C06.2.md` review L1, built on the
owner's direction. **Read:** 06 sec. 3, sec. 5, sec. 6. **Closes:** none.

| Tasks |
|---|
| The relay listens on `::1` beside `127.0.0.1` for each capability, recovers an IPv6 destination with `IP6T_SO_ORIGINAL_DST` and connects out in its family, with the limits, counts, checks and reports of IPv4; an IPv6 denial is read through its extension headers; the rules are named in the chapter first (NF-02, NY-11, ND-01) |

**Done when:** a cell resolves a name the host knows by IPv6 only, reaches it through the
relay, is refused on another port and is stopped by its `net_bytes` within 64 KiB of the
bound, unit-tested and VM-verified with the T01 escape suite rerun after.

### C06.1-dst The relay's destination refusal

Opened by the owner for the refusal built in C06.1-ipv6 (`evidence/C06.1-ipv6.md` sec.
4, review #1 and #2, builder decision 4), which closed the relay destination re-check
carried from `evidence/C06.1.md` review M2. **Read:** 06 NY-11. **Closes:** none.

| Tasks |
|---|
| The relay refuses, as `net.deny`, a connection that was not redirected and a destination that is unspecified, loopback, link-local, multicast, broadcast or IPv4-mapped, in both families. Built and verified in C06.1-ipv6 |

**Done when:** met in `evidence/C06.1-ipv6.md`.

### C06.4-relayorder A cell starts only once its relay listens

Carried from `evidence/T01-o1.md` and `evidence/C06.1-ipv6.md` sec. 6 (the relay starting
after the cell), built on the owner's direction. **Read:** 06 sec. 5, 02 sec. 3.
**Closes:** none.

| Tasks |
|---|
| A net cell waits before step 8 until the daemon has started its relay and read its readiness; the daemon waits on descriptors, never on time; the rule in the chapters first (NY-12) |

**Done when:** NY-09, EC-32 and NY-10 run fifty times on the VM with the test binaries in
parallel with zero failures, recorded, and the escape suite still refuses all thirty-three.

### C08.2 Roles mapped by the host

**Read:** 08. **Closes:** R-MDL-06.

| Tasks |
|---|
| Role mapping in the host configuration |

**Done when:** release 0.7 holds; the same profile works local and remote.

### C08.3 vLLM on Intel GPU

**Read:** 08. **Closes:** R-MDL-04.

| Tasks |
|---|
| Second local back end behind the same interface |

**Done when:** the tests of C08.1 pass on vLLM (hardware check H).

### C09.1 Sub-cells, ceilings, budget allocation

**Read:** 02 sec. 10, 11, 13; 03 sec. 6, 11. **Closes:** R-DEL-01, R-DEL-02,
R-DEL-04. **Review.**

| Tasks |
|---|
| Spawn requests; cgroup layout of sub-cells; allocation and return; ending a subtree |

**Done when:** ceilings and allocations hold in every test of the set; a parent's end ends
its subtree.

### C09.1-b Sub-cells built and run

Part 2 of C09.1, on the owner's direction; the design is the chapter's (02-cells rev 14) and
`evidence/C09.1.md`, not reopened. **Read:** 02 sec. 10, 11, 13; 04 LC-03; 10 SP-13.
**Closes:** none of its own; it is the second part of C09.1, whose entry names what closes.

| Tasks |
|---|
| The `spawn` request over the per-cell socket, refused by the checks of `spawncheck.zig`, accepted into a sub-cell with its cgroup under its parent's and its budget taken at spawn |
| The tree runs: a sub-cell spawns within its own ceilings; every spawn and end an entry naming parent and child |
| The ordered end of a subtree, deepest first, its captures side by side under one deadline |

**Done when:** a tree of three levels runs; a child naming a `net`, `secret` or `model`
right is refused; a parent ended with children running ends them first with `parent:<id>`;
unit-tested and VM-verified, the escape suite rerun under held refusing all thirty-three.

### C09.1-cpu CPU enforced for sub-cells

Opened by the owner with C09.1-b. **Read:** 02 sec. 8, DL-18, DL-20. **Closes:** none.

| Tasks |
|---|
| By the owner: `cpu` enabled down the tree; a sub-cell's `cpu.max` taken from the parent's, as the budget is; above its share throttled, not killed (DL-18). The stop of BE-01 is not this row's |

**Done when:** a child that burns is held to its share, as its parent measures, on a VM.

### C09.1-burst The burst bound measured

Opened by the owner with C09.1-b. **Read:** 02 DL-22. **Closes:** none.

| Tasks |
|---|
| Measure how late a burst of subtree ends makes the other cells' deadlines, against the chapter's bound of 8 s per piece of blocking work; record the figure in the chapter |

**Done when:** the figure is measured on the reference box and in the build VM and written
into DL-22 with its mark.

### C09.1-cells The tree's cell cap lifted

Opened by the owner from `evidence/C09.1-b.md`, builder decision 2.
**Read:** 02 DL-22. **Closes:** none.

| Tasks |
|---|
| By the owner: an epoll set of the tree's descriptors, the cap the configured maximum |

**Done when:** a tree above sixteen cells runs with every cell served, VM-verified.

### C09.1-cells-measure The cell cap measured at 512

Opened by the owner from `evidence/C09.1-cap.md`, R-1 and R-2.
**Read:** 02 DL-22. **Closes:** none.

| Tasks |
|---|
| Run a tree at `--max-cells` 512 and measure the daemon's heap, and the cost of the poll set's rebuild at that size; record both figures in the chapter |

**Done when:** a tree of 512 cells runs with every cell served, VM-verified, and DL-22 holds
the heap figure measured, with its mark.

### C09.1-limits Top-level limits from the profile

Opened by the owner from `evidence/C09.1-b.md`, builder decision 3.
**Read:** 02 DL-20. **Closes:** none.

| Tasks |
|---|
| A top-level cell's `memory.max` from its profile's `memory_mib` when non-zero, else `--mem-max`; its `pids.max` from `processes`; never above the daemon's settings |

**Done when:** a profile's memory and processes bound its cell and its tree's checks,
VM-verified.

### C09.1-restart Restart recovery past a window

Opened by the owner from `evidence/C09.1-b.md`, builder decision 5. **Read:** 02 DL-26;
01 OV-13; 04 LS-01. **Closes:** none.

| Tasks |
|---|
| DL-26 revised first; then on start the in-flight cells are found by walking back to the last run's root, not a fixed window of identifiers. The host stream's last seal cannot start it: `evidence/C02.10-recover.md` |

**Done when:** a run whose tree took more identifiers than any window is recovered whole,
unit-tested.

### C09.1-order Sub-cells before server cells

Opened by the owner from `evidence/C09.1-b.md` review #6. **Read:** 02 DL-17, DL-25,
SV-05. **Closes:** none.

| Tasks |
|---|
| When sub-cells may hold `model` rights, a run's end ends its sub-cells before its server cells, so the sub-cells' ends precede the servers' |

**Done when:** the order holds in the ledger of a run with sub-cells and server cells,
VM-verified.

### C09.2 Visibility of descendants

**Read:** 02 sec. 12; 04. **Closes:** R-DEL-03. **Review.**

| Tasks |
|---|
| Ledger and snapshot reads of descendants; refusals upward and sideways |

**Done when:** a child cannot read its parent's or siblings' records in any test.

### C09.3 `zc top` and the full command set

**Read:** 10. **Closes:** R-DEL-05, R-API-01.

| Tasks |
|---|
| Every command of R-API-01 with `--json`; `zc top` |

**Done when:** each command is covered by an integration test.

### C09.3-b The full command set built

Part 2 of C09.3, on the owner's direction; the design is `evidence/C09.3.md` and
10-interfaces rev 13, with CM-12 changed by the owner (rev 14). **Read:** 10 sec. 1, 4 to 6.
**Closes:** none of its own; it is the second part of C09.3, whose entry names what closes.

| Tasks |
|---|
| Every command in text and in one record with `--json`, one test a command |
| `zc stop`, `top`, `grant`, `ledger keys`; a slot kept for the run's requester |
| `ledger verify`, `diff`, `replay`, `recover` through the daemon as the caller |

**Done when:** each command is covered by an integration test on a fresh VM, and the
escape suite passes under held.

### C09.4 Full matrix

**Read:** 09. **Closes:** R-PIPE-02.

| Tasks |
|---|
| Debian 13, Ubuntu LTS, Zethro OS; container and VM; with and without btrfs and GPU; settle PA-12 |

**Done when:** release 0.8 holds in the full matrix.

### C10.1 Per-cell telemetry and export

**Read:** 10. **Closes:** R-TEL-01, R-TEL-03, R-NET-05.

| Tasks |
|---|
| cgroup and eBPF counters; JSON lines and OpenMetrics export to capability-named destinations only |
| From the audit, pass 3 sec. 4: the metrics socket of TM-02 was not found by the audit and is not built |

**Done when:** every counter of R-TEL-01 is reported for a test cell.

### C10.2 Daemon trace buffers

**Read:** 10; heritage 14. **Closes:** none: R-TEL-02 asks per-CPU rings and classes.

| Tasks |
|---|
| By the owner: one ring in the daemon, its size from the configuration, one line per event, `zc trace` as text and records; no file (per-CPU and disabled classes are not built) |

**Done when:** a test of the ring and of the dump pass, and `zc trace` answers on a VM.

### C10.3 Reference coding agent profile and its document

**Read:** 09; 03. **Closes:** R-DOC-02.

| Tasks |
|---|
| The profile of the reference coding agent (09-testing sec. 7), `profiles/coding-agent.zon`, grown from the ledger's denials (K-02), one comment per capability |
| RF-01 on Debian 13 against a local server, with the small test agent of 09-testing AG-08, which is not the third-party agent of sec. 7 and does not by itself meet release 0.9 |

**Done when:** the profile is in the matrix and documented capability by capability, and
RF-01 passes as 09-testing AG-10 states.

### C03.6-exec Exec capabilities enforced

**Read:** 03; 02. **Closes:** none of its own. **Review.**

The requirement stays with C03.2's row, which the owner holds (PL-07).

| Tasks |
|---|
| The worker's hash of the open binary and the pinned bind mount (EX-02), the hash before a mediated exec (EX-03), the command checked against the entries, the argument policy |
| Carried from C03.3-exec-enforce and C03.3-exec-loader, one item: the probe windows of EX-06 and EX-08, where the probe opens a path the kernel or the loader opens again |
| From the audit, pass 3 sec. 4: SP-09 `exec` on the cell socket is answered `unknown_op` |

**Done when:** a changed binary and an unlisted command are refused.

### C07.3-loader What a cell runs bounded past `execve`

**Read:** 02; 07. **Closes:** SL-14. **Review.**

| Tasks |
|---|
| Decide and verify on Linux 6.12 how the loader and `memfd` routes are closed, or keep SL-14 with the reason |

**Done when:** both routes are refused by a held test, or the limit stands with its reason.

### C03.3-exec-enforce A granted program's hash checked at every exec

Opened by the owner's brief; takes the hash check of C03.6-exec, whose pinned bind mount,
command check and argument policy stay. **Read:** 03 sec. 9; 04 LX-05 to LX-13.
**Closes:** none.

| Tasks |
|---|
| EX-06: the probe's hash compared with the cell's live `exec` records at every exec, a mismatch refused with the flag `hash`; EX-07: `sha256` required, or filled by the daemon on `fill_hashes` |

**Done when:** a granted program changed in the cell's writable layer is refused with `hash`
and an unchanged one runs, held test on the VM.

### C03.3-exec-loader The loader and memfd bounded

Opened by the owner's brief, stacked on C03.3-exec-enforce; takes C07.3-loader. **Read:** 03
sec. 9; 07 SL-14. **Closes:** SL-14.

| Tasks |
|---|
| `execve` of the loader granted only when the profile names it, its first argument resolved and hashed as the program run; `execve` of a `memfd` refused unless the profile grants it |

**Done when:** the held tests of the loader and `memfd` routes refuse, VM-verified.

### C03.3-exec-quota A quota on refused entries

Opened by the owner from `evidence/C03.3-exec.md`, R-5. **Read:** 04 LX-13; 07 SL-15.
**Closes:** none.

| Tasks |
|---|
| Bound a cell's refused `exec` entries, what happens past the bound stated in LX-13; no start runs unrecorded |
| By the owner's brief: 03-capabilities BU-05, one quota of refused calls a second, `exec` and `sys.deny` together, default 1,024, profile key `refused_rate`; past it the cell stopped, `cell.end` cause `budget:quota` |

**Done when:** a storm of refused calls cannot fill the ledger, held test on the VM.

### C03.3-exec-cause The cause of a stop by which came first

Opened from `evidence/C03.3-exec-quota.md` sec. 4, L5. **Read:** 02 sec. 2; 03 BU-04, BU-05;
06 NY-10. **Closes:** none.

| Tasks |
|---|
| `monitor.zig` records the cause when the budget stop latches, not in a fixed order after the exit; a rollback in the turn of a stop is not taken; a server listener's quota mark does not outlive its incarnation |

**Done when:** a unit test per order of two stops; the held suite on the VM still passes.

### C03.3-exec Exec entries

**Read:** 02; 04; 07; 09. **Closes:** none of its own. **Review.**

Records, and refuses what it cannot record: enforcement stays with C03.6-exec, the two
routes' closing with C07.3-loader.

| Tasks |
|---|
| `execve` and `execveat` routed to the listener; an `exec` entry on the cell's stream before the program runs: path as seen in the cell, hash of the file as opened, caller and parent, arguments hashed, the way it came in |
| `docs/agent-profile.md`: the ledger shows what the cell ran, and RF-08 holds |

**Done when:** RF-01 rerun shows the compiler and the test runner as entries, and the escape
suite rerun under held is still refused.

### C06.5-mergestream An ended cell's merge on its own stream

**Read:** 04; 05. **Closes:** none of its own. **Review.**

| Tasks |
|---|
| `merge.*` of an ended cell on the cell's stream in a new sealed segment, the host line kept (LS-06); every reader of `cell.end` walks every segment |

**Done when:** `zc ledger` of the ended cell shows its merge and `zc ledger verify` passes.

### C02.9-map A requester's files mapped into the cell

**Read:** 02; 03. **Closes:** none of its own. **Review.**

| Tasks |
|---|
| Step 1a: each tree opened as the requester, idmapped; a tree the requester does not own read-only inside; a tree it cannot reach refused; the expected write failure run and recorded |

**Done when:** `tests/cell/map_stack.zig` passes on a fresh VM and the escape suite is still
refused.

### C10.4 Reference tasks; ledger completeness; entry cost

**Read:** 09. **Closes:** R-LED-06. **Review.**

| Tasks |
|---|
| Reference tasks of 09-testing on Debian 13 and Zethro OS, RF-01 with the third-party agent and RF-02 to RF-05; ledger completeness check; entry cost benchmark |

**Done when:** release 0.9 holds.

### C10.5 systemd service, reproducible package

**Read:** 11. **Closes:** R-PIPE-03, R-PIPE-04.

| Tasks |
|---|
| Service unit with `Delegate=yes`; removal stops every cell; two builds give the same bytes |

**Done when:** install, run and remove pass in the matrix; the reproducibility test passes.

### C02.8-silent A silent client

Opened by DL-20-tidy from the carried items, `evidence/DL-20-tidy.md` sec. 2.
**Read:** 11 US-04. **Closes:** none.

| Tasks |
|---|
| `SO_RCVTIMEO` on the accepted client, or the frame reads return on the stop flag (`evidence/C02.8-stop.md`, review #3) |
| From the audit, M5: every read on the daemon socket bounded, the request and the three of a merge conversation, the owner's time to approve a named constant (`docs/audit/0.9/pass2.md`) |

**Done when:** a client that sends nothing delays neither another client nor a stop,
held test.

### C02.8-rest What a stop and a start leave

Opened by DL-20-tidy from the carried items, `evidence/DL-20-tidy.md` sec. 2.
**Read:** 02 CB-03; 11 US-04. **Closes:** none.

| Tasks |
|---|
| A `snap` and a rollback's capture under the stop's deadline; one `stopped_by` latch set by every cause; every server cgroup killed, then all waited on together (C02.8-stop #9, #4, #6) |
| `blobs/.tmp.*` swept at start; `abi.blob_tmp_prefix` the one name (C02.8-tidy #1, #4) |
| Process 1 forwards `SIGTERM` and `SIGINT` to the command (C02.8-unit, CB-03); a server cell's cgroup left by a stop retried at the next start (C08.1) |
| From C02.7-purgeblobs: a purge says so when `/var/lib/zcore` is a link, which it does not walk, leaving the secrets and cells there (MS-04) |
| From C11.2-notes: at its start the daemon checks the assumptions 01 sec. 8 has it refuse on (PA-01 to PA-07), which as built it does not, or the chapter says what it does |
| From the audit, L19: one check at start of each row of 01 sec. 8, an exit naming the row, and the `host.degrade` records of PA-02 and LL-07; US-01's further hardening (pass 2, pass 3 sec. 4) |

**Done when:** each item built with a test, or checked as built and recorded; VM-verified.

### C05.5 Snapshot items carried

Opened by DL-20-tidy from the carried items, `evidence/DL-20-tidy.md` sec. 2.
**Read:** 05. **Closes:** none.

| Tasks |
|---|
| The periodic capture (SN-04) and the freeze-based capture of a running cell, if not built; capture and restore workers bounded in time and size; a failed capture a `host.degrade` entry (C05.1, C05.2) |
| Whiteouts and opaque marks in a restore over a host tree; RB-03's snapshot of this cell's stream only; btrfs subvolume staging and the freeze-window split (C05.2) |
| `zc diff --content` (DF-02); `zc replay --from X --to X` returns X's state (C05.3) |
| From C11.2-docs: `zc recover` and `zc replay` refuse a directory that is not empty (RP-04); a merge's deletions listed and applied (MG-07); `zc fork` without `--profile`, the source's capabilities (FK-02); from C11.2-package: a fork of a source with `memfd_exec` keeps it under a narrower or edited profile, once the source's stream records that it had it, and that refusal names what was asked (FK-02, AT-02); a fork refused a path without the `strict` the source's has, and its `exec_rate` and `refused_rate` bounded by the source's or kept as its own, by the owner (FK-02, RV-02) |
| SN-10's 1 GiB in 2 s measured on the reference box, `copy` too (C05.2) |
| From the audit, pass 2 sec. 4: SN-04 asks a capture at every `zc merge`; the merge takes the latest one and starts none |
| From C04.7-format, read from the code and not yet shown by a test: a fork replays its source's stream only, so a record of a sub-cell that was revoked through its parent, a revocation on the parent's stream, replays live and bounds the fork (FK-02, KV-03) |

**Done when:** each item built with a test, measured, or checked as built and recorded.

### C06.6-net Network items carried

Opened by DL-20-tidy from the carried items, `evidence/DL-20-tidy.md` sec. 2.
**Read:** 06. **Closes:** none.

| Tasks |
|---|
| From C11.2-docs: a connection the port rules refuse, and one a cell with no `net` capability tries, recorded, or listed in 04 sec. 9 with the reason |
| The host's own and embedded-IPv4 destinations refused; the refusal's protocol and its rate; AAAA answered only with an IPv6 default route (C06.1-ipv6 #11, #14, #15) |
| DNS bytes charged to `net_bytes` (C06.1-netbytes #4); the relay restarted for a rolled-back incarnation (C02.8-unit, C06.1-netbytes, C06.4-relayorder); a late gateway listener's step-6 message read (C06.4-relayorder #5) |
| `/etc/resolv.conf` wiring (NR-01), forked resolution, resolver TCP (C06.2); the `nftadd` worker reaped without blocking, `placeFds`, the answer's TTL clamped, ND-03 refusals as `net.deny` (C06.2-nr02) |
| Non-blocking relay writes (C06.3-duplex #10); an `idle` result on `http-tls` (C06.3-idle #2); link-local multicast not logged (C06.3); `errdefer` in `escape_stack.up` (C06.2-aaaa #5) |
| From the audit: L23, denials and queries past the second's cap counted and summed in one entry (ND-02); D14, private ranges behind a profile flag, off by default, or the limit kept by the owner; NR-04, the answer in the entry; NR-02, a CNAME query answered with no data; pass 3 sec. 5, the close-delimited response stated beside NY-03 |

**Done when:** each item built with a test, or checked as built and recorded; VM-verified.

### C07.4-gw Gateway items carried

Opened by DL-20-tidy from the carried items, `evidence/DL-20-tidy.md` sec. 2.
**Read:** 08; 11 MS-03. **Closes:** none.

| Tasks |
|---|
| The pre-call reservation (MB-01); MR-02 grown from the ledger, within blocks, images and documents with a per-block maximum; streamed usage, the 32 MiB bound, `zc model` (C07.1, C07.2) |
| MS-03: the gateway's retained real uid (C02.7); `blobput` reaped without blocking (C07.2); a repeated `Content-Length` and a non-digit one refused (C08.4-te, MR-06) |
| A cell's `socket.settimeout` failing with `EPERM`: the filtered call found and stated (C07.2) |
| From the audit, L24: one `Content-Length` parser in `abi.http_head`, called by the relay and the gateway (MR-06) |

**Done when:** each item built with a test, or checked as built and recorded; VM-verified.

### C08.6-srv Server cell items carried

Opened by DL-20-tidy from the carried items, `evidence/DL-20-tidy.md` sec. 2.
**Read:** 08. **Closes:** none.

| Tasks |
|---|
| One server per model shared by model cells (C08.1); `evidence/C08.1-srvmem.md` review findings 1, 2, 4, 5 and a minimum bound; the configuration read once and passed sealed to every cell (C08.2) |

**Done when:** each item built with a test, or checked as built and recorded; VM-verified.

### C09.1-refrate The refusal rate per cell

Opened by DL-20-tidy from the carried items, `evidence/DL-20-tidy.md` sec. 2.
**Read:** 02 DL-15, DL-19. **Closes:** none.

| Tasks |
|---|
| The rate of `spawn.refuse` entries per cell, not per tree; the identifier skip forward (`evidence/C09.1-b.md` review #8, #11) |
| From the audit, L15: the window in the cell's node, and `cap.widen` outside it under a small window of its own |

**Done when:** one cell's refusals do not spend another's rate, held test on the VM.

### T01-o3 A write path source and a merged link

Opened by DL-20-tidy from the carried items, `evidence/DL-20-tidy.md` sec. 2.
**Read:** 03; 05 MG-05. **Closes:** none.

| Tasks |
|---|
| `,`, `:` and `\` refused in a `path_rw` source at validation (`evidence/T01-o1.md` #7); `applyRegular` keeps a host link at the path, as `applySymlink` does (`evidence/T01-o2.md` #2) |
| From the audit, L21 a, b, c: a host object where the diff saw none is a conflict; `EEXIST` of a directory checked to be one; the last rename on the checked parent descriptor (MG-03 to MG-06) |

**Done when:** both refused by a test, the escape suite still refusing all thirty-three.

### C10.6-tools The lint's words and the package's epoch

Opened by DL-20-tidy from the carried items, `evidence/DL-20-tidy.md` sec. 2.
**Read:** STANDARD CS-02; 11 RE-01. **Closes:** none.

| Tasks |
|---|
| `tools/lint/names.zig` holds the full forbidden word list of PROCESS rule 15 (the brief of DL-20-tidy); `debstage` sets the epoch on every staged file and directory (`evidence/C10.5.md` #5) |

**Done when:** a lint test of each word, and two builds give the same bytes.

### C03.3-exec-review The exec rate reviewed

Opened by DL-20-tidy from the carried items, `evidence/DL-20-tidy.md` sec. 2.
**Read:** 04 LX-13; PROCESS rule 18. **Closes:** none.

| Tasks |
|---|
| The second-builder review of `evidence/C03.3-exec.md` sec. 11 on `dfa0cc5`, findings fixed or recorded |

**Done when:** the review is in the evidence file, findings counted by severity.

### C11.2-scrub The tree scrubbed for the public squash

On the owner's brief. **Read:** PROCESS; STANDARD CS-02; 11 DR-03. **Closes:** none.

| Tasks |
|---|
| Checks 8, 9 and 13 hold their words as lowercase SHA-256 hashes: each token of a line, a run of letters, digits and hyphens with case ignored, each part of a hyphenated token, and each run of up to three tokens is hashed and compared. Check 9 lists the private hosts, the two cities and the two hardware names; `core-dev` is allowed. `docs/PROCESS.md` is not exempt |
| Check 14: no email address but `zethro.nest@gmail.com` and `your.email@example.com` |
| Check 15: no IPv4 address outside 127/8, `0.0.0.0`, 192.0.2/24, 198.51.100/24, 203.0.113/24, `1.1.1.1`, `8.8.8.8` and `10.255.255.1` |
| Check 16: no number followed by `h`, `min`, `d`, `day`, `days`, or the word for sixty minutes in either number, case kept |
| PROCESS sec. 4 by role, without names, cities, hardware or the internal address; every hit fixed |

**Done when:** the lint passes on the tree with no exemption and its tests seed each check.

### C11.1-trial Third-party agents in a cell

By the owner. **Read:** 02 sec. 5, 6; 03 sec. 9; 08; 10. **Closes:** none. Docs only; the
package unchanged.

| Tasks |
|---|
| On a fresh Zethro OS 1.0.2 server VM with the package of the download folder, OpenCode and Codex from their release binaries in `/usr/local/bin`, copied from the host side, their hashes recorded; a rights file for each with the project tree, the agent, the shell and its tools, model role `coder` on the local model, token and wall budgets, no network |
| OpenCode with `opencode.json` in the project, a provider at the gateway; Codex with a wrapper in the project setting `HOME` in the cell's layer and its configuration, both hashed; each run once on the brief's failing test, at most one retry, no code change |
| Verbatim: the rights file, the launch command, the output, `zc ls` during the run, the ledger's model calls and execs, `zc diff` after; `docs/brief-0.9.0.md` section 4a; the findings as rows of C11.1 |

**Done when:** `evidence/C11.1-trial.md` names the run each block came from, and `ci` passes
in a plain clone.

### C03.8-execright An exec entry grants the run of its file

By the owner, stacked on C11.1-trial; takes the first two rows of findings of C11.1-trial.
**Read:** 03 sec. 3, 9; 02 sec. 6; 04 LX-11. **Closes:** none. **Review.**

| Tasks |
|---|
| Chapter 03 first: an `exec` entry grants Landlock `EXECUTE` on its file alone, hash checked at every start, so a program under `/usr/bin` runs when listed with its hash and no tree under `/usr` is needed or allowed; a tree's `exec` right unchanged; a static or static position-independent program an entry names runs as itself, never as a loader call (EX-08); a linked entry path refused with the path it resolves to |
| Tests first: unit tests of the rule's placement and of the static program's classification; held tests: the shell listed with its hash runs and its entry has the hash, unlisted it is refused, a listed static position-independent program runs, a changed listed program is refused, a tree without `exec` still refuses its files |
| The worker's Landlock rules, the daemon's decision on a loader call, the refusal's reason; no change to the gateway |
| The OpenCode trial again on a fresh Zethro OS 1.0.2 server VM with the package built from the head, its shell and tools listed with their hashes, at most two attempts, into `docs/brief-0.9.0.md` section 4a in place of the failed run; Codex stays recorded as blocked by the response format |
| The release notes say what breaks: a profile that lists a file it did not mean to run gains the right to run it |

**Done when:** the held tests pass on the head on a fresh VM from `core-dev-base`, `ci`
passes in a plain clone, and section 4a shows the OpenCode run on the fixed package.

### C11.2-rebuild4 The 0.9.0 package rebuilt with C03.8-execright

Opened by C03.8-execright, whose code and chapters change the files the signed request was
built from (`docs/RELEASE.md` step 10). **Read:** 11. **Closes:** none.

| Tasks |
|---|
| The package built twice from `main` after C03.8-execright and its request replaced; the hash, commit, epoch and test counts of the notes, the runbook and the brief; the install test |

**Done when:** the request is ready for the owner's signature and step 10 of the runbook
names its commit.

### C02.15-parallel More than one run at a time

By the owner: parallel runs move to 0.9.1. **Read:** 01 sec. 2; 02 sec. 9 to 13; 10 sec. 1,
4, 5, 8. **Closes:** none.

| Tasks |
|---|
| The daemon serves more than one `zc run` at a time, each run's tree in its own monitor; a restart ends every run's cells (DL-22, DL-26, MP-07) |
| Done, `evidence/C02.15-parallel.md`: chapters 01 OV-15, 02 DL-22 to DL-31, 10 CM-07 to CM-11 and TT-01, TT-02, 11 US-04; a thread a connection and a run, the run table, the cap across runs, an op that changes a cell handed to its run, one lock; held two runs of two users, the cap, a halt; the soaks and the install test |

**Done when:** two runs of two users run at once and each ends with its own cause, held
test.

### C11.2-rebuild5 The 0.9.0 package rebuilt with C02.15-parallel

Opened on the owner's brief after the merge of C02.15-parallel, whose code and chapters
change the files the signed request was built from (`docs/RELEASE.md` step 10). **Read:**
11. **Closes:** none.

| Tasks |
|---|
| The package built twice from `main` after C02.15-parallel and its request replaced, `signed/` emptied; the notes say several runs at once with the isolation rule, and carry the limit of C02.16-daemonmem; the hash, commit, epoch and test counts of the notes, the runbook and the brief; the install test with two users running at once and OpenCode's shell; the squash rehearsed |
| Done, `evidence/C11.2-rebuild5.md`: the build of `4f42e8a`, `02bc1959...ec2b0`, equal in three builds; the request replaced, `signed/` emptied; ci 588 of 588, held 72 of 72; the install test passed; the squash rehearsed |

**Done when:** the request is ready for the owner's signature and step 10 of the runbook
names its commit.

### C02.16-daemonmem The daemon's memory under load

Opened from C02.15-parallel F-1. **Read:** 02 sec. 9 to 13. **Closes:** none.

The daemon's resident memory grows with the cells it serves and does not come back. In the
soaks of `evidence/C02.15-parallel.md` sec. 6, two users each starting a long and a short
cell, three snapshots, a merge and a revert a round: 5.0 MB to 301.6 MB over 10,800 s and
5,137 rounds a user, peak 615.5 MB; 5.3 MB to 144 MB over 3,600 s and 2,457 rounds, peak 288
MB.
The signed package of `7b89540`, before several runs at once, grew 23.6 MB in 600 s of one
user's loop, so the growth is older than C02.15-parallel.

| Tasks |
|---|
| Find what the daemon keeps per cell, snapshot or merge past its end; free it, or bound it with a stated figure |
| A soak of 10,800 s with two users, as in C02.15-parallel, whose resident memory stays under the bound |

**Done when:** the soak's resident memory at its end and at its peak is under the stated
bound, and the cause is named in the evidence.

### C11.1 Shell-agent and Zig-agent profiles

**Read:** 03; 10. **Closes:** R-DOC-03.

| Tasks |
|---|
| `profiles/shell-agent.zon`, `profiles/zig-agent.zon` and the Zig agent built on the library |
| Closed by C03.8-execright, EX-10. From C11.1-trial: a shell and the tools under `/usr/bin` that an agent calls run in its cell; in 0.9.0 an `exec` entry gives no right to run (TY-03, until C03.6-exec) and `/usr` cannot be a tree, so OpenCode's shell and the wrapper's `/bin/sh` could not run |
| Closed by C03.8-execright, EX-08. From C11.1-trial: a static position-independent agent program can be a cell's command; Codex 0.172.0 reads as the ELF loader and its first argument, a subcommand, is refused (EX-08) |
| From C11.1-trial: the cell's command gets an environment and a working directory, at least `HOME=/home/agent` and a `PATH`, or the profile names them; in 0.9.0 it starts with none, in `/`. From C11.1-opencode: without `HOME` the Zig compiler finds no cache directory and stops |
| From C11.1-trial: the gateway serves `/v1/responses`, or the documents say that an agent needing it cannot use the gateway; Codex 0.172.0 takes no other format |
| From C11.1-trial: the trial run again with a model able to use an agent's tools; the local model of about 3 billion parameters misused OpenCode's tools in both runs |
| Closed by C03.8-execright, 02-cells sec. 5: the cause was not a check of the file but the cell's `/dev`, mode 1777, which refused OpenCode's `O_CREAT` open of `/dev/null` before `execve`. From C11.1-trial: a program the cell may not run leaves a ledger entry even when the caller checks the file before `execve`; OpenCode's refused shell left none |
| From C11.1-trial: `zc diff` shows what a cell without a snapshot wrote, and `zc snap` of an ended cell says why it is refused instead of `unknown_op: snap` |

**Done when:** both run in the matrix.

### C11.1-opencode The OpenCode profile in the package

On the owner's brief: package data only, no code of the daemon, the worker, the gateway or
`zc`. **Read:** 03 sec. 9; 10 sec. 2; 11 sec. 4. **Closes:** none.

| Tasks |
|---|
| Chapter 11: the package ships profiles under `/usr/share/zcore/profiles`, each a `cell.zon`, the agent's own configuration and a README of ten lines; the hashes of the OS release's programs recorded, the agent's filled by `fill_hashes`, and the user told so |
| Tests first: the shipped files validate and hold what the chapter names; the install test runs OpenCode from the shipped files once on the `echo` check and once on the failing test, the ledger showing the shell and the agent with their hashes |
| `profiles/opencode/cell.zon`, `opencode.json` and `README`; the package's new directory |
| No Codex profile: Codex 0.172.0 takes only the format `/v1/responses`, which the gateway does not serve (C11.1-trial), so a shipped profile could not make its model calls |
| Done, `evidence/C11.1-opencode.md`: PK-06; `profiles/opencode/` in the package; the review's two mediums fixed; held 72 of 72 and ci 591 of 591 on `20fb7fd`; OpenCode ran from the shipped files on a fresh Zethro OS 1.0.2 VM, the `echo` check passed, the failing test not fixed |

**Done when:** the install test on a fresh Zethro OS 1.0.2 VM runs OpenCode from the shipped
files, and the held suite and `ci` pass on the head.

### C11.2-rebuild6 The 0.9.0 package rebuilt with C11.1-opencode

Opened on the owner's brief, on the branch of C11.1-opencode, whose new files change the
package the request was built from (`docs/RELEASE.md` step 10). **Read:** 11. **Closes:**
none.

| Tasks |
|---|
| The package built twice from the head and its request replaced, `signed/` emptied; the hash, commit, epoch and test counts of the notes, the runbook and the brief; the install test with the shipped profile's run; the squash rehearsed |
| Done, `evidence/C11.2-rebuild6.md`: the build of `20fb7fd`, `71ce9963...bfd891`, equal in three builds; the request replaced, `signed/` emptied; the install test passed; the squash rehearsed |

**Done when:** the request is ready for the owner's signature and step 10 of the runbook
names its commit.

### C11.2 Public release

**Read:** all. **Closes:** none; release 1.0.

| Tasks |
|---|
| Package in the `zethro` repository; documents current (R-DOC-01); website |
| From C11.2-package, before the squash: a product version the daemon reports, built or dropped by the owner; the commit `df1b340`, left out of the merge of C11.2-review, taken or dropped |

**Done when:** the owner instructs publication (PROCESS rule 10).

### C11.2-review The whole tree's security review

Opened by the owner's brief, before C10.1. **Read:** 02; 03; 04; 06; 07. **Closes:** none.
**Review.**

| Tasks |
|---|
| Three read only reviews: the worker and the cell build; the daemon and the protocol; the network, relay, resolver, TLS, secrets and gateway. A High that lets a cell escape or widen a right fixed here, test first; every other finding a row of release 0.9.1 |

**Done when:** the findings are in `evidence/C11.2-review.md`, each fixed or given a row.

### C06.7-netrevoke A revoked net capability's rules and connections

Opened from `evidence/C11.2-review.md`. **Read:** 06 ND-04; 03 sec. 8. **Closes:** none.

| Tasks |
|---|
| The relay told of a revoked `net` record and its rules removed from the cell's table before the revocation is acknowledged; a strict or `net` revocation of a sub-cell ends that sub-cell, not the run |
| From the audit, pass 3 sec. 4: ND-04 has no code |

**Done when:** a revoked `net` capability leaves the cell running with no connection under
it, held test.

### C04.5-verifykey Verification against the exported keys

Opened from `evidence/C11.2-review.md`. **Read:** 04 LV-03, LK-03. **Closes:** none.

| Tasks |
|---|
| `zc ledger verify` takes the exported public keys and refuses a ledger whose `host.key` differs; a seal's stream and segment compared with the stream and segment it seals |

**Done when:** a ledger sealed again with another key fails verification, unit test.

### C04.5-verifyrest

Opened from C04.5-verifykey. **Read:** 04 LV-02, LK-04; 11 MS-04. **Closes:** none.

| Tasks |
|---|
| The report names each stream's unsealed part, which carries no signature (LV-02) |
| From the review of C11.2-fixes: every segment file of a stream is read, so that one removed with later ones left fails (LV-02) |
| A ledger kept through a purge and a new install, with two host keys, verifies each key's span with that key as the verifier gives it (LK-04, MS-04) |
| From the audit, pass 2 sec. 4: rotation (LK-04) and the keyring of LK-02 are unbuilt; there is one pair |

**Done when:** an unsealed part is reported, a stream with a segment missing before
another fails, and a ledger of two hosts verifies with both public files, unit tests.

### C07.5-gwconf The gateway's configuration fixed when set-user-ID

Opened from `evidence/C11.2-review.md`. **Read:** 11 PK-05; 08. **Closes:** none.

| Tasks |
|---|
| By the owner's brief C11.2-fixes: `zmodel --serve` takes no path, whatever its identity, and reads `/etc/zcore/models.zon` and `/var/lib/zmodel/keys`, each held to its owner |

**Done when:** a configuration named on the command line does not reach the set-user-ID
gateway, VM test.

### C07.6-gwwait The gateway's waits bounded

Opened from `evidence/C11.2-review.md`. **Read:** 08. **Closes:** none.

| Tasks |
|---|
| `SO_RCVTIMEO` and `SO_SNDTIMEO` on the provider socket in `remote.zig` and on each accepted connection in `serve.zig` |

**Done when:** a silent provider and a silent cell connection each end on their timeout,
unit test.

### C04.6-nofollow Ledger opens without a link followed

Opened from `evidence/C11.2-review.md`. **Read:** 04; 07 SC-11. **Closes:** none.

| Tasks |
|---|
| `NOFOLLOW` on the three opens of `stream.zig` |

**Done when:** unit test with a link at a segment's path.

### C05.6-snapwait A snap's capture bounded

Opened from `evidence/C11.2-review.md`. **Read:** 02 DL-22; 05 sec. 3. **Closes:** none.

| Tasks |
|---|
| `snap.create` passes a deadline to the capture and thaws the cell when it passes |
| From C11.2-package: the capture before a rollback under a deadline too (DL-22) |

**Done when:** a capture past its deadline answers `unavailable` and the cell thaws, held
test.

### C11.2-package The 0.9.0 package and its signing request

Opened by the owner's brief. **Read:** 11. **Closes:** none. **Review** of the version diff.

| Tasks |
|---|
| Version 0.9.0 in the changelog, the package and the chapters' marks of what is built; no tag |
| The package built twice, equal; its signing request in the shape of the OS release request |
| The public squash rehearsed outside the tree: one commit, `ci`, lint, a secret scan |

**Done when:** `evidence/C11.2-package.md` holds the two hashes and the squash commands, and
the request waits for the owner's signatures.

### C11.2-docs The packaged documents true of what is built

Opened from `evidence/C11.2-package.md`. **Read:** 11 DR-01. **Closes:** none.

| Tasks |
|---|
| `README.md`: the status and the licence (it says no code yet and BSD-2-Clause) |
| `packaging/zc.1` as the command parser serves it |
| ND-04 and RV-02 marked unbuilt until C06.7-netrevoke; SN-04's periodic capture marked unbuilt |
| EX-08 and EX-09 in 03's status line, 09 AG-05 and `docs/agent-profile.md` |

**Done when:** each is true of the head. All but AG-05 and the agent profile's document may
change the package: if built after the 0.9.0 request, a new package and request replace it.

### C11.2-notes The release notes and the launch runbook

Opened by the owner's brief. Documents only (PROCESS rule 20). **Read:** 02 to 06; 08; 11.
**Closes:** none.

| Tasks |
|---|
| `release-notes/0.9.0.md`: the six mechanisms, what is enforced and verified, the limits with their rows, the install with its checks, the host requirements; no colon and no semicolon |
| `docs/RELEASE.md`: the launch day of Core, numbered, one command a step |

**Done when:** `ci` passes in a plain clone and the lint reports no finding.

### C11.2-fixes The two medium faults of the review

Opened by the owner's brief. **Read:** 04 sec. 10; 11 sec. 2. **Closes:** none. **Review.**

| Tasks |
|---|
| C04.5-verifykey and C07.5-gwconf, tests first |
| Both taken out of the release notes' limits |

**Done when:** `evidence/C11.2-fixes.md` holds both tests, `ci` in a plain clone and the
held suite on the head.

### C11.3-audit The audit in the tree

Opened by the owner's brief. Documents only (PROCESS rule 20). **Read:** PROCESS.
**Closes:** none.

| Tasks |
|---|
| The verification audit of `dd086bc` as received, split by pass into `docs/audit/0.9/`, changed only where the lint refused |
| Every finding, design flaw, question and rule without code given a row or added to one. A row states what the audit says; the increment that takes it checks it against the code |
| The release notes say that a purge keeps saved files and recorded model content |

**Done when:** `ci` passes in a plain clone and each identifier of the audit is in a row.

### C04.7-format The ledger format of 0.9.0

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** 04; 03 KV-03, KV-04;
01 OV-13. **Closes:** none. **Review.**

| Tasks |
|---|
| Chapter 04: the signed bytes under a fixed label and version, with the host identifier; distinct hash prefixes for entry and seal; two seeds derived from the stored one by HMAC-SHA-256 under distinct labels (pass 2 sec. 5 a, b) |
| The `key` field 1 in 0.9 and any other value refused by verify (sec. 5, item c); a `cap.derive` entry naming source cell and handle; the header parent of `cap.grant` the parent cell and the granting uid in the detail (sec. 5, item d; L20, D9) |
| `zc ledger head` prints the latest host seal hash and segment; `zc ledger verify --head` requires it (D10, sec. 5) |
| A seed made only where there is none, its owner, mode and size checked (L16); a new segment with `O_EXCL`, the directory synced after create and roll (L17); recovery verifies the last seal of each stream (L18); the blob directory synced after a rename (L11) |

**Done when:** property test P5, replay equality with origin and parent, a cut host stream
refused under `--head`, the short seed, segment gap and flipped signature tests, and the
held suite.

### C04.8-failclosed The ledger fails closed

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** 04; 01 sec. 5; 02; 05.
**Closes:** none. **Review.**

| Tasks |
|---|
| A ledger append, sync or seal that fails freezes every cell and halts the daemon; the daemon starts with no less than a host stream and keys; the unrecorded mode only under the test hooks (H2, D6) |
| A capture that fails is a `file.capture` entry with outcome failed and stops the cell with cause `capture`; a rollback after one is refused; the walk has no depth bound by recursion (H1, D5, D7) |
| A cell's writable layer bounded by a profile field, its default from the memory budget (D2); capture and restore children in a leaf of the cell's cgroup beside `proc/` (D4) |

**Done when:** the halt hook, unwritable directory, failed capture entry, refused
rollback, write bound and depth 300 tests pass, and the held suite.

### C11.4-helpers Only the daemon starts the helpers

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** 01; 07; 10; 11.
**Closes:** none. **Review.**

| Tasks |
|---|
| Group `zcore` holds the daemon alone; the users of `zc` are in `zcore-users`, which owns the daemon's socket and the metrics socket; `postinst` moves the members of an installed `zcore` (M1 a, D12) |
| The worker and the gateway refuse a real uid that is not the installed daemon's and take its identities from the root-owned environment file; state paths under the state root (M1 b, c, M7) |
| Path trees without a requester refused outside test builds, supplementary groups cleared always (M2) |
| A local server's socket directory for `zcore` and `zmodel` alone, sticky, and the gateway checks the server's uid (M8); `LimitCORE=0` and the daemon and relay not dumpable (L25) |

**Done when:** the caller, gateway uid, other-uid listener and no-requester tests pass,
and an install test on a fresh VM with two users of the client group.

### C02.11-requester The requester proven to the worker

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** 03 CA-06; 07 BD-07. **Closes:**
none. **Review.**

| Tasks |
|---|
| The client's connected socket passed to the worker, which reads `SO_PEERCRED` itself (M1 d, D1); how sub-cells, fork and rollback keep the requester without a live connection, decided first |

**Done when:** the worker takes no requester it is only told, held test.

### C02.12-boundary The boundary's second mechanisms

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** 02; 03; 07. **Closes:** none.
**Review.**

| Tasks |
|---|
| `IOCTL_DEV` on the terminal nodes only (L1, LL-05); `/dev/shm` with `noexec` (L2) |
| The Landlock ABI asked, an unknown one refused or masked with a record (L3, LL-01, LL-07) |
| A cell's namespaces entered through a descriptor held from its start, not a process number (L6, D3) |
| Runtime sources and the cell socket mounted from the descriptor that was checked (L7, FV-04); `nftadd` arguments parsed as addresses (L8) |
| The socket rule compares type and protocol too (L9); the cell's `/proc` mounted `subset=pid` or the owner keeps it, and no host path in process 1's command line (L10) |

**Done when:** each has the test its finding names, VM-verified.

### C02.13-cgroup The io controller and cgroup errors

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** 02 CG-03. **Closes:** none.

| Tasks |
|---|
| `io` enabled with a limit from the profile, or struck from CG-03 and 01 with a limit stated in 07 (L4) |
| A failed `cgroup.kill`, freeze or swap limit is an error to the caller; only an absent swap file is passed over (L5) |

**Done when:** each built with a test, or struck with its reason; VM-verified.

### C04.9-record Secrets and starts in the record

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** 04 LE-05, LX-02; 02 sec. 2.
**Closes:** none. **Review.**

| Tasks |
|---|
| `secret.deliver` appended before the descriptor is sent, and each refused request an entry under a rate (L13) |
| Process 1 reports ready after step 10; `cell.start` written on that report, a failed build told apart from a command's exit, the causes those of 02 sec. 2 (L14, pass 1 sec. 4 step 11) |

**Done when:** no descriptor leaves without its entry, and a command that exits 50 is not
recorded as a failed build, tests.

### C04.9-mergeexit An approval that matches nothing

By the owner, from `evidence/C11.5-brief2.md` sec. 5. **Read:** 05 sec. 4; 10. **Closes:**
none.

| Tasks |
|---|
| `zc merge CELL --approve HASH` whose hash matches no listing, a stale one too, applies nothing and exits non-zero with a reason; today it exits 0, as `zc(1)` states, which changes with it |

**Done when:** a wrong and a stale hash each end with a reason and a status that is not 0,
in tests.

### C05.9-revert A merge reverted from the record

By the owner. Takes C04.9-mergeexit. **Read:** 04 sec. 5; 05 sec. 9, 10; 10; 11 MS-04.
**Closes:** none.

| Tasks |
|---|
| Step 1: regular files, MV-01 to MV-05, MV-08, MV-09, MV-11, MV-15; C04.9-mergeexit |
| Step 2: symbolic links, modes, and a directory the merge created removed when empty |
| Step 3: stacking, MV-06 and MV-07 |
| Step 4: one path, MV-10 |
| Step 5: `zc merge --list`, MV-13 |
| Step 6: pre images survive purge and reinstall, MV-14, by the install test |
| MV-12 by an injected crash between two applies, at every step; `zc(1)`, the notes and the brief |

**Done when:** held tests show a merge then a revert gives the host its pre image byte for
byte; a revert after a host edit, a revert of a revert and a wrong hash each refused,
nothing changed, a status that is not 0; a revert stopped between two applies completed by
the next; the install test reverts a merge on the published package path.

### C04.10-reinstall A new install over a kept ledger

Opened by C05.9-revert, `evidence/C05.9-revert.md` sec. 4; on the owner's brief.
**Read:** 04 sec. 6; 05 MV-14; 11 MS-04. **Closes:** none.

| Tasks |
|---|
| 04 LK-06 and 11 MS-04: a purge keeps the seed with the ledger, the blobs and the public key; a reinstall starts over the kept ledger with the kept keys; a clean start is the operator's |
| `postrm` keeps `keys/` whole; the daemon still refuses a host stream its keys do not verify |
| The install test: purge, reinstall, the daemon starts, the kept ledger verifies, a merge made before the purge reverted after it |

**Done when:** that install test passes on a fresh VM from the built package.

### C11.7-purgeroot The kept tree handed to root

Opened by the owner from `evidence/C04.10-reinstall.md` C1. **Read:** 04 LK-06; 11 MS-04.
**Closes:** none.

| Tasks |
|---|
| `postrm` on purge gives `/var/lib/zcore` to root without following a link; the next start gives it back to `zcore`; LK-06 and MS-04 say so |

**Done when:** the install test's purge leaves the tree root's and its revert after the
reinstall passes.

### C05.7-restore Captures and restores not steered

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** 05; 07 SG-05. **Closes:** none.
**Review.**

| Tasks |
|---|
| Restore copies a blob in bounded pieces, hashing as it writes (M3); a manifest above a named size refused by the worker and by the daemon's merge (M3, M6) |
| A fork places each section by its tree, not its position (M4, FK-02) |
| The walk opens, then asks the descriptor what it is (L12); modes masked at restore and merge, and a manifest with other bits refused (L21 d, SN-03) |
| Decide whether `has` checks size and hash on the restore and replay paths (pass 1 sec. 5); property test P3, capture and restore round trip to depth 400 |
| From C04.8-failclosed: what a restore writes into a cell's layer is charged to the cell's own limit, not to its capture leaf or, after a rollback's new cgroup, to the parent (FV-09, CG-04); a sub-cell's capture starts while its parent runs at its process ceiling |
| From C11.4-helpers: the worker follows no symbolic link in its paths under the state root, where OV-14 checks the string alone |

**Done when:** each finding's test and P3 pass.

### C06.8-secrets Secrets with an owner

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** 03 sec. 10; 07 SR-01, SR-03.
**Closes:** none. **Review.**

| Tasks |
|---|
| By the owner first: secrets under a directory per requester with shared ones by choice, or 07 states that every user of `zc` may use every secret (M9, D13) |
| A secret's name in lower case and its file regular, the daemon's, closed to group and others (L26) |

**Done when:** the decision is built or stated, and both checks have tests.

### C06.9-waits Waits and host work bounded

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** 02 DL-22; 06; 07 SG-05, SG-08.
**Closes:** none.

| Tasks |
|---|
| The resolver sends the daemon no address its set already holds, and set-adds have a cap a second (M10) |
| The wait for the `nftadd` child has a deadline and a kill (L22); with C02.8-silent, no read or wait of the daemon's one loop is unbounded but those DL-22 states (D8) |
| A revert's stacking check (05 MV-06) reads only the streams whose write trees meet the merge's paths, not every stream (C05.9-revert W7) |

**Done when:** 1,000 queries for one name run `nftadd` once and a stuck child is cut off,
tests.

### C06.10-relayuser The relay under its own user

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** 06; 01 sec. 2; 11. **Closes:**
none. **Review.**

| Tasks |
|---|
| The relay and its copiers as a third system user, with no file right under Landlock and a filter for sockets and pipes, or the owner keeps one uid with the limit stated (D11) |

**Done when:** a relay can open neither the ledger seed nor the worker, VM test.

### C06.11-cellsock The cell socket's peer at accept

Opened by the second-builder review of C11.4-helpers; the fault is older than it. **Read:**
02; 07. **Closes:** none.

| Tasks |
|---|
| A cell's socket, mode 0666 so that the cell's identifier reaches it, checks the peer's identifier when it accepts and not at its first bytes, so a user of `zc` cannot fill another cell's connection slots with silent connections |

**Done when:** a test connects as another user, sends nothing, and holds no slot.

### C09.5-tests Missing tests and property tests

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** 09. **Closes:** none.
Tests that a finding's own row brings are not repeated here.

| Tasks |
|---|
| Pass 1 sec. 4: build steps 3, 7 and 8; LL-01 to LL-06; the filter's `clone`, `clone3`, `seccomp`, `personality` and `mknod` rows; CA-06, FV-06, FV-07; revocation in a cell's view; the capture walk, restore's placing and removal; the listener's hand-off |
| Pass 1 sec. 4: a skipped filter test fails in CI; the test that asserts nothing in `linux.zig`; a server cell's failed check seen to end the worker with status 52 |
| Property tests P1, P2, P4, P6, P7, P8 and P9; the two cases P1 names, a target `/` accepted alone and targets with empty or `.` parts not made one form |
| From C11.4-helpers: with a server cell running, the gateway refuses another listener on its socket (MP-06) and the directory's sticky bit holds; a specification the worker refuses writes no marker |

**Done when:** each test is in the tree and `ci` runs it, or a reason is recorded.

### C11.5-unbuilt Rules without code

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** 02; 10. **Closes:** none.

| Tasks |
|---|
| CB-05: the build calls system calls outside the `linux` wrappers (pass 1 sec. 4) |
| The pseudo-terminal of SL-01 and SP-07: the worker opens none (pass 1 and pass 3 sec. 4) |
| PZ-03: the command gets an empty environment; the profile's values, `PATH`, `HOME` and `TERM` are not set and no value is compared with a held secret (pass 2 and pass 3 sec. 4) |

**Done when:** each is built with a test, or the chapter says what is built.

### C11.3-questions The audit's questions

Opened by C11.3-audit from `docs/audit/0.9/`. **Read:** the files each names. **Closes:**
none. Answered by the audit itself: Q1 (L14), Q2 (no finding), Q3 (set for `run` and
sub-cells; the rest is Q13), Q4 (H1), Q5 (L21 d), Q7 (L19), Q8 (M8).

| Tasks |
|---|
| Q6: a call with the x32 bit refused, a unit test in `filter.zig` |
| Q9: `ledger.read` opens no file before both subtree checks, `max` and `from` bounded. Q10: a sub-cell returns its own remainder only (DL-24) |
| Q11: `trace` holds nothing of another requester's cell. Q12: which requests ignore unknown fields, and duplicate fields refused (SP-02) |
| Q13: answered by C11.4-helpers (evidence/C11.4-helpers.md): run, fork, rollback and sub-cells set the requester |
| Q14: `zc ledger`, `ls` and `diff` escape every byte from a cell (SL-13). Q15: the `sys.deny` summary written when a cell ends inside a window |
| Q16: bounds in the parsers of DNS, the TLS hello and host names. Q17, by the owner: refuse `::/96` and `64:ff9b::/96` or not |
| Q18: what stands for a network entry's order (NY-04), after C04.8-failclosed. Q19: the model charge and its entry cannot disagree (MB-02) |
| Q20: reads from a local server bounded in time and size. Q21: the proxy secret's pipe closed in every later child |
| The files no pass read are unaudited, not clean (pass 2 coverage; pass 3 sec. 9) |

**Done when:** each question has an answer with its file and line, and each fault found
has a row.

### C11.2-rebuild The package after the audit

Opened by C04.7-format, whose format the request of `740a74c` does not have. **Read:** 11.
**Closes:** none.

| Tasks |
|---|
| By the owner's order, after C04.7-format, C04.8-failclosed and C11.4-helpers: the package built twice and its request replaced; the hash, commit, epoch and test counts of the notes and the runbook; the install test again |
| No request or signed file of a build before C04.7-format is published as 0.9.0 |

**Done when:** the notes, the runbook and the request name one build of the merged tree.

### C11.2-publish Before 0.9.0 is published

Opened by C11.2-rebuild from `evidence/C11.2-rebuild.md` sec. 5. **Read:** 11. **Closes:**
none.

| Tasks |
|---|
| Decided by the owner: the notes name the audit's open findings of medium weight, and the squash holds `docs/audit/` and the rows that say how open faults are reached (`docs/RELEASE.md`) |
| Once signed: both signatures checked, and the notes' commands run with them on a fresh VM |
| The download folder and the published copy hold the signed package of the build the notes name, and no file of an earlier one |

**Done when:** the decision on the squash is recorded and the signed download passes the
notes' commands.

### C11.2-rebuild2 The package with both faults fixed

By the owner. **Read:** PROCESS; 11. **Closes:** none.

| Tasks |
|---|
| The release notes say the snapshot fault and the fault of a tree of `/etc` are fixed in 0.9.0, and name C02.14-treeprop among the limits |
| The package built twice from `main` and its request replaced, unsigned; the install test on a fresh VM with the two users and the busy snapshot check; the hash, commit, epoch and test counts of the notes, the runbook, the brief and the evidence; the squash rehearsed with the secret scan |

**Done when:** the notes, the runbook, the brief and the request name one build of the
merged tree.

### C11.2-rebuild3 The package with the revert and the reinstall

By the owner. **Read:** PROCESS; 05 sec. 10; 11. **Closes:** none.

| Tasks |
|---|
| The release notes: the revert as built in 0.9.0, its command and limits; the purge and reinstall; the exit status of a wrong hash; the marks "not built" of these gone from the notes and the brief |
| The package built twice from `main`, `lintian`, its request replaced, `signed/` emptied; the install test on a fresh VM from a copy of the download folder with merge, revert, list, purge and reinstall; the hash, commit, epoch and test counts of the notes, the runbook, the brief and the evidence; the squash rehearsed with the secret scan |

**Done when:** the notes, the runbook, the brief and the request name one build of the
merged tree.

### C11.5-brief The brief of 0.9.0

By the owner. **Read:** 03, 05, 06, 08, 10. **Closes:** none.

| Tasks |
|---|
| `docs/brief-0.9.0.md`: one session end to end on a fresh virtual machine, the profile's schema, the commands, agents and models, failures, limits, terms, numbers and three uses; nothing planned described as present |
| `evidence/C11.5-brief.md`: each run, and which output of the brief came from which |

**Done when:** every output of the brief is a run's, `zig build ci` and the lint pass in a
plain clone.

### C11.5-brief2 The brief in nine sections

By the owner. **Read:** 03, 05, 06, 08, 10. **Closes:** none.

| Tasks |
|---|
| `docs/brief-0.9.0.md` as the owner's nine sections, in order, under their titles |
| The transcripts rerun on a fresh Zethro OS 1.0.2 server virtual machine with the 0.9.0 package installed from a copy of the download folder, pasted verbatim, the lint's replacements marked; section 1 in its ten steps, the agent and its launch command first; a step with no command in 0.9.0 said in a line, with the nearest command that exists |

**Done when:** `evidence/C11.5-brief2.md` names the run each block came from, and `ci`
passes in a plain clone.

### C11.5-brief3 The brief on the final build

By the owner. **Read:** 05 sec. 10; 10. **Closes:** none.

| Tasks |
|---|
| Every transcript of `docs/brief-0.9.0.md` rerun on a fresh Zethro OS 1.0.2 server virtual machine with the package of `8383eab` installed from a copy of the local request; the signature steps not run and marked as pending the signing |
| Section 3 with real output of `zc merge --revert`, `--revert --path` and `--list`; section 1 with a revert after the merge as step h2; section 9's first use ending with a revert; the head's sentence about the earlier build gone |
| After the signing: step a run again from the signed download folder with both signature checks, its two pending blocks filled and the marks gone |

**Done when:** `evidence/C11.5-brief3.md` names the run each block came from, and `ci`
passes in a plain clone.

### C03.7-trees Trees that cannot be mounted

Opened by C11.5-brief from `evidence/C11.5-brief.md` sec. 6. **Read:** 02; 10. **Closes:**
none.

| Tasks |
|---|
| A `paths` entry that is `/usr` or lies in it, or two that nest, passes the validator and fails the build, the worker's word on the terminal and the cause `capture` |

**Done when:** the validator refuses each with its line, in a unit test.

### C05.8-snapstart A snapshot during a program start

Opened by C11.5-brief from `evidence/C11.5-brief.md` sec. 6. **Read:** 04 sec. 7; 05 sec. 3.
**Closes:** none. **Review.**

| Tasks |
|---|
| A `snap` of a cell that is starting a program fails and stops it: five of five cells starting a large program, none of five idle ones |
| The cause shown by a held test before the change; the likely one is the freeze waited for while a start waits for the daemon's answer |

**Done when:** a held test takes snapshots of a cell that keeps starting programs, and each
succeeds or is refused with the cell running.

### C10.7-reasons Refusals that give no reason

Opened by C11.5-brief from `evidence/C11.5-brief.md` sec. 6. **Read:** 10. **Closes:** none.

| Tasks |
|---|
| A command refused by its hash exits 127 with nothing on the terminal |
| A program path with a link, and a fork wider than its source, answer `cell could not be built` |
| `zc snap` between runs answers `unknown_op`; a build refused by the worker ends with the cause `capture` |
| `zc` run at once after the unit's restart is `unreachable`, the unit not waiting for the daemon to listen |

**Done when:** each names its reason, in a test, or the chapter says why it does not.

### C11.6-chapters Chapters 06 and 10 as built

Opened by C11.5-brief from `evidence/C11.5-brief.md` sec. 6. **Read:** 06 sec. 2; 10 sec. 2
and 3. **Closes:** none.

| Tasks |
|---|
| The `net` example of chapter 10 writes protocols and rights as the validator accepts them; chapter 06's port ranges built or removed |
| Chapter 10's table of `models.zon` names the fields of `abi.models_conf` |

**Done when:** the chapters' examples validate, in a test.

### C05.7-snapbusy A snapshot of a busy cell

By the owner, taking C03.7-trees, C05.8-snapstart and C11.6-chapters. **Read:** 04 sec. 7;
05 sec. 2 and 3; 06 sec. 2; 10 sec. 2 and 3. **Closes:** none. **Review.**

| Tasks |
|---|
| The cause of a snapshot that fails on a cell starting programs: reproduced on a fresh virtual machine, the freeze, the capture's child and the bound traced, and shown by a test that fails on `main` |
| The fix, the test first: such a snapshot completes and the cell goes on; the wait's bound stated in chapter 05 |
| The validator refuses a `/usr` entry and nested path trees, with the line, the tests first |
| Chapters 06 and 10 as the code is; `docs/brief-0.9.0.md` where a reader sees the change |

**Done when:** the test and the held suite pass on the head, five of five busy snapshots
succeed, and the three rows it takes meet their own.

### C02.14-treeprop A requester's tree and the daemon's mounts

Opened by C05.7-snapbusy from `evidence/C05.7-snapbusy.md` sec. 6. **Read:** 02 sec. 3 and
5. **Closes:** none. **Review.**

| Tasks |
|---|
| A mount made over a requester's tree is made in the daemon's mount namespace too: a tree of `/etc` left the cell's `/etc` there, and every later cell failed until a restart. Likely, from the code, not tried: step 1a's copy of the tree keeps the daemon's propagation; a private one in its `mount_setattr` |
| The worker's check refuses `/etc`, `/proc`, `/dev` and `/run/zcore` as the validator does (PZ-05) |

**Done when:** a held test mounts over a requester's tree and the daemon's mounts are
unchanged, and the worker refuses each tree of PZ-05, in tests.

## 5. Outside this plan

| Item | Reason |
|---|---|
| R-MDL-05, R-MDL-07 | Release 2.0 |
| Cells across hosts, policy controllers, merged ledgers | Release 2.0 (D-14) |
| L-01 to L-06 | Limits of release 1.0 |

## Revisions

| Rev | Date | Change |
|---|---|---|
| 124 | 2026-11-30 | By the owner: the builder decisions one to three confirmed, as the owner numbered them; the request of C11.2-rebuild6 signed. The local download folder holds the signed build of `20fb7fd`, and the notes' commands passed on it with both signature checks and the shipped profile's `echo` run. |
| 123 | 2026-11-30 | C11.1-opencode and C11.2-rebuild6 in review: the OpenCode profile shipped, the request of `20fb7fd` ready for the owner's signature; `evidence/C11.1-opencode.md`, `evidence/C11.2-rebuild6.md`. |
| 122 | 2026-11-30 | By the owner: row C11.2-rebuild5 accepted. C11.1-opencode opened, in progress, on the branch of C11.2-rebuild5, which is not yet on `main`; C11.2-rebuild6 opened, planned. |
| 121 | 2026-11-30 | By the owner: the six builder decisions of `evidence/C11.2-rebuild5.md` sec. 6 confirmed; the request of C11.2-rebuild5 signed. The local download folder holds the signed build of `4f42e8a`, and the notes' commands passed on it with both signature checks. |
| 120 | 2026-11-30 | C11.2-rebuild5 in review: the request of `4f42e8a` ready for the owner's signature, `evidence/C11.2-rebuild5.md`. |
| 119 | 2026-11-30 | By the owner: rows C11.2-rebuild4 and C02.15-parallel accepted. C11.2-rebuild5 opened, in progress; C02.16-daemonmem opened, planned, for 0.9.1. |
| 118 | 2026-11-30 | C02.15-parallel in review: several runs at once, `evidence/C02.15-parallel.md`; not merged. |
| 117 | 2026-11-30 | C02.15-parallel opened, in progress, on the owner's brief. |
| 116 | 2026-11-29 | By the owner: the six builder decisions of `evidence/C11.2-rebuild4.md` sec. 6 confirmed; the request of C11.2-rebuild4 signed. The local download folder holds the signed build of `7b89540`, and the notes' commands passed on it with both signature checks. |
| 115 | 2026-11-29 | C11.2-rebuild4 in review: the 0.9.0 request replaced with the build of `7b89540`, unsigned, and `signed/` empty. |
| 114 | 2026-11-29 | By the owner: rows C11.1-trial and C03.8-execright accepted. C11.2-rebuild4 opened, in progress. |
| 113 | 2026-11-29 | C03.8-execright in review; it closes three rows of C11.1 and opens C11.2-rebuild4, planned, as its change makes the signed request stale. |
| 112 | 2026-11-28 | By the owner: the ten builder decisions of `evidence/C11.1-trial.md` sec. 6 confirmed; parallel runs move to 0.9.1, row C02.15-parallel opened, planned. C03.8-execright opened, in progress, stacked on C11.1-trial. |
| 111 | 2026-11-28 | C11.1-trial in review: OpenCode and Codex run in cells, neither fixed the test; seven rows of findings in C11.1. |
| 110 | 2026-11-28 | C11.1-trial opened, in progress. |
| 109 | 2026-11-28 | By the owner: the six builder decisions of `evidence/C11.5-brief3.md` sec. 6 confirmed; the request of C11.2-rebuild3 signed. The local download folder holds the signed build of `8383eab`, the notes' commands passed on it with both signature checks, and the brief's step a shows them. |
| 108 | 2026-11-28 | C11.5-brief3 in review. |
| 107 | 2026-11-28 | C11.5-brief3 opened, in progress, stacked on C11.2-rebuild3. |
| 106 | 2026-11-27 | By the owner: rows C04.9-mergeexit, C05.9-revert and C04.10-reinstall accepted. C11.2-rebuild3 opened, in progress. |
| 105 | 2026-11-27 | The whole review of C05.9-revert and C04.10-reinstall: its W7, the stacking check reading every stream on each revert, carried to C06.9-waits. |
| 104 | 2026-11-27 | By the owner: C1 of C04.10-reinstall stays as documented, row C11.7-purgeroot opened for it; C2, MV-14 takes the proposed wording. |
| 103 | 2026-11-27 | C04.10-reinstall in review; MV-14 of C05.9-revert met by its install test. |
| 102 | 2026-11-27 | By the owner: the builder decisions B1 to B17 of C05.9-revert confirmed. C04.10-reinstall opened, in progress, on the owner's brief: the seed kept, not new keys over an old ledger. |
| 101 | 2026-11-27 | C05.9-revert in review, with C04.9-mergeexit. Row C04.10-reinstall opened for MV-14, which a new install over a kept ledger does not meet. |
| 100 | 2026-11-27 | By the owner: C05.9-revert opened, in progress; it takes C04.9-mergeexit, in progress with it. |
| 99 | 2026-11-27 | By the owner: row C11.5-brief2 accepted. Row C04.9-mergeexit opened, planned, release 0.9.1. |
| 98 | 2026-11-27 | C11.5-brief2 in review. |
| 97 | 2026-11-27 | By the owner: row C11.2-rebuild2 accepted. C11.5-brief2 opened, in progress. |
| 96 | 2026-11-27 | By the owner: the seven builder decisions of `evidence/C11.2-rebuild2.md` sec. 6 confirmed; the request signed. The local download folder holds the signed build of `da89898`, and the notes' commands passed on it with both signature checks. |
| 95 | 2026-11-27 | C11.2-rebuild2 in review: the 0.9.0 request replaced, unsigned, and `signed/` empty. |
| 94 | 2026-11-27 | By the owner: rows C11.5-brief, C05.7-snapbusy, C03.7-trees, C05.8-snapstart and C11.6-chapters accepted. C11.2-rebuild2 opened, in progress. |
| 93 | 2026-11-27 | C05.7-snapbusy in review, with C03.7-trees, C05.8-snapstart and C11.6-chapters, which it takes. Row C02.14-treeprop opened for a fault its runs met. |
| 92 | 2026-11-27 | By the owner: the decisions of C11.5-brief confirmed. C05.7-snapbusy opened, in progress; it takes C03.7-trees, C05.8-snapstart and C11.6-chapters. |
| 91 | 2026-11-27 | Rows C03.7-trees, C05.8-snapstart, C10.7-reasons and C11.6-chapters opened for what the runs of C11.5-brief met. C11.5-brief in review. |
| 90 | 2026-11-27 | By the owner: row C11.2-rebuild accepted. C11.5-brief opened, in progress. |
| 89 | 2026-11-26 | By the owner: the squash holds `docs/audit/` and the rows of open faults, recorded in the runbook. The request signed; the local download folder holds the signed build, and the notes' commands passed on it. C11.2-publish in progress. |
| 88 | 2026-11-26 | By the owner: the notes' table of limits names every open audit finding of medium weight, and the cell socket's fault; the earlier signed package deleted from the local download folder. |
| 87 | 2026-11-26 | C11.2-rebuild in review: the 0.9.0 request replaced, unsigned. Row C11.2-publish opened for what publishing waits for. |
| 86 | 2026-11-26 | By the owner: rows C11.3-audit, C04.7-format, C04.8-failclosed and C11.4-helpers accepted. C11.2-rebuild in progress. |
| 85 | 2026-11-26 | C11.4-helpers in review. Its carried items: tasks of C09.5-tests and C05.7-restore. |
| 84 | 2026-11-26 | C11.4-helpers review: row C06.11-cellsock; Q13 answered. |
| 83 | 2026-11-26 | C11.4-helpers in progress. |
| 82 | 2026-11-26 | C04.8-failclosed in review. |
| 81 | 2026-11-26 | From C04.8-failclosed: C05.7-restore takes the charge of restored files and a sub-cell's capture at its parent's ceiling. |
| 80 | 2026-11-26 | C04.8-failclosed in progress. |
| 79 | 2026-11-26 | C04.7-format in review. |
| 78 | 2026-11-26 | From C04.7-format: C05.5 takes a fork of a sub-cell whose record was revoked through its parent. |
| 77 | 2026-11-26 | C11.2-rebuild opened: the 0.9.0 request predates the format of C04.7-format. |
| 76 | 2026-11-26 | C04.7-format in progress. |
| 75 | 2026-11-26 | C11.3-audit in review. |
| 74 | 2026-11-26 | C11.3-audit: a row for every finding of the audit of `dd086bc`; C04.7-format, C04.8-failclosed and C11.4-helpers in 0.9, the rest in 0.9.1. |
| 73 | 2026-11-26 | By the owner: C02.7-purgeblobs accepted. |
| 72 | 2026-11-26 | C02.7-purgeblobs in review; the 0.9.0 request replaced, unsigned. |
| 71 | 2026-11-26 | From the review of C02.7-purgeblobs: C02.8-rest takes a state directory that is a link. |
| 70 | 2026-11-26 | By the owner: the four builder decisions of the install test confirmed; row C02.7-purgeblobs taken now, a purge to keep the blobs; in progress. |
| 69 | 2026-11-26 | By the owner, the install test of 0.9.0 having passed: rows C11.2-docs and C11.2-fixes accepted. Row C02.7-purgeblobs opened from that test. |
| 68 | 2026-11-26 | By the owner: rows C11.2-notes, C04.5-verifykey, C07.5-gwconf and C11.2-package accepted; the six builder decisions of `evidence/C11.2-fixes.md` sec. 6 confirmed. |
| 67 | 2026-11-26 | From the review of C11.2-fixes: C04.5-verifyrest takes the segments past a missing one. |
| 66 | 2026-11-26 | C04.5-verifykey, C07.5-gwconf and C11.2-fixes in review; the release notes without the two limits. |
| 65 | 2026-11-26 | By the owner: rows C04.5-verifykey and C07.5-gwconf taken now, on the brief C11.2-fixes; in progress. Row C04.5-verifyrest opened for what the first leaves. |
| 64 | 2026-11-26 | By the owner: the seven builder decisions of C11.2-notes confirmed; its notes name the site's six mechanisms and the download address; PROCESS revision 10, public at 0.9.0. |
| 63 | 2026-11-26 | Row C11.2-notes opened on the owner's brief, in review. C02.8-rest takes the start checks of 01 sec. 8, not built. |
| 62 | 2026-11-26 | From the review of the fork's fix: C05.5 takes the `strict` a fork can leave off and the two rates a fork does not compare. |
| 61 | 2026-11-26 | By the owner: the five builder decisions of `evidence/C11.2-docs.md` sec. 5 confirmed; the fork's `memfd_exec` fixed on the branch of C11.2-package, C05.5 keeping only what the fix does not allow. |
| 60 | 2026-11-25 | C11.2-docs in review; the 0.9.0 request replaced, unsigned. |
| 59 | 2026-11-25 | From the second pass on C11.2-docs: C05.5 takes a fork's `memfd_exec` first; C06.6-net takes the refused connections with no entry. |
| 58 | 2026-11-25 | From the review of C11.2-docs: C05.5 takes the empty destination, the merge's deletions and the fork without a profile. |
| 57 | 2026-11-25 | Row 56 reworded: the lint reads the evidence file's decision numbers as the requirements'. |
| 56 | 2026-11-25 | By the owner: the seven builder decisions of `evidence/C11.2-package.md` sec. 7 confirmed; row C11.2-docs approved, in progress. The 19 planned rows of releases 0.8 and 0.9 moved: C09.4, C10.1 and C10.4, which close requirements and the releases' gates, to 1.0; the other 16 to 0.9.1. No requirement edited. |
| 55 | 2026-11-25 | C11.2-package in review: the evidence complete, the request unsigned. |
| 54 | 2026-11-25 | From the review of C11.2-package: row C11.2-docs opened; C05.6-snapwait takes the capture before a rollback. |
| 53 | 2026-11-25 | By the owner: row C11.2-review accepted. Row C11.2-package opened on the owner's brief, in progress; two items from it taken by C11.2. |
| 52 | 2026-11-18 | Rows C06.7-netrevoke, C04.5-verifykey, C07.5-gwconf, C07.6-gwwait, C04.6-nofollow, C05.6-snapwait, release 0.9.1, from the findings of C11.2-review. |
| 51 | 2026-11-18 | By the owner: rows C03.3-exec-enforce and C03.3-exec-loader accepted; their probe windows (EX-06, EX-08) one carried item taken by C03.6-exec. Row C11.2-review opened, in progress. |
| 50 | 2026-11-18 | C03.3-exec-loader in progress, stacked on C03.3-exec-enforce. |
| 49 | 2026-11-18 | By the owner: row C09.1-cells-measure accepted. Rows C03.3-exec-enforce, in progress, and C03.3-exec-loader opened on the owner's brief. |
| 48 | 2026-11-17 | By the owner: row C03.3-exec-quota accepted. C09.1-cells-measure on the owner's brief, in review. |
| 47 | 2026-11-17 | Row C03.3-exec-cause opened for `evidence/C03.3-exec-quota.md` L5 (rule 19). |
| 46 | 2026-11-17 | By the owner: rows DL-20-tidy and C11.2-scrub accepted. |
| 45 | 2026-11-17 | C03.3-exec-quota on the owner's brief, in review: BU-05, the quota of refused calls. |
| 44 | 2026-11-17 | Row C11.2-scrub opened on the owner's brief: the lint's words as hashes, checks 14 to 16, PROCESS sec. 4 by role. |
| 43 | 2026-11-17 | DL-20-tidy: every carried item of `evidence/*.md` given a taker; rows C02.8-silent, C02.8-rest, C05.5, C06.6-net, C07.4-gw, C08.6-srv, C09.1-refrate, T01-o3, C10.6-tools, C03.3-exec-review and DL-20-tidy opened. |
| 42 | 2026-11-05 | By the owner: row C03.3-exec opened. The row C03.3 and its evidence were an earlier increment's, so the suffix. |
| 41 | 2026-11-04 | By the owner: RF-01 moves to C10.3 with the small test agent; rows C03.6-exec and C07.3-loader opened; row C10.3-docs. |
| 40 | 2026-11-02 | Row C08.1-sf02-held opened by the owner: the three held tests of `tests/cell/held.zig` move to a private state directory, as T01's do (`evidence/C08.1-sf02.md` sec. 3) |
| 39 | 2026-11-02 | Three rows opened by the owner: T01-o1 (EC-29, the upper layer path in the cell's mount table) and T01-o2 (EC-33, MG-06's link beneath the tree), from `evidence/T01.md` sec. 5, O-1 and O-2; C08.1-srvmem (a per-server memory bound from the server cell's configuration, the daemon flag the ceiling), carried from C08.1 |
| 38 | 2026-11-02 | C08.1 in review, on the owner's decision (option A): a local server runs as a server cell the daemon starts (08-models rev 6, MP-03, MP-07 to MP-10; 02-cells rev 7, sec. 15; 11-packaging rev 7, `run-zmodel.mount`; 10-interfaces rev 3). The done-when is met on CPU and VM-verified with llama.cpp v0.8.0 and a Qwen2.5 0.5B model, both pinned by hash in the evidence: a cell's calls are served in both formats by a server running as the server cell's own uid, without capabilities, under `no_new_privs` and seccomp, with no key directory in its view. Intel GPU: hardware check H, recorded and skipped (owner's direction). Second-builder review: 1 High (restart recovery), 2 Medium, 8 Low, fixed or recorded; the VM run found the load-time 503 and a late marker, both fixed tests first. Row C08.1-sf02 opened (owner's direction). See `evidence/C08.1.md` |
| 37 | 2026-11-02 | C08.1 in progress (branch `dev/C08.1`, stacked on `dev/C08.1-sockopt`): the gateway starts its local servers from files verified through their descriptors (08-models rev 5, MP-07 to MP-09; 11-packaging rev 6, `/run/zmodel`), VM-verified with a stand-in server. The done-when was not run: llama.cpp and a model were not installed (the session's permission policy refused external code) and no Intel GPU host was available. Stopped (PROCESS rule 12) on the second-builder review's High: the server runs as `zmodel`, the owner of the provider keys, so MP-03 and PK-05 cannot both hold; three options in `evidence/C08.1.md` sec. 5 for the owner. Not to be merged as it stands. |
| 36 | 2026-11-02 | C08.1-sockopt (branch `dev/C08.1-sockopt`, from `main`): the first item of C08.1 on the owner's direction, the C07.2 finding that a socket timeout fails in a cell. No new status row. CPython's `settimeout` is `ioctl(FIONBIO)` and the filter refused every `ioctl`; the rule was wrong, not the client. 02-cells rev 6 (SF-04): `ioctl` only for `FIONBIO`, `FIOCLEX`, `FIONCLEX`, compared whole, everything else denied (SL-02 kept). Tested in a forked child under the real filter (failed first), VM-verified on core-dev, second-builder review no High/Medium. Reported, not built: SF-02's `sys.deny` entries do not exist. See `evidence/C08.1-sockopt.md` |
| 35 | 2026-11-02 | C07.2 proposed accepted-pending (branch `dev/C07.2`, stacked on `dev/C07.1-zmodel`): remote provider routing, budgets and model ledger entries (R-MDL-02, R-LED-05), a **Review** increment. 08-models rev 4, 10-interfaces rev 2. Before any back end the gateway checks the route, the top-level fields and the nested content and tool types (text and the cell's own tools only, MR-02), the role, the pin, the key and the prices (an absent price refuses, MB-04), and reserves the call's tokens and money (body bytes plus `max_tokens`, MB-01) from a remainder its processes share (GW-03); it settles to the reported or streamed usage or the full reservation (MB-02). The response is held (whole, or a stream's last 64 KiB) until the daemon, over a sequenced-packet report socket, has appended and synced the `model.call` entry and answered (GW-04). With `record_model_content` the bodies travel as sealed memory files, `zcore-worker blobput` stores them, and the entry names them by its own hashes (ML-02); content that cannot be stored withholds the response and leaves a `failed` entry. Done-when met and VM-verified on core-dev (`vc072`, the set-user-ID gateway, a remote messages-format provider over verified TLS): a token and a money overrun are refused before the provider (0 requests), named in the entry, and stop the cell with that dimension; calls settle at their prices; content is stored and verified; the key reaches neither the cell nor the ledger. Second-builder review: two High (a compromised gateway could stall the daemon through the descriptors it hands over; the byte bound does not hold for non-text content), three Medium, five Low, all fixed tests-first and VM re-verified. Builder decisions, owner to confirm: `max_tokens` required; absent price refuses; text-only content; content that cannot be stored withholds the response. Carried: nested field lists beyond types, image and document reservation, synchronous `blobput`. See `evidence/C07.2.md` |
| 34 | 2026-11-02 | C07.1-zmodel (branch `dev/C07.1-zmodel`, stacked on `dev/C07.1`): the gateway's privilege boundary, the item carried from rev 33, built on the owner's direction before the next plan row because the boundary waited on it. No new status row -- it completes C07.1's carry, as C05.3-fork/-merge were recorded. 11-packaging rev 5: the gateway is a set-user-ID `zmodel` binary the daemon spawns per model cell, not a `zmodel.service` (builder decision, owner to confirm); `/usr/sbin/zmodel` 4750 `zmodel:zcore`; PK-05 for the provider keys in `/var/lib/zmodel/keys` 0700 `zmodel`, readable by neither the daemon's user nor any cell; BL-02/PK-01 corrected off libcurl (08-models rev 3 put remote TLS on `std.crypto.tls`); sec. 3 split into what this `postinst` ships and what C02.7 adds. Shipped: `packaging/sysusers.conf` (the `zcore` and `zmodel` system users) and `packaging/postinst` (sysusers, the worker `setcap`, the set-user-ID gateway, the 0700 key directory), both installed by `build.zig`, with the `Depends` correction. The gateway runs with **effective** uid `zmodel` -- which is what reads the keys -- and the daemon's **real** uid: a full drop was built and deadlocked teardown in the VM, because the capless daemon cannot signal a process whose uids are all `zmodel`, so its `waitpid` never returned (MS-03 records the trade-off and that closing it needs the gateway in a delegated cgroup the daemon kills). Done-when met and VM-verified on core-dev by running the real `postinst` (`vzmodel`): the key is denied to the daemon user (`Permission denied`) and to the cell (`FileNotFoundError`), read by the gateway as `zmodel` and injected to the provider, with `model.call` ledgered (role, model, backend, tokens -- never a key) and a clean teardown. Second-builder review: no High; one Medium fixed -- the gateway was world-executable at 4755, so any local user could run it with a configuration of their own and make the set-user-ID gateway send a provider key to a host they chose (a confused deputy), now 4750 and VM-verified refused for another user; two Low (the retained real uid, recorded as MS-03; the sec. 3 table's scope, corrected). Carried: the full release package (C02.7) -- the units, the subordinate-id reservation (MS-01), `--keygen`, the netfilter `modules-load.d`, the man pages, `lintian` and the install/remove matrix. See `evidence/C07.1-zmodel.md` |
| 33 | 2026-11-02 | C07.1 proposed accepted-pending (branch `dev/C07.1`): the model gateway `zmodel` complete and VM-verified on core-dev (R-MDL-01), a **Review** increment. A cell's `model` capability names a role; the host `models.zon` maps it to a backend. The cell binds the gateway's loopback listener (127.0.0.1:8740) in its own netns at build step 6 (race-free) and hands it to the daemon, which forks `zmodel --serve`; `zmodel` serves `/v1/messages` and `/v1/chat/completions`, resolves the request's model name to a granted role (MM-02/MM-03) and the backend, forwards to a local chat-completions Unix endpoint or -- over the C06.3 terminating TLS path with the provider key injected as the auth header (MP-01, rev 3) -- to a remote provider, relays the response, and reports a `model.call` (role, model, backend, request/response hashes, tokens, cost; never the prompt or completion, ML-01). The cell holds no key (GW-02). The monitor charges each call to the cell's budget and stops the cell naming the dimension when tokens or money are exhausted (MB-02/MB-03); the model pin is enforced for a local role (MM-04). Done-when met and the containment test shown (vmodel: a cell without a model capability cannot reach a model -- the test fails first -- while both routes answer a cell that holds one, and no other route reaches a backend); vremote: the key reaches the provider, never the cell or ledger; vbudget: a 5-token budget stops the cell with cause `tokens`. Second-builder review (wiring, remote, budgets): no High/Medium; four Low fixed (remote pin refusal, process-group kill, refused-vs-failed, a comment). Carried: the separate `zmodel` user (a SUID-`zmodel` binary + system user + 0700 key dir, for C02.7/11-packaging, since the capless daemon cannot change the gateway's uid); MB-01 pre-call reservation; MR-02 field allow-list; GW-04 report ordering; MB-04 no-price refusal; local-server lifecycle MP-02/MP-03 (C08.1). See `evidence/C07.1.md` |
| 32 | 2026-11-01 | C07.1 in progress (branch `dev/C07.1`, stacked on `main`): the model gateway's request path built and unit-verified, the daemon-spawn wiring and VM integration carried with a design (evidence sec. 4). Chapter 08 rev 3 (remote over the C06.3 http-tls path with the key as a secret header, not libcurl). Built: the `models.zon` schema + validator (`models_conf.zig`, sec. 5); the request/usage reader over `std.json.Scanner`, fuzzed (`model_req.zig`); the cell's `model` and `budget` capabilities issued from the profile (`profile_caps`) with their `cap.grant` round-trips (`cap_wire`, CR-03/KV-04); the gateway per-connection handler (`zmodel/gateway.zig`) -- route/method check (MR-01), model-name to role to backend (MM-02/MM-03), forward to a local chat-completions-format Unix endpoint (allow-listed headers, no key, MR-03), relay the response (streamed pass-through), and report a `model.call` (role, model, backend, request/response hashes, tokens, cost, outcome, never the bodies, ML-01) over `model_wire`; and the readable `model.call` ledger line (`ledger_dump`). Unit tests incl. an integration proxy to a fake backend and an unmapped-model refusal; `ci` green (210 files, 0 findings). Second-builder review of the request path before reporting. Carried (next): the `modelsock` worker + `gatewaystart` + the monitor `model.call` drain + Landlock connect to 8740 + the `serve` wiring (done-when "both routes answer a cell" and the no-other-route containment test, VM-verified on core-dev); and the owner's "second" -- the remote `http-tls` backend with the key as a secret header (R-MDL-02), per-call token/money budgets (MB-01..MB-05), the full MR-02 field allow-list, the separate `zmodel` user and key isolation, and MM-04. See `evidence/C07.1.md` |
| 31 | 2026-11-01 | C06.3 proposed accepted-pending (branch `dev/C06.3`, stacked on `dev/C06.2-tls`): secrets by descriptor and proxy (R-CAP-05, R-SEC-05), with the relay's `tls` (NY-01) and `http-tls` (NY-03) protocols; **Review** increment, the second-builder review covering `tls` and `http-tls` together (owner's direction). The host secret store is a daemon-only directory read through its descriptor without following a symlink (`secrets.zig`, SE-01/SC-11); only the name is ever in a record, profile or ledger (SE-03). `fd` delivery: the per-cell socket `secret` op checks a `secret` capability with the `fd` right (OV-10) and hands the value back as a sealed read-only `memfd` over `SCM_RIGHTS`, ledgering `secret.deliver` by name (SE-02/SE-03). `http-tls` termination: the relay reads the cleartext HTTP/1.1 head (`http_head.zig`, fuzzed, 16 KiB, NY-02), matches the `Host` to the capability names, opens `std.crypto.tls.Client` to the host verified against the host certificate bundle (NY-03), rewrites the request (hop-by-hop dropped, forced `Connection: close`, the `proxy` secret header injected, NY-06) and relays the response; a cell that already carries the header is refused (NY-07, echo defence). The `proxy` secret value travels only daemon->relay over the config pipe, held in relay memory, logged nowhere (NY-07). Also wired for cell use: NR-01 resolv.conf, the per-cell socket connectable by the cell with an `SO_PEERCRED` peer check (HD-01), a `secret` grant ledgered (CR-03). Done-when met and VM-verified non-root capless on core-dev: a cell fetches a secret only via the sealed fd with the value absent from its environment, command line and file system and from the ledger (`vsec`); http-tls termination against a trusted-CA server injects the proxy header the server confirms while the value never reaches the cell or the ledger (`AUTH=present`, `VALUE_ABSENT`), an echoed header is refused, and a name-mismatched certificate is denied with no `net.connect` (`vtls`). Second-builder review found one High (HTTP request smuggling via bare CR/LF / WS-before-colon forwarded verbatim), one Medium (the 0666 per-cell socket reachable by another host uid), and two Low, all fixed and VM re-verified; the reviewer confirmed TLS verification fails closed, the memfd is sealed, and no secret value reaches any log/record/ledger. Carries (with design): a chunked request body is refused (fail closed); full-duplex and relay keep-alive; a relay idle timeout; the C06.2 resolver's glibc-`getaddrinfo` AAAA flakiness; `net_bytes` (NY-05) and the IPv6 relay listen from C06.1/C06.2. See `evidence/C06.3.md` |
| 30 | 2026-11-01 | C06.1 proposed accepted-pending (branch `dev/C06.1`, stacked on `main`): net capabilities rendered to nftables (R-NET-02). The daemon issues `net` records from the profile and renders the cell's `inet zcore` table (`nftables.zig`): per-capability IPv4/IPv6 interval sets (prefix hosts filled; name hosts left empty for the resolver, so a name-only capability fails closed), a `redir` chain (`nat output`) that redirects allowed TCP to the capability's relay port, and a `filter` chain (`filter output`, policy drop, `oif lo accept`, `ct status dnat accept`, `log group`, `reject`). The build worker, in the cell's netns while userns-root, brings up `zc0` over rtnetlink (`netsetup.zig`, NF-04) and applies the ruleset with `/usr/sbin/nft -f` as a subprocess (NF-05, no libnftables per D-12). A capless relay (`zcored --relay`) listens in the cell netns on sockets a short-lived `relaysock` worker binds and passes over `SCM_RIGHTS`, recovers the destination via `SO_ORIGINAL_DST`, connects out from the host netns and copies bytes; per-port Landlock `CONNECT_TCP`/`BIND_TCP` grants let the cell open them (LL-06). `net` grants round-trip the `cap.grant` ledger (`cap_wire`). Done-when met and VM-verified non-root capless on core-dev: a cell reaches exactly the allowed `addr:port` (`GOT:HELLO`) and a disallowed destination is rejected (`ConnectionRefusedError`). Second-builder review found two High, both fixed and VM-verified: H1 -- the `net` validator was a struct-only stub while C06.1 renders hosts verbatim into the ruleset (NF-05), now `net_host.zig` + `profile_sections.nets` enforce sec. 2 (canonical names/prefixes, address characters only, closed sets), so an injection or overbroad host is refused with its line; H2 -- the relay forked unbounded copiers, now capped (`max_conns`) with per-loop reaping. Reviewer confirmed no wire-parsing defect and no residual containment break; two Medium (IPv6 relay path, relay SSRF re-check) and three Low carried/kept with reasoning. Carries: the resolver + name sets, denied-connection ledgering and `tls`/`http-tls` (C06.2/C06.3), `net_bytes` accounting and relay cgroup placement (NY-05), IPv6 relay listen, the relay destination re-check (NY-01), relay restart across a rollback netns. See `evidence/C06.1.md` |
| 29 | 2026-11-01 | C05.4 proposed accepted-pending (branch `dev/C05.4`, stacked on `dev/C05.3-merge`): cell start time (R-CELL-05), closing release 0.4. `zig build bench` builds `zc-bench` (`tools/bench.zig`, the `tools` module, `std` only, 09-testing BM-01/BM-02): it times the `run` request to the final `end` frame of a `/usr/bin/true` cell -- the daemon's request handling, the worker's cell build (namespaces, mounts, pivot, seccomp, Landlock) and the `execve`, i.e. the cell start. Done-when met: `zig build check` holds release 0.4 in the quick matrix (`deb13-container-ext4-none` passed, escape suite 33 passed/3 skipped/0 failed); the target is reported per rule 11 -- measured on core-dev (not the reference box), `bench: cell_start 19.44 43.94 ms`, median about an eighth of the 150 ms target, met with margin (the VM is slower than the reference box), no change needed and no boundary changed (BM-04). The reference-box figure is the owner's to record on the host. See `evidence/C05.4.md` |
| 28 | 2026-11-01 | C05.3 merge built (the `zc merge` task, R-API-01), on the owner's direction to complete the carried scope (branch `dev/C05.3-merge`, stacked on `dev/C05.3-fork`); the row stays accepted-pending. `zc merge CELL [SNAPSHOT] [--approve HASH]` copies a cell's overlay changes into the requester's host tree under its `write` path capabilities only, after the owner approves the diff (05-snapshots sec. 9, MG-01 to MG-09). A `merge.show` op (`daemon/mergeop.zig`) checks the caller is the cell's requester (SP-10/MG-02, `SO_PEERCRED`), reads the manifest of a named snapshot or the cell's latest capture from the daemon's own blob store, keeps only the entries under `write` path trees (scratch never merged, MG-04), and streams the change set with a read-only blob descriptor per regular file (SP-05/BD-12); the daemon never writes a host tree (MG-01). `zc` (`lib/merge.zig`, `lib/mergeclient.zig`) opens each tree with `openat2` RESOLVE_BENEATH and RESOLVE_NO_SYMLINKS (MG-04), builds the canonical diff and its hash (MG-03), shows it, and after `--approve`/the first 12 hex on a terminal (CM-03) writes each regular file to a temp name, fsyncs, re-checks the host still holds the shown content (a conflict is skipped, MG-05) and renames (no suid/sgid/sticky, MG-06); the daemon records `merge.show`/`approve`/`result` (MG-08). VM-verified non-root capless: an approved merge wrote a cell-created file to the host tree, a wrong hash and a non-requester (root) merge were refused, the three entries recorded. Carried: the running-cell live merge (the ended-cell case is built; `zc snap` provides the capture), modify/subdir writes and deletions/symlinks (need the carried step-3a idmapped mounts, PA-13), and the ended-cell merge entries on the host stream. Second-builder review pending. C05.4 (cell start time) closes release 0.4 next. See `evidence/C05.3-merge.md` |
| 27 | 2026-10-31 | C05.3 fork built (R-SNP-03), on the owner's direction to complete the carried scope (branch `dev/C05.3-fork`); the row stays accepted-pending pending the owner. `zc fork CELL SNAPSHOT [--profile F]` makes a sibling of the source (same parent, new id, own stream, FK-01) whose file state is the snapshot and whose capabilities are the source's narrowed by the profile. The daemon replays the source cell's ledger stream to its capability table (`caps.replay`, KV-04) and gates every profile capability against it (`daemon/fork.zig`, `attenuates`): a capability the source lacks is a widening, refused with `cap.widen` (FK-02, AT-02). A fork is an independent sibling, so its capabilities are its own `cap.grant` records (the subset check is the whole of "the same or narrower"). The snapshot is materialized into the new cell's upper directories by the restore worker before the build and kept there by a new `BuildSpec.from_snapshot` flag (`worker/view.zig`); the stream opens with `snap.fork` naming the source stream, the source `snap.create` seq and the snapshot id (FK-03, `ledger.forked`). Found and fixed while building the shared materialization: the merged-C05.2 rollback rebuilt from an empty upper (`view.build` wiped `upper/`), so RB-01/RB-02 was not actually met; `from_snapshot` fixes rollback too (a decisive marker test confirmed). VM-verified non-root capless: unchanged-capabilities fork materialized the snapshot (the fork read back the pre-snapshot marker), `snap.fork` opened its stream; a widening fork was refused with `cap.widen`; `zc ledger verify` ok. `main.zig`'s incarnation loop moved to `incarnations.zig` (CS-04). Second-builder review pending. Merge (sec. 9) still carried, to build next on `dev/C05.3-merge`. See `evidence/C05.3-fork.md` |
| 26 | 2026-10-31 | C05.3 proposed accepted as scoped (accepted-pending): replay, diff and ledger export built and VM-verified; fork and merge carried. Replay (R-SNP-04, the done-when): `zc replay --from <id> --to <id> <cell> <dest>` walks a cell's stream applying capture/snapshot/rollback entries and materializes the reproduced state from the ledger and blobs alone (`lib/recover.zig` replay/replayManifest). Diff (DF-01/DF-03, R-LED-07): `zc diff <cell> <a> <b>` resolves each point (a snapshot id or a capture seq, `recover.resolvePoint`) and lists per path added/removed/modified/kind-changed, comparing every recorded field for the kind -- hash and mode, symlink target, opaque mark (`lib/mdiff.zig`). Ledger export (R-LED-07): `zc ledger <cell> [--json] [--kind] [--seq-min/max]` prints/filters/JSON-lines a stream (`lib/ledger_dump.zig`, `recover.forEachEntry`), dotted kind names, cell-origin detail hex-encoded (SC-04). Refactors for the line budget (CS-04): the snap/rollback client to `lib/snapctl.zig`, zc's read-only commands to `src/zc/query.zig`. VM-verified non-root capless: snap A=a/b/c, snap B=a/b/c/d; `zc replay --from A --to B` reproduced B byte for byte (matching a direct `recover --snapshot B`, R-SNP-04 met); `zc diff` showed `+ /tmp/d`; `zc ledger --json --kind snap.create` emitted the two snap.create JSON lines. Second-builder review (Review increment): no High; one Medium (diff compared only kind+hash, missing symlink/mode/opaque changes) and two Low fixed; one Low carried (zero-length replay). Scoped out: fork (R-SNP-03) -- its caps derive from the source cell's ledger records (03-capabilities sec. 6, a widening refused, FK-02), a security-relevant extension needing its own review; and merge (sec. 9 task, R-API-01) -- it writes to host trees under owner approval (MG-01 to MG-09), the one irreversible outward-facing action, awaiting owner confirmation of the approval UX and host-write boundary. Both carried with the recorded design (evidence sec. 6) for the owner to adjudicate or direct -- see evidence decisions and `evidence/overnight/C05.3.md` |
| 25 | 2026-10-31 | C05.2 proposed accepted as scoped (accepted-pending): snapshot and rollback (R-SNP-01, R-SNP-02, R-SNP-05). `zc snap <cell>` snapshots a running cell -- a control-socket op in the monitor loop freezes it (`cgroup.freeze`, SN-02), captures the frozen upper directories with the C05.1 worker, thaws (SN-05), and appends `snap.create` naming the manifest hash, the snapshot id (SN-07/SN-08, `daemon/snap.zig`); `zc recover --snapshot <id>` materializes it from the blobs alone (`lib/recover.zig`). The reflink/btrfs/copy staging back ends: the daemon probes the blob store's file system at start and records the back end with `host.start` (SB-01, `abi/back_end.zig`, `daemon/backend.zig`); the blob store stages a changed file by `FICLONE` on the cloning back ends and a streaming copy otherwise (`worker/blobs.zig`), a back end only stages so every back end yields the same identifiers (SB-02/SB-03). `zc rollback <cell> <snapshot>` (RB-01/RB-02): a control op records `cell.rollback`, then `serve` stops the cell (`cgroup.kill`, waits empty), captures the state left behind (`file.capture`), restores the snapshot into the upper directories by a short-lived `restore` worker in the cell's user namespace -- the inverse of capture, each node chowned to the cell user (`worker/restore.zig`, `restore_worker.zig`) -- and builds the cell again with a fresh cgroup, the same identity and the current capability table (CL-07); the daemon owns the output pipe so the client's stream survives the rebuild. VM-verified in core-dev, non-root capless daemon (CapEff 0): a running-cell snapshot recovered byte for byte; the same file state gave the same id on the `copy` (ext4) and clone (btrfs) back ends (SB-02, `FICLONE` confirmed on btrfs); a rollback stopped the cell, undid a post-snapshot file, restored the snapshot, rebuilt and restarted the cell, `zc ledger verify` ok with `snap.create`/`cell.rollback`/`file.capture`/restart in the chain. Not a Review increment. The 1 GiB/2 s target (SN-10) is reported on the reference box (rule 11). Carried: the btrfs subvolume-snapshot staging and the freeze-window split (SN-05 optimization); whiteout/opaque restore for a host-lower overlay; the cross-cell rollback-target check (RB-03); the periodic `capture_interval` capture and a time/size bound on the capture/restore workers -- see evidence decisions 1 to 5 |
| 24 | 2026-10-31 | C05.1 proposed accepted as scoped (accepted-pending): content-addressed blobs of file writes (R-LED-04). The blob store (LB-01 to LB-04, `worker/blobs.zig`, naming in `abi/blob.zig`), the capture manifest defined once in `abi` (SN-03/SN-08, `abi/manifest.zig`), capture of a cell's overlay upper directories at its end (SN-02 to SN-06) by a short-lived `zcore-worker capture` that clones a child into a user namespace mapping the cell's identities (`worker/capture.zig`, `capture_worker.zig`, `linux/clone.zig`) -- so the capless daemon (SC-06) reads no cell file -- staging regular files as blobs and writing the manifest blob, the daemon ledgering a `file.capture` entry naming it (`daemon/capture_spawn.zig`, `ledger.captured`); and recovery of the files from the ledger and blobs alone (`lib/recover.zig`, `zc recover`, LB-03/LV-03). VM-verified in core-dev, the done-when met: a non-root capless daemon (CapEff 0), a cell's file owned by a subordinate identifier, recovered byte for byte -- single and multi-file. Second-builder review found one High (a recovery path-traversal / symlink-follow on an untrusted manifest), fixed and VM-re-verified; one latent Medium (blob temp-name collision) and one Low (walk depth) fixed; one Low carried (no capture-worker timeout). Scoped out to C05.2/C05.3: snapshot (SN-07), rollback, fork, diff, merge, the freeze-based running-cell/periodic capture, the btrfs/reflink back ends and the 1 GiB/2 s target, and the requester-facing socket recovery (RP-04) -- see evidence decisions 1 to 5 |
| 23 | 2026-10-31 | C04.4 proposed accepted as scoped (accepted-pending): revocation (R-CAP-04) and protocol versioning (R-API-02). `zc revoke <cell> <handle>` and the daemon `revoke` op revoke a capability and all its descendants in a running cell (RV-01) and apply the kernel effect of 03 sec. 8 -- a short-lived worker enters the cell's user and mount namespaces and `umount2 MNT_DETACH` each revoked path mount (RV-02/PA-08, `nsrevoke.zig`), a `strict` capability stops the cell instead, and `Ledger.revoked` names the handle, count and effect (RV-04); served on the control socket inside `monitor` while the cell runs (the daemon runs one cell at a time). Protocol versioning: `wire.negotiateAt`/`accepts` -- a client of N reaches a daemon of N or N+1, others refused (SP-04), fixing a client forward-compat defect. Replay equality: every grant and revocation is a ledger entry (CR-03, `cap.grant` via `cap_wire.zig`) and `caps.replay` rebuilds the tables from the ledger (KV-04, host test). VM-verified in core-dev (revoke detaches the mount, a strict revoke stops the cell, grants ledgered, `zc ledger verify` ok). Second-builder review found one High (a pid-reuse window in the revoke worker that could `umount2` in the host namespace), fixed and VM-verified (the worker refuses a target sharing the host user namespace); one Medium carried (the `revoke` op's SP-10 relation check) and four Low documented. Carries: SP-10 authorization, the KV-04 start-time check and `net` revocation (C06) -- see evidence decisions 1 to 4 |
| 22 | 2026-10-30 | C04.3 proposed accepted as scoped (accepted-pending): multi-segment streams (`seq` and the chain continue across numbered segments, roll after a seal, recover across all, LC-01); the full LS-01 seal lifecycle -- cell-end, daemon-stop, 4 MiB and the 60 s timer -- with each cell seal mirrored on the host stream (LC-02) and the host stream sealed too; `zc ledger verify` across all segments (span, head, `previous` chaining, both signatures, host<->cell agreement); the append-sync-acknowledge order made explicit (the end is ledgered before the client is answered, OV-12/CL-06); restart reconciliation (OV-13) that ends and seals an in-flight cell, reaps its orphaned cgroup and never reuses a cell id (OV-11); and a replay-determinism test (the same profile gives the same decisions, R-ARCH-04). Done-when met and VM-verified (the 60 s idle and mid-run timers, the ZC-06 kill tests, restart re-adoption, byte-identical replays). Second-builder review found one High (a `SIGALRM`-interrupt EINTR regression in the blocking control reads) and four Low, all fixed and re-verified; one Medium recorded as a known spec-inherent power-loss window (a cell seal whose host mirror is lost between the two syncs; never acknowledged, `verify` not weakened per rule 8). Carried: live re-adoption of a running cell and the CR-03 capability-table replay await long-lived cells; strict EP-01 stop-on-ledger-failure is an untaken owner policy; key rotation LK-04 -- see evidence decisions 1 to 3 |
| 21 | 2026-10-30 | C02.6 added (licensing) and the existing C02.6 (Debian package of release 0.1) renumbered to C02.7, so no later increment shifts: the owner defined C02.6 as the licensing increment, so the package increment moved down one. C02.6 makes the Core Apache-2.0 (`LICENSE`, `NOTICE`, `CONTRIBUTING` with the DCO, `docs/dependencies.md`) and, because `libnftables` is GPL-2.0-only and cannot be linked into an Apache-2.0 binary, changes chapter 06 and D-12 to invoke `/usr/sbin/nft` with a rules file as a subprocess (no linking); `libnftables1`/`libnftables-dev` removed from the spec, `build.zig` and CI, the package depending on `nftables` at runtime. C06.1's task updated to match. |
| 20 | 2026-10-30 | C04.2 proposed accepted as scoped (accepted-pending): the segment seal and its hybrid Ed25519 + ML-DSA-65 signature (`abi.ledger_seal`, LS-02/LS-03, R-LED-03); host keys from a stored seed and the host identifier over both public keys (`daemon/keys.zig`, LK-02/LK-03); the daemon sealing a cell's segment at its end (LS-04) with the seal mirrored on the host stream (`host.seal`, LC-02) and the public keys recorded (`host.key`, R-LED-04); and `zc ledger verify` checking each seal's span, head and both signatures and the host<->cell seal agreement (LV-01/LV-02). Done-when met and VM-verified: a sealed segment verifies, and a flip in either signature, a signed field, an entry, or a deletion of the seal or its tail each fails. Second-builder review found one High (undetected deletion of a sealed tail) and one Medium (an overflow panic on a crafted seal), both fixed and re-verified (slice 5). Carried to C04.3 (crash safety and determinism, re-adoption): the 4 MiB / 60 s / daemon-stop-across-restart seal triggers and host-stream sealing, which need multi-segment recovery; and the `host.key`/`seal.key` trust boundary that host-stream sealing and key rotation (LK-04) close -- see evidence decisions 2, 3 |
| 19 | 2026-10-30 | C04.1 proposed accepted as scoped (accepted-pending): the ledger entry's fixed binary form, the kinds table and the LE-03 validator (`abi.ledger_wire`); the LE-01 hash and the chain walk (`walkChain`); the on-disk append-only hash-chained stream with `fdatasync` append and torn-tail/chain recovery on open (`daemon/stream.zig`); the daemon writing real `host.*`/`cell.*` entries; and `zc ledger verify` (LV-01 chain checks). Done-when met and VM-verified: a clean ledger verifies (exit 0) and a changed byte is detected (exit 1). Second-builder review found no High or Medium (three Low applied: a walk-guarantee comment, a double-request fd-leak guard, a getdents reclen guard). Carried to C04.2: segment sealing (LS-01) and the seal's hybrid Ed25519 + ML-DSA-65 signatures (R-LED-03), and the host identifier from the host key |
| 18 | 2026-10-30 | C03.5 proposed accepted as scoped (accepted-pending): `libzcore`/`zcore.h`/`zc`; the run op on the JSON frame protocol (SP-01 to SP-06) with the command's output handed back as a pipe descriptor over SCM_RIGHTS (SP-05), the binary form retired; the per-cell socket served non-blocking in the monitor loop with the OV-10 check point (`hello`/`caps`, effectful ops `unknown_op`); the profile over the run request (SP-02), the daemon building the cell's capability table and view from its path and exec capabilities (CR-01, CK-01, EX-01); the file view of 02-cells sec. 5 completed (the runtime `/etc` binds); wire-decode spec validation. Verified in core-dev; second-builder review found no High (one Medium `monitor` poll-error fix and two Low hardenings applied). Carried: PA-13 idmapped requester trees (trigger needs the effectful spawn/grant ops or a non-root requester; primitives built) and exec enforcement EX-02 (gated on the no-profile run contract) -- see evidence decisions 15, 16 |
| 17 | 2026-10-29 | C03.4 proposed accepted (accepted-pending): `Tables.derive` wires attenuation into derivation (AT-01), refuses and records a widening (AT-02, `cap.widen`), checks the `model` budget handle and the `spawn` ceiling; second-builder review found no High (M1 the `model` budget-handle contract reconciled to the sound invariant, comment corrected; two Low hardenings applied); the spawn/`zc grant` command surface and budget allocation arithmetic carried to their increments |
| 16 | 2026-10-29 | C03.3 proposed accepted as scoped (accepted-pending): the worker renders path capabilities as read-only binds and write overlays with the writable layer under the cell's directory (FV-02) and no write-through (R-CELL-02, FV-05), scratch overlays, per-capability Landlock (LL-02 to LL-04); verified in core-dev (held 3/3, CB-02 end to end, kill-then-reuse recovery); second-builder review found no High or Medium; PA-13 idmap wiring and verification, `/dev`//`etc` generation and wire-decode validation moved to C03.5 |
| 15 | 2026-10-29 | C03.2 proposed accepted (accepted-pending): capability records and closed-set types, attenuation (AT-03), per-cell tables (HD-02, RV-01), exec hashing (EX-02); second-builder review applied; PZ-01 `.none` arg-policy subset recommended for revision; model budget-handle derivation check noted for C03.4 |
| 14 | 2026-10-29 | C03.1 proposed accepted (accepted-pending): `cell.zon` schema and the ZON-IR validator; every invalid case refused with its line; fuzz test; `net`/`secrets` deep semantics deferred to C03.2/C06 |
| 13 | 2026-10-29 | C02.5 proposed accepted as scoped (accepted-pending): daemon, cgroup budgets, `zc run`, step 11 and CB-02 verified in core-dev; step 3a (PA-13) and FV-02 moved to C03.3 (no-op with no path capabilities) |
| 12 | 2026-10-29 | C02.4 accepted as scoped: step 3a, step 11 and the CB-02 non-root run moved to C02.5 as named tasks |
| 11 | 2026-10-29 | C02.4 in review: Landlock, seccomp, loopback and the capability raise verified held in core-dev; step 3a, step 11 and the CB-02 non-root run proposed for C02.5 |
| 10 | 2026-10-29 | C02.3 in review (held mode verified, accepted as scoped); PA-13, CB-02, step 3a and loopback moved to C02.4 |
| 9 | 2026-10-24 | C02.3 in progress (branch exists; code consistent, held-mode VM verification pending) |
| 8 | 2026-10-23 | C02.2 in review; R-PIPE-01 close moved from C02.1 to C02.2 (quick matrix in check) |
| 7 | 2026-10-23 | C02.1 in review |
| 6 | 2026-10-23 | C01.4 in review; C10.3 names `profiles/coding-agent.zon` |
| 5 | 2026-10-23 | C07.2 and C10.3 renamed: no provider or agent product name in the plan |
| 4 | 2026-10-23 | C01.3 in review; C01.4 tasks name the fields and files chapters 02 to 09 defer to 10 and 11 |
| 3 | 2026-10-23 | C01.1 accepted (merged by the owner); C01.2 in review; C01.3 names the limits stated by 04-ledger |
| 2 | 2026-10-23 | Size letters removed (sizes live in the session only); owner decision on `zc merge` recorded under C01.2 and built in C05.3 |
| 1 | 2026-10-23 | First revision: status, rules, security checklist, increments C01.1 to C11.2 |
