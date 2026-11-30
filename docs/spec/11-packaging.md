# 11 Packaging

Specification chapter 11. Revision 23, 2026-11-30. Depends on: 01-overview to 10-interfaces.
Groups: PIPE, DOC.

How the Core is built, what the one Debian package contains and does when it is installed
and removed, how the build stays reproducible, and the rules that keep the documents
current with the code.

## 1. Build

| Step | Does | Requirement |
|---|---|---|
| `zig build` | Builds `zcored`, `zcore-worker`, `zc`, `zmodel`, `libzcore.so.1` and `zcore.h`, and the package | R-PIPE-01 |
| `zig build test` | Unit and fuzz tests, and the escape suite in detect mode | - |
| `zig build check` | `zig build test`, lint (with the document checks), and the quick matrix (09-testing MX-01); the matrix backend is `-Dmatrix` (`local`, the default, or `incus`) | R-PIPE-01 |
| `zig build matrix` | The full matrix (MX-02) | R-PIPE-02 |
| `zig build release` | Everything above, signed; refuses on any failure, on any unreferenced rule (DR-02), and on any test hook compiled in (TH-01) | R-PIPE-04 |

| # | Rule |
|---|---|
| BL-01 | `build.zig` is the only build entry point and holds every option, target and library link (LG-04, STYLE B19). The target is `x86_64-linux-gnu` with `-Dcpu=x86_64_v3`; the default optimization of every step that produces the package is ReleaseSafe. |
| BL-02 | Libraries are linked dynamically by their shared-object names: `libseccomp.so.2` (in the `linux` module) and `libc` (in `zmodel`, for `getaddrinfo` to resolve a provider host, MP-01). No `libcurl` or `libssl` is linked: remote model calls go over `std.crypto.tls` on the C06.3 terminating-TLS path (08-models rev 3), not libcurl. `libnftables` is not linked (GPL-2.0-only, D-12); the cell firewall runs `/usr/sbin/nft` as a subprocess, so the package depends on `nftables` at runtime, not at link time (06-network NF-05). Mark V for the names on Debian 13. |
| BL-03 | Test hooks (07-security sec. 10) are a build option of the test steps only; a step that produces the package fails when the option is set. |
| BL-04 | The Zig toolchain is 0.17.0 under `/opt/zig`, installed by checksum (LG-01); `build.zig` refuses another version. |
| BL-05 | Output: `zig-out/bin/`, `zig-out/lib/`, `zig-out/include/`, `zig-out/deb/zethro-core_<version>_amd64.deb`. |
| BL-06 | `zig build ci` is format, lint, the compilation of every product (BL-07), the package (BL-08) and the unit tests of the code, without the escape suite and the matrix. GitHub Actions runs `ci` on every push, since the escape suite needs an unprivileged user namespace Actions does not give. The hosts run `check`, which adds the escape suite as the quick matrix, where it is a gate (09-testing MX-03, TK-05). |
| BL-07 | `ci` compiles every executable (`zcored`, `zcore-worker`, `zc`, `zmodel`) and the library (`libzcore`), not only their unit-test builds. A test build analyses only the functions its tests reach, so an executable-only path -- a `main` dispatch, a worker mode -- could carry a compile error past a green `ci` otherwise; depending on each product's compile step closes that. |
| BL-08 | `ci` builds the package as `zig build` does and runs `shellcheck` on its maintainer scripts (LG-03), so a package that cannot be built, or a script that is not clean, fails `ci`. `lintian` checks the built package on the hosts (STANDARD check V); it is not on the Actions runner. |

## 2. Package

| Field | Value |
|---|---|
| Name | `zethro-core` |
| Architecture | `amd64` |
| Depends | `libc6`, `libseccomp2`, `nftables`, `libcap2-bin`, `passwd`, `systemd` (PK-01) |
| Built by | `zig build`, which strips the executables and the library (binutils' `strip`), stages the tree with `tools/debstage.zig` (every directory 0755, every file the mode of this table, in byte order of its paths; the timestamps of RE-02 are set by every `zig build`, and `zig build repro` tests them) and runs `dpkg-deb -Zxz -z6 --threads-max=1 --build` with an argument vector; `lintian` checks the result (STANDARD check V), with the overrides of `packaging/lintian-overrides`, each with its reason |

| Path | Mode, owner | Content |
|---|---|---|
| `/usr/sbin/zcored` | 0755 root | Daemon and relay (01-overview sec. 2) |
| `/usr/libexec/zcore/zcore-worker` | 0750 root:`zcore`; file capabilities set by the post-install script | Worker (OV-02, CB-02) |
| `/usr/sbin/zmodel` | 4750 `zmodel`:`zcore`; the set-user-ID bit, owner and group set by the post-install script | Gateway: set-user-ID `zmodel`, executable only by `zmodel` and `zcore` (a world-executable set-user-ID gateway would let any local user run it with their own configuration and key-directory argument and make it send a provider key to a host they choose), so the daemon (user `zcore`), which holds no capability and cannot change a uid, runs it with effective uid `zmodel`; its real uid stays `zcore` so the daemon can still stop it (08-models sec. 1) |
| `/usr/bin/zc` | 0755 root | Command |
| `/usr/lib/x86_64-linux-gnu/libzcore.so.1` | 0644 root | Library |
| `/usr/include/zcore.h` | 0644 root | C header of the library (R-ARCH-06) |
| `/usr/lib/systemd/system/zcored.service` | 0644 root | Unit (sec. 4); the gateway is not a service, the daemon spawns it per model cell (08-models). Installed disabled (US-03) |
| `/etc/zcore/zcored.env` | 0644 root, written by the post-install script, not a file of the package | The daemon's `--subid-base` (the first identifier of `zcore`'s range in `/etc/subuid`, CB-06), `--zcore-host-id` (the uid of `zcore`, CB-07) and `--client-gid` (the gid of `zcore-users`, OV-05), read by the unit; the worker and the gateway read the first two from it too (01-overview OV-14) |
| `/usr/lib/sysusers.d/zethro-core.conf` | 0644 root | Users `zcore` and `zmodel`, and the group `zcore-users` of the people who use `zc` |
| `/usr/lib/tmpfiles.d/zethro-core.conf` | 0644 root | `/run/zmodel`, 0710 owner `zcore` group `zcore`: the socket directories of the server cells (08-models MP-07), made by the daemon, reached on the host by the daemon and the gateway (whose group is the daemon's, and `zcore` holds no one else) only; recreated at every boot since `/run` is a memory file system |
| `/usr/lib/systemd/system/run-zmodel.mount` | 0644 root | A tmpfs at `/run/zmodel`, `nr_inodes=4096`, `size=4M`, `mode=0710`, owner and group `zcore`, `nosuid`, `nodev`, `noexec`: a server cell makes sockets in its directory, so their count is bounded here and not in the host's `/run` (08-models MP-07); installed disabled and required by `zcored.service`, so it is mounted when the daemon is started (US-03) |
| `/usr/lib/modules-load.d/zethro-core.conf` | 0644 root | The netfilter modules of 06-network NF-06 |
| `/usr/share/zethro-core/profiles/` | 0644 root | The profile of the reference coding agent, `profiles/coding-agent.zon` (R-DOC-03) |
| `/usr/share/zcore/profiles/` | 0644 root | A directory for each third-party agent, holding a `cell.zon`, the agent's own configuration file and a `README` (PK-06); in 0.9.0, `opencode/` |
| `/usr/share/doc/zethro-core/` | 0644 root | `copyright` (`packaging/copyright`, machine-readable, Apache-2.0), `changelog.gz` (`packaging/changelog`, compressed with `gzip -9n`), `README.md`, the chapters of `docs/spec/` |
| `/usr/share/lintian/overrides/zethro-core` | 0644 root | `packaging/lintian-overrides` |
| `/usr/share/man/man1/zc.1.gz`, `man8/zcored.8.gz`, `man8/zmodel.8.gz` | 0644 root | Manual pages, written from 10-interfaces, compressed with `gzip -9n` |
| `DEBIAN/shlibs`, `DEBIAN/triggers` | control files | `libzcore 1 zethro-core`; the `ldconfig` trigger for `libzcore.so.1` |

| # | Rule |
|---|---|
| PK-01 | One package holds everything (R-ARCH-02); its dependencies are Debian 13 packages only: `libc6`, `libseccomp2`, `nftables`, `libcap2-bin`, `passwd`, `systemd`; `deb-systemd-invoke` and `deb-systemd-helper` of the scripts are in `init-system-helpers`, an essential package. The executables that link the C library are position-independent. No `libcurl`/`libssl` dependency (remote TLS is `std.crypto.tls`, 08-models rev 3). Mark V. |
| PK-02 | Local model servers are not dependencies (08-models MP-02). |
| PK-03 | `/etc/zcore/models.zon` is not shipped; the host operator writes it, a regular file readable by `zcore` and `zmodel` (0644 root is enough; it holds no key, PK-05). The daemon and the gateway start without it, and the gateway then refuses every call. The gateway reads it only when it is a regular file, not a link, whose owner is root or the gateway's user and which neither its group nor others may write. |
| PK-04 | No file of the package is writable by `zcore` or `zmodel`; their state lives in `/var/lib/zcore` and `/var/lib/zmodel`. |
| PK-05 | The provider keys live in `/var/lib/zmodel/keys`, mode 0700 owner `zmodel`, each key file 0600; only the gateway (running as `zmodel`) reads them. Neither the daemon (`zcore`) nor any cell (a subordinate uid, with no mount of this path in its view), a server cell included (08-models MP-03), can read a key (08-models sec. 1, GW-02, SE-01). The post-install script creates the directory. The gateway takes no path from its arguments, which are `--serve` alone: it reads `/etc/zcore/models.zon` and `/var/lib/zmodel/keys`, so that the daemon's user, which may start it, cannot point it elsewhere; the daemon reads that one configuration too and has no option for either path. The gateway reads a key only when the directory is its own user's and closed to every other (no group or other permission). |
| PK-06 | The profiles of third-party agents ship under `/usr/share/zcore/profiles/<agent>/`, each three files: `cell.zon`, the agent's own configuration file, and a `README` of at most ten lines. A program of the OS release that `cell.zon` lists has its SHA-256 from that release's own package, resolved when the profile is built and recorded in the file; for release 0.9.0 the release is Zethro OS 1.0.2. The agent's program, and the compiler under `/opt/zig` (BL-04), are not the release's: their entries have no hash, `fill_hashes` is set, and the daemon hashes each at every request, the first use included (03-capabilities EX-07); the `README` tells the user so, and how to pin a hash. A user copies the agent's configuration into a project and `cell.zon` beside it, not into the tree the cell may write, and sets the tree. A shipped profile has no `net` capability. No Codex profile ships: Codex takes only a request format the gateway does not serve. |

## 3. Maintainer scripts

The only shell in the product (LG-03): each script under 30 lines, `shellcheck` clean, with
no logic beyond the commands below.

| Script | Does |
|---|---|
| `postinst` | `systemd-sysusers` (the users `zcore` and `zmodel`, the group `zcore-users`); every member that `/etc/group` lists for `zcore` is removed from it, and one with an account is added to `zcore-users`, so an install from before this rule keeps its users of `zc` and gives none of them a helper (a login begun before keeps the group until it ends: it starts neither helper and still enters `/run/zmodel`, so the release notes ask for a restart); `systemd-tmpfiles --create` for `/run/zmodel`; the worker `chown root:zcore` and `chmod 0750`, then `setcap cap_sys_admin,cap_setuid,cap_setgid+p` on it (CB-02; a change of owner clears file capabilities); `chown zmodel:zcore /usr/sbin/zmodel` and `chmod 4750` it, and create `/var/lib/zmodel/keys` 0700 owner `zmodel` (PK-05); reserve the subordinate identifiers of CB-06 for `zcore` with `usermod --add-subuids` and `--add-subgids` unless `/etc/subuid` already has a range for it (MS-01); write `/etc/zcore/zcored.env`, with `ZCORE_CLIENT_GID`, and make it 0644 whatever the umask. It enables and starts no unit (US-03). The host keys are made by the daemon at its first start (04-ledger LK-01), not by the script. A missing `/etc/subuid` or `/etc/subgid` is created empty (0644) first; a range `zcore` already has in either file is used for the other; an empty base stops the install |
| `prerm` | Stop `zcored.service` and `run-zmodel.mount` with `deb-systemd-invoke`; stopping `zcored` kills every cell (sec. 4). An upgrade stops them too and starts nothing; the operator starts the daemon again |
| `postrm` | On `remove`: nothing beyond what `dpkg` removes; the state in `/var/lib/zcore` and `/var/lib/zmodel` and `/etc/zcore/zcored.env` stay for a reinstall. On `purge`: `deb-systemd-helper purge` of the units; remove `/var/lib/zmodel`, `/etc/zcore/zcored.env`, and everything in `/var/lib/zcore` except `ledger/`, `blobs/` and `keys/`, which no package removal deletes (LS-05, LB-04, MS-04). The users and their subordinate ranges stay (Debian policy: a removed package does not remove its system users) |

| # | Rule |
|---|---|
| MS-01 | The subordinate range is 65,536 identifiers starting at the first multiple of 65,536 at or above 2,147,483,648 that overlaps no entry of `/etc/subuid` or `/etc/subgid`; `zcored --subid-range` computes it and prints `<first>-<last>`, and prints nothing and fails when there is none below 4,294,901,760, which stops the install. A file over 64 KiB stops the install too. Mark V for `usermod` with system users (a Debian 13 system container, `evidence/C02.7.md`). |
| MS-02 | File capabilities and the gateway's set-user-ID bit are set after every install and upgrade, since `dpkg` does not carry extended attributes or a non-root owner under `--root-owner-group`. |
| MS-04 | The ledger outlives the package: `purge` removes the rest of the state and keeps `/var/lib/zcore/ledger/`, the blob store `/var/lib/zcore/blobs/`, which with the streams is the ledger (04-ledger LB-03, LB-04), and the host's keys, `/var/lib/zcore/keys/`, the seed with the public half and any `public-<host>` of an earlier install (04-ledger LK-02, LK-05), so the ledger can still be verified, a file a capture recorded still recovered from it, and a reinstall on the same host starts over the kept ledger with the same keys (04-ledger LK-06, 05-snapshots MV-14). The store holds the blobs the streams name, file contents, manifests and recorded model content (04-ledger LB-01). A capture records every file it finds changed, a cell's scratch trees included, so a secret a cell wrote into a file is among them. Their retention and backup after a purge, with the streams', are the host's (04-ledger LS-05). The removal walks with `find -execdir`, so a link put in its way is not followed. |
| MS-03 | The gateway keeps the daemon's real uid (`zcore`) with effective uid `zmodel`, because the capless daemon stops it by signal and a signal needs a matching uid. The price is that a compromised gateway could set its effective uid back to `zcore`; it cannot reach the keys by that route (they are owner-only `zmodel`, checked on the effective uid), but it gains the daemon's identity. Closing this needs the gateway in a delegated cgroup the daemon kills (as it does for cells), so the gateway can drop fully to `zmodel`; carried (`evidence/C02.7.md` sec. 6). |

## 4. systemd units

| Unit | Settings | Reason |
|---|---|---|
| `zcored.service` | `User=zcore`, `Group=zcore`, `Delegate=yes`, `KillMode=mixed`, `TimeoutStopSec=10`, `SupplementaryGroups=zcore-users` (the daemon gives its socket and its directory to that group), `LimitCORE=0` (no core file holds the host seed or a secret; the daemon and the relay are not dumpable either, 07-security SR-04), `PrivateMounts=yes` (the cells' writable layers are mounted in the unit's own mount namespace and go with it, so a purge meets none; 02-cells FV-09), `LimitNOFILE=8192` (a run's tree, 02-cells DL-22), `ExecStart` with `--cgroup-delegated`, `RuntimeDirectory=zcore` (0750), `StateDirectory=zcore` (0700), `CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SETUID CAP_SETGID`, no `AmbientCapabilities`, `NoNewPrivileges=no` | The worker's file capabilities must work (CB-02); the bounding set limits them to the three; the daemon holds none (OV-02); stopping the unit kills every cell (R-PIPE-03) |
| (no `zmodel.service`) | The gateway is not a long-lived service: the daemon spawns a set-user-ID `zmodel` gateway per model cell (as it spawns the relay), which runs with effective uid `zmodel`, holds no capability, and ends with the cell. `zcored.service`'s `StateDirectory=zcore` plus the post-install step create `/var/lib/zmodel/keys`; a local server is a server cell, not a process of `zmodel` (08-models MP-03), so `zmodel` needs no `render` group | 08-models sec. 1, MP-05 |

| # | Rule |
|---|---|
| US-01 | `NoNewPrivileges=yes` would stop the worker's file capabilities, so `zcored.service` does not set it; every cell sets `no_new_privs` itself (CL-03). Further systemd hardening options are added only after the matrix shows they do not stop cell construction. Mark K. |
| US-02 | Removing the package stops `zcored.service`, which kills its whole delegated cgroup subtree; no cell survives removal (R-PIPE-03). |
| US-03 | The units are installed disabled: the package enables and starts nothing. The operator enables or starts `zcored.service`, which requires `run-zmodel.mount` and reads `/etc/zcore/zcored.env`. The daemon runs under it as `zcore` with `--cgroup-delegated`: its cgroup tree is the unit's own delegated cgroup (02-cells CG-02), read from `/proc/self/cgroup`; it moves itself into the leaf `daemon/` and enables `memory` and `pids` for `cells/` beside it, so every cell is inside the unit. |
| US-04 | A stop sends `SIGTERM` to the daemon alone (`KillMode=mixed`). The daemon stops the top-level cell of every run it is serving (01-overview OV-15), each run's loop its own, waits until their workers have exited, ends their server cells, and records an end entry for each, the server cells first, with the cause `stop:host` (02-cells sec. 2) and the outcome `allowed`, not `failed`; a cell stopped while it waits for its relay (06-network NY-12) ends the same way. The capture at the end of any cell once the stop signal has arrived (05-snapshots SN-04), whatever ended the cell, runs until the stop timeout less 2 s, 8 s from the signal; past it the capture worker and its process group are killed and reaped, the temporary files they left in the blob store are removed (their names carry the worker's process id), no `file.capture` is recorded, and the end entry's detail is the cause followed by `capture:truncated`, `stop:host capture:truncated` for a cell the stop ended. The client's end frame carries the cause (10-interfaces SP-11). With sub-cells it waits for every worker of the tree and ends them first, deepest first, each with `parent:<id>` (02-cells DL-25), every capture under the one deadline. Then it seals its ledger and exits (LS-01), all within the unit's 10 s stop timeout. A cause recorded before the stop, a budget's, stays (CL-05). A restart is a stop and a start, so the start finds every cell ended. Should the daemon still run after 10 s, systemd kills every process left in the unit, the cells included, so no cell survives a stop (US-02), and the next start ends those cells as after a crash (01-overview OV-13). Mark V (`evidence/C02.8-stop.md`). |

## 5. Reproducible builds

| # | Rule |
|---|---|
| RE-01 | The same commit and toolchain give the same bytes for the package, and so for every executable and the library it ships, whatever the path of the source tree (R-PIPE-04). The unstripped executables `zig build install` also leaves under `zig-out/bin` and `zig-out/lib` are build products for development, not shipped: their debug sections name the source path. Mark V (`evidence/C10.5.md`). |
| RE-02 | `SOURCE_DATE_EPOCH` is the commit time of the source tree (`git log -1 --format=%ct`), or the value of `-Dsource-date-epoch`, which takes precedence; with neither (no repository) it is 0. The build passes it to `dpkg-deb`, which uses it for the archive timestamps and clamps every file time to it (Mark V, `dpkg-deb(1)` of dpkg 1.22.22). Staged files are written in byte order of their paths with fixed modes and owners; manual pages and the changelog are compressed with `gzip -n`, without name or time. |
| RE-03 | No build step reads the clock, the host name, the user, a random source or an absolute build path into an output. |
| RE-04 | `zig build repro` clones the repository twice at its `HEAD` into two directories of different names under the build's cache, builds each with `zig build install`, a local and a global cache of its own and no `ZIG_*` setting of the caller, so nothing is shared, and compares the SHA-256 of the two packages; it fails on any difference. A tree with uncommitted changes is refused, so what `release` builds is what was tested. The packaging steps run with only `PATH`, `LC_ALL=C` and `TZ=UTC` in their environment, and `dpkg-deb` with `xz` at level 6 on one thread. |

## 6. Documentation rules

| # | Rule |
|---|---|
| DR-01 | Every chapter of `docs/spec/` is current with the code at every release (R-DOC-01): a change to a rule changes the chapter first, with a revision line, and the code in the same increment. |
| DR-02 | The lint tool lists every rule ID that a chapter defines and that no file under `src/`, `tests/`, `tools/`, `profiles/` or `evidence/` cites; a rule checked by inspection is cited in the evidence of the increment that inspected it. `zig build check` fails on a cited ID that no chapter defines; `zig build release` fails on any unreferenced ID (R-DOC-01). |
| DR-03 | The document checks of `evidence/C01.1.md` and `evidence/C01.3.md`, check 13 included, become part of `tools/lint.zig` in C02.1. |
| DR-04 | Documents are plain ASCII (PROCESS rule 9) and name no product of a third party as the hosted agent, and no provider outside 08-models (PROCESS rule 15 and the owner's instruction recorded in `evidence/C01.3.md`). |
| DR-05 | The profiles that ship with release 1.0 are documented capability by capability in their own comments (R-DOC-02, R-DOC-03); the comments are the documentation. |

## Revisions

| 23 | 2026-11-30 | C11.1-opencode. PK-06 and `/usr/share/zcore/profiles/`: the shipped profiles of third-party agents, the OS release's hashes in them, the agent's filled at the request. |
| 22 | 2026-11-30 | C02.15-parallel. US-04: the stop ends the cells of every run. The header's revision, which said 20, set. |
| 21 | 2026-11-27 | C04.10-reinstall, by the owner. MS-04 and `postrm`: a purge keeps the key seed with the ledger, so a reinstall starts over it with the same keys; a clean start is the operator's. |
| 20 | 2026-11-26 | C11.4-helpers. The group `zcore-users`, the migration of `zcore`'s members, the unit's `SupplementaryGroups` and `LimitCORE=0`. |
| 19 | 2026-11-26 | C04.8-failclosed. Sec. 4: `PrivateMounts=yes`. |
| 18 | 2026-11-26 | C11.3-audit. MS-04: a clause removed that revision 17 meant to replace, which said the store holds all the streams refer to; the sentence after it says what the store holds. |
| 17 | 2026-11-26 | C02.7-purgeblobs. MS-04 and `postrm`: a purge keeps `blobs/` with the ledger (04-ledger LB-04). |
| 16 | 2026-11-26 | C07.5-gwconf. PK-03, PK-05: the gateway's two paths fixed, not arguments; whose they must be. |
| 15 | 2026-11-03 | C09.1: `LimitNOFILE=8192` for a run's tree; US-04, the stop with sub-cells. |
| 14 | 2026-11-03 | C08.2: PK-03, `models.zon` a regular file readable by `zcore` and `zmodel`. |
| 13 | 2026-11-03 | C10.5: RE-01 held for the package whatever the source path, the development executables excepted; RE-02 the commit time passed to `dpkg-deb`; RE-04 `zig build repro`. |
| 12 | 2026-11-03 | C02.8-tidy: US-04, a capture cut off at the deadline leaves no temporary file in the blob store. |
| 11 | 2026-11-03 | C02.8-stop: US-04, the capture under a stop bounded at the stop timeout less 2 s, `capture:truncated` past it, the cause in the end frame; the stop ends the running cell and its server cells with `stop:host` end entries, then seals and exits within the stop timeout; the crash path stays for a daemon that does not. |
| 10 | 2026-11-03 | C02.8-unit: the daemon runs under `zcored.service`, its tree in the unit's delegated cgroup (US-03); `KillMode=mixed`, stop, restart and the cells' end as after a crash (US-04). |
| 9 | 2026-11-03 | C02.7-key: MS-04 and `postrm`, a purge keeps the public half of the host's keys beside the ledger and removes the private half. |
| 8 | 2026-11-03 | C02.7, the release package: BL-06 and BL-08, `ci` builds the package and checks its scripts; sec. 2, the package's whole tree (`zcored.service`, copyright, changelog, manual pages, `shlibs`, `triggers`, overrides), `libc6` added to PK-01, the executables position-independent; sec. 3, the scripts as built (`--subid-range` for MS-01, no unit enabled, `purge` keeps the ledger, MS-04); US-03, the units installed disabled. |
| 7 | 2026-11-02 | C08.1, the owner's decision that a local server runs as a cell of its own (08-models rev 6): `/run/zmodel` is 0710 `zcore`:`zcore` (was 0700 `zmodel`), since the daemon makes the server cells' socket directories in it; PK-05 names the server cell; `zmodel` needs no `render` group. Code citing it: `packaging/tmpfiles.conf`. After the second-builder review: `run-zmodel.mount` bounds the sockets a server cell can make (`packaging/run-zmodel.mount`, `packaging/postinst`). |
| 6 | 2026-11-02 | C08.1. `/usr/lib/tmpfiles.d/zethro-core.conf` for `/run/zmodel` and `systemd-tmpfiles --create` in `postinst`; the `Depends` row corrected to PK-01 (it still named `libcurl4t64` and `libssl3t64`, dropped in rev 5). |
| 5 | 2026-11-02 | (Review of C07.1-zmodel: the gateway is 4750 `zmodel`:`zcore`, not world-executable, so no local user can run it with their own configuration and key directory; MS-03 records the real-uid trade-off; the maintainer-script table separates what ships now from C02.7.) The gateway is a set-user-ID `zmodel` binary the daemon spawns per model cell, not a `zmodel.service` (owner's direction for C07.1: the capless daemon cannot change a uid, so `zmodel` is SUID `zmodel`, running with effective uid `zmodel` while its real uid stays the daemon's so the daemon can still stop it). `/usr/sbin/zmodel` is 4750 owner `zmodel` group `zcore` (the post-install sets the bit, owner and group, MS-02; not world-executable, from the C07.1-zmodel review); `zmodel.service` is dropped; PK-05 added for the provider keys in `/var/lib/zmodel/keys` 0700 `zmodel`, readable by neither the daemon nor any cell. BL-02 and PK-01 corrected: `zmodel` links `libc` (for `getaddrinfo`), not `libcurl`/`libssl` -- remote TLS is `std.crypto.tls` (08-models rev 3); the package `Depends` drops `libcurl4t64`/`libssl3t64`. The post-install creates the key directory and SUIDs the gateway. |


| Rev | Date | Change |
|---|---|---|
| 4 | 2026-11-01 | BL-07 added and BL-06 updated: `ci` now also compiles every executable and the library, not only their unit-test builds, so an executable-only compile error (a `main` dispatch, a worker mode -- which a test build does not analyse) can no longer pass CI. The package stays out of `ci`. (Owner's process change after a `waitpid` type error in the relay's `--relay` path passed `ci` and failed only the VM build.) |
| 3 | 2026-10-24 | BL-06: `ci` runs lint and the unit tests of the code only; the escape suite moves to `check` on the hosts, where it is a gate (owner's decision on the C02.2 CI failure) |
| 2 | 2026-10-23 | BL-06 and sec. 1: `zig build ci` for GitHub Actions (lint and tests); `check` adds the quick matrix on the hosts (owner's decision on the findings of C02.1) |
| 1 | 2026-10-23 | First revision |
