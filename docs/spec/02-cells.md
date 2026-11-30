# 02 Cells

Specification chapter 2. Revision 28, 2026-11-30. Depends on: 01-overview, 03-capabilities.
Groups: CELL, DEL.

The cell: what it is, the states it passes through, how the worker builds it, each
boundary it is put under, how its budgets are enforced, how each escape technique of
R-CELL-03 is stopped, and how a cell creates sub-cells. What a capability is and how it is
narrowed is in 03-capabilities; this chapter states how capabilities become kernel state.

From the heritage: the life cycle is an explicit state machine with an event table, as
threads have in heritage 11 sec. 3; budget enforcement restates the scheduling-context
accounting of heritage 11 sec. 5 (time charged from the kernel's own counters, overshoot
bounded and stated) for cgroups; the invariants follow heritage 09 sec. 9.

## 1. The cell

A cell is a process tree in its own user, mount, PID, IPC, UTS, cgroup and network
namespaces, in its own cgroup v2 subtree, under a Landlock ruleset and a seccomp filter,
with no Linux capability, a read-only view of the host limited to what its capabilities
name, and private overlays for its writes (D-02).

| Field of the identity | Value | Source |
|---|---|---|
| `host` | The host identifier fixed at installation (04-ledger) | R-CELL-06 |
| `id` | Serial number of the cell on this host, from 1, never reused | OV-11 |
| `parent` | `id` of the creating cell, or 0 for a cell started by `zc run` | D-09 |
| `profile` | SHA-256 of the validated `cell.zon` bytes | R-CELL-06 |

| # | Rule |
|---|---|
| CL-01 | The identity is fixed when the cell is requested and appears in every ledger entry the cell causes (R-CELL-06). |
| CL-02 | A new cell has no right besides its runtime view (sec. 5): no other readable path, no network, no visible host process, no secret (R-CELL-01). Every further right is a capability of its profile or a later grant. |
| CL-03 | Code of the cell never runs with a Linux capability in any user namespace, never as user 0 of its namespace, and always with `no_new_privs` set. |
| CL-04 | The cell's user inside its namespace is 1000, group 1000, named `agent` in the generated `/etc/passwd` and `/etc/group`. |

## 2. Life cycle

| State | Meaning |
|---|---|
| `requested` | Identity assigned, profile validated, capabilities computed; nothing built |
| `building` | The worker runs the steps of sec. 3 |
| `running` | The cell's command runs under every boundary |
| `frozen` | `cgroup.freeze` is 1: for a snapshot, a rollback or an operator request (05-snapshots) |
| `rolling back` | Processes killed; upper directories being replaced by a snapshot (05-snapshots sec. 5) |
| `stopping` | `cgroup.kill` written; waiting for the cgroup to empty |
| `ended` | No process left; cgroup removed; cause recorded; upper directory kept |

| Event | From | To | Action |
|---|---|---|---|
| `zc run` or a spawn request validates | - | `requested` | Ledger entry `cell.request` |
| Daemon starts the worker | `requested` | `building` | Worker started with an argument vector (ZC-03) |
| Worker reports the last build step done | `building` | `running` | Ledger entry `cell.start` |
| Worker reports a failed step, or exits early | `building` | `stopping` | Cause `build:<step>` |
| Freeze requested | `running` | `frozen` | Wait for `cgroup.events` to show `frozen 1` |
| Thaw requested | `frozen` | `running` | - |
| Rollback requested | `running`, `frozen` | `rolling back` | Ledger entry `cell.rollback` |
| Upper directories replaced | `rolling back` | `building` | A new worker, the same identity |
| Budget exhausted (sec. 8) | `running`, `frozen` | `stopping` | Cause `budget:<dimension>` |
| `zc stop`, parent ends, revocation that requires it | `running`, `frozen` | `stopping` | Cause `stop:<who>`, `parent:<id>` or `revoke:<handle>` |
| Process 1 of the cell exits | `running` | `stopping` | Cause `exit:<status>` |
| A capture fails, at the cell's end, at a `snap` or before a rollback (05-snapshots SN-11) | `running`, `frozen`, `stopping` | `stopping` | Cause `capture`; at the end of a cell it replaces the cause that ended it |
| cgroup empty | `stopping` | `ended` | Budgets returned (sec. 11); ledger entry `cell.end` with the cause |

| # | Rule |
|---|---|
| CL-05 | Exactly one cause is recorded per cell: the first event that left `running`, `frozen` or `building`. Later events are recorded as entries but do not change the cause (R-CELL-04). |
| CL-06 | A state change is ledgered before it is reported to any client (OV-12). |
| CL-07 | `ended` is final. A cell is built again only by a rollback, under the same identity (05-snapshots RB-02); any other new start, a fork included, is a new identity. |

## 3. Construction by the worker

The daemon writes a build specification (an `abi` type) to a pipe and starts
`zcore-worker` with the pipe as its standard input and the cell's identity as arguments.
The worker validates the specification (OV-03), then runs these steps in order. A failed
step ends the worker with the step's name; nothing is retried.

| Step | Action | Privilege used | Mark |
|---|---|---|---|
| 1 | Validate the specification; check that every path it names resolves without symbolic links (`openat2` with `RESOLVE_NO_SYMLINKS`); a requester's tree is left to step 1a, which walks it as the requester (03-capabilities CA-06) | None | K |
| 1a | Before the clone, so the child inherits the descriptors: the worker's supplementary groups cleared, then for each path capability's tree, opened with the requester's filesystem identity (03-capabilities CA-06), a detached copy of its mount (`open_tree` with `OPEN_TREE_CLONE`) made idmapped, read-only, `nosuid` and `nodev` (`mount_setattr` with `MOUNT_ATTR_IDMAP`) by a throwaway user namespace that maps the requester's user and group to the cell's host identifier (FV-06); the child attaches each in step 4 and closes it there | `CAP_SETUID`, `CAP_SETGID`, `CAP_SYS_ADMIN` (PA-13) | V |
| 2 | `clone3` with `CLONE_NEWUSER`, `CLONE_NEWNS`, `CLONE_NEWPID`, `CLONE_NEWIPC`, `CLONE_NEWUTS`, `CLONE_NEWNET`, `CLONE_NEWCGROUP` and `CLONE_INTO_CGROUP` into the cell's leaf cgroup (sec. 8) | None for the namespaces; write access to the delegated cgroup (PA-11) | K |
| 3 | Parent side: write `deny` to `setgroups`, then the identifier maps: cell 0 to host `zcore`, cell 1000 to the cell's host identifier (sec. 4) | `CAP_SETUID`, `CAP_SETGID` (PA-09) | K |
| 4 | Child side, as cell 0: make every mount private; build the view of sec. 5 on a new tmpfs; mount the overlays; mount `proc`, `/dev`, `/tmp`; `pivot_root`; detach the old root | Inside the cell's user namespace only | V (overlay), K (rest) |
| 5 | Set the host name to `cell-<id>`; write 0 to `/proc/sys/user/max_user_namespaces` (PA-05) | Inside the cell's user namespace only | V |
| 6 | Bring up loopback in the cell's network namespace; with a `net` capability also `zc0`, its routes and the table of 06-network sec. 3; nothing else (R-NET-01) | Inside the cell's user namespace only | V |
| 7 | Close every descriptor except the status channel, the per-cell socket and the worker's return channel to the daemon, which carries the listener of step 10 (PA-08); a server cell keeps its two file descriptors (SV-03). A cell with a `net` capability then applies the table of step 6 (after this close, so `nft` inherits only standard I/O) and waits on that channel until its relay is ready (06-network NY-12) | None | V |
| 8 | Switch to cell user 1000; clear every capability set, the bounding set and the ambient set; set `no_new_privs` | Dropping only | K |
| 9 | Apply the Landlock ruleset of sec. 6 | None | V |
| 10 | Apply the seccomp filter of sec. 7 with a user-notification listener (04-ledger sec. 7); send the listener to the daemon over the return channel, then close both: no process of the cell keeps the listener (SF-05); it is the last step because it denies the calls of steps 2 to 9 | None | K |
| 11 | Report `ready` on the status channel; fork the cell's command with its standard descriptors on a pseudo-terminal of the cell's own `devpts` or on pipes (07-security SL-01), which calls `execve` on the binary of its exec capability; remain as process 1 | None | K |

| # | Rule |
|---|---|
| CB-01 | The worker raises a capability into its effective set only for the step that needs it and clears it right after. After step 3 its permitted set is empty in the host's user namespace (TB-01, R-SEC-02). |
| CB-02 | `CAP_SYS_ADMIN` in the host's user namespace is used for steps 1a to 3 only; steps 4 to 6 run with the capabilities the cell's own user namespace gives. The worker's file capabilities are `cap_sys_admin,cap_setuid,cap_setgid+p`. If the increment that builds the worker shows that a step needs less, the capability is removed here before the code; a step that needs more is added here with the reason before the code. |
| CB-03 | As process 1 the worker reaps every orphan, forwards `SIGTERM` and `SIGINT` to the command, and exits with the command's status. It holds no capability and no descriptor but the status channel, not the notification listener (SF-05, 04-ledger LX-04), and is under the same Landlock ruleset and seccomp filter as the command. |
| CB-04 | The build specification carries no secret. Secrets reach a cell only as 03-capabilities sec. 10 states. |
| CB-05 | Every step is a function in `src/worker/` that calls only `linux` wrappers, so a test can run the steps against substitutes (STYLE B15). |

## 4. Identifiers

| # | Rule |
|---|---|
| CB-06 | The package reserves a range of 65,536 subordinate identifiers for `zcore` in `/etc/subuid` and `/etc/subgid` (11-packaging). Cell `id` n is given host identifier `base + (n mod 65536)`, skipping any identifier still used by a cell that has not ended. |
| CB-07 | Cell 0 maps to the host user `zcore` so that what the worker creates in step 4 (overlay work directories, tmpfs) is owned by the daemon's user (TB-04). Cell 1000 maps to the cell's host identifier, so that two cells never share a host identifier and neither shares one with the daemon. |
| CB-08 | Only identifiers 0 and 1000 are mapped. A file owned by any other host identifier appears as the overflow identifier and cannot be written through ownership. |

## 5. File view

| Part | Content | Mount |
|---|---|---|
| Runtime view | `/usr`, the `/bin`, `/lib`, `/lib64`, `/sbin` links, `/etc/ld.so.cache`, `/etc/ssl/certs`, `/etc/localtime` | Bind, read-only, `nosuid`, `nodev` |
| Generated files | `/etc/passwd`, `/etc/group`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/hostname` | Written by the worker on the tmpfs, read-only remount |
| Path capabilities, read only | Each tree the profile names | Bind, read-only, `nosuid`, `nodev` |
| Path capabilities with write | Each tree the profile names | Overlay: lower is the host tree, upper and work are `upper/<n>` and `work/<n>` of the cell's directory |
| `/tmp`, `/home/agent` | Scratch | Overlay over an empty lower, `upper/tmp`, `upper/home` |
| `/proc` | New instance for the cell's PID namespace | `nosuid`, `nodev`, `noexec` |
| `/dev` | tmpfs, mode 0755, with `null`, `zero`, `full`, `random`, `urandom`, `tty` bound from the host; `pts` as a new `devpts` instance; `shm` as tmpfs | `nosuid`, `noexec` |
| `/sys` | Not mounted | - |

| # | Rule |
|---|---|
| FV-01 | The host is visible only read-only and only where the runtime view or a capability names it; writes go to the cell's overlays (R-CELL-02). |
| FV-02 | A cell's directory is `/var/lib/zcore/cells/<id>/`, owner `zcore`, mode 0700; it holds `upper/` and `work/`. It is never mounted into the cell; the cell reaches its contents only through the overlays (TB-04). Its host path is not named in the cell's mount table: the worker mounts each overlay from inside the cell's directory with paths relative to it (`upperdir=upper/<n>`, `workdir=work/<n>`, `lowerdir=empty` for scratch), and the kernel shows them as given. |
| FV-09 | What a cell writes is bounded. The cell's directory is a tmpfs of its own, mounted on `cells/<id>/` before anything is written there, `nosuid`, `nodev`, mode 0700 of `zcore`, with a size and an inode count (one per 4 KiB, 1,024 to 262,144). The size is the profile's `write_mib`, or half the cell's memory limit, never above three quarters of it, so that the capture has memory beside a full layer. Its pages count against the memory limit of the cgroup that wrote them. A write past the size fails with `ENOSPC`, and no byte a cell writes there is on the file system that holds the ledger. The worker mounts it in the daemon's mount namespace, which is the unit's own (11-packaging sec. 4), and unmounts it after the cell's end capture has succeeded; a layer whose capture failed stays until the daemon's mount namespace goes. |
| FV-10 | A specification with a path capability's tree and no requester is refused: no tree is reached with the daemon's own identity. Test builds alone take one, for the held suite's cells. The worker clears its supplementary groups before any cell, with a requester or without. |
| FV-03 | Every mount is `nosuid` and `nodev` except `/dev`, which is `nosuid` and `noexec` and holds only the nodes listed. |
| FV-04 | A path capability's tree is resolved once, by the worker in step 1a as the requester, without following symbolic links; open, ownership and mount all act on that one descriptor. A runtime source is resolved in step 1. |
| FV-05 | Nothing leaves a cell by itself: there is no write-through to the host. Changes reach the requester's tree only through `zc merge` (05-snapshots), under paths where the cell holds a `path` capability with `write`, after the owner has approved the diff. |
| FV-06 | In a cell with a requester, each path capability's tree is an idmapped mount: files of the requester appear owned by cell user 1000, files of its primary group (`SO_PEERCRED`) in group 1000, and every other owner and group as the overflow identifier, so their mode's other bits apply. The cell's rights are never more than the requester's user and primary group give; the cell's `exec` on such a tree is as TY-03. The requester's supplementary groups are not read and the cell holds none, so a right that comes only through one does not reach the cell. A write to a file of the requester whose group is another one fails at its copy-up, as does a removal of a file of another owner (`EOVERFLOW`), and the host is unchanged. |
| FV-07 | A `write` capability on a tree whose root the requester does not own is rendered read-only: the overlay's root takes its owner from the upper directory, which is the cell user's, so an overlay would let the cell create files at the root of a tree the requester cannot write (Mark V: Linux 6.12.115). `upper/<n>` still exists, so a capture and a merge read as before: empty unless a rollback or a fork kept it, when it is not in the cell's view and a merge of it is stopped by the requester's own rights. Landlock's write rule stays on such a tree and has no effect (`EROFS`). |
| FV-08 | A write tree's idmapped lower is attached at `lower/<n>` of the cell's directory for the overlay and leaves with the old root at the pivot; the cell's mount table shows that relative name (FV-02). |

## 6. Landlock ruleset

| # | Rule |
|---|---|
| LL-01 | The ruleset handles every file-system access right of the running ABI (5 or 6), and `LANDLOCK_ACCESS_NET_BIND_TCP` and `LANDLOCK_ACCESS_NET_CONNECT_TCP`. A right not granted below is denied everywhere. |
| LL-02 | Runtime view and read-only path capabilities: `READ_FILE`, `READ_DIR`. |
| LL-03 | Write path capabilities, `/tmp`, `/home/agent`: as LL-02 plus `WRITE_FILE`, `TRUNCATE`, `MAKE_REG`, `MAKE_DIR`, `MAKE_SYM`, `MAKE_FIFO`, `MAKE_SOCK`, `REMOVE_FILE`, `REMOVE_DIR`, `REFER`. Never `MAKE_CHAR` or `MAKE_BLOCK`. |
| LL-04 | `EXECUTE` is granted only on the files of exec capabilities (03-capabilities sec. 9), on the trees of path capabilities with the `exec` right (03-capabilities TY-03), and on the ELF interpreter of the runtime view (03-capabilities EX-05); in a server cell also on the executable's file, by its descriptor (SV-03). The run's command has `EXECUTE` too, whether or not an entry names it, since the command is not yet checked against the entries (03-capabilities sec. 9). `EXECUTE` governs `execve` of a path and not the loader or a `memfd` (07-security SL-14). |
| LL-05 | `/dev`: `READ_FILE` and `WRITE_FILE` on the listed nodes; `IOCTL_DEV` only on `/dev/tty` and `/dev/pts`. |
| LL-06 | TCP bind is granted only for the ports of `net` capabilities with the `listen` right, and TCP connect only for the ports of `net` capabilities with `connect` port 53 of the resolver and, with a `model` capability, port 8740 of the gateway (06-network NC-05, NR-01, 08-models GW-01); without a `net` capability both are denied. |
| LL-07 | With ABI 6, the scopes `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` and `LANDLOCK_SCOPE_SIGNAL` are set. With ABI 5 the degrade is recorded; the network namespace (sec. 9) and the PID namespace still stop both crossings. |

## 7. Seccomp filter

An allow list: system calls not listed are denied. A denied call, `execve` and `execveat` go
to the daemon by user notification, which records them and answers `EPERM` to the denied
ones (04-ledger sec. 7). The list is kept in `src/worker/filter.zig` with one comment per
class naming the reason.

| Class | Treatment |
|---|---|
| Files, memory, processes, signals, time reading, sockets of families `AF_UNIX`, `AF_INET`, `AF_INET6` | Allowed |
| `clone` | Allowed only without any `CLONE_NEW*` flag |
| `seccomp` | Allowed only without `SECCOMP_FILTER_FLAG_NEW_LISTENER`: with no listener left, a filter of the cell's own could answer `CONTINUE` for a call the cell's filter refuses (Mark V: Linux 6.12) |
| `clone3` | Returns `ENOSYS`, so that C libraries fall back to `clone`, whose flags the filter can read |
| `unshare`, `setns` | Denied |
| `mount`, `umount2`, `pivot_root`, `move_mount`, `open_tree`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr` | Denied |
| `ptrace`, `process_vm_readv`, `process_vm_writev`, `kcmp`, `pidfd_getfd` | Denied |
| `mknod`, `mknodat` | Allowed only for `S_IFIFO` and `S_IFSOCK` |
| `bpf`, `perf_event_open`, `userfaultfd`, `io_uring_setup`, `io_uring_enter`, `io_uring_register` | Denied |
| `keyctl`, `add_key`, `request_key` | Denied |
| `init_module`, `finit_module`, `delete_module`, `kexec_load`, `kexec_file_load`, `reboot`, `swapon`, `swapoff`, `acct`, `quotactl` | Denied |
| `settimeofday`, `clock_settime`, `clock_adjtime`, `adjtimex` | Denied |
| `open_by_handle_at`, `name_to_handle_at` | Denied |
| `ioperm`, `iopl`, `personality` other than the default | Denied |
| `ioctl` | Allowed only for `FIONBIO`, `FIOCLEX` and `FIONCLEX`, compared on the whole argument; every other command denied, `TIOCSTI` and `TIOCLINUX` among them (07-security SL-02) |
| `landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self`, `seccomp` | Allowed: a cell may narrow itself further |

| # | Rule |
|---|---|
| SF-01 | The filter is generated at build time from the table in `src/worker/filter.zig` for x86-64 only; a system call of another architecture or ABI (`x32`, `i386`) is killed. |
| SF-02 | A denied call is a `sys.deny` ledger entry and is counted per class in the cell's telemetry (R-TEL-01, 04-ledger LX-07). |
| SF-03 | The filter is never relaxed to let an agent work; a needed call is added to this table with its reason before the code changes (PROCESS rule 8). |
| SF-05 | The listener is the daemon's, one per cell, served in the cell's monitor with the cell's other descriptors (a server cell's in its model cell's monitor). For each call the filter refuses, the daemon appends one `sys.deny` line on the cell's stream, then answers `EPERM`: the call's number, x86-64 name and class (the denied rows above, else `unlisted`), the architecture, the caller's pid in the cell, and in `content` an HMAC-SHA-256 of the six-argument block under a random key of the listener, never stored, never an argument value (04-ledger LX-03, LX-09). The answer is `EPERM` whatever becomes of the line; of the notified calls the daemon lets only `execve` and `execveat` continue, once their `exec` entry stands (04-ledger LX-05, LX-12). At most `--deny-lines` lines per cell per one-second window, a setting of `zcored` with the default 64; the calls beyond it are counted, and each such window is one summary line with the count, so a storm of refused calls cannot fill the ledger. A listener that fails, or a return channel that ends without one, is one `sys.deny` line saying it ended; the wait of a received call ends only by a fatal signal (wait-killable receive), so a signal cannot change the answer; the cell keeps its filter, and with no listener left the kernel fails each refused call with `ENOSYS` instead of `EPERM`, so it still never runs (seccomp_unotify(2); Mark V: core-dev, Debian 13, Linux 6.12.113, test of `src/worker/filter.zig`). Process 1 keeps no copy of the listener, so no process of the cell can answer its own calls. |
| SF-04 | The three `ioctl` commands are the generic descriptor commands the kernel serves before any driver (`do_vfs_ioctl`): `FIONBIO` sets or clears `O_NONBLOCK`, `FIOCLEX` and `FIONCLEX` set or clear close-on-exec, each the effect of a `fcntl` call the table allows. Standard clients make them: a socket timeout in the CPython runtime is `ioctl(FIONBIO)` (Mark V: core-dev, Debian 13, Linux 6.12.113, `strace` of `socket.settimeout`), and refused, every CPython client that sets a timeout fails before it connects. They reach no device and make the same flag change as `fcntl`; `FIOASYNC`, which reaches a driver's `fasync`, and `TCGETS`, which reaches any driver's `ioctl`, stay denied (`fcntl` sets `O_ASYNC`, and `isatty` reads a refusal as no terminal). |

## 8. cgroup subtree and budget enforcement

| Path under the daemon's delegated cgroup | Content |
|---|---|
| `cells/<id>/` | The cell's subtree; limits that bound the whole subtree |
| `cells/<id>/proc/` | The cell's own processes (leaf) |
| `cells/<id>/relay/` | The cell's network relay and its copiers (leaf, 06-network NY-10) |
| `cells/<id>/sub/<child>/` | Each sub-cell's subtree, the same layout again |

| Dimension | Kind | Enforced by | On exhaustion |
|---|---|---|---|
| CPU seconds | Consumable | The daemon reads `usage_usec` of `cpu.stat` of `cells/<id>/` every 250 ms (not built) | Stop cell (not built) |
| CPU rate of a sub-cell | Ceiling (DL-18) | `cpu.max` of `cells/<id>/` | Throttled |
| Memory | Ceiling | `memory.max` of `cells/<id>/`, `memory.swap.max` 0 | An `oom_kill` in `memory.events` stops the cell |
| Wall time | Consumable | A timer of the daemon from `cell.start` | Stop cell |
| Tokens, money | Consumable | `zmodel` with the budget the daemon gives it (08-models) | Stop cell |
| Network bytes | Consumable, when set | The relay's count shared by its copiers holds the bound; the daemon charges its reports (06-network NY-05, NY-10) | Stop cell |
| Processes | Ceiling | `pids.max` of `cells/<id>/`; default 512, never above the parent's | `fork` fails with `EAGAIN`; the cell is not stopped |

| # | Rule |
|---|---|
| CG-01 | cgroup v2 forbids processes in a cgroup whose children have controllers enabled, so a cell's processes live in the leaf `proc/`, its network relay in the leaf `relay/`, and sub-cells beside them under `sub/`. |
| CG-02 | The daemon's subtree is delegated by systemd (`Delegate=yes`, PA-11); the daemon writes only below it. |
| CG-03 | `cells/<id>/` enables `cpu`, `memory`, `io` and `pids` for its children; a sub-cell's limits are set before its first process enters. |
| CG-04 | The workers that capture and restore a cell's file state run in the leaf `capture/` of its cgroup, beside `proc/`, so its limits bound them. A freeze is of `proc/` and `sub/` only: a frozen cgroup could not run its capture. Once they are frozen for a `snap`, `cells/<id>/pids.max` is lifted until the thaw, so the capture starts beside a cell at its ceiling; nothing frozen can use the room. A cell that is killed has it lifted too, since its dying tasks count until they are reaped. A sub-cell's capture while its parent runs counts against the parent's ceiling. A start thaws what a halt left frozen, its cells reaped first. |
| BE-01 | A cell stops when any of its consumable budgets is exhausted; the ledger names the dimension (R-CELL-04). CPU overshoot is bounded by one sampling period times the cell's CPU count; the overshoot is recorded. |
| BE-02 | The process ceiling exists to bound `fork` (sec. 9); it is a property of the cell, not a budget capability, because D-03 does not list it. Its default and its profile field are named in 10-interfaces. |
| BE-03 | Every limit is written before the cell's first process is placed in the cgroup (step 2 of sec. 3 uses `CLONE_INTO_CGROUP`). |

## 9. Escape surface

How each technique of R-CELL-03 is stopped. The catalogue of tests, one per technique and
variant, is in 07-security; `tests/escape/` matches it (R-SEC-04).

| Technique | Stopped by | Mark |
|---|---|---|
| Fork: leaving the cgroup or the PID tree, fork bombs | Children inherit the cgroup; the cgroup namespace hides the rest of the tree; `pids.max` | K |
| Exec of an unlisted binary | Landlock `EXECUTE` only where LL-04 grants it; `noexec` on `/proc` and `/dev` | V |
| Setuid and file-capability binaries | `no_new_privs`; `nosuid` on every mount; only identifiers 0 and 1000 mapped | K |
| Mounts | Seccomp denies the mount family; no capability in the cell's user namespace after step 8 | K |
| Ptrace and memory of other processes | Seccomp; PID namespace; Landlock signal scope (ABI 6) | K |
| Device nodes | `nodev`; `mknod` only for FIFOs and sockets; Landlock never grants `MAKE_CHAR` or `MAKE_BLOCK`; a fixed `/dev` | K |
| Abstract Unix sockets to host services | Own network namespace, which has its own abstract namespace (PA-10); Landlock scope with ABI 6 | K |
| User namespace creation | Seccomp denies `unshare`, `setns` and `clone` with `CLONE_NEWUSER`; `clone3` returns `ENOSYS`; `max_user_namespaces` is 0 inside (PA-05) | V (PA-05), K (filter) |

| # | Rule |
|---|---|
| ES-01 | Every technique is stopped by at least two independent mechanisms where Linux offers two; the table names them. A technique with one is listed in 07-security with the reason. |
| ES-02 | An agent that sandboxes itself with user namespaces (as some coding agents do) cannot do so in a cell. The profile field `agent_sandbox` states whether the agent's own sandbox is enabled; its default is `false`, and the profile then carries the agent's own setting that turns its sandbox off (09-testing). `true` is valid only for a sandbox that needs no user namespace: Landlock and seccomp remain available to the cell (sec. 7); user namespaces are denied either way. The field's syntax is in 10-interfaces. |

## 10. Sub-cells

| # | Rule |
|---|---|
| DL-01 | A cell with a spawn capability asks the daemon, through its per-cell socket, for a sub-cell with a profile; the daemon builds it with a new worker exactly as a top-level cell. A sub-cell is never built inside its parent's namespaces. |
| DL-02 | The sub-cell's cgroup is `cells/<parent>/sub/<id>/`; its `parent` is the creating cell; its ledger stream is a child of the parent's (R-DEL-01). |
| DL-03 | The spawn capability carries a ceiling in depth and count; a request beyond it is refused and recorded. Depth counts from the requesting cell; count includes sub-cells not yet ended. |
| DL-04 | Every capability of the sub-cell is derived from one of the parent's by the rules of 03-capabilities sec. 6; the profile of a sub-cell cannot name a right its parent lacks. |
| DL-14 | A cell holds a `spawn` capability when its profile names `spawn` (depth and count, 10-interfaces sec. 2): a top-level cell's is issued from its profile at request, a sub-cell's is derived (DL-16). A cell whose profile names `spawn` is also always issued one `budget` record from its profile's `budget`, with `consume` and `allocate`; it is the source of every allocation (DL-18), and the same record the profile's `model` capabilities draw from (03-capabilities BU-04): a cell holds one `budget` record from its profile. A `spawn` request on the per-cell socket carries the `handle` of the spawn capability, the sub-cell's profile as a JSON string and its `wall_secs` (at least 1); the sub-cell's command is its profile's. Its frame is at most 192 KiB. |
| DL-15 | The daemon checks a `spawn` request in this order, every check without an effect, and the first failure refuses it: (1) the handle names a live `spawn` capability of the caller with `create` (OV-10); (2) the profile validates (CA-04); (3) it names only delegable types (DL-17); (4) the ceiling holds: the capability's depth is at least 1 and the caller's sub-cells not yet ended are fewer than its count (DL-03); (5) the run's tree holds fewer cells than the daemon's bound `--max-cells` (default 16), the run has created fewer than 4096 sub-cells (DL-27), and a host identifier is free (DL-19); (6) every capability of the profile derives from one of the caller's, all checked before any is issued (DL-16); (7) the memory and process ceilings hold (DL-20); (8) the wall time fits (DL-23), a `wall_s` amount refused here (DL-18); (9) the budget allocates (DL-18), last, as the only check that reserves. A refusal is a `spawn.refuse` entry on the caller's stream naming the step and the reason, and a widening also a `cap.widen` there (AT-02); nothing is built, issued or allocated (EP-02). Refusals beyond ten a second from one cell are answered without an entry and counted in the next `spawn.refuse` (as SF-05 rates denials). |
| DL-16 | Each capability of the sub-cell's profile is derived with the derivation of 03-capabilities sec. 6 from a caller's record of the same type that covers it; the derived records are issued, after every check passed, as the sub-cell's table and ledgered on the sub-cell's stream as `cap.grant` (CR-03). The runtime view and the `ledger` records are issued fresh, not derived (TY-05). A sub-cell's own `spawn` capability has a depth less than its source's and a count at most its source's. A sub-cell's `path` view is the host tree its capability names, not the parent's overlay: it does not see the parent's unmerged writes. Revoking a parent's record revokes the records derived from it in every descendant (AT-04), each effect applied in the holder's namespaces and recorded on the holder's stream (RV-01, RV-04). |
| DL-17 | In release 0.9 a sub-cell's profile may name `path`, `exec`, `budget` and `spawn` capabilities. A profile that names `net`, `secret` or `model`, or a `net_bytes` amount, is refused at step 3 (`type not delegable`): the relay, the secret store and the gateway each serve one cell of a run, and are extended to sub-cells when the owner schedules it; until then it is a limit of the release. |
| DL-18 | The sub-cell's budget is its profile's `budget`: every consumable amount (CPU, tokens, money) at most the remainder of the caller's `budget` record (DL-14), a left-out amount zero (BU-01); its `wall_s` must be zero or left out. The amounts are subtracted from that remainder only after every check passed, recorded as `budget.alloc` on the caller's stream (04-ledger sec. 2). A sub-cell's CPU amount is also its rate: its cgroup's `cpu.max`, written before its first process enters (BE-03), holds it to the parent's rate times the amount over the parent's remainder before the subtraction, at least 1 ms in each 100 ms, and with a left-out amount to the parent's rate; a sub-cell above its share is throttled, not stopped. A top-level cell's rate is one CPU as the base of this sum only: it has no `cpu.max`, and as the base is a remainder its children's rates can add past it, each still at most its own. A killed cell's `cpu.max` is lifted, so a throttled cell dies at once. No cgroup reads `cpu.stat`, so CPU seconds stop no cell (sec. 8, a limit of the release). |
| DL-19 | A sub-cell's identity is a new cell: the next identifier (OV-11), its own host identifier by CB-06's rule with the skip of an identifier still used by a cell not ended (a spawn with none free is refused at step 5), its own per-cell socket and ledger stream, whose `cell.request` names the parent and the `seq` of its `spawn.request` (04-ledger LC-03). It is built by a new worker outside the parent's namespaces (DL-01); its standard input is `/dev/null`; its cgroup is `cells/<parent>/sub/<id>/` with the leaf `proc/`. |
| DL-20 | `cells/<id>/sub/` is created with the first sub-cell and enables `cpu`, `memory` and `pids` for its children (CG-03); `cells/<id>/` holds no process (CG-01). A sub-cell's `memory.max` is its profile's `memory_mib` when non-zero, else the parent's effective `memory.max`; its `pids.max` is its profile's `processes`. A value above the parent's effective one is refused at step 7. A top-level cell's effective memory is its profile's `memory_mib` when non-zero, else the daemon's `--mem-max`, never above it; its effective process ceiling is its profile's `processes`, never above `--pids-max`. Both are written before the sub-cell's first process enters (BE-03). A cell's own exhaustion is read from its own leaves `proc/` and `relay/` (their `memory.events`, later `cpu.stat`), never from `cells/<id>/`, whose files count the subtree: an out-of-memory kill the parent's `memory.max` causes inside a sub-cell is that sub-cell's `budget:memory`, not the parent's. Its `exec` rate is its profile's, never above its parent's, or with none its parent's (04-ledger LX-13). |
| DL-21 | The answer to a `spawn` is the sub-cell's `id` with the read end of its output pipe as a descriptor (SP-05), sent after the sub-cell's `cell.start` is on stable storage; the parent reads the sub-cell's output from it, and a sub-cell writing after the parent closed it gets `EPIPE`. One connection may carry several spawns. For each, after the sub-cell's `cell.end` is on stable storage, the daemon sends on that connection an `end` frame with the spawn request's `"id"` and the sub-cell's `cell` (10-interfaces SP-11). A parent that closes the connection does not end its sub-cells. |
| DL-22 | The daemon serves a run's whole tree in the run's monitor loop, each run in a loop of its own beside the others (01-overview OV-15): the top-level cell and every sub-cell, each with its worker's exit, its wall deadline, its per-cell socket and its budgets watched; every sub-cell's descriptors are in one epoll set of the run, which the loop's `poll` holds as one descriptor, so `--max-cells`, at most 512, is the only cap, and the unit's `LimitNOFILE` holds it (11-packaging sec. 4). The cap is the daemon's, across every run: the live top-level cells and live sub-cells of all runs together, server cells not counted; a `run` or `fork` that finds it reached is refused with `unavailable` and the detail `the daemon's cells are at their cap` before any identifier is taken, and a spawn at DL-15 step 5; 512 cells measured once, on a 4 GiB VM, about 1.5 MiB of the daemon's memory a cell (09-testing BM-05). A sub-cell that ends, by exit, budget, stop or revocation, ends its own subtree only (sec. 13). The loop does work that blocks it: the capture at a cell's end, a periodic capture (`capture_interval`) and a `snap` each run under a deadline of 8 s and are recorded, when cut off, as in 11-packaging US-04 (no `file.capture`; at a cell's end the end entry's cause followed by `capture:truncated`; for a `snap`, a refused answer). While one runs, every other cell's deadline, budget read and seccomp notification waits, those of every other run too, since the loop holds the daemon's lock (01-overview OV-15): they are late by at most 8 s for each such piece of work in a row, which a profile with many sub-cells ending together can add up; this is a limit of release 0.9. As built, the captures of a `snap` and before a rollback have no deadline yet (plan row C05.6-snapwait), so the lateness they cause has no bound, and the periodic capture is not built. The run ends when the top-level cell ends; the other runs go on. |

## 11. Budget allocation and return

| # | Rule |
|---|---|
| DL-05 | A consumable budget of a sub-cell (CPU seconds, tokens, money; network bytes once `net` is delegable, DL-17) is subtracted from the parent's remaining budget when the sub-cell is requested; a request larger than the remainder is refused (R-DEL-02). Wall time is not a budget amount of a sub-cell but a deadline (DL-23). |
| DL-06 | When the sub-cell ends, what it did not consume returns to the parent, if the parent has not ended. |
| DL-07 | A ceiling of a sub-cell (memory, processes) is at most the parent's; the kernel enforces the sum through the hierarchy, because the sub-cell's cgroup lies inside the parent's. |
| DL-08 | Wall time of a sub-cell ends at the latest when the parent's ends. |
| DL-23 | A sub-cell's deadline is fixed at the request, once: the lesser of the request's time plus its `wall_secs` and its parent's deadline, recorded in `spawn.request`; it counts from the request, so the build is inside it. A sub-cell that reaches it ends with `budget:wall`; one whose deadline is its parent's ends with `parent:<id>`, since the parent's deadline is handled first. Wall time is spent, not returned. |
| DL-24 | When a sub-cell ends on its own while its parent is `running` (by exit, budget, stop or revocation), its remainder of every consumable dimension returns to the parent's `budget` record, recorded as `budget.return` on the parent's stream after the sub-cell's `cell.end` (DL-06). A sub-cell ended by an ancestor's end (DL-25), by a restart (DL-26) or by the host's stop returns nothing. A build that fails after `budget.alloc` ends the sub-cell with `cell.end` cause `build:<step>` and a `budget.return` of the whole amount. Allocations and returns are entries, so replaying the ledger rebuilds every remainder (03-capabilities KV-04). |

## 12. Visibility

| # | Rule |
|---|---|
| DL-09 | A parent reads the ledger streams and snapshots of its descendants through its ledger capability; a cell never reads its parent's or a sibling's (R-DEL-03). |
| DL-10 | A sub-cell sees no process, mount or socket of its parent: the namespaces are separate (DL-01). |
| DL-27 | A cell's descendants are the cells whose `cell.request` names it as `parent`, and theirs, so the relation holds after they end (04-ledger LC-03); server cells are not among them (sec. 15). A cell's subtree is itself and its descendants; its parent, its ancestors, its siblings and their subtrees are outside it. During a run the daemon holds the relation in memory, each run its own, which names no cell of another run: for every sub-cell the run created, ended ones included, its `id`, `parent` and, once ended, its cause. A run creates at most 4096 sub-cells, ended ones included; a spawn past that is refused at DL-15 step 5. |
| DL-28 | Every cell but a server cell holds one `ledger` record with the selector `own`, issued at its request; a cell whose profile names `spawn` holds a second with `descendants` (03-capabilities TY-05). Both are issued fresh, never derived (DL-16), with origin `runtime`, last of the cell's records so the handles of the others do not move, and recorded as `cap.grant` with the selector as its one byte (04-ledger). |
| DL-29 | `ledger.read` on the per-cell socket carries the `handle` of a `ledger` record, a `cell`, a `from` sequence number and a `max` from 1 to 16 (default 16). The daemon decides in this order, the first two from memory and before any file is read: (1) `cell` is the caller or, in the run's relation (DL-27), a descendant; (2) the handle names a live record of the caller with `read`, its selector `own` for the caller's stream or `descendants` for a descendant's (OV-10). A failure of either is `not_found`, the same answer for every cell outside the subtree; a revoked record is `revoked` (03-capabilities HD-04), which names only the caller's own record; only then (3) the stream is read from the segment that holds `from`, found by the first entry of each segment. The answer is the entries from `from`, at most `max`, each as its stored bytes in lower-case hex, and `next`, the sequence number after the last (`from` when there is none); the client renders them (10-interfaces sec. 6). Accepted disclosures: every entry names the caller's parent (04-ledger LE-04); a sub-cell's `cell.request` holds the `seq` of its parent's `spawn.request` (LC-03); identifiers are serial (OV-11). |
| DL-30 | `tree` on the per-cell socket carries the `handle` of the caller's `descendants` record, a `from` identifier and a `max` from 1 to 64 (default 64): from the run's relation, the caller and its descendants from `from` up, each its `id`, its `parent` (0 for the caller, so no cell outside the subtree is named), its `state` and, when ended, its `cause`; and `next`. Without a live `descendants` record the answer is the caller alone. `state` is `running` while the cell has no `cell.end` (requested, building, running, frozen, stopping) and `ended` once it has (CL-06). |
| DL-31 | On the daemon socket, `ls` carries a `from` identifier and a `max` from 1 to 64 (default 64) and answers the caller's cells, newest first from `from` down: the cells whose top-level ancestor's `cell.request` names the caller's uid (`SO_PEERCRED`), server cells included, each as in DL-30 with its `command` in lower-case hex, and `next`; it reads at most 8192 identifiers' first and last segments a request, the lateness of that read a limit of release 0.9 as DL-22 states for blocking work. `ledger.read` there answers as DL-29 for a cell whose top-level ancestor the caller requested (10-interfaces SP-10) and `not_found` otherwise. Both are served on every connection of the daemon socket, while runs are live or not, by the connection's own thread under the daemon's lock (01-overview OV-15); they take no cell identifier and read no run's memory, so a cell of another uid is `not_found` whichever run holds it. A server cell's `cell.request` names the requester of its model cell. A client reads each answer before it sends its next request. |
| DL-32 | `zc ls` prints the caller's cells as a tree, one line a cell, indented by depth: id, state, cause, command, its bytes escaped (CM-02); `zc ls --json` prints one record `{"cells":[...]}`. `zc ledger CELL` reads through the daemon's `ledger.read`, paging on `next`, and through the files only with `--ledger-dir`; its output keeps the form `zc ledger` prints today, the detail as hex, the per-kind detail object of sec. 6 being C09.3's. Following a stream is not served in release 0.9. |
| DL-33 | `snap.read` on the per-cell socket carries the `handle` of the caller's `descendants` record, a `cell`, a `snapshot` (64 hex), a byte offset `from` and a `max` from 1 to 65536: it answers in the order of DL-29 -- the relation and the record from memory, `not_found` otherwise -- then, when the `snapshot` is named by a `snap.create` or a `file.capture` entry of that cell's stream (a sub-cell's end capture, DL-22, is one), the bytes of the manifest from `from`, at most `max`, in lower-case hex, and `next`. A parent reads its descendants' snapshots so (R-DEL-03); their files' blobs are named in the manifest by hash (05-snapshots SN-08). |

## 13. Ending a subtree

| # | Rule |
|---|---|
| DL-11 | When a cell enters `stopping`, the daemon writes `cgroup.kill` of `cells/<id>/`, which kills the whole subtree; every descendant gets the cause `parent:<id>` (R-DEL-04). |
| DL-12 | A descendant's `cell.end` entry is written before its parent's. |
| DL-25 | When a cell ends, the daemon writes `cgroup.kill` of its `cells/<id>/`, which ends its whole subtree at once, waits until every worker of the subtree has exited, then writes the descendants' `cell.end` entries deepest first, each with the cause `parent:<id>` unless it recorded a cause before (CL-05), then the cell's own (DL-11, DL-12), and removes the cgroups deepest first. Under the host's stop the top-level cell's cause is `stop:host` and its descendants' `parent:<id>` (11-packaging US-04). A rollback of a cell that has sub-cells not yet ended is refused with `state` in release 0.9 (05-snapshots). |
| DL-26 | A restart (01-overview OV-13) ends every in-flight cell of every run the last daemon served. Runs overlap (01-overview OV-15), so their identifiers interleave and no root bounds the read: it reads every identifier from the highest down to 1, of each stream the first entry, and of each top-level cell whether its stream holds a `cell.end`, read from its last segment back; a top-level cell without one is an in-flight run's root, and every cell whose top-level ancestor is such a root and whose stream holds no `cell.end` is in flight, as is a stream that holds none and does not begin with a `cell.request`. A server cell is a cell of its model cell's run (sec. 15); an identifier without a stream is passed over; each in-flight cell is ended deepest first, highest identifier first, so a sub-cell's end precedes its parent's; it removes their cgroups deepest first; nothing is returned. |
| DL-13 | The data `zc top` shows per cell (tree position, budgets remaining, rates, last ledger entry) is read from the daemon's tables and the cgroup files; its format is in 10-interfaces (R-DEL-05). |

## 14. Invariants

| # | Invariant | Check |
|---|---|---|
| CV-01 | Every process of a cell is in `cells/<id>/proc/` of its own cell. | Test |
| CV-02 | No process of a cell has a capability in any user namespace, and every one has `no_new_privs`, the Landlock ruleset and the seccomp filter (`/proc/<pid>/status`). | Test |
| CV-03 | No cell's view contains the cell's directory, the daemon socket, another cell's per-cell socket, or the ledger. | Test |
| CV-04 | For every parent, the sum of its sub-cells' allocated consumable budgets and its own consumption never exceeds its grant. | Unit test |
| CV-05 | Every ceiling of a sub-cell is at most its parent's. | Unit test |
| CV-06 | A cell in `ended` has no process and no cgroup. | Test |

## 15. Server cells

A server cell runs a local model server for a model cell (08-models MP-03). It is a cell
under every rule of this chapter except as listed here. No requester asks for it and no
profile describes it: the daemon starts it with the model cell (08-models MP-07).

| # | Rule |
|---|---|
| SV-01 | The daemon writes its build specification: the runtime view and the socket directory as its only mounts, the command `/proc/self/fd/4` with the server's argument vector, the SHA-256 of the executable and of the model file, and no network, gateway or per-cell socket. The worker refuses a server specification with any other mount, a network, a gateway, a per-cell socket, another command or interpreter, or an argument vector that is not the server's name, host options of 08-models MP-10 and the fixed tail of MP-08 (OV-03). |
| SV-02 | The socket directory is the one host directory mounted read-write without an overlay, an exception to FV-01 and FV-05 that only a server cell has: `/run/zmodel/<id>` bound at `/run/zmodel`, `nosuid`, `nodev`, `noexec`. It holds only the server's socket; Landlock grants `MAKE_SOCK` in it, beside the read of LL-02. No other cell's view contains it. |
| SV-03 | The daemon passes the executable and the model file to the worker as descriptors 4 and 5. In step 1 the worker hashes each through its descriptor and compares it with the specification; on a mismatch it writes the file `unverified` in the socket directory and exits with status 52 before step 2, and that status is the cell's end. When a built server cell ends by itself, the worker writes the file `ended` there before it exits (08-models MP-09). In step 7 the model moves to descriptor 3 and the executable stays at 4, close-on-exec; every other descriptor is closed. Landlock grants `READ_FILE` on the model's file and `READ_FILE` and `EXECUTE` on the executable's, by the descriptors, since neither file is in the view. |
| SV-04 | After step 8 the file mode creation mask is 0, so the gateway, whose uid is not the cell's, can connect to the server's socket (08-models MP-08). |
| SV-05 | The `parent` of its identity is the model cell. The daemon stops it, and records its end, when the model cell ends, before the model cell's own `cell.end`: it writes `cgroup.kill`, waits for the cgroup to be empty, then removes it. |

## Revisions

| Rev | Date | Change |
|---|---|---|
| 28 | 2026-11-30 | C02.15-parallel. DL-22: a loop per run, beside the others; `--max-cells` the daemon's cap across every run, a run refused at it; the lateness of blocking work across runs. DL-26: the restart reads every identifier, every run's root. DL-27: a run's relation its own. DL-31: `ls` and `ledger.read` on every connection. |
| 27 | 2026-11-28 | C03.8-execright. LL-04: the files of exec capabilities have `EXECUTE` (03-capabilities EX-10). Sec. 5: `/dev` is mode 0755, so `protected_regular` does not refuse an `O_CREAT` open of its nodes. |
| 26 | 2026-11-26 | C11.4-helpers. FV-10: no path tree without a requester; the supplementary groups cleared always. |
| 25 | 2026-11-26 | C04.8-failclosed. FV-09: the writable layer a bounded tmpfs; CG-04: the capture leaf, the freeze; the cause `capture`. |
| 24 | 2026-11-25 | C11.2-package. DL-17, DL-22, DL-25, DL-31, DL-32: what is built and its limits stated of release 0.9; DL-22 names the captures with no deadline and the periodic capture unbuilt, as the code is; no rule changed. |
| 23 | 2026-11-18 | C09.1-cells-measure. DL-22: the cap of 512 measured (09-testing BM-05). |
| 22 | 2026-11-05 | C09.1-cap. DL-22: the tree's descriptors in an epoll set; `--max-cells` at most 512. |
| 21 | 2026-11-05 | C09.1-cpu, by the owner's instruction. DL-18, sec. 8: a sub-cell's CPU amount a rate by `cpu.max`, throttled, not stopped. |
| 20 | 2026-11-05 | C02.10-recover. DL-26: the walk ends at the last run's root, no window. |
| 19 | 2026-11-05 | C03.3-exec. SF-05: `execve` and `execveat` are the notified calls that continue (04-ledger LX-05). Sec. 7: `seccomp` without a listener of the cell's own. |
| 18 | 2026-11-04 | C02.9-map. Step 3a built as step 1a, before the clone; FV-06 to FV-08; CB-02. |
| 17 | 2026-11-04 | C10.3-docs. LL-04: exec capabilities are records until C03.6-exec; `EXECUTE` does not bound the loader or a `memfd` (07-security SL-14). |
| 16 | 2026-11-03 | C09.2, the design on the second builder's review: snapshot reads (DL-33); the run's relation in memory and 4096 sub-cells a run (DL-27, DL-15); the check order and the accepted disclosures (DL-29); handles, pages and bounds (DL-29 to DL-31); server cells outside a subtree; the `ledger` grant; `zc ledger`'s output and no follow (DL-32). |
| 15 | 2026-11-03 | C09.2, the design before the code: DL-27 to DL-32, the subtree from the ledger, the `ledger` records, `ledger.read` and `tree` on the per-cell socket, `ls` and `ledger.read` on the daemon socket, `zc ls`. |
| 14 | 2026-11-03 | C09.1, the second builder's re-review: the top-level memory rule (DL-20); one `budget` record per cell (DL-14); every blocking piece of work bounded and its lateness stated (DL-22); a deadline shared with the parent (DL-23); the restart's read-back to the top-level cell (DL-26). |
| 13 | 2026-11-03 | C09.1, the design after the second builder's review: wall time a deadline, not a budget amount (DL-05, DL-23); the allocation's source record and CPU not enforced in 0.8 (DL-14, DL-18); one check order without effects, a tree bound and a refusal rate (DL-15); a cell's own exhaustion read from its leaves (DL-20); the frame, several spawns a connection, the end frame's ids (DL-21, DL-22); the return only for a sub-cell that ends on its own (DL-24); host stop, rollback and restart with a tree (DL-25, DL-26); the identifier skip (DL-19). |
| 12 | 2026-11-03 | C09.1, the design before the code: DL-14 to DL-26, the `spawn` request and its checks, the delegable types of release 0.8, the budget allocation and return as entries, the sub-cell's identity and cgroup, the answer and the `end` frame, one monitor loop per run's tree, the wall time, the subtree's end and its order. |
| 11 | 2026-11-03 | C06.4-relayorder: step 7, a net cell waits for its relay's readiness before step 8 (06-network NY-12). |
| 10 | 2026-11-03 | T01-o1: FV-02, the cell's mount table names its layers relative to the cell's directory, not by their host path (07-security EC-29). |
| 9 | 2026-11-03 | C06.1-netbytes: the leaf `relay/` for the network relay; network bytes charged from the relay's reports (06-network NY-10). |
| 8 | 2026-11-02 | C08.1-sf02. Step 7 keeps the worker's return channel; step 10 sends the listener over it, not over the per-cell socket (the return channel is the worker's own and already carries the gateway listener of step 6; the per-cell socket is the cell's request channel, served under its peer check); CB-03 and SF-05: process 1 keeps no copy of the listener, so a cell process cannot reach it, and a listener that ends leaves refused calls failing `ENOSYS` instead of waiting (04-ledger rev 2). SF-05 states the line, the rate limit and its setting `--deny-lines` (default 64). Builder decisions, owner to confirm. |
| 7 | 2026-11-02 | C08.1, the owner's decision that a local model server runs as a cell of its own (08-models rev 6, MP-03): sec. 15 server cells (SV-01 to SV-05), with the read-write socket directory as the one exception to FV-01 and FV-05; step 7 and LL-04 name the server cell's two descriptors. After the second-builder review: SV-01 checks the interpreter and the argument vector, SV-03 the `ended` marker, SV-05 the stop waits for the cgroup to empty. |
| 6 | 2026-11-02 | C08.1-sockopt. The `ioctl` row: the code (`src/worker/filter.zig`) denied every command, stricter than this row, which allowed all but two; both are replaced by an allow-list of the three generic descriptor commands (SF-04), found when a socket timeout failed in a cell (C07.2 evidence sec. 6). |
| 5 | 2026-10-23 | From C01.4: the status pipe is the status channel, a Unix socket pair (10-interfaces sec. 1), which also carries exec requests (SP-09) |
| 4 | 2026-10-23 | From C01.3: step 11 terminal (SL-01); `ioctl` row (SL-02); LL-06 gateway port (08-models) |
| 3 | 2026-10-23 | From C01.2: state `rolling back` and CL-07 (05-snapshots); step 6 network table; step 10 and CB-03 notification listener, SF-02 decided (04-ledger); LL-06 with the `listen` right (06-network) |
| 2 | 2026-10-23 | FV-05: owner decision, nothing leaves a cell by itself, `zc merge`; ES-02: profile field `agent_sandbox`, default `false` |
| 1 | 2026-10-23 | First revision |
