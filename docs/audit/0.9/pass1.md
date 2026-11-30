# Zethro Core verification audit, tree dd086bc

ZETHRO CORE VERIFICATION AUDIT
PASS 1 OF 3: THE WORKER AND THE CELL BUILD
Tree: zethro-os/zethro-core, main, head dd086bc

Scope read for this pass
  docs/spec 01, 02, 03, 07 in full (04 also read; it is written up in pass 2).
  src/worker: every file.
  src/daemon/linux: every file (netsetup.zig by its interface and comments only).
  src/lib/abi/spec_validate.zig and the identity parts of abi.zig and spec_wire.zig,
  because OV-03 is enforced there.
  packaging: every file.
Not read, by instruction: tests/cell, tests/escape. Every "no test" statement below
therefore means "no unit test inside src"; the integration suites may cover it.
Nothing was compiled or run. Code below follows the tree's idioms and is unbuilt.

Severity scale, as given: High, a rule meant to contain a cell does not hold. Medium, it
holds against a cell but not against the daemon's user, fork rights or a documented
operator step. Low, otherwise.


====================================================================================
1. THE TRUST MODEL AS IMPLEMENTED
====================================================================================

Who holds what

  zcore-worker. The only executable with privilege: file capabilities
  cap_sys_admin, cap_setuid, cap_setgid in the permitted set, mode 0750 root:zcore.
  It has eight modes (build, revoke, capture, restore, relaysock, nftadd, execprobe,
  blobput). Four of them raise a host capability: build (all three), capture and
  restore (all three, through capture_worker.inNamespace), nftadd (cap_sys_admin).
  revoke, relaysock and execprobe raise nothing in the host namespace and rely on the
  caller's uid owning the target user namespace. blobput raises nothing.

  What the worker decides for itself. The shape of the build specification
  (spec_validate.zig), the two hashes of a server cell, and nothing else. Every host
  identity it acts on is an input: the requester's uid and gid, the uid that cell 0 maps
  to (zcore_host_id), the base of the subordinate range (subid_base), the state
  directory, the cell directory, the blob root, every mount source. None is compared
  with the worker's own real uid, with /etc/subuid, or with a fixed path.

  zcored. No capability, but it is the party that fills all of the inputs above. In
  effect the daemon's uid can ask the worker for any identifier map and any filesystem
  identity. "The daemon holds no Linux capability" (OV-02, TB-01) is true of the
  process and not true of what the process can cause.

  Group zcore. It is three things at once: the daemon's primary group, the group that
  may execute the worker (and the set-user-ID gateway), and the group that may open the
  daemon socket, which is to say every zc user (01-overview sec. 2: "Any user in group
  zcore"). The rules that separate one zc user from another (CA-06, FV-06, MG-02,
  DL-31) are enforced by the daemon; the worker, which those users can start directly,
  enforces none of them.

  The cell. Contained by kernel state that the worker sets in a sound order: maps
  written by the parent, max_user_namespaces 0, private mounts, pivot and detach,
  descriptors closed, bounding and ambient sets cleared, identity switched,
  no_new_privs, Landlock, seccomp with the listener handed off and no copy kept, then
  the command with an empty environment. I found no gap in that sequence that lets
  code of a cell run before a boundary is in place. The parent drops its host
  capabilities before it releases the child (build_cell.zig:83-88).

The three weakest points

  A. The worker is a deputy without a check on its caller. Its privilege is real and
     its inputs are trusted. Reason it matters: the whole requester model (a cell gets
     no more than the requesting user could read) rests on values the worker cannot
     verify and that any member of group zcore can supply. Finding M1, design D1.

  B. Entering a cell's namespaces by process number, long after the cell started.
     revoke and execprobe take a pid; the daemon derives "the cell's init" as the
     lowest number in cgroup.procs. The guard checks only that the target is not in
     the host's user namespace, not that it is this cell. Reason it matters: a number
     is a name for the object, not the object. Finding L6, design D3.

  C. Host-side work on cell-shaped data, outside the cell's cgroup, with sizes and
     shapes the cell chooses. Capture, restore and the exec probe run as children of
     the daemon. Restore allocates a whole blob. Capture refuses a tree nested deeper
     than 256, so a cell can choose that its file state is never captured. Findings
     H1 (provisional), M3, design D4.


====================================================================================
2. FINDINGS
====================================================================================

------------------------------------------------------------------------------------
H1 (provisional). A cell can make every capture of itself fail
------------------------------------------------------------------------------------
Where       src/worker/capture.zig:29 (max_depth = 256), :80 (return error.Walk)
Rules       05-snapshots SN-04, SN-06; 04-ledger LX-01, LB-03; 07-security SG-07.
Condition   The cell's writable layer holds a directory chain deeper than 256. The walk
            returns error.Walk, the capture child exits 60, no manifest is stored. The
            same holds for restore (restore.zig max_components = 256), so the two are
            consistent, but the bound is far below what the kernel lets a cell create.
Intent      Every capture point yields a manifest; a file a cell wrote can be recovered
            from the ledger; the cell does not choose what is recorded.
Why         The comment calls this failing closed. For a boundary that is right. For a
provisional record it is the opposite: the thing that fails is the record. Whether the daemon
            then writes an entry that says the capture failed, and whether a snap, a
            merge and the end-of-cell capture treat that as a stop, is daemon code and
            is settled in pass 2. If no entry is written this is High (SG-07 does not
            hold against a cell). If an entry is written and the cell is stopped it
            drops to Low.
Fix         Do not bound depth by recursion. Walk iteratively with an explicit stack of
            directory descriptors capped by a descriptor budget, reopening by path
            relative to the top when the cap is reached, and bound the total number of
            entries and bytes instead (a count the cell is charged for, see D4). If a
            bound is kept, the daemon must record a file.capture with outcome failed
            and the reason, and stop the cell with a cause, so the gap is itself an
            entry.
Test        Unit test in capture.zig: build a temporary tree 300 deep owned by the
            test's uid, run capture.run on it, expect a manifest with 300 dir entries.
            Today the tree's own note says the walk has no unit test at all.

------------------------------------------------------------------------------------
M1. The worker acts on host identities it is told and never checks its caller
------------------------------------------------------------------------------------
Where       src/worker/main.zig:50-88 (mode dispatch, no caller check)
            src/worker/build_cell.zig:142-151 (uid_map and gid_map from the spec)
            src/worker/reqtree.zig:27-46, :56 (tree opened as spec.requester)
            src/daemon/linux/fsops.zig:25-43 (setfsuid and setfsgid to given values)
            src/worker/capture_worker.zig:29-43, :66-95, :119-130 (maps from argv)
            src/worker/restore_worker.zig:22-36 (same, plus cell_dir and blobs_root)
            src/lib/abi/spec_validate.zig:29-63 (no check of zcore_host_id,
            subid_base, requester, or that state_dir is the installed one)
            packaging/postinst:10-12 (0750 root:zcore, file capabilities)
Rules       01-overview OV-02, OV-03; 02-cells CB-06, CB-07, FV-06;
            03-capabilities CA-06; 07-security BD-07, SC-06.
Condition   Any process that may execute the worker, which is any member of group
            zcore, supplies the specification or the argument vector. The worker then
            writes an identifier map whose cell 0 is whatever host uid the input names,
            opens trees under whatever filesystem uid and gid the input names, and in
            capture and restore reads or writes under a cell_dir and blobs_root the
            input names. The validator checks form only.
Intent      CA-06: a cell's path capabilities are limited to trees the requesting user
            can reach. CB-06, CB-07: cell 0 is zcore and cell 1000 is inside zcore's
            subordinate range. OV-03: the more privileged side never trusts the less
            privileged one.
Declared    07-security sec. 1 puts "a compromised host user in group zcore" outside
limit       the model because "they hold the daemon socket". The code is wider than
            that: such a user holds the worker too, and with it any host identity, not
            the daemon's socket. The limit as declared does not cover it, and the
            daemon itself separates zc users from each other (MG-02, DL-31), so the
            separation is evidently meant.
Severity    Medium on the given scale: it holds against a cell, not against the
            daemon's user or a user the operator adds to the group as documented.
Fix, in     (a) Package. Split the group. The worker and the gateway stay
order of        root:zcore and zmodel:zcore; group zcore keeps exactly one member, the
size            daemon. The daemon socket and the metrics socket move to a second
                group for zc users. Files: packaging/sysusers.conf, postinst,
                zcored.service, the socket creation in the daemon, 01-overview OV-05,
                10-interfaces sec. 1, 11-packaging.
            (b) Worker. Refuse to run unless the real uid is the installed zcore uid,
                and take zcore_host_id and subid_base from the root-owned
                /etc/zcore/zcored.env, not from the input. Code below.
            (c) Worker. Fix the state root at build time (/var/lib/zcore) and refuse a
                state_dir, cell_dir or blobs_root that is not it or beneath it.
            (d) Requester. The worker cannot verify a uid it is told. Pass it the
                client's connected socket and let it read SO_PEERCRED itself (linux
                peerCred already exists). This is the only change that makes CA-06
                hold against the daemon's own uid. Cost in D1.

Code for (b) and (c), new file src/worker/caller.zig:

    //! Who may start the worker and which identities it may map (OV-02, OV-03, CB-06).
    //! The values come from the root-owned environment file of the package, never
    //! from the build specification or the argument vector.

    const std = @import("std");
    const l = std.os.linux;

    pub const Error = error{ NoInstall, NotDaemon, Mismatch, OutsideState };

    pub const env_path = "/etc/zcore/zcored.env";
    pub const state_root = "/var/lib/zcore";

    pub const Install = struct { zcore_uid: u32, subid_base: u32 };

    /// Reads the installed identities. The file must be a regular file owned by
    /// uid 0 that neither its group nor others may write.
    pub fn install() Error!Install {
        const how: l.O = .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true };
        const rc = l.open(env_path, how, 0);
        if (l.errno(rc) != .SUCCESS) return error.NoInstall;
        const fd: l.fd_t = @intCast(rc);
        defer _ = l.close(fd);
        var st: l.Statx = undefined;
        const mask: l.STATX = .{ .TYPE = true, .MODE = true, .UID = true };
        if (l.errno(l.statx(fd, "", l.AT.EMPTY_PATH, mask, &st)) != .SUCCESS)
            return error.NoInstall;
        if (!l.S.ISREG(st.mode) or st.uid != 0 or st.mode & 0o022 != 0)
            return error.NoInstall;
        var buf: [256]u8 = undefined;
        const n = l.read(fd, &buf, buf.len);
        if (l.errno(n) != .SUCCESS or n == buf.len) return error.NoInstall;
        return parse(buf[0..n]) orelse error.NoInstall;
    }

    pub fn parse(text: []const u8) ?Install {
        var uid: ?u32 = null;
        var base: ?u32 = null;
        var lines = std.mem.tokenizeScalar(u8, text, '\n');
        while (lines.next()) |line| {
            const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
            const v = std.fmt.parseInt(u32, line[eq + 1 ..], 10) catch return null;
            if (std.mem.eql(u8, line[0..eq], "ZCORE_HOST_ID")) uid = v;
            if (std.mem.eql(u8, line[0..eq], "ZCORE_SUBID_BASE")) base = v;
        }
        return .{ .zcore_uid = uid orelse return null, .subid_base = base orelse return null };
    }

    /// The caller is the daemon's user and the identities asked for are the
    /// installed ones.
    pub fn check(inst: Install, zcore_host_id: u32, subid_base: u32) Error!void {
        if (l.getuid() != inst.zcore_uid) return error.NotDaemon;
        if (zcore_host_id != inst.zcore_uid or subid_base != inst.subid_base)
            return error.Mismatch;
    }

    /// `path` is the state root or lies beneath it on a component boundary. The
    /// caller has already refused a `..` component.
    pub fn underState(path: []const u8) Error!void {
        if (!std.mem.startsWith(u8, path, state_root)) return error.OutsideState;
        if (path.len != state_root.len and path[state_root.len] != '/')
            return error.OutsideState;
    }

    test "the environment file gives both identities or nothing" {
        const t = std.testing;
        const got = parse("ZCORE_SUBID_BASE=2147483648\nZCORE_HOST_ID=997\n").?;
        try t.expectEqual(@as(u32, 997), got.zcore_uid);
        try t.expectEqual(@as(u32, 2147483648), got.subid_base);
        try t.expect(parse("ZCORE_HOST_ID=997\n") == null);
        try t.expect(parse("ZCORE_HOST_ID=x\nZCORE_SUBID_BASE=1\n") == null);
    }

    test "a path is under the state root only on a component boundary (FV-02)" {
        const t = std.testing;
        try underState("/var/lib/zcore");
        try underState("/var/lib/zcore/cells/7");
        try t.expectError(error.OutsideState, underState("/var/lib/zcorex"));
        try t.expectError(error.OutsideState, underState("/srv/zcore"));
    }

    Call sites: main.zig run(), before the mode dispatch, `const inst = try
    caller.install();`; in build mode `try caller.check(inst, spec.zcore_host_id,
    spec.subid_base)` and `try caller.underState(spec.state_dir)` after decodeSpec;
    in capture_worker.run and restore_worker.run the same on the parsed arguments,
    with underState on blobs_root and cell_dir. The held tests, which run without a
    package, need the test-hook build option of 07-security TH-01 to supply an
    Install; that keeps the hook out of package builds, as BL-03 already requires.
Test        The two unit tests above, plus a held test that runs the built worker as a
            uid other than zcore and expects exit 70 with "NotDaemon".

------------------------------------------------------------------------------------
M2. An absent requester gives the wide behaviour, not the narrow one
------------------------------------------------------------------------------------
Where       src/worker/reqtree.zig:29 (returns no trees when requester is null)
            src/worker/reqtree.zig:33 (supplementary groups cleared only past line 29)
            src/worker/view.zig:55-67 (a path tree with no descriptor is bound, or
            overlaid, by name as cell 0, which is host zcore)
            src/worker/build_cell.zig:119 (step 1 skips requester trees only when a
            requester is present)
Rules       03-capabilities CA-06; 02-cells FV-04, FV-06, FV-07, CL-02.
Condition   A specification with path_ro or path_rw mounts and no requester. The trees
            are then reached with the daemon's own filesystem identity, not idmapped,
            a write tree is always an overlay whatever its owner (FV-07 not applied),
            and the worker's supplementary groups are inherited by the cell.
Intent      The default for an absent field is the narrow one. The comment says the
            branch is for the held-mode tests; nothing keeps it out of a package build.
Severity    Medium. A cell cannot reach it; the daemon's uid, or a daemon path that
            forgets the field (sub-cell, fork, rollback: checked in pass 2), can.
Fix         Refuse the combination outside test builds, and clear the groups always.

    pub fn open(spec: abi.BuildSpec) linux.Error!Trees {
        var trees: Trees = .{};
        try linux.raiseEffective(linux.cap_setuid | linux.cap_setgid | linux.cap_sys_admin);
        defer linux.clearEffective() catch {};
        errdefer trees.close();
        try linux.check(l.setgroups(0, undefined));
        const who = spec.requester orelse {
            if (!build_options.test_hooks and hasPathTree(spec)) return error.Perm;
            return trees;
        };
        ...
    }

    fn hasPathTree(spec: abi.BuildSpec) bool {
        for (spec.mounts) |m| if (m.kind == .path_ro or m.kind == .path_rw) return true;
        return false;
    }

Test        In spec_validate.zig style, a unit test that a specification with a path
            mount and no requester is refused when test hooks are off; and a held test
            that /proc/self/status of a cell built without a requester shows an empty
            Groups line.

------------------------------------------------------------------------------------
M3. Restore allocates a whole blob, sized by what the cell wrote
------------------------------------------------------------------------------------
Where       src/worker/blobs.zig:116-131 (read: lseek to end, gpa.alloc(size))
            src/worker/restore.zig:43 (manifest), :150-152 (each regular file)
Rules       07-security SG-05, SG-08; 01-overview EP-03; execution plan SC-03.
Condition   A rollback or a fork of a snapshot that holds a large file. The restore
            child, which runs outside the cell's cgroup, allocates the file's full
            size, hashes it, then writes it. The size is whatever the cell wrote
            before the snapshot.
Intent      A cell consumes at most its budgets; no allocation in the Core is sized by
            a field a cell controls.
Severity    Medium: it needs the requester to ask for a rollback or a fork.
Fix         Stream. Add to blobs.Store a copy that hashes while it writes and unlinks
            the output on a mismatch; keep read() for the manifest only, with a cap.

    /// Copies the blob named by `h` to `out_fd` in bounded pieces and confirms that
    /// the bytes copied hash to `h`. On a mismatch the caller removes the output.
    pub fn copyTo(self: *const Store, h: [hash_len]u8, out_fd: l.fd_t) Error!u64 {
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        const p = self.finalPath(&pbuf, h) catch return error.Io;
        const of = l.open(p.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0);
        if (l.errno(of) != .SUCCESS) return error.Io;
        const fd: l.fd_t = @intCast(of);
        defer _ = l.close(fd);
        var hasher = Sha256.init(.{});
        var buf: [64 * 1024]u8 = undefined;
        var total: u64 = 0;
        while (true) {
            const n = l.read(fd, &buf, buf.len);
            const e = l.errno(n);
            if (e == .INTR) continue;
            if (e != .SUCCESS) return error.Io;
            if (n == 0) break;
            hasher.update(buf[0..n]);
            if (!writeAll(out_fd, buf[0..n])) return error.Io;
            total += n;
        }
        var got: [hash_len]u8 = undefined;
        hasher.final(&got);
        if (!std.mem.eql(u8, &got, &h)) return error.Corrupt;
        return total;
    }

            restore.leaf then opens the target, calls copyTo, and on any error unlinks
            the name before returning. Store.read gains `if (size > manifest_max)
            return error.Io;` with manifest_max a named constant.
Test        blobs.zig: put a 1 MiB blob, copyTo a temporary, compare bytes; corrupt one
            byte of the stored file and expect error.Corrupt.

------------------------------------------------------------------------------------
L1. IOCTL_DEV is granted on all of /dev, not only on the terminal nodes
------------------------------------------------------------------------------------
Where       src/worker/view.zig:340; src/daemon/linux/landlock.zig:47
Rule        02-cells LL-05.
Condition   Always. The rule says IOCTL_DEV only on /dev/tty and /dev/pts; the code
            grants it beneath /dev, so also on null, zero, full, random, urandom.
Intent      Device ioctls reach only the cell's own terminals. The seccomp filter
            narrows ioctl to three commands today, so this is the second mechanism of
            ES-01 being wider than stated, not an open path.
Fix         view.zig: grant `read | WRITE_FILE` on /dev, then `dev` on /dev/tty and
            /dev/pts by two further allowPath calls.
Test        Held test: with the filter's ioctl rule lifted in the test body, an
            RNDGETENTCNT ioctl on /dev/urandom fails with EACCES.

------------------------------------------------------------------------------------
L2. /dev/shm is mounted without noexec
------------------------------------------------------------------------------------
Where       src/worker/view.zig:220-223
Rule        02-cells sec. 5 (the /dev row: nosuid, noexec; shm as tmpfs), FV-03.
Condition   Always. Landlock grants no EXECUTE there, so execve is refused, but a
            file mapping with PROT_EXEC is not a Landlock right and noexec is what
            would refuse it.
Fix         Add linux.MS.NOEXEC to the flags at line 223.
Test        Held test: mmap of a file in /dev/shm with PROT_EXEC fails with EPERM.

------------------------------------------------------------------------------------
L3. The Landlock ABI is assumed, not asked
------------------------------------------------------------------------------------
Where       src/daemon/linux/landlock.zig:35, :89-98
Rules       02-cells LL-01, LL-07; 01-overview PA-02.
Condition   (a) ABI 5: create_ruleset is called with the ABI 6 scope bits and fails,
            so no cell builds. That is closed, but it is "Refuse", where LL-07 and
            PA-02 say "Degrade, recorded". (b) An ABI above 6 that adds a filesystem
            right: `all` is a constant, so the new right is not handled and is
            allowed everywhere, silently. LL-01 says every right of the running ABI.
Fix         Query the ABI once (landlock_create_ruleset with null, 0 and
            LANDLOCK_CREATE_RULESET_VERSION), drop the scopes below 6, and refuse an
            ABI the table does not know rather than run with unhandled rights.

    pub const known_abi = 6;

    pub fn abi() Error!u32 {
        const rc = l.syscall3(.landlock_create_ruleset, 0, 0, 1);
        if (l.errno(rc) != .SUCCESS) return error.Landlock;
        return @intCast(rc);
    }

    pub fn init() Error!Ruleset {
        const v = try abi();
        if (v < 5 or v > known_abi) return error.Landlock;
        var attr: ruleset_attr = .{
            .handled_access_fs = ACCESS_FS.all,
            .handled_access_net = ACCESS_NET.all,
            .scoped = if (v >= 6) SCOPE.all else 0,
        };
        const size: usize = if (v >= 6) @sizeOf(ruleset_attr) else 16;
        const rc = l.syscall3(.landlock_create_ruleset, @intFromPtr(&attr), size, 0);
        if (l.errno(rc) != .SUCCESS) return error.Landlock;
        return .{ .fd = @intCast(rc) };
    }

            Refusing an unknown higher ABI is the strict reading of LL-01. If that is
            too strict for a rolling kernel, mask `all` to the known rights and record
            a degrade; either way the choice becomes explicit.
Test        Unit test: abi() is at least 5 on the build host; init() succeeds exactly
            when 5 <= abi() <= known_abi.

------------------------------------------------------------------------------------
L4. The io controller is never enabled
------------------------------------------------------------------------------------
Where       src/daemon/linux/cgroup.zig:21, :99-105
Rules       02-cells CG-03 ("enables cpu, memory, io and pids"); 01-overview PA-03.
Condition   Always. The comment says io joins when its budget is enforced. No limit of
            a cell bounds its block I/O. The overview's claim of an io slice has no
            code behind it.
Fix         Either enable it and write io.max from a profile field, or strike io from
            CG-03 and the overview and add a stated limit in 07-security sec. 7.
Test        None exists; with the first choice, a held test that io.max of
            cells/<id>/ holds the profile's value before the first process enters.

------------------------------------------------------------------------------------
L5. A failed kill, freeze or swap limit is swallowed
------------------------------------------------------------------------------------
Where       src/daemon/linux/cgroup.zig:172 (memory.swap.max), :182 (cgroup.kill),
            :194-196 (cgroup.freeze), :253 (reap)
Rules       01-overview EP-01; 02-cells BE-01, sec. 8 (swap 0).
Condition   The write fails for a reason other than the file being absent. kill()
            then returns as if the cell were stopped and marks it killed.
Fix         Return the error from kill and freeze; treat only ENOENT of
            memory.swap.max as the documented case. The caller of kill decides between
            a retry and a halt.
Test        Unit test with a subtree path that does not exist: kill returns an error.

------------------------------------------------------------------------------------
L6. A cell's namespaces are entered by number, and "init" is the lowest number
------------------------------------------------------------------------------------
Where       src/daemon/linux/cgroup.zig:225-249 (initPid)
            src/daemon/linux/nsrevoke.zig:26-50 (enterView), :45, :113, :139-149
            src/worker/main.zig:94-98 (revoke), src/worker/execprobe.zig:37-53
Rules       03-capabilities RV-01, RV-03; 07-security BD-03; the question "on the
            object the kernel will use rather than a name for it".
Condition   (a) Process numbers wrap, so the lowest number in cgroup.procs need not be
            process 1 of the cell; any member works for the namespaces, but (b)
            between the read and the open of /proc/<pid>/ns the process may have
            exited and the number been taken by a process of another cell. The guard
            refuses only a target in the host's own user namespace. A revocation
            would then detach a mount in the wrong cell and report success.
Intent      The effect of a revocation is applied in the holder's namespaces.
Fix         Hold the object. At cell start the daemon opens a pidfd of the cell's
            process 1 (it is the only process then, so the number cannot have been
            reused) and keeps it with the cell. The worker's revoke and execprobe
            modes take that descriptor and call setns(pidfd, CLONE_NEWUSER |
            CLONE_NEWNS), which Linux has had since 5.8, and openat of the root
            through /proc/self/fd/<pidfd> is replaced by an O_PATH root opened at the
            same time. relaysock already keeps namespace handles; do the same here.
Test        Held test: start two cells, end the first, pass its recorded number to the
            revoke mode, expect a refusal and the second cell's mounts unchanged.

------------------------------------------------------------------------------------
L7. Runtime sources and the cell socket are checked by name, then mounted by name
------------------------------------------------------------------------------------
Where       src/worker/build_cell.zig:115-124 (open with no symlinks, close)
            src/worker/view.zig:146-153 (bindReadOnly by path), :90-99 (bindCellSock,
            not resolved in step 1 at all), :295-304
Rule        02-cells FV-04 ("open, ownership and mount all act on that one
            descriptor"), step 1.
Condition   Always for runtime_ro mounts, for path mounts without a requester, and for
            the cell socket. The descriptor of step 1 is closed and the mount resolves
            the path again. The sources are root-owned or the daemon's, so the window
            needs a host writer; the gap is between the rule and the code.
Fix         Keep the O_PATH descriptor from step 1 in the Trees table and mount from
            /proc/self/fd/<n>, or use open_tree on it as step 1a does.
Test        Unit test of a helper that returns the descriptor; the mount itself is
            held-mode.

------------------------------------------------------------------------------------
L8. nftadd passes its address arguments to nft without parsing them
------------------------------------------------------------------------------------
Where       src/worker/nftadd.zig:34 (cap_sys_admin raised), :42-58
Rules       06-network NF-05; execution plan SC-05; 01-overview OV-03.
Condition   The mode raises a host capability and builds an nft expression from
            argument text. The comment says the text is the daemon's; the worker does
            not check that each argument is an address.
Fix         Parse each argument as an IPv4 or IPv6 literal (abi has net_host.zig) and
            refuse the call otherwise; refuse index above 63.
Test        Unit test: "192.0.2.1" and "2001:db8::1" pass; "192.0.2.4 }" and an empty
            string are refused.

------------------------------------------------------------------------------------
L9. The socket rule compares the family only
------------------------------------------------------------------------------------
Where       src/worker/filter.zig:125-128
Rule        07-security SL-03 ("so that a cell cannot load or reach the code of other
            families"); 02-cells sec. 7.
Condition   Always. Type and protocol are free, so a cell can ask for transport
            protocols under AF_INET and AF_INET6 other than TCP and UDP, which the
            kernel may load on demand. The network rules still hold (no route, or the
            filter chain rejects); what is wider than the rule's stated purpose is the
            kernel code a cell can reach. The existing test passes because it tries
            other families only.
Fix         Compare type and protocol as well.

    seccomp.zig, in Filter:

        pub const Cmp = struct { arg: u32, mask: u64, value: u64 };

        /// Allows `nr` only when every comparison holds.
        pub fn allowIfAll(f: *Filter, nr: usize, cmps: []const Cmp) Error!void {
            var buf: [6]c.struct_scmp_arg_cmp = undefined;
            if (cmps.len > buf.len) return error.Seccomp;
            for (cmps, 0..) |x, i| buf[i] = .{
                .arg = x.arg,
                .op = SCMP_CMP_MASKED_EQ,
                .datum_a = x.mask,
                .datum_b = x.value,
            };
            const n: c_uint = @intCast(cmps.len);
            if (c.seccomp_rule_add_array(f.ctx, SCMP_ACT_ALLOW, @intCast(nr), n, &buf) != 0)
                return error.Seccomp;
        }

    filter.zig, replacing lines 125-127:

        // The type without SOCK_NONBLOCK and SOCK_CLOEXEC; protocol 0 or the type's own.
        const type_mask: u64 = 0xffffffff & ~@as(u64, l.SOCK.NONBLOCK | l.SOCK.CLOEXEC);
        const inet = [_][2]u32{
            .{ l.SOCK.STREAM, 0 }, .{ l.SOCK.STREAM, l.IPPROTO.TCP },
            .{ l.SOCK.DGRAM, 0 },  .{ l.SOCK.DGRAM, l.IPPROTO.UDP },
        };
        inline for ([_]u32{ l.AF.INET, l.AF.INET6 }) |fam| inline for (inet) |tp| {
            try f.allowIfAll(nr("socket"), &.{
                .{ .arg = 0, .mask = 0xffffffff, .value = fam },
                .{ .arg = 1, .mask = type_mask, .value = tp[0] },
                .{ .arg = 2, .mask = 0xffffffff, .value = tp[1] },
            });
        };
        inline for ([_]u32{ l.SOCK.STREAM, l.SOCK.DGRAM, l.SOCK.SEQPACKET }) |ty| {
            try f.allowIfAll(nr("socket"), &.{
                .{ .arg = 0, .mask = 0xffffffff, .value = l.AF.UNIX },
                .{ .arg = 1, .mask = type_mask, .value = ty },
            });
        }

Test        Added to familyProbe in filter.zig:

        if (l.errno(l.socket(l.AF.INET, l.SOCK.STREAM, 132)) != .PERM) bad |= 0x10;
        if (l.errno(l.socket(l.AF.INET, l.SOCK.RAW, 0)) != .PERM) bad |= 0x20;
        const nb = l.SOCK.STREAM | l.SOCK.NONBLOCK | l.SOCK.CLOEXEC;
        if (l.errno(l.socket(l.AF.INET, nb, 0)) != .SUCCESS) bad |= 0x40;

------------------------------------------------------------------------------------
L10. The cell's /proc shows host-wide files, and process 1 shows a host path
------------------------------------------------------------------------------------
Where       src/worker/view.zig:236-241; src/worker/main.zig:64-66 (argument vector
            `<id> <cgroup_path>` stays as process 1's command line)
Rules       07-security SG-04; 02-cells FV-02 (host paths not named in the cell);
            the cgroup namespace of step 2.
Condition   Always. The proc instance is mounted without subset=pid, so the files that
            are not per process (kernel command line, load, disk and interrupt
            statistics, module list) are the host's. Process 1 is the worker, and its
            command line, which any process of the cell can read, holds the cell's
            cgroup path on the host. The second point should be confirmed on the
            target kernel; it follows from the mode of /proc/<pid>/cmdline.
Fix         Mount proc with "subset=pid" (data argument of the mount at line 240) and
            see what the matrix shows agents need; pass the cgroup as an inherited
            descriptor number instead of a path.
Cost        Tools that read /proc/meminfo or /proc/cpuinfo see nothing; that is a
            compatibility decision for the owner.
Test        Held test: opening /proc/cmdline in a cell fails; /proc/1/cmdline holds no
            "/sys/fs/cgroup".

------------------------------------------------------------------------------------
L11. A renamed blob is not made durable
------------------------------------------------------------------------------------
Where       src/worker/blobs.zig:149-162
Rules       04-ledger LB-02, LB-03; STANDARD ZC-05.
Condition   A crash after the rename and after the daemon has synced the entry that
            names the blob. The file's bytes were synced; the directory entry was
            not, so the name can be gone after recovery while the entry stands.
Fix         After the rename, open the two-hex directory and fdatasync it; after
            makePrefix created it, sync the root once.
Test        Not observable in a unit test; a fault-injection hook (TH-01) between the
            rename and the sync, in the matrix.

------------------------------------------------------------------------------------
L12. The capture walk opens what a name pointed to at stat time
------------------------------------------------------------------------------------
Where       src/worker/capture.zig:101-118, :135-141
Rule        05-snapshots SN-02; "on the object, not a name".
Condition   Only if a capture ever runs while the cell is not frozen and not ended.
            Between statx and openat the name can become a FIFO, and the open has no
            O_NONBLOCK, so the walk blocks until a deadline cuts it. If pass 2 shows
            every capture is frozen or post-mortem this is hardening only.
Fix         Open first with O_RDONLY | O_NOFOLLOW | O_NONBLOCK, then statx the
            descriptor and branch on its type.
Test        Unit test: a FIFO in a temporary tree is recorded as kind fifo and the
            walk returns.


====================================================================================
3. QUESTIONS THE CODE OF THIS PASS DID NOT SETTLE
====================================================================================

Q1  build_cell.zig:29, :308-318. The child reports a failed build with exit status
    50 and a failed server check with 52. A command of a cell can exit with the same
    numbers. Does the daemon tell "build:<step>" from "exit:50" by anything else
    (CL-05)? Settled by src/daemon/endcause.zig and the monitor, pass 2.

Q2  build_cell.zig:297-306. Step 7 keeps descriptors 0, 1 and 2 as the worker
    received them, and the command inherits them. 07-security SL-01 says no
    descriptor of a host terminal enters a cell, and EP-05 bounds log lines. What
    does the daemon put on 0, 1 and 2 of the worker, and can cell output reach the
    daemon's own log stream? Settled by src/daemon/spawn.zig.

Q3  reqtree.zig:29. Does every daemon path that builds a cell (run, sub-cell, fork,
    rollback, recovery) set the requester? Settled by spawn.zig, subspawn.zig,
    fork.zig, rollback.zig.

Q4  capture.zig:80. What does the daemon write when a capture child exits non-zero,
    and does the cell go on? This decides H1.

Q5  restore.zig:143, :152. Entry modes from the manifest are used unmasked. SN-03
    says no set-user-ID, set-group-ID or sticky bit is recorded. Does the manifest
    reader refuse them? Settled by src/lib/abi/manifest.zig. If not, mask with 0o777
    here.

Q6  seccomp.zig:57-66. The x32 entry point shares the x86-64 architecture token.
    The filter relies on the library's handling of the x32 bit. A unit test in
    filter.zig that makes one call with the bit set and expects a kill or EPERM would
    record the behaviour in src rather than only in the excluded catalogue.

Q7  landlock.zig. Does the daemon ask the Landlock ABI at start and refuse below 5
    (PA-02)? If so L3 (a) is partly covered there. Settled by serverstart.zig.

Q8  server_cell.zig:35-41. The marker is created in a directory the server cell can
    write a socket into. Landlock grants MAKE_SOCK and read only, so the cell cannot
    place a FIFO or a link under the marker's name. Confirm the directory's owner and
    mode from the daemon side (pass 3, gatewaystart.zig).


====================================================================================
4. RULES AGAINST CODE AND TESTS
====================================================================================

Rules with no enforcing code in the worker or linux module
  CB-03   "forwards SIGTERM and SIGINT to the command". runCommand
          (build_cell.zig:258-291) installs no handler; the comment defers it.
  Step 11 "Report ready on the status channel" and the pseudo-terminal of SL-01. The
          worker has no status channel; readiness is implied by the listener arriving
          on the return channel. No pty is opened in the worker.
  CB-05   "Every step is a function that calls only linux wrappers." build_cell.zig
          calls pipe2, fork, execve, sendmsg, fcntl and waitpid directly.
  CG-03   io controller (L4).
  LL-05   IOCTL_DEV placement (L1).
  LL-07   The recorded degrade for ABI 5 (L3).
  FV-04   One descriptor for check and mount of a runtime source (L7).
  OV-03   Holds for form. Does not hold for identity (M1).
  EX-02, EX-03 are declared unbuilt in 03-capabilities sec. 9 and are not counted.

Rules with code and no unit test in src (integration suites not read)
  Steps 3, 7, 8: parentMaps, closeAllBut, the order of the privilege drop.
  LL-01 to LL-06: applyLandlock has no test; only the pure path helpers of view.zig do.
  Sec. 7 rows clone, clone3, seccomp, personality, mknod: the filter has unit tests
  for ioctl and for families only.
  CA-06, FV-06, FV-07: openTreeAs, idmapMount, the `writable` decision.
  RV-01 kernel effect and its guard: nsrevoke.zig has no test.
  SN-01 to SN-03: the capture walk (the file says so itself); restore.place and
  removeTree likewise.
  SF-05 hand-off: sendListener and recvListener are exercised only through the
  filter tests.
  spec_validate.zig is well covered for form.

Tests that pass for a reason other than the rule holding
  filter.zig:222, :244, :262. Each returns SkipZigTest when the library lacks the
  wait-killable receive. A skipped test is green in `zig build ci`. On a runner with
  an older libseccomp SF-04, SL-03 and LX-08 are then unverified and nothing fails.
  Make the skip a failure when a CI variable is set.
  linux.zig:391 "reference the module" asserts nothing.
  server_cell.zig:118, :130 check that a file exists, not that a failed check ends
  the worker with status 52 before step 2.
  filter.zig familyProbe passes with any type and protocol under an allowed family
  (L9).


====================================================================================
5. CRYPTOGRAPHY IN THIS PASS
====================================================================================

Only hashing falls here; seals and the chain are pass 2.

  Server cell (SV-03). Both files are hashed through the descriptors the cell will
  use, after a seek to 0, and compared in constant time. The descriptor is the
  object, so the check and the use agree. A read error is a mismatch. Sound.

  Exec probe (EX-06, LX-10). SHA-256 of the file as the probe opened it. What it
  proves: the bytes at that path at that moment. What it does not: that the kernel
  ran those bytes. That is the declared limit SL-06 and the code is at the declared
  width. The argument digest is computed in the probe; its keying is the daemon's.

  Blob store (LB-01, LB-02). A blob is named by SHA-256 of bytes read back from the
  synced temporary, so a name always matches its content at write time. An existing
  name is trusted without a second hash (has(), line 56); read() does rehash. Before
  the format is frozen: decide whether `has` should be a size-and-hash check on the
  restore and replay paths, and add the directory sync of L11, otherwise "the blob
  store and the streams together are the ledger" does not survive a crash.

  No domain separation is used or needed for plain content addressing. A manifest
  and a file with equal bytes share a name; that is harmless only as long as no entry
  type is inferred from the blob, which pass 2 checks.


====================================================================================
6. DESIGN FLAWS NO SINGLE LINE SHOWS
====================================================================================

D1  The privilege sits in an executable whose caller is not authenticated and whose
    inputs name host identities. The daemon is described as holding nothing, yet its
    uid, and its whole group, can obtain any identifier map.
    Fix   M1 (a) to (d). The complete form is: the worker derives every identity it
          maps from root-owned files and from SO_PEERCRED of a socket it is handed,
          and takes from the daemon only what a compromised daemon could not turn
          into reach (mount targets, the profile-derived view).
    Cost  A second group and a migration for existing installs; the held tests need
          a hook for the install file; passing the client socket to the worker ties
          a build to a live connection, so sub-cells, fork and rollback need the
          requester's credentials kept another way (a pidfd-bound token or a
          re-check by uid in a root-owned table). Roughly one increment.

D2  The writable layers, the blob store and the ledger share /var/lib/zcore with no
    quota. A cell that fills its overlay fills the file system the ledger appends
    to, and a failed append is a Halt (01-overview sec. 5). 07-security sec. 1
    declares file-system space as "reduced, not eliminated"; EP-03 says a halt
    reachable from a cell is a defect of the highest severity. The two statements
    meet here and the code sides with neither.
    Fix   Put cells/ on a file system or project quota of its own, sized per cell
          from a profile field, and reserve space for the ledger.
    Cost  A packaging change and a new profile field; on ext4 without project quota
          a loop file or a tmpfs per cell.

D3  Kernel objects are named by number across time: pid for revoke and for the
    probe, "lowest pid" for init. relaysock already shows the better pattern
    (handles captured at start). Fix and cost in L6: one descriptor per cell.

D4  Work caused by a cell and paid by the host. The probe's cost is declared
    (SL-15). The capture walk (manifest held in memory, one entry per file, no cap on
    entries), the copy back end (every changed file duplicated into the blob store),
    and restore (M3) are not declared and run in the daemon's cgroup.
    Fix   Run capture and restore children in a leaf under the cell's own cgroup
          (cells/<id>/capture/), so the cell's memory limit bounds them, and cap
          entries per capture with the overrun recorded.
    Cost  A frozen cgroup cannot run the walk, so the leaf must sit beside proc/ and
          the freeze must target proc/ and sub/ only. That changes Cell.freeze.

D5  Fail-closed is applied to the record as well as to the boundary (H1). A refusal
    to capture protects nothing; it removes evidence. The rule to add: a record
    operation that cannot complete is itself an entry and stops the cell.


====================================================================================
7. PROPERTY TESTS
====================================================================================

The three invariants most worth generated input in this pass

  P1  Specification validator. Input: random mount lists (kind, source, target built
      from a small alphabet of components including "", ".", "..", "a", "a/b",
      trailing slashes, doubled slashes). Invariant: if validate accepts, then every
      target is absolute, no path holds a ".." component, no two targets are equal,
      none is a prefix of another on a component boundary, and exactly the kinds
      with a source have one. Also: decodeSpec(encodeSpec(s)) validates iff s does.

  P2  Exec probe path classifier. Input: random byte strings biased to "/proc/",
      "self", "thread-self", "fd/", digits, "..", "/". Invariant: callerProc returns
      non-null only for exactly "/proc/self/exe", "/proc/thread-self/exe" or
      "/proc/(self|thread-self)/fd/<1 to 10 digits>", and the returned slice holds
      no "/" other than the one after "fd".

  P3  Capture and restore round trip. Input: random trees (depth up to 400, names of
      1 to 255 bytes without "/" and NUL, kinds file, dir, symlink, fifo, modes
      0 to 0o777). Invariant: capture then restore into an empty directory then
      capture again gives the same manifest hash; no path of the restored tree lies
      outside its root. This is the test that would have shown H1.

Harness for P1, in the style of spec_validate.zig (append to that file):

    const parts = [_][]const u8{ "", ".", "..", "a", "b", "a/b", "usr", "tmp" };

    fn genPath(r: std.Random, buf: []u8) []const u8 {
        var n: usize = 0;
        if (r.boolean()) {
            buf[n] = '/';
            n += 1;
        }
        const count = r.uintLessThan(usize, 4);
        for (0..count) |i| {
            const p = parts[r.uintLessThan(usize, parts.len)];
            if (i != 0) {
                buf[n] = '/';
                n += 1;
            }
            @memcpy(buf[n .. n + p.len], p);
            n += p.len;
        }
        return buf[0..n];
    }

    fn holds(mounts: []const Mount) bool {
        var view = false;
        for (mounts, 0..) |m, i| {
            if (m.target.len == 0 or m.target[0] != '/' or hasDotDot(m.target)) return false;
            for (mounts[0..i]) |p| {
                if (std.mem.eql(u8, p.target, m.target)) return false;
                if (isPathPrefix(p.target, m.target) or isPathPrefix(m.target, p.target))
                    return false;
            }
            const has_source = m.kind != .scratch and m.kind != .server_sock;
            if (has_source and (m.source.len == 0 or m.source[0] != '/')) return false;
            if (has_source and hasDotDot(m.source)) return false;
            if (m.kind == .scratch and m.source.len != 0) return false;
            if (m.kind == .runtime_ro) view = true;
        }
        return view;
    }

    test "a specification validates only when its mounts hold the view rules (FV-01)" {
        var prng = std.Random.DefaultPrng.init(0x7a65_7468);
        const r = prng.random();
        const kinds = [_]abi.MountKind{ .runtime_ro, .path_ro, .path_rw, .scratch };
        var accepted: usize = 0;
        for (0..20_000) |_| {
            var store: [4][2][64]u8 = undefined;
            var mounts: [4]Mount = undefined;
            const n = 1 + r.uintLessThan(usize, 4);
            for (0..n) |i| mounts[i] = .{
                .kind = kinds[r.uintLessThan(usize, kinds.len)],
                .source = genPath(r, &store[i][0]),
                .target = genPath(r, &store[i][1]),
            };
            const spec: BuildSpec = .{
                .identity = .{ .host = 1, .id = 1, .parent = 0, .profile = @splat(0) },
                .zcore_host_id = 900,
                .subid_base = 165536,
                .mounts = mounts[0..n],
                .hostname = "cell-1",
                .net = false,
                .agent_sandbox = false,
            };
            const ok = if (validate(spec)) |_| true else |_| false;
            if (ok) accepted += 1;
            try std.testing.expect(!ok or holds(mounts[0..n]));
        }
        try std.testing.expect(accepted > 0);
    }

    Two things this harness will surface on its first run, both worth a decision:
    a target of "/" passes validate when it is the only mount (nothing is nested in
    it), which would bind a source over the whole root of the view; and a target
    with an empty or "." component ("/a//b", "/a/./b") is accepted and compared as a
    different string from "/a/b". Both are reachable only from the daemon's side.
    Normalising targets in validate, and refusing "/" and the fixed names the worker
    mounts itself (/proc, /dev, /etc, /run/zcore), closes them.


END OF PASS 1


