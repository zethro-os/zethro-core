ZETHRO CORE VERIFICATION AUDIT
PASS 2 OF 3: THE DAEMON AND THE PROTOCOL
Tree: zethro-os/zethro-core, main, head dd086bc

Coverage of this pass, stated exactly
  Rules read: docs/spec 04 in full; 05 and 09 by every numbered rule row.
  Read line by line:
    src/daemon: spawn.zig, endcause.zig, capture_spawn.zig (to line 260), monitor.zig,
    subspawn.zig, spawncheck.zig (to line 215), caps.zig, cellsock.zig (to line 295),
    stream.zig, ledger.zig (lines 30 to 330), keys.zig, fork.zig (lines 28 to 205),
    snap.zig, rollback.zig, mergeop.zig, denyrate.zig, execrecord.zig (lines 150 to
    230), control.zig (framing and send paths).
    src/lib/abi: capability.zig (attenuation), ledger_seal.zig (to line 150),
    ledger_check.zig. src/lib: ledger_verify.zig, mergeapply.zig.
  Searched, not read through: main.zig, serverstart.zig, denials.zig, revoke.zig,
    ctlops.zig, recover.zig, abi/manifest.zig, abi/wire.zig, the profile validator.
  Not read: subcells.zig, subwire.zig, readops.zig, incarnations.zig, denylog.zig,
    denyset.zig, epollset.zig, procstatus.zig, trace.zig, render.zig,
    profile_caps.zig, config.zig; src/lib: client.zig, lib.zig, c_api.zig,
    ledger_dump.zig, mdiff.zig, merge.zig, mergeclient.zig, results.zig, source.zig;
    abi: cap_wire, ledger_wire, exec_entry, sys_deny, run_wire, spec_wire, profile*;
    all of src/zc; tests/reference.
  tests/held does not exist in the tree. The held tests are tests/cell/held.zig, which
  is inside the directory you excluded, so they were not read.
  The parts of the daemon that belong to pass 3 (relay, resolver, TLS, secrets,
  gateway) are left for it.
Nothing was compiled or run. A finding about a file in the "not read" list would be a
guess, so there is none; that half of the daemon is unaudited, not clean.

Severity scale as given. One refinement I applied and state openly: a record rule
(SG-07) counts as a containment rule when what goes unrecorded is an effect that
happened. When what is lost is the detail of a refused attempt whose count survives,
it is Low.


====================================================================================
1. THE TRUST MODEL AS IMPLEMENTED
====================================================================================

  The daemon is one process and one loop. During a run it serves the whole tree of
  cells in a single poll loop; between runs it blocks in accept on the daemon socket
  and then in a read of the request. Every decision is taken in that process:
  capability lookup by handle in the table of the cell whose socket accepted
  (cellsock.checkpoint), the spawn checks in a fixed order without effects
  (spawncheck), attenuation by pure functions in abi. That core is sound. The
  per-cell socket checks SO_PEERCRED against the cell's one host uid; control
  operations that change a cell check the requester's uid; fork and merge read the
  requester from the cell's own cell.request entry.

  What the daemon trusts without checking
    The ledger write. An append or a sync that fails is a log line, and the daemon
    goes on (H2). So the record is trusted to have been written.
    The capture. A capture that fails is a log line, and the cell ends as usual (H1).
    The disk on recovery: seals are matched by their fields, not verified by their
    signatures; a seed that cannot be read is replaced by a new one.
    Its clients on the daemon socket: a read with no time limit.

  What the ledger proves to a holder of the public keys only
    That each sealed segment is the sequence of entries the key holder sealed, in
    order, and that each cell seal known to the host stream is present. Not that
    the ledger is complete to the present (no anchor outside the files), not
    anything about the unsealed tail (declared), and, because of H2, not that every
    crossing the daemon allowed has an entry.

The three weakest points

  A. The ledger fails open. The specification makes a failed append a halt; the code
     makes it a warning. The writable layers of cells share the file system with
     the ledger and have no quota, so the condition is one a cell can bring about.
     After that point the daemon keeps serving and nothing is recorded.

  B. The capture is treated as optional. A cell picks a shape the walk refuses, the
     capture fails, and the cell's file state has no entry; a rollback then wipes
     the layer the capture was meant to preserve.

  C. One blocking loop with unbounded waits at its edges: the request read on the
     daemon socket, the merge conversation, the wait for the nftadd child, the
     captures of snap and rollback. Some are declared (DL-22). The socket reads are
     not, and any user of zc can hold them.


====================================================================================
2. FINDINGS
====================================================================================

------------------------------------------------------------------------------------
H1 (confirmed; provisional in pass 1). A failed capture leaves no entry
------------------------------------------------------------------------------------
Where       src/daemon/capture_spawn.zig:50-60 (record: `.failed` prints a line)
            src/daemon/capture_spawn.zig:201-205 (non-zero exit is `.failed`)
            src/daemon/rollback.zig:41 (result of the pre-rollback capture dropped,
            then materialize resets the upper directories)
            src/daemon/snap.zig:79-83 (a failed snap is refused with no entry)
            src/worker/capture.zig:29, :80 (the shape a cell can choose)
Rules       05-snapshots SN-04, RB-01; 04-ledger LX-01, LX-02, LB-03; SG-07.
Condition   The capture child exits non-zero. A cell brings that about with a
            directory chain deeper than 256 in any writable tree. At the cell's end
            there is then a cell.end and no file.capture and nothing that says one
            was attempted. On a rollback the state the cell left is erased after the
            failed capture.
Intent      A file a cell wrote at a capture point can be recovered from the ledger;
            the ledger records the request, the capture and the restart.
Fix         (a) Record the failure as an entry and make it visible in the end:

    pub fn record(ledger: *Ledger, id: u64, outcome: Outcome) bool {
        const none = std.mem.zeroes([abi.entry_hash_len]u8);
        switch (outcome) {
            .done => |res| ledger.captured(id, res.manifest_hash, res.dirs, res.files, res.bytes),
            .failed => ledger.appendCell(id, .file_capture, .failed, none, "capture failed"),
            .truncated => {
                ledger.appendCell(id, .file_capture, .failed, none, "capture cut off");
                return true;
            },
        }
        return false;
    }

            (b) rollback.perform returns false when the capture before it did not
            succeed, so nothing is erased without its record.
            (c) Remove the depth bound from the walk (pass 1, H1).
Test        A unit test of record with a sink that counts entries: `.failed` yields
            one file.capture with outcome failed. A stack test that a rollback after
            a failed capture is refused and the upper directory is unchanged.

------------------------------------------------------------------------------------
H2. A ledger append or sync that fails does not halt and does not fail the request
------------------------------------------------------------------------------------
Where       src/daemon/ledger.zig:199-205 (record: `catch |err| return warn(...)`)
            src/daemon/ledger.zig:389-391 (warn is a print)
            src/daemon/ledger.zig:49-57, :144, :168, :181 and every `if (!self.live)`
            (no host stream: the daemon runs and prints lines instead of entries)
            src/daemon/main.zig:138-144 (no keys: has_keys false, nothing is sealed)
            No function in src/daemon halts; the only callers that look at the
            result are execrecord.zig:221-229 and gatewayreport.zig:64-68.
Rules       01-overview sec. 5 ("Ledger append or sync fails: Halt"), OV-12, EP-01;
            02-cells CL-06; 04-ledger LE-05, LX-01, LS-02; SG-07.
Condition   Any write or fdatasync error on a stream (no space, I/O error), or a
            ledger directory or key directory unusable at start. Exec and model
            calls fail closed. Everything else proceeds with no entry: cell.request,
            cell.start, cap.grant, cap.revoke, spawn.request, budget.alloc,
            secret.deliver, net.connect, sys.deny, file.capture, cell.end. With no
            keys the daemon runs and seals nothing, so nothing it writes is signed.
            A cell reaches the first condition by filling a writable tree: the upper
            directories and the ledger are on one file system with no quota
            (pass 1, D2).
Intent      An entry stands before its effect is acknowledged; a daemon that cannot
            write its ledger stops and freezes every cell.
Fix         Make the failure fatal in one place, and refuse to start without a host
            stream and keys. The halt must come with the quota of D2, or it turns a
            lost record into a halt a cell can cause (EP-03).

    ledger.zig:

    /// What the daemon does when its record cannot be written: set by `main`, it
    /// freezes every cell and does not return (01-overview sec. 5, Halt).
    on_halt: ?*const fn () noreturn = null,

    fn record(self: *Ledger, stream: *Stream, entry: abi.LedgerEntry, what: []const u8, is_cell: bool) void {
        const was_empty = stream.isEmpty();
        _ = stream.append(self.gpa, entry) catch |err| self.halt(what, err);
        self.last_ok = true;
        if (was_empty) stream.first_ms = clock.monoMs();
        if (stream.full()) self.sealRoll(stream, is_cell);
    }

    fn halt(self: *Ledger, what: []const u8, err: anyerror) noreturn {
        std.debug.print("zcored: error: ledger {s}: {s}; halting\n", .{ what, @errorName(err) });
        if (self.on_halt) |f| f();
        std.process.exit(74);
    }

    main.zig, where the ledger is made: return an error instead of a ledger that is
    not live or has no keys, and exit non-zero with one line naming the directory.
    The `if (!self.live)` branches then go; they exist for the held tests and belong
    behind the test-hook option (TH-01).
    sealMirror's `warn("seal", err)` and sealRoll's `warn("roll", err)` take the same
    route: a seal that cannot be written is a halt, not a warning.
Test        ledger_test.zig: open a ledger on a directory, replace the segment
            descriptor with one opened O_RDONLY, append, and expect the halt hook to
            have been called and no acknowledgement path taken. main: starting with
            an unwritable ledger directory exits non-zero.

------------------------------------------------------------------------------------
M4. A fork places a snapshot by position, not by tree
------------------------------------------------------------------------------------
Where       src/worker/restore.zig:93-117 (place: `upper/<item.section_index>`; the
            section's tree is never compared with the cell's own directories)
            src/daemon/fork.zig:71-75, src/daemon/rollback.zig:62-78
            src/daemon/capture_spawn.zig:66-77 (index n counts the overlay mounts of
            the profile at hand)
Rules       05-snapshots FK-02 (unchanged or narrowed), FK-03; 03-capabilities AT-01;
            02-cells FV-01.
Condition   A fork whose profile has fewer or differently ordered write trees than
            its source. Index n of the source's manifest is then another tree in the
            fork. What the source wrote under a tree the fork was not given appears
            in the fork under a tree it was given; a later merge of the fork would
            offer those files for the wrong host tree.
Intent      A fork's rights are the source's or narrower, and its file state is the
            snapshot's for the trees it holds.
Severity    Medium: it needs fork rights, which are the requester's.
Fix         Map by tree. restore.run already receives `dirs` with index and tree.

    /// The directory of this cell that holds `tree`, or null when the cell has no
    /// such tree (a narrowed fork): the section is then left out.
    fn dirFor(dirs: []const Dir, tree: []const u8) ?u32 {
        for (dirs) |d| if (std.mem.eql(u8, d.tree, tree)) return d.index;
        return null;
    }

            and in the loop of run: `const n = dirFor(dirs, item.tree) orelse
            continue;` with place taking `n` in place of item.section_index.
Test        restore.zig:

    test "a section goes to the directory of its tree, or nowhere (FK-02)" {
        const dirs = [_]Dir{ .{ .index = 0, .tree = "/srv/b" }, .{ .index = 1, .tree = "/tmp" } };
        try std.testing.expectEqual(@as(?u32, 0), dirFor(&dirs, "/srv/b"));
        try std.testing.expectEqual(@as(?u32, 1), dirFor(&dirs, "/tmp"));
        try std.testing.expectEqual(@as(?u32, null), dirFor(&dirs, "/srv/a"));
    }

------------------------------------------------------------------------------------
M5. The daemon socket is read with no time limit
------------------------------------------------------------------------------------
Where       src/daemon/main.zig:116 (accept), :158 and :302 (the request is read)
            src/daemon/control.zig:147-160 (recvFrame: blocking readExact)
            src/daemon/mergeop.zig:167-186, :196-200 (three blocking reads in the
            merge conversation)
Rules       07-security SG-05; 01-overview EP-03 in spirit; 02-cells DL-31.
Condition   Between runs, a client connects and sends nothing, or sends a length and
            no body, or starts a merge and stops answering. The accept loop is then
            held and no other request is served. Only a send has a bound (sendWhole).
Severity    Medium: any user who may open the socket, not a cell.
Fix         Bound every read on that socket.

    /// A client that does not send within `secs` is dropped (SG-05).
    pub fn boundReads(client: l.fd_t, secs: i64) void {
        const tv = l.timeval{ .sec = secs, .usec = 0 };
        _ = l.setsockopt(client, l.SOL.SOCKET, l.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(l.timeval));
    }

            Call it once after accept4 in main.zig with 5 s, and before the merge
            conversation with the time an owner may take to approve (minutes, a
            named constant). readExact already returns `.short` on an error, which
            EAGAIN from the timeout is.
Test        control.zig: a socket pair, boundReads(1), no write; recvFrame returns
            an error within 2 s.

------------------------------------------------------------------------------------
M6. The daemon reads a whole manifest into memory
------------------------------------------------------------------------------------
Where       src/daemon/mergeop.zig:146-158 (readBlob: lseek to end, alloc, read)
Rules       SG-05; execution plan SC-03 (sizes of blobs).
Condition   A merge of a cell that wrote very many files. The manifest grows with
            the number of entries, which the cell chooses; the allocation is in the
            daemon itself, not in a child.
Severity    Medium: needs the requester's merge. Same class as pass 1, M3.
Fix         Cap the manifest (a named constant, for example 64 MiB) and refuse the
            merge above it with an entry; better, stream it with the Reader over a
            mapped file. The same cap belongs in the worker's Store.read.
Test        mergeop: a blob above the cap is refused and the answer names the size.

------------------------------------------------------------------------------------
L13. A secret is sent before its entry, and a refused request has none
------------------------------------------------------------------------------------
Where       src/daemon/cellsock.zig:141-143 (send, then secret.deliver)
            src/daemon/cellsock.zig:201-205 (deny and not_found answer with no entry)
Rules       04-ledger LE-05, LX-02; 01-overview OV-12.
Condition   Always: the descriptor leaves first. A request on a missing, revoked or
            wrong-type handle is answered and not recorded.
Fix         Append first and send only when the append stood (the pattern of
            execrecord.zig:221-229); append a secret.deliver with outcome refused
            and the handle for each refusal, under the rate window used for
            spawn.refuse.
Test        cellsock_secret_test.zig: with a sink whose append fails, no descriptor
            is sent; a request on handle 99 yields one refused entry.

------------------------------------------------------------------------------------
L14. cell.start is written when the worker is forked, and causes are not the table's
------------------------------------------------------------------------------------
Where       src/daemon/subspawn.zig:116-117; src/daemon/endcause.zig:15-24;
            src/worker/build_cell.zig:29, src/worker/main.zig:83-88
Rules       02-cells sec. 2 (event table), CL-05, CL-06; step 11.
Condition   Always. "Worker reports the last build step done" has no code, so
            cell.start precedes the build. A failed build step in the child ends the
            worker with status 50, which the daemon records as "exited 50", the same
            as a command that exits 50. The causes written are "exited N",
            "signalled N", "worker_failed", "restart"; the specification's are
            "exit:<status>", "build:<step>". This answers question Q1 of pass 1.
Fix         Have process 1 write one byte on the return channel after step 10 and
            before the fork of the command; the daemon writes cell.start on that
            byte and "build:<n>" when the channel ends without it. Align the cause
            strings with the table or the table with the strings.
Test        endcause.zig: a result `.build = 7` maps to "build:7" with outcome
            failed; a stack test that a command exiting 50 is recorded as an exit.

------------------------------------------------------------------------------------
L15. The refusal window is per tree, and it gates cap.widen
------------------------------------------------------------------------------------
Where       src/daemon/subspawn.zig:63-67, :219-247
Rules       02-cells DL-15 ("ten a second from one cell"); 03-capabilities AT-02.
Condition   Ten refusals of any kind from any cell of the run within a second. A
            widening refused after that is counted in the next spawn.refuse and has
            no cap.widen of its own. One cell can spend the window for all.
Fix         Keep the window in the cell's node, not in the tree, and write cap.widen
            outside the window with a small window of its own.
Test        Two cells, eleven refusals from the first, one widening from the second:
            the second cell's stream holds its cap.widen.

------------------------------------------------------------------------------------
L16. A seed that cannot be read is replaced
------------------------------------------------------------------------------------
Where       src/daemon/keys.zig:30-33, :53-65, :100-119
Rules       04-ledger LK-01, LK-02, LK-04; SC-11.
Condition   Any failure of readSeed (permission, I/O error, a file shorter than 32
            bytes) is taken as "no seed": a new one is generated and renamed over
            the old. Every earlier seal then fails the daemon's own verification and
            the private half that made them is gone. The directory is not synced
            after the rename, so a crash after the first start can lose the seed
            after segments were sealed with it. The seed file's owner, mode and type
            are not checked.
Fix         Create only on ENOENT; any other failure is a refusal to start.

    const SeedState = enum { read, absent, unusable };

    fn readSeed(path: [:0]const u8, seed: *[abi.seal_seed_len]u8) SeedState {
        const how: l.O = .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true };
        const of = l.open(path.ptr, how, 0);
        if (l.errno(of) == .NOENT) return .absent;
        if (l.errno(of) != .SUCCESS) return .unusable;
        const fd: l.fd_t = @intCast(of);
        defer _ = l.close(fd);
        var st: l.Statx = undefined;
        const mask: l.STATX = .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true };
        if (l.errno(l.statx(fd, "", l.AT.EMPTY_PATH, mask, &st)) != .SUCCESS) return .unusable;
        if (!l.S.ISREG(st.mode) or st.mode & 0o077 != 0 or st.uid != l.geteuid())
            return .unusable;
        if (st.size != seed.len) return .unusable;
        var off: usize = 0;
        while (off < seed.len) {
            const n = l.read(fd, seed[off..].ptr, seed.len - off);
            if (l.errno(n) != .SUCCESS or n == 0) return .unusable;
            off += n;
        }
        return .read;
    }

            loadOrCreate switches on the three states and returns error.Io for
            `.unusable`; writeAtomic opens the directory and syncs it after rename.
Test        keys: a 5-byte seed file gives error.Io and is still 5 bytes afterwards.

------------------------------------------------------------------------------------
L17. A new segment is opened over whatever file has its name
------------------------------------------------------------------------------------
Where       src/daemon/stream.zig:93-100 (segments counted up to the first gap)
            src/daemon/stream.zig:165-171 (O_CREAT without O_EXCL), :255-266 (roll)
Rules       04-ledger LS-04 ("a sealed segment is never written again"), LE-05.
Condition   (a) A segment file is missing while later ones exist. Recovery stops at
            the gap, begins a new segment there, and each later roll opens the next
            existing file and writes from offset 0 into it: sealed bytes are
            overwritten. (b) After a roll the directory is not synced, so a crash
            can lose the name of a segment that already holds acknowledged entries.
Fix         openSeg takes a mode: existing (no O_CREAT) or new (O_CREAT | O_EXCL),
            and after a creation `fdatasync(self.dir_fd)`. recoverAll scans the
            directory for the highest number and returns error.Chain when any number
            below it is missing.
Test        stream_test.zig: create 0.seg sealed and 2.seg, open the stream, expect
            error.Chain and 2.seg unchanged.

------------------------------------------------------------------------------------
L18. Recovery matches seals by their fields and does not verify them
------------------------------------------------------------------------------------
Where       src/daemon/stream.zig:145-152 (sealFor), :102-124
Rules       01-overview OV-13 ("verifies the tail of every stream"); 04-ledger
            LE-07; 07-security BD-10 (ledger files read back are not trusted).
Condition   At start, a sealed segment whose signatures are wrong but whose fields
            fit is adopted, and the daemon chains new sealed segments to it.
Fix         Pass the public keys to Stream.open and call abi.verifySeal in sealFor
            for the last sealed segment at least; a failure stops the cell (LE-07).
Test        stream_test.zig: flip one byte of the Ed25519 signature of the last
            seal; open returns error.Chain.

------------------------------------------------------------------------------------
L19. None of the platform refusals exists
------------------------------------------------------------------------------------
Where       No code in src/daemon reads the kernel release, the Landlock ABI, the
            cgroup controllers, the user-namespace setting or the nft version.
            The only host.degrade writers are in modelsconf.zig.
Rules       01-overview PA-01 to PA-07, sec. 5 (Refuse, Degrade); LL-07.
Condition   A kernel or configuration below the stated minimum. Most cases fail
            later and closed (the worker's Landlock call, a limit write). They are
            not detected at start, not logged as the rule says, and the degrade for
            Landlock ABI 5 and for the snapshot back end is the only one recorded.
            This answers question Q7 of pass 1.
Fix         One function at start that checks each row of sec. 8 and exits with the
            row's identifier; it also calls the Landlock ABI query of pass 1, L3.
Test        A unit test per parser (release string, controller list).

------------------------------------------------------------------------------------
L20. Replay does not rebuild the tables the daemon held
------------------------------------------------------------------------------------
Where       src/daemon/caps.zig:155-169 (origin from the header's parent field; no
            parent reference restored)
            src/daemon/ledger.zig:278-287 (cap.grant header: `parent` = granting uid)
            src/daemon/subspawn.zig:115 (a derived record is written as cap.grant
            with 0; no cap.derive entry exists)
Rules       03-capabilities CR-03, KV-03, KV-04, AT-04; 04-ledger LE-04, sec. 1
            (cap.derive), LC-03.
Condition   Always for a sub-cell. Its records are stored as grants with no source,
            so a replayed table has no derivation tree and "revoking a record
            revokes its descendants" cannot be replayed. The header field `parent`
            of a cap.grant carries a uid, so those entries do not name their parent
            cell (LE-04), and a grant by uid 0 has to be refused to keep the two
            readings apart (ctlops.zig:97).
Fix         Write cap.derive with the source cell and handle in the detail; give the
            granting uid a field of its own in the detail of cap.grant and leave the
            header's parent as the parent cell. This is a format change: do it
            before 0.9.0 freezes the encoding.
Test        replay_equality_test.zig: spawn a sub-cell, replay both streams, compare
            every record including origin and parent.

------------------------------------------------------------------------------------
L21. Merge: an existing host object can be replaced as if the path were empty
------------------------------------------------------------------------------------
Where       src/lib/mergeapply.zig:148-177 (applyRegular), :137-139 (applyDir),
            :306-313 (renameBeneath by path), :272-276 (hostHashAt)
            src/lib/abi/manifest.zig:187-195 (Reader takes the mode unmasked)
Rules       05-snapshots MG-03, MG-04, MG-05, MG-06; SN-03.
Condition   (a) The host has a symbolic link, or a file the requester cannot read,
            at a path where the cell has a regular file. hostHashAt returns null,
            which equals "absent" in the diff, and the rename replaces the object.
            applySymlink guards this with leafExists and RENAME_NOREPLACE;
            applyRegular does not. (b) mkdirat returning EEXIST is reported
            "applied" when the existing object is not a directory. (c) The final
            rename is by path from the root, not through the checked parent
            descriptor. (d) The mode comes from the manifest; only the encoder masks
            it, so a manifest blob not produced by the encoder carries set-user-ID
            bits to restore and to merge. This answers question Q5 of pass 1.
Fix         In applyRegular, open the parent beneath the tree as applySymlink does,
            refuse when `before == null and leafExists(parent, leaf)`, create the
            temporary and rename on the parent descriptor with RENAME_NOREPLACE when
            before is null; in applyDir, statx the leaf after EEXIST and require a
            directory; mask `it.mode & 0o777` in both; in Reader.next return
            error.Malformed when `mode & ~0o777 != 0`.
Test        mergeapply: a tree with a link at "a" and an item "a" regular with
            before null ends in conflicts, and the link is still a link.

------------------------------------------------------------------------------------
L22. The nftadd child is waited for without a bound, inside the monitor
------------------------------------------------------------------------------------
Where       src/daemon/monitor.zig:296-334 (setAdd, spawnNftAdd, reap)
Rules       02-cells DL-22 (blocking work is bounded and stated); SG-05.
Condition   Each set-add frame from the relay forks the worker and nft and waits.
            While it runs no deadline, budget read or notification of any cell is
            served. Whether a cell can drive the frame rate is settled in pass 3.
Fix         A deadline with waitpid(WNOHANG) as capture_spawn.waitBy does, and a
            kill at the deadline.
Test        A stub worker that sleeps: spawnNftAdd returns within the bound.


====================================================================================
3. QUESTIONS THE CODE OF THIS PASS DID NOT SETTLE
====================================================================================

Q9   src/daemon/readops.zig (unread). DL-29 orders the checks of ledger.read so that
     a cell outside the subtree gets the same answer as a missing one. Confirm that
     no file is opened before both memory checks pass, and that `max` and `from` are
     bounded before use.

Q10  src/daemon/subcells.zig (unread). DL-24 returns a sub-cell's remainder to its
     parent. Confirm the amount returned is the child's own remainder and that a
     child ended by an ancestor returns nothing; KV-06 depends on it.

Q11  src/daemon/trace.zig, revoke.zig:221. `trace` is answered to any uid on the
     control connection. Confirm no argument, path or secret name of another
     requester's cell is in the ring.

Q12  src/lib/abi/wire.zig:130-134. Some requests are parsed with unknown fields
     ignored. SP-02 says unknown fields are rejected. Which callers pass true, and
     is duplicate-field behaviour set (the standard parser's default is an error;
     confirm it is not overridden)?

Q13  src/daemon/main.zig, fork and rollback paths. Pass 1 Q3: run and sub-cell set
     the requester (spawn.zig:28-36, subspawn.zig:173). Confirm the fork and the
     rebuilt cell after a rollback use the same Params.

Q14  src/zc (unread). SC-04 and SL-13: ledger output and diffs are escaped; cell
     output is not. Confirm `zc ledger`, `zc ls` and `zc diff` escape every byte
     that came from a cell (command, path, summary of merge.result).

Q15  src/daemon/denials.zig:170-203. The sys.deny window drops detail past the
     limit by design (SF-05). Confirm the summary line is written when the cell
     ends inside an open window, so the count is never lost.

Answered from pass 1: Q1 (no distinction, L14), Q2 (the worker's 1 and 2 are the
client's pipe, not the daemon's log; no finding), Q3 (set for run and sub-cell), Q4
(H1), Q5 (L21 d), Q7 (L19).


====================================================================================
4. RULES AGAINST CODE AND TESTS
====================================================================================

Rules with no enforcing code
  01 sec. 5 Halt; OV-12 outside exec and model calls (H2).
  PA-01 to PA-07 refusals; Degrade records other than models (L19).
  02 sec. 2 "Worker reports the last build step done"; causes build:<step>, exit:
  (L14).
  SN-04 "a capture at every zc merge": mergeop.zig:73-87 takes the latest existing
  capture or snapshot and starts none, so a merge of a running cell shows the state
  of an earlier point.
  LX-02 for the secret operation (L13).
  LK-04 key rotation and the keyring of LK-02: keys.zig says so itself; one pair,
  id 1. The seal's `key` field is therefore never used to choose a key.
  cap.derive entries; KV-04 as a test on every start (L20).
  LS-01 "sealed when the daemon stops": present (deinit). "A sealed segment is never
  written again" is not enforced by the open flags (L17).
  PZ-03 (PATH, HOME, TERM set by the daemon): the worker starts the command with an
  empty environment (build_cell.zig:269). Chapter 10 is pass 3; noted here because
  the code is.

Rules with code and no unit test found in the files read
  The halt path does not exist, so it has no test.
  recoverAll with a gap, with a bad signature, with a seal-sized tail (L17, L18).
  keys.loadOrCreate with an unreadable or short seed (L16).
  restore by tree (M4). applyRegular against a host link (L21).
  The order "entry, then answer" for secret (L13).
  spawncheck is well covered for steps 1 to 9; attenuation has its own test file.

Tests that pass for a reason other than the rule holding
  ledger_verify.zig:124 checks key parsing and directory names, not a tampered
  stream. If ledger_check_test.zig and the tamper tests cover each fault of the
  Fault enum they close this; I did not read them.
  Every test that runs a Ledger without a host stream exercises the `!self.live`
  print path, which is the path H2 removes from package builds.


====================================================================================
5. CRYPTOGRAPHY
====================================================================================

Construction as built
  Entry hash: SHA-256 of the whole encoding, `prev` included. Stream: a chain from a
  zero `prev` at seq 0. Seal: 96 signed bytes (stream u64, segment u32, first u64,
  last u64, head, previous seal hash, key u32), then an Ed25519 and an ML-DSA-65
  signature over the same 96 bytes; both must verify. Seal hash: SHA-256 of the
  whole seal, signatures included; it is the `previous` of the next seal and the
  content of the host stream's mirror entry. Host identifier: first 16 bytes of
  SHA-256 over the two public keys. Verification takes the keys from the caller,
  never from the ledger, and requires every host.key entry to equal them. That last
  point is right and worth keeping.

What the seals prove, to a verifier with only the public keys
  Integrity and order of every sealed segment: a changed byte, a removed, added,
  repeated or reordered entry breaks the chain or the head.
  Position: stream, segment number, first and last are signed and compared.
  Cross-stream splice of sealed data: refused by `stream`.
  Removal of a sealed cell segment or a whole cell stream: detected through the
  mirror, as long as the host stream is whole.

What they do not prove
  1. Completeness to the present. Nothing outside the files names the latest host
     seal. Cutting the host stream back to an earlier seal and removing the cell
     segments sealed after it leaves a ledger that verifies. LV-02 declares the
     unsealed tail and a missing first segment; it does not declare this.
     Change: `zc ledger keys` (or a new `zc ledger head`) prints the hash and
     segment of the latest host seal, and `zc ledger verify --head HASH` requires
     it; the operator keeps heads off the host. Optionally a monotonic counter in
     the signed bytes.
  2. That an allowed crossing has an entry (H2), and that a capture exists (H1).
  3. Anything in the unsealed tail, up to 60 s (declared). As built the report does
     not say that a tail is unsealed (declared in LV-02).
  4. Which host. The signed bytes hold no host identifier and no format label; the
     key binds the host only while one seed is one host.

Changes to make before the format is frozen
  a. Domain separation. Prefix the signed bytes with a fixed label and a version,
     for example the 16 bytes "zcore-seal-v1\x00\x00\x00", and include the 16-byte
     host identifier. Hash entries and seals under distinct prefixes as well, so an
     entry hash and a seal hash can never be confused whatever the encodings become.
     Today they differ only by length and layout.
  b. Key derivation. ledger_seal.zig:57-62 feeds one seed to both key generators.
     Each scheme hashes the seed its own way, so no break is known from this, but
     the hybrid's purpose is independence. Derive two seeds:
       ed_seed = HMAC-SHA-256(seed, "zcore ed25519 v1")
       ml_seed = HMAC-SHA-256(seed, "zcore ml-dsa-65 v1")
     This changes every public key, so it is a now-or-never change.
  c. The `key` field. With rotation unbuilt it is always 1 and the verifier ignores
     it. Either build LK-04 or state in the format that 0.9 has one key and a
     verifier must refuse any other value.
  d. cap.derive and the header field of cap.grant (L20) change entry layouts.
  e. Durability order is correct for entries (one write, fdatasync, then advance).
     Add the directory syncs of L17 and of pass 1, L11.

Keys at rest
  Seed 0600 in a 0700 directory, written by temporary, sync, rename. Faults: L16.
  The seed and every cell secret are in the daemon's memory in the clear; I found
  no call that marks the daemon non-dumpable or limits core size, and the unit file
  sets no LimitCORE. A safety check that fires (ReleaseSafe) aborts the process. If
  the host collects cores, the seed is in one. Add PR_SET_DUMPABLE 0 at start and
  LimitCORE=0 in the unit; pass 3 returns to this for secrets.

The denied-call digest (HMAC under a per-listener random key) and the argument
digest of exec entries are computed in files I read only in part; no verdict.


====================================================================================
6. DESIGN FLAWS NO SINGLE LINE SHOWS
====================================================================================

D6  The record is on the trust path of nothing. Outside two call sites, no caller
    can learn that an entry was not written, because the ledger's methods return
    void. The fix of H2 is small; the design change is that every method that
    stands for a crossing either returns after a durable append or does not return.
    Cost: with D2 unfixed, a cell can then stop the daemon by filling the disk. The
    two must ship together.

D7  The capture is the only link between a cell's writes and the ledger, and it is
    optional at every call site (atEnd returns a bool that means "cut off", run
    returns null, rollback discards the result). Fix in H1. Cost: a cell whose
    capture cannot be made must be stopped and kept, which needs a state the life
    cycle does not have ("ended, capture failed, upper kept").

D8  One loop, blocking edges. Declared for captures (DL-22). Undeclared for the
    daemon socket (M5) and the nftadd wait (L22). The architecture also means one
    requester's run excludes every other requester for its duration; that is stated
    in 01-overview sec. 2 and is a property, not a finding.

D9  A header field with two meanings (L20), and a derivation tree that lives only in
    memory. After a restart the daemon cannot answer "what was derived from what".
    Today every in-flight cell is ended at restart, so nothing live depends on it;
    the first increment that re-adopts cells (OV-13) will.

D10 The ledger has no witness. See section 5, point 1. Cost of the fix: one command
    and an operator habit.


====================================================================================
7. PROPERTY TESTS
====================================================================================

  P4  Attenuation is a partial order. Input: random records of one type (path from
      a small set of components; spawn depth and count 0 to 4; rights random subsets
      of the type's set). Invariants: attenuates(a, a) for every well-formed a
      except spawn (depth is strict) and ledger; attenuates(a, b) and
      attenuates(b, c) imply attenuates(a, c); attenuates(a, b) implies b's rights
      are a subset of a's. For path: if attenuates(a, b) then every generated path
      beneath b's tree is beneath a's.

  P5  The verifier rejects every single mutation of a sealed stream. Input: a stream
      of 1 to 3 sealed segments of random entries under a fixed seed, then one
      mutation chosen at random: flip a byte, delete an entry, swap two entries,
      duplicate an entry, drop the last seal, drop the last segment, swap two
      segments' files, copy a segment from another stream. Invariant:
      ledger_check.stream with the right keys returns a fault, or, for "drop the
      last segment" of a cell stream, `unmatched` returns its mirror. The harness
      should also assert what is known not to be caught (the host stream cut back
      with its cells), as an expected-pass that documents the limit until the head
      check exists.

  P6  Budget conservation. Input: random sequences of subtract and giveBack over a
      tree of budgets three deep. Invariant (KV-06, CV-04): for every node, own
      remainder plus the sum of live children's allocations never exceeds the grant,
      and no field wraps.

Harness for P4, in the style of capability_test.zig:

    const std = @import("std");
    const cap = @import("capability.zig");

    const comps = [_][]const u8{ "srv", "work", "a", "b", "ab" };

    fn genPath(r: std.Random, buf: []u8) []const u8 {
        var n: usize = 0;
        const count = 1 + r.uintLessThan(usize, 4);
        for (0..count) |_| {
            const c = comps[r.uintLessThan(usize, comps.len)];
            buf[n] = '/';
            @memcpy(buf[n + 1 .. n + 1 + c.len], c);
            n += 1 + c.len;
        }
        return buf[0..n];
    }

    fn genRights(r: std.Random, ty: cap.Type) cap.RightSet {
        var out = cap.RightSet.empty;
        var it = cap.rightsOf(ty).iterator();
        while (it.next()) |right| if (r.boolean()) out.insert(right);
        return out;
    }

    fn genRecord(r: std.Random, ty: cap.Type, buf: []u8) cap.Record {
        const res: cap.Resource = switch (ty) {
            .path => .{ .path = genPath(r, buf) },
            .spawn => .{ .spawn = .{ .depth = r.uintLessThan(u8, 5), .count = r.uintLessThan(u8, 5) } },
            else => unreachable,
        };
        return .{
            .cell = .{ .host = 1, .id = 1 },
            .handle = 0,
            .type = ty,
            .resource = res,
            .rights = genRights(r, ty),
            .origin = .profile,
        };
    }

    test "attenuation is transitive and never adds a right (AT-01, KV-01)" {
        var prng = std.Random.DefaultPrng.init(0x6361_7073);
        const r = prng.random();
        var chains: usize = 0;
        for (0..200_000) |_| {
            const ty: cap.Type = if (r.boolean()) .path else .spawn;
            var bufs: [3][64]u8 = undefined;
            const a = genRecord(r, ty, &bufs[0]);
            const b = genRecord(r, ty, &bufs[1]);
            const c = genRecord(r, ty, &bufs[2]);
            const ab = cap.attenuates(a, b);
            const bc = cap.attenuates(b, c);
            if (ab) try std.testing.expect(b.rights.subsetOf(a.rights));
            if (ab and bc) {
                chains += 1;
                try std.testing.expect(cap.attenuates(a, c));
            }
            if (ab and ty == .path) {
                var pb: [80]u8 = undefined;
                const under = std.fmt.bufPrint(&pb, "{s}/x", .{b.resource.path}) catch unreachable;
                try std.testing.expect(cap.pathBeneath(under, a.resource.path));
            }
        }
        try std.testing.expect(chains > 100);
    }

    The component set holds "a" and "ab" on purpose: a prefix test that forgets the
    component boundary fails on them. pathBeneath as written passes (it tests the
    separator), and it relies on both paths being canonical; the profile validator
    refuses empty, "." and ".." components (profile_sections.zig:270-279), which is
    the precondition. Extend the generator to net and exec once P4 is in.


END OF PASS 2


