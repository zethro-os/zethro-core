//! A `spawn` request on a cell's per-cell socket (02-cells DL-14 to DL-21): the checks of
//! DL-15 (`spawncheck.zig`, without an effect), then the effects in the order of 04-ledger
//! LC-03 -- `spawn.request` and `budget.alloc` on the caller's stream, the sub-cell's
//! `cell.request`, `cap.derive`s and `cap.grant`s, its cgroup under the caller's, its socket, its worker and
//! `cell.start` -- and the answer with the sub-cell's output descriptor. A failure after the
//! allocation ends the sub-cell with `build:<step>` and returns the whole allocation (DL-24).

const std = @import("std");
const abi = @import("abi");
const linux = @import("linux");
const cap = abi.cap;
const caps = @import("caps.zig");
const control = @import("control.zig");
const cellsock = @import("cellsock.zig");
const denials = @import("denials.zig");
const mon = @import("monitor.zig");
const profile_caps = @import("profile_caps.zig");
const spawncheck = @import("spawncheck.zig");
const subwire = @import("subwire.zig");
const worker = @import("spawn.zig");
const Tree = @import("subcells.zig").Tree;
const Sub = @import("subcells.zig").Sub;
const l = std.os.linux;

/// Serves one `spawn` request from cell `caller` on connection `conn` (its hello's version
/// `client_v`). Every outcome is answered on `conn`.
pub fn handle(tree: *Tree, caller: u64, conn: l.fd_t, req: subwire.SpawnArgs, client_v: u32) void {
    var arena_state = std.heap.ArenaAllocator.init(tree.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const node = tree.node(caller) orelse return answerErr(arena, conn, req.id, .not_found, "no such cell");
    // A cell being ended spawns nothing: a cgroup made after its kill would escape it (DL-25).
    if (tree.ending(caller)) return answerErr(arena, conn, req.id, .state, "the cell is ending");
    const ccell = cap.CellId{ .host = 1, .id = caller };
    const recs = tree.tables.cellRecords(ccell);
    if (spawncheck.checkHandle(recs, req.handle)) |r| return refuse(tree, arena, caller, conn, req.id, r); // step 1
    const src = arena.dupeSentinel(u8, req.profile, 0) catch return answerErr(arena, conn, req.id, .unavailable, "out of memory");
    switch (abi.validateProfile(arena, src) catch return answerErr(arena, conn, req.id, .unavailable, "validation")) { // step 2 (CA-04)
        .ok => {},
        .refused => |v| return refuse(tree, arena, caller, conn, req.id, .{ .step = .profile, .reason = v.reason }),
    }
    const profile = abi.parseProfile(arena, arena, src) catch return refuse(tree, arena, caller, conn, req.id, .{ .step = .profile, .reason = "profile" });
    // A sub-cell names its hashes, planned twice (EX-07), and runs no `memfd` (EX-09).
    const own: spawncheck.Refusal = .{ .step = .profile, .reason = "fill_hashes or memfd_exec" };
    const named = profile.fill_hashes or profile.memfd_exec;
    if (named) return refuse(tree, arena, caller, conn, req.id, own);
    const child = tree.next_id.*;
    const child_cell = cap.CellId{ .host = 1, .id = child };
    // The sub-cell's wanted records, issued into a scratch table to render its view (DL-16).
    var scratch = caps.Tables.init(arena);
    _ = profile_caps.plan(arena, arena, &scratch, child_cell, req.profile, tree.cfg.secrets_dir, tree.cfg.exec_rate) catch
        return refuse(tree, arena, caller, conn, req.id, .{ .step = .profile, .reason = "profile" });
    const all = scratch.cellRecords(child_cell);
    var wanted: std.ArrayListUnmanaged(cap.Record) = .empty;
    for (all) |r| if (r.origin == .profile and r.type != .budget) wanted.append(arena, r) catch return answerErr(arena, conn, req.id, .unavailable, "out of memory");
    const b = profile.budget;
    const want = spawncheck.Want{ .records = wanted.items, .processes = profile.processes, .exec_rate = profile.exec_rate, .refused_rate = profile.refused_rate, .wall_secs = req.wall_secs, .budget = .{ .cpu_ns = b.cpu_s *| std.time.ns_per_s, .memory_bytes = b.memory_mib *| (1024 * 1024), .wall_ns = b.wall_s *| std.time.ns_per_s, .tokens = b.tokens, .money = b.money, .net_bytes = b.net_bytes } };
    const now = mon.nowMs();
    const lim = spawncheck.Limits{ .live_children = liveChildren(tree, caller), .tree_cells = if (tree.known.items.len >= 4096) tree.cfg.max_cells else @import("runs.zig").table.cellsBesides(tree.root_id) + 1 + tree.liveCount(), .max_cells = tree.cfg.max_cells, .id_free = idFree(tree, child), .parent_memory = node.mem, .parent_pids = node.pids, .parent_rate = node.rate, .parent_quota = node.quota, .now_ms = now, .parent_deadline_ms = node.deadline_ms };
    const p = switch (spawncheck.checkRest(arena, recs, req.handle, want, lim)) { // steps 3 to 9
        .ok => |ok| ok,
        .refused => |r| {
            if (r.record) |i| if (refuseAllowedPeek(tree, mon.nowMs())) {
                var w = want.records[i];
                w.cell = ccell; // on the caller's stream: the sub-cell has none yet (DL-15)
                tree.ledger.widened(w, .{ .cell = ccell, .handle = 0 });
            };
            return refuse(tree, arena, caller, conn, req.id, r);
        },
    };
    tree.next_id.* += 1; // the id is taken: every check passed (OV-11)
    // The records live as long as the run (the tables keep them): parsed again into its arena.
    const ra = tree.gpa_arena;
    const keep_src = ra.dupeSentinel(u8, req.profile, 0) catch return answerErr(arena, conn, req.id, .unavailable, "out of memory");
    const kept = abi.parseProfile(ra, ra, keep_src) catch return answerErr(arena, conn, req.id, .unavailable, "profile");
    var keep_tables = caps.Tables.init(ra);
    const keep_plan = profile_caps.plan(ra, ra, &keep_tables, child_cell, keep_src, tree.cfg.secrets_dir, tree.cfg.exec_rate) catch return answerErr(arena, conn, req.id, .unavailable, "profile");
    build(tree, arena, .{ .caller = caller, .spawn_handle = req.handle, .node = node, .child = child, .conn = conn, .rid = req.id, .client_v = client_v, .profile = kept, .src = req.profile, .scratch = keep_tables.cellRecords(child_cell), .plan = keep_plan, .check = p, .now = now });
}

const Build = struct {
    caller: u64,
    spawn_handle: u32,
    node: Tree.Node,
    child: u64,
    conn: l.fd_t,
    rid: u64,
    client_v: u32,
    profile: abi.Profile,
    src: []const u8,
    scratch: []const cap.Record,
    plan: profile_caps.Plan,
    check: spawncheck.Plan,
    now: i64,
};

/// The effects of an accepted spawn, in the order of 04-ledger LC-03.
fn build(tree: *Tree, arena: std.mem.Allocator, bd: Build) void {
    const ccell = cap.CellId{ .host = 1, .id = bd.caller };
    const child_cell = cap.CellId{ .host = 1, .id = bd.child };
    var hash: [abi.entry_hash_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bd.src, &hash, .{});
    // The allocation is applied first: nothing is recorded for a spawn it cannot cover (DL-18).
    const brec = tree.tables.get(ccell, bd.check.budget_handle) orelse return answerErr(arena, bd.conn, bd.rid, .unavailable, "budget");
    if (!spawncheck.subtract(&brec.resource.budget, bd.check.alloc)) return answerErr(arena, bd.conn, bd.rid, .budget, "more than the remainder");
    const seq = if (tree.ledger.cells.getPtr(bd.caller)) |st| st.next_seq else 0;
    var d1: [20]u8 = undefined;
    tree.ledger.appendCell(bd.caller, .spawn_request, .allowed, hash, subwire.spawnRequest(&d1, bd.child, bd.spawn_handle, @intCast(bd.check.deadline_ms - bd.now)));
    var d2: [36]u8 = undefined;
    tree.ledger.appendCell(bd.caller, .budget_alloc, .allowed, std.mem.zeroes([abi.entry_hash_len]u8), subwire.budgetMove(&d2, bd.child, bd.check.budget_handle, bd.check.alloc));
    var d3: [256]u8 = undefined;
    tree.ledger.requested(.{ .cell = bd.child, .parent = bd.caller, .profile = hash, .uid = tree.root_uid }, subwire.childRequest(&d3, seq, bd.profile.command[0]));
    tree.known.append(tree.gpa_arena, .{ .id = bd.child, .parent = bd.caller }) catch return failBuild(tree, arena, bd, "list"); // DL-27
    issueChild(tree, ccell, child_cell, bd) catch return failBuild(tree, arena, bd, "grant");
    for (tree.tables.cellRecords(child_cell)) |r| tree.ledger.granted(r, 0, bd.caller); // CR-03
    var s = start(tree, arena, bd) catch |err| return failBuild(tree, arena, bd, @errorName(err));
    tree.ledger.started(bd.child, s.pid);
    const ok = abi.wire.encodeOk(arena, bd.rid, .{ .cell = bd.child }) catch "";
    _ = control.sendWhole(bd.conn, ok, s.out_read); // DL-21: the output to its parent
    _ = l.close(s.out_read);
    s.out_read = -1;
    tree.add(s);
}

/// Issues the sub-cell's table (DL-16): each profile record derived from its source, the runtime
/// view fresh (TY-05), and its budget record from the allocation (DL-18).
fn issueChild(tree: *Tree, ccell: cap.CellId, child_cell: cap.CellId, bd: Build) !void {
    var j: usize = 0;
    for (bd.scratch) |r| {
        if (r.type == .budget or r.type == .ledger) continue; // its ledger records go last (DL-28)
        var w = r;
        w.cell = child_cell;
        w.handle = 0;
        if (r.origin == .profile) {
            _ = try tree.tables.derive(tree.ledger, .{ .cell = ccell, .handle = bd.check.sources[j] }, w);
            j += 1;
        } else _ = try tree.tables.issue(w);
    }
    _ = try tree.tables.issue(.{ .cell = child_cell, .handle = 0, .type = .budget, .resource = .{ .budget = bd.check.alloc }, .rights = cap.rightsOf(.budget), .origin = .derived, .parent = .{ .cell = ccell, .handle = bd.check.budget_handle } });
    for (bd.scratch) |r| if (r.type == .ledger) {
        var w = r;
        w.cell = child_cell;
        w.handle = 0;
        _ = try tree.tables.issue(w);
    };
}

/// Builds the sub-cell (DL-19, DL-20): its cgroup under the caller's, its socket, its output pipe,
/// its worker and the seccomp listener's channel.
fn start(tree: *Tree, arena: std.mem.Allocator, bd: Build) !Sub {
    const parent_cell = tree.cellOf(bd.caller) orelse return error.Cgroup;
    const c = bd.check;
    const rate = parent_cell.cpu_quota_us;
    const quota = linux.cgroup.cpuQuota(rate, c.alloc.cpu_ns, c.cpu_remainder_ns);
    const arena_run = tree.gpa_arena;
    var cell = try linux.cgroup.Cell.createSub(arena_run, parent_cell, bd.child, c.memory_max, c.pids_max, quota);
    errdefer cell.remove(arena);
    const sock = try cellsock.sockPath(tree.gpa_arena, tree.cfg.sock_path, bd.child);
    const listener = try control.listen(sock);
    errdefer {
        _ = l.close(listener);
        _ = l.unlink(sock.ptr);
    }
    _ = l.fchmodat(l.AT.FDCWD, sock.ptr, 0o666); // the cell's uid connects; SO_PEERCRED checks it (HD-01)
    var outfd: [2]l.fd_t = undefined;
    if (l.errno(l.pipe2(&outfd, .{ .CLOEXEC = true })) != .SUCCESS) return error.Pipe;
    defer _ = l.close(outfd[1]); // the worker has its copy
    errdefer _ = l.close(outfd[0]);
    // Its connection set from the daemon's allocator, freed at its end (not the run's arena).
    const conns = try tree.gpa.create(cellsock.ConnSet);
    errdefer tree.gpa.destroy(conns);
    conns.* = .{};
    const sp = try worker.start(tree.gpa_arena, tree.params, &cell, bd.child, bd.profile.command, sock, bd.plan, outfd[1], false);
    const pfd = l.pidfd_open(sp.pid, 0);
    return .{
        .id = bd.child,
        .parent = bd.caller,
        .cell = cell,
        .pid = sp.pid,
        .pidfd = if (l.errno(pfd) == .SUCCESS) @intCast(pfd) else -1,
        .deadline_ms = bd.check.deadline_ms,
        .mem = bd.check.memory_max,
        .pids = bd.check.pids_max,
        .sock = sock,
        .listener = listener,
        .conns = conns,
        .deny = denials.Listener.init(bd.child, sp.deny_return, tree.cfg.deny_lines, bd.check.exec_rate, bd.check.refused_rate, tree.cfg.worker_path, tree.tables, bd.plan.memfd_exec),
        .conn = dupConn(bd.conn),
        .rid = bd.rid,
        .client_v = bd.client_v,
        .mounts = bd.plan.mounts,
        .uid = abi.cellHostId(tree.cfg.subid_base, bd.child),
        .budget_parent = bd.check.budget_handle,
        .out_read = outfd[0],
        .clamped = bd.check.deadline_ms >= bd.node.deadline_ms, // its parent's (DL-23)
    };
}

fn dupConn(conn: l.fd_t) l.fd_t {
    const rc = l.fcntl(conn, l.F.DUPFD_CLOEXEC, @as(usize, 0));
    return if (l.errno(rc) == .SUCCESS) @intCast(rc) else -1;
}

/// A build that failed after the allocation (DL-24): the sub-cell's end `build:<step>`, the whole
/// allocation returned, the caller answered.
fn failBuild(tree: *Tree, arena: std.mem.Allocator, bd: Build, step: []const u8) void {
    var cbuf: [64]u8 = undefined;
    const cause = std.fmt.bufPrint(&cbuf, "build:{s}", .{step}) catch "build";
    tree.markEnded(bd.child, cause);
    tree.ledger.endedAs(bd.child, .{ .outcome = .failed, .cause = cause });
    @import("layerctl.zig").release(arena, tree.cfg, bd.child); // its command never ran (FV-09)
    const cc = cap.CellId{ .host = 1, .id = bd.child };
    for (tree.tables.cellRecords(cc)) |r| _ = tree.tables.revoke(cc, r.handle); // no live record of it
    tree.giveBack(bd.caller, bd.check.budget_handle, bd.child, bd.check.alloc);
    answerErr(arena, bd.conn, bd.rid, .unavailable, "sub-cell could not be built");
}

/// A refusal (DL-15): a `spawn.refuse` on the caller's stream, its step byte and reason, at most
/// ten a second from one tree; the rest answered without an entry and counted in the next.
fn refuse(tree: *Tree, arena: std.mem.Allocator, caller: u64, conn: l.fd_t, rid: u64, r: spawncheck.Refusal) void {
    if (refuseAllowed(tree, mon.nowMs())) {
        var d: [128]u8 = undefined;
        tree.ledger.netEvent(caller, .spawn_refuse, .refused, tree.refuse_suppressed, subwire.refuse(&d, @backingInt(r.step), r.reason));
        tree.refuse_suppressed = 0;
    } else tree.refuse_suppressed +|= 1;
    answerErr(arena, conn, rid, if (r.step == .profile) .invalid_profile else .denied, r.reason);
}

/// An error answer written whole on the non-blocking spawn connection (DL-21).
fn answerErr(arena: std.mem.Allocator, conn: l.fd_t, rid: u64, code: abi.wire.Code, detail: []const u8) void {
    const body = abi.wire.encodeErr(arena, rid, code, detail) catch return;
    _ = control.sendWhole(conn, body, -1);
}

/// Whether the next refusal will be ledgered, without counting it (its `cap.widen` too).
fn refuseAllowedPeek(self: *Tree, now: i64) bool {
    return now - self.refuse_window_ms >= 1000 or self.refuse_count < 10;
}

/// At most ten `spawn.refuse` entries a second from the tree (DL-15).
fn refuseAllowed(self: *Tree, now: i64) bool {
    if (now - self.refuse_window_ms >= 1000) {
        self.refuse_window_ms = now;
        self.refuse_count = 0;
    }
    self.refuse_count += 1;
    return self.refuse_count <= 10;
}

fn liveChildren(self: *const Tree, parent: u64) u32 {
    var n: u32 = 0;
    for (self.subs.items) |s| n += @intFromBool(s.live and s.parent == parent);
    return n;
}

/// Whether `id`'s host identifier is used by no cell of the run not ended (CB-06, DL-19).
fn idFree(self: *const Tree, id: u64) bool {
    const want = abi.cellHostId(self.cfg.subid_base, id);
    if (abi.cellHostId(self.cfg.subid_base, self.root_id) == want) return false;
    for (self.subs.items) |s| if (s.live and s.uid == want) return false;
    return true;
}
