//! The daemon side of the running-cell control ops (10-interfaces sec. 1): `revoke`
//! (03-capabilities sec. 8) and `snap` (05-snapshots sec. 3). A kernel-effect revocation and a
//! snapshot of a cell's file state are only meaningful against a running cell, so each such op
//! is handed by the connection's thread to the loop of the run that holds the cell, which serves
//! it here in its turn, alongside the per-cell socket (01-overview OV-15, 10-interfaces CM-11).
//! Each op's own work lives in its own module (`snap.zig`).
//!
//! Applying a revocation: the record and its descendants are marked revoked (RV-01), the entry
//! is ledgered (RV-04), and the effect follows (sec. 8) -- a short-lived worker detaches each
//! revoked path mount in the cell that holds it (RV-02), or, if any revoked capability is `strict`
//! or `net` (ND-04 not yet built), the cell is stopped instead and nothing is detached (the cell
//! is going away). An exec capability has no mount of its own (`render.zig`), so its revocation
//! takes effect at the next exec check, not here.
//!
//! A `snap` freezes the cell, captures its file state and thaws it, then ledgers `snap.create`
//! naming the snapshot's identifier (the manifest hash); the orchestration is `snap.create`.

const std = @import("std");
const trace = @import("trace.zig");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const ctlops = @import("ctlops.zig");
const control = @import("control.zig");
const caps = @import("caps.zig");
const snapshot = @import("snap.zig");
const Ledger = @import("ledger.zig").Ledger;
const cgroup = linux.cgroup;
const cap = abi.cap;
const wire = abi.wire;

/// The ops that change a cell, handed to the loop of the run that holds it (CM-11).
pub const change_ops = [_][]const u8{ "revoke", "snap", "rollback", "stop", "grant" };

/// What a revocation asks of the monitor loop once the decision and ledger entry are done.
pub const Outcome = enum { applied, stop };

/// The `revoke` request on the control socket (SP-03): the cell and the handle to revoke.
const Request = struct { v: u32, id: u64, op: []const u8, cell: u64, handle: u32 };

/// The `snap` request on the control socket (SP-03, SN-07): the cell to snapshot.
const SnapRequest = struct { v: u32, id: u64, op: []const u8, cell: u64 };

/// The `rollback` request on the control socket (SP-03, 05-snapshots sec. 5): the cell and the
/// target snapshot's identifier (64-hex). The op records the request and signals the monitor loop;
/// the stop, capture, restore and rebuild are driven by `serve` once the loop returns.
const RollbackRequest = struct { v: u32, id: u64, op: []const u8, cell: u64, snapshot: []const u8 };

/// Serves the ops that change a cell of one run, in that run's monitor loop: the run's context,
/// one incarnation's. A strict revocation sets `stop`, which the monitor reads to stop the cell
/// after servicing.
pub const Server = struct {
    host: u64,
    cell: u64,
    tables: *caps.Tables,
    ledger: *Ledger,
    worker_path: [:0]const u8,
    cell_cgroup: *cgroup.Cell,
    snap_ctx: snapshot.Ctx,
    gpa: std.mem.Allocator,
    stop: bool = false,
    /// Set by a `rollback` op to the target snapshot's hash; the monitor loop returns and `serve`
    /// stops the cell, restores the snapshot and builds the cell again (05-snapshots sec. 5).
    rollback_to: ?[abi.entry_hash_len]u8 = null,
    /// The run's tree: a rollback while sub-cells run is refused (02-cells DL-25).
    tree: ?*@import("subcells.zig").Tree = null,
    /// The uid that requested the run's top-level cell: only it may change a cell (CM-11);
    /// none set, and no one may.
    requester: ?u32 = null,
    /// Set by the requester's `stop` of the top-level cell: its end's cause (10-interfaces CM-07).
    requester_stop: bool = false,
    /// A `snap`'s capture failed: the cell is stopped with the cause `capture` (SN-11).
    capture_failed: bool = false,
    /// The run's server cells, which `stop` refuses and `top` lists (CM-07, CM-08).
    servers: []const u64 = &.{},
    /// The gateway's report reader: the tokens and money charged, for `top` (CM-08).
    gw: @import("gatewayreport.zig").Reader = .{ .io = .{} },
    /// The host's secret store, which a `grant` must name a secret of (CM-09).
    store: ?*const @import("secrets.zig").Store = null,

    /// A server for the run's running cell. `snap_ctx` holds what a `snap` op needs (the
    /// worker, the identities, the state and upper directories).
    pub fn init(host: u64, cell: u64, tables: *caps.Tables, ledger: *Ledger, worker_path: [:0]const u8, cell_cgroup: *cgroup.Cell, snap_ctx: snapshot.Ctx, gpa: std.mem.Allocator) Server {
        return .{ .host = host, .cell = cell, .tables = tables, .ledger = ledger, .worker_path = worker_path, .cell_cgroup = cell_cgroup, .snap_ctx = snap_ctx, .gpa = gpa };
    }

    /// The run's gateway report reader, reset for the monitor loop of an incarnation.
    pub fn gwReader(self: *Server, io: @import("gatewayreport.zig").Io) *@import("gatewayreport.zig").Reader {
        self.gw = .{ .io = io, .tokens_used = self.gw.tokens_used, .money_used = self.gw.money_used };
        return &self.gw;
    }

    /// One op handed to the run (CM-11): `revoke`, `snap`, `rollback`, `stop` and `grant`, for
    /// the run's requester only; the connection checked the frame, the hello and the version.
    pub fn change(self: *Server, arena: std.mem.Allocator, uid: u32, body: []const u8) ?[]u8 {
        const h = wire.head(arena, body) catch return err(arena, 0, .bad_message, "frame");
        const id = h.value.id;
        const op = h.value.op;
        if (self.requester != uid) return err(arena, id, .denied, "not the requester"); // CM-11
        if (std.mem.eql(u8, op, "stop")) return ctlops.stop(self, arena, id, body);
        if (std.mem.eql(u8, op, "grant")) return ctlops.grant(self, arena, id, uid, body);
        if (std.mem.eql(u8, op, "revoke")) return self.revokeOp(arena, id, body);
        if (std.mem.eql(u8, op, "snap")) return self.snapOp(arena, id, body);
        if (std.mem.eql(u8, op, "rollback")) return self.rollbackOp(arena, id, body);
        return err(arena, id, .unknown_op, op);
    }

    /// `rollback` (05-snapshots sec. 5, RB-01): records the target snapshot and signals the monitor
    /// loop to return, so `serve` stops the cell, captures the state left behind, restores the
    /// snapshot into the upper directories and builds the cell again. Answers an acknowledgement at
    /// once; the rebuild happens after the loop returns. A cell id that is not the one running is
    /// `not_found`; a malformed identifier is `bad_message`.
    pub fn rollbackOp(self: *Server, arena: std.mem.Allocator, id: u64, body: []const u8) ?[]u8 {
        const req = wire.request(RollbackRequest, arena, body) catch return err(arena, id, .bad_message, "rollback");
        if (req.value.cell != self.cell) return err(arena, id, .not_found, "no such running cell");
        // The requester's stop wins (CM-07), and so does the stop of a failed capture (RB-04).
        if (self.requester_stop or self.capture_failed) return err(arena, id, .state, "stopping");
        if (self.tree) |t| if (t.liveCount() > 0) return err(arena, id, .state, "sub-cells running");
        const hash = parseHash(req.value.snapshot) orelse return err(arena, id, .bad_message, "snapshot id");
        self.rollback_to = hash;
        return wire.encodeOk(arena, id, .{ .rolling_back = true }) catch null;
    }

    /// `snap` (SN-07): freezes the running cell, captures its file state, thaws it, and ledgers
    /// `snap.create`; answers the snapshot's identifier (the 64-hex manifest hash, SN-08). A cell
    /// id that is not the one running is `not_found`; a capture that fails is `unavailable` and
    /// stops the cell (SN-11).
    fn snapOp(self: *Server, arena: std.mem.Allocator, id: u64, body: []const u8) ?[]u8 {
        const req = wire.request(SnapRequest, arena, body) catch return err(arena, id, .bad_message, "snap");
        if (req.value.cell != self.cell) return err(arena, id, .not_found, "no such running cell");
        const hash = snapshot.create(arena, self.snap_ctx, self.cell, self.cell_cgroup, self.ledger) orelse {
            self.capture_failed = true;
            self.stop = true;
            self.rollback_to = null;
            return err(arena, id, .unavailable, "snapshot failed; the cell is stopped");
        };
        var hex: [2 * abi.entry_hash_len]u8 = undefined;
        abi.blob.hexLower(hash, &hex);
        return wire.encodeOk(arena, id, .{ .snapshot = hex[0..] }) catch null;
    }

    /// `revoke` (RV-01, RV-04): revokes the handle and its descendants, ledgers the entry naming
    /// the revoked handles and the effect, applies the effect (sec. 8), and answers the handles.
    fn revokeOp(self: *Server, arena: std.mem.Allocator, id: u64, body: []const u8) ?[]u8 {
        const req = wire.request(Request, arena, body) catch return err(arena, id, .bad_message, "revoke");
        const target = cap.CellId{ .host = self.host, .id = req.value.cell };
        var sink: std.ArrayListUnmanaged(cap.Record) = .empty;
        const count = self.tables.revokeCollect(target, req.value.handle, &sink);
        if (count == 0) return err(arena, id, .not_found, "no live handle");
        const outcome = self.apply(sink.items);
        // A revoked secret refuses its further deliveries (RV-04, CM-09); a path is detached.
        const effect: []const u8 = if (outcome == .stop) "stop" else if (sink.items[0].type == .secret) "refuse" else "detach";
        self.ledger.revoked(req.value.cell, req.value.handle, count, effect);
        if (outcome == .stop) self.stop = true;
        var handles = arena.alloc(u32, sink.items.len) catch return null;
        for (sink.items, 0..) |r, i| handles[i] = r.handle;
        return wire.encodeOk(arena, id, .{ .revoked = handles }) catch null;
    }

    /// The kernel effect of sec. 8 for the records just revoked. A strict capability stops the
    /// cell (RV-02), and so does a `net` one, whose rules no worker removes yet (ND-04); otherwise
    /// a short-lived worker detaches each revoked path mount in the cell that holds it.
    fn apply(self: *Server, records: []const cap.Record) Outcome {
        for (records) |r| if (r.strict or r.type == .net) return .stop;
        for (records) |r| {
            if (r.type != .path) continue; // only a path capability has a mount (render.zig)
            const pid = (self.holder(r) orelse continue).initPid(self.gpa) orelse continue; // gone
            detach(self.worker_path, pid, r.resource.path);
        }
        return .applied;
    }

    /// The cgroup of the cell that holds `r`: the running cell or one of its live sub-cells.
    fn holder(self: *Server, r: cap.Record) ?*const cgroup.Cell {
        if (self.tree) |t| return t.cellOf(r.cell.id);
        return if (r.cell.id == self.cell) self.cell_cgroup else null;
    }
};

/// Forks the worker in `revoke` mode (`zcore-worker revoke <pid> <target>`) and waits. A failure
/// is logged, not fatal: the revocation and its ledger entry stand regardless (RV-04).
fn detach(worker_path: [:0]const u8, pid: l.pid_t, target: []const u8) void {
    var pbuf: [16]u8 = undefined;
    const pid_s = std.fmt.bufPrintSentinel(&pbuf, "{d}", .{pid}, 0) catch return;
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    if (target.len >= tbuf.len) return;
    @memcpy(tbuf[0..target.len], target);
    tbuf[target.len] = 0;
    const argv = [_:null]?[*:0]const u8{ worker_path.ptr, "revoke", pid_s.ptr, tbuf[0..target.len :0].ptr };
    const envp = [_:null]?[*:0]const u8{};
    const fr = l.fork();
    if (l.errno(fr) != .SUCCESS) return;
    if (@as(l.pid_t, @intCast(fr)) == 0) {
        _ = l.execve(worker_path.ptr, &argv, &envp);
        l.exit(127);
    }
    var status: i32 = 0;
    while (l.errno(l.waitpid(@intCast(fr), &status, 0)) == .INTR) {}
}

/// Parses a 64-hex snapshot identifier into its 32-byte hash, or null if it is not 64 hex digits.
pub fn parseHash(s: []const u8) ?[abi.entry_hash_len]u8 {
    if (s.len != 2 * abi.entry_hash_len) return null;
    var h: [abi.entry_hash_len]u8 = undefined;
    _ = std.fmt.hexToBytes(&h, s) catch return null;
    return h;
}

pub fn err(arena: std.mem.Allocator, id: u64, code: wire.Code, detail: []const u8) ?[]u8 {
    return wire.encodeErr(arena, id, code, detail) catch null;
}

test "a hash is 64 hex digits and nothing else (CM-01, LE-02)" {
    const good: [64]u8 = @splat('a');
    try std.testing.expect(parseHash(&good) != null);
    for ([_][]const u8{ "+f", "-0", "g0", " 1", "1_" }) |pair| {
        var bad = good;
        @memcpy(bad[10..12], pair);
        try std.testing.expect(parseHash(&bad) == null);
    }
}

test "an op that changes a cell from another uid is denied before it runs (CM-11, SP-10)" {
    var srv: Server = undefined;
    srv.requester = 1000;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    for ([_][]const u8{ "revoke", "snap", "rollback", "stop", "grant" }) |op| {
        const body = try std.fmt.allocPrint(arena.allocator(), "{{\"v\":2,\"id\":3,\"op\":\"{s}\",\"cell\":7}}", .{op});
        const r = srv.change(arena.allocator(), 2000, body).?;
        try std.testing.expect(std.mem.indexOf(u8, r, "\"denied\"") != null);
    }
}

fn testRecord(id: u64, t: cap.Type, r: cap.Resource) cap.Record {
    const c: cap.CellId = .{ .host = 1, .id = id };
    return .{ .cell = c, .handle = 1, .type = t, .resource = r, .rights = .{}, .origin = .profile };
}

test "a revoked net capability stops the cell until its rules can be removed (ND-04, SG-03)" {
    var srv: Server = undefined;
    const none: cap.Resource.Net = .{ .hosts = &.{}, .ports = &.{}, .protocols = &.{} };
    const net = testRecord(7, .net, .{ .net = none });
    try std.testing.expectEqual(Outcome.stop, srv.apply(&.{net}));
    const path = testRecord(7, .path, .{ .path = "/w" });
    try std.testing.expectEqual(Outcome.stop, srv.apply(&.{ path, net })); // nothing detached
}

test "a revoked path is detached in the cell that holds it, never another's (RV-01, SG-03)" {
    var root: cgroup.Cell = .{ .dir = "", .proc = "", .relay = "", .capture = "" };
    var srv: Server = undefined;
    srv.cell = 7;
    srv.cell_cgroup = &root;
    srv.tree = null;
    try std.testing.expect(srv.holder(testRecord(7, .path, .{ .path = "/w" })) == &root);
    try std.testing.expect(srv.holder(testRecord(8, .path, .{ .path = "/w" })) == null);
    var tree: @import("subcells.zig").Tree = undefined;
    tree.root_id = 7;
    tree.root_cell = &root;
    tree.subs = .empty; // cell 8 ended: no live sub-cell holds it
    srv.tree = &tree;
    try std.testing.expect(srv.holder(testRecord(7, .path, .{ .path = "/w" })) == &root);
    try std.testing.expect(srv.holder(testRecord(8, .path, .{ .path = "/w" })) == null);
}
