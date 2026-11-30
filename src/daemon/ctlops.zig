//! The control connection's ops on a running run's tree (10-interfaces CM-07 to CM-09): `stop`
//! of a cell and its subtree, `top` of the tree from the daemon's memory, and `grant` of one
//! `secret` with the `fd` right to the top-level cell. `revoke.Server.change` checks the
//! requester first for `stop` and `grant` (CM-11); `top` answers the cells of the caller's runs.

const std = @import("std");
const abi = @import("abi");
const wire = abi.wire;
const cap = abi.cap;
const Server = @import("revoke.zig").Server;
const err = @import("revoke.zig").err;
const Tree = @import("subcells.zig").Tree;
const gwreport = @import("gatewayreport.zig");
const mon = @import("monitor.zig");
const secrets = @import("secrets.zig");

/// Stops running sub-cell `id` (CM-07): its cgroup killed, so its own end, seen by the tree,
/// ends its subtree with the cause `stop:requester`; false when it is not a running sub-cell.
fn stopSub(tree: *Tree, id: u64) bool {
    const s = tree.find(id) orelse return false;
    if (s.status != null or s.cell.killed) return false;
    s.stopped = true;
    s.cell.kill(tree.gpa_arena);
    return true;
}

const CellReq = struct { v: u32, id: u64, op: []const u8, cell: u64 };
const GrantReq = struct { v: u32, id: u64, op: []const u8, cell: u64, capability: []const u8 };

fn isServer(srv: *const Server, cell: u64) bool {
    return std.mem.indexOfScalar(u64, srv.servers, cell) != null;
}

/// `stop` (CM-07): the top-level cell is stopped by the monitor, with the cause
/// `stop:requester`, and a pending rollback is dropped; a running sub-cell's cgroup is killed and
/// its own end records the cause. Answered at once; the end is seen with `zc ls`.
pub fn stop(srv: *Server, arena: std.mem.Allocator, id: u64, body: []const u8) ?[]u8 {
    const req = wire.request(CellReq, arena, body) catch return err(arena, id, .bad_message, "stop");
    const cell = req.value.cell;
    const tree = srv.tree orelse return err(arena, id, .not_found, "cell");
    if (isServer(srv, cell)) return err(arena, id, .denied, "a server cell");
    if (tree.host) |h| if (h.captureDeadline() != null) return err(arena, id, .state, "the host is stopping");
    if (cell == tree.root_id) {
        srv.stop = true;
        srv.requester_stop = true;
        srv.rollback_to = null; // the stop wins over a rollback in the same turn
    } else if (!stopSub(tree, cell) and tree.find(cell) == null) { // one being ended is stopping
        for (tree.known.items) |k| if (k.id == cell) return err(arena, id, .state, "ended");
        return err(arena, id, .not_found, "cell");
    }
    return wire.encodeOk(arena, id, .{ .cell = cell, .state = "stopping" }) catch null;
}

const Left = struct { tokens: u64, money: u64 };
const Row = struct { id: u64, parent: u64, state: []const u8, tokens_used: u64, money_used: u64, budget_left: Left, wall_left_ms: u64, last_seq: u64, last_kind: []const u8 };

/// `top` (CM-08): the cells of every run `uid` requested, from memory, run by run; none when it
/// requested none that is live.
pub fn top(arena: std.mem.Allocator, id: u64, uid: u32, lives: []const *@import("runs.zig").Live) ?[]u8 {
    var rows: std.ArrayListUnmanaged(Row) = .empty;
    for (lives) |lv| if (lv.uid == uid) if (lv.rev) |srv| addRows(srv, arena, &rows) orelse return null;
    return wire.encodeOk(arena, id, .{ .cells = rows.items }) catch null;
}

/// One run's rows: the top-level cell, its server cells and every sub-cell.
fn addRows(srv: *Server, arena: std.mem.Allocator, rows: *std.ArrayListUnmanaged(Row)) ?void {
    const tree = srv.tree orelse return;
    const now = mon.nowMs();
    var root = row(srv, arena, tree.root_id, 0, tree.root_deadline_ms, now);
    root.tokens_used = srv.gw.tokens_used;
    root.money_used = srv.gw.money_used;
    rows.append(arena, root) catch return null;
    for (srv.servers) |s| rows.append(arena, row(srv, arena, s, tree.root_id, tree.root_deadline_ms, now)) catch return null;
    for (tree.known.items) |k| {
        var r = row(srv, arena, k.id, k.parent, if (tree.find(k.id)) |x| x.deadline_ms else now, now);
        if (k.ended) {
            r.state = "ended";
            r.last_seq = k.last_seq;
            r.last_kind = "cell.end";
        }
        rows.append(arena, r) catch return null;
    }
}

fn row(srv: *Server, arena: std.mem.Allocator, cell: u64, parent: u64, deadline_ms: i64, now: i64) Row {
    const left: Left = if (gwreport.budgetOf(srv.tables, .{ .host = srv.host, .id = cell })) |b| .{ .tokens = b.tokens, .money = b.money } else .{ .tokens = 0, .money = 0 };
    const s = srv.ledger.cells.getPtr(cell); // running cells only; an ended one is in `known`
    // A kind's name has a dot where its tag has the underscore (04-ledger sec. 1).
    const kind: []u8 = if (s) |x| arena.dupe(u8, @tagName(x.last_kind)) catch &.{} else &.{};
    if (std.mem.indexOfScalar(u8, kind, '_')) |at| kind[at] = '.';
    return .{ .id = cell, .parent = parent, .state = "running", .tokens_used = 0, .money_used = 0, .budget_left = left, .wall_left_ms = @intCast(@max(0, deadline_ms - now)), .last_seq = if (s) |x| x.next_seq -| 1 else 0, .last_kind = kind };
}

/// The one capability `grant` accepts: a profile fragment of one secret (CM-09).
const Fragment = struct { secrets: @FieldType(abi.Profile, "secrets") };

/// `grant` (CM-09): one `secret` with the `fd` right, held by the host's store, to the top-level
/// cell, issued with origin `grant` and recorded with the granting uid; anything else `denied`.
pub fn grant(srv: *Server, arena: std.mem.Allocator, id: u64, uid: u32, body: []const u8) ?[]u8 {
    const req = wire.request(GrantReq, arena, body) catch return err(arena, id, .bad_message, "grant");
    if (uid == 0) return err(arena, id, .denied, "a grant by uid 0 reads as a profile's"); // LC-03
    const tree = srv.tree orelse return err(arena, id, .not_found, "cell");
    const cell = req.value.cell;
    if (cell != tree.root_id) {
        for (tree.known.items) |k| if (k.id == cell) return err(arena, id, .denied, "only the top-level cell");
        if (isServer(srv, cell)) return err(arena, id, .denied, "only the top-level cell");
        return err(arena, id, .not_found, "cell");
    }
    const src = arena.dupeSentinel(u8, req.value.capability, 0) catch return null;
    var diag: std.zon.parse.Diagnostics = undefined;
    const frag = std.zon.parse.fromSlice(Fragment, .{ .gpa = arena, .arena = arena, .source = src, .diagnostics = &diag }) catch
        return err(arena, id, .denied, "only a secret with fd");
    if (frag.secrets.len != 1) return err(arena, id, .denied, "one secret");
    const s = frag.secrets[0];
    if (s.rights.len != 1 or s.rights[0] != .fd or s.host != null or s.header != null) return err(arena, id, .denied, "only a secret with fd");
    if (!secrets.validName(s.name)) return err(arena, id, .invalid_profile, "a secret name is 1 to 64 letters, digits or hyphens");
    const store = srv.store orelse return err(arena, id, .not_found, "secret");
    if (!store.holds(s.name)) return err(arena, id, .not_found, "secret");
    const name = srv.tables.gpa.dupe(u8, s.name) catch return null;
    const rec = cap.Record{ .cell = .{ .host = srv.host, .id = cell }, .handle = 0, .type = .secret, .resource = .{ .secret = name }, .rights = cap.RightSet.initOne(.fd), .origin = .grant };
    const handle = srv.tables.issue(rec) catch {
        srv.tables.gpa.free(name);
        return err(arena, id, .unavailable, "table");
    };
    var issued = rec;
    issued.handle = handle;
    srv.ledger.granted(issued, uid, 0); // the top-level cell, which has no parent (CM-09)
    return wire.encodeOk(arena, id, .{ .cell = cell, .handle = handle }) catch null;
}
