//! The shapes of a sub-cell's request and entries (02-cells DL-14, DL-21; 04-ledger LC-03;
//! 10-interfaces SP-13), pure so each byte layout is tested here: the `spawn` request on the
//! per-cell socket, the details of `spawn.request`, `budget.alloc` and `budget.return`,
//! `spawn.refuse`, the sub-cell's `cell.request`, and the `end` frame sent on the spawn
//! connection.

const std = @import("std");
const abi = @import("abi");
const cap = abi.cap;

/// The `spawn` request (DL-14): the handle of the caller's spawn capability, the sub-cell's
/// profile as a JSON string, and its wall time.
pub const SpawnArgs = struct {
    v: u32,
    id: u64,
    op: []const u8,
    handle: u32,
    profile: []const u8,
    wall_secs: u32,
};

/// The per-cell reads of a subtree (02-cells DL-29, DL-30, DL-33), handed to the run's tree.
pub const LedgerRead = struct { v: u32, id: u64, op: []const u8, handle: u32 = 0, cell: u64, from: u64 = 0, max: u32 = 16 };
pub const TreeRead = struct { v: u32, id: u64, op: []const u8, handle: u32 = 0, from: u64 = 0, max: u32 = 64 };
pub const SnapRead = struct { v: u32, id: u64, op: []const u8, handle: u32, cell: u64, snapshot: []const u8, from: u64 = 0, max: u32 = 65536 };
pub const ReadOp = union(enum) { ledger: LedgerRead, tree: TreeRead, snap: SnapRead };

/// The subtree reads (02-cells DL-29, DL-30, DL-33): null for another op, a null read for a
/// malformed one.
pub fn readOf(arena: std.mem.Allocator, op: []const u8, body: []const u8) ??ReadOp {
    if (std.mem.eql(u8, op, "ledger.read")) return if (abi.wire.request(LedgerRead, arena, body)) |r| .{ .ledger = r.value } else |_| @as(?ReadOp, null);
    if (std.mem.eql(u8, op, "tree")) return if (abi.wire.request(TreeRead, arena, body)) |r| .{ .tree = r.value } else |_| @as(?ReadOp, null);
    if (std.mem.eql(u8, op, "snap.read")) return if (abi.wire.request(SnapRead, arena, body)) |r| .{ .snap = r.value } else |_| @as(?ReadOp, null);
    return null;
}

/// The largest `spawn` frame (DL-14).
pub const max_frame = 192 * 1024;

fn putU64(out: []u8, off: *usize, v: u64) void {
    std.mem.writeInt(u64, out[off.*..][0..8], v, .little);
    off.* += 8;
}

fn putU32(out: []u8, off: *usize, v: u32) void {
    std.mem.writeInt(u32, out[off.*..][0..4], v, .little);
    off.* += 4;
}

/// `spawn.request`'s detail (LC-03): the sub-cell's id, the spawn handle, the deadline in
/// milliseconds from the request.
pub fn spawnRequest(out: *[20]u8, child: u64, handle: u32, deadline_ms: u64) []const u8 {
    var off: usize = 0;
    putU64(out, &off, child);
    putU32(out, &off, handle);
    putU64(out, &off, deadline_ms);
    return out[0..off];
}

/// `budget.alloc`'s and `budget.return`'s detail (LC-03): the sub-cell's id, the source budget
/// handle, and the CPU nanoseconds, tokens and money.
pub fn budgetMove(out: *[36]u8, child: u64, source: u32, b: cap.Budget) []const u8 {
    var off: usize = 0;
    putU64(out, &off, child);
    putU32(out, &off, source);
    putU64(out, &off, b.cpu_ns);
    putU64(out, &off, b.tokens);
    putU64(out, &off, b.money);
    return out[0..off];
}

/// `spawn.refuse`'s detail (LC-03): the step byte of DL-15, then the reason in ASCII.
pub fn refuse(out: []u8, step: u8, reason: []const u8) []const u8 {
    if (out.len == 0) return out[0..0];
    out[0] = step;
    const n = @min(reason.len, out.len - 1);
    @memcpy(out[1..][0..n], reason[0..n]);
    return out[0 .. 1 + n];
}

/// The sub-cell's `cell.request` detail (LC-03): the `seq` of the parent's `spawn.request`, then
/// the command.
pub fn childRequest(out: []u8, seq: u64, command: []const u8) []const u8 {
    if (out.len < 8) return out[0..0];
    var off: usize = 0;
    putU64(out, &off, seq);
    const n = @min(command.len, out.len - 8);
    @memcpy(out[8..][0..n], command[0..n]);
    return out[0 .. 8 + n];
}

/// The `end` frame a sub-cell's end sends on its spawn connection (SP-13): the request's id, the
/// sub-cell, SP-11's fields, `cause` only for a client of version 2.
pub fn endFrame(gpa: std.mem.Allocator, rid: u64, cell: u64, res: abi.RunResult, cause: []const u8, client_v: u32) error{OutOfMemory}![]u8 {
    const End = struct {
        status: []const u8,
        code: ?u8 = null,
        budget: ?[]const u8 = null,
        cause: ?[]const u8 = null,
    };
    var e: End = switch (res) {
        .exited => |c| .{ .status = "exited", .code = c },
        .signalled => |c| .{ .status = "signalled", .code = c },
        .budget => |b| .{ .status = "budget", .budget = @tagName(b) },
        .worker_failed => .{ .status = "worker_failed" },
    };
    if (client_v >= 2) e.cause = cause;
    return std.json.Stringify.valueAlloc(gpa, .{ .id = rid, .cell = cell, .end = e }, .{ .emit_null_optional_fields = false });
}

const t = std.testing;

test "the entry details have the byte layouts of LC-03" {
    var a: [20]u8 = undefined;
    const sr = spawnRequest(&a, 7, 3, 30_000);
    try t.expectEqual(@as(usize, 20), sr.len);
    try t.expectEqual(@as(u64, 7), std.mem.readInt(u64, sr[0..8], .little));
    try t.expectEqual(@as(u32, 3), std.mem.readInt(u32, sr[8..12], .little));
    try t.expectEqual(@as(u64, 30_000), std.mem.readInt(u64, sr[12..20], .little));
    var b: [36]u8 = undefined;
    const bm = budgetMove(&b, 7, 2, .{ .cpu_ns = 5, .tokens = 400, .money = 20 });
    try t.expectEqual(@as(usize, 36), bm.len);
    try t.expectEqual(@as(u32, 2), std.mem.readInt(u32, bm[8..12], .little));
    try t.expectEqual(@as(u64, 5), std.mem.readInt(u64, bm[12..20], .little));
    try t.expectEqual(@as(u64, 400), std.mem.readInt(u64, bm[20..28], .little));
    try t.expectEqual(@as(u64, 20), std.mem.readInt(u64, bm[28..36], .little));
    var r: [64]u8 = undefined;
    const rf = refuse(&r, 3, "type not delegable");
    try t.expectEqual(@as(u8, 3), rf[0]);
    try t.expectEqualStrings("type not delegable", rf[1..]);
    var c: [64]u8 = undefined;
    const cr = childRequest(&c, 12, "/usr/bin/true");
    try t.expectEqual(@as(u64, 12), std.mem.readInt(u64, cr[0..8], .little));
    try t.expectEqualStrings("/usr/bin/true", cr[8..]);
    // A command longer than the buffer is cut at it, the seq kept whole.
    try t.expectEqual(@as(usize, 64), childRequest(&c, 1, "/usr/bin/a-command-longer-than-the-sixty-four-bytes-of-this-buffer-holds").len);
}

test "the end frame names the request and the sub-cell; cause only for version 2 (SP-13)" {
    const v1 = try endFrame(t.allocator, 5, 9, .{ .exited = 0 }, "exited 0", 1);
    defer t.allocator.free(v1);
    try t.expectEqualStrings("{\"id\":5,\"cell\":9,\"end\":{\"status\":\"exited\",\"code\":0}}", v1);
    const v2 = try endFrame(t.allocator, 5, 9, .{ .signalled = 9 }, "parent:2", 2);
    defer t.allocator.free(v2);
    try t.expectEqualStrings("{\"id\":5,\"cell\":9,\"end\":{\"status\":\"signalled\",\"code\":9,\"cause\":\"parent:2\"}}", v2);
    const w = try endFrame(t.allocator, 6, 10, .{ .budget = .wall }, "budget:wall", 2);
    defer t.allocator.free(w);
    try t.expectEqualStrings("{\"id\":6,\"cell\":10,\"end\":{\"status\":\"budget\",\"budget\":\"wall\",\"cause\":\"budget:wall\"}}", w);
}

test "a spawn request parses with its fields, an unknown field refused (SP-02)" {
    const ok = try abi.wire.request(SpawnArgs, t.allocator, "{\"v\":2,\"id\":4,\"op\":\"spawn\",\"handle\":1,\"profile\":\".{}\",\"wall_secs\":30}");
    defer ok.deinit();
    try t.expectEqual(@as(u32, 30), ok.value.wall_secs);
    try t.expectError(error.BadMessage, abi.wire.request(SpawnArgs, t.allocator, "{\"v\":2,\"id\":4,\"op\":\"spawn\",\"handle\":1,\"profile\":\"\",\"wall_secs\":3,\"x\":1}"));
}
