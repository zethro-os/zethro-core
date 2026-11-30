//! One request and its answer on a fresh connection to the daemon (10-interfaces sec. 1, SP-03
//! and SP-04), and the requests whose answer is one record of `zc` (CM-06). A refusal is
//! returned as `error.Refused` with the daemon's code and detail in `refusal`, so the caller
//! prints it as a record (CM-04); nothing here writes to a terminal.

const std = @import("std");
const abi = @import("abi");
const lib = @import("lib.zig");
const results = @import("results.zig");
const l = std.os.linux;

pub const Error = lib.RunError || std.mem.Allocator.Error;

/// The daemon's code (10-interfaces sec. 5) and detail of a refused request.
pub const Refusal = struct { code: []const u8 = "", detail: []const u8 = "" };

/// Sends `req` after a `hello` and parses the answer's `ok` as `T` (unknown fields refused).
pub fn ask(comptime T: type, gpa: std.mem.Allocator, sock: []const u8, req: anytype, refusal: *Refusal) Error!T {
    const fd = lib.connect(sock) catch return error.Connect;
    defer _ = l.close(fd);
    try lib.hello(gpa, fd);
    try lib.sendFrame(fd, std.json.Stringify.valueAlloc(gpa, req, .{}) catch return error.Send);
    const resp = try lib.recvFrame(gpa, fd);
    const Resp = struct { id: u64 = 0, ok: ?T = null, err: ?Refusal = null };
    const p = std.json.parseFromSliceLeaky(Resp, gpa, resp, .{ .allocate = .alloc_always }) catch return error.Protocol;
    if (p.err) |e| {
        refusal.* = e;
        return error.Refused;
    }
    return p.ok orelse error.Protocol;
}

const v = abi.wire.version;
const id: u64 = 2;

/// `stop` (CM-07), `top` (CM-08) and `ledger.keys` (CM-10): the answer is the record.
pub fn stop(gpa: std.mem.Allocator, sock: []const u8, cell: u64, refusal: *Refusal) Error!results.Stop {
    return ask(results.Stop, gpa, sock, .{ .v = v, .id = id, .op = "stop", .cell = cell }, refusal);
}

pub fn top(gpa: std.mem.Allocator, sock: []const u8, refusal: *Refusal) Error!results.Top {
    return ask(results.Top, gpa, sock, .{ .v = v, .id = id, .op = "top" }, refusal);
}

pub fn trace(gpa: std.mem.Allocator, sock: []const u8, refusal: *Refusal) Error!results.Trace {
    return ask(results.Trace, gpa, sock, .{ .v = v, .id = id, .op = "trace" }, refusal);
}

pub fn keys(gpa: std.mem.Allocator, sock: []const u8, refusal: *Refusal) Error!results.Keys {
    return ask(results.Keys, gpa, sock, .{ .v = v, .id = id, .op = "ledger.keys" }, refusal);
}

/// `grant` (CM-09): `fragment` is the profile fragment, validated by the daemon.
pub fn grant(gpa: std.mem.Allocator, sock: []const u8, cell: u64, fragment: []const u8, refusal: *Refusal) Error!results.Grant {
    return ask(results.Grant, gpa, sock, .{ .v = v, .id = id, .op = "grant", .cell = cell, .capability = fragment }, refusal);
}

/// `ledger.head` (CM-14): the daemon's latest host seal.
pub fn head(gpa: std.mem.Allocator, sock: []const u8, refusal: *Refusal) Error!results.Head {
    return ask(results.Head, gpa, sock, .{ .v = v, .id = id, .op = "ledger.head" }, refusal);
}

/// `ledger.verify` of one cell (CM-12), with the host seal `want` names, in hex, or none when
/// empty (CM-14); no failure is left out of the record.
pub fn verify(
    gpa: std.mem.Allocator,
    sock: []const u8,
    cell: u64,
    want: []const u8,
    refusal: *Refusal,
) Error!results.Verify {
    const req = .{ .v = v, .id = id, .op = "ledger.verify", .cell = cell, .head = want };
    var out = try ask(results.Verify, gpa, sock, req, refusal);
    if (out.failure != null and out.failure.?.len == 0) out.failure = null;
    return out;
}

/// `revoke` (RV-01): the handles revoked with `handle`.
pub fn revoke(gpa: std.mem.Allocator, sock: []const u8, cell: u64, handle: u32, refusal: *Refusal) Error!results.Revoke {
    const ok = try ask(struct { revoked: []const u32 }, gpa, sock, .{ .v = v, .id = id, .op = "revoke", .cell = cell, .handle = handle }, refusal);
    return .{ .cell = cell, .revoked = ok.revoked };
}

/// `snap` (SN-07): the snapshot's identifier, 64 hex digits.
pub fn snap(gpa: std.mem.Allocator, sock: []const u8, cell: u64, refusal: *Refusal) Error!results.Snap {
    const ok = try ask(struct { snapshot: []const u8 }, gpa, sock, .{ .v = v, .id = id, .op = "snap", .cell = cell }, refusal);
    if (ok.snapshot.len != 2 * abi.entry_hash_len) return error.Protocol;
    return .{ .cell = cell, .snapshot = ok.snapshot };
}

/// `merge --list` (05-snapshots MV-13): the run's merges, newest first.
pub fn mergeList(
    gpa: std.mem.Allocator,
    sock: []const u8,
    cell: u64,
    refusal: *Refusal,
) Error!results.Merges {
    const ok = try ask(
        struct { merges: []const results.MergeItem },
        gpa,
        sock,
        .{ .v = v, .id = id, .op = "merge.list", .cell = cell },
        refusal,
    );
    return .{ .cell = cell, .merges = ok.merges };
}

/// `rollback` (R-SNP-02): acknowledged at once; the daemon then rebuilds the cell.
pub fn rollback(gpa: std.mem.Allocator, sock: []const u8, cell: u64, snapshot: []const u8, refusal: *Refusal) Error!results.Rollback {
    _ = try ask(struct { rolling_back: bool }, gpa, sock, .{ .v = v, .id = id, .op = "rollback", .cell = cell, .snapshot = snapshot }, refusal);
    return .{ .cell = cell, .snapshot = snapshot };
}

/// `ls` (02-cells DL-31, DL-32): every page of the caller's cells, newest first.
pub fn ls(gpa: std.mem.Allocator, sock: []const u8, refusal: *Refusal) Error!results.Ls {
    var cells: std.ArrayListUnmanaged(results.LsCell) = .empty;
    var from: u64 = 0;
    while (true) {
        const Page = struct { cells: []const results.LsCell, next: u64 };
        const page = try ask(Page, gpa, sock, .{ .v = v, .id = id, .op = "ls", .from = from, .max = @as(u32, 64) }, refusal);
        try cells.appendSlice(gpa, page.cells);
        if (page.next == 0 or (from != 0 and page.next >= from)) return .{ .cells = cells.items };
        from = page.next;
    }
}
