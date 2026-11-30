//! Replay equality (KV-04, CR-03): the capability tables equal the result of replaying the
//! ledger. A cell and a sub-cell of it are recorded by the daemon's ledger as the daemon records
//! them -- profile and runtime grants, a `zc grant`, derived records and a revocation that
//! reaches the sub-cell -- and the entries of both streams, replayed into fresh tables, give
//! every record again: handle, type, resource, rights, `strict`, state, origin and parent.
//!
//! As built nothing is replayed when the daemon starts: cells live only for their run, so at
//! start no table is live (KV-04).

const std = @import("std");
const abi = @import("abi");
const cap = abi.cap;
const caps = @import("caps.zig");
const Ledger = @import("ledger.zig").Ledger;
const testing = std.testing;
const helpers = @import("ledger_test.zig");
const l = std.os.linux;

const host: u64 = 1;
const parent = cap.CellId{ .host = host, .id = 1 };
const child = cap.CellId{ .host = host, .id = 2 };

fn path(cell: cap.CellId, tree: []const u8, origin: cap.Origin, strict: bool) cap.Record {
    const rights = cap.RightSet.initMany(&.{ .read, .write });
    const res = cap.Resource{ .path = tree };
    return .{ .cell = cell, .handle = 0, .type = .path, .resource = res, .rights = rights, .origin = origin, .strict = strict };
}

fn budget(cell: cap.CellId, origin: cap.Origin, from: ?cap.Ref) cap.Record {
    const res = cap.Resource{ .budget = .{ .tokens = 10 } };
    return .{ .cell = cell, .handle = 0, .type = .budget, .resource = res, .rights = cap.rightsOf(.budget), .origin = origin, .parent = from };
}

fn sameResource(x: cap.Resource, y: cap.Resource) bool {
    if (std.meta.activeTag(x) != std.meta.activeTag(y)) return false;
    return switch (x) {
        .path => |p| std.mem.eql(u8, p, y.path),
        .secret => |s| std.mem.eql(u8, s, y.secret),
        .budget => |b| b.tokens == y.budget.tokens,
        else => false, // no other type is issued here
    };
}

/// Records every record `cell` holds, as the daemon does after building its table (CR-03).
fn record(led: *Ledger, tables: *caps.Tables, cell: cap.CellId, above: u64) void {
    for (tables.cellRecords(cell)) |r| led.granted(r, 0, above);
}

/// A parent with a profile's path and budget and a granted secret, and a sub-cell holding what
/// is derived from them and a record of its own; then the parent's path revoked.
fn runTwoCells(led: *Ledger, live: *caps.Tables) !void {
    const zero = helpers.zeroHash();
    led.requested(.{ .cell = 1, .profile = zero, .uid = 1000 }, "/usr/bin/true");
    const tree = try live.issue(path(parent, "/srv/project", .profile, true));
    const money = try live.issue(budget(parent, .profile, null));
    record(led, live, parent, 0);
    var secret = cap.Record{ .cell = parent, .handle = 0, .type = .secret, .resource = .{ .secret = "token" }, .rights = cap.RightSet.initOne(.fd), .origin = .grant };
    secret.handle = try live.issue(secret);
    led.granted(secret, 1000, 0); // `zc grant`, by uid 1000
    led.requested(.{ .cell = 2, .parent = 1, .profile = zero, .uid = 1000 }, "/usr/bin/true");
    _ = try live.derive(led, .{ .cell = parent, .handle = tree }, path(child, "/srv/project/sub", .profile, true));
    _ = try live.issue(path(child, "/usr", .runtime, false));
    _ = try live.issue(budget(child, .derived, .{ .cell = parent, .handle = money }));
    record(led, live, child, 1);
    const n = live.revoke(parent, tree);
    try testing.expectEqual(@as(u32, 2), n); // the record and its descendant in the sub-cell
    led.revoked(1, tree, n, "stop");
    led.endedAs(2, .{ .outcome = .allowed, .cause = "exited 0" });
    led.endedAs(1, .{ .outcome = .allowed, .cause = "exited 0" });
}

/// The entries of segment 0 of cell `id`'s stream, appended to `out`.
fn read(a: std.mem.Allocator, root: []const u8, id: u64, out: *std.ArrayListUnmanaged(abi.LedgerEntry)) !void {
    const p = try std.fmt.allocPrintSentinel(a, "{s}/cells/{d}/0.seg", .{ root, id }, 0);
    const of = l.open(p.ptr, .{ .ACCMODE = .RDONLY }, 0);
    try testing.expect(l.errno(of) == .SUCCESS);
    defer _ = l.close(@intCast(of));
    const buf = try a.alloc(u8, 64 * 1024);
    const n = l.read(@intCast(of), buf.ptr, buf.len);
    const w = abi.walkChain(buf[0..n]);
    var off: usize = 0;
    while (off < w.consumed) {
        const len = std.mem.readInt(u32, buf[off + 4 ..][0..4], .little);
        try out.append(a, try abi.decodeEntry(buf[off .. off + len]));
        off += len;
    }
}

fn earlier(_: void, x: abi.LedgerEntry, y: abi.LedgerEntry) bool {
    return x.time < y.time;
}

test "the tables equal the result of replaying the ledger, origin and parent too (KV-04)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var rbuf: [128]u8 = undefined;
    const root = helpers.tempRoot(&rbuf);
    defer for ([_][]const u8{ "/host", "/cells/1", "/cells/2", "/cells", "" }) |d| {
        helpers.rmStreamDir(root, d);
    };
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(4)));
    var led = try Ledger.init(a, root, @splat(1), keys, 1, .copy, helpers.zeroHash());
    var live = caps.Tables.init(a);
    try runTwoCells(&led, &live);
    led.deinit();

    var entries: std.ArrayListUnmanaged(abi.LedgerEntry) = .empty;
    try read(a, root, 1, &entries);
    try read(a, root, 2, &entries);
    // One order across the two streams, the order they were appended in.
    std.mem.sort(abi.LedgerEntry, entries.items, {}, earlier);
    var derived: u32 = 0;
    for (entries.items) |e| {
        if (e.kind != .cap_grant and e.kind != .cap_derive) continue;
        derived += @intFromBool(e.kind == .cap_derive);
        try testing.expectEqual(@as(u64, if (e.cell == 2) 1 else 0), e.parent); // the parent cell
        if (e.kind == .cap_grant) {
            const g = try abi.decodeGranted(a, e.detail);
            try testing.expectEqual(@as(u32, if (g.origin == .grant) 1000 else 0), g.uid);
        }
    }
    try testing.expectEqual(@as(u32, 2), derived);

    var rep = try caps.replay(a, entries.items, host);
    for ([_]cap.CellId{ parent, child }) |cell| {
        const x = live.cellRecords(cell);
        const y = rep.cellRecords(cell);
        try testing.expectEqual(x.len, y.len);
        for (x, y) |want, got| {
            try testing.expectEqual(want.handle, got.handle);
            try testing.expectEqual(want.type, got.type);
            try testing.expect(want.rights.eql(got.rights));
            try testing.expectEqual(want.strict, got.strict);
            try testing.expectEqual(want.state, got.state);
            try testing.expectEqual(want.origin, got.origin);
            try testing.expectEqualDeep(want.parent, got.parent);
            try testing.expect(sameResource(want.resource, got.resource));
        }
    }
}
