//! DL-26 past any window of identifiers: a crashed run with more ended sub-cells than the old
//! window of 48 is found whole; runs overlap (01-overview OV-15), so the read goes past every
//! root, and each in-flight run is found, however its identifiers interleave.

const std = @import("std");
const testing = std.testing;
const l = std.os.linux;
const abi = @import("abi");
const Ledger = @import("ledger.zig").Ledger;
const recover = @import("recover.zig");
const Stream = @import("stream.zig").Stream;
const ledger_test = @import("ledger_test.zig");

const zeroHash = ledger_test.zeroHash;

fn cleanup(root: [:0]const u8) void {
    var nb: [32]u8 = undefined;
    for (1..121) |id| {
        ledger_test.rmStreamDir(root, std.fmt.bufPrint(&nb, "/cells/{d}", .{id}) catch continue);
    }
    ledger_test.rmStreamDir(root, "/host");
    ledger_test.rmStreamDir(root, "/cells");
    _ = l.rmdir(root.ptr);
}

test "restart reconciliation finds a run past any window of identifiers (DL-26)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = ledger_test.tempRoot(&rbuf);
    defer cleanup(root);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(16)));
    var a = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    a.requested(.{ .cell = 1, .parent = 0, .profile = zeroHash() }, "/bin/true"); // another run's
    a.requested(.{ .cell = 2, .parent = 0, .profile = zeroHash() }, "/bin/true"); // the crashed run
    a.requested(.{ .cell = 3, .parent = 2, .profile = zeroHash() }, "/bin/true");
    var id: u64 = 4;
    while (id < 120) : (id += 1) { // many short-lived sub-cells, each ended: more than the old 48
        a.requested(.{ .cell = id, .parent = 3, .profile = zeroHash() }, "/bin/true");
        a.ended(id, .{ .exited = 0 });
    }
    a.requested(.{ .cell = 120, .parent = 3, .profile = zeroHash() }, "/bin/true");
    var it = a.cells.valueIterator();
    while (it.next()) |s| s.close();
    a.cells.deinit(gpa);
    a.host.close();
    var b = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    var inflight: recover.Inflight = .{};
    try testing.expectEqual(@as(u64, 121), b.reconcile(&inflight));
    try testing.expectEqualSlices(u64, &.{ 120, 3, 2, 1 }, inflight.slice()); // cell 1's run too
    b.deinit();
}

test "a stream that does not begin with a request does not end the walk (DL-26)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = ledger_test.tempRoot(&rbuf);
    defer cleanup(root);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(17)));
    var a = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    a.requested(.{ .cell = 1, .parent = 0, .profile = zeroHash() }, "/bin/true");
    a.requested(.{ .cell = 2, .parent = 1, .profile = zeroHash() }, "/bin/true");
    var it = a.cells.valueIterator();
    while (it.next()) |s| s.close();
    a.cells.deinit(gpa);
    a.host.close();
    // Cell 3's torn request, then the end a first restart wrote at `seq` 0, its parent 0.
    var dbuf: [300]u8 = undefined;
    const dir = try std.fmt.bufPrintSentinel(&dbuf, "{s}/cells/3", .{root}, 0);
    var s = try Stream.open(gpa, dir, 3, null);
    const end = abi.LedgerEntry{ .kind = .cell_end, .seq = 0, .time = 0, .cell = 3, .detail = "" };
    _ = try s.append(gpa, end);
    s.close();
    var b = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    var inflight: recover.Inflight = .{};
    try testing.expectEqual(@as(u64, 4), b.reconcile(&inflight));
    try testing.expectEqualSlices(u64, &.{ 2, 1 }, inflight.slice());
    b.deinit();
}

test "every in-flight run is found, its cells among another's, and no ended run's (DL-26)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = ledger_test.tempRoot(&rbuf);
    defer cleanup(root);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(18)));
    var a = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    a.requested(.{ .cell = 1, .parent = 0, .profile = zeroHash() }, "/bin/true"); // run A, in flight
    a.requested(.{ .cell = 2, .parent = 0, .profile = zeroHash() }, "/bin/true"); // run B, ended
    a.requested(.{ .cell = 3, .parent = 1, .profile = zeroHash() }, "/bin/true"); // A's, ended
    a.ended(3, .{ .exited = 0 });
    a.requested(.{ .cell = 4, .parent = 2, .profile = zeroHash() }, "/bin/true"); // B's, ended
    a.ended(4, .{ .exited = 0 });
    a.ended(2, .{ .exited = 0 });
    a.requested(.{ .cell = 5, .parent = 1, .profile = zeroHash() }, "/bin/true"); // A's, in flight
    a.requested(.{ .cell = 6, .parent = 5, .profile = zeroHash() }, "/bin/true"); // A's, in flight
    a.requested(.{ .cell = 7, .parent = 0, .profile = zeroHash() }, "/bin/true"); // run C, in flight
    var it = a.cells.valueIterator();
    while (it.next()) |s| s.close();
    a.cells.deinit(gpa);
    a.host.close();
    var b = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    var inflight: recover.Inflight = .{};
    try testing.expectEqual(@as(u64, 8), b.reconcile(&inflight));
    try testing.expectEqualSlices(u64, &.{ 7, 6, 5, 1 }, inflight.slice()); // deepest first
    b.deinit();
}
