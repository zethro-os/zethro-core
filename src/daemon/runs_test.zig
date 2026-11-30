//! The run table (01-overview OV-15): the daemon's cell cap across every run (02-cells DL-22),
//! a cell found only in a run of the peer's uid (10-interfaces CM-11), and an op left for a run
//! that ends answered, never left waiting.

const std = @import("std");
const testing = std.testing;
const runs = @import("runs.zig");
const subcells = @import("subcells.zig");

fn tree(gpa: std.mem.Allocator, root: u64, live_subs: []const u64) !subcells.Tree {
    var t: subcells.Tree = undefined;
    t.root_id = root;
    t.subs = .empty;
    t.known = .empty;
    for (live_subs) |id| {
        var s: subcells.Sub = undefined;
        s.id = id;
        s.live = true;
        try t.subs.append(gpa, s);
        try t.known.append(gpa, .{ .id = id, .parent = root });
    }
    return t;
}

fn free(gpa: std.mem.Allocator, t: *subcells.Tree) void {
    t.subs.deinit(gpa);
    t.known.deinit(gpa);
}

test "the cell cap is the daemon's, across every run; a run past it takes no identifier (DL-22)" {
    const gpa = testing.allocator;
    var table: runs.Table = .{};
    var next: u64 = 1;
    var a: runs.Live = .{ .uid = 1000 };
    var b: runs.Live = .{ .uid = 2000 };
    var c: runs.Live = .{ .uid = 1000 };
    try testing.expect(table.admit(&a, 3, &next));
    try testing.expect(table.admit(&b, 3, &next));
    try testing.expectEqual(@as(u64, 1), a.root);
    try testing.expectEqual(@as(u64, 2), b.root);
    var tb = try tree(gpa, 2, &.{4});
    defer free(gpa, &tb);
    b.tree = &tb;
    try testing.expectEqual(@as(u32, 3), table.cells());
    try testing.expect(!table.admit(&c, 3, &next));
    try testing.expectEqual(@as(u64, 3), next); // refused before an identifier was taken
    try testing.expectEqual(@as(u32, 1), table.cellsBesides(2)); // a's root; b's own are its tree's
    table.remove(&a);
    try testing.expect(table.admit(&c, 3, &next));
    try testing.expectEqual(@as(u64, 3), c.root);
    table.remove(&b);
    table.remove(&c);
    try testing.expectEqual(@as(u32, 0), table.cells());
}

test "a cell is found only in a live run of the peer's uid; any other is no run's (CM-11)" {
    const gpa = testing.allocator;
    var table: runs.Table = .{};
    var next: u64 = 1;
    var a: runs.Live = .{ .uid = 1000 };
    var b: runs.Live = .{ .uid = 2000 };
    try testing.expect(table.admit(&a, 512, &next));
    try testing.expect(table.admit(&b, 512, &next));
    var ta = try tree(gpa, 1, &.{5});
    defer free(gpa, &ta);
    a.tree = &ta;
    const servers = [_]u64{7};
    b.servers = &servers;
    try testing.expect(table.holder(1000, 1) == &a);
    try testing.expect(table.holder(1000, 5) == &a);
    try testing.expect(table.holder(2000, 5) == null); // another uid's sub-cell
    try testing.expect(table.holder(2000, 1) == null); // another uid's top-level cell
    try testing.expect(table.holder(2000, 7) == &b);
    try testing.expect(table.holder(1000, 7) == null);
    try testing.expect(table.holder(1000, 99) == null);
    table.remove(&a);
    try testing.expect(table.holder(1000, 1) == null); // a run that ended holds nothing
    table.remove(&b);
}

test "an op handed to a run that ends is answered not_found, not left waiting (CM-11)" {
    var table: runs.Table = .{};
    var next: u64 = 1;
    var a: runs.Live = .{ .uid = 1000 };
    try testing.expect(table.admit(&a, 512, &next));
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var one: runs.Mail = .{ .uid = 1000, .body = "{}", .arena = arena.allocator() };
    var two: runs.Mail = .{ .uid = 1000, .body = "{}", .arena = arena.allocator() };
    a.post(&one);
    a.post(&two);
    table.remove(&a);
    for ([_]*runs.Mail{ &one, &two }) |m| {
        try testing.expect(m.done);
        try testing.expect(std.mem.indexOf(u8, m.answer.?, "\"not_found\"") != null);
    }
}

test "a table holds at most max_runs runs, the daemon's cap at its bound" {
    var table: runs.Table = .{};
    var next: u64 = 1;
    var lives: [runs.max_runs + 1]runs.Live = @splat(.{ .uid = 1 });
    for (lives[0..runs.max_runs]) |*v| try testing.expect(table.admit(v, runs.max_runs, &next));
    try testing.expect(!table.admit(&lives[runs.max_runs], runs.max_runs, &next));
    for (lives[0..runs.max_runs]) |*v| table.remove(v);
}
