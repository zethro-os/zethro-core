//! The issuing of a profile's `spawn` and `budget` records (02-cells DL-14), tested through
//! `profile_caps.plan`. Split from `profile_caps.zig` for the file line budget (CS-04).

const std = @import("std");
const abi = @import("abi");
const cap = abi.cap;
const caps = @import("caps.zig");
const plan = @import("profile_caps.zig").plan;
const testing = std.testing;

test "a profile naming spawn gets its spawn record and one budget record with allocate (DL-14)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var t = caps.Tables.init(testing.allocator);
    defer t.deinit();
    const cell = cap.CellId{ .host = 1, .id = 1 };
    const src =
        \\.{ .version = 1, .name = "p", .command = .{"/usr/bin/true"}, .spawn = .{ .depth = 2, .count = 3 },
        \\   .budget = .{ .cpu_s = 10, .tokens = 1000 } }
    ;
    _ = try plan(arena.allocator(), arena.allocator(), &t, cell, src, "/nonexistent", 1024);
    var spawns: usize = 0;
    var budgets: usize = 0;
    for (t.cellRecords(cell)) |r| switch (r.type) {
        .spawn => {
            spawns += 1;
            try testing.expectEqual(@as(u8, 2), r.resource.spawn.depth);
            try testing.expect(r.rights.contains(.create));
        },
        .budget => {
            budgets += 1;
            try testing.expect(r.rights.contains(.allocate));
            try testing.expectEqual(@as(u64, 1000), r.resource.budget.tokens);
        },
        else => {},
    };
    try testing.expectEqual(@as(usize, 1), spawns);
    try testing.expectEqual(@as(usize, 1), budgets);
}

test "every cell holds an own ledger record, a spawning one also descendants, issued last (DL-28)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var t = caps.Tables.init(testing.allocator);
    defer t.deinit();
    const a = cap.CellId{ .host = 1, .id = 1 };
    _ = try plan(arena.allocator(), arena.allocator(), &t, a, "", "/nonexistent", 1024);
    const ra = t.cellRecords(a);
    try testing.expectEqual(@as(usize, 1), ra.len);
    try testing.expectEqual(cap.LedgerStream.own, ra[0].resource.ledger);
    try testing.expectEqual(cap.Origin.runtime, ra[0].origin);
    const b = cap.CellId{ .host = 1, .id = 2 };
    const src = ".{ .version = 1, .name = \"p\", .command = .{\"/usr/bin/true\"}, .spawn = .{ .depth = 1, .count = 1 } }";
    _ = try plan(arena.allocator(), arena.allocator(), &t, b, src, "/nonexistent", 1024);
    const rb = t.cellRecords(b);
    try testing.expectEqual(cap.Type.ledger, rb[rb.len - 2].type);
    try testing.expectEqual(cap.LedgerStream.own, rb[rb.len - 2].resource.ledger);
    try testing.expectEqual(cap.LedgerStream.descendants, rb[rb.len - 1].resource.ledger);
    try testing.expect(rb[rb.len - 1].rights.contains(.read));
}

test "a profile's exec rate lies within the daemon's, which is the default (LX-13)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t = caps.Tables.init(testing.allocator);
    defer t.deinit();
    const cell = cap.CellId{ .host = 1, .id = 1 };
    const none = "";
    try testing.expectEqual(@as(u32, 1024), (try plan(a, a, &t, cell, none, "/n", 1024)).exec_rate);
    const low = ".{ .version = 1, .name = \"p\", .command = .{\"/a\"}, .exec_rate = 8 }";
    try testing.expectEqual(@as(u32, 8), (try plan(a, a, &t, cell, low, "/n", 1024)).exec_rate);
    try testing.expectError(error.ExecRateAboveCeiling, plan(a, a, &t, cell, low, "/n", 4));
}

test "a capability whose record does not fit a ledger entry is refused (OV-12, LE-02)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // Thirty hosts of 200 bytes each: a profile the validator takes, a grant no entry holds.
    var hosts: std.ArrayListUnmanaged(u8) = .empty;
    const label: [63]u8 = @splat('a');
    for (0..30) |i|
        try hosts.print(a, "\"{s}.{s}.{s}.h{d}.example\",", .{ &label, &label, &label, i });
    const src = try std.fmt.allocPrint(a,
        \\.{{ .version = 1, .name = "p", .command = .{{"/usr/bin/true"}}, .net = .{{ .{{
        \\   .hosts = .{{ {s} }}, .ports = .{{443}}, .protocols = .{{"tls"}}, .rights = .{{"connect"}} }} }} }}
    , .{hosts.items});
    var t = caps.Tables.init(testing.allocator);
    defer t.deinit();
    const cell = cap.CellId{ .host = 1, .id = 1 };
    try testing.expectError(error.Unrecordable, plan(a, a, &t, cell, src, "/nonexistent", 1024));
}
