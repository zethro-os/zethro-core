//! The per-cell socket's greeting (10-interfaces SP-04, SP-12), tested through `cellsock.dispatch`:
//! hello first, the version negotiated, and every later request carrying the hello's version.
//! Split from `cellsock.zig` for the file line budget (CS-04).

const std = @import("std");
const abi = @import("abi");
const cellsock = @import("cellsock.zig");
const caps = @import("caps.zig");
const secrets = @import("secrets.zig");

const t = std.testing;
const a_cell = abi.cap.CellId{ .host = 1, .id = 7 };

fn responseFor(arena: std.mem.Allocator, greeted: *u32, tables: *caps.Tables, body: []const u8) []const u8 {
    const store = secrets.Store{};
    return cellsock.dispatch(arena, greeted, a_cell, tables, &store, body).?.body;
}

test "dispatch requires hello first, then negotiates the version" {
    var tables = caps.Tables.init(std.testing.allocator);
    defer tables.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const al = arena.allocator();
    var greeted: u32 = 0;
    // Before hello, any other op is a bad message.
    const early = responseFor(al, &greeted, &tables, "{\"v\":1,\"id\":1,\"op\":\"caps\"}");
    try t.expect(std.mem.indexOf(u8, early, "bad_message") != null);
    try t.expect(greeted == 0);
    // hello negotiates and reports the cell id.
    const ok = responseFor(al, &greeted, &tables, "{\"v\":1,\"id\":2,\"op\":\"hello\",\"version\":1}");
    try t.expect(greeted == 1);
    try t.expectEqualStrings("{\"id\":2,\"ok\":{\"version\":2,\"cell\":7}}", ok);
    // A version the daemon does not serve is refused with the version code.
    var g2: u32 = 0;
    const bad = responseFor(al, &g2, &tables, "{\"v\":1,\"id\":3,\"op\":\"hello\",\"version\":9}");
    try t.expect(std.mem.indexOf(u8, bad, "\"version\"") != null);
}

test "a request whose version differs from its hello is refused with the reason (SP-12)" {
    var tables = caps.Tables.init(std.testing.allocator);
    defer tables.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const al = arena.allocator();
    var greeted: u32 = 0;
    _ = responseFor(al, &greeted, &tables, "{\"v\":1,\"id\":1,\"op\":\"hello\",\"version\":1}");
    try t.expectEqual(@as(u32, 1), greeted);
    const bad = responseFor(al, &greeted, &tables, "{\"v\":2,\"id\":2,\"op\":\"caps\"}");
    try t.expectEqualStrings("{\"id\":2,\"err\":{\"code\":\"version\",\"detail\":\"request version differs from the hello\"}}", bad);
    const ok = responseFor(al, &greeted, &tables, "{\"v\":1,\"id\":3,\"op\":\"caps\"}");
    // A second hello cannot move the version (SP-12).
    const again = responseFor(al, &greeted, &tables, "{\"v\":2,\"id\":4,\"op\":\"hello\",\"version\":2}");
    try t.expect(std.mem.indexOf(u8, again, "hello again") != null);
    try t.expectEqual(@as(u32, 1), greeted);
    try t.expect(std.mem.indexOf(u8, ok, "\"ok\"") != null);
}

test "a spawn request is handed to the run's tree with its fields (DL-14)" {
    var tables = caps.Tables.init(std.testing.allocator);
    defer tables.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var greeted: u32 = 2;
    const store = secrets.Store{};
    const r = cellsock.dispatch(arena.allocator(), &greeted, a_cell, &tables, &store, "{\"v\":2,\"id\":7,\"op\":\"spawn\",\"handle\":1,\"profile\":\".{}\",\"wall_secs\":30}").?;
    const sp = r.spawn orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u64, 7), sp.id);
    try t.expectEqual(@as(u32, 1), sp.handle);
    try t.expectEqualStrings(".{}", sp.profile);
    try t.expectEqual(@as(u32, 30), sp.wall_secs);
    const bad = cellsock.dispatch(arena.allocator(), &greeted, a_cell, &tables, &store, "{\"v\":2,\"id\":8,\"op\":\"spawn\",\"handle\":1}").?;
    try t.expect(bad.spawn == null);
    try t.expect(std.mem.indexOf(u8, bad.body, "bad_message") != null);
}

test "the reads of a subtree are handed to the run's tree with their fields (DL-29, DL-30, DL-33)" {
    var tables = caps.Tables.init(std.testing.allocator);
    defer tables.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var greeted: u32 = 2;
    const store = secrets.Store{};
    const al = arena.allocator();
    const lr = cellsock.dispatch(al, &greeted, a_cell, &tables, &store, "{\"v\":2,\"id\":3,\"op\":\"ledger.read\",\"handle\":4,\"cell\":9,\"from\":2}").?;
    try t.expectEqual(@as(u64, 9), lr.read.?.ledger.cell);
    try t.expectEqual(@as(u32, 16), lr.read.?.ledger.max);
    const tr = cellsock.dispatch(al, &greeted, a_cell, &tables, &store, "{\"v\":2,\"id\":4,\"op\":\"tree\",\"handle\":5}").?;
    try t.expectEqual(@as(u32, 64), tr.read.?.tree.max);
    const sr = cellsock.dispatch(al, &greeted, a_cell, &tables, &store, "{\"v\":2,\"id\":5,\"op\":\"snap.read\",\"handle\":5,\"cell\":9,\"snapshot\":\"ab\"}").?;
    try t.expectEqualStrings("ab", sr.read.?.snap.snapshot);
    const bad = cellsock.dispatch(al, &greeted, a_cell, &tables, &store, "{\"v\":2,\"id\":6,\"op\":\"ledger.read\"}").?;
    try t.expect(bad.read == null);
}
