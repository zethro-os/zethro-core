//! Tests of the run ops `stop`, `top` and `grant` (10-interfaces CM-07 to CM-09, CM-11). Split
//! from `ctlops.zig` for the file budget.

const std = @import("std");
const abi = @import("abi");
const l = std.os.linux;
const t = std.testing;
const ctlops = @import("ctlops.zig");
const Server = @import("revoke.zig").Server;
const Tree = @import("subcells.zig").Tree;
const caps = @import("caps.zig");
const secrets = @import("secrets.zig");

/// A server for run 7 of uid 1000 with server cell 8 and no sub-cell; `tree` and `tables` must
/// outlive it.
fn server(tree: *Tree, tables: *caps.Tables) Server {
    tree.root_id = 7;
    tree.root_deadline_ms = std.math.maxInt(i64);
    tree.subs = .empty;
    tree.known = .empty;
    tree.host = null;
    var srv: Server = undefined;
    srv.host = 1;
    srv.cell = 7;
    srv.tree = tree;
    srv.tables = tables;
    srv.requester = 1000;
    srv.stop = false;
    srv.requester_stop = false;
    srv.capture_failed = false;
    srv.rollback_to = null;
    srv.servers = &.{8};
    srv.gw = .{ .io = .{} };
    srv.store = null;
    return srv;
}

fn has(body: []const u8, needle: []const u8) bool {
    return std.mem.indexOf(u8, body, needle) != null;
}

test "a stop of the top-level cell stops it as the requester's, and wins over a rollback (CM-07)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var tree: Tree = undefined;
    var tables = caps.Tables.init(arena.allocator());
    var srv = server(&tree, &tables);
    srv.rollback_to = @splat(1);
    const r = ctlops.stop(&srv, arena.allocator(), 3, "{\"v\":2,\"id\":3,\"op\":\"stop\",\"cell\":7}").?;
    try t.expect(has(r, "\"state\":\"stopping\"") and has(r, "\"cell\":7"));
    try t.expect(srv.stop and srv.requester_stop and srv.rollback_to == null);
}

test "a stop of a server cell is denied, of an ended cell state, of any other not_found (CM-07)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var tree: Tree = undefined;
    var tables = caps.Tables.init(arena.allocator());
    var srv = server(&tree, &tables);
    try tree.known.append(arena.allocator(), .{ .id = 9, .parent = 7, .ended = true });
    const a = arena.allocator();
    try t.expect(has(ctlops.stop(&srv, a, 3, "{\"v\":2,\"id\":3,\"op\":\"stop\",\"cell\":8}").?, "\"denied\""));
    try t.expect(has(ctlops.stop(&srv, a, 3, "{\"v\":2,\"id\":3,\"op\":\"stop\",\"cell\":9}").?, "\"state\""));
    try t.expect(has(ctlops.stop(&srv, a, 3, "{\"v\":2,\"id\":3,\"op\":\"stop\",\"cell\":99}").?, "\"not_found\""));
    try t.expect(!srv.stop);
}

test "top answers the trees of the caller's runs and no cell of another's (CM-08)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var tree: Tree = undefined;
    var tables = caps.Tables.init(arena.allocator());
    var led = @import("ledger.zig").Ledger{};
    var srv = server(&tree, &tables);
    srv.ledger = &led;
    var live: @import("runs.zig").Live = .{ .uid = 1000, .root = 7, .rev = &srv };
    const lives = [_]*@import("runs.zig").Live{&live};
    const own = ctlops.top(arena.allocator(), 3, 1000, &lives).?;
    try t.expect(has(own, "\"id\":7") and has(own, "\"id\":8") and has(own, "\"wall_left_ms\""));
    try t.expect(has(ctlops.top(arena.allocator(), 3, 2000, &lives).?, "{\"cells\":[]}"));
    live.rev = null; // a run between incarnations lists nothing yet
    try t.expect(has(ctlops.top(arena.allocator(), 3, 1000, &lives).?, "{\"cells\":[]}"));
}

test "grant gives the top-level cell one secret with fd, and refuses every other grant (CM-09)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var dbuf: [64]u8 = undefined;
    const dir = try std.fmt.bufPrintSentinel(&dbuf, "/tmp/zc-grant-{d}", .{l.getpid()}, 0);
    _ = l.mkdir(dir.ptr, 0o700);
    var fbuf: [96]u8 = undefined;
    const file = try std.fmt.bufPrintSentinel(&fbuf, "{s}/tok", .{dir}, 0);
    const fd: l.fd_t = @intCast(l.open(file.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600));
    _ = l.write(fd, "s3cret", 6);
    _ = l.close(fd);
    defer _ = l.unlink(file.ptr);
    defer _ = l.rmdir(dir.ptr);
    var store = secrets.Store.open(dir);
    defer store.close();
    var tree: Tree = undefined;
    var tables = caps.Tables.init(a);
    var led = @import("ledger.zig").Ledger{};
    var srv = server(&tree, &tables);
    srv.ledger = &led;
    srv.store = &store;
    try tree.known.append(a, .{ .id = 9, .parent = 7 }); // a sub-cell (DL-04)
    const fd_frag = ".{ .secrets = .{ .{ .name = \\\"tok\\\", .rights = .{.fd} } } }";
    const ok = ctlops.grant(&srv, a, 3, 1000, "{\"v\":2,\"id\":3,\"op\":\"grant\",\"cell\":7,\"capability\":\"" ++ fd_frag ++ "\"}").?;
    try t.expect(has(ok, "\"handle\""));
    const recs = tables.cellRecords(.{ .host = 1, .id = 7 });
    try t.expectEqual(@as(usize, 1), recs.len);
    try t.expectEqual(abi.cap.Origin.grant, recs[0].origin);
    const proxy = ".{ .secrets = .{ .{ .name = \\\"tok\\\", .rights = .{.proxy}, .host = \\\"h\\\", .header = \\\"x\\\" } } }";
    const path = ".{ .paths = .{ .{ .tree = \\\"/srv\\\", .rights = .{.read} } } }";
    const unknown = ".{ .secrets = .{ .{ .name = \\\"nope\\\", .rights = .{.fd} } } }";
    try t.expect(has(ctlops.grant(&srv, a, 3, 1000, "{\"v\":2,\"id\":3,\"op\":\"grant\",\"cell\":7,\"capability\":\"" ++ proxy ++ "\"}").?, "\"denied\""));
    try t.expect(has(ctlops.grant(&srv, a, 3, 1000, "{\"v\":2,\"id\":3,\"op\":\"grant\",\"cell\":7,\"capability\":\"" ++ path ++ "\"}").?, "\"denied\""));
    try t.expect(has(ctlops.grant(&srv, a, 3, 1000, "{\"v\":2,\"id\":3,\"op\":\"grant\",\"cell\":9,\"capability\":\"" ++ fd_frag ++ "\"}").?, "\"denied\""));
    try t.expect(has(ctlops.grant(&srv, a, 3, 1000, "{\"v\":2,\"id\":3,\"op\":\"grant\",\"cell\":7,\"capability\":\"" ++ unknown ++ "\"}").?, "\"not_found\""));
    try t.expectEqual(@as(usize, 1), tables.cellRecords(.{ .host = 1, .id = 7 }).len);
}

test "no rollback follows a snap whose capture failed (RB-04)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var tables = caps.Tables.init(arena.allocator());
    var tree: Tree = undefined;
    var srv = server(&tree, &tables);
    srv.capture_failed = true;
    const hex: [64]u8 = @splat('a');
    const fmt = "{{\"v\":2,\"id\":5,\"op\":\"rollback\",\"cell\":7,\"snapshot\":\"{s}\"}}";
    const body = try std.fmt.allocPrint(arena.allocator(), fmt, .{&hex});
    const got = srv.rollbackOp(arena.allocator(), 5, body).?;
    try t.expect(has(got, "\"state\""));
    try t.expect(srv.rollback_to == null);
}

test "the daemon's socket and its directory are the client group's (OV-05)" {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    var dbuf: [96]u8 = undefined;
    const stamp = .{ l.getpid(), ts.nsec };
    const dir = try std.fmt.bufPrintSentinel(&dbuf, "/tmp/zc-sock-{d}-{d}", stamp, 0);
    var pbuf: [128]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&pbuf, "{s}/zcored.sock", .{dir}, 0);
    const control = @import("control.zig");
    const fd = try control.listen(path);
    defer {
        _ = l.close(fd);
        _ = l.unlink(path.ptr);
        _ = l.rmdir(dir.ptr);
    }
    try control.openTo(path, l.getgid());
    for ([_][:0]const u8{ path, dir }, [_]u32{ 0o660, 0o750 }) |p, mode| {
        var st: l.Statx = undefined;
        const rc = l.statx(l.AT.FDCWD, p.ptr, 0, .{ .MODE = true, .GID = true }, &st);
        try t.expect(l.errno(rc) == .SUCCESS);
        try t.expectEqual(mode, @as(u32, st.mode & 0o7777));
        try t.expectEqual(l.getgid(), st.gid);
    }
}
