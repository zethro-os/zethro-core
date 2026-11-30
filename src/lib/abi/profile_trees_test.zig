//! The trees a profile may name (10-interfaces PZ-05): what the worker's check of the cell's
//! view refuses (spec_validate, 02-cells FV-01), the profile validator refuses first, at the
//! tree's line.

const std = @import("std");
const testing = std.testing;
const p = @import("profile.zig");
const view = @import("abi.zig");
const spec_validate = @import("spec_validate.zig");

// A 64-digit lower-case hex SHA-256 for the tests.
const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn expectOk(src: [:0]const u8) !void {
    try testing.expect(try p.validate(testing.allocator, src) == .ok);
}

fn expectRefusedAt(src: [:0]const u8, line: usize) !void {
    switch (try p.validate(testing.allocator, src)) {
        .ok => return error.AcceptedAnUnbuildableView,
        .refused => |r| try testing.expectEqual(line, r.line),
    }
}

/// What the worker says of a view holding the path trees `trees` (spec_validate).
fn worker(trees: []const []const u8) spec_validate.SpecError!void {
    var mounts: [5]view.Mount = undefined;
    mounts[0] = .{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" };
    for (trees, 1..) |t, i| mounts[i] = .{ .kind = .path_ro, .source = t, .target = t };
    const n = 1 + trees.len;
    mounts[n] = .{ .kind = .scratch, .source = "", .target = "/tmp" };
    mounts[n + 1] = .{ .kind = .scratch, .source = "", .target = "/home" ++ "/agent" };
    try spec_validate.validate(.{
        .identity = .{ .host = 1, .id = 1, .parent = 0, .profile = @splat(0) },
        .zcore_host_id = 900,
        .subid_base = 165536,
        .mounts = mounts[0 .. n + 2],
        .hostname = "cell-1",
        .net = false,
        .agent_sandbox = false,
        .layer_bytes = 64 << 20,
    });
}

/// A profile whose first path entry is on line 4 and its second on line 5.
fn withTrees(arena: std.mem.Allocator, trees: []const []const u8) ![:0]const u8 {
    var list: std.ArrayList(u8) = .empty;
    for (trees) |t| try list.print(arena, ".{{ .tree = \"{s}\", .rights = .{{.read}} }},\n", .{t});
    return std.fmt.allocPrintSentinel(arena,
        \\.{{ .version = 1, .name = "n", .command = .{{"/b"}},
        \\ .exec = .{{ .{{ .path = "/b", .sha256 = "{s}", .args = .any }} }},
        \\ .paths = .{{
        \\{s} }} }}
    , .{ sha, list.items }, 0);
}

test "a tree the view cannot hold is refused at its line, as the worker refuses it (PZ-05)" {
    var state = std.heap.ArenaAllocator.init(testing.allocator);
    defer state.deinit();
    const a = state.allocator();
    const one = [_][]const u8{
        "/",     "/usr",              "/usr/share/x",        "/tmp", "/tmp/x",
        "/home", "/home" ++ "/agent", "/home" ++ "/agent/x",
    };
    for (one) |t| {
        try expectRefusedAt(try withTrees(a, &.{t}), 4);
        try testing.expect(std.meta.isError(worker(&.{t})));
    }
    const two = [_][2][]const u8{
        .{ "/srv/a", "/srv/a" },
        .{ "/srv/a", "/srv/a/b" },
        .{ "/srv/a/b", "/srv/a" },
    };
    for (two) |t| {
        try expectRefusedAt(try withTrees(a, &t), 5);
        try testing.expect(std.meta.isError(worker(&t)));
    }
}

test "a tree over what the worker mounts for itself is refused at its line (PZ-05)" {
    var state = std.heap.ArenaAllocator.init(testing.allocator);
    defer state.deinit();
    const a = state.allocator();
    const made = [_][]const u8{
        "/etc", "/etc/ssl",   "/proc", "/proc/sys",
        "/dev", "/dev/shm/x", "/run",  "/run/zcore",
    };
    for (made) |t| try expectRefusedAt(try withTrees(a, &.{t}), 4);
}

test "a tree beside the view's and beside another is accepted, by both (PZ-05)" {
    var state = std.heap.ArenaAllocator.init(testing.allocator);
    defer state.deinit();
    const a = state.allocator();
    const good = [_][2][]const u8{
        .{ "/srv/a", "/srv/ab" },
        .{ "/usrx", "/var/tmp" },
        .{ "/etcx", "/run/zc-probe" },
        .{ "/home" ++ "/dev", "/opt/zig" },
    };
    for (good) |t| {
        try expectOk(try withTrees(a, &t));
        try worker(&t);
    }
}

const spec_wire = @import("spec_wire.zig");

test "as many trees as a view holds beside its own are accepted, one more refused (PZ-05)" {
    var state = std.heap.ArenaAllocator.init(testing.allocator);
    defer state.deinit();
    const a = state.allocator();
    var trees: [spec_wire.spec_max_mounts - 2 - 64][]const u8 = undefined; // 64 exec files
    for (&trees, 0..) |*t, i| t.* = try std.fmt.allocPrint(a, "/srv/t{d}", .{i});
    const most = trees.len - 1; // the view's three mounts beside them
    try expectOk(try withTrees(a, trees[0..most]));
    try expectRefusedAt(try withTrees(a, &trees), 3);
}

test "a tree longer than the worker can mount, or with a zero byte, is refused (PZ-05)" {
    var state = std.heap.ArenaAllocator.init(testing.allocator);
    defer state.deinit();
    const a = state.allocator();
    const long = "/srv/" ++ "abcdefghij" ++ "abcdefghij" ++ "abcdefghij" ++ "abcdefghij" ++
        "abcdefghij" ++ "abcdefghij" ++ "abcdefghij" ++ "abcdefghij" ++ "abcdefghij" ++
        "abcdefghij" ++ "abcdefghij" ++ "abcdefghij" ++ "abcdefghij" ++ "abcdefghij" ++
        "abcdefghij" ++ "abcdefghij" ++ "abcdefghij" ++ "abcdefghij" ++ "abcdefghij" ++ "abcde";
    comptime std.debug.assert(long.len == 200);
    try expectOk(try withTrees(a, &.{long}));
    try expectRefusedAt(try withTrees(a, &.{long ++ "f"}), 4);
    try expectRefusedAt(try withTrees(a, &.{"/usr\\x00"}), 4);
}
