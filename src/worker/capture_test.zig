//! The capture walk on a real tree of the test's own (05-snapshots SN-12): no bound on depth,
//! and a bound on what a file with holes can make the blob store take.

const std = @import("std");
const abi = @import("abi");
const l = std.os.linux;
const capture = @import("capture.zig");
const blobs = @import("blobs.zig");
const t = std.testing;

const depth = 300;

fn tempCell(a: std.mem.Allocator, tag: []const u8) ![:0]const u8 {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    const stamp = .{ tag, l.getpid(), ts.nsec };
    const root = try std.fmt.allocPrintSentinel(a, "/tmp/zc-capture-{s}-{d}-{d}", stamp, 0);
    for ([_][]const u8{ "", "/upper", "/upper/0", "/blobs" }) |sub| {
        const p = try std.fmt.allocPrintSentinel(a, "{s}{s}", .{ root, sub }, 0);
        try t.expect(l.errno(l.mkdir(p.ptr, 0o700)) == .SUCCESS);
    }
    return root;
}

fn rmTree(path: [:0]const u8) void {
    const argv = [_:null]?[*:0]const u8{ "/usr/bin/rm", "-rf", path.ptr };
    const envp = [_:null]?[*:0]const u8{};
    const pid = l.fork();
    if (pid == 0) {
        _ = l.execve("/usr/bin/rm", &argv, &envp);
        l.exit(127);
    }
    var st: i32 = 0;
    _ = l.waitpid(@intCast(pid), &st, 0);
}

fn openTop(a: std.mem.Allocator, root: []const u8) !l.fd_t {
    const p = try std.fmt.allocPrintSentinel(a, "{s}/upper/0", .{root}, 0);
    const of = l.open(p.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    try t.expect(l.errno(of) == .SUCCESS);
    return @intCast(of);
}

fn create(dir: l.fd_t, name: [*:0]const u8) !l.fd_t {
    const of = l.openat(dir, name, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o644);
    try t.expect(l.errno(of) == .SUCCESS);
    return @intCast(of);
}

fn captureOf(a: std.mem.Allocator, root: []const u8) !capture.Result {
    var store = blobs.Store.init(try std.fmt.allocPrint(a, "{s}/blobs", .{root}));
    return capture.run(a, &store, root, &.{.{ .index = 0, .tree = "/work" }});
}

test "a tree 300 directories deep is captured, every level an entry (SN-12)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const root = try tempCell(a, "deep");
    defer rmTree(root);
    var dir = try openTop(a, root);
    for (0..depth) |i| {
        try t.expect(l.errno(l.mkdirat(dir, "d", 0o755)) == .SUCCESS);
        const next = l.openat(dir, "d", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        _ = l.close(dir);
        dir = @intCast(next);
        // A sibling at some levels, walked after what lies beneath its neighbour.
        if (i % 100 == 0) try t.expect(l.errno(l.mkdirat(dir, "e", 0o755)) == .SUCCESS);
    }
    const leaf = try create(dir, "leaf");
    _ = l.write(leaf, "bottom", 6);
    _ = l.close(leaf);
    _ = l.close(dir);
    const got = try captureOf(a, root);
    try t.expectEqual(@as(u64, 1), got.files);
    try t.expectEqual(@as(u64, 6), got.bytes);
    var store = blobs.Store.init(try std.fmt.allocPrint(a, "{s}/blobs", .{root}));
    var reader = try abi.manifest.Reader.init(try store.read(a, got.manifest_hash));
    var entries: u32 = 0;
    var longest: usize = 0;
    while (try reader.next()) |item| : (entries += 1) longest = @max(longest, item.entry.path.len);
    try t.expectEqual(@as(u32, depth + 3 + 1), entries);
    try t.expectEqual(2 * depth + "leaf".len, longest);
}

fn holesOf(dir: l.fd_t, len: i64) !void {
    const fd = try create(dir, "holes");
    defer _ = l.close(fd);
    try t.expect(l.errno(l.ftruncate(fd, len)) == .SUCCESS);
}

/// A bound of the test's own, so that a walk that let these files by would write a few hundred
/// bytes and not fill the file system the tests run on.
const small = 1000;

fn within(a: std.mem.Allocator, root: []const u8, dirs: []const capture.Dir) !capture.Result {
    var store = blobs.Store.init(try std.fmt.allocPrint(a, "{s}/blobs", .{root}));
    return capture.within(a, &store, root, dirs, small);
}

test "files with holes longer than the bound are refused unread (SN-12)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const root = try tempCell(a, "holes");
    defer rmTree(root);
    const dir = try openTop(a, root);
    defer _ = l.close(dir);
    const one = [_]capture.Dir{.{ .index = 0, .tree = "/work" }};
    try holesOf(dir, small);
    try t.expectEqual(@as(u64, small), (try within(a, root, &one)).bytes);
    try holesOf(dir, small + 1);
    try t.expectError(error.Walk, within(a, root, &one));
}

test "the bound is the capture's, over every upper directory together (SN-12)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const root = try tempCell(a, "two");
    defer rmTree(root);
    const second = try std.fmt.allocPrintSentinel(a, "{s}/upper/1", .{root}, 0);
    try t.expect(l.errno(l.mkdir(second.ptr, 0o700)) == .SUCCESS);
    // Each is within the bound alone; their lengths differ, so they are two blobs.
    for ([_][]const u8{ "0", "1" }, [_]i64{ 600, 601 }) |n, len| {
        const p = try std.fmt.allocPrintSentinel(a, "{s}/upper/{s}", .{ root, n }, 0);
        const of = l.open(p.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        defer _ = l.close(@intCast(of));
        try holesOf(@intCast(of), len);
    }
    const dirs = [_]capture.Dir{ .{ .index = 0, .tree = "/work" }, .{ .index = 1, .tree = "/tmp" } };
    try t.expectError(error.Walk, within(a, root, &dirs));
}
