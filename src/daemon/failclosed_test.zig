//! The ledger fails closed (04-ledger LE-09, LE-10), and a capture that fails is recorded and
//! refuses the rollback it came before (05-snapshots SN-11, RB-04).

const std = @import("std");
const abi = @import("abi");
const linux = @import("linux");
const l = std.os.linux;
const Ledger = @import("ledger.zig").Ledger;
const Config = @import("config.zig").Config;
const capture_spawn = @import("capture_spawn.zig");
const rollback = @import("rollback.zig");
const readops = @import("readops.zig");
const helpers = @import("ledger_test.zig");
const t = std.testing;

fn keys() !abi.SealKeys {
    return abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(31)));
}

fn open(a: std.mem.Allocator, root: []const u8) !Ledger {
    return Ledger.init(a, root, @splat(1), try keys(), 1, .copy, helpers.zeroHash());
}

fn clean(root: []const u8) void {
    for ([_][]const u8{ "/host", "/cells/1", "/cells", "" }) |d| helpers.rmStreamDir(root, d);
}

var hook_fd: l.fd_t = -1;

fn froze() void {
    _ = l.write(hook_fd, "F", 1);
}

const Break = enum { append, seal };

/// In a child: a ledger whose cell stream cannot be written, or cannot be sealed, then the
/// write. Reaching the end means the daemon would have gone on.
fn broken(root: []const u8, how: Break) noreturn {
    var led = open(std.heap.page_allocator, root) catch l.exit(3);
    led.on_halt = froze;
    led.requested(.{ .cell = 1, .profile = helpers.zeroHash(), .uid = 1000 }, "/usr/bin/true");
    const stream = led.cells.getPtr(1) orelse l.exit(4);
    switch (how) {
        .append => {
            const ro = l.open("/dev/null", .{ .ACCMODE = .RDONLY }, 0);
            stream.seg_fd = @intCast(ro);
            led.started(1, 99);
        },
        .seal => { // the seal's temporary file has no directory to be made in
            stream.dir_fd = -1;
            led.endedAs(1, .{ .outcome = .allowed, .cause = "exit:0" });
        },
    }
    l.exit(1);
}

test "a failed append and a failed seal call the halt hook and end the daemon (LE-09)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    for ([_]Break{ .append, .seal }) |how| {
        var rbuf: [128]u8 = undefined;
        const root = helpers.tempRoot(&rbuf);
        defer clean(root);
        var pipe: [2]l.fd_t = undefined;
        try t.expect(l.errno(l.pipe2(&pipe, .{})) == .SUCCESS);
        defer _ = l.close(pipe[0]);
        const pid = l.fork();
        if (pid == 0) {
            hook_fd = pipe[1];
            broken(root, how);
        }
        _ = l.close(pipe[1]);
        var status: i32 = 0;
        _ = l.waitpid(@intCast(pid), &status, 0);
        const s: u32 = @bitCast(status);
        try t.expect(l.W.IFEXITED(s));
        try t.expectEqual(@as(u32, 74), @as(u32, l.W.EXITSTATUS(s)));
        var byte: [2]u8 = undefined;
        try t.expectEqual(@as(usize, 1), l.read(pipe[0], &byte, 2));
        try t.expectEqual(@as(u8, 'F'), byte[0]);
    }
}

test "no ledger directory it can write, no ledger (LE-10)" {
    if (l.getuid() == 0) return error.SkipZigTest; // root writes what the mode forbids
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var rbuf: [128]u8 = undefined;
    const root = helpers.tempRoot(&rbuf);
    try t.expect(l.errno(l.mkdir(root.ptr, 0o500)) == .SUCCESS);
    defer _ = l.rmdir(root.ptr);
    try t.expectError(error.NoHostStream, open(arena.allocator(), root));
}

/// The `file.capture` entries of cell 1's stream.
fn captures(a: std.mem.Allocator, root: []const u8, out: *std.ArrayListUnmanaged(abi.LedgerEntry)) !void {
    var all: std.ArrayListUnmanaged(abi.LedgerEntry) = .empty;
    @import("recover.zig").loadEntries(a, root, 1, &all);
    for (all.items) |e| if (e.kind == .file_capture) try out.append(a, e);
}

test "a failed and a cut-off capture are each an entry of outcome failed (SN-11)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var rbuf: [128]u8 = undefined;
    const root = helpers.tempRoot(&rbuf);
    defer clean(root);
    var led = try open(a, root);
    defer led.deinit();
    led.requested(.{ .cell = 1, .profile = helpers.zeroHash(), .uid = 1000 }, "/usr/bin/true");
    try t.expectEqual(capture_spawn.Recorded.failed, capture_spawn.record(&led, 1, .failed));
    try t.expectEqual(capture_spawn.Recorded.cut, capture_spawn.record(&led, 1, .truncated));
    var got: std.ArrayListUnmanaged(abi.LedgerEntry) = .empty;
    try captures(a, root, &got);
    try t.expectEqual(@as(usize, 2), got.items.len);
    for (got.items, [_][]const u8{ "capture failed", "capture cut off" }) |e, why| {
        try t.expectEqual(abi.LedgerOutcome.failed, e.outcome);
        try t.expectEqualStrings(why, e.detail);
        try t.expect(std.mem.allEqual(u8, &e.content, 0)); // no manifest
    }
}

test "a rollback whose capture fails restores nothing, and the failure is recorded (RB-04)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var rbuf: [128]u8 = undefined;
    const root = helpers.tempRoot(&rbuf);
    defer clean(root);
    var led = try open(a, root);
    defer led.deinit();
    led.requested(.{ .cell = 1, .profile = helpers.zeroHash(), .uid = 1000 }, "/usr/bin/true");
    // A cell with no process left, and a capture worker that fails.
    var cell = linux.cgroup.Cell{ .dir = "/nonexistent", .proc = "/nonexistent/proc", .relay = "/nonexistent/relay", .capture = "/nonexistent/capture" };
    const cfg = Config{ .worker_path = "/usr/bin/false" };
    const pid = l.fork();
    if (pid == 0) l.exit(0);
    const done = rollback.perform(a, cfg, .copy, 1, &.{}, helpers.zeroHash(), &cell, @intCast(pid), &led, 1 << 20);
    try t.expectEqual(rollback.Rolled.capture_failed, done);
    var got: std.ArrayListUnmanaged(abi.LedgerEntry) = .empty;
    try captures(a, root, &got);
    try t.expectEqual(@as(usize, 1), got.items.len);
    try t.expectEqual(abi.LedgerOutcome.failed, got.items[0].outcome);
}

test "only the host's stop keeps its cause over a capture that gave nothing (SN-11)" {
    const Recorded = capture_spawn.Recorded;
    try t.expect(Recorded.failed.stops(false) and Recorded.failed.stops(true));
    try t.expect(Recorded.cut.stops(false)); // a deadline that is not the host's stop
    try t.expect(!Recorded.cut.stops(true));
    try t.expect(!Recorded.ok.stops(false) and !Recorded.ok.stops(true));
}
