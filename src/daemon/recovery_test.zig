//! What recovery refuses and leaves as it found it (04-ledger LE-07, LS-04), and the daemon's
//! latest host seal (LV-05).

const std = @import("std");
const abi = @import("abi");
const l = std.os.linux;
const Stream = @import("stream.zig").Stream;
const Ledger = @import("ledger.zig").Ledger;
const ledgerops = @import("ledgerops.zig");
const clock = @import("ledgerclock.zig");
const helpers = @import("ledger_test.zig");
const t = std.testing;

fn keysOf(n: u8) !abi.SealKeys {
    return abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(n)));
}

/// A stream at `dir` of `count` sealed segments of one entry each, the next one empty.
fn sealedStream(dir: [:0]const u8, count: u32) !void {
    var s = try Stream.open(t.allocator, dir, 3, null);
    defer s.close();
    for (0..count) |_| {
        const e = abi.LedgerEntry{ .kind = .cell_start, .seq = 0, .time = 1, .cell = 3 };
        _ = try s.append(t.allocator, e);
        _ = try s.seal(try keysOf(5), 1);
        try s.roll();
    }
}

fn segPath(buf: []u8, dir: []const u8, n: u32) [:0]const u8 {
    return std.fmt.bufPrintSentinel(buf, "{s}/{d}.seg", .{ dir, n }, 0) catch unreachable;
}

/// The size of segment `n`; null when there is none.
fn size(dir: []const u8, n: u32) ?u64 {
    var buf: [160]u8 = undefined;
    var st: l.Statx = undefined;
    const rc = l.statx(l.AT.FDCWD, segPath(&buf, dir, n).ptr, 0, .{ .SIZE = true }, &st);
    return if (l.errno(rc) == .SUCCESS) st.size else null;
}

/// Changes the byte of segment `n` at `at`, counted from its end when negative.
fn flip(dir: []const u8, n: u32, at: i64) !void {
    var buf: [160]u8 = undefined;
    const fd: l.fd_t = @intCast(l.open(segPath(&buf, dir, n).ptr, .{ .ACCMODE = .RDWR }, 0));
    defer _ = l.close(fd);
    const where: i64 = if (at < 0) @as(i64, @intCast(size(dir, n).?)) + at else at;
    var one: [1]u8 = undefined;
    _ = l.pread(fd, &one, 1, where);
    one[0] ^= 0x01;
    try t.expectEqual(@as(usize, 1), l.pwrite(fd, &one, 1, where));
}

test "a segment missing below a later one fails the open, and nothing is written (LE-07)" {
    for ([_]u32{ 0, 1 }) |gone| {
        var rbuf: [128]u8 = undefined;
        const dir = helpers.tempRoot(&rbuf);
        defer helpers.rmStreamDir(dir, "");
        try sealedStream(dir, 3); // 0 to 2 sealed, 3 empty
        var pbuf: [160]u8 = undefined;
        _ = l.unlink(segPath(&pbuf, dir, gone).ptr);
        const later = size(dir, gone + 1).?;
        try t.expectError(error.Chain, Stream.open(t.allocator, dir, 3, null));
        try t.expectEqual(later, size(dir, gone + 1).?);
        try t.expect(size(dir, gone) == null);
    }
}

test "a flipped signature byte in the last seal fails the open (LE-07)" {
    var rbuf: [128]u8 = undefined;
    const dir = helpers.tempRoot(&rbuf);
    defer helpers.rmStreamDir(dir, "");
    try sealedStream(dir, 2);
    const pk = (try keysOf(5)).pub_keys();
    var whole = try Stream.open(t.allocator, dir, 3, pk);
    whole.close();
    // Inside the Ed25519 signature, then inside the ML-DSA-65 one, of segment 1's seal.
    const ed_at = -@as(i64, @intCast(abi.seal_len)) + 130;
    for ([_]i64{ ed_at, -100 }) |at| {
        try flip(dir, 1, at);
        const before = size(dir, 1).?;
        try t.expectError(error.Chain, Stream.open(t.allocator, dir, 3, pk));
        try t.expectEqual(before, size(dir, 1).?);
        try flip(dir, 1, at);
    }
    const other = (try keysOf(6)).pub_keys();
    try t.expectError(error.Chain, Stream.open(t.allocator, dir, 3, other));
}

test "a sealed segment whose entries no longer reach its seal is refused, not cut (LE-07)" {
    var rbuf: [128]u8 = undefined;
    const dir = helpers.tempRoot(&rbuf);
    defer helpers.rmStreamDir(dir, "");
    try sealedStream(dir, 1);
    var pbuf: [160]u8 = undefined;
    _ = l.unlink(segPath(&pbuf, dir, 1).ptr); // segment 0, sealed, is then the last
    try flip(dir, 0, 4); // the entry's length: it reads as torn
    const before = size(dir, 0).?;
    try t.expectError(error.Chain, Stream.open(t.allocator, dir, 3, null));
    try t.expectEqual(before, size(dir, 0).?);
}

test "the head is the latest host seal, and verify requires it (LV-05)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var rbuf: [128]u8 = undefined;
    const root = helpers.tempRoot(&rbuf);
    defer for ([_][]const u8{ "/host", "/cells/1", "/cells", "" }) |d| {
        helpers.rmStreamDir(root, d);
    };
    const keys = try keysOf(9);
    var led = try Ledger.init(a, root, @splat(1), keys, 1, .copy, helpers.zeroHash());
    defer led.deinit();
    try t.expect(ledgerops.latest(&led) == null); // nothing sealed yet
    led.requested(.{ .cell = 1, .profile = helpers.zeroHash(), .uid = 1000 }, "/usr/bin/true");
    led.endedAs(1, .{ .outcome = .allowed, .cause = "exited 0" });
    led.tick(clock.monoMs() + 61_000); // the host segment's 60 s are over (LS-01)
    const head = ledgerops.latest(&led).?;
    try t.expectEqual(@as(u32, 0), head.segment);
    const pk = keys.pub_keys();
    try t.expect(ledgerops.verify(a, root, 1, pk, head.hash).ok);
    const missed = ledgerops.verify(a, root, 1, pk, @splat(0x5a));
    try t.expect(!missed.ok);
    try t.expect(std.mem.indexOf(u8, missed.failure, "expected head") != null);
}

/// The bytes of segment `n`, read whole.
fn contents(dir: []const u8, n: u32, buf: []u8) []u8 {
    var pbuf: [160]u8 = undefined;
    const fd: l.fd_t = @intCast(l.open(segPath(&pbuf, dir, n).ptr, .{ .ACCMODE = .RDONLY }, 0));
    defer _ = l.close(fd);
    return buf[0..l.read(fd, buf.ptr, buf.len)];
}

test "a changed byte that a cut-off write could not leave is refused, nothing removed (LE-07)" {
    var rbuf: [128]u8 = undefined;
    const dir = helpers.tempRoot(&rbuf);
    defer helpers.rmStreamDir(dir, "");
    var s = try Stream.open(t.allocator, dir, 3, null);
    var second: u64 = 0;
    for (0..3) |i| {
        if (i == 1) second = s.seg_len;
        _ = try s.append(t.allocator, .{ .kind = .cell_start, .seq = 0, .time = 1, .cell = 3 });
    }
    s.close();
    try flip(dir, 0, @intCast(second)); // the second entry's version
    const before = size(dir, 0).?;
    try t.expectError(error.Chain, Stream.open(t.allocator, dir, 3, null));
    try t.expectEqual(before, size(dir, 0).?);
}

test "a seal with a changed label or a byte after it is refused, not removed (LE-07)" {
    var rbuf: [128]u8 = undefined;
    const dir = helpers.tempRoot(&rbuf);
    defer helpers.rmStreamDir(dir, "");
    try sealedStream(dir, 1);
    var pbuf: [160]u8 = undefined;
    _ = l.unlink(segPath(&pbuf, dir, 1).ptr);
    const sealed = size(dir, 0).?;
    const label_at = -@as(i64, @intCast(abi.seal_len)) + 3;
    try flip(dir, 0, label_at);
    try t.expectError(error.Chain, Stream.open(t.allocator, dir, 3, null));
    try t.expectEqual(sealed, size(dir, 0).?);
    try flip(dir, 0, label_at);
    const fd: l.fd_t = @intCast(l.open(segPath(&pbuf, dir, 0).ptr, .{ .ACCMODE = .WRONLY }, 0));
    try t.expectEqual(@as(usize, 1), l.pwrite(fd, "x", 1, @intCast(sealed)));
    _ = l.close(fd);
    try t.expectError(error.Chain, Stream.open(t.allocator, dir, 3, null));
    try t.expectEqual(sealed + 1, size(dir, 0).?);
}

test "a seal cut short by a crash is removed and the stream goes on (LE-07)" {
    var rbuf: [128]u8 = undefined;
    const dir = helpers.tempRoot(&rbuf);
    defer helpers.rmStreamDir(dir, "");
    try sealedStream(dir, 1);
    var pbuf: [160]u8 = undefined;
    _ = l.unlink(segPath(&pbuf, dir, 1).ptr);
    var buf: [8192]u8 = undefined;
    const whole = contents(dir, 0, &buf).len;
    const fd: l.fd_t = @intCast(l.open(segPath(&pbuf, dir, 0).ptr, .{ .ACCMODE = .WRONLY }, 0));
    try t.expectEqual(@as(usize, 0), l.ftruncate(fd, @intCast(whole - 40)));
    _ = l.close(fd);
    var s = try Stream.open(t.allocator, dir, 3, (try keysOf(5)).pub_keys());
    defer s.close();
    try t.expectEqual(@as(u32, 0), s.segment);
    try t.expectEqual(@as(u64, whole - abi.seal_len), size(dir, 0).?);
}
