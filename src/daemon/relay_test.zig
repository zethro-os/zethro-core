//! Tests of the relay's copy path (06-network NY-08): a connection idle in both directions is
//! closed after the idle bound, and a blocked read on a relay socket ends instead of holding the
//! copier forever.

const std = @import("std");
const l = std.os.linux;
const relay = @import("relay.zig");
const testing = std.testing;

fn pair() ![2]l.fd_t {
    var sv: [2]i32 = undefined;
    if (l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0, &sv)) != .SUCCESS) return error.SocketPair;
    return .{ sv[0], sv[1] };
}

fn nowMs() i64 {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

test "a relay connection idle in both directions ends after the idle bound (NY-08)" {
    const cell = try pair();
    const dest = try pair();
    defer for ([_]l.fd_t{ cell[0], cell[1], dest[0], dest[1] }) |fd| {
        _ = l.close(fd);
    };
    const t0 = nowMs();
    const bytes = relay.copyBoth(cell[1], dest[0], 100);
    const took = nowMs() - t0;
    try testing.expectEqual(@as(u64, 0), bytes.in + bytes.out);
    try testing.expect(took >= 90 and took < 2000);
}

test "bytes moved before the idle bound are relayed and counted (NY-04, NY-08)" {
    const cell = try pair();
    const dest = try pair();
    defer for ([_]l.fd_t{ cell[0], cell[1], dest[0], dest[1] }) |fd| {
        _ = l.close(fd);
    };
    _ = l.write(cell[0], "hello", 5);
    _ = l.write(dest[1], "hi", 2);
    const bytes = relay.copyBoth(cell[1], dest[0], 100);
    try testing.expectEqual(@as(u64, 5), bytes.out);
    try testing.expectEqual(@as(u64, 2), bytes.in);
    var buf: [8]u8 = undefined;
    try testing.expectEqual(@as(usize, 5), l.read(dest[1], &buf, buf.len));
    try testing.expectEqualStrings("hello", buf[0..5]);
}

test "a blocked read on a relay socket ends after the idle bound (NY-08)" {
    const p = try pair();
    defer for (p) |fd| {
        _ = l.close(fd);
    };
    relay.setIdle(p[0], 100);
    var buf: [8]u8 = undefined;
    const t0 = nowMs();
    const r = l.read(p[0], &buf, buf.len);
    try testing.expectEqual(l.E.AGAIN, l.errno(r));
    try testing.expect(nowMs() - t0 < 2000);
}

test "the http-tls stream reader ends with an error on an idle socket, without a panic (NY-08)" {
    // Zig 0.17: the stream reader maps AGAIN through `errnoBug`, which returns an error in
    // ReleaseSafe (the build mode of the products and these tests) and panics only in Debug.
    // Recheck on a Zig upgrade.
    const p = try pair();
    defer for (p) |fd| {
        _ = l.close(fd);
    };
    relay.setIdle(p[0], 100);
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const stream = std.Io.net.Stream{ .socket = .{ .handle = p[0], .address = undefined } };
    var rbuf: [64]u8 = undefined;
    var sr = stream.reader(threaded.io(), &rbuf);
    var out: [8]u8 = undefined;
    try testing.expectError(error.ReadFailed, sr.interface.readSliceShort(&out));
}
