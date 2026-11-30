//! Integration tests of `gateway.handle` for the states of a server cell (08-models MP-09): not
//! started, not verified (also when the marker appears while a call waits), gone, ended by itself,
//! a socket that refuses, and a server that answers 503 while it loads. The fake daemon and back
//! end are `gateway_test.zig`'s.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const g = @import("gateway_test.zig");
const mw = abi.model_wire;

const t = std.testing;
const Env = g.Env;
const Daemon = g.Daemon;
const coder = g.coder;
const priced = g.priced;
const chat = g.chat;
const listenUnix = g.listenUnix;
const backendLoading = g.backendLoading;
const backendPath = g.backendPath;

test "a call for a local server the daemon did not start is refused (MP-09)" {
    var e = try Env.init(10_000, 1_000_000);
    defer e.deinit();
    var d = Daemon{ .sock = -1, .cell = -1 };
    try e.serve(&d, "", chat, "{\"model\":\"qwen-coder\",\"max_tokens\":8}", &coder, priced, false);
    const call = try d.call();
    try t.expectEqual(mw.Outcome.refused, call.outcome);
    try t.expectEqualStrings("local server not running", call.reason);
}

/// A socket directory of its own for a test, and its socket path.
fn serverDir(dbuf: []u8, pbuf: []u8, tag: []const u8) !struct { dir: [:0]const u8, sock: [:0]const u8 } {
    const dir = try std.fmt.bufPrintSentinel(dbuf, "/tmp/zc-gw-{s}-{d}", .{ tag, l.getpid() }, 0);
    _ = l.mkdir(dir.ptr, 0o700);
    return .{ .dir = dir, .sock = try std.fmt.bufPrintSentinel(pbuf, "{s}/server.sock", .{dir}, 0) };
}

test "a call for a local server that did not verify is refused (MP-09)" {
    var dbuf: [64]u8 = undefined;
    var pbuf: [96]u8 = undefined;
    const sd = try serverDir(&dbuf, &pbuf, "unv");
    defer _ = l.rmdir(sd.dir.ptr);
    var mbuf: [96]u8 = undefined;
    const marker = try std.fmt.bufPrintSentinel(&mbuf, "{s}/unverified", .{sd.dir}, 0);
    _ = l.close(@intCast(l.open(marker.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600)));
    defer _ = l.unlink(marker.ptr);
    var e = try Env.init(10_000, 1_000_000);
    defer e.deinit();
    var d = Daemon{ .sock = -1, .cell = -1 };
    try e.serve(&d, sd.sock, chat, "{\"model\":\"qwen-coder\",\"max_tokens\":8}", &coder, priced, false);
    const call = try d.call();
    try t.expectEqual(mw.Outcome.refused, call.outcome);
    try t.expectEqualStrings("local server not verified", call.reason);
}

test "a server whose directory is gone is refused as not running (MP-09)" {
    var e = try Env.init(10_000, 1_000_000);
    defer e.deinit();
    var d = Daemon{ .sock = -1, .cell = -1 };
    try e.serve(&d, "/tmp/zc-gw-gone/server.sock", chat, "{\"model\":\"qwen-coder\",\"max_tokens\":8}", &coder, priced, false);
    const call = try d.call();
    try t.expectEqual(mw.Outcome.refused, call.outcome);
    try t.expectEqualStrings("local server not running", call.reason);
}

test "a server whose socket refuses the connection is refused at once, not after the wait (MP-09)" {
    var dbuf: [64]u8 = undefined;
    var pbuf: [96]u8 = undefined;
    const sd = try serverDir(&dbuf, &pbuf, "dead");
    defer _ = l.rmdir(sd.dir.ptr);
    // A socket that was bound and whose server has gone: the node stays, nobody listens.
    _ = l.close(listenUnix(sd.sock));
    defer _ = l.unlink(sd.sock.ptr);
    var e = try Env.init(10_000, 1_000_000);
    defer e.deinit();
    var d = Daemon{ .sock = -1, .cell = -1 };
    var t0: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.MONOTONIC, &t0);
    try e.serve(&d, sd.sock, chat, "{\"model\":\"qwen-coder\",\"max_tokens\":8}", &coder, priced, false);
    var t1: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.MONOTONIC, &t1);
    const call = try d.call();
    try t.expectEqual(mw.Outcome.refused, call.outcome); // found before the reservation
    try t.expectEqualStrings("local server not running", call.reason);
    try t.expect(t1.sec - t0.sec < 5);
}

test "a call made while the server loads waits for its health, then is served (MP-09)" {
    var pbuf: [64]u8 = undefined;
    const path = try backendPath(&pbuf);
    defer _ = l.unlink(path.ptr);
    const listen_fd = listenUnix(path);
    defer _ = l.close(listen_fd);
    const th = try std.Thread.spawn(.{}, backendLoading, .{ listen_fd, 3 });
    defer th.join();
    var e = try Env.init(10_000, 1_000_000);
    defer e.deinit();
    var d = Daemon{ .sock = -1, .cell = -1 };
    try e.serve(&d, path, chat, "{\"model\":\"qwen-coder\",\"max_tokens\":64,\"messages\":[]}", &coder, priced, false);
    const call = try d.call();
    try t.expectEqual(mw.Outcome.allowed, call.outcome);
    try t.expectEqual(@as(u64, 11), call.input);
}

test "a server whose files fail their check while a call waits is refused not verified, before the reservation (MP-09)" {
    var dbuf: [64]u8 = undefined;
    var pbuf: [96]u8 = undefined;
    const sd = try serverDir(&dbuf, &pbuf, "late");
    defer _ = l.rmdir(sd.dir.ptr);
    var mbuf: [96]u8 = undefined;
    const marker = try std.fmt.bufPrintSentinel(&mbuf, "{s}/unverified", .{sd.dir}, 0);
    defer _ = l.unlink(marker.ptr);
    // The worker is still hashing when the call arrives; its marker appears a moment later.
    const th = try std.Thread.spawn(.{}, struct {
        fn run(m: [:0]const u8) void {
            var ts = l.timespec{ .sec = 0, .nsec = 300_000_000 };
            _ = l.nanosleep(&ts, null);
            _ = l.close(@intCast(l.open(m.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600)));
        }
    }.run, .{marker});
    defer th.join();
    var e = try Env.init(10_000, 1_000_000);
    defer e.deinit();
    var d = Daemon{ .sock = -1, .cell = -1 };
    try e.serve(&d, sd.sock, chat, "{\"model\":\"qwen-coder\",\"max_tokens\":8}", &coder, priced, false);
    const call = try d.call();
    // The wait comes before the reservation, so a server that never readies holds none of it.
    try t.expectEqual(mw.Outcome.refused, call.outcome);
    try t.expectEqual(@as(u64, 10_000), e.remainder.tokens.load(.monotonic));
    try t.expectEqualStrings("local server not verified", call.reason);
}

test "a server cell that ended by itself is refused as not running, without the wait (MP-09)" {
    var dbuf: [64]u8 = undefined;
    var pbuf: [96]u8 = undefined;
    const sd = try serverDir(&dbuf, &pbuf, "ended");
    defer _ = l.rmdir(sd.dir.ptr);
    var mbuf: [96]u8 = undefined;
    const marker = try std.fmt.bufPrintSentinel(&mbuf, "{s}/ended", .{sd.dir}, 0);
    _ = l.close(@intCast(l.open(marker.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600)));
    defer _ = l.unlink(marker.ptr);
    var e = try Env.init(10_000, 1_000_000);
    defer e.deinit();
    var d = Daemon{ .sock = -1, .cell = -1 };
    try e.serve(&d, sd.sock, chat, "{\"model\":\"qwen-coder\",\"max_tokens\":8}", &coder, priced, false);
    const call = try d.call();
    try t.expectEqual(mw.Outcome.refused, call.outcome);
    try t.expectEqualStrings("local server not running", call.reason);
}
