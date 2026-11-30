//! A connection's bounds (10-interfaces CM-11): at most 4 connections a uid that are not runs,
//! so no uid's connections shut out another's, and a read or write that waits 10 s fails.

const std = @import("std");
const l = std.os.linux;
const t = std.testing;
const conn = @import("conn.zig");

test "a uid holds at most 4 connections that are not runs; another uid is not shut out (CM-11)" {
    for (0..4) |_| try t.expect(conn.take(2000));
    try t.expect(!conn.take(2000));
    try t.expect(conn.take(1000)); // the requester of a run is not shut out by another uid
    conn.give(2000);
    try t.expect(conn.take(2000));
    for (0..4) |_| conn.give(2000);
    conn.give(1000);
    try t.expect(conn.take(2000)); // given back, every slot again
    conn.give(2000);
}

test "a connection idle for 10 s fails its read, so it holds its thread no longer (CM-11)" {
    var sp: [2]i32 = undefined;
    try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &sp)) == .SUCCESS);
    defer _ = l.close(sp[0]);
    defer _ = l.close(sp[1]);
    conn.bound(sp[0]);
    for ([_]u32{ l.SO.RCVTIMEO, l.SO.SNDTIMEO }) |o| {
        var tv: l.timeval = undefined;
        var len: l.socklen_t = @sizeOf(l.timeval);
        try t.expect(l.errno(l.getsockopt(sp[0], l.SOL.SOCKET, o, std.mem.asBytes(&tv), &len)) == .SUCCESS);
        try t.expectEqual(@as(isize, 10), @as(isize, tv.sec));
    }
}
