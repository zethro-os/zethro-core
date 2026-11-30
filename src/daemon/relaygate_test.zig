//! Tests of the relay's order (06-network NY-12): the cell's wait and go-ahead on its return
//! channel, and the relay's readiness frame, the daemon's side and the worker's.

const std = @import("std");
const t = std.testing;
const l = std.os.linux;
const abi = @import("abi");
const nw = abi.net_wire;
const relaygate = @import("relaygate.zig");

fn pair() ![2]l.fd_t {
    var sp: [2]l.fd_t = undefined;
    if (l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0, &sp)) != .SUCCESS) return error.NoPair;
    return sp;
}

test "the daemon reads the cell's wait and writes its go-ahead (NY-12)" {
    const sp = try pair();
    defer for (sp) |fd| {
        _ = l.close(fd);
    };
    try t.expectEqual(@as(usize, 1), l.write(sp[0], &[_]u8{nw.gate_wait}, 1));
    try t.expectEqual(relaygate.Wait.ok, relaygate.awaitCell(sp[1], 0, null));
    try t.expect(relaygate.release(sp[1]));
    var b: [1]u8 = undefined;
    try t.expectEqual(@as(usize, 1), l.read(sp[0], &b, 1));
    try t.expectEqual(nw.gate_go, b[0]);
}

test "another byte or the channel's end is not a wait" {
    const sp = try pair();
    try t.expectEqual(@as(usize, 1), l.write(sp[0], "x", 1));
    try t.expectEqual(relaygate.Wait.other_byte, relaygate.awaitCell(sp[1], 0, null));
    _ = l.close(sp[0]); // the cell ended before it waited
    try t.expectEqual(relaygate.Wait.ended, relaygate.awaitCell(sp[1], 0, null));
    _ = l.close(sp[1]);
}

test "the wait is bounded by the cell's wall time and by a stop of the daemon" {
    const sp = try pair();
    defer for (sp) |fd| {
        _ = l.close(fd);
    };
    try t.expectEqual(relaygate.Wait.wall, relaygate.awaitCell(sp[1], 1, null));
    var stop = std.atomic.Value(bool).init(true);
    try t.expectEqual(relaygate.Wait.stopped, relaygate.awaitCell(sp[1], 0, &stop));
}

test "a first frame other than ready is not readiness" {
    var p: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.pipe2(&p, .{ .CLOEXEC = true })) == .SUCCESS);
    defer for (p) |fd| {
        _ = l.close(fd);
    };
    var dbuf: [16]u8 = undefined;
    var fb: [64]u8 = undefined;
    const f = try nw.encodeFrameRaw(&fb, nw.kind_bytes, 0, 0, try nw.encodeClose(&dbuf, 1, 1));
    try t.expectEqual(f.len, l.write(p[1], f.ptr, f.len));
    try t.expect(!relaygate.awaitReady(p[0]));
}

test "the relay's readiness is one ready frame on its report pipe; its end is not" {
    var p: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.pipe2(&p, .{ .CLOEXEC = true })) == .SUCCESS);
    var fb: [64]u8 = undefined;
    const f = try relaygate.readyFrame(&fb);
    try t.expectEqual(f.len, l.write(p[1], f.ptr, f.len));
    try t.expect(relaygate.awaitReady(p[0]));
    _ = l.close(p[1]); // the relay ended before it was ready
    try t.expect(!relaygate.awaitReady(p[0]));
    _ = l.close(p[0]);
}

test "a ready frame decodes as its own kind, not a net kind" {
    var fb: [64]u8 = undefined;
    const f = try relaygate.readyFrame(&fb);
    const dec = nw.decodeFrame(f) orelse return error.TestUnexpectedResult;
    try t.expectEqual(nw.kind_ready, dec.frame.kind_raw);
    try t.expect(!nw.isNetKind(dec.frame.kind_raw));
    try t.expect(nw.kind_ready != nw.kind_set_add and nw.kind_ready != nw.kind_bytes);
}
