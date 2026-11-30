//! The cell's side of the relay's order (06-network NY-12): process 1 of a cell with a `net`
//! capability writes `w` on its return channel after step 7 and waits for the daemon's `g`
//! before step 8, so its command never runs before its relay listens. Any other answer, or the
//! channel's end, fails the build.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const nw = abi.net_wire;

pub const Error = error{RelayNotReady};

pub fn awaitGo(ret: l.fd_t) Error!void {
    if (l.write(ret, &[_]u8{nw.gate_wait}, 1) != 1) return error.RelayNotReady;
    var b: [1]u8 = undefined;
    while (true) {
        const r = l.read(ret, &b, 1);
        if (l.errno(r) == .INTR) continue;
        if (l.errno(r) != .SUCCESS or r != 1 or b[0] != nw.gate_go) return error.RelayNotReady;
        return;
    }
}

test "the cell waits for the go-ahead and fails on anything else (NY-12)" {
    var sp: [2]l.fd_t = undefined;
    try std.testing.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0, &sp)) == .SUCCESS);
    try std.testing.expectEqual(@as(usize, 1), l.write(sp[1], &[_]u8{nw.gate_go}, 1));
    try awaitGo(sp[0]);
    var b: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), l.read(sp[1], &b, 1));
    try std.testing.expectEqual(nw.gate_wait, b[0]);
    _ = l.close(sp[1]); // the daemon's end gone: no go-ahead
    try std.testing.expectError(error.RelayNotReady, awaitGo(sp[0]));
    _ = l.close(sp[0]);
}

test "another answer, or the daemon's end after the wait, is no go-ahead" {
    var sp: [2]l.fd_t = undefined;
    try std.testing.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0, &sp)) == .SUCCESS);
    try std.testing.expectEqual(@as(usize, 1), l.write(sp[1], "x", 1));
    try std.testing.expectError(error.RelayNotReady, awaitGo(sp[0])); // writes w, reads x
    _ = l.shutdown(sp[1], l.SHUT.WR); // the daemon reads the wait, then answers nothing
    try std.testing.expectError(error.RelayNotReady, awaitGo(sp[0]));
    _ = l.close(sp[0]);
    _ = l.close(sp[1]);
}
