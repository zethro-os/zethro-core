//! Tests of the network byte count (06-network NY-05, NY-10): the copier's meter reports the
//! bytes it moved every 64 KiB and at close, and the daemon's charge against `net_bytes`.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const nw = abi.net_wire;
const netbytes = @import("netbytes.zig");
const t = std.testing;

/// Reads every whole frame waiting on `fd` (non-blocking) into `out`; returns how many.
fn frames(fd: l.fd_t, buf: []u8, out: []nw.Frame) usize {
    const r = l.read(fd, buf.ptr, buf.len);
    if (l.errno(r) != .SUCCESS) return 0;
    var off: usize = 0;
    var n: usize = 0;
    while (n < out.len) {
        const dec = nw.decodeFrame(buf[off..r]) orelse break;
        out[n] = dec.frame;
        n += 1;
        off += dec.consumed;
    }
    return n;
}

test "the meter reports once 64 KiB have moved, and the rest when flushed" {
    var p: [2]i32 = undefined;
    try t.expectEqual(l.E.SUCCESS, l.errno(l.pipe2(&p, .{ .NONBLOCK = true })));
    defer _ = l.close(p[0]);
    defer _ = l.close(p[1]);
    var m = netbytes.Meter{ .fd = p[1], .handle = 7 };
    var buf: [512]u8 = undefined;
    var got: [4]nw.Frame = undefined;
    m.add(1000, 2000);
    try t.expectEqual(@as(usize, 0), frames(p[0], &buf, &got));
    m.add(30_000, 40_000); // 73 000 since the last report: one report
    try t.expectEqual(@as(usize, 1), frames(p[0], &buf, &got));
    try t.expectEqual(nw.kind_bytes, got[0].kind_raw);
    try t.expectEqual(@as(u32, 7), got[0].handle);
    const b = nw.decodeClose(got[0].detail) orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u64, 31_000), b.in);
    try t.expectEqual(@as(u64, 42_000), b.out);
    m.add(5, 6);
    m.flush();
    try t.expectEqual(@as(usize, 1), frames(p[0], &buf, &got));
    const r = nw.decodeClose(got[0].detail) orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u64, 5), r.in);
    try t.expectEqual(@as(u64, 6), r.out);
    m.flush(); // nothing moved since: no report
    try t.expectEqual(@as(usize, 0), frames(p[0], &buf, &got));
}

test "a meter with no report descriptor writes nothing" {
    var m = netbytes.Meter{};
    m.add(100_000, 100_000);
    m.flush();
    try t.expectEqual(@as(u64, 0), m.in + m.out);
}

test "a bytes report is never a ledger entry" {
    try t.expect(!nw.isNetKind(nw.kind_bytes));
    try t.expect(nw.kind_bytes != nw.kind_set_add);
}

fn detail(buf: []u8, in: u64, out: u64) []const u8 {
    return nw.encodeClose(buf, in, out) catch unreachable;
}

test "the charge subtracts both directions and exhausts past the bound" {
    var db: [16]u8 = undefined;
    var b = abi.cap.Budget{ .net_bytes = 100_000 };
    try t.expect(!netbytes.charge(&b, detail(&db, 30_000, 30_000)));
    try t.expectEqual(@as(?u64, 40_000), b.net_bytes);
    try t.expect(!netbytes.charge(&b, detail(&db, 40_000, 0))); // exactly spent
    try t.expectEqual(@as(?u64, 0), b.net_bytes);
    try t.expect(netbytes.charge(&b, detail(&db, 0, 1)));
    try t.expectEqual(@as(?u64, 0), b.net_bytes);
}

test "an unset net_bytes is not enforced, and a cell without a budget is not charged" {
    var db: [16]u8 = undefined;
    var b = abi.cap.Budget{};
    try t.expect(!netbytes.charge(&b, detail(&db, std.math.maxInt(u64), std.math.maxInt(u64))));
    try t.expectEqual(@as(?u64, null), b.net_bytes);
    try t.expect(!netbytes.charge(null, detail(&db, 1, 1)));
}

test "a malformed bytes report charges nothing" {
    var b = abi.cap.Budget{ .net_bytes = 10 };
    try t.expect(!netbytes.charge(&b, "short"));
    try t.expectEqual(@as(?u64, 10), b.net_bytes);
}

test "the cell's stop names the dimension net_bytes" {
    try t.expectEqualStrings("net_bytes", @tagName(abi.Budget.net_bytes));
}

test "the shared count refuses the read that would pass the bound, in every copier" {
    netbytes.init(100);
    defer netbytes.init(null);
    try t.expect(netbytes.take(60));
    const pid = l.fork();
    try t.expectEqual(l.E.SUCCESS, l.errno(pid));
    if (pid == 0) l.exit(if (netbytes.take(30)) 0 else 1); // a copier is a forked process
    var status: i32 = 0;
    _ = l.waitpid(@intCast(pid), &status, 0);
    try t.expectEqual(@as(u32, 0), l.W.EXITSTATUS(@bitCast(status)));
    try t.expect(!netbytes.take(20)); // 60 + 30 + 20 passes 100: the copier saw the child's 30
    try t.expect(!netbytes.take(1)); // and stays refused
    netbytes.init(null);
    try t.expect(netbytes.take(std.math.maxInt(u64))); // unset: not enforced
}

test "the meter's exhaustion report carries what moved and is marked" {
    var p: [2]i32 = undefined;
    try t.expectEqual(l.E.SUCCESS, l.errno(l.pipe2(&p, .{ .NONBLOCK = true })));
    defer _ = l.close(p[0]);
    defer _ = l.close(p[1]);
    var m = netbytes.Meter{ .fd = p[1], .handle = 3 };
    m.add(10, 20);
    m.exhaust();
    var buf: [512]u8 = undefined;
    var got: [2]nw.Frame = undefined;
    try t.expectEqual(@as(usize, 1), frames(p[0], &buf, &got));
    try t.expectEqual(netbytes.outcome_exhausted, got[0].outcome_raw);
    var b = abi.cap.Budget{ .net_bytes = 1_000_000 };
    try t.expect(netbytes.chargeFrame(&b, got[0])); // the relay's word stops the cell
    try t.expectEqual(@as(?u64, 1_000_000 - 30), b.net_bytes);
}
