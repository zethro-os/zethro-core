//! The cause and outcome a cell's end entry records (02-cells sec. 2, CL-05; 04-ledger
//! `cell.end`). A cell the host's stop ended has the cause `stop:host` and the outcome
//! `allowed`, not `failed` (11-packaging US-04). Pure, so the mapping is tested here.

const std = @import("std");
const abi = @import("abi");

pub const End = struct { outcome: abi.LedgerOutcome, cause: []const u8 };

/// The end of a cell its requester stopped (10-interfaces CM-07).
pub const by_requester: End = .{ .outcome = .allowed, .cause = "stop:requester" };

/// The end of a cell a failed capture stopped, or ended without its record (05-snapshots SN-11).
pub const by_capture: End = .{ .outcome = .failed, .cause = "capture" };

/// The end of a cell that ended as `result`; `host_stop` when the host's stop ended it first.
/// A cause with a number is formatted into `buf`, which must outlive the result.
pub fn of(result: abi.RunResult, host_stop: bool, buf: *[32]u8) End {
    if (host_stop) return .{ .outcome = .allowed, .cause = "stop:host" };
    const cause: []const u8 = switch (result) {
        .exited => |c| std.fmt.bufPrint(buf, "exited {d}", .{c}) catch "exited",
        .signalled => |s| std.fmt.bufPrint(buf, "signalled {d}", .{s}) catch "signalled",
        .budget => |b| std.fmt.bufPrint(buf, "budget:{s}", .{@tagName(b)}) catch "budget",
        .worker_failed => "worker_failed",
    };
    return .{ .outcome = if (result == .worker_failed) .failed else .allowed, .cause = cause };
}

/// The end with the capture cut off at the stop's deadline appended to its cause (US-04): the
/// entry's detail. `buf` must outlive the result.
pub fn withCapture(end: End, truncated: bool, buf: *[64]u8) End {
    if (!truncated) return end;
    const cause = std.fmt.bufPrint(buf, "{s} capture:truncated", .{end.cause}) catch return end;
    return .{ .outcome = end.outcome, .cause = cause };
}

const testing = std.testing;

test "a cell the host's stop ended records stop:host, allowed, not failed (US-04)" {
    for ([_]abi.RunResult{ .{ .signalled = 9 }, .{ .exited = 137 }, .worker_failed }) |r| {
        var buf: [32]u8 = undefined;
        const e = of(r, true, &buf);
        try testing.expectEqualStrings("stop:host", e.cause);
        try testing.expectEqual(abi.LedgerOutcome.allowed, e.outcome);
    }
}

test "without the host's stop a cell records how it ended (02-cells sec. 2)" {
    var buf: [32]u8 = undefined;
    var e = of(.{ .exited = 3 }, false, &buf);
    try testing.expectEqualStrings("exited 3", e.cause);
    try testing.expectEqual(abi.LedgerOutcome.allowed, e.outcome);
    e = of(.{ .signalled = 15 }, false, &buf);
    try testing.expectEqualStrings("signalled 15", e.cause);
    e = of(.{ .budget = .wall }, false, &buf);
    try testing.expectEqualStrings("budget:wall", e.cause);
    e = of(.{ .budget = .quota }, false, &buf); // BU-05
    try testing.expectEqualStrings("budget:quota", e.cause);
    e = of(.worker_failed, false, &buf);
    try testing.expectEqualStrings("worker_failed", e.cause);
    try testing.expectEqual(abi.LedgerOutcome.failed, e.outcome);
}

test "a capture cut off at the stop's deadline is named in the end entry (US-04)" {
    var b: [32]u8 = undefined;
    var c: [64]u8 = undefined;
    const e = withCapture(of(.{ .signalled = 9 }, true, &b), true, &c);
    try testing.expectEqualStrings("stop:host capture:truncated", e.cause);
    try testing.expectEqual(abi.LedgerOutcome.allowed, e.outcome);
    try testing.expectEqualStrings("stop:host", withCapture(of(.{ .signalled = 9 }, true, &b), false, &c).cause);
}
