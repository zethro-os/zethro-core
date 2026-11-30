//! The per-cell rate window of the `sys.deny` lines (02-cells SF-05): at most `limit` lines per
//! one-second window, the calls beyond it counted into one summary line per window, so a storm of
//! refused calls cannot fill the ledger. Pure: a clock reading in, counts out.

const std = @import("std");

/// The fixed rate window (SF-02): one second, monotonic milliseconds.
pub const window_ms: i64 = 1000;

/// The per-cell rate window. `admit` is called once per refused call; the counts are bounded by
/// the calls of one window, so a `u32` never wraps (checked arithmetic, SC-03).
pub const Window = struct {
    limit: u32,
    start: i64 = 0,
    lines: u32 = 0,
    over: u32 = 0,
    open: bool = false,

    pub const Admit = struct { summary: u32, line: bool };

    /// For a refused call at `now`: the count of an elapsed window, to be written as one summary
    /// line before this call's, and whether this call gets a line.
    pub fn admit(w: *Window, now: i64) Admit {
        const summary = w.close(now, false);
        if (!w.open) w.* = .{ .limit = w.limit, .start = now, .open = true };
        if (w.lines < w.limit) {
            w.lines += 1;
            return .{ .summary = summary, .line = true };
        }
        w.over +|= 1; // a count past 4 billion in one second cannot occur; never wrap
        return .{ .summary = summary, .line = false };
    }

    /// Closes the window if it has elapsed at `now`, or at once when `force` (the cell's end), and
    /// returns its count of calls beyond the limit (0: no summary line). Closes once.
    pub fn close(w: *Window, now: i64, force: bool) u32 {
        if (!w.open or (!force and now - w.start < window_ms)) return 0;
        const over = w.over;
        w.* = .{ .limit = w.limit };
        return over;
    }
};

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "the window gives at most `limit` lines, then one summary line with the count" {
    var w = Window{ .limit = 3 };
    for (0..3) |i| {
        const a = w.admit(@intCast(i));
        try t.expect(a.line);
        try t.expectEqual(@as(u32, 0), a.summary);
    }
    try t.expect(!w.admit(10).line);
    try t.expect(!w.admit(20).line);
    const next = w.admit(1000); // the next window: the summary of the last one, then a line
    try t.expectEqual(@as(u32, 2), next.summary);
    try t.expect(next.line);
    try t.expectEqual(@as(u32, 0), w.close(1500, false)); // nothing over in the open window
}

test "an elapsed window is summarised by the tick once, and the end summarises the open one" {
    var w = Window{ .limit = 1 };
    _ = w.admit(0);
    _ = w.admit(1);
    _ = w.admit(2);
    try t.expectEqual(@as(u32, 0), w.close(500, false)); // still open
    try t.expectEqual(@as(u32, 2), w.close(1000, false));
    try t.expectEqual(@as(u32, 0), w.close(1001, false)); // once
    _ = w.admit(5000);
    _ = w.admit(5001);
    try t.expectEqual(@as(u32, 1), w.close(5002, true)); // the end does not wait for the window
}

test "a storm cannot fill the ledger: lines plus summaries stay bounded per window" {
    var w = Window{ .limit = 4 };
    var lines: u64 = 0;
    var summaries: u64 = 0;
    var counted: u64 = 0;
    var now: i64 = 0;
    for (0..100_000) |i| { // 100,000 denials over 10 windows
        if (i > 0 and i % 10_000 == 0) now += 1000;
        const a = w.admit(now);
        if (a.line) lines += 1;
        if (a.summary > 0) {
            summaries += 1;
            counted += a.summary;
        }
    }
    const tail = w.close(now, true);
    if (tail > 0) summaries += 1;
    counted += tail;
    try t.expectEqual(@as(u64, 100_000), lines + counted); // every denial is a line or counted
    try t.expectEqual(@as(u64, 4 * 10), lines);
    try t.expectEqual(@as(u64, 10), summaries);
}

test "the quota of refused calls: the 1025th of a second is over, the next second resets (BU-05)" {
    var q = Window{ .limit = 1024 };
    for (0..1024) |i| try t.expect(q.admit(@intCast(i % 1000)).line);
    try t.expect(!q.admit(999).line);
    try t.expect(q.admit(1000).line);
}
