//! The cell's network bytes (06-network NY-05, NY-10). In the relay: the cell's `net_bytes` bound
//! and one count of the bytes moved, in shared memory made before the first copier is forked, so
//! every copier adds to the same count and none forwards a read that would pass the bound; and the
//! meter each copier reports its bytes with, every 64 KiB and at close. In the daemon: the charge
//! of each report to the cell's `net_bytes` record.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const nw = abi.net_wire;

/// A connection reports its bytes once this many have moved since its last report (NY-10).
pub const step: u64 = 64 * 1024;

/// The frame outcome of a report saying the bound was reached (the copier refused a read).
pub const outcome_exhausted: u8 = 1;

/// The cell's bound, or null when the profile sets none (not enforced, BU-01).
var bound: ?u64 = null;
/// The bytes moved by every copier of the relay, shared across their forks.
var shared: ?*u64 = null;

/// Sets the relay's bound and a zeroed shared count; null removes both. Called once in the relay,
/// before any copier is forked. Without the shared page the bound cannot be held, so every read
/// is refused (fails closed).
pub fn init(b: ?u64) void {
    if (shared) |p| _ = l.munmap(@ptrCast(@alignCast(p)), std.heap.page_size_min);
    shared = null;
    bound = b;
    if (b == null) return;
    const r = l.mmap(null, std.heap.page_size_min, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);
    if (l.errno(r) != .SUCCESS) return;
    const p: *u64 = @ptrFromInt(r);
    p.* = 0;
    shared = p;
}

/// Adds `n` bytes to the shared count before they are forwarded. False when the count passes
/// the bound: the read is not forwarded, the copier reports the exhaustion and ends its
/// connection. Once passed, every later read of every copier is refused.
pub fn take(n: u64) bool {
    const b = bound orelse return true;
    const p = shared orelse return false;
    const prev = @atomicRmw(u64, p, .Add, n, .seq_cst);
    return prev +| n <= b;
}

/// Counts a copier's read of `in` bytes from the destination or `out` bytes from the cell before it
/// is forwarded: false when it would pass the bound, which is reported (`exhaust`) and ends the
/// connection; otherwise the meter counts it.
pub fn move(in: u64, out: u64) bool {
    if (!take(in +| out)) {
        meter.exhaust();
        return false;
    }
    meter.add(in, out);
    return true;
}

/// The bytes one copier moved since its last report, and where it reports them: the relay's
/// report pipe and the connection's capability handle. A meter with no descriptor (outside the
/// relay, in tests) writes nothing.
pub const Meter = struct {
    fd: l.fd_t = -1,
    handle: u32 = 0,
    in: u64 = 0,
    out: u64 = 0,

    /// Counts bytes moved, and reports once 64 KiB have moved since the last report.
    pub fn add(m: *Meter, in: u64, out: u64) void {
        m.in +|= in;
        m.out +|= out;
        if (m.in +| m.out >= step) m.send(0);
    }

    /// Reports what moved since the last report, if anything (at close).
    pub fn flush(m: *Meter) void {
        if (m.in +| m.out > 0) m.send(0);
    }

    /// Reports what moved since the last report, marked as the bound reached.
    pub fn exhaust(m: *Meter) void {
        m.send(outcome_exhausted);
    }

    fn send(m: *Meter, outcome: u8) void {
        defer {
            m.in = 0;
            m.out = 0;
        }
        if (m.fd < 0) return;
        var dbuf: [16]u8 = undefined;
        const detail = nw.encodeClose(&dbuf, m.in, m.out) catch return;
        var fbuf: [64]u8 = undefined;
        const f = nw.encodeFrameRaw(&fbuf, nw.kind_bytes, outcome, m.handle, detail) catch return;
        _ = l.write(m.fd, f.ptr, f.len);
    }
};

/// The copier's meter: each copier is its own process, so one per connection.
pub var meter: Meter = .{};

/// Charges a report's bytes, both directions, to the cell's budget record (the daemon side).
/// True when the charge passes what was left. An unset `net_bytes`, a cell without a budget
/// record, or a malformed report charges nothing.
pub fn charge(b: ?*abi.cap.Budget, detail: []const u8) bool {
    const rec = b orelse return false;
    const bytes = nw.decodeClose(detail) orelse return false;
    if (rec.net_bytes) |*left| {
        const d = bytes.in +| bytes.out;
        const over = d > left.*;
        left.* -|= d;
        return over;
    }
    return false;
}

/// Charges a report and says whether the cell is to stop: past its record, or the relay's word
/// that its bound was reached.
pub fn chargeFrame(b: ?*abi.cap.Budget, frame: nw.Frame) bool {
    const over = charge(b, frame.detail);
    return over or frame.outcome_raw == outcome_exhausted;
}
