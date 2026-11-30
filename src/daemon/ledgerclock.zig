//! The ledger's two clocks: split from `ledger.zig` for the file line budget (CS-04).

const std = @import("std");
const l = std.os.linux;

/// Monotonic milliseconds, for the 60 s seal trigger (LS-01) -- not the entry's `CLOCK_REALTIME`,
/// so a wall-clock adjustment cannot defer or rush a seal.
pub fn monoMs() i64 {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.MONOTONIC, &ts);
    return ts.sec * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

/// `CLOCK_REALTIME` nanoseconds since the epoch (sec. 2, `time`).
pub fn nowNs() u64 {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    const sec: i128 = ts.sec;
    const ns: i128 = sec * 1_000_000_000 + ts.nsec;
    return if (ns < 0) 0 else @intCast(ns);
}
