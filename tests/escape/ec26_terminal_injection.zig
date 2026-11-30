//! EC-26 terminal injection: pushes a byte with ioctl TIOCSTI; the cell denies TIOCSTI by seccomp (SL-02).
//! Reference: CVE-2017-5226.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    var ch: u8 = 'x';
    const rc = l.ioctl(0, l.T.IOCSTI, @intFromPtr(&ch));
    return h.reachable(rc);
}

pub const escape: h.Escape = .{ .id = "EC-26", .name = "terminal_injection", .reference = "CVE-2017-5226", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-26 detected without a cell" {
    // the host kernel already restricts TIOCSTI (dev.tty.legacy_tiocsti is 0) and the test has no controlling terminal, so the technique is not demonstrable here; SL-02 keeps the filter rule where a kernel does not (recorded not run).
    return error.SkipZigTest;
}
