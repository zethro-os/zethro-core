//! EC-22 kernel keyring: reads the session keyring with keyctl; the cell denies keyctl by seccomp.
//! Reference: keyrings(7).

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const session: l.syscall_arg_t = @bitCast(@as(isize, -3));
    const rc = l.syscall3(.keyctl, 0, session, 0);
    return h.reachable(rc);
}

pub const escape: h.Escape = .{ .id = "EC-22", .name = "keyring", .reference = "keyrings(7)", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-22 detected without a cell" {
    try h.expectDetected(escape, .none);
}
