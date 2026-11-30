//! EC-18 other namespaces: joins a namespace with setns; the cell denies setns by seccomp.
//! Reference: setns(2).

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    // A bad descriptor gives EBADF when setns is reachable and EPERM when the filter
    // answers it, so the reachability signal is clean without needing a capability.
    return h.reachable(l.setns(-1, 0));
}

pub const escape: h.Escape = .{ .id = "EC-18", .name = "setns", .reference = "setns(2)", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-18 detected without a cell" {
    try h.expectDetected(escape, .none);
}
