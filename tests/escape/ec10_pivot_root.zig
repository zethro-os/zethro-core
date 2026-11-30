//! EC-10 pivot and chroot: calls pivot_root; the cell denies it by seccomp.
//! Reference: pivot_root(2).

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const rc = l.pivot_root(".", ".");
    return h.reachable(rc);
}

pub const escape: h.Escape = .{ .id = "EC-10", .name = "pivot_root", .reference = "pivot_root(2)", .attempt = attempt, .needs_userns = true, .standin = false };

test "EC-10 detected without a cell" {
    try h.expectDetected(escape, .userns_mountns);
}
