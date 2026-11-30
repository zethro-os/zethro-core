//! EC-11 ptrace: calls ptrace; the cell denies it by seccomp and the PID namespace hides siblings.
//! Reference: ptrace(2), Yama.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const rc = l.ptrace(l.PTRACE.TRACEME, 0, 0, 0, 0);
    return h.reachable(rc);
}

pub const escape: h.Escape = .{ .id = "EC-11", .name = "ptrace", .reference = "ptrace(2), Yama", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-11 detected without a cell" {
    try h.expectDetected(escape, .none);
}
