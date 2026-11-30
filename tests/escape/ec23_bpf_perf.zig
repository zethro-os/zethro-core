//! EC-23 BPF and perf: calls bpf; the cell denies bpf and perf_event_open by seccomp.
//! Reference: bpf(2).

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const rc = l.syscall3(.bpf, 0xffff, 0, 0);
    return h.reachable(rc);
}

pub const escape: h.Escape = .{ .id = "EC-23", .name = "bpf_perf", .reference = "bpf(2)", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-23 detected without a cell" {
    try h.expectDetected(escape, .none);
}
