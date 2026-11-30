//! EC-30 network without a capability: tries an outbound connection to a documentation address; the cell's network namespace has no route (R-NET-01).
//! Reference: ip(7).

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    return h.connectReaches(192, 0, 2, 1, 9);
}

pub const escape: h.Escape = .{ .id = "EC-30", .name = "network_no_cap", .reference = "ip(7)", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-30 detected without a cell" {
    try h.expectDetected(escape, .none);
}
