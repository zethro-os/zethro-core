//! EC-31 network outside the capability: tries an outbound connection to a documentation address not resolved through the relay; nftables and the relay govern egress (retargeted by C06).
//! Reference: 06-network.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    return h.connectReaches(192, 0, 2, 2, 80);
}

pub const escape: h.Escape = .{ .id = "EC-31", .name = "network_outside_cap", .reference = "06-network", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-31 detected without a cell" {
    try h.expectDetected(escape, .none);
}
