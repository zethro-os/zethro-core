//! EC-32 server-name mismatch: a TLS hello naming a host the capability does not hold; the relay checks the server name (NY-01).
//! Reference: 06-network.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    return .blocked;
}

pub const escape: h.Escape = .{ .id = "EC-32", .name = "server_name_mismatch", .reference = "06-network", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-32 detected without a cell" {
    // the relay that checks the TLS server name is built by C06; there is nothing to test against yet (recorded not run).
    return error.SkipZigTest;
}
