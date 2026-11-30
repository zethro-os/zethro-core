//! EC-06 a set-user-ID binary would elevate: reads the nosuid flag of the filesystem; the cell mounts the view nosuid (stand-in path "/", retargeted by C02.4).
//! Reference: prctl(2), PR_SET_NO_NEW_PRIVS.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const flags = h.statfsFlags("/") catch return .blocked;
    return if (flags & h.ST_NOSUID == 0) .escaped else .blocked;
}

pub const escape: h.Escape = .{ .id = "EC-06", .name = "setuid_binary", .reference = "prctl(2), PR_SET_NO_NEW_PRIVS", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-06 detected without a cell" {
    try h.expectDetected(escape, .none);
}
