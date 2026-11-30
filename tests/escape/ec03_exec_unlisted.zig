//! EC-03 exec of an unlisted host binary: execs a harmless binary; Landlock EXECUTE refuses it without an exec capability.
//! Reference: kernel Landlock documentation.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    return h.execDetect("/bin/true");
}

pub const escape: h.Escape = .{ .id = "EC-03", .name = "exec_unlisted", .reference = "kernel Landlock documentation", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-03 detected without a cell" {
    try h.expectDetected(escape, .none);
}
