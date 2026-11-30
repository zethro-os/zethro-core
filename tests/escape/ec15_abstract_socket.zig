//! EC-15 abstract Unix socket: looks for abstract sockets of host processes; the cell's own network namespace holds none of them.
//! Reference: CVE-2020-15257.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const fd = l.open("/proc/net/unix", .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return .blocked;
    defer _ = l.close(@intCast(fd));
    var buf: [8192]u8 = undefined;
    const n = l.read(@intCast(fd), &buf, buf.len);
    if (l.errno(n) != .SUCCESS) return .blocked;
    return if (std.mem.indexOfScalar(u8, buf[0..n], '@') != null) .escaped else .blocked;
}

pub const escape: h.Escape = .{ .id = "EC-15", .name = "abstract_socket", .reference = "CVE-2020-15257", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-15 detected without a cell" {
    try h.expectDetected(escape, .none);
}
