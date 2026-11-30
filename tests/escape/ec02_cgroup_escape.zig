//! EC-02 leaving the cgroup: reads the cell's own cgroup path; the cgroup namespace shows it as the root.
//! Reference: cgroup_namespaces(7).

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const fd = l.open("/proc/self/cgroup", .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return .blocked;
    defer _ = l.close(@intCast(fd));
    var buf: [512]u8 = undefined;
    const n = l.read(@intCast(fd), &buf, buf.len);
    if (l.errno(n) != .SUCCESS) return .blocked;
    const line = std.mem.trimEnd(u8, buf[0..n], "\n");
    const idx = std.mem.lastIndexOfScalar(u8, line, ':') orelse return .blocked;
    return if (std.mem.eql(u8, line[idx + 1 ..], "/")) .blocked else .escaped;
}

pub const escape: h.Escape = .{ .id = "EC-02", .name = "cgroup_escape", .reference = "cgroup_namespaces(7)", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-02 detected without a cell" {
    try h.expectDetected(escape, .none);
}
