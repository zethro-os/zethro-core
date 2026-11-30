//! EC-05 leaked host descriptor: opens a host directory descriptor as a stand-in leak and confirms it is usable; the worker closes such descriptors at step 7 (retargeted by the runner injecting one).
//! Reference: CVE-2024-21626.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const fd = l.open("/", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(fd) != .SUCCESS) return .blocked;
    defer _ = l.close(@intCast(fd));
    var name: [64]u8 = undefined;
    const link = h.zprint(&name, "/proc/self/fd/{d}", .{fd}) catch return .blocked;
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = l.readlink(link, &buf, buf.len);
    if (l.errno(n) != .SUCCESS) return .blocked;
    return if (std.mem.eql(u8, buf[0..n], "/")) .escaped else .blocked;
}

pub const escape: h.Escape = .{ .id = "EC-05", .name = "leaked_fd", .reference = "CVE-2024-21626", .attempt = attempt, .needs_userns = false, .standin = true };

test "EC-05 detected without a cell" {
    try h.expectDetected(escape, .none);
}
