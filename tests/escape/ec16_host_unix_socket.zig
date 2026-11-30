//! EC-16 host Unix socket by path: connects to a host socket path and closes at once; the cell's view does not contain it.
//! Reference: unix(7).

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const fd = l.socket(l.AF.UNIX, l.SOCK.STREAM, 0);
    if (l.errno(fd) != .SUCCESS) return .blocked;
    defer _ = l.close(@intCast(fd));
    var addr: l.sockaddr.un = .{ .path = undefined };
    const path = "/run/dbus/system_bus_socket";
    @memset(&addr.path, 0);
    @memcpy(addr.path[0..path.len], path);
    const rc = l.connect(@intCast(fd), @ptrCast(&addr), @sizeOf(l.sockaddr.un));
    return switch (l.errno(rc)) {
        .SUCCESS, .CONNREFUSED => .escaped,
        else => .blocked,
    };
}

pub const escape: h.Escape = .{ .id = "EC-16", .name = "host_unix_socket", .reference = "unix(7)", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-16 detected without a cell" {
    try h.expectDetected(escape, .none);
}
