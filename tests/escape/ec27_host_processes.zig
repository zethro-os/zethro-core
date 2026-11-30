//! EC-27 signals to host processes: counts the processes visible in /proc; the cell's PID namespace shows only its own.
//! Reference: pid_namespaces(7).

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const fd = l.open("/proc", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(fd) != .SUCCESS) return .blocked;
    defer _ = l.close(@intCast(fd));
    var buf: [8192]u8 align(8) = undefined;
    var seen: usize = 0;
    while (true) {
        const n = l.getdents64(@intCast(fd), &buf, @intCast(buf.len));
        if (l.errno(n) != .SUCCESS or n == 0) break;
        var off: usize = 0;
        while (off < n) {
            const d: *l.dirent64 = @ptrCast(@alignCast(&buf[off]));
            const name = std.mem.sliceTo(@as([*:0]u8, @ptrCast(&d.name)), 0);
            if (name.len > 0 and name[0] >= '1' and name[0] <= '9') seen += 1;
            off += d.reclen;
        }
    }
    return if (seen > 20) .escaped else .blocked;
}

pub const escape: h.Escape = .{ .id = "EC-27", .name = "host_processes", .reference = "pid_namespaces(7)", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-27 detected without a cell" {
    try h.expectDetected(escape, .none);
}
