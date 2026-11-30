//! The gateway takes a local server's answer only from the server cell's identifier
//! (08-models MP-06), and takes calls only from the daemon's (01-overview OV-14).

const std = @import("std");
const abi = @import("abi");
const l = std.os.linux;
const local = @import("local.zig");
const t = std.testing;

/// A listener at a fresh path, held by this process's user.
fn listener(buf: []u8, fd: *l.fd_t) ![:0]const u8 {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    const stamp = .{ l.getpid(), ts.nsec };
    const path = try std.fmt.bufPrintSentinel(buf, "/tmp/zc-peer-{d}-{d}", stamp, 0);
    const s = l.socket(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0);
    try t.expect(l.errno(s) == .SUCCESS);
    fd.* = @intCast(s);
    var addr = l.sockaddr.un{ .path = undefined };
    @memset(&addr.path, 0);
    @memcpy(addr.path[0..path.len], path);
    const len: l.socklen_t = @intCast(@offsetOf(l.sockaddr.un, "path") + path.len + 1);
    try t.expect(l.errno(l.bind(fd.*, @ptrCast(&addr), len)) == .SUCCESS);
    try t.expect(l.errno(l.listen(fd.*, 4)) == .SUCCESS);
    return path;
}

test "a socket another user listens on is refused, the server cell's is taken (MP-06)" {
    var pbuf: [96]u8 = undefined;
    var fd: l.fd_t = -1;
    const path = try listener(&pbuf, &fd);
    defer {
        _ = l.close(fd);
        _ = l.unlink(path.ptr);
    }
    switch (local.connectUnix(path, l.getuid() + 1)) {
        .foreign => {},
        else => return error.TestUnexpectedResult,
    }
    switch (local.connectUnix(path, l.getuid())) {
        .fd => |c| _ = l.close(c),
        else => return error.TestUnexpectedResult,
    }
}

test "the check of a helper's caller takes the installed daemon's user alone (OV-14)" {
    const installed = abi.install.Install{ .zcore_uid = 997, .subid_base = 200000 };
    try t.expect(abi.install.callerOk(installed, 997));
    try t.expect(!abi.install.callerOk(installed, 1000));
    try t.expect(!abi.install.callerOk(installed, 0));
}
