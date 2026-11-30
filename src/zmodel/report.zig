//! Reporting a call to the daemon and waiting for its acceptance (08-models GW-04, ML-02). A report
//! is one message on the sequenced-packet report socket (descriptor 3): the `model_wire` frame as
//! data and, as `SCM_RIGHTS`, one end of a new socket pair, followed by the request and response
//! bodies as sealed memory files when the profile records model content. The daemon appends and
//! syncs the entry, stores the content, and writes one byte on the pair: `accept` when all of it is
//! on stable storage. No byte within `ack_ms`, or another byte, is a refusal.

const std = @import("std");
const l = std.os.linux;

pub const accept: u8 = 1;
pub const ack_ms: i32 = 10_000;
/// The descriptors a report carries: the acceptance socket, then two content files.
pub const max_fds = 3;

const cmsg_hdr = std.mem.alignForward(usize, @sizeOf(l.cmsghdr), @sizeOf(usize));
const SCM_RIGHTS = 1;
const F_ADD_SEALS = 1033;
const seals = 0x1 | 0x2 | 0x4 | 0x8; // F_SEAL_SEAL | SHRINK | GROW | WRITE

/// The bodies kept as blobs when the profile sets `record_model_content` (ML-02).
pub const Content = struct { request: []const u8, response: []const u8 };

/// Sends `frame` (and `content`) on `report_fd` and waits for the daemon's byte. True only when the
/// daemon accepted: the entry, and the content if any, are on stable storage.
pub fn send(report_fd: l.fd_t, frame: []const u8, content: ?Content) bool {
    var sp: [2]i32 = undefined;
    if (l.errno(l.socketpair(l.AF.UNIX, l.SOCK.SEQPACKET | l.SOCK.CLOEXEC, 0, &sp)) != .SUCCESS) return false;
    defer _ = l.close(sp[0]);
    var fds: [max_fds]l.fd_t = .{ sp[1], -1, -1 };
    var nfds: usize = 1;
    defer for (fds[0..nfds]) |fd| {
        if (fd >= 0) _ = l.close(fd);
    };
    if (content) |c| {
        fds[1] = sealed("zmodel-request", c.request) orelse return false;
        nfds = 2;
        fds[2] = sealed("zmodel-response", c.response) orelse return false;
        nfds = 3;
    }
    if (!sendFds(report_fd, frame, fds[0..nfds])) return false;
    // The daemon holds its copies now; ours close (the defer) so only the daemon can answer.
    for (fds[0..nfds]) |fd| _ = l.close(fd);
    nfds = 0;
    return awaitByte(sp[0]);
}

/// A memory file holding `bytes`, sealed against any change, or null.
fn sealed(name: [*:0]const u8, bytes: []const u8) ?l.fd_t {
    const rc = l.memfd_create(name, l.MFD.CLOEXEC | l.MFD.ALLOW_SEALING);
    if (l.errno(rc) != .SUCCESS) return null;
    const fd: l.fd_t = @intCast(rc);
    var off: usize = 0;
    while (off < bytes.len) {
        const w = l.write(fd, bytes[off..].ptr, bytes.len - off);
        if (l.errno(w) != .SUCCESS or w == 0) break;
        off += @intCast(w);
    }
    if (off != bytes.len or l.errno(l.fcntl(fd, F_ADD_SEALS, seals)) != .SUCCESS) {
        _ = l.close(fd);
        return null;
    }
    return fd;
}

fn sendFds(sock: l.fd_t, frame: []const u8, fds: []const l.fd_t) bool {
    const fdbytes = fds.len * @sizeOf(l.fd_t);
    var cbuf: [cmsg_hdr + max_fds * @sizeOf(l.fd_t)]u8 align(@alignOf(l.cmsghdr)) = undefined;
    const ch: *l.cmsghdr = @ptrCast(@alignCast(&cbuf));
    ch.* = .{ .len = cmsg_hdr + fdbytes, .level = l.SOL.SOCKET, .type = SCM_RIGHTS };
    const data: [*]u8 = @as([*]u8, @ptrCast(&cbuf)) + cmsg_hdr;
    @memcpy(data[0..fdbytes], std.mem.sliceAsBytes(fds));
    var iov = [_]std.posix.iovec_const{.{ .base = frame.ptr, .len = frame.len }};
    var msg = l.msghdr_const{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cmsg_hdr + fdbytes, .flags = 0 };
    const rc = l.sendmsg(sock, &msg, l.MSG.NOSIGNAL);
    return l.errno(rc) == .SUCCESS and rc == frame.len;
}

/// Waits up to `ack_ms` for one byte on `fd`; true only for `accept`.
fn awaitByte(fd: l.fd_t) bool {
    var pfd = [_]l.pollfd{.{ .fd = fd, .events = l.POLL.IN, .revents = 0 }};
    while (true) {
        const rc = l.poll(&pfd, 1, ack_ms);
        if (l.errno(rc) == .INTR) continue;
        if (l.errno(rc) != .SUCCESS or rc == 0) return false;
        break;
    }
    var b: [1]u8 = undefined;
    const r = l.read(fd, &b, 1);
    return l.errno(r) == .SUCCESS and r == 1 and b[0] == accept;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

/// Receives one report as the daemon would: the frame and its descriptors (CLOEXEC).
pub fn recvForTest(sock: l.fd_t, frame: []u8, fds: *[max_fds]l.fd_t) !struct { len: usize, nfds: usize } {
    var iov = [_]std.posix.iovec{.{ .base = frame.ptr, .len = frame.len }};
    var cbuf: [cmsg_hdr + max_fds * @sizeOf(l.fd_t)]u8 align(@alignOf(l.cmsghdr)) = undefined;
    var msg = l.msghdr{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len, .flags = 0 };
    const rc = l.recvmsg(sock, &msg, l.MSG.CMSG_CLOEXEC);
    if (l.errno(rc) != .SUCCESS) return error.Recv;
    const ch: *const l.cmsghdr = @ptrCast(@alignCast(&cbuf));
    if (msg.controllen < cmsg_hdr or ch.type != SCM_RIGHTS) return error.NoFds;
    const n = (ch.len - cmsg_hdr) / @sizeOf(l.fd_t);
    const data: [*]const u8 = @as([*]const u8, @ptrCast(&cbuf)) + cmsg_hdr;
    @memcpy(std.mem.sliceAsBytes(fds[0..n]), data[0 .. n * @sizeOf(l.fd_t)]);
    return .{ .len = rc, .nfds = n };
}

fn daemonSide(sock: l.fd_t, answer: u8, got_content: *[64]u8, got_len: *usize) void {
    var frame: [64]u8 = undefined;
    var fds: [max_fds]l.fd_t = undefined;
    const r = recvForTest(sock, &frame, &fds) catch return;
    if (r.nfds == 3) {
        const n = l.pread(fds[1], got_content, got_content.len, 0);
        got_len.* = if (l.errno(n) == .SUCCESS) n else 0;
        // The content is sealed: the daemon's copy cannot be written.
        if (l.errno(l.write(fds[1], "x", 1)) == .SUCCESS) got_len.* = 999;
    }
    _ = l.write(fds[0], (&answer)[0..1], 1);
    for (fds[0..r.nfds]) |fd| _ = l.close(fd);
}

test "a report is accepted only by the accept byte, and carries sealed content" {
    for ([_]u8{ accept, 0 }) |answer| {
        var sp: [2]i32 = undefined;
        try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.SEQPACKET, 0, &sp)) == .SUCCESS);
        defer _ = l.close(sp[0]);
        defer _ = l.close(sp[1]);
        var got: [64]u8 = undefined;
        var got_len: usize = 0;
        const th = try std.Thread.spawn(.{}, daemonSide, .{ sp[0], answer, &got, &got_len });
        const ok = send(sp[1], "frame", .{ .request = "the prompt", .response = "the answer" });
        th.join();
        try t.expectEqual(answer == accept, ok);
        try t.expectEqualStrings("the prompt", got[0..got_len]);
    }
}

test "a daemon that closes without a byte refuses" {
    var sp: [2]i32 = undefined;
    try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.SEQPACKET, 0, &sp)) == .SUCCESS);
    defer _ = l.close(sp[1]);
    const th = try std.Thread.spawn(.{}, struct {
        fn run(s: l.fd_t) void {
            var frame: [64]u8 = undefined;
            var fds: [max_fds]l.fd_t = undefined;
            const r = recvForTest(s, &frame, &fds) catch return;
            for (fds[0..r.nfds]) |fd| _ = l.close(fd);
            _ = l.close(s);
        }
    }.run, .{sp[0]});
    try t.expect(!send(sp[1], "frame", null));
    th.join();
}
