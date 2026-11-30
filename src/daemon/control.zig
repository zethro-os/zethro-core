//! The daemon's control socket and the run stream framing (01-overview sec. 2, 10-interfaces
//! sec. 1). `zc` connects here over the library, sends one run request, and reads the command's
//! output framed with a final result (the run protocol of `abi.run_wire`). This module is the
//! transport; the decisions are the daemon's, and the per-cell socket is `cellsock`.

const std = @import("std");
const trace = @import("trace.zig");
const abi = @import("abi");
const l = std.os.linux;

/// Binds and listens a Unix stream socket at `path`, creating its parent directory and mode
/// 0660 group `zcore` (10-interfaces sec. 1). Used for the daemon's control socket and for each
/// cell's own socket (HD-01).
pub fn listen(path: [:0]const u8) !l.fd_t {
    if (std.fs.path.dirname(path)) |dir| {
        var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
        if (dir.len < dir_buf.len) {
            @memcpy(dir_buf[0..dir.len], dir);
            dir_buf[dir.len] = 0;
            _ = l.mkdir(@ptrCast(&dir_buf), 0o755); // EEXIST is fine
        }
    }
    const sr = l.socket(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0);
    if (l.errno(sr) != .SUCCESS) return error.Socket;
    const fd: l.fd_t = @intCast(sr);
    errdefer _ = l.close(fd);

    _ = l.unlink(path.ptr); // a stale socket from a previous run
    var addr = l.sockaddr.un{ .path = undefined };
    if (path.len >= addr.path.len) return error.PathTooLong;
    @memcpy(addr.path[0..path.len], path);
    addr.path[path.len] = 0;
    const addr_len: l.socklen_t = @intCast(@offsetOf(l.sockaddr.un, "path") + path.len + 1);
    if (l.errno(l.bind(fd, @ptrCast(&addr), addr_len)) != .SUCCESS) return error.Bind;
    _ = l.fchmodat(l.AT.FDCWD, path.ptr, 0o660);
    if (l.errno(l.listen(fd, 16)) != .SUCCESS) return error.Listen;
    return fd;
}

/// Gives the daemon's socket and its directory to group `gid`, the people who use `zc` (OV-05);
/// the daemon is in it by its unit, and changes a group of its own files (11-packaging sec. 4).
pub fn openTo(path: [:0]const u8, gid: u32) !void {
    const dir = std.fs.path.dirname(path) orelse return error.Socket;
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_z = std.fmt.bufPrintSentinel(&buf, "{s}", .{dir}, 0) catch return error.PathTooLong;
    const keep = std.math.maxInt(u32); // the owner stays
    for ([_][:0]const u8{ dir_z, path }, [_]l.mode_t{ 0o750, 0o660 }) |p, mode| {
        const owned = l.fchownat(l.AT.FDCWD, p.ptr, keep, gid, l.AT.SYMLINK_NOFOLLOW);
        if (l.errno(owned) != .SUCCESS) return error.Socket;
        if (l.errno(l.fchmodat(l.AT.FDCWD, p.ptr, mode)) != .SUCCESS) return error.Socket;
    }
}

// --- The run op on the control socket (10-interfaces sec. 1) ----------------------------
//
// A run is a `hello` (SP-04), a `run` request (SP-03), a start response that hands back the
// command's output pipe as a descriptor (SP-05), and a final `end` frame (SP-06). The daemon
// decides; this module only reads and writes the frames.

/// Reads and answers the `hello` that must open a control connection (SP-04) and returns the
/// client's version, which every later request must carry (SP-12); null (after answering
/// `bad_message` or `version`, or on a closed peer) means close without a run.
pub fn greet(arena: std.mem.Allocator, client: l.fd_t) ?u32 {
    const body = (recvFrame(arena, client) catch return null) orelse return null;
    const h = abi.wire.head(arena, body) catch return refuse(arena, client, 0, .bad_message, "frame");
    if (!std.mem.eql(u8, h.value.op, "hello"))
        return refuse(arena, client, h.value.id, .bad_message, "hello first");
    const hi = abi.wire.request(abi.wire.Hello, arena, body) catch
        return refuse(arena, client, h.value.id, .bad_message, "hello");
    const served = abi.wire.negotiate(hi.value.version) orelse
        return refuse(arena, client, h.value.id, .version, "unsupported protocol version");
    const ok = abi.wire.encodeOk(arena, h.value.id, .{ .version = served }) catch return null;
    sendFrame(client, ok) catch return null;
    return hi.value.version;
}

/// Parses the first request after the greeting, a `run`, a `fork` or a merge, which share the
/// shape (`abi.RunArgs`, distinguished by `op`) (SP-03). Null (after answering an error) means
/// close. The returned value borrows `arena`.
pub fn parseRun(arena: std.mem.Allocator, client: l.fd_t, hello_v: u32, body: []const u8) ?abi.RunArgs {
    const h = abi.wire.head(arena, body) catch {
        _ = reject(arena, client, 0, .bad_message, "frame");
        return null;
    };
    if (h.value.v != hello_v) {
        _ = reject(arena, client, h.value.id, .version, abi.wire.version_mismatch); // SP-12
        return null;
    }
    const p = abi.wire.request(abi.RunArgs, arena, body) catch {
        _ = reject(arena, client, h.value.id, .bad_message, h.value.op);
        return null;
    };
    return p.value;
}

/// The run start response (SP-05): `{"id":id,"ok":{"cell":cell}}` with the command's output
/// pipe attached as a descriptor. False if it could not be sent.
pub fn sendStart(arena: std.mem.Allocator, client: l.fd_t, id: u64, cell: u64, out_fd: l.fd_t) bool {
    const body = abi.wire.encodeOk(arena, id, .{ .cell = cell }) catch return false;
    return sendFrameFd(client, body, out_fd);
}

/// The run's final `end` frame (SP-06): how the cell ended.
pub fn sendEnd(arena: std.mem.Allocator, client: l.fd_t, id: u64, result: abi.RunResult, cause: []const u8, client_v: u32) void {
    const body = abi.encodeEndFor(arena, id, result, cause, client_v) catch return; // SP-11
    sendFrame(client, body) catch {};
}

/// A run error with no cell to hand back (SP-03): a code and a short detail.
pub fn sendErr(arena: std.mem.Allocator, client: l.fd_t, id: u64, code: abi.wire.Code, detail: []const u8) void {
    const body = abi.wire.encodeErr(arena, id, code, detail) catch return;
    sendFrame(client, body) catch {};
}

/// `sendErr` for the greeting: no version, so the connection is closed.
fn refuse(arena: std.mem.Allocator, client: l.fd_t, id: u64, code: abi.wire.Code, detail: []const u8) ?u32 {
    sendErr(arena, client, id, code, detail);
    return null;
}

/// `sendErr` that always returns false, so a caller can `return reject(...)`.
fn reject(arena: std.mem.Allocator, client: l.fd_t, id: u64, code: abi.wire.Code, detail: []const u8) bool {
    sendErr(arena, client, id, code, detail);
    return false;
}

/// Writes every byte to `fd`, or fails; also the daemon's internal pipe writer.
pub fn writeAll(fd: l.fd_t, bytes: []const u8) !void {
    var i: usize = 0;
    while (i < bytes.len) {
        const got = l.write(fd, bytes[i..].ptr, bytes.len - i);
        const e = l.errno(got);
        if (e == .INTR) continue; // the 1 s interval timer (SIGALRM); retry rather than fail
        if (e != .SUCCESS) return error.Write;
        if (got == 0) return error.Write;
        i += got;
    }
}

// --- The JSON frame protocol on the control socket (10-interfaces sec. 1, SP-01) ---------
//
// `zc` reaches the daemon over this framing: a 4-byte little-endian length then one JSON
// object, at most `wire.max_frame`. The control socket is blocking and serves one run at a
// time, so these reads and writes block (the per-cell socket is the non-blocking one). A run
// hands the command's output back as a pipe descriptor over `SCM_RIGHTS` (SP-05).

/// The fd-carrying frame is the tiny run start response; a larger body is a programming error.
const fd_frame_max = 256;
const fd_bytes = @sizeOf(l.fd_t);
const cmsg_hdr = std.mem.alignForward(usize, @sizeOf(l.cmsghdr), l.cmsg_align);
const cmsg_space = cmsg_hdr + std.mem.alignForward(usize, fd_bytes, l.cmsg_align);
const cmsg_len = cmsg_hdr + fd_bytes;

/// Reads one frame body into `arena`: null on a clean close before any byte (the client gave
/// up), an error on a malformed or oversize frame or a short read (SP-01).
pub fn recvFrame(arena: std.mem.Allocator, client: l.fd_t) !?[]u8 {
    var len_buf: [4]u8 = undefined;
    switch (readExact(client, &len_buf)) {
        .eof => return null,
        .short => return error.Read,
        .ok => {},
    }
    const len = abi.wire.frameLen(len_buf);
    if (len == 0 or len > abi.wire.max_frame) return error.Read;
    const body = try arena.alloc(u8, len);
    if (readExact(client, body) != .ok) return error.Read;
    trace.emit(.request_received, len, 0);
    return body;
}

/// Writes one frame: the 4-byte length prefix then the body (SP-01).
pub fn sendFrame(client: l.fd_t, body: []const u8) !void {
    const held = @import("runs.zig").release(); // a client sets the pace, never the lock's (OV-15)
    defer @import("runs.zig").relock(held);
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @intCast(body.len), .little);
    try writeAll(client, &len_buf);
    try writeAll(client, body);
    trace.emit(.request_answered, body.len, 0);
}

/// Writes one frame and attaches one descriptor over `SCM_RIGHTS` (SP-05): the frame names the
/// descriptor it carries. The body is small (the run start response), so it is sent whole.
pub fn sendFrameFd(client: l.fd_t, body: []const u8, pass_fd: l.fd_t) bool {
    if (body.len + 4 > fd_frame_max) return false;
    trace.emit(.request_answered, body.len, 0);
    const held = @import("runs.zig").release(); // a client sets the pace, never the lock's (OV-15)
    defer @import("runs.zig").relock(held);
    var frame: [fd_frame_max]u8 = undefined;
    std.mem.writeInt(u32, frame[0..4], @intCast(body.len), .little);
    @memcpy(frame[4 .. 4 + body.len], body);
    const total = 4 + body.len;
    var iov = [_]std.posix.iovec_const{.{ .base = &frame, .len = total }};
    var cbuf: [cmsg_space]u8 align(@alignOf(l.cmsghdr)) = undefined;
    const ch: *l.cmsghdr = @ptrCast(@alignCast(&cbuf));
    ch.* = .{ .len = cmsg_len, .level = l.SOL.SOCKET, .type = l.SCM.RIGHTS };
    const data: [*]u8 = @as([*]u8, @ptrCast(&cbuf)) + cmsg_hdr;
    var v: l.fd_t = pass_fd;
    @memcpy(data[0..fd_bytes], std.mem.asBytes(&v));
    var msg = l.msghdr_const{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &cbuf,
        .controllen = cbuf.len,
        .flags = 0,
    };
    var rc = l.sendmsg(client, &msg, 0);
    while (l.errno(rc) == .INTR) rc = l.sendmsg(client, &msg, 0); // the 1 s timer; nothing sent yet
    if (l.errno(rc) != .SUCCESS) return false;
    var sent: usize = rc; // the fd goes with the first sendmsg; push any remaining data bytes
    while (sent < total) {
        const g = l.write(client, frame[sent..].ptr, total - sent);
        const e = l.errno(g);
        if (e == .INTR) continue;
        if (e != .SUCCESS or g == 0) return false;
        sent += g;
    }
    return true;
}

const ReadOutcome = enum { ok, eof, short };

/// Reads exactly `buf.len` bytes: `ok`, `eof` if the peer closed before the first byte, or
/// `short` if it closed partway (a truncated frame).
pub fn readExact(fd: l.fd_t, buf: []u8) ReadOutcome {
    var i: usize = 0;
    while (i < buf.len) {
        const got = l.read(fd, buf[i..].ptr, buf.len - i);
        const e = l.errno(got);
        // The daemon's 1 s interval timer (SIGALRM, no SA_RESTART) interrupts this blocking read;
        // retry rather than mistake the signal for a truncated frame and reject a valid run.
        if (e == .INTR) continue;
        if (e != .SUCCESS) return .short;
        if (got == 0) return if (i == 0) .eof else .short;
        i += got;
    }
    return .ok;
}

test {
    _ = trace;
}

test "a frame round-trips over the control framing" {
    var fds: [2]i32 = undefined;
    try std.testing.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &fds)) == .SUCCESS);
    defer _ = l.close(fds[0]);
    defer _ = l.close(fds[1]);
    try sendFrame(fds[0], "{\"v\":1}");
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const got = (try recvFrame(arena.allocator(), fds[1])).?;
    try std.testing.expectEqualStrings("{\"v\":1}", got);
}

test "sendFrameFd attaches a usable descriptor to the frame (SP-05)" {
    var sp: [2]i32 = undefined;
    try std.testing.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &sp)) == .SUCCESS);
    defer _ = l.close(sp[0]);
    defer _ = l.close(sp[1]);
    // A pipe whose read end we pass across the socket; writing the write end must appear on it.
    var pipe: [2]i32 = undefined;
    try std.testing.expect(l.errno(l.pipe2(&pipe, .{})) == .SUCCESS);
    defer _ = l.close(pipe[1]);
    try std.testing.expect(sendFrameFd(sp[0], "{\"id\":2,\"ok\":{\"cell\":5}}", pipe[0]));
    _ = l.close(pipe[0]); // the receiver holds its own copy now
    // Receive the frame and the descriptor with a hand-written recvmsg (the client's job).
    var len_buf: [4]u8 = undefined;
    var iov = [_]std.posix.iovec{.{ .base = &len_buf, .len = 4 }};
    var cbuf: [cmsg_space]u8 align(@alignOf(l.cmsghdr)) = undefined;
    var msg = l.msghdr{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len, .flags = 0 };
    const rc = l.recvmsg(sp[1], &msg, 0);
    try std.testing.expect(l.errno(rc) == .SUCCESS and rc == 4);
    const ch: *const l.cmsghdr = @ptrCast(@alignCast(&cbuf));
    try std.testing.expect(ch.level == l.SOL.SOCKET and ch.type == l.SCM.RIGHTS);
    const data: [*]const u8 = @as([*]const u8, @ptrCast(&cbuf)) + cmsg_hdr;
    var recv_fd: l.fd_t = undefined;
    @memcpy(std.mem.asBytes(&recv_fd), data[0..fd_bytes]);
    defer _ = l.close(recv_fd);
    const n = l.write(pipe[1], "hi", 2);
    try std.testing.expect(l.errno(n) == .SUCCESS and n == 2);
    var rb: [2]u8 = undefined;
    const r = l.read(recv_fd, &rb, 2);
    try std.testing.expect(l.errno(r) == .SUCCESS and r == 2);
    try std.testing.expectEqualStrings("hi", &rb);
    // The body follows the prefix.
    const flen = abi.wire.frameLen(len_buf);
    const body = try std.testing.allocator.alloc(u8, flen);
    defer std.testing.allocator.free(body);
    try std.testing.expect(readExact(sp[1], body) == .ok);
    try std.testing.expectEqualStrings("{\"id\":2,\"ok\":{\"cell\":5}}", body);
}

fn alrmNoop(_: l.SIG) callconv(.c) void {}

fn sleepMs(ms: u64) void {
    var ts = l.timespec{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * 1_000_000) };
    _ = l.nanosleep(&ts, null);
}

test "readExact retries on EINTR rather than failing the read (the 1 s interval timer)" {
    // The daemon's SIGALRM interval timer (no SA_RESTART) interrupts the blocking control read; a
    // signal landing mid-read must not be mistaken for a truncated frame (it would reject a valid
    // run). Install a no-op SIGALRM handler (the default terminates); restore it afterward.
    const noop = l.Sigaction{ .handler = .{ .handler = alrmNoop }, .mask = l.sigemptyset(), .flags = 0 };
    var old: l.Sigaction = undefined;
    _ = l.sigaction(l.SIG.ALRM, &noop, &old);
    defer _ = l.sigaction(l.SIG.ALRM, &old, null);

    var fds: [2]i32 = undefined;
    try std.testing.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &fds)) == .SUCCESS);
    const ppid = l.getpid();
    const pid = l.fork();
    try std.testing.expect(l.errno(pid) == .SUCCESS);
    if (pid == 0) {
        // Child: let the parent block in readExact, interrupt it twice, then send the frame.
        _ = l.close(fds[0]);
        sleepMs(20);
        _ = l.kill(ppid, l.SIG.ALRM);
        sleepMs(5);
        _ = l.kill(ppid, l.SIG.ALRM);
        sleepMs(5);
        _ = l.write(fds[1], "abcd", 4);
        _ = l.close(fds[1]);
        l.exit(0);
    }
    _ = l.close(fds[1]);
    var buf: [4]u8 = undefined;
    const r = readExact(fds[0], &buf); // SIGALRM lands here; must retry, not return .short
    _ = l.close(fds[0]);
    var status: i32 = 0;
    _ = l.waitpid(@intCast(pid), &status, 0);
    try std.testing.expectEqual(ReadOutcome.ok, r);
    try std.testing.expectEqualSlices(u8, "abcd", &buf);
}

/// Writes one frame whole within 1 s, so a frame is never torn and a peer that does not read
/// cannot hold the loop longer (DL-21, DL-22). False when it failed: the caller closes.
pub fn sendWhole(fd: l.fd_t, body: []const u8, pass_fd: l.fd_t) bool {
    const fl = l.fcntl(fd, l.F.GETFL, @as(usize, 0));
    if (l.errno(fl) != .SUCCESS) return false;
    const nonblock: usize = @as(u32, @bitCast(l.O{ .NONBLOCK = true }));
    if (pass_fd >= 0) { // the short start answer and its descriptor: blocking, at most 1 s
        _ = l.fcntl(fd, l.F.SETFL, fl & ~nonblock);
        defer _ = l.fcntl(fd, l.F.SETFL, fl);
        const tv = l.timeval{ .sec = 1, .usec = 0 };
        _ = l.setsockopt(fd, l.SOL.SOCKET, l.SO.SNDTIMEO, std.mem.asBytes(&tv), @sizeOf(l.timeval));
        return sendFrameFd(fd, body, pass_fd);
    }
    _ = l.fcntl(fd, l.F.SETFL, fl | nonblock);
    defer _ = l.fcntl(fd, l.F.SETFL, fl);
    var prefix: [4]u8 = undefined;
    std.mem.writeInt(u32, &prefix, @intCast(body.len), .little);
    const end = nowMs() + 1000; // one deadline for the whole frame, however often interrupted
    if (!writeBy(fd, &prefix, end) or !writeBy(fd, body, end)) return false;
    trace.emit(.request_answered, body.len, 0);
    return true;
}

fn writeBy(fd: l.fd_t, bytes: []const u8, end_ms: i64) bool {
    var off: usize = 0;
    while (off < bytes.len) {
        const w = l.write(fd, bytes[off..].ptr, bytes.len - off);
        switch (l.errno(w)) {
            .SUCCESS => off += w,
            .INTR => {},
            .AGAIN => {
                const rem = end_ms - nowMs();
                if (rem <= 0) return false;
                var pfd = [1]l.pollfd{.{ .fd = fd, .events = l.POLL.OUT, .revents = 0 }};
                _ = l.poll(&pfd, 1, @intCast(rem));
            },
            else => return false,
        }
    }
    return true;
}

fn nowMs() i64 {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.MONOTONIC, &ts);
    return ts.sec * 1000 + @divTrunc(ts.nsec, 1_000_000);
}
