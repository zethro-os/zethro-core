//! The gateway's local back end (08-models sec. 6): a chat-completions or messages-format server on
//! a Unix socket. The gateway forwards the cell's request on the route's path with the allow-listed
//! headers only (MR-03; no authentication header, GW-02) and relays the response through a `Hold`
//! (GW-04). The server is a server cell the daemon starts (MP-03, MP-07); the gateway only reads
//! the state its socket directory shows (MP-09).

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const http = abi.http_head;
const mc = abi.models_conf;
const Hold = @import("hold.zig").Hold;
const writeAll = @import("hold.zig").writeAll;

pub const Result = struct { ok: bool, reason: []const u8 = "" };

/// What a server's socket directory shows (MP-09): `ready` while the directory is there without the
/// marker (the socket may still be loading), `unverified` with the marker, `down` when the daemon
/// started no server (no endpoint), the directory is gone, or it holds `ended`.
pub const State = enum { ready, unverified, down };

pub fn state(endpoint: []const u8) State {
    const dir = std.fs.path.dirname(endpoint) orelse return .down;
    var buf: [256]u8 = undefined;
    const d = std.fmt.bufPrintSentinel(&buf, "{s}", .{dir}, 0) catch return .down;
    if (l.errno(l.faccessat(l.AT.FDCWD, d.ptr, l.X_OK, 0)) != .SUCCESS) return .down;
    var mbuf: [256]u8 = undefined;
    const m = std.fmt.bufPrintSentinel(&mbuf, "{s}/" ++ abi.model_server.unverified, .{dir}, 0) catch return .down;
    if (l.errno(l.faccessat(l.AT.FDCWD, m.ptr, l.F_OK, 0)) == .SUCCESS) return .unverified;
    const e = std.fmt.bufPrintSentinel(&mbuf, "{s}/" ++ abi.model_server.ended, .{dir}, 0) catch return .down;
    if (l.errno(l.faccessat(l.AT.FDCWD, e.ptr, l.F_OK, 0)) == .SUCCESS) return .down; // ended by itself
    return .ready;
}

/// Forwards one request to the local server `s` and relays its response into `hold`.
/// The caller has waited the server ready (`awaitReady`); a server that ended since fails the call.
pub fn proxy(out_hold: *Hold, req: http.Request, head: []const u8, body: []const u8, s: mc.Local) Result {
    const out = switch (connectUnix(s.endpoint, s.peer_uid)) {
        .fd => |fd| fd,
        .foreign => return .{ .ok = false, .reason = "local server not verified" },
        else => return .{ .ok = false, .reason = "local server not running" },
    };
    defer _ = l.close(out);
    if (!sendRequest(out, req, head, body)) return .{ .ok = false, .reason = "backend write failed" };
    var buf: [@import("hold.zig").chunk_max]u8 = undefined;
    while (true) {
        const r = l.read(out, &buf, buf.len);
        if (l.errno(r) != .SUCCESS) break;
        const n: usize = @intCast(r);
        if (n == 0) break;
        out_hold.feed(buf[0..n]);
    }
    return .{ .ok = true };
}

/// Waits, up to `wait_ms` in all, for the server's socket to accept and its `GET /health` to answer
/// 200 (MP-09): a call made while the model loads is served, not failed. Null when the server is
/// ready, else the reason: the directory's state as it changes (a marker that appears while the
/// call waits is reported), a socket that refuses (the server has ended), or the time is up.
const wait_ms = 120_000;
pub fn awaitReady(path: []const u8, peer_uid: u32) ?[]const u8 {
    const deadline = nowMs() + wait_ms; // all the time the wait takes, the probes' included
    while (true) {
        switch (state(path)) {
            .ready => {},
            .unverified => return "local server not verified",
            .down => return "local server not running",
        }
        switch (connectUnix(path, peer_uid)) {
            .foreign => return "local server not verified", // someone else listens (MP-06)
            .fd => |fd| {
                const ok = healthy(fd);
                _ = l.close(fd);
                if (ok) return null;
            },
            .refused => return "local server not running",
            .absent => {},
        }
        if (nowMs() >= deadline) return "local server not running";
        var ts = l.timespec{ .sec = 0, .nsec = 100_000_000 };
        _ = l.nanosleep(&ts, null);
    }
}

fn nowMs() i64 {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.MONOTONIC, &ts);
    return ts.sec * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

/// One `GET /health` on the connected `fd`: true when its status is 200. The read is bounded by a
/// receive timeout, so a server that never answers cannot hold the call past the wait.
fn healthy(fd: l.fd_t) bool {
    const tv = l.timeval{ .sec = 2, .usec = 0 };
    _ = l.setsockopt(fd, l.SOL.SOCKET, l.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(l.timeval));
    if (!writeAll(fd, "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")) return false;
    var buf: [16]u8 = undefined;
    var n: usize = 0;
    while (n < 12) {
        const r = l.read(fd, buf[n..].ptr, buf.len - n);
        if (l.errno(r) != .SUCCESS or r == 0) return false;
        n += r;
    }
    return std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200");
}

/// Writes the forwarded request: the method and route (pinned by the caller to POST and a known
/// route, so neither can inject), a fixed Host, the allow-listed Content-Type and Accept, a
/// recomputed Content-Length, a forced Connection: close, and the body.
fn sendRequest(out: l.fd_t, req: http.Request, head: []const u8, body: []const u8) bool {
    var hbuf: [2048]u8 = undefined;
    const ct = http.headerValue(head, "content-type") orelse "application/json";
    const accept = http.headerValue(head, "accept") orelse "application/json";
    const line = std.fmt.bufPrint(&hbuf, "{s} {s} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {s}\r\nAccept: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{ req.method, req.target, ct, accept, body.len }) catch return false;
    return writeAll(out, line) and writeAll(out, body);
}

pub const Conn = union(enum) { fd: l.fd_t, refused, absent, foreign };

/// Connects to a server's Unix socket at `path` (MP-03): the connection, `refused` when nobody
/// listens on the socket or it cannot be used, `absent` while the socket is not there yet, or
/// `foreign` when the one who listens is not `peer_uid`, the server cell's (MP-06).
pub fn connectUnix(path: []const u8, peer_uid: u32) Conn {
    if (path.len == 0 or path[0] != '/' or path.len >= 108) return .refused;
    const sr = l.socket(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0);
    if (l.errno(sr) != .SUCCESS) return .refused;
    const fd: l.fd_t = @intCast(sr);
    // A server that listens and never accepts fills its backlog; the connect then times out (as
    // `absent`, waited again against the deadline) and the relayed response cannot stall for ever.
    const tv = l.timeval{ .sec = 2, .usec = 0 };
    _ = l.setsockopt(fd, l.SOL.SOCKET, l.SO.SNDTIMEO, std.mem.asBytes(&tv), @sizeOf(l.timeval));
    const rv = l.timeval{ .sec = 120, .usec = 0 };
    _ = l.setsockopt(fd, l.SOL.SOCKET, l.SO.RCVTIMEO, std.mem.asBytes(&rv), @sizeOf(l.timeval));
    var addr = l.sockaddr.un{ .family = l.AF.UNIX, .path = undefined };
    @memset(&addr.path, 0);
    @memcpy(addr.path[0..path.len], path);
    const len: l.socklen_t = @intCast(@offsetOf(l.sockaddr.un, "path") + path.len + 1);
    const e = l.errno(l.connect(fd, @ptrCast(&addr), len));
    if (e != .SUCCESS) {
        _ = l.close(fd);
        return if (e == .NOENT or e == .AGAIN) .absent else .refused;
    }
    var cred: extern struct { pid: i32, uid: u32, gid: u32 } = undefined;
    var size: l.socklen_t = @sizeOf(@TypeOf(cred));
    const asked = l.getsockopt(fd, l.SOL.SOCKET, l.SO.PEERCRED, @ptrCast(&cred), &size);
    if (l.errno(asked) != .SUCCESS or cred.uid != peer_uid) {
        _ = l.close(fd);
        return .foreign;
    }
    return .{ .fd = fd };
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "the socket directory shows whether a server is ready, unverified or down (MP-09)" {
    try t.expectEqual(State.down, state(""));
    var dbuf: [64]u8 = undefined;
    const dir = try std.fmt.bufPrintSentinel(&dbuf, "/tmp/zc-ls-{d}", .{l.getpid()}, 0);
    var ebuf: [96]u8 = undefined;
    const endpoint = try std.fmt.bufPrint(&ebuf, "{s}/server.sock", .{dir});
    try t.expectEqual(State.down, state(endpoint)); // no directory
    _ = l.mkdir(dir.ptr, 0o700);
    defer _ = l.rmdir(dir.ptr);
    try t.expectEqual(State.ready, state(endpoint)); // loading: no socket yet
    var mbuf: [96]u8 = undefined;
    const marker = try std.fmt.bufPrintSentinel(&mbuf, "{s}/unverified", .{dir}, 0);
    _ = l.close(@intCast(l.open(marker.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600)));
    defer _ = l.unlink(marker.ptr);
    try t.expectEqual(State.unverified, state(endpoint));
    _ = l.unlink(marker.ptr);
    var ebuf2: [96]u8 = undefined;
    const ended = try std.fmt.bufPrintSentinel(&ebuf2, "{s}/ended", .{dir}, 0);
    _ = l.close(@intCast(l.open(ended.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600)));
    defer _ = l.unlink(ended.ptr);
    try t.expectEqual(State.down, state(endpoint)); // the server cell ended by itself
}
