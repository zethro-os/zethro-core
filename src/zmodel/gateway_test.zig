//! Integration tests of `gateway.handle` against a fake local back end on a Unix socket and a fake
//! daemon on the report socket (08-models sec. 2, 4, 7): a call is proxied and settled, its entry
//! accepted before the response completes (GW-04), its content attached when recorded (ML-02); a
//! call is refused, with its entry, for an unmapped name, a pin, an unknown field, a missing price,
//! a missing output bound, a Transfer-Encoding header (MR-06), and a reservation the remainder
//! cannot cover (MB-01) -- the last before the back end is reached.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const gateway = @import("gateway.zig");
const report = @import("report.zig");
const mc = abi.models_conf;
const mw = abi.model_wire;
const mb = abi.model_budget;

const t = std.testing;
const resp_body = "{\"id\":\"c\",\"choices\":[],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":22}}";

/// Serves the already-listening `listen_fd` as a local server: the first `loading` requests of any
/// kind are answered 503 (as llama.cpp's server answers everything while it loads its model), a
/// later `GET /health` 200; the first other request gets a fixed chat-completions response in one write, and ends it.
pub fn backendLoading(listen_fd: l.fd_t, loading: usize) void {
    var probes: usize = 0;
    while (true) {
        // A gateway that stopped calling ends the fake server rather than hanging the test.
        var pfd = [_]l.pollfd{.{ .fd = listen_fd, .events = l.POLL.IN, .revents = 0 }};
        if (l.poll(&pfd, 1, 3000) != 1) return;
        const c: l.fd_t = @intCast(l.accept4(listen_fd, null, null, 0));
        var buf: [4096]u8 = undefined;
        const health = std.mem.startsWith(u8, readRequest(c, &buf), "GET /health ");
        if (health or probes < loading) {
            const r = if (probes < loading) "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" else "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            probes += 1;
            _ = l.write(c, r.ptr, r.len);
            _ = l.close(c);
            continue;
        }
        var rb: [256]u8 = undefined;
        const resp = std.fmt.bufPrint(&rb, "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ resp_body.len, resp_body }) catch return;
        _ = l.write(c, resp.ptr, resp.len);
        _ = l.close(c);
        return;
    }
}

/// Reads one whole request from `c` into `buf`, its head and then its Content-Length body, as a
/// server does before it answers: the gateway writes the head and the body apart, so a server that
/// answered and closed after the first read could fail the gateway's write of the body.
fn readRequest(c: l.fd_t, buf: []u8) []const u8 {
    var n: usize = 0;
    while (n < buf.len) {
        if (std.mem.indexOf(u8, buf[0..n], "\r\n\r\n")) |e| {
            const v = abi.http_head.headerValue(buf[0 .. e + 4], "content-length") orelse "0";
            if (n >= e + 4 + (std.fmt.parseInt(usize, v, 10) catch 0)) break;
        }
        const r = l.read(c, buf[n..].ptr, buf.len - n);
        if (l.errno(r) != .SUCCESS or r == 0) break;
        n += r;
    }
    return buf[0..n];
}

pub fn backend(listen_fd: l.fd_t) void {
    backendLoading(listen_fd, 0);
}

pub fn listenUnix(path: []const u8) l.fd_t {
    const s: l.fd_t = @intCast(l.socket(l.AF.UNIX, l.SOCK.STREAM, 0));
    var addr = l.sockaddr.un{ .family = l.AF.UNIX, .path = undefined };
    @memset(&addr.path, 0);
    @memcpy(addr.path[0..path.len], path);
    const alen: l.socklen_t = @intCast(@offsetOf(l.sockaddr.un, "path") + path.len + 1);
    _ = l.bind(s, @ptrCast(&addr), alen);
    _ = l.listen(s, 1);
    return s;
}

/// The fake daemon: receives one report, notes whether the cell could already read the complete
/// response (it must not, GW-04), reads the attached content, and answers.
pub const Daemon = struct {
    sock: l.fd_t,
    cell: l.fd_t,
    answer: u8 = report.accept,
    frame: [1024]u8 = undefined,
    frame_len: usize = 0,
    nfds: usize = 0,
    early: usize = 0,
    req: [256]u8 = undefined,
    req_len: usize = 0,
    resp: [256]u8 = undefined,
    resp_len: usize = 0,

    pub fn run(d: *Daemon) void {
        var fds: [report.max_fds]l.fd_t = undefined;
        const r = report.recvForTest(d.sock, &d.frame, &fds) catch return;
        d.frame_len = r.len;
        d.nfds = r.nfds;
        var peek: [512]u8 = undefined;
        const pr = l.recvfrom(d.cell, &peek, peek.len, l.MSG.DONTWAIT | l.MSG.PEEK, null, null);
        if (l.errno(pr) == .SUCCESS) d.early = pr;
        if (r.nfds == 3) {
            d.req_len = l.pread(fds[1], &d.req, d.req.len, 0);
            d.resp_len = l.pread(fds[2], &d.resp, d.resp.len, 0);
        }
        _ = l.write(fds[0], (&d.answer)[0..1], 1);
        for (fds[0..r.nfds]) |fd| _ = l.close(fd);
    }

    pub fn call(d: *const Daemon) !mw.Call {
        return mw.decode(d.frame[0..d.frame_len]);
    }
};

pub const Env = struct {
    cell: [2]i32,
    rep: [2]i32,
    remainder: mb.Remainder,
    /// Header lines added to the request head, each ending in CRLF.
    extra: []const u8 = "",

    pub fn init(tokens: u64, money: u64) !Env {
        var e = Env{ .cell = undefined, .rep = undefined, .remainder = .init(tokens, money) };
        try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &e.cell)) == .SUCCESS);
        try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.SEQPACKET, 0, &e.rep)) == .SUCCESS);
        return e;
    }

    pub fn deinit(e: *Env) void {
        for ([_]l.fd_t{ e.cell[0], e.cell[1], e.rep[0], e.rep[1] }) |fd| _ = l.close(fd);
    }

    /// Writes the request from the cell, runs the gateway on it with a fake daemon, and returns the
    /// daemon's view. The cell's end is read afterwards with `cellReads`.
    pub fn serve(e: *Env, d: *Daemon, path: []const u8, route: []const u8, req_body: []const u8, allowed: []const gateway.Allowed, price: mc.Price, content: bool) !void {
        var reqbuf: [512]u8 = undefined;
        const req = try std.fmt.bufPrint(&reqbuf, "POST {s} HTTP/1.1\r\nHost: g\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n{s}\r\n{s}", .{ route, req_body.len, e.extra, req_body });
        try t.expect(l.errno(l.write(e.cell[0], req.ptr, req.len)) == .SUCCESS);
        d.sock = e.rep[0];
        d.cell = e.cell[0];
        const th = try std.Thread.spawn(.{}, Daemon.run, .{d});
        const ctx = gateway.Ctx{ .allowed = allowed, .cfg = testConfig(path, price), .keys_dir = "/nonexistent-keys", .report_fd = e.rep[1], .remainder = &e.remainder, .content = content };
        gateway.handle(t.allocator, e.cell[1], &ctx);
        th.join();
        _ = l.shutdown(e.cell[1], l.SHUT.WR);
    }

    pub fn cellReads(e: *Env, buf: []u8) []const u8 {
        var n: usize = 0;
        while (n < buf.len) {
            const r = l.read(e.cell[0], buf[n..].ptr, buf.len - n);
            if (l.errno(r) != .SUCCESS or r == 0) break;
            n += r;
        }
        return buf[0..n];
    }
};

fn testConfig(path: []const u8, price: mc.Price) mc.Config {
    const S = struct {
        var locals: [1]mc.Local = undefined;
        var roles: [1]mc.Role = undefined;
        var names: [1][]const u8 = .{"qwen-coder"};
    };
    const me = std.os.linux.getuid(); // the test is the one who listens
    S.locals[0] = .{ .name = "local-cpu", .kind = "llama.cpp", .endpoint = path, .peer_uid = me };
    S.roles[0] = .{ .role = "coder", .backend = "local-cpu", .model_id = "qwen", .names = &S.names, .price = price };
    return .{ .currency = "USD", .local = &S.locals, .roles = &S.roles };
}

pub const coder = [_]gateway.Allowed{.{ .role = "coder", .pin = "" }};
pub const priced = mc.Price{ .input = 3_000_000, .output = 15_000_000, .cache = 0 };
pub const chat = "/v1/chat/completions";

/// A per-process back end socket path, NUL-terminated for `unlink`, with any stale socket removed.
pub fn backendPath(buf: []u8) ![:0]const u8 {
    const path = try std.fmt.bufPrintSentinel(buf, "/tmp/zc-gw-{d}.sock", .{l.getpid()}, 0);
    _ = l.unlink(path.ptr);
    return path;
}

test "a call is proxied, settled, and completed only after its entry is accepted (GW-04)" {
    var pbuf: [64]u8 = undefined;
    const path = try backendPath(&pbuf);
    defer _ = l.unlink(path.ptr);
    const listen_fd = listenUnix(path);
    defer _ = l.close(listen_fd);
    const th = try std.Thread.spawn(.{}, backend, .{listen_fd});
    defer th.join();

    var e = try Env.init(10_000, 1_000_000);
    defer e.deinit();
    var d = Daemon{ .sock = -1, .cell = -1 };
    const body = "{\"model\":\"qwen-coder\",\"max_tokens\":64,\"messages\":[]}";
    try e.serve(&d, path, chat, body, &coder, priced, false);

    const call = try d.call();
    try t.expectEqual(mw.Outcome.allowed, call.outcome);
    try t.expectEqualStrings("coder", call.role);
    try t.expectEqual(@as(u64, 11), call.input);
    try t.expectEqual(@as(u64, 22), call.output);
    try t.expectEqual(@as(u64, (11 * 3 + 22 * 15)), call.cost);
    try t.expect(!call.content);
    // When the daemon received the report, the cell did not yet hold the response's end.
    try t.expect(d.early < resp_body.len);
    var rbuf: [512]u8 = undefined;
    try t.expect(std.mem.endsWith(u8, e.cellReads(&rbuf), resp_body));
    // The reservation settled to the reported usage: 33 tokens and the cost left the remainder.
    try t.expectEqual(@as(u64, 10_000 - 33), e.remainder.tokens.load(.monotonic));
    try t.expectEqual(@as(u64, 1_000_000 - call.cost), e.remainder.money.load(.monotonic));
}

test "an entry the daemon does not accept withholds the response" {
    var pbuf: [64]u8 = undefined;
    const path = try backendPath(&pbuf);
    defer _ = l.unlink(path.ptr);
    const listen_fd = listenUnix(path);
    defer _ = l.close(listen_fd);
    const th = try std.Thread.spawn(.{}, backend, .{listen_fd});
    defer th.join();

    var e = try Env.init(10_000, 1_000_000);
    defer e.deinit();
    var d = Daemon{ .sock = -1, .cell = -1, .answer = 0 };
    try e.serve(&d, path, chat, "{\"model\":\"qwen-coder\",\"max_tokens\":64}", &coder, priced, false);
    var rbuf: [512]u8 = undefined;
    try t.expect(std.mem.indexOf(u8, e.cellReads(&rbuf), resp_body) == null);
}

test "recorded content travels with the report as the two bodies (ML-02)" {
    var pbuf: [64]u8 = undefined;
    const path = try backendPath(&pbuf);
    defer _ = l.unlink(path.ptr);
    const listen_fd = listenUnix(path);
    defer _ = l.close(listen_fd);
    const th = try std.Thread.spawn(.{}, backend, .{listen_fd});
    defer th.join();

    var e = try Env.init(10_000, 1_000_000);
    defer e.deinit();
    var d = Daemon{ .sock = -1, .cell = -1 };
    const body = "{\"model\":\"qwen-coder\",\"max_tokens\":8}";
    try e.serve(&d, path, chat, body, &coder, priced, true);
    try t.expect((try d.call()).content);
    try t.expectEqual(@as(usize, 3), d.nfds);
    try t.expectEqualStrings(body, d.req[0..d.req_len]);
    try t.expectEqualStrings(resp_body, d.resp[0..d.resp_len]);
}

/// Runs a call that must be refused before any back end (none listens at the path) and returns
/// its entry; the cell then receives the refusal status.
fn refused(tokens: u64, body: []const u8, allowed: []const gateway.Allowed, price: mc.Price, d: *Daemon) !mw.Call {
    var e = try Env.init(tokens, 1_000_000);
    defer e.deinit();
    try e.serve(d, "/tmp/zc-gw-unused.sock", chat, body, allowed, price, false);
    var rbuf: [512]u8 = undefined;
    try t.expect(std.mem.startsWith(u8, e.cellReads(&rbuf), "HTTP/1.1 4"));
    try t.expectEqual(tokens, e.remainder.tokens.load(.monotonic)); // nothing reserved
    return d.call();
}

test "a reservation the remainder cannot cover is refused before the back end (MB-01)" {
    var d = Daemon{ .sock = -1, .cell = -1 };
    const call = try refused(50, "{\"model\":\"qwen-coder\",\"max_tokens\":64}", &coder, priced, &d);
    try t.expectEqual(mw.Outcome.refused, call.outcome);
    try t.expectEqualStrings("budget tokens", call.reason);
    try t.expectEqual(@backingInt(mb.Short.tokens), call.short);
    try t.expectEqualStrings("coder", call.role);
}

test "refusals name their reason (MM-03, MM-04, MR-02, MB-04, MB-01)" {
    const cases = [_]struct { body: []const u8, allowed: []const gateway.Allowed, price: mc.Price, reason: []const u8 }{
        .{ .body = "{\"model\":\"not-configured\",\"max_tokens\":1}", .allowed = &coder, .price = priced, .reason = "unknown model name" },
        .{ .body = "{\"model\":\"qwen-coder\",\"max_tokens\":1}", .allowed = &.{.{ .role = "coder", .pin = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef" }}, .price = priced, .reason = "local model pin mismatch" },
        .{ .body = "{\"model\":\"qwen-coder\",\"max_tokens\":1,\"best_of\":2}", .allowed = &coder, .price = priced, .reason = "unknown field best_of" },
        .{ .body = "{\"model\":\"qwen-coder\",\"max_tokens\":1}", .allowed = &coder, .price = .{ .input = 1, .output = 1 }, .reason = "no price for cache" },
        .{ .body = "{\"model\":\"qwen-coder\",\"messages\":[]}", .allowed = &coder, .price = priced, .reason = "no max_tokens" },
        .{ .body = "{\"model\":\"qwen-coder\",\"max_tokens\":1,\"n\":3}", .allowed = &coder, .price = priced, .reason = "n must be 1" },
    };
    for (cases) |c| {
        var d = Daemon{ .sock = -1, .cell = -1 };
        const call = try refused(10_000, c.body, c.allowed, c.price, &d);
        try t.expectEqual(mw.Outcome.refused, call.outcome);
        try t.expectEqualStrings(c.reason, call.reason);
    }
}

test "count_tokens is refused once a dimension of the remainder is zero (MB-01, MB-03)" {
    var e = try Env.init(0, 1_000_000);
    defer e.deinit();
    var d = Daemon{ .sock = -1, .cell = -1 };
    try e.serve(&d, "/tmp/zc-gw-unused.sock", "/v1/messages/count_tokens", "{\"model\":\"qwen-coder\",\"messages\":[]}", &coder, priced, false);
    const call = try d.call();
    try t.expectEqual(mw.Outcome.refused, call.outcome);
    try t.expectEqualStrings("budget tokens", call.reason);
}

test "a request with content the reservation cannot bound is refused with its type (MR-02)" {
    var d = Daemon{ .sock = -1, .cell = -1 };
    const call = try refused(10_000, "{\"model\":\"qwen-coder\",\"max_tokens\":8,\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"image_url\",\"image_url\":{\"url\":\"https://x\"}}]}]}", &coder, priced, &d);
    try t.expectEqualStrings("unbounded content image_url", call.reason);
}

test "a request carrying Transfer-Encoding is refused as a bad body, even with Content-Length (MR-06)" {
    var e = try Env.init(10_000, 1_000_000);
    defer e.deinit();
    e.extra = "Transfer-Encoding: chunked\r\n";
    var d = Daemon{ .sock = -1, .cell = -1 };
    // An unmapped name: without MR-06 the call would be refused later, for that name.
    try e.serve(&d, "/tmp/zc-gw-unused.sock", chat, "{\"model\":\"not-configured\",\"max_tokens\":1}", &coder, priced, false);
    const call = try d.call();
    try t.expectEqual(mw.Outcome.refused, call.outcome);
    try t.expectEqualStrings("bad body", call.reason);
}
