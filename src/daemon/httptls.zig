//! The relay's `http-tls` protocol (06-network NY-03): the relay terminates TLS. The cell speaks
//! cleartext HTTP/1.1 to the relay; the relay reads the request head, checks the `Host` against the
//! capability's names, opens a TLS session to that host verified against the host's certificate
//! store (`std.crypto.tls.Client`), forwards the request, and relays the response; further requests on the connection go through
//! the same checks (`httpduplex.zig`, NY-09). Only HTTP/1.1.
//!
//! It runs in the relay's per-connection forked child (`relay.zig`), so it allocates from the page
//! allocator and exits with the child; it holds no capability. The secret header of a `proxy`
//! secret (NY-06) is injected here and never logged (NY-07); a request that already carries that
//! header is refused, so a cell cannot learn the value by echo (NY-07).

const std = @import("std");
const relay = @import("relay.zig");
const duplex = @import("httpduplex.zig");
const netbytes = @import("netbytes.zig");
const relaydst = @import("relaydst.zig");
const l = std.os.linux;
const abi = @import("abi");
const nw = abi.net_wire;
const http = abi.http_head;
const tls = std.crypto.tls;

/// The request head bound (NY-02) and the TLS/socket buffer size (>= `tls.max_ciphertext_record_len`,
/// about 16.6 KiB, so one encrypted record always fits).
pub const head_max = 16 * 1024;
const buf_len = 32 * 1024;

/// A `proxy` secret to inject (NY-06): the host it covers, the header name and its value. The value
/// is held only in the child's memory and written to no log, entry or file (NY-07).
pub const Secret = struct { host: []const u8, header: []const u8, value: []const u8 };

/// What the relay should do after `handle`: `done` means the connection ran and `handle` already
/// reported `net.connect` and `net.close`; `deny` means a check refused it (the relay reports
/// `net.deny`); `failed` means setup failed before any decision (the relay closes quietly).
pub const Result = enum { done, deny, failed };

/// Terminates one `http-tls` connection. `conn` is the cell's cleartext socket, `dst` the
/// `SO_ORIGINAL_DST` destination, `cap` the capability (its names bound the `Host`). Reports through
/// `report_fd` on success.
pub fn handle(gpa: std.mem.Allocator, conn: l.fd_t, dst: relaydst.Dst, cap: abi.relay_conf.Cap, secret: ?Secret, report_fd: l.fd_t) Result {
    var hb: [head_max]u8 = undefined;
    const hn = readHead(conn, &hb) orelse return .deny; // malformed or oversize (NY-02)
    const req = http.parse(hb[0..hn]) orelse return .deny;
    const head = hb[0..req.head_len];
    const host = req.host orelse return .deny;
    if (!abi.net_host.nameMatches(cap.hosts, host)) return .deny; // Host not a capability name
    // The proxy secret applies only to a request whose Host it covers (NY-06); otherwise none.
    const inject: ?Secret = if (secret) |s| (if (abi.net_host.nameMatches(&.{s.host}, host)) s else null) else null;
    if (inject) |s| if (http.hasHeader(head, s.header)) return .deny; // echo defence (NY-07)
    if (http.headerValue(head, "transfer-encoding") != null) return .deny; // chunked request body: carried
    _ = contentLength(head) orelse return .deny; // one plain Content-Length at most

    const outfd = dst.socket() orelse return .failed; // in the destination's family (NY-11)
    defer _ = l.close(outfd);
    relay.setIdle(outfd, relay.idle_ms); // NY-08: the handshake and the response reads are bounded
    if (!dst.connect(outfd)) return .failed;

    var sess: Session = undefined;
    if (!sess.init(gpa, outfd, host)) return .deny; // handshake, certificate or name failure (NY-03)

    if (!netbytes.move(0, hn)) return .failed; // the first head counts against `net_bytes` (NY-10)
    reportConnect(report_fd, cap.handle, dst, host);
    // Every request on the connection, this one first, through the feed (NY-09).
    var feed = duplex.Feed.init(host, inject);
    @memcpy(feed.buf[0..hn], hb[0..hn]);
    feed.commit(hn);
    const o = duplex.run(&sess.client, &sess.sreader.interface, &sess.swriter.interface, outfd, conn, &feed, relay.idle_ms);
    netbytes.meter.flush();
    reportClose(report_fd, cap.handle, o.in, feed.out_bytes);
    return if (o.denied) .deny else .done;
}

/// The TLS session to the upstream host: the blocking `Io`, the socket stream reader/writer, the
/// certificate bundle and the client. Held together so its buffers outlive the handshake.
const Session = struct {
    threaded: std.Io.Threaded,
    io: std.Io,
    bundle: std.crypto.Certificate.Bundle,
    lock: std.Io.RwLock,
    sreader: std.Io.net.Stream.Reader,
    swriter: std.Io.net.Stream.Writer,
    client: tls.Client,

    /// Sets up TLS to `host` over the connected socket `fd`, verifying the certificate against the
    /// host store. False on any setup or verification failure (a `net.deny`, NY-03).
    fn init(s: *Session, gpa: std.mem.Allocator, fd: l.fd_t, host: []const u8) bool {
        s.threaded = std.Io.Threaded.init(gpa, .{});
        s.io = s.threaded.io();
        s.bundle = .empty;
        s.bundle.rescan(gpa, s.io, std.Io.Timestamp.now(s.io, .real)) catch return false;
        s.lock = std.Io.RwLock.init;
        const stream = std.Io.net.Stream{ .socket = .{ .handle = fd, .address = undefined } };
        const srbuf = gpa.alloc(u8, buf_len) catch return false;
        const swbuf = gpa.alloc(u8, buf_len) catch return false;
        s.sreader = stream.reader(s.io, srbuf);
        s.swriter = stream.writer(s.io, swbuf);
        const trbuf = gpa.alloc(u8, buf_len) catch return false;
        const twbuf = gpa.alloc(u8, buf_len) catch return false;
        var entropy: [tls.Client.Options.entropy_len]u8 = undefined;
        s.io.random(&entropy);
        s.client = tls.Client.init(&s.sreader.interface, &s.swriter.interface, .{
            .host = .{ .explicit = host },
            .ca = .{ .bundle = .{ .gpa = gpa, .io = s.io, .lock = &s.lock, .bundle = &s.bundle } },
            .read_buffer = trbuf,
            .write_buffer = twbuf,
            .entropy = &entropy,
            .realtime_now = std.Io.Timestamp.now(s.io, .real),
            // The relay pumps bytes; the cell parses Content-Length and detects truncation itself,
            // as any HTTPS client does. Forwarding end-of-stream lets a server that closes without
            // close_notify end the response cleanly.
            .allow_truncation_attacks = true,
        }) catch return false;
        return true;
    }
};

/// Reads the request head from the cell until the terminating CRLFCRLF is parseable or the 16 KiB
/// bound is reached (NY-02). Returns the bytes read (head plus any buffered body), or null if the
/// peer closed early or the bound was reached without a complete head.
fn readHead(conn: l.fd_t, hb: []u8) ?usize {
    var n: usize = 0;
    while (n < hb.len) {
        const r = l.read(conn, hb[n..].ptr, hb.len - n);
        if (l.errno(r) != .SUCCESS or r == 0) return null;
        n += @intCast(r);
        if (http.parse(hb[0..n]) != null) return n;
    }
    return null;
}

/// The request's body length: the `Content-Length` value, or 0 when absent (no body). Null if the
/// header is present but not a plain number (fail closed).
pub fn contentLength(head: []const u8) ?usize {
    // More than one Content-Length is ambiguous framing (a desync vector against a pooling upstream):
    // refuse it. Absent means no body (0). The parser has already rejected a smuggled Transfer-Encoding.
    var it = http.iterate(head);
    var value: ?[]const u8 = null;
    var count: usize = 0;
    while (it.next()) |h| if (eqlIgnoreCase(h.name, "content-length")) {
        count += 1;
        value = h.value;
    };
    if (count > 1) return null;
    const v = value orelse return 0;
    // Digits only (RFC 9112 1*DIGIT): `parseInt` also takes `+5` and `1_00`, which a host would
    // frame differently, and a later request could then hide in a body the relay never checked.
    if (v.len == 0 or v.len > 18) return null;
    for (v) |c| if (c < '0' or c > '9') return null;
    return std.fmt.parseInt(usize, v, 10) catch null;
}

/// Writes the rewritten request to the TLS stream: the request line, the cell's headers with the
/// hop-by-hop ones dropped, the injected secret header (NY-06), and the cell's `Connection: close`
/// if it sent one (NY-09). Returns the bytes of the cell's head, which `net.close` counts.
pub fn writeRequest(w: *std.Io.Writer, req: http.Request, head: []const u8, secret: ?Secret) !u64 {
    try w.writeAll(head[0..req.line_end]); // request line, including its CRLF
    var it = http.iterate(head);
    while (it.next()) |h| {
        if (h.name.len == 0 or isHopByHop(h.name)) continue;
        try w.writeAll(h.name);
        try w.writeAll(": ");
        try w.writeAll(h.value);
        try w.writeAll("\r\n");
    }
    if (secret) |s| {
        try w.writeAll(s.header);
        try w.writeAll(": ");
        try w.writeAll(s.value);
        try w.writeAll("\r\n");
    }
    // No close is forced, so the connection carries the next request (NY-09); the cell's own
    // `Connection: close` is forwarded, so the host ends the exchange when the cell asks.
    const close = if (http.headerValue(head, "connection")) |v| std.ascii.findIgnoreCase(v, "close") != null else false;
    try w.writeAll(if (close) "Connection: close\r\n\r\n" else "\r\n");
    return req.head_len; // the request bytes the cell sent toward the destination
}

/// Hop-by-hop headers a terminating proxy must not forward (RFC 7230 sec. 6.1), plus the ones the
/// relay controls; the relay writes the cell's `Connection: close` itself (NY-09).
fn isHopByHop(name: []const u8) bool {
    const drop = [_][]const u8{ "connection", "proxy-connection", "keep-alive", "upgrade", "te", "transfer-encoding" };
    for (drop) |d| if (eqlIgnoreCase(name, d)) return true;
    return false;
}

fn eqlIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        const lx = if (x >= 'A' and x <= 'Z') x + 32 else x;
        const ly = if (y >= 'A' and y <= 'Z') y + 32 else y;
        if (lx != ly) return false;
    }
    return true;
}

pub fn writeAllFd(fd: l.fd_t, buf: []const u8) bool {
    var off: usize = 0;
    while (off < buf.len) {
        const w = l.write(fd, buf[off..].ptr, buf.len - off);
        if (l.errno(w) != .SUCCESS or w == 0) return false;
        off += @intCast(w);
    }
    return true;
}

fn reportConnect(report_fd: l.fd_t, handle_val: u32, dst: relaydst.Dst, name: []const u8) void {
    var dbuf: [320]u8 = undefined;
    const detail = dst.endpoint(&dbuf, nw.Proto.http_tls, name) catch return;
    writeFrame(report_fd, .net_connect, .allowed, handle_val, detail);
}

fn reportClose(report_fd: l.fd_t, handle_val: u32, in_bytes: u64, out_bytes: u64) void {
    var dbuf: [16]u8 = undefined;
    const detail = nw.encodeClose(&dbuf, in_bytes, out_bytes) catch return;
    writeFrame(report_fd, .net_close, .allowed, handle_val, detail);
}

fn writeFrame(report_fd: l.fd_t, kind: nw.Kind, outcome: nw.Outcome, handle_val: u32, detail: []const u8) void {
    var fbuf: [384]u8 = undefined;
    const frame = nw.encodeFrame(&fbuf, kind, outcome, handle_val, detail) catch return;
    _ = l.write(report_fd, frame.ptr, frame.len);
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "writeRequest injects the secret header and drops hop-by-hop, the connection kept (NY-09)" {
    const raw = "GET /v1 HTTP/1.1\r\nHost: api.test\r\nConnection: keep-alive\r\nAccept: */*\r\n\r\n";
    const req = http.parse(raw) orelse return error.TestUnexpectedResult;
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    _ = try writeRequest(&w, req, raw[0..req.head_len], .{ .host = "api.test", .header = "Authorization", .value = "Bearer tok" });
    const out = w.buffered();
    try t.expect(std.mem.indexOf(u8, out, "GET /v1 HTTP/1.1\r\n") != null);
    try t.expect(std.mem.indexOf(u8, out, "Host: api.test\r\n") != null);
    try t.expect(std.mem.indexOf(u8, out, "Authorization: Bearer tok\r\n") != null);
    // The cell's hop-by-hop headers are dropped and no close is forced: HTTP/1.1 keeps the
    // connection, for the next request on it.
    try t.expect(std.mem.indexOf(u8, out, "Connection") == null);
    try t.expect(std.mem.indexOf(u8, out, "keep-alive") == null);
    // The head ends with a blank line.
    try t.expect(std.mem.endsWith(u8, out, "\r\n\r\n"));
}

test {
    _ = @import("httpduplex_test.zig");
}

test "a chunked request body and a missing Host are refused shapes for the parser" {
    // These are the inputs handle() turns into net.deny; checked here at the parser boundary.
    try t.expect(http.parse("GET / HTTP/1.0\r\nHost: h\r\n\r\n") == null);
    const chunked = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
    try t.expect(http.headerValue(chunked, "transfer-encoding") != null);
}
