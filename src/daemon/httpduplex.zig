//! `http-tls` keep-alive and full duplex (06-network NY-09), split out of `httptls.zig`. The
//! request feed reads the cell's bytes into a 16 KiB head buffer; every request head on the
//! connection, pipelined or not, is checked as the first is (NY-02, NY-03, NY-07) and rewritten
//! with the proxy header (NY-06), and its `Content-Length` body forwarded as it arrives. `run`
//! relays the response while the cell still sends, in one thread: the TLS client's read path
//! changes its write keys on a key update, so its reader and writer are never used concurrently.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const http = abi.http_head;
const tls = std.crypto.tls;
const httptls = @import("httptls.zig");
const netbytes = @import("netbytes.zig");

pub const Secret = httptls.Secret;

/// What the feed decided: `more` (forwarded what it could, wants more bytes), `deny` (a request
/// failed a check; nothing of it was forwarded), `failed` (the upstream write failed).
pub const Verdict = enum { more, deny, failed };

/// The cell's side of one `http-tls` connection. `host` is the session's host, the first
/// request's `Host` (the TLS name, NY-03); `secret` the proxy secret that covers it, if any.
pub const Feed = struct {
    buf: [httptls.head_max]u8 = undefined,
    len: usize = 0,
    body_left: u64 = 0,
    host: []const u8,
    secret: ?Secret,
    /// The bytes of the cell's requests forwarded, heads and bodies (`net.close` out, NY-04).
    out_bytes: u64 = 0,

    pub fn init(host: []const u8, secret: ?Secret) Feed {
        return .{ .host = host, .secret = secret };
    }

    /// Where the next read from the cell goes; empty only when a head fills the buffer, which
    /// `process` has already refused.
    pub fn space(f: *Feed) []u8 {
        return f.buf[f.len..];
    }

    pub fn commit(f: *Feed, n: usize) void {
        f.len += n;
    }

    /// Forwards to `w` every complete request and body byte the buffer holds.
    pub fn process(f: *Feed, w: *std.Io.Writer) Verdict {
        while (f.len > 0) {
            if (f.body_left > 0) {
                const n: usize = @intCast(@min(f.body_left, f.len));
                w.writeAll(f.buf[0..n]) catch return .failed;
                f.out_bytes += n;
                f.body_left -= n;
                f.shift(n);
                continue;
            }
            const data = f.buf[0..f.len];
            const req = http.parse(data) orelse {
                // A complete head the parser rejects, or none within the bound (NY-02).
                if (std.mem.indexOf(u8, data, "\r\n\r\n") != null or f.len == f.buf.len) return .deny;
                return .more;
            };
            const head = data[0..req.head_len];
            if (!routable(req, head, f.host)) return .deny;
            if (f.secret) |s| if (http.hasHeader(head, s.header)) return .deny; // echo defence (NY-07)
            if (http.headerValue(head, "transfer-encoding") != null) return .deny;
            const body = httptls.contentLength(head) orelse return .deny;
            if (body > 0 and bodiless(req.method)) return .deny; // a body the host may not read
            f.out_bytes += httptls.writeRequest(w, req, head, f.secret) catch return .failed;
            f.body_left = body;
            f.shift(req.head_len);
        }
        return .more;
    }

    fn shift(f: *Feed, n: usize) void {
        std.mem.copyForwards(u8, f.buf[0 .. f.len - n], f.buf[n..f.len]);
        f.len -= n;
    }
};

/// Whether the request goes to the session's host and nowhere else (NY-03, NY-09): one `Host`,
/// equal to the session's; a target in origin form (`*` only for OPTIONS), so a host cannot route
/// on an absolute target; no CONNECT, and no TRACE, which would echo the proxy header (NY-07).
fn routable(req: http.Request, head: []const u8, session_host: []const u8) bool {
    const host = req.host orelse return false;
    if (!std.ascii.eqlIgnoreCase(host, session_host)) return false;
    var hosts: usize = 0;
    var it = http.iterate(head);
    while (it.next()) |h| if (std.ascii.eqlIgnoreCase(h.name, "host")) {
        hosts += 1;
    };
    if (hosts != 1) return false;
    if (std.ascii.eqlIgnoreCase(req.method, "CONNECT") or std.ascii.eqlIgnoreCase(req.method, "TRACE")) return false;
    if (std.mem.eql(u8, req.target, "*")) return std.ascii.eqlIgnoreCase(req.method, "OPTIONS");
    // `//host/x` is read as an authority by some front ends.
    return req.target[0] == '/' and !std.mem.startsWith(u8, req.target, "//");
}

/// Methods whose body a host may not read: a body on them could be framed as the next request.
fn bodiless(method: []const u8) bool {
    // In any case: a host that folds case reads `get` as GET.
    return std.ascii.eqlIgnoreCase(method, "GET") or std.ascii.eqlIgnoreCase(method, "HEAD") or std.ascii.eqlIgnoreCase(method, "OPTIONS");
}

/// The bytes relayed to the cell and whether a request was refused.
pub const Outcome = struct { in: u64 = 0, denied: bool = false };

/// Relays one connection both ways until either side ends, a request is refused, or nothing moves
/// for `idle` ms (NY-08). `c` is the TLS client over `outfd`, `sr`/`sw` its socket reader and
/// writer; `f` holds what the cell has sent so far. When the cell closes its side, the session is
/// ended (close_notify) and the response still relayed to its end.
pub fn run(c: *tls.Client, sr: *std.Io.Reader, sw: *std.Io.Writer, outfd: l.fd_t, conn: l.fd_t, f: *Feed, idle: u31) Outcome {
    var o = Outcome{};
    if (!forward(c, sw, f, &o)) return o;
    var cell_open = true;
    while (true) {
        // What TLS already holds is delivered first: a record may sit decrypted in the client or
        // still encrypted in the socket reader while the socket shows nothing to read.
        while (c.reader.bufferedLen() > 0 or sr.bufferedLen() > 0) if (!toCell(&c.reader, conn, &o)) return o;
        var fds = [_]l.pollfd{
            .{ .fd = outfd, .events = l.POLL.IN, .revents = 0 },
            .{ .fd = if (cell_open) conn else -1, .events = l.POLL.IN, .revents = 0 },
        };
        const rc = l.poll(&fds, 2, idle);
        if (l.errno(rc) != .SUCCESS or rc == 0) return o;
        if (fds[0].revents != 0 and !toCell(&c.reader, conn, &o)) return o;
        if (cell_open and fds[1].revents != 0) {
            const sp = f.space();
            const n = l.read(conn, sp.ptr, sp.len);
            if (l.errno(n) != .SUCCESS) return o;
            if (n == 0) {
                cell_open = false;
                c.end() catch return o;
                sw.flush() catch return o;
                continue;
            }
            if (!netbytes.move(0, n)) return o; // NY-10: past the cell's bound, nothing forwarded
            f.commit(n);
            if (!forward(c, sw, f, &o)) return o;
        }
    }
}

/// Runs the feed into the TLS writer and pushes it out. False when the connection must end.
fn forward(c: *tls.Client, sw: *std.Io.Writer, f: *Feed, o: *Outcome) bool {
    switch (f.process(&c.writer)) {
        .more => {},
        .deny => {
            // The requests before the refused one were checked and are sent (and counted).
            c.writer.flush() catch {};
            sw.flush() catch {};
            o.denied = true;
            return false;
        },
        .failed => return false,
    }
    c.writer.flush() catch return false;
    sw.flush() catch return false;
    return true;
}

/// Writes the response bytes the client holds, reading one more record when it holds none.
fn toCell(r: *std.Io.Reader, conn: l.fd_t, o: *Outcome) bool {
    if (r.bufferedLen() == 0) r.fillMore() catch return false; // end of stream, error or idle
    const b = r.buffered();
    if (!netbytes.move(b.len, 0)) return false; // NY-10
    if (!httptls.writeAllFd(conn, b)) return false;
    o.in += b.len;
    r.toss(b.len);
    return true;
}
