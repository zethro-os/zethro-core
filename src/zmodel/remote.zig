//! The gateway's remote backend (08-models MP-01): the gateway opens a terminating TLS connection to
//! a provider's HTTPS base URL -- the same verified `std.crypto.tls.Client` path as the cell relay's
//! `http-tls` (06-network NY-03), host certificate store, verification always on -- and injects the
//! provider key as the provider's authentication header, read from the key file. The cell never
//! holds or sends the key (GW-02): a request that already carries the header is refused. The gateway
//! does not translate formats (MR-04); it forwards the cell's body on the provider's path.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const http = abi.http_head;
const mc = abi.models_conf;
const tls = std.crypto.tls;
const Hold = @import("hold.zig").Hold;

const buf_len = 32 * 1024;

/// The outcome of a remote call: relayed (the response is in the `Hold`), or a reason the gateway
/// reports (ML-03).
pub const Result = struct {
    ok: bool,
    /// On failure, whether the call was refused before it left the gateway (ML-03, outcome
    /// `refused`) rather than attempted and the backend failed (outcome `failed`).
    refused: bool = false,
    reason: []const u8 = "",
};

/// Whether a request from the cell carries the provider's authentication header (GW-02); checked
/// before the reservation, so such a call never holds budget.
pub fn carriesKey(head: []const u8, p: mc.Provider) bool {
    return http.hasHeader(head, p.auth_header);
}

/// Proxies one request to the provider `p`, relaying the response into `hold`.
pub fn proxy(gpa: std.mem.Allocator, hold: *Hold, req: http.Request, head: []const u8, body: []const u8, p: mc.Provider, keys_dir: []const u8) Result {
    if (carriesKey(head, p)) return refuse("key in request"); // GW-02 (the gateway checks it first too)
    if (parseUrl(p.base_url) == null) return refuse("bad provider base url");
    var kbuf: [8192]u8 = undefined;
    const key = readKey(keys_dir, p.key_file, &kbuf) orelse return refuse("provider key unreadable");
    const url = parseUrl(p.base_url).?;
    const fd = connectHost(url.host, url.port) orelse return fail("provider connect failed");
    defer _ = l.close(fd);
    var sess: Session = undefined;
    if (!sess.init(gpa, fd, url.host)) return fail("provider TLS/certificate failure"); // MP-01

    writeRequest(&sess.client.writer, req, head, body, url, p.auth_header, key) catch return fail("provider write failed");
    sess.client.writer.flush() catch {};
    sess.swriter.interface.flush() catch {};
    relayResponse(&sess.client.reader, hold);
    sess.client.end() catch {};
    return .{ .ok = true };
}

fn fail(reason: []const u8) Result {
    return .{ .ok = false, .refused = false, .reason = reason };
}

fn refuse(reason: []const u8) Result {
    return .{ .ok = false, .refused = true, .reason = reason };
}

const Url = struct { host: []const u8, port: u16, base_path: []const u8 };

/// Splits `https://host[:port][/path]` into host, port (443 default) and the path prefix (the route
/// is appended to it). Returns null if not HTTPS or the host is empty.
fn parseUrl(base: []const u8) ?Url {
    if (!std.mem.startsWith(u8, base, "https://")) return null;
    const rest = base["https://".len..];
    const slash = std.mem.indexOfScalar(u8, rest, '/');
    const authority = if (slash) |s| rest[0..s] else rest;
    const base_path = if (slash) |s| rest[s..] else "";
    if (authority.len == 0) return null;
    if (std.mem.indexOfScalar(u8, authority, ':')) |c| {
        const port = std.fmt.parseInt(u16, authority[c + 1 ..], 10) catch return null;
        return .{ .host = authority[0..c], .port = port, .base_path = base_path };
    }
    return .{ .host = authority, .port = 443, .base_path = base_path };
}

/// Reads the provider key value from `<keys_dir>/<key_file>` (trailing newline trimmed), without
/// following a symbolic link at either (SC-11), and only when the directory is this user's own and
/// closed to every other (PK-05). The file name is validated by the configuration (a bare name).
fn readKey(keys_dir: []const u8, key_file: []const u8, buf: []u8) ?[]const u8 {
    var dz: [256]u8 = undefined;
    if (keys_dir.len >= dz.len) return null;
    @memcpy(dz[0..keys_dir.len], keys_dir);
    dz[keys_dir.len] = 0;
    const flags = l.O{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true, .NOFOLLOW = true };
    const dfd = l.open(@ptrCast(&dz), flags, 0);
    if (l.errno(dfd) != .SUCCESS) return null;
    const dir: l.fd_t = @intCast(dfd);
    defer _ = l.close(dir);
    var st: l.Statx = undefined;
    const want = l.STATX{ .MODE = true, .UID = true };
    if (l.errno(l.statx(dir, "", l.AT.EMPTY_PATH, want, &st)) != .SUCCESS) return null;
    if (st.uid != l.geteuid() or st.mode & 0o077 != 0) return null;
    var nz: [128]u8 = undefined;
    if (key_file.len >= nz.len) return null;
    @memcpy(nz[0..key_file.len], key_file);
    nz[key_file.len] = 0;
    const kf = l.openat(dir, @ptrCast(&nz), .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0);
    if (l.errno(kf) != .SUCCESS) return null;
    const fd: l.fd_t = @intCast(kf);
    defer _ = l.close(fd);
    var n: usize = 0;
    while (n < buf.len) {
        const r = l.read(fd, buf[n..].ptr, buf.len - n);
        if (l.errno(r) != .SUCCESS) return null;
        if (r == 0) break;
        n += @intCast(r);
    }
    if (n == buf.len) return null; // too large
    while (n > 0 and (buf[n - 1] == '\n' or buf[n - 1] == '\r')) n -= 1;
    if (n == 0 or std.mem.indexOfAny(u8, buf[0..n], "\r\n") != null) return null;
    return buf[0..n];
}

/// Resolves `host` (IPv4) and opens a TCP connection to `host:port`, or null.
fn connectHost(host: []const u8, port: u16) ?l.fd_t {
    var nz: [256]u8 = undefined;
    if (host.len >= nz.len) return null;
    @memcpy(nz[0..host.len], host);
    nz[host.len] = 0;
    var hints = std.mem.zeroes(std.c.addrinfo);
    hints.family = l.AF.INET;
    hints.socktype = l.SOCK.STREAM;
    var res: ?*std.c.addrinfo = null;
    if (std.c.getaddrinfo(@ptrCast(&nz), null, &hints, &res) != @as(std.c.EAI, @fromBackingInt(@intCast(0)))) return null;
    defer if (res) |rp| std.c.freeaddrinfo(rp);
    const ai = res orelse return null;
    const sa = ai.addr orelse return null;
    const in: *l.sockaddr.in = @ptrCast(@alignCast(sa));
    in.port = std.mem.nativeToBig(u16, port);
    const s = l.socket(l.AF.INET, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0);
    if (l.errno(s) != .SUCCESS) return null;
    const fd: l.fd_t = @intCast(s);
    if (l.errno(l.connect(fd, @ptrCast(in), @sizeOf(l.sockaddr.in))) != .SUCCESS) {
        _ = l.close(fd);
        return null;
    }
    return fd;
}

/// Writes the request to the provider on `url.base_path + route`, forwarding the cell's Content-Type
/// and Accept (not its auth header, GW-02), injecting the provider key, and forcing Connection:
/// close so the response ends at the server's close.
fn writeRequest(w: *std.Io.Writer, req: http.Request, head: []const u8, body: []const u8, url: Url, auth_header: []const u8, key: []const u8) !void {
    const ct = http.headerValue(head, "content-type") orelse "application/json";
    const accept = http.headerValue(head, "accept") orelse "application/json";
    try w.print("{s} {s}{s} HTTP/1.1\r\nHost: {s}\r\nContent-Type: {s}\r\nAccept: {s}\r\n", .{ req.method, url.base_path, req.target, url.host, ct, accept });
    try w.print("{s}: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{ auth_header, key, body.len });
    try w.writeAll(body);
}

/// Relays the decrypted response into `hold` (which passes it on, holding the last chunk, GW-04).
fn relayResponse(r: *std.Io.Reader, hold: *Hold) void {
    var buf: [buf_len]u8 = undefined;
    while (true) {
        const n = r.readSliceShort(&buf) catch break;
        if (n == 0) break;
        hold.feed(buf[0..n]);
    }
}

/// A verified TLS session to the provider (the relay's `http-tls` client, 06-network NY-03).
const Session = struct {
    threaded: std.Io.Threaded,
    io: std.Io,
    bundle: std.crypto.Certificate.Bundle,
    lock: std.Io.RwLock,
    sreader: std.Io.net.Stream.Reader,
    swriter: std.Io.net.Stream.Writer,
    client: tls.Client,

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
            .allow_truncation_attacks = true,
        }) catch return false;
        return true;
    }
};

test "a key is read only from a directory closed to every other user (PK-05)" {
    var dbuf: [96]u8 = undefined;
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    const stamp = .{ l.getpid(), ts.nsec };
    const dir = try std.fmt.bufPrintSentinel(&dbuf, "/tmp/zm-keys-{d}-{d}", stamp, 0);
    try std.testing.expect(l.errno(l.mkdir(dir.ptr, 0o700)) == .SUCCESS);
    defer _ = l.rmdir(dir.ptr);
    var pbuf: [128]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&pbuf, "{s}/k", .{dir}, 0);
    const of = l.open(path.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true }, 0o600);
    try std.testing.expect(l.errno(of) == .SUCCESS);
    defer _ = l.unlink(path.ptr);
    _ = l.write(@intCast(of), "sk-1\n", 5);
    _ = l.close(@intCast(of));
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("sk-1", readKey(dir, "k", &buf).?);
    for ([_]l.mode_t{ 0o750, 0o705, 0o770 }) |mode| {
        _ = l.fchmodat(l.AT.FDCWD, dir.ptr, mode);
        try std.testing.expect(readKey(dir, "k", &buf) == null);
    }
}
