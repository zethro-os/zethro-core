//! A minimal HTTP/1.1 request-head parser for the relay's `http-tls` protocol (06-network NY-03).
//! The relay terminates TLS for the cell: the cell speaks cleartext HTTP/1.1 to the relay, which
//! reads the request head, checks the `Host` against the capability's names, and opens TLS to that
//! host. The head bytes come from the cell (attacker-controlled), so this parser is pure, allocates
//! nothing, and bounds every read against the buffer. It accepts only HTTP/1.1 (NY-03); the caller
//! reads at most 16 KiB (NY-02), and a head that is malformed or not complete within the buffer
//! returns null, which the relay turns into a `net.deny` (fail closed).

const std = @import("std");

/// A parsed request head. All slices borrow the input. `head_len` is the number of bytes through
/// the terminating CRLFCRLF (the body, if any, begins there). `line_end` is the index just past the
/// request line's CRLF: a valid place to insert a header (the relay's secret injection, NY-06).
pub const Request = struct {
    method: []const u8,
    target: []const u8,
    host: ?[]const u8,
    head_len: usize,
    line_end: usize,
};

/// Parses the request head in `head`. Returns null if the head is not complete within the buffer
/// (no CRLFCRLF), the version is not exactly `HTTP/1.1` (NY-03), or any line is malformed. Fail
/// closed: anything not plainly a well-formed HTTP/1.1 head is refused.
pub fn parse(head: []const u8) ?Request {
    const line_crlf = findCrlf(head, 0) orelse return null;
    const line = head[0..line_crlf];
    const line_end = line_crlf + 2;
    // The request line carries no control byte: a bare CR or LF here (or in any header below) would
    // let the cell smuggle a line the relay never parsed past the verified upstream, so reject it.
    if (hasControl(line, false)) return null;
    // Request line: METHOD SP target SP HTTP/1.1
    const sp1 = std.mem.indexOfScalar(u8, line, ' ') orelse return null;
    const method = line[0..sp1];
    if (method.len == 0) return null;
    const rest = line[sp1 + 1 ..];
    const sp2 = std.mem.indexOfScalar(u8, rest, ' ') orelse return null;
    const target = rest[0..sp2];
    if (target.len == 0) return null;
    if (!std.mem.eql(u8, rest[sp2 + 1 ..], "HTTP/1.1")) return null;

    // Header lines until an empty line; capture the first Host.
    var host: ?[]const u8 = null;
    var p = line_end;
    while (true) {
        const crlf = findCrlf(head, p) orelse return null;
        if (crlf == p) {
            return .{ .method = method, .target = target, .host = host, .head_len = crlf + 2, .line_end = line_end };
        }
        const hline = head[p..crlf];
        const colon = std.mem.indexOfScalar(u8, hline, ':') orelse return null;
        if (colon == 0) return null;
        const name = hline[0..colon];
        // A header name is a token: no control byte and no space or tab (so "Foo\t: x" cannot be read
        // as "Foo" by the relay yet as "Foo" again by a normalizing upstream -- an echo-defence bypass).
        if (hasControl(name, false) or std.mem.indexOfScalar(u8, name, ' ') != null) return null;
        // A header value carries no bare CR/LF or NUL (tab is allowed as OWS), else the same smuggle.
        if (hasControl(hline[colon + 1 ..], true)) return null;
        if (host == null and eqlIgnoreCase(name, "host")) host = trimOws(hline[colon + 1 ..]);
        p = crlf + 2;
    }
}

/// Whether `s` contains a byte the HTTP grammar forbids in a line: any control byte (< 0x20) or DEL
/// (0x7f). A tab is a control byte but permitted in a header value as optional whitespace, so
/// `allow_tab` keeps it. This is what rejects a bare CR or LF smuggled inside a line.
fn hasControl(s: []const u8, allow_tab: bool) bool {
    for (s) |c| {
        if (allow_tab and c == '\t') continue;
        if (c < 0x20 or c == 0x7f) return true;
    }
    return false;
}

/// Whether the request head already carries a header named `name` (case-insensitive). The relay
/// refuses a request that already carries the secret header, so a cell cannot learn the value by
/// echo from a misconfigured server (NY-07). Scans the header lines only, not the request line.
pub fn hasHeader(head: []const u8, name: []const u8) bool {
    const line_crlf = findCrlf(head, 0) orelse return false;
    var p = line_crlf + 2;
    while (true) {
        const crlf = findCrlf(head, p) orelse return false;
        if (crlf == p) return false; // end of head
        const hline = head[p..crlf];
        if (std.mem.indexOfScalar(u8, hline, ':')) |colon| {
            if (colon != 0 and eqlIgnoreCase(hline[0..colon], name)) return true;
        }
        p = crlf + 2;
    }
}

/// One header, its name and OWS-trimmed value, both borrowing the head.
pub const Header = struct { name: []const u8, value: []const u8 };

/// Iterates the header lines (those after the request line, up to the empty line). The relay uses
/// it to forward a request with the hop-by-hop headers dropped and the secret header injected
/// (NY-06). Call only on a head that `parse` accepted, so every header line has a colon.
pub const Iterator = struct {
    head: []const u8,
    pos: usize,

    pub fn next(it: *Iterator) ?Header {
        const crlf = findCrlf(it.head, it.pos) orelse return null;
        if (crlf == it.pos) return null; // the empty line ends the headers
        const line = it.head[it.pos..crlf];
        it.pos = crlf + 2;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return .{ .name = "", .value = "" };
        return .{ .name = line[0..colon], .value = trimOws(line[colon + 1 ..]) };
    }
};

/// An iterator over `head`'s header lines, positioned just past the request line.
pub fn iterate(head: []const u8) Iterator {
    const line_crlf = findCrlf(head, 0) orelse return .{ .head = head, .pos = head.len };
    return .{ .head = head, .pos = line_crlf + 2 };
}

/// The value of the first header named `name` (case-insensitive), or null. Used for Content-Length
/// and Transfer-Encoding on the request side.
pub fn headerValue(head: []const u8, name: []const u8) ?[]const u8 {
    var it = iterate(head);
    while (it.next()) |h| if (eqlIgnoreCase(h.name, name)) return h.value;
    return null;
}

/// The index of the `\r` of the next CRLF at or after `start`, or null if none fits in `b`.
fn findCrlf(b: []const u8, start: usize) ?usize {
    if (b.len == 0) return null;
    var i = start;
    while (i + 1 < b.len) : (i += 1) {
        if (b[i] == '\r' and b[i + 1] == '\n') return i;
    }
    return null;
}

/// Trims leading and trailing optional whitespace (space and tab) per RFC 7230 OWS.
fn trimOws(s: []const u8) []const u8 {
    var a: usize = 0;
    var b: usize = s.len;
    while (a < b and (s[a] == ' ' or s[a] == '\t')) a += 1;
    while (b > a and (s[b - 1] == ' ' or s[b - 1] == '\t')) b -= 1;
    return s[a..b];
}

fn eqlIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| if (lower(x) != lower(y)) return false;
    return true;
}

fn lower(c: u8) u8 {
    return if (c >= 'A' and c <= 'Z') c + 32 else c;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "parse extracts method, target and host, and finds the head end" {
    const head = "GET /path HTTP/1.1\r\nHost: api.example.com\r\nAccept: */*\r\n\r\nBODY";
    const r = parse(head) orelse return error.TestUnexpectedResult;
    try t.expectEqualStrings("GET", r.method);
    try t.expectEqualStrings("/path", r.target);
    try t.expectEqualStrings("api.example.com", r.host orelse return error.TestUnexpectedResult);
    // head_len points just past the CRLFCRLF, i.e. at "BODY".
    try t.expectEqualStrings("BODY", head[r.head_len..]);
    // line_end points just past the request line's CRLF, i.e. at "Host:".
    try t.expect(std.mem.startsWith(u8, head[r.line_end..], "Host:"));
}

test "a non-1.1 version, a missing field or an incomplete head is refused" {
    try t.expect(parse("GET / HTTP/1.0\r\nHost: x\r\n\r\n") == null); // not HTTP/1.1
    try t.expect(parse("GET /\r\n\r\n") == null); // no version
    try t.expect(parse("GET / HTTP/1.1\r\nHost: x\r\n") == null); // no terminating empty line
    try t.expect(parse("") == null);
    try t.expect(parse("GET / HTTP/1.1\r\n: nohdrname\r\n\r\n") == null); // empty header name
}

test "host matching is case-insensitive in the header name and the value is OWS-trimmed" {
    const r = parse("POST /x HTTP/1.1\r\nhOsT:   host.test\t \r\n\r\n") orelse return error.TestUnexpectedResult;
    try t.expectEqualStrings("host.test", r.host orelse return error.TestUnexpectedResult);
}

test "hasHeader finds a header case-insensitively and reports absence" {
    const head = "GET / HTTP/1.1\r\nHost: h\r\nX-Zc-Secret: leaked\r\n\r\n";
    try t.expect(hasHeader(head, "x-zc-secret"));
    try t.expect(hasHeader(head, "X-ZC-SECRET"));
    try t.expect(!hasHeader(head, "authorization"));
    // The request line is not a header line.
    try t.expect(!hasHeader(head, "get"));
}

test "the header iterator and headerValue read the header block" {
    const head = "GET / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 12\r\nConnection: close\r\n\r\n";
    var it = iterate(head);
    const first = it.next() orelse return error.TestUnexpectedResult;
    try t.expectEqualStrings("Host", first.name);
    try t.expectEqualStrings("h.test", first.value);
    try t.expectEqualStrings("12", headerValue(head, "content-length") orelse return error.TestUnexpectedResult);
    try t.expect(headerValue(head, "authorization") == null);
}

test "a bare LF/CR or whitespace-before-colon is rejected (no request smuggling)" {
    // A bare LF inside a header value would let a smuggled Transfer-Encoding slip past the checks.
    try t.expect(parse("POST / HTTP/1.1\r\nHost: h\r\nDummy: x\nTransfer-Encoding: chunked\r\n\r\n") == null);
    // A bare LF in the request line.
    try t.expect(parse("GET /x\ny HTTP/1.1\r\nHost: h\r\n\r\n") == null);
    // A lone CR in a header value.
    try t.expect(parse("GET / HTTP/1.1\r\nHost: h\r\nX: a\rb\r\n\r\n") == null);
    // Whitespace before the colon (a normalizing upstream might read "Authorization").
    try t.expect(parse("GET / HTTP/1.1\r\nHost: h\r\nAuthorization\t: x\r\n\r\n") == null);
    try t.expect(parse("GET / HTTP/1.1\r\nHost: h\r\nAuthorization : x\r\n\r\n") == null);
    // A tab is still allowed as OWS in a value.
    try t.expect(parse("GET / HTTP/1.1\r\nHost:\th\r\n\r\n") != null);
}

test "the parser never crashes on arbitrary bytes (fuzz, fixed seed)" {
    var prng = std.Random.DefaultPrng.init(0x4874_7470_6865_6164);
    const rand = prng.random();
    var round: usize = 0;
    while (round < 4000) : (round += 1) {
        var buf: [600]u8 = undefined;
        const len = rand.intRangeAtMost(usize, 0, buf.len);
        for (buf[0..len]) |*b| b.* = rand.int(u8);
        _ = parse(buf[0..len]);
        _ = hasHeader(buf[0..len], "host");
    }
}
