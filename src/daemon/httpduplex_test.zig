//! Tests of the `http-tls` request feed (06-network NY-02, NY-06, NY-07, NY-09): every request on a
//! kept-alive connection is parsed, checked and rewritten as the first one is, pipelined requests
//! included; a request the relay would refuse ends the connection and nothing of it goes upstream.

const std = @import("std");
const duplex = @import("httpduplex.zig");
const t = std.testing;

const secret = duplex.Secret{ .host = "api.test", .header = "Authorization", .value = "Bearer tok" };

fn feedAll(f: *duplex.Feed, w: *std.Io.Writer, data: []const u8) duplex.Verdict {
    var off: usize = 0;
    var v: duplex.Verdict = .more;
    while (off < data.len) {
        const sp = f.space();
        if (sp.len == 0) return .deny;
        const n = @min(sp.len, data.len - off);
        @memcpy(sp[0..n], data[off..][0..n]);
        f.commit(n);
        off += n;
        v = f.process(w);
        if (v != .more) return v;
    }
    return v;
}

fn count(hay: []const u8, needle: []const u8) usize {
    return std.mem.count(u8, hay, needle);
}

test "two pipelined requests are each rewritten, with the secret, and the connection kept (NY-09)" {
    var f = duplex.Feed.init("api.test", secret);
    var buf: [2048]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    const two = "POST /a HTTP/1.1\r\nHost: api.test\r\nContent-Length: 5\r\n\r\nhello" ++
        "GET /b HTTP/1.1\r\nHost: API.test\r\nConnection: keep-alive\r\n\r\n";
    try t.expectEqual(duplex.Verdict.more, feedAll(&f, &w, two));
    const out = w.buffered();
    try t.expectEqual(@as(usize, 2), count(out, "Authorization: Bearer tok\r\n"));
    try t.expect(std.mem.indexOf(u8, out, "\r\n\r\nhelloGET /b HTTP/1.1\r\n") != null);
    try t.expectEqual(@as(usize, 0), count(out, "Connection:"));
    try t.expectEqual(@as(usize, 0), count(out, "keep-alive"));
    // `net.close` counts the bytes the cell sent (NY-04), not the rewritten ones.
    try t.expectEqual(@as(u64, two.len), f.out_bytes);
}

test "a body split across reads is forwarded whole before the next head (NY-09)" {
    var f = duplex.Feed.init("api.test", null);
    var buf: [2048]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try t.expectEqual(duplex.Verdict.more, feedAll(&f, &w, "POST /a HTTP/1.1\r\nHost: api.test\r\nContent-Length: 10\r\n\r\n0123"));
    try t.expectEqual(duplex.Verdict.more, feedAll(&f, &w, "456789GET /b HT"));
    try t.expectEqual(duplex.Verdict.more, feedAll(&f, &w, "TP/1.1\r\nHost: api.test\r\n\r\n"));
    const out = w.buffered();
    try t.expect(std.mem.indexOf(u8, out, "\r\n\r\n0123456789GET /b HTTP/1.1\r\n") != null);
    try t.expectEqual(@as(usize, 0), count(out, "Authorization"));
}

test "a later request to another host is refused and not forwarded (NY-03, NY-09)" {
    var f = duplex.Feed.init("api.test", secret);
    var buf: [2048]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    const v = feedAll(&f, &w, "GET /a HTTP/1.1\r\nHost: api.test\r\n\r\nGET /b HTTP/1.1\r\nHost: other.test\r\n\r\n");
    try t.expectEqual(duplex.Verdict.deny, v);
    try t.expect(std.mem.indexOf(u8, w.buffered(), "other.test") == null);
}

test "a later request carrying the secret header is refused (NY-07, NY-09)" {
    var f = duplex.Feed.init("api.test", secret);
    var buf: [2048]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    const v = feedAll(&f, &w, "GET /a HTTP/1.1\r\nHost: api.test\r\n\r\nGET /b HTTP/1.1\r\nHost: api.test\r\nauthorization: x\r\n\r\n");
    try t.expectEqual(duplex.Verdict.deny, v);
    try t.expectEqual(@as(usize, 1), count(w.buffered(), "GET "));
}

test "a later chunked, ambiguous or malformed request is refused (NY-02, NY-09)" {
    const bad = [_][]const u8{
        "POST /b HTTP/1.1\r\nHost: api.test\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST /b HTTP/1.1\r\nHost: api.test\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        "GET /b HTTP/1.1\r\nHost: api.test\r\nX: a\nInjected: b\r\n\r\n",
        "GET /b HTTP/1.0\r\nHost: api.test\r\n\r\n",
    };
    for (bad) |second| {
        var f = duplex.Feed.init("api.test", null);
        var buf: [2048]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        try t.expectEqual(duplex.Verdict.more, feedAll(&f, &w, "GET /a HTTP/1.1\r\nHost: api.test\r\n\r\n"));
        try t.expectEqual(duplex.Verdict.deny, feedAll(&f, &w, second));
        try t.expectEqual(@as(usize, 1), count(w.buffered(), "HTTP/1.1\r\n"));
    }
}

test "a head over 16 KiB is refused (NY-02)" {
    var f = duplex.Feed.init("api.test", null);
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    const pad: [17 * 1024]u8 = @splat('a');
    const big = "GET /a HTTP/1.1\r\nX: " ++ pad;
    try t.expectEqual(duplex.Verdict.deny, feedAll(&f, &w, big));
}

test "the cell's Connection: close is forwarded, so the upstream ends the exchange (NY-09)" {
    var f = duplex.Feed.init("api.test", null);
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try t.expectEqual(duplex.Verdict.more, feedAll(&f, &w, "GET /a HTTP/1.1\r\nHost: api.test\r\nConnection: Close\r\n\r\n"));
    try t.expectEqual(@as(usize, 1), count(w.buffered(), "Connection: close\r\n"));
}

test "a Content-Length that is not plain digits is refused, so framing cannot differ upstream (NY-02)" {
    const bad = [_][]const u8{ "1_0", "+5", "-0", " 5x", "123456789012345678901" };
    for (bad) |cl| {
        var f = duplex.Feed.init("api.test", null);
        var buf: [1024]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        var hb: [256]u8 = undefined;
        const req = try std.fmt.bufPrint(&hb, "POST /a HTTP/1.1\r\nHost: api.test\r\nContent-Length: {s}\r\n\r\n", .{cl});
        try t.expectEqual(duplex.Verdict.deny, feedAll(&f, &w, req));
        try t.expectEqual(@as(usize, 0), w.buffered().len);
    }
}

test "only origin-form requests to the session's one Host are forwarded (NY-03, NY-09)" {
    const bad = [_][]const u8{
        "GET https://other.example/ HTTP/1.1\r\nHost: api.test\r\n\r\n",
        "CONNECT other.example:443 HTTP/1.1\r\nHost: api.test\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: api.test\r\nHost: other.example\r\n\r\n",
        "TRACE / HTTP/1.1\r\nHost: api.test\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: api.test\r\nContent-Length: 4\r\n\r\nGET ",
        "HEAD / HTTP/1.1\r\nHost: api.test\r\nContent-Length: 1\r\n\r\nx",
        "trace / HTTP/1.1\r\nHost: api.test\r\n\r\n",
        "get / HTTP/1.1\r\nHost: api.test\r\nContent-Length: 1\r\n\r\nx",
        "GET //other.example/x HTTP/1.1\r\nHost: api.test\r\n\r\n",
    };
    for (bad) |req| {
        var f = duplex.Feed.init("api.test", secret);
        var buf: [1024]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        try t.expectEqual(duplex.Verdict.deny, feedAll(&f, &w, req));
        try t.expectEqual(@as(usize, 0), w.buffered().len);
    }
    // The controls: OPTIONS *, and a GET with Content-Length: 0.
    var f = duplex.Feed.init("api.test", null);
    var buf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try t.expectEqual(duplex.Verdict.more, feedAll(&f, &w, "OPTIONS * HTTP/1.1\r\nHost: api.test\r\n\r\nGET / HTTP/1.1\r\nHost: api.test\r\nContent-Length: 0\r\n\r\n"));
    try t.expectEqual(@as(usize, 2), count(w.buffered(), "HTTP/1.1\r\n"));
}
