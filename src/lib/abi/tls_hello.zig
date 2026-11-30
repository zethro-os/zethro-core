//! A minimal TLS ClientHello parser for the relay's `tls` protocol (06-network NY-01): it reads
//! the server name (SNI) a cell offered, so the relay can check it against the capability's names
//! before connecting, without terminating TLS. Pure, no allocation, fully bounds-checked -- the
//! bytes come from the cell (attacker-controlled), so every field length is validated against the
//! buffer and the loop over extensions always advances. Returns only the first host_name of the
//! SNI extension, or null if the hello is not a single-record ClientHello carrying one (NY-02: the
//! relay reads at most 16 KiB; a ClientHello that spans records, which is rare, is not handled).

const std = @import("std");

const rec_handshake = 22;
const hs_client_hello = 1;
const ext_server_name = 0;
const sni_host_name = 0;

/// The SNI host name in `hello`, or null if absent or malformed. The slice borrows `hello`.
pub fn sni(hello: []const u8) ?[]const u8 {
    // TLS record: type(1) version(2) length(2), then the handshake.
    if (hello.len < 9 or hello[0] != rec_handshake) return null;
    if (hello[5] != hs_client_hello) return null;
    const hs_len = (@as(usize, hello[6]) << 16) | (@as(usize, hello[7]) << 8) | hello[8];
    const end = @min(hello.len, 9 + hs_len); // the ClientHello body ends here (bounded by the buffer)
    var p: usize = 9;
    p = skip(hello, end, p, 2 + 32) orelse return null; // client version + random
    p = skipVec(hello, end, p, 1) orelse return null; // session_id (1-byte length)
    p = skipVec(hello, end, p, 2) orelse return null; // cipher_suites (2-byte length)
    p = skipVec(hello, end, p, 1) orelse return null; // compression_methods (1-byte length)
    if (p + 2 > end) return null;
    const ext_total = be16(hello, p);
    p += 2;
    const ext_end = @min(end, p + ext_total);
    while (p + 4 <= ext_end) {
        const etype = be16(hello, p);
        const elen = be16(hello, p + 2);
        p += 4;
        if (p + elen > ext_end) return null;
        if (etype == ext_server_name) return sniFromExt(hello[p .. p + elen]);
        p += elen;
    }
    return null;
}

/// Parses the server_name extension body and returns the first host_name, or null.
fn sniFromExt(d: []const u8) ?[]const u8 {
    if (d.len < 2) return null;
    const list_len = be16(d, 0);
    const list_end = @min(d.len, 2 + list_len);
    var p: usize = 2;
    while (p + 3 <= list_end) {
        const ntype = d[p];
        const nlen = be16(d, p + 1);
        p += 3;
        if (p + nlen > list_end) return null;
        if (ntype == sni_host_name) return d[p .. p + nlen];
        p += nlen;
    }
    return null;
}

fn be16(b: []const u8, off: usize) usize {
    return (@as(usize, b[off]) << 8) | b[off + 1];
}

/// Advances `p` by `n`, or null if that would pass `end`.
fn skip(b: []const u8, end: usize, p: usize, n: usize) ?usize {
    _ = b;
    return if (p + n <= end) p + n else null;
}

/// Skips a vector: a `len_bytes`-byte big-endian length, then that many bytes.
fn skipVec(b: []const u8, end: usize, p: usize, len_bytes: usize) ?usize {
    if (p + len_bytes > end) return null;
    var len: usize = 0;
    for (0..len_bytes) |i| len = (len << 8) | b[p + i];
    const q = p + len_bytes + len;
    return if (q <= end) q else null;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

/// Builds a ClientHello carrying SNI `name` into `buf` for the tests.
fn buildHello(buf: []u8, name: []const u8) []u8 {
    // Build the extensions block first: one server_name extension.
    var ext: [256]u8 = undefined;
    // server_name_list: list_len(2), entry: type(1)=host, name_len(2), name.
    const list_len = 3 + name.len;
    std.mem.writeInt(u16, ext[0..2], @intCast(ext_server_name), .big); // ext type
    std.mem.writeInt(u16, ext[2..4], @intCast(2 + list_len), .big); // ext len
    std.mem.writeInt(u16, ext[4..6], @intCast(list_len), .big); // list len
    ext[6] = sni_host_name;
    std.mem.writeInt(u16, ext[7..9], @intCast(name.len), .big);
    @memcpy(ext[9 .. 9 + name.len], name);
    const ext_len = 9 + name.len;
    // ClientHello body: version(2) random(32) sid(1=0) ciphers(2 len + 2) comp(1 len + 1) exts(2 len + ext).
    var body: [512]u8 = undefined;
    var b: usize = 0;
    body[b] = 3;
    body[b + 1] = 3;
    b += 2; // version
    @memset(body[b .. b + 32], 0);
    b += 32; // random
    body[b] = 0;
    b += 1; // session_id len 0
    std.mem.writeInt(u16, body[b..][0..2], 2, .big);
    body[b + 2] = 0;
    body[b + 3] = 0;
    b += 4; // ciphers: len 2, one suite
    body[b] = 1;
    body[b + 1] = 0;
    b += 2; // compression: len 1, null
    std.mem.writeInt(u16, body[b..][0..2], @intCast(ext_len), .big);
    b += 2;
    @memcpy(body[b .. b + ext_len], ext[0..ext_len]);
    b += ext_len;
    // Handshake: type(1)=ClientHello, len(3), body. Record: type(1)=22, version(2), len(2).
    buf[0] = rec_handshake;
    buf[1] = 3;
    buf[2] = 1;
    std.mem.writeInt(u16, buf[3..5], @intCast(4 + b), .big);
    buf[5] = hs_client_hello;
    buf[6] = 0;
    std.mem.writeInt(u16, buf[7..9], @intCast(b), .big);
    @memcpy(buf[9 .. 9 + b], body[0..b]);
    return buf[0 .. 9 + b];
}

test "sni extracts the server name" {
    var buf: [1024]u8 = undefined;
    const h = buildHello(&buf, "api.example.com");
    try t.expectEqualStrings("api.example.com", sni(h) orelse return error.TestUnexpectedResult);
}

test "a non-handshake or truncated record yields null" {
    var buf: [1024]u8 = undefined;
    const h = buildHello(&buf, "x.example.com");
    try t.expect(sni(h[0..8]) == null); // too short
    var bad = buf;
    bad[0] = 23; // application_data, not handshake
    try t.expect(sni(bad[0..h.len]) == null);
    try t.expect(sni(h[0 .. h.len - 3]) == null); // SNI name truncated past the buffer
}

test "the parser never crashes on arbitrary bytes (fuzz, fixed seed)" {
    var prng = std.Random.DefaultPrng.init(0x715_c0de_a11_b00c);
    const rand = prng.random();
    var round: usize = 0;
    while (round < 4000) : (round += 1) {
        var buf: [600]u8 = undefined;
        const len = rand.intRangeAtMost(usize, 0, buf.len);
        for (buf[0..len]) |*b| b.* = rand.int(u8);
        _ = sni(buf[0..len]); // must not crash or read out of bounds
    }
}
