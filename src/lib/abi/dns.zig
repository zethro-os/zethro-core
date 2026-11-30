//! A minimal DNS message validator and builder for the relay's resolver (06-network sec. 4). The
//! relay parses a cell's query with the limits of RFC 1035 (NR-05) -- a malformed query is dropped
//! and counted, never acted on -- and builds the answer, `REFUSED`, or a no-data reply (NR-02,
//! NR-03). Pure, no allocation: a query parses into a caller buffer and a reply is written into
//! one. Only a single-question standard query of class IN is handled; anything else parses as a
//! form the resolver answers `REFUSED` or ignores, it never crashes the relay.

const std = @import("std");

/// Resource-record types the resolver understands (NR-02); any other `qtype` for an allowed name
/// is answered with no data (NR-03).
pub const Type = struct {
    pub const a: u16 = 1;
    pub const cname: u16 = 5;
    pub const aaaa: u16 = 28;
};

pub const class_in: u16 = 1;

/// Response codes (RFC 1035 sec. 4.1.1).
pub const Rcode = struct {
    pub const noerror: u4 = 0;
    pub const formerr: u4 = 1;
    pub const refused: u4 = 5;
};

pub const header_len = 12;
pub const max_name = 253; // the dotted form; the wire form is at most 255 octets

/// A parsed query: the transaction id, the question name (lower-case, dotted, no trailing dot, in
/// `name_buf`), and the question type and class. `rd` echoes the recursion-desired bit.
pub const Query = struct {
    id: u16,
    name: []const u8,
    qtype: u16,
    qclass: u16,
    rd: bool,
};

/// Parses a single-question query from `msg` into `name_buf`, or null if it is malformed by the
/// RFC 1035 limits (NR-05): too short, not a standard query, not exactly one question, a label
/// over 63 bytes, a name over 253, a compression pointer (queries do not use one), or truncated.
pub fn parseQuery(msg: []const u8, name_buf: *[max_name]u8) ?Query {
    if (msg.len < header_len) return null;
    const flags1 = msg[2];
    if (flags1 & 0x80 != 0) return null; // QR set: a response, not a query
    if ((flags1 >> 3) & 0x0f != 0) return null; // opcode not a standard query
    if (readU16(msg, 4) != 1) return null; // exactly one question
    var off: usize = header_len;
    var nlen: usize = 0;
    while (true) {
        if (off >= msg.len) return null;
        const len = msg[off];
        if (len == 0) {
            off += 1;
            break;
        }
        if (len & 0xc0 != 0) return null; // a compression pointer or reserved bits: not in a query
        if (len > 63 or off + 1 + len > msg.len) return null;
        if (nlen != 0) {
            if (nlen + 1 > max_name) return null;
            name_buf[nlen] = '.';
            nlen += 1;
        }
        if (nlen + len > max_name) return null;
        for (msg[off + 1 .. off + 1 + len]) |c| {
            // The resolver answers for hostnames (lower-case LDH, matched against the capability's
            // hosts); restrict a label to that set so a byte that the name matcher and the host
            // resolver would read differently -- above all a NUL, which truncates `getaddrinfo`'s
            // view of the name -- cannot slip a non-matching name past the match (06-network NR-05).
            const lc = std.ascii.toLower(c);
            if (!((lc >= 'a' and lc <= 'z') or (lc >= '0' and lc <= '9') or lc == '-')) return null;
            name_buf[nlen] = lc;
            nlen += 1;
        }
        off += 1 + len;
    }
    if (off + 4 > msg.len) return null;
    return .{ .id = readU16(msg, 0), .name = name_buf[0..nlen], .qtype = readU16(msg, off), .qclass = readU16(msg, off + 2), .rd = flags1 & 0x01 != 0 };
}

/// Writes the fixed reply header and echoes the question of `q` into `buf`, returning the length
/// written (the offset just past the question). The answer/authority/additional counts are zero;
/// `writeAnswers` raises the answer count. `rcode` is the reply code.
fn writeHead(buf: []u8, q: Query, rcode: u4, ancount: u16) ?usize {
    const name_wire = q.name.len + 2; // each label's length byte, plus the root's zero byte
    const total = header_len + name_wire + 4;
    if (buf.len < total) return null;
    writeU16(buf, 0, q.id);
    buf[2] = 0x80 | (@as(u8, @intFromBool(q.rd))); // QR=1, opcode 0, RD echoed
    buf[3] = 0x80 | @as(u8, rcode); // RA=1, rcode
    writeU16(buf, 4, 1); // qdcount
    writeU16(buf, 6, ancount);
    writeU16(buf, 8, 0);
    writeU16(buf, 10, 0);
    var off: usize = header_len;
    off = writeName(buf, off, q.name);
    writeU16(buf, off, q.qtype);
    writeU16(buf, off + 2, q.qclass);
    return off + 4;
}

/// A reply carrying only a response code and the echoed question (NR-03: `REFUSED`, or `NOERROR`
/// with no answer for an allowed name of an unhandled type, or `FORMERR`).
pub fn buildRcode(buf: []u8, q: Query, rcode: u4) ?[]u8 {
    const end = writeHead(buf, q, rcode, 0) orelse return null;
    return buf[0..end];
}

/// A `NOERROR` reply answering `q` with `addrs` (each 4 bytes for an A query, 16 for AAAA), using a
/// compression pointer to the question name and the given TTL (NR-02). Null if `buf` is too small.
pub fn buildAnswer(buf: []u8, q: Query, addrs: []const []const u8, ttl: u32) ?[]u8 {
    const rdlen: usize = if (q.qtype == Type.aaaa) 16 else 4;
    var off = writeHead(buf, q, Rcode.noerror, @intCast(addrs.len)) orelse return null;
    for (addrs) |a| {
        if (a.len != rdlen or off + 12 + rdlen > buf.len) return null;
        writeU16(buf, off, 0xc00c); // a pointer to the question name at offset 12
        writeU16(buf, off + 2, q.qtype);
        writeU16(buf, off + 4, q.qclass);
        writeU32(buf, off + 6, ttl);
        writeU16(buf, off + 10, @intCast(rdlen));
        @memcpy(buf[off + 12 .. off + 12 + rdlen], a);
        off += 12 + rdlen;
    }
    return buf[0..off];
}

fn writeName(buf: []u8, start: usize, name: []const u8) usize {
    var off = start;
    var it = std.mem.splitScalar(u8, name, '.');
    while (it.next()) |label| {
        if (label.len == 0) continue;
        buf[off] = @intCast(label.len);
        @memcpy(buf[off + 1 .. off + 1 + label.len], label);
        off += 1 + label.len;
    }
    buf[off] = 0;
    return off + 1;
}

fn readU16(b: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, b[off..][0..2], .big);
}
fn writeU16(b: []u8, off: usize, v: u16) void {
    std.mem.writeInt(u16, b[off..][0..2], v, .big);
}
fn writeU32(b: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, b[off..][0..4], v, .big);
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

/// Builds a well-formed query for `name`/`qtype` into `buf` for the tests.
fn makeQuery(buf: []u8, id: u16, name: []const u8, qtype: u16) []u8 {
    writeU16(buf, 0, id);
    buf[2] = 0x01; // RD
    buf[3] = 0;
    writeU16(buf, 4, 1);
    writeU16(buf, 6, 0);
    writeU16(buf, 8, 0);
    writeU16(buf, 10, 0);
    const end = writeName(buf, header_len, name);
    writeU16(buf, end, qtype);
    writeU16(buf, end + 2, class_in);
    return buf[0 .. end + 4];
}

test "a well-formed A query parses to its name and type" {
    var qbuf: [64]u8 = undefined;
    const msg = makeQuery(&qbuf, 0x1234, "api.example.com", Type.a);
    var nb: [max_name]u8 = undefined;
    const q = parseQuery(msg, &nb) orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u16, 0x1234), q.id);
    try t.expectEqualStrings("api.example.com", q.name);
    try t.expectEqual(Type.a, q.qtype);
    try t.expect(q.rd);
}

test "an upper-case name parses lower-case" {
    var qbuf: [64]u8 = undefined;
    const msg = makeQuery(&qbuf, 1, "API.Example.COM", Type.aaaa);
    var nb: [max_name]u8 = undefined;
    const q = parseQuery(msg, &nb) orelse return error.TestUnexpectedResult;
    try t.expectEqualStrings("api.example.com", q.name);
    try t.expectEqual(Type.aaaa, q.qtype);
}

test "malformed queries are refused (NR-05)" {
    var nb: [max_name]u8 = undefined;
    const short = [_]u8{ 0, 0, 0, 0 };
    try t.expect(parseQuery(&short, &nb) == null); // too short
    var qbuf: [64]u8 = undefined;
    const msg = makeQuery(&qbuf, 1, "a.com", Type.a);
    msg[2] = 0x80; // QR set: a response
    try t.expect(parseQuery(msg, &nb) == null);
    var qbuf2: [64]u8 = undefined;
    const msg2 = makeQuery(&qbuf2, 1, "a.com", Type.a);
    writeU16(msg2, 4, 2); // two questions
    try t.expect(parseQuery(msg2, &nb) == null);
    const ptr = [_]u8{ 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1 }; // a pointer label
    try t.expect(parseQuery(&ptr, &nb) == null);
}

test "a non-hostname byte in a label is refused (NUL-truncation guard, NR-05)" {
    var nb: [max_name]u8 = undefined;
    // A query whose first label is "ev\x00il" -- a NUL that would truncate getaddrinfo's view.
    var m = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'e', 'v', 0, 'i', 'l', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1 };
    try t.expect(parseQuery(&m, &nb) == null);
    m[15] = 'x'; // the same shape without the NUL parses
    try t.expect(parseQuery(&m, &nb) != null);
}

test "an answer round-trips through a parse of the reply's question" {
    var qbuf: [64]u8 = undefined;
    const msg = makeQuery(&qbuf, 7, "host.test", Type.a);
    var nb: [max_name]u8 = undefined;
    const q = parseQuery(msg, &nb).?;
    var rbuf: [128]u8 = undefined;
    const reply = buildAnswer(&rbuf, q, &.{&[_]u8{ 192, 0, 2, 7 }}, 300).?;
    try t.expect(reply[2] & 0x80 != 0); // QR set in the reply
    try t.expectEqual(@as(u16, 1), readU16(reply, 6)); // one answer
    try t.expectEqual(@as(u8, 192), reply[reply.len - 4]);
    const refused = buildRcode(&rbuf, q, Rcode.refused).?;
    try t.expectEqual(@as(u8, Rcode.refused), refused[3] & 0x0f);
}

test "the parser never crashes on arbitrary bytes (fuzz, fixed seed)" {
    var prng = std.Random.DefaultPrng.init(0x0bad_cafe_dead_beef);
    const rand = prng.random();
    var nb: [max_name]u8 = undefined;
    var round: usize = 0;
    while (round < 4000) : (round += 1) {
        var buf: [600]u8 = undefined;
        const len = rand.intRangeAtMost(usize, 0, buf.len);
        for (buf[0..len]) |*b| b.* = rand.int(u8);
        if (parseQuery(buf[0..len], &nb)) |q| {
            try t.expect(q.name.len <= max_name);
        }
    }
}
