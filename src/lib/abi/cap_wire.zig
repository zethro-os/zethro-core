//! The replayable form of a capability in a `cap.grant` ledger entry (04-ledger, CR-03): enough
//! to rebuild the record when the ledger is replayed (KV-04) -- its type, rights, the `strict`
//! flag and its resource. The handle and the holder cell travel in the entry header (LE-04), so
//! they are not repeated here. Only the types a profile issues are encoded -- `path` and `exec`
//! (03-capabilities sec. 7, 9); a derived grant of another type arrives with the derive op in a
//! later increment, and is refused here until then. `net` grants are also replayed (06-network),
//! their host/port/protocol lists decoded into the caller's allocator.
//!
//! Pure: a caller buffer in, a view borrowing the detail out, little-endian like the rest of the
//! wire. The detail is bounded well under `ledger_wire.max_detail`.

const std = @import("std");
const cap = @import("capability.zig");
const profile = @import("profile.zig");

pub const Error = error{ GrantTooLong, GrantMalformed, GrantUnsupported };

/// A capability's replayable fields, keyed by `type`. The resource borrows the detail bytes.
pub const Grant = struct {
    type: cap.Type,
    rights: cap.RightSet,
    strict: bool,
    resource: cap.Resource,
};

fn rightsMask(set: cap.RightSet) u16 {
    var m: u16 = 0;
    inline for (@typeInfo(cap.Right).@"enum".field_values) |v| {
        if (set.contains(@as(cap.Right, @fromBackingInt(v)))) m |= @as(u16, 1) << v;
    }
    return m;
}

/// The set `m` names; a bit no right has is refused (LE-03).
fn rightsFromMask(m: u16) Error!cap.RightSet {
    var set = cap.RightSet.empty;
    var known: u16 = 0;
    inline for (@typeInfo(cap.Right).@"enum".field_values) |v| {
        known |= @as(u16, 1) << v;
        if (m & (@as(u16, 1) << v) != 0) set.insert(@as(cap.Right, @fromBackingInt(v)));
    }
    return if (m & ~known != 0) error.GrantMalformed else set;
}

/// Encodes `record`'s replayable fields into `buf`, returning the bytes written. A type without a
/// case here (`ledger`) is refused, so a caller never writes a `cap.grant` it cannot replay.
pub fn encode(record: cap.Record, buf: []u8) Error![]u8 {
    if (buf.len < 4) return error.GrantTooLong;
    buf[0] = @backingInt(record.type);
    std.mem.writeInt(u16, buf[1..3], rightsMask(record.rights), .little);
    buf[3] = @intFromBool(record.strict);
    var off: usize = 4;
    switch (record.resource) {
        .path => |p| off = try append(buf, off, p),
        .exec => |e| {
            off = try appendLenPrefixed(buf, off, e.path);
            off = try append(buf, off, &e.hash);
            off = try encodeArgs(buf, off, e.args);
        },
        .net => |n| off = try encodeNet(buf, off, n),
        .secret => |s| off = try append(buf, off, s), // the host secret's name only (SE-03)
        .budget => |b| off = try encodeBudget(buf, off, b),
        .model => |m| off = try encodeModel(buf, off, m),
        .spawn => |sp| { // the ceiling, depth then count (02-cells DL-14)
            if (off + 2 > buf.len) return error.GrantTooLong;
            buf[off] = sp.depth;
            buf[off + 1] = sp.count;
            off += 2;
        },
        .ledger => |sel| { // the selector, 0 own and 1 descendants (02-cells DL-28)
            if (off + 1 > buf.len) return error.GrantTooLong;
            buf[off] = @backingInt(sel);
            off += 1;
        },
    }
    return buf[0..off];
}

/// An argument policy (PZ-01): its tag, and for `prefixes` a u16 count of argument vectors,
/// each a u16 count of length-prefixed strings.
fn encodeArgs(buf: []u8, start: usize, args: profile.ArgPolicy) Error!usize {
    var off = try append(buf, start, &.{@backingInt(std.meta.activeTag(args))});
    if (args != .prefixes) return off;
    off = try appendU16(buf, off, args.prefixes.len);
    for (args.prefixes) |vector| {
        off = try appendU16(buf, off, vector.len);
        for (vector) |word| off = try appendLenPrefixed(buf, off, word);
    }
    return off;
}

/// Encodes a `net` resource (06-network sec. 2): the host, port and protocol lists, each a u16
/// count then its items (hosts and protocols length-prefixed, ports a u16 each).
fn encodeNet(buf: []u8, start: usize, n: cap.Resource.Net) Error!usize {
    var off = try appendU16(buf, start, n.hosts.len);
    for (n.hosts) |h| off = try appendLenPrefixed(buf, off, h);
    off = try appendU16(buf, off, n.ports.len);
    for (n.ports) |p| off = try appendU16(buf, off, p);
    off = try appendU16(buf, off, n.protocols.len);
    for (n.protocols) |p| off = try appendLenPrefixed(buf, off, p);
    return off;
}

/// Decodes a record's replayable fields. The resource borrows `detail` for its strings; the
/// list headers of `net`, `model` and an `exec`'s prefixes are allocated in `gpa`, which the
/// caller (the replay arena) frees at once.
pub fn decode(gpa: std.mem.Allocator, detail: []const u8) Error!Grant {
    if (detail.len < 4) return error.GrantMalformed;
    const t = std.enums.fromInt(cap.Type, detail[0]) orelse return error.GrantMalformed;
    const rights = try rightsFromMask(std.mem.readInt(u16, detail[1..3], .little));
    if (detail[3] > 1) return error.GrantMalformed;
    const strict = detail[3] == 1;
    const body = detail[4..];
    const resource: cap.Resource = switch (t) {
        .path => .{ .path = body },
        .exec => .{ .exec = try decodeExec(gpa, body) },
        .net => .{ .net = try decodeNet(gpa, body) },
        .secret => .{ .secret = body },
        .budget => .{ .budget = try decodeBudget(body) },
        .model => .{ .model = try decodeModel(gpa, body) },
        .spawn => blk: {
            if (body.len != 2) return error.GrantMalformed;
            break :blk .{ .spawn = .{ .depth = body[0], .count = body[1] } };
        },
        .ledger => .{ .ledger = if (body.len == 1) std.enums.fromInt(cap.LedgerStream, body[0]) orelse return error.GrantMalformed else return error.GrantMalformed },
    };
    return .{ .type = t, .rights = rights, .strict = strict, .resource = resource };
}

/// Encodes a `budget` resource (03-capabilities sec. 11): the five amounts then `net_bytes` as a
/// presence byte and, when present, its value. Little-endian u64s.
fn encodeBudget(buf: []u8, start: usize, b: cap.Budget) Error!usize {
    var off = try appendU64(buf, start, b.cpu_ns);
    off = try appendU64(buf, off, b.memory_bytes);
    off = try appendU64(buf, off, b.wall_ns);
    off = try appendU64(buf, off, b.tokens);
    off = try appendU64(buf, off, b.money);
    if (b.net_bytes) |n| {
        off = try append(buf, off, &[_]u8{1});
        off = try appendU64(buf, off, n);
    } else off = try append(buf, off, &[_]u8{0});
    return off;
}

fn decodeBudget(body: []const u8) Error!cap.Budget {
    var r = NetReader{ .b = body, .i = 0 };
    var b = cap.Budget{
        .cpu_ns = try r.u64v(),
        .memory_bytes = try r.u64v(),
        .wall_ns = try r.u64v(),
        .tokens = try r.u64v(),
        .money = try r.u64v(),
    };
    const has = try r.u8v();
    if (has == 1) b.net_bytes = try r.u64v() else if (has != 0) return error.GrantMalformed;
    try r.end();
    return b;
}

/// Encodes a `model` resource (08-models MM-01): the budget handle then the role list.
fn encodeModel(buf: []u8, start: usize, m: cap.Resource.Model) Error!usize {
    var off = try appendU32(buf, start, m.budget_handle);
    off = try appendU16(buf, off, m.roles.len);
    for (m.roles) |role| off = try appendLenPrefixed(buf, off, role);
    return off;
}

fn decodeModel(gpa: std.mem.Allocator, body: []const u8) Error!cap.Resource.Model {
    var r = NetReader{ .b = body, .i = 0 };
    const budget_handle = try r.u32v();
    const roles = try r.strList(gpa);
    try r.end();
    return .{ .roles = roles, .budget_handle = budget_handle };
}

/// Decodes a `net` resource from `body` (the inverse of `encodeNet`). The host and protocol
/// strings borrow `body`; the three list headers are allocated in `gpa`.
fn decodeNet(gpa: std.mem.Allocator, body: []const u8) Error!cap.Resource.Net {
    var r = NetReader{ .b = body, .i = 0 };
    const hosts = try r.strList(gpa);
    const ports = try r.portList(gpa);
    const protocols = try r.strList(gpa);
    try r.end();
    return .{ .hosts = hosts, .ports = ports, .protocols = protocols };
}

fn decodeExec(gpa: std.mem.Allocator, body: []const u8) Error!cap.Resource.Exec {
    var r = NetReader{ .b = body, .i = 0 };
    const path = try r.str();
    if (r.i + cap.hash_len > r.b.len) return error.GrantMalformed;
    const hash = r.b[r.i..][0..cap.hash_len].*;
    r.i += cap.hash_len;
    const Tag = @typeInfo(profile.ArgPolicy).@"union".tag_type.?;
    const args: profile.ArgPolicy = switch (std.enums.fromInt(Tag, try r.u8v()) orelse
        return error.GrantMalformed) {
        .none => .none,
        .any => .any,
        .prefixes => .{ .prefixes = try r.vectors(gpa) },
    };
    try r.end();
    return .{ .path = path, .hash = hash, .args = args };
}

const NetReader = struct {
    b: []const u8,
    i: usize,

    fn u16v(r: *NetReader) Error!u16 {
        if (r.i + 2 > r.b.len) return error.GrantMalformed;
        defer r.i += 2;
        return std.mem.readInt(u16, r.b[r.i..][0..2], .little);
    }
    fn u8v(r: *NetReader) Error!u8 {
        if (r.i + 1 > r.b.len) return error.GrantMalformed;
        defer r.i += 1;
        return r.b[r.i];
    }
    fn u32v(r: *NetReader) Error!u32 {
        if (r.i + 4 > r.b.len) return error.GrantMalformed;
        defer r.i += 4;
        return std.mem.readInt(u32, r.b[r.i..][0..4], .little);
    }
    fn u64v(r: *NetReader) Error!u64 {
        if (r.i + 8 > r.b.len) return error.GrantMalformed;
        defer r.i += 8;
        return std.mem.readInt(u64, r.b[r.i..][0..8], .little);
    }
    fn str(r: *NetReader) Error![]const u8 {
        const len = try r.u16v();
        if (r.i + len > r.b.len) return error.GrantMalformed;
        defer r.i += len;
        return r.b[r.i .. r.i + len];
    }
    fn strList(r: *NetReader, gpa: std.mem.Allocator) Error![]const []const u8 {
        const count = try r.u16v();
        const out = gpa.alloc([]const u8, count) catch return error.GrantMalformed;
        for (out) |*s| s.* = try r.str();
        return out;
    }
    fn vectors(r: *NetReader, gpa: std.mem.Allocator) Error![]const []const []const u8 {
        const count = try r.u16v();
        const out = gpa.alloc([]const []const u8, count) catch return error.GrantMalformed;
        for (out) |*vector| vector.* = try r.strList(gpa);
        return out;
    }
    /// Nothing follows what the record's form holds.
    fn end(r: *const NetReader) Error!void {
        if (r.i != r.b.len) return error.GrantMalformed;
    }
    fn portList(r: *NetReader, gpa: std.mem.Allocator) Error![]const u16 {
        const count = try r.u16v();
        const out = gpa.alloc(u16, count) catch return error.GrantMalformed;
        for (out) |*p| p.* = try r.u16v();
        return out;
    }
};

fn append(buf: []u8, off: usize, bytes: []const u8) Error!usize {
    if (off + bytes.len > buf.len) return error.GrantTooLong;
    @memcpy(buf[off .. off + bytes.len], bytes);
    return off + bytes.len;
}

fn appendLenPrefixed(buf: []u8, off: usize, bytes: []const u8) Error!usize {
    if (bytes.len > std.math.maxInt(u16) or off + 2 > buf.len) return error.GrantTooLong;
    std.mem.writeInt(u16, buf[off..][0..2], @intCast(bytes.len), .little);
    return append(buf, off + 2, bytes);
}

fn appendU16(buf: []u8, off: usize, v: usize) Error!usize {
    if (v > std.math.maxInt(u16) or off + 2 > buf.len) return error.GrantTooLong;
    std.mem.writeInt(u16, buf[off..][0..2], @intCast(v), .little);
    return off + 2;
}

fn appendU32(buf: []u8, off: usize, v: u32) Error!usize {
    if (off + 4 > buf.len) return error.GrantTooLong;
    std.mem.writeInt(u32, buf[off..][0..4], v, .little);
    return off + 4;
}

fn appendU64(buf: []u8, off: usize, v: u64) Error!usize {
    if (off + 8 > buf.len) return error.GrantTooLong;
    std.mem.writeInt(u64, buf[off..][0..8], v, .little);
    return off + 8;
}
