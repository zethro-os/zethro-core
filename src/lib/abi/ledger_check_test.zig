//! A forged or misplaced stream against the keys the verifier expects (04-ledger LV-01, LV-03).

const std = @import("std");
const wire = @import("ledger_wire.zig");
const seal = @import("ledger_seal.zig");
const check = @import("ledger_check.zig");
const t = std.testing;

/// A stream of one segment held in memory.
const Mem = struct {
    bytes: []const u8,
    pub fn get(self: Mem, n: u32) ?[]const u8 {
        return if (n == 0) self.bytes else null;
    }
    pub fn put(_: Mem, _: []const u8) void {}
    pub fn exists(_: Mem, n: u32) bool {
        return n == 0;
    }
};

/// The segment of the one entry `e`, then, with `signer`, a seal naming `stream` and `number`
/// whose hash is also put in `ref`.
fn segment(
    a: std.mem.Allocator,
    e: wire.Entry,
    signer: ?seal.Keys,
    stream: u64,
    number: u32,
    ref: *[32]u8,
) ![]const u8 {
    const buf = try a.alloc(u8, wire.encodedEntryLen(e) + seal.seal_len);
    const enc = try wire.encodeEntry(buf, e);
    const keys = signer orelse return enc;
    const head = wire.hashEntry(enc);
    var s = seal.Seal{
        .host = seal.hostId(keys.pub_keys()),
        .stream = stream,
        .segment = number,
        .first = 0,
        .last = 0,
        .head = head,
        .key = 1,
    };
    try seal.sign(&s, keys);
    ref.* = seal.hashSeal(s);
    seal.encodeSeal(buf[enc.len..][0..seal.seal_len], s);
    return buf;
}

fn keysOf(n: u8) !seal.Keys {
    return seal.Keys.fromSeed(@as([seal.seed_len]u8, @splat(n)));
}

test "a host stream of another key fails against the expected keys, sealed or not (LV-03)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ours = try keysOf(1);
    const theirs = try keysOf(2);
    const recorded = seal.pubKeysToBytes(theirs.pub_keys());
    const e = wire.Entry{ .kind = .host_key, .seq = 0, .time = 1, .cell = 0, .detail = &recorded };
    var ref: [32]u8 = undefined;
    for ([_]?seal.Keys{ theirs, null }) |signer| {
        const forged = Mem{ .bytes = try segment(a, e, signer, 0, 0, &ref) };
        var refs: std.ArrayListUnmanaged(check.SealRef) = .empty;
        const r = check.stream(forged, a, ours.pub_keys(), &refs, null, null);
        try t.expectEqual(@as(?check.Fault, .host_key), r.fault);
        const own = check.stream(forged, a, theirs.pub_keys(), &refs, null, null);
        try t.expectEqual(@as(?check.Fault, null), own.fault);
    }
    // The expected key recorded, the seal made with another.
    const named = seal.pubKeysToBytes(ours.pub_keys());
    const lie = wire.Entry{ .kind = .host_key, .seq = 0, .time = 1, .cell = 0, .detail = &named };
    const mixed = Mem{ .bytes = try segment(a, lie, theirs, 0, 0, &ref) };
    var refs: std.ArrayListUnmanaged(check.SealRef) = .empty;
    const r = check.stream(mixed, a, ours.pub_keys(), &refs, null, null);
    try t.expectEqual(@as(?check.Fault, .seal_signature), r.fault);
}

test "a seal names its own stream and segment (LV-01)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const keys = try keysOf(1);
    const e = wire.Entry{ .kind = .cell_request, .seq = 0, .time = 1, .cell = 1 };
    const cases = [_]struct { stream: u64, number: u32, read_as: u64, fault: ?check.Fault }{
        .{ .stream = 1, .number = 0, .read_as = 1, .fault = null },
        .{ .stream = 1, .number = 0, .read_as = 2, .fault = .seal_span }, // another cell's
        .{ .stream = 1, .number = 1, .read_as = 1, .fault = .seal_span }, // another segment's
    };
    for (cases) |c| {
        var ref: [32]u8 = undefined;
        const m = Mem{ .bytes = try segment(a, e, keys, c.stream, c.number, &ref) };
        var refs: std.ArrayListUnmanaged(check.SealRef) = .empty;
        try refs.append(a, .{ .stream = c.stream, .segment = c.number, .hash = ref });
        const r = check.stream(m, a, keys.pub_keys(), &refs, c.read_as, null);
        try t.expectEqual(c.fault, r.fault);
    }
}

test "a seal of another key id or another host is refused, its signatures good (LS-07)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const keys = try keysOf(1);
    const mine = seal.hostId(keys.pub_keys());
    const e = wire.Entry{ .kind = .cell_request, .seq = 0, .time = 1, .cell = 1 };
    const cases = [_]struct { key: u32, host: [16]u8, fault: check.Fault }{
        .{ .key = 2, .host = mine, .fault = .seal_key },
        .{ .key = 0, .host = mine, .fault = .seal_key },
        .{ .key = 1, .host = @splat(7), .fault = .seal_host },
    };
    for (cases) |c| {
        const buf = try a.alloc(u8, wire.encodedEntryLen(e) + seal.seal_len);
        const enc = try wire.encodeEntry(buf, e);
        var s = seal.Seal{
            .host = c.host,
            .stream = 1,
            .segment = 0,
            .first = 0,
            .last = 0,
            .head = wire.hashEntry(enc),
            .key = c.key,
        };
        try seal.sign(&s, keys);
        seal.encodeSeal(buf[enc.len..][0..seal.seal_len], s);
        var refs: std.ArrayListUnmanaged(check.SealRef) = .empty;
        try refs.append(a, .{ .stream = 1, .segment = 0, .hash = seal.hashSeal(s) });
        const r = check.stream(Mem{ .bytes = buf }, a, keys.pub_keys(), &refs, 1, null);
        try t.expectEqual(@as(?check.Fault, c.fault), r.fault);
    }
}

/// An unsealed segment of three chained entries, and the lengths up to each.
fn threeOpen(a: std.mem.Allocator, ends: *[3]usize) ![]u8 {
    const out = try a.alloc(u8, 3 * (wire.header_len + 8));
    var head: [32]u8 = @splat(0);
    var off: usize = 0;
    for (ends, 0..) |*end, i| {
        const e = wire.Entry{ .kind = .cell_start, .seq = i, .time = 1, .cell = 1, .prev = head, .detail = "12345678" };
        const enc = try wire.encodeEntry(out[off..], e);
        head = wire.hashEntry(enc);
        off += enc.len;
        end.* = off;
    }
    return out;
}

fn faultOf(a: std.mem.Allocator, bytes: []const u8) !?check.Fault {
    var refs: std.ArrayListUnmanaged(check.SealRef) = .empty;
    const keys = try keysOf(1);
    return check.stream(Mem{ .bytes = bytes }, a, keys.pub_keys(), &refs, 1, null).fault;
}

test "after the last whole entry only a seal or a write cut short may stand (LE-07, LV-01)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ends: [3]usize = undefined;
    const whole = try threeOpen(a, &ends);
    // What a crash leaves: an entry short of its length, part of a header, a seal short of its
    // length, and room never written.
    var ref: [32]u8 = undefined;
    const one = wire.Entry{ .kind = .cell_request, .seq = 0, .time = 1, .cell = 1 };
    const sealed = try segment(a, one, try keysOf(1), 1, 0, &ref);
    const zeros: [wire.max_entry + 1]u8 = @splat(0);
    const cut = [_][]const u8{
        whole[0 .. ends[2] - 5],
        whole[0 .. ends[1] + 10],
        sealed[0 .. sealed.len - 100],
        sealed[0 .. sealed.len - seal.seal_len + 5],
        try std.mem.concat(a, u8, &.{ whole, zeros[0..200] }),
    };
    for (cut) |bytes| try t.expectEqual(@as(?check.Fault, null), try faultOf(a, bytes));
    // What no crash leaves: a changed version in an early entry or in the last, a byte after a
    // seal, a changed byte of a seal's label, and more unwritten room than a write has.
    var early = try a.dupe(u8, whole);
    early[ends[0]] ^= 0x01;
    var late = try a.dupe(u8, whole);
    late[ends[1]] ^= 0x01;
    var label = try a.dupe(u8, sealed);
    label[sealed.len - seal.seal_len] ^= 0x01;
    const changed = [_][]const u8{
        early,
        late,
        label,
        try std.mem.concat(a, u8, &.{ sealed, "x" }),
        try std.mem.concat(a, u8, &.{ whole, &zeros }),
    };
    for (changed) |bytes| try t.expectEqual(@as(?check.Fault, .tail), try faultOf(a, bytes));
}

test "a segment that is there and cannot be read fails the stream (LV-01)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const Unread = struct {
        first: []const u8,
        pub fn get(self: @This(), n: u32) ?[]const u8 {
            return if (n == 0) self.first else null;
        }
        pub fn put(_: @This(), _: []const u8) void {}
        pub fn exists(_: @This(), n: u32) bool {
            return n < 2;
        }
    };
    var ref: [32]u8 = undefined;
    const e = wire.Entry{ .kind = .cell_request, .seq = 0, .time = 1, .cell = 1 };
    const keys = try keysOf(1);
    const first = try segment(a, e, keys, 1, 0, &ref);
    var refs: std.ArrayListUnmanaged(check.SealRef) = .empty;
    try refs.append(a, .{ .stream = 1, .segment = 0, .hash = ref });
    const r = check.stream(Unread{ .first = first }, a, keys.pub_keys(), &refs, 1, null);
    try t.expectEqual(@as(?check.Fault, .unreadable), r.fault);
}
