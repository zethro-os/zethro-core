//! The verifier against every single mutation of a sealed stream (04-ledger LV-01, LV-02,
//! LV-05): property P5 of the audit's second pass, sec. 7, and the cut it could not catch
//! before there was a head.

const std = @import("std");
const wire = @import("ledger_wire.zig");
const seal = @import("ledger_seal.zig");
const check = @import("ledger_check.zig");
const t = std.testing;

const max_segments = 3;
const max_entries = 4;
const max_detail = 48;

/// A stream's segments in memory.
const Segs = struct {
    list: [max_segments][]const u8 = undefined,
    n: u32 = 0,

    pub fn get(self: Segs, i: u32) ?[]const u8 {
        return if (i < self.n) self.list[i] else null;
    }
    pub fn put(_: Segs, _: []const u8) void {}
    pub fn exists(self: Segs, i: u32) bool {
        return i < self.n;
    }
};

/// Where a stream's chain stands between segments, as `stream.zig` keeps it.
const Chain = struct {
    id: u64,
    segment: u32 = 0,
    seq: u64 = 0,
    head: [32]u8 = @splat(0),
    previous: [32]u8 = @splat(0),

    /// The next segment: `entries` chained, then their seal.
    fn sealed(c: *Chain, a: std.mem.Allocator, keys: seal.Keys, entries: []const wire.Entry) ![]const u8 {
        var out: std.ArrayListUnmanaged(u8) = .empty;
        const first = c.seq;
        for (entries) |given| {
            var e = given;
            e.seq = c.seq;
            e.prev = c.head;
            const buf = try a.alloc(u8, wire.encodedEntryLen(e));
            const enc = try wire.encodeEntry(buf, e);
            try out.appendSlice(a, enc);
            c.head = wire.hashEntry(enc);
            c.seq += 1;
        }
        var s = seal.Seal{
            .host = seal.hostId(keys.pub_keys()),
            .stream = c.id,
            .segment = c.segment,
            .first = first,
            .last = c.seq - 1,
            .head = c.head,
            .previous = c.previous,
            .key = seal.key_id,
        };
        try seal.sign(&s, keys);
        var sbuf: [seal.seal_len]u8 = undefined;
        seal.encodeSeal(&sbuf, s);
        try out.appendSlice(a, &sbuf);
        c.previous = seal.hashSeal(s);
        c.segment += 1;
        return out.items;
    }
};

const Built = struct { segs: Segs, mirrors: [max_segments]check.SealRef };

/// `count` sealed segments of one to four random entries of cell `cell`.
fn build(a: std.mem.Allocator, r: std.Random, keys: seal.Keys, cell: u64, count: u32) !Built {
    const kinds = [_]wire.Kind{ .cell_request, .cell_start, .exec, .sys_deny, .file_capture };
    var b = Built{ .segs = .{ .n = count }, .mirrors = undefined };
    var chain = Chain{ .id = cell };
    for (0..count) |k| {
        var entries: [max_entries]wire.Entry = undefined;
        const n = 1 + r.uintLessThan(usize, max_entries);
        for (entries[0..n]) |*e| {
            const detail = try a.alloc(u8, r.uintLessThan(usize, max_detail));
            r.bytes(detail);
            const kind = kinds[r.uintLessThan(usize, kinds.len)];
            e.* = .{ .kind = kind, .seq = 0, .time = r.int(u64), .cell = cell, .detail = detail };
        }
        b.segs.list[k] = try chain.sealed(a, keys, entries[0..n]);
        b.mirrors[k] = .{ .stream = cell, .segment = @intCast(k), .hash = chain.previous };
    }
    return b;
}

/// The offsets at which the entries of sealed segment `bytes` begin, then where its seal does.
fn bounds(bytes: []const u8, out: *[max_entries + 1]usize) []const usize {
    var off: usize = 0;
    var n: usize = 0;
    while (off < bytes.len - seal.seal_len) : (n += 1) {
        out[n] = off;
        off += std.mem.readInt(u32, bytes[off + 4 ..][0..4], .little);
    }
    out[n] = off;
    return out[0 .. n + 1];
}

const Mutation = enum {
    flip_byte,
    delete_entry,
    swap_entries,
    duplicate_entry,
    drop_last_seal,
    drop_last_segment,
    swap_segments,
    foreign_segment,
};

fn join(a: std.mem.Allocator, parts: []const []const u8) ![]const u8 {
    return std.mem.concat(a, u8, parts);
}

/// One mutation of `segs`; false when the stream has not what it needs.
fn mutate(a: std.mem.Allocator, r: std.Random, m: Mutation, segs: *Segs, other: Segs) !bool {
    const k = r.uintLessThan(u32, segs.n);
    const bytes = segs.list[k];
    var store: [max_entries + 1]usize = undefined;
    const at = bounds(bytes, &store);
    const count = at.len - 1;
    const i = r.uintLessThan(usize, count);
    switch (m) {
        .flip_byte => {
            const copy = try a.dupe(u8, bytes);
            copy[r.uintLessThan(usize, copy.len)] ^= 1 + r.uintLessThan(u8, 255);
            segs.list[k] = copy;
        },
        .delete_entry => segs.list[k] = try join(a, &.{ bytes[0..at[i]], bytes[at[i + 1]..] }),
        .duplicate_entry => segs.list[k] = try join(a, &.{ bytes[0..at[i + 1]], bytes[at[i]..] }),
        .swap_entries => {
            if (count < 2) return false;
            const x = r.uintLessThan(usize, count - 1);
            const y = x + 1 + r.uintLessThan(usize, count - 1 - x);
            segs.list[k] = try join(a, &.{
                bytes[0..at[x]],         bytes[at[y]..at[y + 1]], bytes[at[x + 1]..at[y]],
                bytes[at[x]..at[x + 1]], bytes[at[y + 1]..],
            });
        },
        .drop_last_seal => {
            const last = segs.list[segs.n - 1];
            segs.list[segs.n - 1] = last[0 .. last.len - seal.seal_len];
        },
        .drop_last_segment => segs.n -= 1,
        .swap_segments => {
            if (segs.n < 2) return false;
            const j = (k + 1) % segs.n;
            std.mem.swap([]const u8, &segs.list[k], &segs.list[j]);
        },
        .foreign_segment => segs.list[k] = other.list[k],
    }
    return true;
}

test "the verifier rejects every single mutation of a sealed stream (P5, LV-01, LV-02)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var prng = std.Random.DefaultPrng.init(0x7365_616c);
    const r = prng.random();
    const keys = try seal.Keys.fromSeed(@as([seal.seed_len]u8, @splat(5)));
    var bases: [max_segments]Built = undefined;
    for (&bases, 1..) |*b, n| b.* = try build(a, r, keys, 7, @intCast(n));
    const other = try build(a, r, keys, 8, max_segments);
    const all = std.enums.values(Mutation);
    var tried: [all.len]u32 = @splat(0);
    for (0..480) |round| {
        const m = all[round % all.len];
        const base = bases[(round / all.len) % bases.len];
        var segs = base.segs;
        if (!try mutate(a, r, m, &segs, other.segs)) continue;
        tried[round % all.len] += 1;
        var mirrors = base.mirrors;
        var refs: std.ArrayListUnmanaged(check.SealRef) = .initBuffer(&mirrors);
        refs.items.len = base.segs.n;
        const res = check.stream(segs, a, keys.pub_keys(), &refs, 7, null);
        const lost = check.unmatched(refs.items, 7) != null;
        // What takes a cell's last seal away leaves a stream that reads as unsealed: only its
        // mirror on the host stream tells (LC-02).
        const caught = switch (m) {
            .drop_last_seal, .drop_last_segment => res.fault != null or lost,
            else => res.fault != null,
        };
        if (caught) continue;
        std.debug.print("accepted: {s}, round {d}\n", .{ @tagName(m), round });
        return error.MutationAccepted;
    }
    for (tried) |n| try t.expect(n > 0);
}

/// A host stream of two segments, each with the mirror of one cell's seal.
fn hostOfTwo(a: std.mem.Allocator, keys: seal.Keys, cells: [2]Built, heads: *[2][32]u8) !Segs {
    var chain = Chain{ .id = 0 };
    var host = Segs{ .n = 2 };
    const pub_bytes = seal.pubKeysToBytes(keys.pub_keys());
    var mirrors: [2]wire.Entry = undefined;
    for (&mirrors, cells) |*e, c| e.* = .{
        .kind = .host_seal,
        .seq = 0,
        .time = 1,
        .cell = c.mirrors[0].stream,
        .handle = 0,
        .content = c.mirrors[0].hash,
    };
    const key = wire.Entry{ .kind = .host_key, .seq = 0, .time = 1, .cell = 0, .detail = &pub_bytes };
    host.list[0] = try chain.sealed(a, keys, &.{ key, mirrors[0] });
    heads[0] = chain.previous;
    host.list[1] = try chain.sealed(a, keys, &.{mirrors[1]});
    heads[1] = chain.previous;
    return host;
}

test "a host stream cut back verifies without a head and fails with it (LV-05)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var prng = std.Random.DefaultPrng.init(0x6375_74);
    const keys = try seal.Keys.fromSeed(@as([seal.seed_len]u8, @splat(5)));
    const cells = [2]Built{
        try build(a, prng.random(), keys, 1, 1),
        try build(a, prng.random(), keys, 2, 1),
    };
    var heads: [2][32]u8 = undefined;
    var host = try hostOfTwo(a, keys, cells, &heads);
    const pk = keys.pub_keys();
    var refs: std.ArrayListUnmanaged(check.SealRef) = .empty;
    const whole = check.stream(host, a, pk, &refs, null, heads[1]);
    try t.expectEqual(@as(?check.Fault, null), whole.fault);
    try t.expectEqual(@as(u32, 1), whole.head.?.segment);
    try t.expectEqualSlices(u8, &heads[1], &whole.head.?.hash);
    // Cut back to the first host seal, cell 2 removed with it: the files agree with each other,
    // since nothing in them names their latest seal.
    host.n = 1;
    refs.items.len = 0;
    try t.expectEqual(@as(?check.Fault, null), check.stream(host, a, pk, &refs, null, null).fault);
    const one = check.stream(cells[0].segs, a, pk, &refs, 1, null);
    try t.expectEqual(@as(?check.Fault, null), one.fault);
    try t.expect(check.unmatched(refs.items, null) == null);
    // The head kept off the host shows the cut; an older head still holds.
    refs.items.len = 0;
    const cut = check.stream(host, a, pk, &refs, null, heads[1]);
    try t.expectEqual(@as(?check.Fault, .head_missing), cut.fault);
    refs.items.len = 0;
    try t.expectEqual(@as(?check.Fault, null), check.stream(host, a, pk, &refs, null, heads[0]).fault);
}

test "a changed byte in the host stream's last sealed segment is a fault (LV-02)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var prng = std.Random.DefaultPrng.init(0x686f_7374);
    const r = prng.random();
    const keys = try seal.Keys.fromSeed(@as([seal.seed_len]u8, @splat(5)));
    const cells = [2]Built{ try build(a, r, keys, 1, 1), try build(a, r, keys, 2, 1) };
    var heads: [2][32]u8 = undefined;
    const host = try hostOfTwo(a, keys, cells, &heads);
    // No mirror covers the host stream, so the stream itself has to say it. The one entry of its
    // last segment, byte by byte: a length that no longer reaches the seal reads as torn.
    var at: usize = 0;
    while (at < host.list[1].len - seal.seal_len) : (at += 1) {
        var changed = host;
        const copy = try a.dupe(u8, host.list[1]);
        copy[at] ^= 1 + r.uintLessThan(u8, 255);
        changed.list[1] = copy;
        var refs: std.ArrayListUnmanaged(check.SealRef) = .empty;
        const res = check.stream(changed, a, keys.pub_keys(), &refs, null, null);
        if (res.fault != null) continue;
        std.debug.print("accepted: byte {d}\n", .{at});
        return error.MutationAccepted;
    }
}
