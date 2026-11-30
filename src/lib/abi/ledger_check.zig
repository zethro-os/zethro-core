//! Checking one ledger stream (04-ledger sec. 10, LV-01, LV-02, LC-02), pure over its segments'
//! bytes so that `zc ledger verify` on the files and the daemon's `ledger.verify` (10-interfaces
//! CM-12) check alike. Each entry validates and chains across segments (LC-01); every segment
//! but the last carries a seal that names its stream and segment, spans and heads it, chains to
//! the previous seal, names the one key and the expected keys' host (LS-07) and whose signatures
//! verify (LS-02) with the keys the caller expects, which every `host.key` of the host stream
//! must hold: no key is taken from the ledger (LV-03). Each cell seal has its mirror among the
//! host stream's `host.seal` entries, and each mirror its seal. A head the caller kept must be
//! among the host stream's seals (LV-05).

const std = @import("std");
const wire = @import("ledger_wire.zig");
const seal = @import("ledger_seal.zig");

const zero: [32]u8 = @splat(0);

/// A cell seal the host stream records (LC-02); `matched` once the cell's seal is found.
pub const SealRef = struct { stream: u64, segment: u32, hash: [32]u8, matched: bool = false };

pub const Fault = enum {
    chain,
    host_key,
    tail,
    unreadable,
    seal_span,
    seal_key,
    seal_host,
    seal_signature,
    head_missing,
    no_host_entry,
    unsealed_not_last,
    sealed_missing,
};

/// A seal of a stream by its segment and hash.
pub const Head = struct { segment: u32, hash: [32]u8 };

/// A stream's count, or the first fault, its segment and, for a broken chain, its `seq`;
/// `head` is the last seal that held.
pub const Result = struct {
    entries: u64 = 0,
    seals: u32 = 0,
    fault: ?Fault = null,
    segment: u32 = 0,
    seq: u64 = 0,
    head: ?Head = null,
};

pub fn reason(f: Fault) []const u8 {
    return switch (f) {
        .chain => "chain broken at seq",
        .host_key => "host key is not the expected one",
        .tail => "after the entries is neither a seal nor a write cut short",
        .unreadable => "segment cannot be read",
        .seal_span => "seal does not match its segment",
        .seal_key => "seal names a key other than 1",
        .seal_host => "seal names another host",
        .seal_signature => "seal signature does not verify",
        .no_host_entry => "seal has no host entry",
        .unsealed_not_last => "unsealed but a later segment exists",
        .sealed_missing => "sealed segment missing or its seal removed",
        .head_missing => "the expected head is not among the seals",
    };
}

/// `label segment N: reason` (and the `seq` of a broken chain) into `buf`, for a fault of `r`.
pub fn describe(buf: []u8, label: []const u8, r: Result) []const u8 {
    const f = r.fault orelse return "";
    if (f == .chain) return std.fmt.bufPrint(buf, "{s} segment {d}: {s} {d}", .{ label, r.segment, reason(f), r.seq }) catch reason(f);
    return std.fmt.bufPrint(buf, "{s} segment {d}: {s}", .{ label, r.segment, reason(f) }) catch reason(f);
}

/// Whether `rest`, what follows a segment's last whole entry, is what a write cut short by a
/// crash can leave (LE-07): less than a header; a seal short of its length; at most one entry's
/// room, never written; or one entry whose own length runs past the end. A whole seal at its
/// end is none of these: the entries before it are then not the ones it closed.
pub fn cutShort(rest: []const u8) bool {
    if (rest.len < wire.header_len) return true;
    if (seal.endsInSeal(rest)) return false;
    if (rest.len <= wire.max_entry and std.mem.allEqual(u8, rest, 0)) return true;
    if (std.mem.startsWith(u8, rest, seal.label)) return rest.len < seal.seal_len;
    const length = std.mem.readInt(u32, rest[4..8], .little);
    return length > rest.len and length <= wire.max_entry;
}

/// Checks the stream `segs` serves: `get(n)` segment `n`'s bytes or null when it has none to
/// give, `put` releases them, `exists(n)` whether it is there at all. `cell` is its cell's id, null for the host stream, which appends
/// its mirrors to `refs` before each of its seals is checked; a cell stream's seals must match
/// `refs`. `want` is the hash of a seal the host stream must hold.
pub fn stream(
    segs: anytype,
    gpa: std.mem.Allocator,
    expected: seal.PubKeys,
    refs: *std.ArrayListUnmanaged(SealRef),
    cell: ?u64,
    want: ?[32]u8,
) Result {
    var res = Result{};
    var found = want == null;
    const host = seal.hostId(expected);
    var seq: u64 = 0;
    var head = zero;
    var prev_seal = zero;
    var n: u32 = 0;
    while (segs.get(n)) |bytes| : (n += 1) {
        defer segs.put(bytes);
        res.segment = n;
        const first = seq;
        const w = wire.walkFrom(bytes, seq, head);
        res.entries += w.count - seq;
        if (w.status == .broken) return fail(res, .chain, w.fault_seq);
        const chained = bytes[0..w.consumed];
        if (cell == null and !harvest(gpa, chained, expected, refs)) return fail(res, .host_key, 0);
        const rest = bytes[w.consumed..];
        if (rest.len != seal.seal_len or !seal.endsInSeal(rest)) { // not sealed
            if (!cutShort(rest)) return fail(res, .tail, 0);
            if (segs.exists(n + 1)) return fail(res, .unsealed_not_last, 0);
            break;
        }
        const s = seal.decodeSeal(rest) catch return fail(res, .tail, 0);
        // Every seal field is the file's, so the span is compared without arithmetic that overflows.
        if (s.stream != (cell orelse 0) or s.segment != n or
            s.first != first or w.count == 0 or s.last != w.count - 1 or
            !std.mem.eql(u8, &s.head, &w.head) or !std.mem.eql(u8, &s.previous, &prev_seal))
            return fail(res, .seal_span, 0);
        if (!seal.verify(s, expected)) return fail(res, .seal_signature, 0);
        if (s.key != seal.key_id) return fail(res, .seal_key, 0);
        if (!std.mem.eql(u8, &s.host, &host)) return fail(res, .seal_host, 0);
        if (cell != null and !match(refs.items, s)) return fail(res, .no_host_entry, 0);
        res.seals += 1;
        seq = w.count;
        head = w.head;
        prev_seal = seal.hashSeal(s);
        res.head = .{ .segment = n, .hash = prev_seal };
        if (want) |hash| found = found or std.mem.eql(u8, &hash, &prev_seal);
    } else if (segs.exists(n)) {
        res.segment = n;
        return fail(res, .unreadable, 0);
    }
    return if (found) res else fail(res, .head_missing, 0);
}

/// The first mirror of `refs` without its cell seal, of stream `only` when set (LV-02).
pub fn unmatched(refs: []const SealRef, only: ?u64) ?SealRef {
    for (refs) |r| if (!r.matched and (only == null or only.? == r.stream)) return r;
    return null;
}

fn fail(res: Result, f: Fault, seq: u64) Result {
    var r = res;
    r.fault = f;
    r.seq = seq;
    return r;
}

/// The host stream's `host.seal` mirrors, from chained entries; false at a `host.key` that holds
/// other keys than `expected`.
fn harvest(
    gpa: std.mem.Allocator,
    chained: []const u8,
    expected: seal.PubKeys,
    refs: *std.ArrayListUnmanaged(SealRef),
) bool {
    const want = seal.pubKeysToBytes(expected);
    var off: usize = 0;
    while (off < chained.len) {
        const length = std.mem.readInt(u32, chained[off + 4 ..][0..4], .little);
        const e = wire.decodeEntry(chained[off .. off + length]) catch break;
        switch (e.kind) {
            .host_key => if (!std.mem.eql(u8, e.detail, &want)) return false,
            .host_seal => refs.append(gpa, .{ .stream = e.cell, .segment = e.handle, .hash = e.content }) catch {},
            else => {},
        }
        off += length;
    }
    return true;
}

fn match(refs: []SealRef, s: seal.Seal) bool {
    const hash = seal.hashSeal(s);
    for (refs) |*r| {
        if (r.stream == s.stream and r.segment == s.segment and std.mem.eql(u8, &r.hash, &hash)) {
            r.matched = true;
            return true;
        }
    }
    return false;
}
