//! The ledger entry's fixed binary form (04-ledger sec. 2), defined once here so the daemon
//! that writes entries and `zc ledger verify` that reads them agree (LE-01 to LE-04). Integers
//! are little endian. An entry is a 160-byte header and a bounded `detail`; its hash is the
//! SHA-256 of the whole encoding, and each entry carries the hash of the previous one, so the
//! stream is a chain (LC-01, R-LED-02). Pure: encoding, decoding and hashing only, no I/O
//! (OV-09). The per-kind typed `detail` layouts (LE-02) are added as each kind is emitted; here
//! `detail` is carried and bounded as opaque bytes, which the chain and verification do not
//! depend on.

const std = @import("std");

/// The encoding version of an entry (sec. 2, `version` is 1).
pub const entry_version: u16 = 1;

/// The fixed header is 160 bytes; `detail` follows, at most 4,096 bytes (sec. 2).
pub const header_len = 160;
pub const max_detail = 4096;
pub const max_entry = header_len + max_detail;

/// The hash of an entry, and of the previous entry it chains to (LE-01, SHA-256).
pub const hash_len = 32;
const zero_hash = std.mem.zeroes([hash_len]u8);

/// The entry kinds (sec. 1): the number of each boundary-crossing class, a table that only
/// grows (LE-03 rejects a number not here). `none` (0) is not a valid stored kind.
pub const Kind = enum(u16) {
    none = 0,
    // Cell (02-cells sec. 2).
    cell_request = 1,
    cell_start = 2,
    cell_freeze = 3,
    cell_thaw = 4,
    cell_rollback = 5,
    cell_end = 6,
    // Capability (03-capabilities).
    cap_grant = 7,
    cap_derive = 8,
    cap_revoke = 9,
    cap_widen = 10,
    // Exec and denied calls (sec. 7).
    exec = 11,
    sys_deny = 12,
    // Budget.
    budget_alloc = 13,
    budget_return = 14,
    budget_exhausted = 15,
    // Files (05-snapshots).
    file_capture = 16,
    // Snapshot (05-snapshots).
    snap_create = 17,
    snap_fork = 18,
    merge_show = 19,
    merge_approve = 20,
    merge_result = 21,
    // Network (06-network).
    net_resolve = 22,
    net_connect = 23,
    net_deny = 24,
    net_close = 25,
    // Secret.
    secret_deliver = 26,
    // Model (08-models).
    model_call = 27,
    // Spawn (02-cells sec. 10).
    spawn_request = 28,
    spawn_refuse = 29,
    // Host.
    host_start = 30,
    host_degrade = 31,
    host_stop = 32,
    host_key = 33,
    // A cell segment's seal, mirrored on the host stream (LC-02): `cell` is the sealed stream,
    // `handle` its segment number, `content` the hash of the seal record.
    host_seal = 34,
    // A merge's revert and a refusal of a merge or revert (05-snapshots MV-11, MV-15).
    merge_revert = 35,
    merge_refuse = 36,
    _, // a number not named here is an unknown kind: `decode` refuses it (LE-03)

    /// Whether `n` names a kind this version knows (not `none`, not an unnamed number).
    fn known(n: u16) bool {
        const k: Kind = @fromBackingInt(@intCast(n));
        return k != .none and std.enums.tagName(Kind, k) != null;
    }
};

/// How a recorded operation turned out (sec. 2, `outcome`).
pub const Outcome = enum(u8) { allowed = 0, refused = 1, failed = 2 };

/// One ledger entry (sec. 2). `length` is derived (`header_len + detail.len`); `detail` borrows
/// the caller's storage on decode. The identity fields make it self-describing (LE-04).
pub const Entry = struct {
    version: u16 = entry_version,
    kind: Kind,
    seq: u64,
    time: u64,
    host: [16]u8 = std.mem.zeroes([16]u8),
    cell: u64,
    parent: u64 = 0,
    profile: [hash_len]u8 = zero_hash,
    handle: u32 = 0,
    outcome: Outcome = .allowed,
    content: [hash_len]u8 = zero_hash,
    prev: [hash_len]u8 = zero_hash,
    detail: []const u8 = &.{},
};

pub const EntryError = error{ EntryTooLong, EntryMalformed };

/// The encoded length of an entry: the header and its detail (sec. 2, `length`).
pub fn encodedEntryLen(e: Entry) usize {
    return header_len + e.detail.len;
}

/// Encodes `e` into `buf` (which must be `encodedEntryLen(e)` bytes) and returns the written
/// slice. The `prev` field must already be set by the caller to the previous entry's hash
/// (LC-01); encoding does not chain. Fails if the detail is over the bound.
pub fn encodeEntry(buf: []u8, e: Entry) EntryError![]u8 {
    if (e.detail.len > max_detail) return error.EntryTooLong;
    const total = header_len + e.detail.len;
    if (buf.len < total) return error.EntryTooLong;
    @memset(buf[0..header_len], 0);
    std.mem.writeInt(u16, buf[0..2], e.version, .little);
    std.mem.writeInt(u16, buf[2..4], @backingInt(e.kind), .little);
    std.mem.writeInt(u32, buf[4..8], @intCast(total), .little);
    std.mem.writeInt(u64, buf[8..16], e.seq, .little);
    std.mem.writeInt(u64, buf[16..24], e.time, .little);
    @memcpy(buf[24..40], &e.host);
    std.mem.writeInt(u64, buf[40..48], e.cell, .little);
    std.mem.writeInt(u64, buf[48..56], e.parent, .little);
    @memcpy(buf[56..88], &e.profile);
    std.mem.writeInt(u32, buf[88..92], e.handle, .little);
    buf[92] = @backingInt(e.outcome);
    // buf[93..96] reserved, left zero by the memset.
    @memcpy(buf[96..128], &e.content);
    @memcpy(buf[128..160], &e.prev);
    @memcpy(buf[160..total], e.detail);
    return buf[0..total];
}

/// Decodes one entry from `bytes`, validating before any field is used (LE-03, TB-02): the
/// version, a known kind, the length matching `bytes.len` and within range, a zero reserved
/// field and a valid outcome. The returned entry's `detail` borrows `bytes`.
pub fn decodeEntry(bytes: []const u8) EntryError!Entry {
    if (bytes.len < header_len or bytes.len > max_entry) return error.EntryMalformed;
    const version = std.mem.readInt(u16, bytes[0..2], .little);
    if (version != entry_version) return error.EntryMalformed;
    const kind_n = std.mem.readInt(u16, bytes[2..4], .little);
    if (!Kind.known(kind_n)) return error.EntryMalformed;
    const length = std.mem.readInt(u32, bytes[4..8], .little);
    if (length != bytes.len) return error.EntryMalformed;
    if (bytes[93] != 0 or bytes[94] != 0 or bytes[95] != 0) return error.EntryMalformed;
    const outcome_n = bytes[92];
    if (outcome_n > @backingInt(Outcome.failed)) return error.EntryMalformed;
    var e: Entry = .{
        .version = version,
        .kind = @fromBackingInt(@intCast(kind_n)),
        .seq = std.mem.readInt(u64, bytes[8..16], .little),
        .time = std.mem.readInt(u64, bytes[16..24], .little),
        .cell = std.mem.readInt(u64, bytes[40..48], .little),
        .parent = std.mem.readInt(u64, bytes[48..56], .little),
        .handle = std.mem.readInt(u32, bytes[88..92], .little),
        .outcome = @fromBackingInt(@intCast(outcome_n)),
        .detail = bytes[header_len..],
    };
    @memcpy(&e.host, bytes[24..40]);
    @memcpy(&e.profile, bytes[56..88]);
    @memcpy(&e.content, bytes[96..128]);
    @memcpy(&e.prev, bytes[128..160]);
    return e;
}

/// What an entry's hash is taken under, apart from a seal's (LE-01, LS-02).
const hash_prefix = "zcore-entry-v1\x00\x00";

/// The hash of an encoded entry (LE-01): SHA-256 of the prefix and the whole encoding, `prev`
/// included. The next entry of the stream carries this as its `prev` (LC-01).
pub fn hashEntry(encoded: []const u8) [hash_len]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(hash_prefix);
    h.update(encoded);
    return h.finalResult();
}

/// How a chain walk ended (LC-01, LV-02).
pub const WalkStatus = enum {
    /// Every byte was a whole, correctly chained entry.
    clean,
    /// A trailing run of bytes is not a whole decodable entry: an unsealed or crash-torn tail.
    torn,
    /// A complete entry's `seq` or `prev` does not continue the chain: a tamper or a deletion.
    broken,
};

/// The result of walking a segment as a hash chain.
pub const Walk = struct {
    /// Whole, correctly chained entries read from `seq` 0.
    count: u64,
    /// Bytes those entries occupy (where a torn tail begins).
    consumed: usize,
    /// Hash of the last good entry, zero if none; the next entry's `prev` must equal it.
    head: [hash_len]u8,
    status: WalkStatus,
    /// For `broken`: the `seq` at which the chain failed (equals `count`).
    fault_seq: u64,
};

/// Walks `bytes` as a hash chain from `seq` 0 (LC-01): each entry must decode (LE-03), carry the
/// next `seq` without a gap, and carry the previous entry's hash as its `prev`. Stops at the
/// first entry that is torn (a short or undecodable record) or broken (a complete, out-of-chain
/// entry). Pure; used by the stream's open-recovery and by `zc ledger verify`. A tamper in a
/// non-final entry's hashed content is caught as `broken` at the next entry (its `prev` no
/// longer matches). What a seal still owes (C04.2): a tamper in an entry's `length` field, and
/// any change to the final entry, present as a `torn` tail rather than `broken`, because before
/// the segment is sealed its unsealed tail is truncatable without detection anyway (LV-02).
pub fn walk(bytes: []const u8) Walk {
    return walkFrom(bytes, 0, zero_hash);
}

/// Walks `bytes` as the continuation of a chain already at `start_seq` with last hash
/// `start_head` (04-ledger sec. 4: `seq` and the chain continue across segment boundaries). The
/// returned `count` is the running `seq` after the last entry (`start_seq` plus the entries in
/// `bytes`), `consumed` the bytes of `bytes` used, `head` the last hash. Used to walk a stream's
/// second and later segments, whose first entry is not `seq` 0.
pub fn walkFrom(bytes: []const u8, start_seq: u64, start_head: [hash_len]u8) Walk {
    var off: usize = 0;
    var seq: u64 = start_seq;
    var head = start_head;
    while (off + header_len <= bytes.len) {
        const length = std.mem.readInt(u32, bytes[off + 4 ..][0..4], .little);
        if (length < header_len or length > max_entry or off + length > bytes.len)
            return .{ .count = seq, .consumed = off, .head = head, .status = .torn, .fault_seq = seq };
        const rec = bytes[off .. off + length];
        const e = decodeEntry(rec) catch
            return .{ .count = seq, .consumed = off, .head = head, .status = .torn, .fault_seq = seq };
        if (e.seq != seq or !std.mem.eql(u8, &e.prev, &head))
            return .{ .count = seq, .consumed = off, .head = head, .status = .broken, .fault_seq = seq };
        head = hashEntry(rec);
        seq += 1;
        off += length;
    }
    const status: WalkStatus = if (off == bytes.len) .clean else .torn;
    return .{ .count = seq, .consumed = off, .head = head, .status = status, .fault_seq = seq };
}

// --- Tests ------------------------------------------------------------------------------

const testing = std.testing;

fn sample(seq: u64, kind: Kind) Entry {
    return .{
        .kind = kind,
        .seq = seq,
        .time = 1_700_000_000_000_000_000,
        .host = @as([16]u8, @splat(0xab)),
        .cell = 5,
        .parent = 0,
        .profile = @as([32]u8, @splat(0xcd)),
        .handle = 3,
        .outcome = .allowed,
    };
}

test "an entry round-trips through its fixed binary form" {
    var buf: [max_entry]u8 = undefined;
    var e = sample(7, .cell_start);
    e.detail = "view=/usr";
    const enc = try encodeEntry(&buf, e);
    try testing.expectEqual(@as(usize, header_len + 9), enc.len);
    const got = try decodeEntry(enc);
    try testing.expectEqual(e.kind, got.kind);
    try testing.expectEqual(e.seq, got.seq);
    try testing.expectEqual(e.time, got.time);
    try testing.expectEqual(e.cell, got.cell);
    try testing.expectEqual(e.handle, got.handle);
    try testing.expectEqual(Outcome.allowed, got.outcome);
    try testing.expectEqualSlices(u8, &e.host, &got.host);
    try testing.expectEqualSlices(u8, &e.profile, &got.profile);
    try testing.expectEqualStrings("view=/usr", got.detail);
}

test "the validator rejects a bad version, kind, length, reserved or outcome (LE-03)" {
    var buf: [max_entry]u8 = undefined;
    const enc = try encodeEntry(&buf, sample(0, .cell_request));
    // A good entry decodes.
    _ = try decodeEntry(enc);
    // Too short.
    try testing.expectError(error.EntryMalformed, decodeEntry(enc[0 .. header_len - 1]));
    // An unknown kind number.
    var b1 = buf;
    std.mem.writeInt(u16, b1[2..4], 60000, .little);
    try testing.expectError(error.EntryMalformed, decodeEntry(b1[0..enc.len]));
    // The `none` kind is not a stored kind.
    var b2 = buf;
    std.mem.writeInt(u16, b2[2..4], 0, .little);
    try testing.expectError(error.EntryMalformed, decodeEntry(b2[0..enc.len]));
    // A length that disagrees with the slice.
    var b3 = buf;
    std.mem.writeInt(u32, b3[4..8], @as(u32, @intCast(enc.len + 1)), .little);
    try testing.expectError(error.EntryMalformed, decodeEntry(b3[0..enc.len]));
    // A non-zero reserved byte.
    var b4 = buf;
    b4[94] = 1;
    try testing.expectError(error.EntryMalformed, decodeEntry(b4[0..enc.len]));
    // An out-of-range outcome.
    var b5 = buf;
    b5[92] = 9;
    try testing.expectError(error.EntryMalformed, decodeEntry(b5[0..enc.len]));
    // A bad version.
    var b6 = buf;
    std.mem.writeInt(u16, b6[0..2], 2, .little);
    try testing.expectError(error.EntryMalformed, decodeEntry(b6[0..enc.len]));
}

test "a detail over the bound is refused" {
    var buf: [max_entry + 16]u8 = undefined;
    var e = sample(1, .exec);
    const big = std.mem.zeroes([max_detail + 1]u8);
    e.detail = &big;
    try testing.expectError(error.EntryTooLong, encodeEntry(&buf, e));
}

test "the hash is of the prefixed whole encoding and a change shows (LE-01)" {
    var buf: [max_entry]u8 = undefined;
    const enc = try encodeEntry(&buf, sample(2, .cell_end));
    const h1 = hashEntry(enc);
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("zcore-entry-v1\x00\x00");
    h.update(enc);
    try testing.expectEqualSlices(u8, &h.finalResult(), &h1);
    // A single changed byte changes the hash.
    var b = buf;
    b[50] ^= 0xff;
    const h2 = hashEntry(b[0..enc.len]);
    try testing.expect(!std.mem.eql(u8, &h1, &h2));
}

test "walk reports clean, a torn tail, and a broken chain" {
    var buf: [3 * max_entry]u8 = undefined;
    // Two chained entries.
    var off: usize = 0;
    const e0 = try encodeEntry(buf[off..], sample(0, .cell_request));
    off += e0.len;
    var e1v = sample(1, .cell_start);
    e1v.prev = hashEntry(e0);
    const e1 = try encodeEntry(buf[off..], e1v);
    off += e1.len;

    const clean = walk(buf[0..off]);
    try testing.expectEqual(@as(u64, 2), clean.count);
    try testing.expectEqual(WalkStatus.clean, clean.status);
    try testing.expectEqual(off, clean.consumed);

    // A few trailing bytes that are not a whole entry: a torn tail after the two good entries.
    @memset(buf[off .. off + 5], 0);
    const torn = walk(buf[0 .. off + 5]);
    try testing.expectEqual(@as(u64, 2), torn.count);
    try testing.expectEqual(WalkStatus.torn, torn.status);
    try testing.expectEqual(off, torn.consumed);

    // Flip a byte in the first entry's content: entry 1's prev no longer matches -> broken at 1.
    var tampered = buf;
    tampered[20] ^= 0x01;
    const broken = walk(tampered[0..off]);
    try testing.expectEqual(WalkStatus.broken, broken.status);
    try testing.expectEqual(@as(u64, 1), broken.fault_seq);
}

test "entries chain: seq n carries the hash of n-1 (LC-01)" {
    var buf0: [max_entry]u8 = undefined;
    const e0 = try encodeEntry(&buf0, sample(0, .cell_request)); // prev is zero at seq 0
    try testing.expectEqualSlices(u8, &zero_hash, &(try decodeEntry(e0)).prev);
    const h0 = hashEntry(e0);

    var e1 = sample(1, .cell_start);
    e1.prev = h0;
    var buf1: [max_entry]u8 = undefined;
    const enc1 = try encodeEntry(&buf1, e1);
    const got1 = try decodeEntry(enc1);
    try testing.expectEqualSlices(u8, &h0, &got1.prev);
    // A tampered entry 0 no longer matches entry 1's prev.
    var tampered = buf0;
    tampered[20] ^= 0x01;
    try testing.expect(!std.mem.eql(u8, &got1.prev, &hashEntry(tampered[0..e0.len])));
}
