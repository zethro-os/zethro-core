//! An on-disk ledger stream (04-ledger sec. 3): an append-only hash chain of entries, stored in
//! numbered segment files `<n>.seg` under the stream's own directory. Each entry carries the
//! hash of the one before it (LC-01, R-LED-02); `seq` and the chain continue across segment
//! boundaries. Appending assigns the next `seq`, sets `prev` to the running head, encodes the
//! entry (`abi.encodeEntry`), writes it with one `write` and `fdatasync`s before returning
//! (LE-05), then advances the head.
//!
//! A segment is sealed (04-ledger sec. 4) by `seal`: it builds the seal over the segment's
//! entries, signs it with both schemes (`abi.signSeal`), writes it to a temporary file and syncs
//! it, appends it to the segment and syncs again (LS-04), and marks the segment closed so no
//! further entry is appended. The seal is returned so the caller can mirror it on the host stream
//! (LC-02). `roll` begins the next segment after a seal, its seal chaining to the previous one
//! (`previous`). Opening a stream recovers across all its segments: each earlier segment must be
//! sealed and chain to the one before, the last is the open one (or a fresh next segment if it
//! too is sealed), and a crash-torn tail is dropped; a missing segment, a sealed segment that no
//! longer fits its seal and a last seal that does not verify fail the open (LE-07). The ledger decides when to seal (the
//! cell-end, size, 60 s and daemon-stop triggers of LS-01). The directory and file modes follow
//! LC-04 (0700/0600, owner `zcore`).

const std = @import("std");
const trace = @import("trace.zig");
const abi = @import("abi");
const segio = @import("segio.zig");
const l = std.os.linux;
const lseekEnd = segio.lseekEnd;
const readAllAt = segio.readAllAt;
const writeAllAt = segio.writeAllAt;
const syncAll = segio.syncAll;

pub const Error = error{ Io, Chain, Corrupt, Sealed, Empty, Open };

/// A segment is sealed and the next begun once the open one reaches this size (LS-01, the size
/// trigger). The cell-end, daemon-stop and 60 s triggers are the ledger's.
pub const seal_at: u64 = 4 * 1024 * 1024;

/// The result of an append: the entry's assigned position and its hash (the new head).
pub const Appended = struct { seq: u64, hash: [abi.entry_hash_len]u8 };

pub const Stream = struct {
    seg_fd: l.fd_t,
    /// A descriptor on the stream's directory, for writing the seal's temporary file (LS-04).
    dir_fd: l.fd_t,
    next_seq: u64,
    head: [abi.entry_hash_len]u8,
    /// The byte length of the open segment, so a torn tail can be truncated on open.
    seg_len: u64,
    /// The stream's identity (sec. 4, a seal's `stream`): the cell id, or 0 for the host stream.
    stream_id: u64,
    /// The open segment's number (`<segment>.seg`).
    segment: u32,
    /// The `seq` of the first entry of the open segment (a seal's `first`).
    seg_first: u64,
    /// Whether the open segment has been sealed; a sealed segment is never written again (LS-04).
    sealed: bool,
    /// Hash of the previous segment's seal, for the current segment's seal `previous` (sec. 4);
    /// zero for segment 0.
    prev_seal: [abi.entry_hash_len]u8,
    /// Runtime only, never on disk: the monotonic milliseconds at which the open segment's first
    /// unsealed entry was appended, for the ledger's 60 s seal trigger (LS-01); 0 when the segment
    /// is empty. The ledger sets it (it owns the clock, OV-11); the stream only clears it on `roll`.
    first_ms: i64 = 0,
    /// Runtime only: the kind of the last entry appended, for `zc top` (10-interfaces CM-08).
    last_kind: abi.LedgerKind = .cell_request,

    /// Opens (creating if absent) the stream in `dir_path`, recovering across all its segments
    /// (sec. 4): each earlier segment must be sealed and chain to the one before, and the last
    /// segment is the open one -- or, if it too is sealed, a fresh next segment is begun. A tail
    /// entry left torn by a crash is truncated away (LE-07); a complete entry or seal that does
    /// not continue the chain is a verification failure (`error.Chain`), and so is what LE-07
    /// names beside it; nothing is removed then. `expected`, when the caller holds keys, are
    /// those the last seal must verify with. `stream_id` is the stream's identity (sec. 4).
    /// `dir_path` is created 0700, segments 0600 (LC-04).
    pub fn open(
        gpa: std.mem.Allocator,
        dir_path: [:0]const u8,
        stream_id: u64,
        expected: ?abi.SealPubKeys,
    ) !Stream {
        segio.mkdirAll(dir_path) catch return error.Io;
        const dof = l.open(dir_path.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        if (l.errno(dof) != .SUCCESS) return error.Io;
        const dir_fd: l.fd_t = @intCast(dof);
        errdefer _ = l.close(dir_fd);
        var s = Stream{
            .seg_fd = -1,
            .dir_fd = dir_fd,
            .next_seq = 0,
            .head = std.mem.zeroes([abi.entry_hash_len]u8),
            .seg_len = 0,
            .stream_id = stream_id,
            .segment = 0,
            .seg_first = 0,
            .sealed = false,
            .prev_seal = std.mem.zeroes([abi.entry_hash_len]u8),
        };
        errdefer if (s.seg_fd >= 0) {
            _ = l.close(s.seg_fd);
        };
        try s.recoverAll(gpa, expected);
        return s;
    }

    /// Recovers the stream across its segments; see `open`. Sets the open `seg_fd`, `next_seq`,
    /// `head`, `segment`, `seg_first`, `seg_len` and `prev_seal`. Nothing is written until every
    /// segment and the last seal have held.
    fn recoverAll(self: *Stream, gpa: std.mem.Allocator, expected: ?abi.SealPubKeys) !void {
        const highest = try segio.highest(self.dir_fd) orelse { // a fresh stream
            self.seg_fd = try self.openSeg(0, .new);
            return;
        };
        var n: u32 = 0;
        while (n <= highest) : (n += 1) if (!self.segExists(n)) return error.Chain;
        var last: ?abi.Seal = null;
        var tail: ?Tail = null;
        var seg: u32 = 0;
        while (seg <= highest) : (seg += 1) {
            const buf = try self.readSeg(gpa, seg);
            defer gpa.free(buf);
            const seg_first = self.next_seq;
            const w = abi.walkChainFrom(buf, self.next_seq, self.head);
            if (w.status == .broken) return error.Chain;
            const rest = buf[w.consumed..];
            if (rest.len == abi.seal_len and abi.endsInSeal(rest)) { // a sealed segment
                last = self.sealFor(rest, seg, seg_first, w) orelse
                    return error.Chain;
                self.next_seq = w.count;
                self.head = w.head;
                self.prev_seal = abi.hashSeal(last.?);
                continue;
            }
            // Only the last segment may be unsealed, and only a write cut short may follow.
            if (seg != highest or !abi.cutShort(rest)) return error.Chain;
            tail = .{ .len = buf.len, .seg = seg, .first = seg_first, .walk = w };
        }
        if (last) |s| if (expected) |pk| {
            const host = abi.hostId(pk);
            if (s.key != abi.seal_key_id or !std.mem.eql(u8, &s.host, &host)) return error.Chain;
            if (!abi.verifySeal(s, pk)) return error.Chain;
        };
        if (tail) |open_one| return self.adoptOpen(open_one);
        self.segment = highest + 1; // the last segment is sealed: begin the next, empty one
        self.seg_first = self.next_seq;
        self.seg_fd = try self.openSeg(self.segment, .new);
    }

    /// The unsealed last segment: its length, number, first `seq` and walk.
    const Tail = struct { len: usize, seg: u32, first: u64, walk: abi.Walk };

    /// Adopts the unsealed segment as the open one, dropping a crash-torn tail after the last
    /// whole, chained entry (LE-07).
    fn adoptOpen(self: *Stream, t: Tail) !void {
        self.next_seq = t.walk.count;
        self.head = t.walk.head;
        self.segment = t.seg;
        self.seg_first = t.first;
        self.sealed = false;
        self.seg_len = t.walk.consumed;
        self.seg_fd = try self.openSeg(t.seg, .existing);
        if (t.walk.consumed != t.len) {
            const cut = l.ftruncate(self.seg_fd, @intCast(t.walk.consumed));
            if (l.errno(cut) != .SUCCESS) return error.Io;
        }
    }

    /// Whether `rest`, a whole seal, is segment `seg`'s: it decodes and names
    /// this stream and segment, spans exactly `seg_first`..`w` and carries the walked head, and
    /// chains to the previous segment's seal (`previous`). Returns the decoded seal if so.
    fn sealFor(self: *const Stream, rest: []const u8, seg: u32, seg_first: u64, w: abi.Walk) ?abi.Seal {
        if (rest.len != abi.seal_len) return null;
        const s = abi.decodeSeal(rest) catch return null;
        if (s.stream != self.stream_id or s.segment != seg or s.first != seg_first) return null;
        if (w.count == 0 or s.last != w.count - 1) return null;
        if (!std.mem.eql(u8, &s.head, &w.head) or !std.mem.eql(u8, &s.previous, &self.prev_seal)) return null;
        return s;
    }

    /// Whether `<n>.seg` exists in the stream directory.
    fn segExists(self: *const Stream, n: u32) bool {
        var nbuf: [24]u8 = undefined;
        const name = std.fmt.bufPrintSentinel(&nbuf, "{d}.seg", .{n}, 0) catch return false;
        const of = l.openat(self.dir_fd, name.ptr, .{ .ACCMODE = .RDONLY }, 0);
        if (l.errno(of) != .SUCCESS) return false;
        _ = l.close(@intCast(of));
        return true;
    }

    /// Opens `<n>.seg` under the stream directory (LC-04). A `new` one is created 0600, never
    /// over a file of its name, and the directory synced so that the name stands (LS-04).
    fn openSeg(self: *Stream, n: u32, which: enum { existing, new }) !l.fd_t {
        var nbuf: [24]u8 = undefined;
        const name = std.fmt.bufPrintSentinel(&nbuf, "{d}.seg", .{n}, 0) catch return error.Io;
        const new = which == .new;
        const how: l.O = .{ .ACCMODE = .RDWR, .CREAT = new, .EXCL = new };
        const of = l.openat(self.dir_fd, name.ptr, how, 0o600);
        if (l.errno(of) != .SUCCESS) return error.Io;
        if (new and !syncAll(self.dir_fd)) {
            _ = l.close(@intCast(of));
            return error.Io;
        }
        return @intCast(of);
    }

    /// Reads `<n>.seg` whole into `gpa` for recovery.
    fn readSeg(self: *Stream, gpa: std.mem.Allocator, n: u32) ![]u8 {
        const fd = try self.openSeg(n, .existing);
        defer _ = l.close(fd);
        const size = lseekEnd(fd);
        const buf = gpa.alloc(u8, size) catch return error.Io;
        errdefer gpa.free(buf);
        if (size != 0 and !readAllAt(fd, buf)) return error.Io;
        return buf;
    }

    /// Appends `entry` to the stream: its `seq` and `prev` are set here (the caller leaves them
    /// 0), it is encoded and written with one `write`, and `fdatasync` makes it durable before
    /// this returns (LE-05). Returns the assigned `seq` and the new head hash.
    pub fn append(self: *Stream, gpa: std.mem.Allocator, entry: abi.LedgerEntry) !Appended {
        if (self.sealed) return error.Sealed;
        var e = entry;
        e.seq = self.next_seq;
        e.prev = self.head;
        const total = abi.encodedEntryLen(e);
        const buf = gpa.alloc(u8, total) catch return error.Io;
        defer gpa.free(buf);
        const enc = abi.encodeEntry(buf, e) catch return error.Corrupt;
        if (!writeAllAt(self.seg_fd, enc, self.seg_len)) return error.Io;
        trace.emit(.ledger_append, e.seq, enc.len);
        if (!syncAll(self.seg_fd)) return error.Io;
        trace.emit(.ledger_sync, e.seq, enc.len);
        const hash = abi.hashEntry(enc);
        self.head = hash;
        self.last_kind = e.kind;
        self.seg_len += enc.len;
        const seq = self.next_seq;
        self.next_seq += 1;
        return .{ .seq = seq, .hash = hash };
    }

    /// Whether the open segment holds no entry yet (its first unsealed entry has not arrived).
    pub fn isEmpty(self: *const Stream) bool {
        return self.next_seq == self.seg_first;
    }

    /// Whether the open segment has reached the 4 MiB size trigger (LS-01) and is not yet sealed.
    pub fn full(self: *const Stream) bool {
        return !self.sealed and self.seg_len >= seal_at;
    }

    /// Seals the open segment (sec. 4): builds the seal over its entries (`first`..`last`, the
    /// head), signs it with both schemes (`abi.signSeal`, LS-02/LS-03), and makes it durable in
    /// the order LS-04 prescribes -- write it to a temporary file and sync, append it to the
    /// segment and sync -- then marks the segment closed. Returns the seal so the caller can
    /// mirror it on the host stream (LC-02). `error.Empty` if the segment has no entry yet;
    /// `error.Sealed` if it is already sealed.
    pub fn seal(self: *Stream, keys: abi.SealKeys, key_id: u32) !abi.Seal {
        if (self.sealed) return error.Sealed;
        if (self.next_seq == self.seg_first) return error.Empty;
        var s = abi.Seal{
            .host = abi.hostId(keys.pub_keys()),
            .stream = self.stream_id,
            .segment = self.segment,
            .first = self.seg_first,
            .last = self.next_seq - 1,
            .head = self.head,
            .previous = self.prev_seal,
            .key = key_id,
        };
        abi.signSeal(&s, keys) catch return error.Corrupt;
        var buf: [abi.seal_len]u8 = undefined;
        abi.encodeSeal(&buf, s);

        // LS-04: the seal is durable in a temporary file before it is appended to the segment.
        try self.writeSealTmp(&buf);
        if (!writeAllAt(self.seg_fd, &buf, self.seg_len)) return error.Io;
        if (!syncAll(self.seg_fd)) return error.Io;
        self.seg_len += buf.len;
        self.sealed = true;
        trace.emit(.seal, s.first, s.last);
        self.prev_seal = abi.hashSeal(s);
        self.removeSealTmp();
        return s;
    }

    /// Begins the next segment after a seal (sec. 4): the chain and `seq` continue, `previous`
    /// of the next seal is this one's hash (set by `seal`). `error.Open` if not yet sealed.
    pub fn roll(self: *Stream) !void {
        if (!self.sealed) return error.Open;
        const old = self.seg_fd;
        const next = try self.openSeg(self.segment + 1, .new);
        _ = l.close(old);
        self.segment += 1;
        self.seg_first = self.next_seq;
        self.seg_len = 0;
        self.sealed = false;
        self.first_ms = 0; // the new segment is empty; its first unsealed entry has not arrived
        self.seg_fd = next;
    }

    /// Writes the seal bytes to `<segment>.seal.tmp` in the stream's directory (0600) and syncs it
    /// before the seal is appended to the segment, the durable-copy-first order LS-04 prescribes.
    /// Recovery does not yet read it back: a crash mid-append truncates the torn partial seal
    /// (LE-07) and the segment is re-sealed on the next trigger. Completing an interrupted seal
    /// from the temporary is a possible future hardening; the file is removed once the seal lands.
    fn writeSealTmp(self: *Stream, bytes: []const u8) !void {
        var nbuf: [32]u8 = undefined;
        const name = std.fmt.bufPrintSentinel(&nbuf, "{d}.seal.tmp", .{self.segment}, 0) catch return error.Io;
        const of = l.openat(self.dir_fd, name.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
        if (l.errno(of) != .SUCCESS) return error.Io;
        const fd: l.fd_t = @intCast(of);
        var off: usize = 0;
        while (off < bytes.len) {
            const n = l.write(fd, bytes[off..].ptr, bytes.len - off);
            const e = l.errno(n);
            if (e == .INTR) continue; // the daemon's 1 s interval timer (SIGALRM); retry
            if (e != .SUCCESS or n == 0) {
                _ = l.close(fd);
                return error.Io;
            }
            off += n;
        }
        const synced = syncAll(fd);
        _ = l.close(fd);
        if (!synced) return error.Io; // a seal that cannot be made durable halts (LE-09)
    }

    /// Removes the seal's temporary file once it is in the segment; a leftover is harmless.
    fn removeSealTmp(self: *Stream) void {
        var nbuf: [32]u8 = undefined;
        const name = std.fmt.bufPrintSentinel(&nbuf, "{d}.seal.tmp", .{self.segment}, 0) catch return;
        _ = l.unlinkat(self.dir_fd, name.ptr, 0);
    }

    pub fn close(self: *Stream) void {
        _ = l.close(self.seg_fd);
        _ = l.close(self.dir_fd);
        self.* = undefined;
    }
};
