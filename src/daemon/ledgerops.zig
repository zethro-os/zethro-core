//! The daemon socket's ledger reads that `zc ledger verify`, `diff`, `replay` and `recover` use
//! as the caller (10-interfaces CM-12): `ledger.verify` of one cell's stream with the host
//! stream, `snap.read` of a manifest the stream names, `blob.read` of a content blob that
//! manifest lists, `ledger.keys` (CM-10) and `ledger.head` (CM-14). Read only; the caller's relation to the cell is
//! checked by `readops.daemonRead` before any of these runs; each reads a bounded part.

const std = @import("std");
const abi = @import("abi");
const readops = @import("readops.zig");
const err = readops.err;
const hash = @import("revoke.zig").parseHash;
const Ledger = @import("ledger.zig").Ledger;
const check = abi.ledger_check;
const l = std.os.linux;

/// A manifest is read whole to find a blob in it; one larger is not served.
const max_manifest = 16 << 20;
/// The segment bytes one `ledger.verify` reads, so one request cannot hold the daemon's loop
/// (CM-12); a larger ledger is verified from a copy with `--ledger-dir`.
const max_verify = 64 << 20;

/// The segments of one stream directory, each read whole, no link followed.
const Files = struct {
    gpa: std.mem.Allocator,
    dir: []const u8,
    /// The bytes still to be read; a segment past it sets `over` and ends the stream.
    left: *u64,
    over: *bool,

    pub fn get(self: Files, n: u32) ?[]const u8 {
        const fd = self.open(n) orelse return null;
        defer _ = l.close(fd);
        var st: l.Statx = undefined;
        if (l.errno(l.statx(fd, "", l.AT.EMPTY_PATH, .{ .SIZE = true }, &st)) != .SUCCESS) return null;
        if (st.size > self.left.*) {
            self.over.* = true;
            return null;
        }
        self.left.* -= st.size;
        const buf = self.gpa.alloc(u8, @intCast(st.size)) catch return null;
        var off: usize = 0;
        while (off < buf.len) {
            const r = l.pread(fd, buf[off..].ptr, buf.len - off, @intCast(off));
            if (l.errno(r) != .SUCCESS or r == 0) {
                self.gpa.free(buf);
                return null;
            }
            off += r;
        }
        return buf;
    }

    pub fn put(self: Files, bytes: []const u8) void {
        self.gpa.free(bytes);
    }

    /// Whether a name stands at segment `n`, readable or not: only a missing one ends the
    /// stream (LV-01).
    pub fn exists(self: Files, n: u32) bool {
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        const p = std.fmt.bufPrintSentinel(&pbuf, "{s}/{d}.seg", .{ self.dir, n }, 0) catch
            return true;
        var st: l.Statx = undefined;
        const rc = l.statx(l.AT.FDCWD, p.ptr, l.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true }, &st);
        return l.errno(rc) != .NOENT;
    }

    fn open(self: Files, n: u32) ?l.fd_t {
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        const p = std.fmt.bufPrintSentinel(&pbuf, "{s}/{d}.seg", .{ self.dir, n }, 0) catch return null;
        const of = l.open(p.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        return if (l.errno(of) == .SUCCESS) @intCast(of) else null;
    }
};

pub const Verdict = struct { ok: bool = true, streams: u32 = 0, entries: u64 = 0, failure: []const u8 = "" };

/// The host stream, then cell `id`'s, checked (LV-01) against `expected`, the daemon's own keys
/// (LV-03), and every host record of its seals found (LC-02, LV-02). A broken host stream stops
/// the check before the cell's. `want` is a host seal that must be among them (LV-05).
pub fn verify(
    gpa: std.mem.Allocator,
    root: []const u8,
    id: u64,
    expected: abi.SealPubKeys,
    want: ?[abi.entry_hash_len]u8,
) Verdict {
    var v = Verdict{};
    var left: u64 = max_verify;
    var over = false;
    var refs: std.ArrayListUnmanaged(check.SealRef) = .empty;
    const host = std.fmt.allocPrint(gpa, "{s}/host", .{root}) catch return .{ .ok = false, .failure = "out of memory" };
    const of_host = Files{ .gpa = gpa, .dir = host, .left = &left, .over = &over };
    const host_result = check.stream(of_host, gpa, expected, &refs, null, want);
    if (!add(gpa, &v, "host", host_result)) return if (over) tooLarge(v) else v;
    const cell = std.fmt.allocPrint(gpa, "{s}/cells/{d}", .{ root, id }) catch return .{ .ok = false, .failure = "out of memory" };
    const of_cell = Files{ .gpa = gpa, .dir = cell, .left = &left, .over = &over };
    const cell_result = check.stream(of_cell, gpa, expected, &refs, id, null);
    if (!add(gpa, &v, "cell", cell_result) or over) return if (over) tooLarge(v) else v;
    if (check.unmatched(refs.items, id)) |r| {
        v.ok = false;
        v.failure = std.fmt.allocPrint(gpa, "cell segment {d}: {s}", .{ r.segment, check.reason(.sealed_missing) }) catch check.reason(.sealed_missing);
    }
    return v;
}

/// A ledger past `max_verify`: never `ok`, whatever the part read showed.
fn tooLarge(v: Verdict) Verdict {
    return .{ .ok = false, .streams = v.streams, .entries = v.entries, .failure = "over 64 MiB, verify a copy with --ledger-dir" };
}

fn add(gpa: std.mem.Allocator, v: *Verdict, label: []const u8, r: check.Result) bool {
    v.streams += 1;
    v.entries += r.entries;
    if (r.fault == null) return true;
    v.ok = false;
    v.failure = check.describe(gpa.alloc(u8, 160) catch return false, label, r);
    return false;
}

/// At most `max` bytes from `from` of blob `want`, when the manifest `snapshot` that cell `id`'s
/// stream names lists it as a regular file's content; null otherwise.
pub fn blob(gpa: std.mem.Allocator, root: []const u8, blobs_root: []const u8, id: u64, snapshot: [abi.entry_hash_len]u8, want: [abi.entry_hash_len]u8, from: u64, max: u32) ?[]const u8 {
    const m = readops.manifest(gpa, root, blobs_root, id, snapshot, 0, max_manifest) orelse return null;
    var rd = abi.manifest.Reader.init(m) catch return null;
    while (rd.next() catch return null) |it| {
        if (it.entry.kind == .regular and std.mem.eql(u8, &it.entry.hash, &want))
            return readops.blobBytes(gpa, blobs_root, want, from, max);
    }
    return null;
}

/// `ledger.verify`, `snap.read` or `blob.read` of a cell the caller may read (CM-12).
pub fn answer(
    arena: std.mem.Allocator,
    led: *const Ledger,
    blobs_root: []const u8,
    r: readops.DaemonRead,
) ?[]const u8 {
    const root = led.root;
    if (std.mem.eql(u8, r.op, "ledger.verify")) {
        if (!led.recording()) return err(arena, r.id, .unavailable, "no ledger");
        var want: ?[abi.entry_hash_len]u8 = null;
        if (r.head.len != 0) want = hash(r.head) orelse return err(arena, r.id, .bad_message, "head");
        const v = verify(arena, root, r.cell, led.keys.pub_keys(), want);
        return abi.wire.encodeOk(arena, r.id, .{ .ok = v.ok, .streams = v.streams, .entries = v.entries, .failure = v.failure }) catch null;
    }
    if (r.max < 1 or r.max > 65536) return err(arena, r.id, .bad_message, "max");
    const snap = hash(r.snapshot) orelse return err(arena, r.id, .bad_message, "snapshot");
    const bytes = if (std.mem.eql(u8, r.op, "snap.read"))
        readops.manifest(arena, root, blobs_root, r.cell, snap, r.from, r.max) orelse return err(arena, r.id, .not_found, "snapshot")
    else
        blob(arena, root, blobs_root, r.cell, snap, hash(r.blob) orelse return err(arena, r.id, .bad_message, "blob"), r.from, r.max) orelse return err(arena, r.id, .not_found, "blob");
    const hex = std.fmt.allocPrint(arena, "{x}", .{bytes}) catch return null;
    return abi.wire.encodeOk(arena, r.id, .{ .bytes = hex, .next = r.from + bytes.len }) catch null;
}

/// The latest seal of the daemon's host stream (LV-05); null before its first.
pub fn latest(led: *const Ledger) ?check.Head {
    if (!led.recording()) return null;
    const host = &led.host;
    if (!host.sealed and host.segment == 0) return null;
    // `prev_seal` is the latest seal's hash; the open segment, until it is sealed, is after it.
    const segment = if (host.sealed) host.segment else host.segment - 1;
    return .{ .segment = segment, .hash = host.prev_seal };
}

/// `ledger.head` (CM-14).
pub fn head(arena: std.mem.Allocator, led: *const Ledger, id: u64) ?[]const u8 {
    const got = latest(led) orelse return err(arena, id, .not_found, "no host seal yet");
    return abi.wire.encodeOk(arena, id, .{
        .segment = got.segment,
        .seal = std.fmt.allocPrint(arena, "{x}", .{&got.hash}) catch return null,
    }) catch null;
}

/// `ledger.keys` (CM-10): the public half of the keys the daemon holds and its host identifier.
pub fn keys(arena: std.mem.Allocator, led: *const Ledger, id: u64) ?[]const u8 {
    if (!led.recording()) return err(arena, id, .unavailable, "no ledger");
    const pk = led.keys.pub_keys();
    const ed = pk.ed.toBytes();
    const ml = pk.ml.toBytes();
    return abi.wire.encodeOk(arena, id, .{
        .host = std.fmt.allocPrint(arena, "{x}", .{led.host_id}) catch return null,
        .ed25519 = std.fmt.allocPrint(arena, "{x}", .{ed}) catch return null,
        .ml_dsa_65 = std.fmt.allocPrint(arena, "{x}", .{ml}) catch return null,
    }) catch null;
}
