//! `zc ledger verify --ledger-dir DIR` (04-ledger sec. 10, 10-interfaces CM-12): every stream of
//! a copied ledger checked offline by `abi.ledger_check` against the keys the verifier expects
//! (LV-03), the host stream first for its record of the cell seals (LC-02), then each cell
//! stream, then every recorded seal found (LV-02). A broken host stream stops the check: its
//! record is not to be trusted.

const std = @import("std");
const abi = @import("abi");
const results = @import("results.zig");
const check = abi.ledger_check;
const l = std.os.linux;

const DT_DIR: u8 = 4;

/// The segments of one stream directory, read whole one at a time.
const Files = struct {
    gpa: std.mem.Allocator,
    dir: []const u8,

    pub fn get(self: Files, n: u32) ?[]const u8 {
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        const p = std.fmt.bufPrintSentinel(&pbuf, "{s}/{d}.seg", .{ self.dir, n }, 0) catch return null;
        return @import("source.zig").readFile(self.gpa, p);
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
};

/// Every stream under `dir` checked against `keys`, the exported public keys (LK-02); the first
/// fault named in `failure` (allocated in `gpa`). `want` is a host seal that must be among the
/// host stream's (LV-05).
pub fn verify(
    gpa: std.mem.Allocator,
    dir: []const u8,
    keys: results.Keys,
    want: ?[abi.entry_hash_len]u8,
) results.Verify {
    var sum = results.Verify{ .ok = true, .streams = 0, .entries = 0 };
    const expected = pubKeys(keys) orelse return failed(sum, "the public keys are not valid");
    var refs: std.ArrayListUnmanaged(check.SealRef) = .empty;
    const of_host = hostStream(gpa, dir, expected, &refs, want) orelse
        return failed(sum, "out of memory");
    if (!add(gpa, &sum, "host", of_host)) return sum;
    const cells = std.fmt.allocPrintSentinel(gpa, "{s}/cells", .{dir}, 0) catch return failed(sum, "out of memory");
    const of = l.open(cells.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true }, 0);
    if (l.errno(of) == .SUCCESS) {
        defer _ = l.close(@intCast(of));
        if (!eachCell(gpa, &sum, cells, @intCast(of), expected, &refs)) return sum;
    }
    if (check.unmatched(refs.items, null)) |r| return failed(sum, std.fmt.allocPrint(gpa, "cell {d} segment {d}: {s}", .{ r.stream, r.segment, check.reason(.sealed_missing) }) catch "sealed segment missing");
    return sum;
}

pub const Latest = union(enum) { head: results.Head, failed: results.Verify };

/// `zc ledger head --ledger-dir` (LV-05): the latest seal of the copy's host stream, which is
/// checked first; the failure that `verify` would report when it does not hold or has none.
pub fn latest(gpa: std.mem.Allocator, dir: []const u8, keys: results.Keys) Latest {
    var sum = results.Verify{ .ok = true, .streams = 0, .entries = 0 };
    const expected = pubKeys(keys) orelse
        return .{ .failed = failed(sum, "the public keys are not valid") };
    var refs: std.ArrayListUnmanaged(check.SealRef) = .empty;
    const of_host = hostStream(gpa, dir, expected, &refs, null) orelse
        return .{ .failed = failed(sum, "out of memory") };
    if (!add(gpa, &sum, "host", of_host)) return .{ .failed = sum };
    const got = of_host.head orelse
        return .{ .failed = failed(sum, "the host stream holds no seal") };
    const hex = std.fmt.allocPrint(gpa, "{x}", .{&got.hash}) catch
        return .{ .failed = failed(sum, "out of memory") };
    return .{ .head = .{ .segment = got.segment, .seal = hex } };
}

fn hostStream(
    gpa: std.mem.Allocator,
    dir: []const u8,
    expected: abi.SealPubKeys,
    refs: *std.ArrayListUnmanaged(check.SealRef),
    want: ?[abi.entry_hash_len]u8,
) ?check.Result {
    const host = std.fmt.allocPrint(gpa, "{s}/host", .{dir}) catch return null;
    return check.stream(Files{ .gpa = gpa, .dir = host }, gpa, expected, refs, null, want);
}

/// The two keys of `keys` as their bytes stand in a `host.key` entry; null when either is not
/// the hexadecimal of a key.
fn pubKeys(keys: results.Keys) ?abi.SealPubKeys {
    var bytes: [abi.seal_pub_bytes_len]u8 = undefined;
    const split = 32;
    if (keys.ed25519.len != 2 * split or keys.ml_dsa_65.len != 2 * (bytes.len - split)) return null;
    _ = std.fmt.hexToBytes(bytes[0..split], keys.ed25519) catch return null;
    _ = std.fmt.hexToBytes(bytes[split..], keys.ml_dsa_65) catch return null;
    return abi.pubKeysFromBytes(&bytes) catch null;
}

/// One stream's result into `sum`; false (with `failure` set) at its first fault.
fn add(gpa: std.mem.Allocator, sum: *results.Verify, label: []const u8, r: check.Result) bool {
    sum.streams += 1;
    sum.entries += r.entries;
    if (r.fault == null) return true;
    const buf = gpa.alloc(u8, 160) catch return false;
    sum.* = failed(sum.*, check.describe(buf, label, r));
    return false;
}

fn failed(sum: results.Verify, why: []const u8) results.Verify {
    var s = sum;
    s.ok = false;
    s.failure = why;
    return s;
}

/// Each directory of `cells/` with `getdents64`, its stream checked; false at the first fault.
fn eachCell(
    gpa: std.mem.Allocator,
    sum: *results.Verify,
    cells: []const u8,
    cfd: l.fd_t,
    expected: abi.SealPubKeys,
    refs: *std.ArrayListUnmanaged(check.SealRef),
) bool {
    var dbuf: [8192]u8 = undefined;
    while (true) {
        const n = l.getdents64(cfd, &dbuf, dbuf.len);
        if (l.errno(n) != .SUCCESS or n == 0) return true;
        var off: usize = 0;
        while (off < n) {
            const d: *align(1) l.dirent64 = @ptrCast(&dbuf[off]);
            if (d.reclen == 0) return true; // the kernel guarantees reclen > 0; never spin if not
            const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&dbuf[off + 19])), 0);
            off += d.reclen;
            if (d.type != DT_DIR or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            const sdir = std.fmt.allocPrint(gpa, "{s}/{s}", .{ cells, name }) catch return true;
            const label = std.fmt.allocPrint(gpa, "cell {s}", .{name}) catch "cell";
            const id = std.fmt.parseInt(u64, name, 10) catch 0; // no cell has id 0
            // Only as the ledger writes it (LC-01): `01` would answer for cell 1 in its place.
            var nbuf: [20]u8 = undefined;
            const written = std.fmt.bufPrint(&nbuf, "{d}", .{id}) catch "";
            if (id == 0 or !std.mem.eql(u8, name, written)) {
                const why = std.fmt.allocPrint(gpa, "{s}: not a cell's directory", .{label});
                sum.* = failed(sum.*, why catch label);
                return false;
            }
            const of_cell = check.stream(Files{ .gpa = gpa, .dir = sdir }, gpa, expected, refs, id, null);
            if (!add(gpa, sum, label, of_cell)) return false;
        }
    }
}

test "offline verify wants the expected keys, and a cell's directory named by its id (LV-03)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const none = results.Keys{ .host = "00", .ed25519 = "zz", .ml_dsa_65 = "00" };
    const refused = verify(a, "/nonexistent", none, null);
    try std.testing.expect(!refused.ok);
    try std.testing.expectEqualStrings("the public keys are not valid", refused.failure.?);

    const pair = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(1)));
    const bytes = abi.pubKeysToBytes(pair.pub_keys());
    const hex = try std.fmt.allocPrint(a, "{x}", .{&bytes});
    const keys = results.Keys{ .host = "00", .ed25519 = hex[0..64], .ml_dsa_65 = hex[64..] };
    var tbuf: [96]u8 = undefined;
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    const stamp = .{ l.getpid(), ts.nsec };
    const root = try std.fmt.bufPrintSentinel(&tbuf, "/tmp/zc-verify-{d}-{d}", stamp, 0);
    var cbuf: [128]u8 = undefined;
    const cells = try std.fmt.bufPrintSentinel(&cbuf, "{s}/cells", .{root}, 0);
    for ([_][:0]const u8{ root, cells }) |d| _ = l.mkdir(d.ptr, 0o700);
    defer for ([_][:0]const u8{ cells, root }) |d| {
        _ = l.rmdir(d.ptr);
    };
    // Only the id as the ledger writes it: another spelling would let a cell's sealed stream
    // stand aside while an unsealed one takes its place.
    for ([_][]const u8{ "host", "0", "01", "+1", "1_0" }) |name| {
        var nbuf: [160]u8 = undefined;
        const dir = try std.fmt.bufPrintSentinel(&nbuf, "{s}/{s}", .{ cells, name }, 0);
        _ = l.mkdir(dir.ptr, 0o700);
        defer _ = l.rmdir(dir.ptr);
        const named = verify(a, root, keys, null);
        try std.testing.expect(!named.ok);
        const why = try std.fmt.allocPrint(a, "cell {s}: not a cell's directory", .{name});
        try std.testing.expectEqualStrings(why, named.failure.?);
    }
}
