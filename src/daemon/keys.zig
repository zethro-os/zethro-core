//! Host keys (04-ledger sec. 6): the 32-byte seed both signing key pairs derive from, stored
//! under the keys directory, and the host identifier derived from the public keys. The seed is
//! the only private material on disk (LK-02): owner `zcore`, mode 0600, made only where there
//! is none (LK-05). A key rotation entry (`host.key`, LK-04) is a later increment; this is one
//! fixed key pair, id 1 (LS-07).

const std = @import("std");
const abi = @import("abi");
const segio = @import("segio.zig");
const l = std.os.linux;

pub const Error = error{ Io, Random, SeedUnusable };

/// The host's key material and identity: both signing key pairs, the 16-byte host identifier
/// that every entry carries (LE-04), and the key-pair id a seal names (sec. 4, `key`).
pub const Host = struct {
    keys: abi.SealKeys,
    host_id: [16]u8,
    key_id: u32,
};

/// Loads the host seed from `<dir>/seed`, generating and storing one (0600) if no file of that
/// name is there; one that is there and cannot be used is left alone (LK-05). Then derives both key pairs and the host identifier (the first 16 bytes of the SHA-256 of
/// the two public keys, LK-03). `<dir>` is created 0700 (LC-04). The public half is written to
/// `<dir>/public` (LK-02); a failure there is logged and changes nothing else.
pub fn loadOrCreate(dir: []const u8) Error!Host {
    try mkdirAll(dir);
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const seed_path = std.fmt.bufPrintSentinel(&pbuf, "{s}/seed", .{dir}, 0) catch return error.Io;

    var seed: [abi.seal_seed_len]u8 = undefined;
    switch (readSeed(seed_path, &seed)) {
        .read => {},
        .unusable => return error.SeedUnusable,
        .absent => {
            try fillRandom(&seed);
            try writeAtomic(dir, "seed", &seed, 0o600); // write-sync-rename (LK-02)
        },
    }
    const keys = abi.SealKeys.fromSeed(seed) catch return error.Random;

    // The host identifier is the first 16 bytes of SHA-256 over the two public keys, in order
    // (LK-03): the Ed25519 key then the ML-DSA-65 key, so it binds to both of the pair.
    const host_id = abi.hostId(keys.pub_keys());
    const host: Host = .{ .keys = keys, .host_id = host_id, .key_id = abi.seal_key_id };
    writePublic(dir, host) catch |err| std.debug.print("zcored: cannot write the public keys: {s} (LK-02)\n", .{@errorName(err)});
    return host;
}

const Seed = enum { read, absent, unusable };

/// Reads the seed from `path`. Only a name that holds nothing is absent: a file that cannot be
/// opened or read, a link, or one that is not a regular file of the daemon's user, closed to
/// group and others and exactly the seed's length, is unusable (LK-05).
fn readSeed(path: [:0]const u8, seed: *[abi.seal_seed_len]u8) Seed {
    const how: l.O = .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true };
    const of = l.open(path.ptr, how, 0);
    if (l.errno(of) == .NOENT) return .absent;
    if (l.errno(of) != .SUCCESS) return .unusable;
    const fd: l.fd_t = @intCast(of);
    defer _ = l.close(fd);
    var st: l.Statx = undefined;
    const mask: l.STATX = .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true };
    if (l.errno(l.statx(fd, "", l.AT.EMPTY_PATH, mask, &st)) != .SUCCESS) return .unusable;
    if (!l.S.ISREG(st.mode) or st.mode & 0o077 != 0 or st.uid != l.geteuid()) return .unusable;
    if (st.size != seed.len) return .unusable;
    var off: usize = 0;
    while (off < seed.len) {
        const n = l.read(fd, seed[off..].ptr, seed.len - off);
        if (l.errno(n) != .SUCCESS or n == 0) return .unusable;
        off += n;
    }
    return .read;
}

/// The public half of the host's keys as text (LK-02): `host`, `ed25519` and `ml-dsa-65`, each
/// with its value in lower-case hexadecimal, one per line.
pub fn publicText(buf: []u8, h: Host) error{NoSpaceLeft}![]u8 {
    const ed = h.keys.ed.public_key.toBytes();
    const ml = h.keys.ml.public_key.toBytes();
    return std.fmt.bufPrint(buf, "host {x}\ned25519 {x}\nml-dsa-65 {x}\n", .{ h.host_id, ed, ml });
}

/// Writes `<dir>/public` (0644) from the derived keys, at every start (LK-02). A `public` that
/// names another host (the keys of an earlier install, kept by a purge, MS-04) is first moved to
/// `public-<its host>`, so the ledger it verifies stays verifiable.
fn writePublic(dir: []const u8, h: Host) Error!void {
    var buf: [8192]u8 = undefined;
    const text = publicText(&buf, h) catch return error.Io;
    var pb: [std.fs.max_path_bytes]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pb, "{s}/public", .{dir}, 0) catch return error.Io;
    var old: [64]u8 = undefined;
    const fd = l.open(path.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (l.errno(fd) == .SUCCESS) {
        const n = l.read(@intCast(fd), &old, 5 + 32);
        _ = l.close(@intCast(fd));
        const line = if (l.errno(n) == .SUCCESS) old[0..n] else "";
        if (line.len == 37 and std.mem.startsWith(u8, line, "host ") and !std.mem.eql(u8, line, text[0..37])) {
            var ab: [std.fs.max_path_bytes]u8 = undefined;
            const aside = std.fmt.bufPrintSentinel(&ab, "{s}/public-{s}", .{ dir, line[5..] }, 0) catch return error.Io;
            if (l.errno(l.rename(path.ptr, aside.ptr)) != .SUCCESS) return error.Io;
        }
    }
    return writeAtomic(dir, "public", text, 0o644);
}

/// Writes `<dir>/<name>.tmp` with `mode` (whatever the umask), syncs it, renames it over
/// `<dir>/<name>`, then syncs the directory so that the name stands (LK-05).
fn writeAtomic(dir: []const u8, name: []const u8, data: []const u8, mode: u32) Error!void {
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp = std.fmt.bufPrintSentinel(&tbuf, "{s}/{s}.tmp", .{ dir, name }, 0) catch return error.Io;
    var fbuf: [std.fs.max_path_bytes]u8 = undefined;
    const final = std.fmt.bufPrintSentinel(&fbuf, "{s}/{s}", .{ dir, name }, 0) catch return error.Io;
    const of = l.open(tmp.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .NOFOLLOW = true, .CLOEXEC = true }, mode);
    if (l.errno(of) != .SUCCESS) return error.Io;
    const fd: l.fd_t = @intCast(of);
    defer _ = l.close(fd);
    errdefer _ = l.unlink(tmp.ptr);
    if (l.errno(l.fchmod(fd, mode)) != .SUCCESS) return error.Io; // before any byte, whatever the umask
    var off: usize = 0;
    while (off < data.len) {
        const n = l.write(fd, data[off..].ptr, data.len - off);
        if (l.errno(n) != .SUCCESS or n == 0) return error.Io;
        off += n;
    }
    if (l.errno(l.fdatasync(fd)) != .SUCCESS) return error.Io;
    if (l.errno(l.rename(tmp.ptr, final.ptr)) != .SUCCESS) return error.Io;
    segio.syncDir(dir) catch return error.Io;
}

fn fillRandom(seed: *[abi.seal_seed_len]u8) Error!void {
    var off: usize = 0;
    while (off < seed.len) {
        const n = l.getrandom(seed[off..].ptr, seed.len - off, 0);
        if (l.errno(n) != .SUCCESS or n == 0) return error.Random;
        off += n;
    }
}

/// `segio.mkdirAll` of the keys directory (LC-04, LK-05).
fn mkdirAll(path: []const u8) Error!void {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintSentinel(&buf, "{s}", .{path}, 0) catch return error.Io;
    segio.mkdirAll(z) catch return error.Io;
}

// --- Tests ------------------------------------------------------------------------------

const testing = std.testing;

test "a seed is created then reloaded, giving a stable host identity" {
    var dbuf: [256]u8 = undefined;
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    const dir = std.fmt.bufPrint(&dbuf, "/tmp/zcore-keys-test-{d}-{d}", .{ l.getpid(), ts.nsec }) catch unreachable;

    const h1 = try loadOrCreate(dir);
    const h2 = try loadOrCreate(dir); // the second load reads the stored seed
    try testing.expectEqualSlices(u8, &h1.host_id, &h2.host_id);
    try testing.expectEqual(@as(u32, 1), h1.key_id);
    // The host id is not all zero (a real key was derived).
    try testing.expect(!std.mem.allEqual(u8, &h1.host_id, 0));

    // Clean up.
    var pbuf: [300]u8 = undefined;
    const seed = std.fmt.bufPrintSentinel(&pbuf, "{s}/seed", .{dir}, 0) catch unreachable;
    _ = l.unlink(seed.ptr);
    const pubf = std.fmt.bufPrintSentinel(&pbuf, "{s}/public", .{dir}, 0) catch unreachable;
    _ = l.unlink(pubf.ptr);
    const dz = std.fmt.bufPrintSentinel(&pbuf, "{s}", .{dir}, 0) catch unreachable;
    _ = l.rmdir(dz.ptr);
}

test "the public half is written beside the seed, 0644, and rewritten when gone (LK-02)" {
    var dbuf: [256]u8 = undefined;
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    const dir = std.fmt.bufPrint(&dbuf, "/tmp/zcore-keys-pub-{d}-{d}", .{ l.getpid(), ts.nsec }) catch unreachable;
    const h = try loadOrCreate(dir);
    var want_buf: [4096]u8 = undefined;
    const want = try publicText(&want_buf, h);
    var pbuf: [300]u8 = undefined;
    const pub_path = std.fmt.bufPrintSentinel(&pbuf, "{s}/public", .{dir}, 0) catch unreachable;
    var got_buf: [4096]u8 = undefined;
    const fd = l.open(pub_path.ptr, .{ .ACCMODE = .RDONLY }, 0);
    try testing.expect(l.errno(fd) == .SUCCESS);
    const n = l.read(@intCast(fd), &got_buf, got_buf.len);
    var st: l.Statx = undefined;
    _ = l.statx(@intCast(fd), "", l.AT.EMPTY_PATH, .{ .MODE = true }, &st);
    _ = l.close(@intCast(fd));
    try testing.expectEqualStrings(want, got_buf[0..n]);
    try testing.expectEqual(@as(u16, 0o644), st.mode & 0o777);
    try testing.expect(std.mem.startsWith(u8, want, "host "));
    // The two keys are the ledger's `host.key` bytes (ed25519 then ml-dsa-65) and `host` is
    // their identifier (LK-03).
    const kb = abi.pubKeysToBytes(h.keys.pub_keys());
    var hex: [2 * kb.len]u8 = undefined;
    _ = std.fmt.bufPrint(&hex, "{x}", .{kb}) catch unreachable;
    const ed_at = std.mem.indexOf(u8, want, "ed25519 ").? + 8;
    const ml_at = std.mem.indexOf(u8, want, "ml-dsa-65 ").? + 10;
    try testing.expectEqualStrings(hex[0..64], want[ed_at .. ed_at + 64]);
    try testing.expectEqualStrings(hex[64..], want[ml_at .. ml_at + hex.len - 64]);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&kb, &digest, .{});
    try testing.expectEqualSlices(u8, digest[0..16], &h.host_id);
    var sst: l.Statx = undefined;
    const seed_z = std.fmt.bufPrintSentinel(&pbuf, "{s}/seed", .{dir}, 0) catch unreachable;
    _ = l.statx(l.AT.FDCWD, seed_z.ptr, 0, .{ .MODE = true }, &sst);
    try testing.expectEqual(@as(u16, 0o600), sst.mode & 0o777);
    try testing.expect(std.mem.indexOf(u8, want, "\ned25519 ") != null and std.mem.indexOf(u8, want, "\nml-dsa-65 ") != null);
    _ = l.unlink(pub_path.ptr);
    _ = try loadOrCreate(dir); // the next start writes it again
    try testing.expect(l.errno(l.access(pub_path.ptr, 0)) == .SUCCESS);
    _ = l.unlink(pub_path.ptr);
    const seed = std.fmt.bufPrintSentinel(&pbuf, "{s}/seed", .{dir}, 0) catch unreachable;
    _ = l.unlink(seed.ptr);
    const dz = std.fmt.bufPrintSentinel(&pbuf, "{s}", .{dir}, 0) catch unreachable;
    _ = l.rmdir(dz.ptr);
}

test "a public file naming another host is moved aside, not overwritten (MS-04)" {
    var dbuf: [256]u8 = undefined;
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    const dir = std.fmt.bufPrint(&dbuf, "/tmp/zcore-keys-old-{d}-{d}", .{ l.getpid(), ts.nsec }) catch unreachable;
    try mkdirAll(dir);
    const old = "host 00112233445566778899aabbccddeeff\ned25519 00\nml-dsa-65 00\n";
    try writeAtomic(dir, "public", old, 0o644);
    _ = try loadOrCreate(dir);
    var pbuf: [300]u8 = undefined;
    const aside = std.fmt.bufPrintSentinel(&pbuf, "{s}/public-00112233445566778899aabbccddeeff", .{dir}, 0) catch unreachable;
    var b: [128]u8 = undefined;
    const fd = l.open(aside.ptr, .{ .ACCMODE = .RDONLY }, 0);
    try testing.expect(l.errno(fd) == .SUCCESS);
    const n = l.read(@intCast(fd), &b, b.len);
    _ = l.close(@intCast(fd));
    try testing.expectEqualStrings(old, b[0..n]);
    _ = l.unlink(aside.ptr);
    for ([_][]const u8{ "public", "seed" }) |f| {
        const p = std.fmt.bufPrintSentinel(&pbuf, "{s}/{s}", .{ dir, f }, 0) catch unreachable;
        _ = l.unlink(p.ptr);
    }
    const dz = std.fmt.bufPrintSentinel(&pbuf, "{s}", .{dir}, 0) catch unreachable;
    _ = l.rmdir(dz.ptr);
}

test "a seed that is not the daemon's 32 bytes is kept, and gives no keys (LK-05)" {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    var dbuf: [128]u8 = undefined;
    const stamp = .{ l.getpid(), ts.nsec };
    const dir = try std.fmt.bufPrint(&dbuf, "/tmp/zcore-keys-bad-{d}-{d}", stamp);
    try mkdirAll(dir);
    var pbuf: [200]u8 = undefined;
    const seed = try std.fmt.bufPrintSentinel(&pbuf, "{s}/seed", .{dir}, 0);
    var zbuf: [128]u8 = undefined;
    const dz = try std.fmt.bufPrintSentinel(&zbuf, "{s}", .{dir}, 0);
    defer {
        _ = l.unlink(seed.ptr);
        _ = l.rmdir(dz.ptr);
    }
    const bytes: [32]u8 = @splat(3);
    // Short, long, and open to others.
    const cases = [_]struct { len: usize, mode: u32 }{
        .{ .len = 5, .mode = 0o600 },
        .{ .len = 32, .mode = 0o640 },
    };
    for (cases) |c| {
        try writeAtomic(dir, "seed", bytes[0..c.len], c.mode);
        try testing.expectError(error.SeedUnusable, loadOrCreate(dir));
        var st: l.Statx = undefined;
        _ = l.statx(l.AT.FDCWD, seed.ptr, 0, .{ .SIZE = true, .MODE = true }, &st);
        try testing.expectEqual(@as(u64, c.len), st.size);
        try testing.expectEqual(@as(u32, c.mode), st.mode & 0o777);
        _ = l.unlink(seed.ptr);
    }
    // A link, whatever it points at, is not followed and not replaced.
    try testing.expect(l.errno(l.symlink("/dev/null", seed.ptr)) == .SUCCESS);
    try testing.expectError(error.SeedUnusable, loadOrCreate(dir));
}
