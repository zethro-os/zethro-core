//! The merge change list and its hash (05-snapshots sec. 9, MG-03), the pure core of `zc merge`.
//! A merge copies a cell's overlay changes into the requester's host tree, only under paths where
//! the cell holds a `path` capability with `write`, after the owner has approved the diff (the
//! owner decision recorded under execution-plan C01.2). `zc` -- never the daemon (MG-01) -- builds
//! this list from the cell's change set (the manifest and blobs the daemon hands it) and the host
//! files as they are now, shows it, and applies exactly what it hashed (MG-03). This module is the
//! canonical list and its SHA-256; the socket transport and the host writes are `lib`/`zc`.
//!
//! Pure: types and hashing only, no I/O. The host reads and the `RESOLVE_BENEATH` writes are the
//! caller's (`zc`), so what is applied is testable against what was shown by this one hash.

const std = @import("std");

pub const hash_len = 32;

/// One path that a merge would change on the host. `before` is the host file's content hash as it
/// is now, or null when the host has no such file (`absent`); `after` is the cell's content hash,
/// or null when the cell removed the path (a whiteout or opaque directory, `removed`, MG-07).
/// `mode` is the permission bits to apply (no set-user/group/sticky bit, MG-06). `dir` marks a
/// directory to create; `symlink` carries a link's target (empty otherwise).
pub const Change = struct {
    path: []const u8,
    before: ?[hash_len]u8,
    after: ?[hash_len]u8,
    mode: u16,
    dir: bool = false,
    symlink: []const u8 = "",
};

/// The diff hash (MG-03): SHA-256 over the changes in byte order of their paths, each encoded
/// canonically as (path, host-before hash or `absent`, cell-after hash or `removed`, mode). The
/// caller passes the changes already sorted by path (`lessByPath`); `zc` refuses to apply a list
/// that hashes differently from the one the owner approved, so the applied set is exactly the
/// shown set.
pub fn diffHash(changes: []const Change) [hash_len]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    var lenbuf: [4]u8 = undefined;
    for (changes) |c| {
        // path: a length prefix then the bytes, so two paths cannot run together ambiguously.
        std.mem.writeInt(u32, &lenbuf, @intCast(c.path.len), .little);
        h.update(&lenbuf);
        h.update(c.path);
        // before: a presence byte then the 32-byte hash when present (`absent` is just the byte 0).
        hashField(&h, c.before);
        // after: likewise (`removed` is the byte 0).
        hashField(&h, c.after);
        // mode, and the kind marker (a directory and a symlink target, so a kind change shows).
        var mbuf: [2]u8 = undefined;
        std.mem.writeInt(u16, &mbuf, c.mode, .little);
        h.update(&mbuf);
        h.update(&[_]u8{if (c.dir) 1 else 0});
        std.mem.writeInt(u32, &lenbuf, @intCast(c.symlink.len), .little);
        h.update(&lenbuf);
        h.update(c.symlink);
    }
    var out: [hash_len]u8 = undefined;
    h.final(&out);
    return out;
}

fn hashField(h: *std.crypto.hash.sha2.Sha256, field: ?[hash_len]u8) void {
    if (field) |f| {
        h.update(&[_]u8{1});
        h.update(&f);
    } else {
        h.update(&[_]u8{0});
    }
}

/// Orders two changes by their path in byte order (MG-03's canonical order).
pub fn lessByPath(_: void, a: Change, b: Change) bool {
    return std.mem.lessThan(u8, a.path, b.path);
}

/// Sorts `changes` into the canonical order in place; the caller then hashes and applies them in
/// that order.
pub fn sort(changes: []Change) void {
    std.mem.sort(Change, changes, {}, lessByPath);
}

/// The diff hash as 64 lower-case hex digits, into `out` (which must be at least `2*hash_len`).
pub fn hashHex(h: [hash_len]u8, out: []u8) []const u8 {
    const digits = "0123456789abcdef";
    for (h, 0..) |b, i| {
        out[2 * i] = digits[b >> 4];
        out[2 * i + 1] = digits[b & 0xf];
    }
    return out[0 .. 2 * hash_len];
}

/// Whether a symbolic link at `rel` (relative to the tree's root) whose target is `target` stays
/// beneath the tree when the target is resolved from the link's directory (MG-06). Lexical: an
/// absolute or empty target, or one whose `..` climbs above the root, does not. `..` is allowed
/// only before the first name: after a name the kernel resolves it from where that name points,
/// which may be another link (`l -> s/..` with `s -> .` leaves the tree), while the link's own
/// directory holds no link (MG-04), so a leading `..` is physical. `zc` also resolves the joined
/// path on the host with `RESOLVE_BENEATH`, which catches a host link on the way out; this check
/// covers a target that does not exist yet, which the kernel cannot resolve.
pub fn linkStaysBeneath(rel: []const u8, target: []const u8) bool {
    if (target.len == 0 or target[0] == '/') return false;
    if (std.mem.indexOfScalar(u8, target, 0) != null or std.mem.indexOfScalar(u8, rel, 0) != null) return false;
    var depth: usize = 0;
    // The link's directory: every component of `rel` but the last.
    const dir = if (std.mem.lastIndexOfScalar(u8, rel, '/')) |s| rel[0..s] else "";
    var it = std.mem.splitScalar(u8, dir, '/');
    while (it.next()) |c| {
        if (c.len == 0 or std.mem.eql(u8, c, ".")) continue;
        if (std.mem.eql(u8, c, "..")) return false;
        depth += 1;
    }
    var named = false;
    var t = std.mem.splitScalar(u8, target, '/');
    while (t.next()) |c| {
        if (c.len == 0 or std.mem.eql(u8, c, ".")) continue;
        if (std.mem.eql(u8, c, "..")) {
            if (named or depth == 0) return false;
            depth -= 1;
        } else named = true;
    }
    return true;
}

// --- Tests ------------------------------------------------------------------------------

const testing = std.testing;

test "the diff hash is canonical and order-independent of input (MG-03)" {
    const h1: [hash_len]u8 = @splat(1);
    const h2: [hash_len]u8 = @splat(2);
    var a = [_]Change{
        .{ .path = "/p/b", .before = h1, .after = h2, .mode = 0o644 },
        .{ .path = "/p/a", .before = null, .after = h1, .mode = 0o600 },
    };
    // The same changes in the other input order hash the same once sorted.
    var b = [_]Change{ a[1], a[0] };
    sort(&a);
    sort(&b);
    try testing.expectEqualSlices(u8, &diffHash(&a), &diffHash(&b));
    // Sorted order is by path: /p/a before /p/b.
    try testing.expectEqualStrings("/p/a", a[0].path);
}

test "a change in any hashed field changes the hash" {
    const h1: [hash_len]u8 = @splat(1);
    const h2: [hash_len]u8 = @splat(2);
    const base = [_]Change{.{ .path = "/x", .before = h1, .after = h2, .mode = 0o644 }};
    const d0 = diffHash(&base);
    // A different mode.
    try testing.expect(!std.mem.eql(u8, &d0, &diffHash(&[_]Change{.{ .path = "/x", .before = h1, .after = h2, .mode = 0o755 }})));
    // Removed (after null) rather than modified.
    try testing.expect(!std.mem.eql(u8, &d0, &diffHash(&[_]Change{.{ .path = "/x", .before = h1, .after = null, .mode = 0o644 }})));
    // Absent before (added) rather than modified.
    try testing.expect(!std.mem.eql(u8, &d0, &diffHash(&[_]Change{.{ .path = "/x", .before = null, .after = h2, .mode = 0o644 }})));
    // A different path.
    try testing.expect(!std.mem.eql(u8, &d0, &diffHash(&[_]Change{.{ .path = "/y", .before = h1, .after = h2, .mode = 0o644 }})));
    // A symlink target change.
    const sl = [_]Change{.{ .path = "/l", .before = null, .after = h1, .mode = 0o777, .symlink = "a" }};
    try testing.expect(!std.mem.eql(u8, &diffHash(&sl), &diffHash(&[_]Change{.{ .path = "/l", .before = null, .after = h1, .mode = 0o777, .symlink = "b" }})));
}

test "hashHex renders 64 lower-case hex digits" {
    var h: [hash_len]u8 = @splat(0);
    h[0] = 0xab;
    h[hash_len - 1] = 0x0f;
    var buf: [2 * hash_len]u8 = undefined;
    const hex = hashHex(h, &buf);
    try testing.expectEqual(@as(usize, 64), hex.len);
    try testing.expectEqualStrings("ab", hex[0..2]);
    try testing.expectEqualStrings("0f", hex[62..64]);
}

test "a link target stays beneath the tree only when resolved from its directory (MG-06)" {
    // Inside: a sibling, a path down, back up to the root, the root itself.
    try testing.expect(linkStaysBeneath("link_in", "a"));
    try testing.expect(linkStaysBeneath("e/link_up", "../a"));
    try testing.expect(linkStaysBeneath("e/f/l", "../../a"));
    try testing.expect(!linkStaysBeneath("e/l", "./x/../y"));
    try testing.expect(linkStaysBeneath("l", "."));
    // Out: above the root, absolute, empty.
    try testing.expect(!linkStaysBeneath("link_rel", "../zc-t01-outside"));
    try testing.expect(!linkStaysBeneath("e/l", "../../a"));
    try testing.expect(!linkStaysBeneath("e/l", "x/../../../a"));
    try testing.expect(!linkStaysBeneath("link_abs", "/var/lib/victim"));
    try testing.expect(!linkStaysBeneath("l", ""));
    // A relative path of the link itself that climbs is refused whatever the target.
    try testing.expect(!linkStaysBeneath("../l", "a"));
    try testing.expect(!linkStaysBeneath("l\x00/x/y/z", "../../a"));
    // `..` after a name: the kernel resolves it from where that name points, which may be
    // another link, so `l -> s/..` with `s -> .` would leave the tree. Only a leading `..` is
    // physical (the link's directory holds no link, MG-04).
    try testing.expect(!linkStaysBeneath("l", "s/.."));
    try testing.expect(!linkStaysBeneath("e/l", "../s/../a"));
    try testing.expect(linkStaysBeneath("l", "s"));
    try testing.expect(linkStaysBeneath("e/l", "./../s/x"));
}
