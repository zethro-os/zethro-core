//! The blob store's naming (04-ledger sec. 5, LB-01), defined once here so the worker that
//! writes blobs and the library that reads them for recovery agree, without the two importing
//! each other (OV-06): they share only `abi`. A blob is stored at
//! `<root>/<first two hex digits>/<64 hex>`, named by the lower-case hex of the SHA-256 of its
//! bytes. Pure: naming and hex only, no I/O (OV-09).

const std = @import("std");

pub const hash_len = 32;

/// The length of a blob's path relative to the store root: two hex digits, a separator, and the
/// 64-hex name. `relPath` needs a buffer at least this long.
pub const rel_path_len = 2 + 1 + 2 * hash_len;

const hex = "0123456789abcdef";

/// Writes the lower-case hex of `h` (64 bytes) into `out`.
pub fn hexLower(h: [hash_len]u8, out: *[2 * hash_len]u8) void {
    for (h, 0..) |b, i| {
        out[2 * i] = hex[b >> 4];
        out[2 * i + 1] = hex[b & 0xf];
    }
}

/// Writes a blob's path relative to the store root, `<2 hex>/<64 hex>`, into `buf` (which must
/// be at least `rel_path_len` bytes) and returns the written slice.
pub fn relPath(h: [hash_len]u8, buf: []u8) []u8 {
    std.debug.assert(buf.len >= rel_path_len);
    var full: [2 * hash_len]u8 = undefined;
    hexLower(h, &full);
    buf[0] = full[0];
    buf[1] = full[1];
    buf[2] = '/';
    @memcpy(buf[3 .. 3 + 2 * hash_len], &full);
    return buf[0..rel_path_len];
}

// --- Tests ------------------------------------------------------------------------------

test "a blob path is the prefix and the full hex name (LB-01)" {
    var h: [hash_len]u8 = undefined;
    for (&h, 0..) |*b, i| b.* = @intCast(i);
    var buf: [rel_path_len]u8 = undefined;
    const p = relPath(h, &buf);
    try std.testing.expectEqualStrings("00/", p[0..3]);
    try std.testing.expectEqualStrings("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", p[3..]);
    try std.testing.expectEqual(rel_path_len, p.len);
}

test "the prefix is the first two hex digits of the name" {
    var h: [hash_len]u8 = @splat(0);
    h[0] = 0xab;
    var buf: [rel_path_len]u8 = undefined;
    const p = relPath(h, &buf);
    try std.testing.expectEqualStrings("ab/ab", p[0..5]);
}
