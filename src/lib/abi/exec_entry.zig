//! The `exec` entry's typed detail (04-ledger LX-10, LX-11) and the `zcore-worker execprobe` reply
//! that carries it to the daemon. Pure: layout, validation and the ELF test only.
//!
//! No argument is stored (LX-03): `args` is an HMAC-SHA-256 of the vector's SHA-256 under the key
//! of the cell's listener, never kept.
//!
//! Layout, little endian: `via` u8, `flags` u8, `path_len` u16, `pid` u32 and `ppid` u32 (in the
//! cell's pid namespace), `argc` u32, `args` 32 bytes, then `path_len` path bytes, stored as given
//! (LE-02). A reply is one byte, 0 or the errno that fails the call, the file's SHA-256, then the
//! detail, with the pids 0 and `args` the plain digest; it fits one atomic pipe write.

const std = @import("std");

/// The way a program came in (LX-11).
pub const Via = enum(u8) { path = 0, fd = 1, memfd = 2, loader = 3 };

const flag_unread: u8 = 1;
const flag_cut: u8 = 2;
const flag_hash: u8 = 4;
const flag_ungranted: u8 = 8;
const flag_loaded: u8 = 16;

/// What a loader's program adds after the path: its SHA-256 and its path's length (EX-08).
pub const loaded_head = hash_len + 2;

pub const path_max = 4000;
pub const fixed_len = 48;
pub const detail_max = fixed_len + path_max;
pub const hash_len = 32;
pub const reply_fixed = 1 + hash_len;
pub const reply_max = reply_fixed + detail_max;

comptime {
    std.debug.assert(reply_max <= 4096); // PIPE_BUF
}

/// One entry's detail; `path` borrows the caller's bytes or, on decode, the entry.
pub const Exec = struct {
    via: Via = .path,
    /// No regular file could be opened or read: `content` is zero.
    unread: bool = false,
    /// The path was longer than `path_max`; set by `encode`.
    cut: bool = false,
    /// Refused: the file is at a granted program's path without its hash (03-capabilities EX-06).
    hash: bool = false,
    /// Refused: the way in, the loader or a `memfd`, is not granted (EX-08, EX-09).
    ungranted: bool = false,
    /// The program a loader call runs, its first argument resolved, and its hash (EX-08).
    loaded: []const u8 = "",
    loaded_content: [hash_len]u8 = @splat(0),
    pid: u32 = 0,
    ppid: u32 = 0,
    argc: u32 = 0,
    args: [hash_len]u8 = @splat(0),
    path: []const u8 = "",
};

/// Encodes `e` into `buf`; paths past `path_max` together are cut and flagged.
pub fn encode(buf: *[detail_max]u8, e: Exec) []const u8 {
    const has = e.loaded.len > 0;
    const room: usize = if (has) path_max - loaded_head - 1 else path_max; // a byte left for it
    const n = @min(e.path.len, room);
    const nl: usize = if (has) @min(e.loaded.len, path_max - loaded_head - n) else 0;
    const cut = n < e.path.len or nl < e.loaded.len;
    const flags = @as(u8, if (e.unread) flag_unread else 0) | @as(u8, if (cut) flag_cut else 0) |
        @as(u8, if (e.hash) flag_hash else 0) | @as(u8, if (e.ungranted) flag_ungranted else 0) |
        @as(u8, if (has) flag_loaded else 0);
    buf[0] = @backingInt(e.via);
    buf[1] = flags;
    std.mem.writeInt(u16, buf[2..4], @intCast(n), .little);
    std.mem.writeInt(u32, buf[4..8], e.pid, .little);
    std.mem.writeInt(u32, buf[8..12], e.ppid, .little);
    std.mem.writeInt(u32, buf[12..16], e.argc, .little);
    buf[16..fixed_len].* = e.args;
    @memcpy(buf[fixed_len..][0..n], e.path[0..n]);
    if (!has) return buf[0 .. fixed_len + n];
    const at = fixed_len + n;
    buf[at..][0..hash_len].* = e.loaded_content;
    std.mem.writeInt(u16, buf[at + hash_len ..][0..2], @intCast(nl), .little);
    @memcpy(buf[at + loaded_head ..][0..nl], e.loaded[0..nl]);
    return buf[0 .. at + loaded_head + nl];
}

/// Decodes a detail, refusing an unknown way in, unknown flags, or a length that disagrees with
/// `path_len` (LE-02, LE-03). The path borrows `bytes`.
pub fn decode(bytes: []const u8) ?Exec {
    if (bytes.len < fixed_len or bytes.len > detail_max) return null;
    const via = std.enums.fromInt(Via, bytes[0]) orelse return null;
    const flags = bytes[1];
    const known = flag_unread | flag_cut | flag_hash | flag_ungranted | flag_loaded;
    if (flags & ~known != 0) return null;
    const n = std.mem.readInt(u16, bytes[2..4], .little);
    if (bytes.len < fixed_len + @as(usize, n)) return null;
    const rest = bytes[fixed_len + n ..];
    var loaded: []const u8 = "";
    var loaded_content: [hash_len]u8 = @splat(0);
    if (flags & flag_loaded != 0) {
        if (via != .loader) return null;
        if (rest.len < loaded_head) return null;
        const nl = std.mem.readInt(u16, rest[hash_len..][0..2], .little);
        if (rest.len != loaded_head + @as(usize, nl) or nl == 0) return null;
        loaded_content = rest[0..hash_len].*;
        loaded = rest[loaded_head..];
    } else if (rest.len != 0) return null;
    return .{
        .via = via,
        .unread = flags & flag_unread != 0,
        .cut = flags & flag_cut != 0,
        .hash = flags & flag_hash != 0,
        .ungranted = flags & flag_ungranted != 0,
        .loaded = loaded,
        .loaded_content = loaded_content,
        .pid = std.mem.readInt(u32, bytes[4..8], .little),
        .ppid = std.mem.readInt(u32, bytes[8..12], .little),
        .argc = std.mem.readInt(u32, bytes[12..16], .little),
        .args = bytes[16..fixed_len].*,
        .path = bytes[fixed_len..][0..n],
    };
}

/// The entry's `args`: the vector's digest under the listener's key (LX-03, LX-10).
pub fn keyed(key: *const [hash_len]u8, digest: *const [hash_len]u8) [hash_len]u8 {
    var out: [hash_len]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&out, digest, key);
    return out;
}

pub const ehdr_len = 64;
const phent_len = 56;
const phnum_max = 1170; // 64 KiB of headers, the kernel's bound (fs/binfmt_elf.c)
const pt_interp = 3;
const et_dyn = 3;

/// Where the program headers of a 64-bit little-endian position-independent ELF head lie; null
/// for anything else, and for a table that is out of bounds.
pub fn phdrSpan(ehdr: []const u8) ?struct { off: u64, len: usize } {
    if (ehdr.len < ehdr_len or !std.mem.eql(u8, ehdr[0..4], "\x7fELF")) return null;
    if (ehdr[4] != 2 or ehdr[5] != 1) return null;
    if (std.mem.readInt(u16, ehdr[16..18], .little) != et_dyn) return null;
    if (std.mem.readInt(u16, ehdr[54..56], .little) != phent_len) return null;
    const n = std.mem.readInt(u16, ehdr[56..58], .little);
    if (n == 0 or n > phnum_max) return null;
    const off = std.mem.readInt(u64, ehdr[32..40], .little);
    return .{ .off = off, .len = @as(usize, n) * phent_len };
}

pub const phdrs_max = phnum_max * phent_len;

/// Whether a program header table names no interpreter (LX-11): what `phdrSpan` found is then the
/// ELF loader, or a static position-independent program.
pub fn noInterpreter(phdrs: []const u8) bool {
    var i: usize = 0;
    while (i + phent_len <= phdrs.len) : (i += phent_len) {
        if (std.mem.readInt(u32, phdrs[i..][0..4], .little) == pt_interp) return false;
    }
    return true;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "an entry's detail round-trips and a bad one is refused (LE-02, LE-03)" {
    var buf: [detail_max]u8 = undefined;
    const e = Exec{
        .via = .memfd,
        .unread = true,
        .pid = 7,
        .ppid = 1,
        .argc = 3,
        .args = @splat(9),
        .path = "/memfd:x (deleted)",
    };
    const d = encode(&buf, e);
    const got = decode(d).?;
    try t.expectEqual(Via.memfd, got.via);
    try t.expect(got.unread and !got.cut);
    try t.expectEqual(@as(u32, 7), got.pid);
    try t.expectEqual(@as(u32, 1), got.ppid);
    try t.expectEqual(@as(u32, 3), got.argc);
    try t.expectEqual(e.args, got.args);
    try t.expectEqualStrings(e.path, got.path);
    try t.expect(decode(d[0 .. d.len - 1]) == null);
    try t.expect(decode(d[0 .. fixed_len - 1]) == null);
    var bad = buf;
    bad[0] = 4;
    try t.expect(decode(bad[0..d.len]) == null);
    bad = buf;
    bad[1] = 32; // no flag of LX-10
    try t.expect(decode(bad[0..d.len]) == null);
}

test "a path past the bound is cut and flagged, bytes as given (LX-10, LE-02)" {
    var buf: [detail_max]u8 = undefined;
    var long: [path_max + 5]u8 = @splat(0xff);
    long[0] = '\n';
    const got = decode(encode(&buf, .{ .path = &long })).?;
    try t.expect(got.cut);
    try t.expectEqual(@as(usize, path_max), got.path.len);
    try t.expectEqual(@as(u8, '\n'), got.path[0]);
}

test "two entries under one key compare; under another they do not (LX-03)" {
    const k1: [32]u8 = @splat(1);
    const k2: [32]u8 = @splat(2);
    const d: [32]u8 = @splat(3);
    try t.expectEqual(keyed(&k1, &d), keyed(&k1, &d));
    try t.expect(!std.mem.eql(u8, &keyed(&k1, &d), &keyed(&k2, &d)));
    try t.expect(!std.mem.eql(u8, &keyed(&k1, &d), &d));
}

fn elfHead(et: u16, phnum: u16) [ehdr_len]u8 {
    var h: [ehdr_len]u8 = @splat(0);
    h[0..4].* = "\x7fELF".*;
    h[4] = 2;
    h[5] = 1;
    std.mem.writeInt(u16, h[16..18], et, .little);
    std.mem.writeInt(u64, h[32..40], ehdr_len, .little);
    std.mem.writeInt(u16, h[54..56], phent_len, .little);
    std.mem.writeInt(u16, h[56..58], phnum, .little);
    return h;
}

test "only a position-independent ELF with no interpreter reads as the loader (LX-11)" {
    try t.expect(phdrSpan(&elfHead(et_dyn, 2)) != null);
    try t.expect(phdrSpan(&elfHead(2, 2)) == null); // ET_EXEC
    try t.expect(phdrSpan(&elfHead(et_dyn, phnum_max + 1)) == null);
    try t.expect(phdrSpan(&elfHead(et_dyn, 0)) == null);
    try t.expect(phdrSpan("#!/bin/sh\n") == null);
    var ph: [2 * phent_len]u8 = @splat(0);
    std.mem.writeInt(u32, ph[0..4], 1, .little);
    try t.expect(noInterpreter(&ph));
    std.mem.writeInt(u32, ph[phent_len..][0..4], pt_interp, .little);
    try t.expect(!noInterpreter(&ph));
}

test "a call refused for its hash carries the flag through a round trip (EX-06, LX-10)" {
    var buf: [detail_max]u8 = undefined;
    const e = decode(encode(&buf, .{ .hash = true, .path = "/srv/t/a" })).?;
    try std.testing.expect(e.hash and !e.unread);
    try std.testing.expectEqualStrings("/srv/t/a", e.path);
}

test "a loader call names both paths and the program's hash, cut to fit (EX-08, LX-10)" {
    var buf: [detail_max]u8 = undefined;
    const ld = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
    const sum: [hash_len]u8 = @splat(7);
    const call = Exec{ .via = .loader, .path = ld, .loaded = "/bin/true", .loaded_content = sum };
    const e = decode(encode(&buf, call)).?;
    try std.testing.expectEqualStrings(ld, e.path);
    try std.testing.expectEqualStrings("/bin/true", e.loaded);
    try std.testing.expectEqualSlices(u8, &sum, &e.loaded_content);
    try std.testing.expect(!e.cut and !e.ungranted);
    const long: [path_max]u8 = @splat('a');
    const cut = Exec{ .via = .loader, .path = ld, .loaded = &long, .ungranted = true };
    const c = decode(encode(&buf, cut)).?;
    try std.testing.expect(c.cut and c.ungranted);
    try std.testing.expect(c.path.len + c.loaded.len + loaded_head <= path_max);
}
