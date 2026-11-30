//! The capture manifest (05-snapshots SN-03, SN-08): the canonical, deterministic record of a
//! cell's overlay file state, defined once here so the daemon that writes it and the recovery
//! that reads it agree. A manifest lists, per upper directory (by its index and tree, 02-cells
//! sec. 5), the paths in byte order with the fields of SN-03: kind, permission bits, size,
//! SHA-256 of content for regular files, target for symbolic links and the opaque mark for
//! directories. Owners are not recorded (SN-03). The same file state always encodes to the same
//! bytes, so its SHA-256 is a stable identifier (SN-08); the manifest is itself stored as a blob
//! and named by that hash, and a `file.capture` entry carries the hash in its `content` field.
//!
//! Integers are little endian, like the rest of the wire. Pure: encoding and decoding only, no
//! I/O. A manifest can be large (one entry per changed path), so it is not bounded by the ledger
//! entry's `max_detail`; `encode` grows a caller buffer and `Reader` streams without allocating.

const std = @import("std");

/// The manifest encoding version (the first field of the encoded form).
pub const version: u32 = 1;

/// The SHA-256 of a regular file's content, and the identifier of the manifest itself.
pub const hash_len = 32;

pub const Error = error{ ManifestMalformed, ManifestTooLong };

/// The kinds an overlay upper directory may hold (SN-01). `whiteout` is overlay's deletion
/// marker (a character device 0:0); `opaque_dir` is carried as a flag on a `dir` entry.
pub const Kind = enum(u8) {
    dir = 0,
    regular = 1,
    symlink = 2,
    fifo = 3,
    socket = 4,
    whiteout = 5,
    _, // a number not named here is an unknown kind: `Reader` refuses it before use

    fn known(n: u8) bool {
        const k: Kind = @fromBackingInt(n);
        return std.enums.tagName(Kind, k) != null;
    }
};

/// One recorded path within an upper directory (SN-03). `path` is relative to the upper
/// directory root, in bytes. `mode` is the permission bits only (SN-03 forbids the set-user-ID,
/// set-group-ID and sticky bits). `size` and `hash` are meaningful for a regular file; `link`
/// for a symbolic link; `opaque` for a directory. The unused fields are zero or empty.
pub const Entry = struct {
    path: []const u8,
    kind: Kind,
    opaque_dir: bool = false,
    mode: u16 = 0,
    size: u64 = 0,
    hash: [hash_len]u8 = std.mem.zeroes([hash_len]u8),
    link: []const u8 = "",
};

/// One upper directory's section of the manifest: its index `n` (the overlay's position in the
/// cell's mount list, 02-cells sec. 5), its tree (the path the overlay is mounted at inside the
/// cell, e.g. `/srv/project`), and its entries. The caller sorts `entries` by `path` bytes
/// before encoding (SN-08); `encode` checks the order so a non-canonical manifest is never
/// written.
pub const Section = struct {
    index: u32,
    tree: []const u8,
    entries: []const Entry,
};

/// The SHA-256 of an encoded manifest: its stable identifier (SN-08) and the name of the blob
/// it is stored as (LB-01).
pub fn hash(encoded: []const u8) [hash_len]u8 {
    var out: [hash_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(encoded, &out, .{});
    return out;
}

/// Encodes `sections` into a freshly allocated buffer owned by the caller. Sections are written
/// in the given order (the capture lists them in upper-directory index order); within a section
/// the entries must already be sorted by `path` bytes, which is checked (SN-08), so the same
/// file state always gives the same bytes. A path or link over the length a `u16` holds, or a
/// section whose entries are out of order, is refused rather than written.
pub fn encode(gpa: std.mem.Allocator, sections: []const Section) (Error || std.mem.Allocator.Error)![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(gpa);
    try appendU32(gpa, &out, version);
    try appendU32(gpa, &out, @intCast(sections.len));
    for (sections) |s| {
        try appendU32(gpa, &out, s.index);
        try appendStr(gpa, &out, s.tree);
        try appendU32(gpa, &out, @intCast(s.entries.len));
        var prev: ?[]const u8 = null;
        for (s.entries) |e| {
            if (prev) |p| {
                if (!std.mem.lessThan(u8, p, e.path)) return error.ManifestMalformed;
            }
            prev = e.path;
            try appendEntry(gpa, &out, e);
        }
    }
    return out.toOwnedSlice(gpa);
}

fn appendEntry(gpa: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), e: Entry) (Error || std.mem.Allocator.Error)!void {
    try appendStr(gpa, out, e.path);
    try out.append(gpa, @backingInt(e.kind));
    try out.append(gpa, @intFromBool(e.opaque_dir));
    try appendU16(gpa, out, e.mode & 0o777);
    try appendU64(gpa, out, e.size);
    try out.appendSlice(gpa, &e.hash);
    try appendStr(gpa, out, e.link);
}

fn appendStr(gpa: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), s: []const u8) (Error || std.mem.Allocator.Error)!void {
    if (s.len > std.math.maxInt(u16)) return error.ManifestTooLong;
    try appendU16(gpa, out, @intCast(s.len));
    try out.appendSlice(gpa, s);
}

fn appendU16(gpa: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), v: u16) std.mem.Allocator.Error!void {
    var b: [2]u8 = undefined;
    std.mem.writeInt(u16, &b, v, .little);
    try out.appendSlice(gpa, &b);
}

fn appendU32(gpa: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), v: u32) std.mem.Allocator.Error!void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .little);
    try out.appendSlice(gpa, &b);
}

fn appendU64(gpa: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), v: u64) std.mem.Allocator.Error!void {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, v, .little);
    try out.appendSlice(gpa, &b);
}

/// A reader over an encoded manifest: it yields every entry of every section in turn, carrying
/// the section's index and tree with each. It borrows `bytes` and allocates nothing, so recovery
/// can stream a large manifest. Every read is bounds-checked; a truncated or malformed manifest
/// stops the iteration with `error.ManifestMalformed` (SC-01). Construct with `init`, then call
/// `next` until it returns null.
pub const Reader = struct {
    bytes: []const u8,
    off: usize,
    sections_left: u32,
    /// The current section, valid once `next` has entered one.
    section_index: u32 = 0,
    tree: []const u8 = "",
    entries_left: u32 = 0,

    /// One yielded path: its section's index and tree, and the path's recorded fields.
    pub const Item = struct {
        section_index: u32,
        tree: []const u8,
        entry: Entry,
    };

    /// Validates the header and positions at the first section. Fails if the version is unknown
    /// or the header is truncated.
    pub fn init(bytes: []const u8) Error!Reader {
        var r = Reader{ .bytes = bytes, .off = 0, .sections_left = 0 };
        if (try r.takeU32() != version) return error.ManifestMalformed;
        r.sections_left = try r.takeU32();
        return r;
    }

    /// The next entry, or null at the end. Advances across section boundaries, reading each
    /// section header as its entries are exhausted.
    pub fn next(r: *Reader) Error!?Item {
        while (r.entries_left == 0) {
            if (r.sections_left == 0) {
                if (r.off != r.bytes.len) return error.ManifestMalformed; // trailing bytes
                return null;
            }
            r.sections_left -= 1;
            r.section_index = try r.takeU32();
            r.tree = try r.takeStr();
            r.entries_left = try r.takeU32();
        }
        r.entries_left -= 1;
        const entry = try r.takeEntry();
        return .{ .section_index = r.section_index, .tree = r.tree, .entry = entry };
    }

    fn takeEntry(r: *Reader) Error!Entry {
        const path = try r.takeStr();
        const kind_n = try r.takeU8();
        if (!Kind.known(kind_n)) return error.ManifestMalformed;
        const opaque_dir = try r.takeU8() != 0;
        const mode = try r.takeU16();
        const size = try r.takeU64();
        const h = try r.takeHash();
        const link = try r.takeStr();
        return .{
            .path = path,
            .kind = @fromBackingInt(@intCast(kind_n)),
            .opaque_dir = opaque_dir,
            .mode = mode,
            .size = size,
            .hash = h,
            .link = link,
        };
    }

    fn takeStr(r: *Reader) Error![]const u8 {
        const n = try r.takeU16();
        if (r.off + n > r.bytes.len) return error.ManifestMalformed;
        const s = r.bytes[r.off .. r.off + n];
        r.off += n;
        return s;
    }

    fn takeHash(r: *Reader) Error![hash_len]u8 {
        if (r.off + hash_len > r.bytes.len) return error.ManifestMalformed;
        var out: [hash_len]u8 = undefined;
        @memcpy(&out, r.bytes[r.off .. r.off + hash_len]);
        r.off += hash_len;
        return out;
    }

    fn takeU8(r: *Reader) Error!u8 {
        if (r.off + 1 > r.bytes.len) return error.ManifestMalformed;
        const v = r.bytes[r.off];
        r.off += 1;
        return v;
    }

    fn takeU16(r: *Reader) Error!u16 {
        if (r.off + 2 > r.bytes.len) return error.ManifestMalformed;
        const v = std.mem.readInt(u16, r.bytes[r.off..][0..2], .little);
        r.off += 2;
        return v;
    }

    fn takeU32(r: *Reader) Error!u32 {
        if (r.off + 4 > r.bytes.len) return error.ManifestMalformed;
        const v = std.mem.readInt(u32, r.bytes[r.off..][0..4], .little);
        r.off += 4;
        return v;
    }

    fn takeU64(r: *Reader) Error!u64 {
        if (r.off + 8 > r.bytes.len) return error.ManifestMalformed;
        const v = std.mem.readInt(u64, r.bytes[r.off..][0..8], .little);
        r.off += 8;
        return v;
    }
};

// --- Tests ------------------------------------------------------------------------------

const testing = std.testing;

fn fillHash(seed: u8) [hash_len]u8 {
    var h: [hash_len]u8 = undefined;
    for (&h, 0..) |*b, i| b.* = seed +% @as(u8, @intCast(i));
    return h;
}

test "a manifest round-trips its sections and entries" {
    const s0 = [_]Entry{
        .{ .path = "a.txt", .kind = .regular, .mode = 0o644, .size = 3, .hash = fillHash(1) },
        .{ .path = "d", .kind = .dir, .opaque_dir = true, .mode = 0o755 },
        .{ .path = "d/link", .kind = .symlink, .link = "a.txt" },
    };
    const s1 = [_]Entry{
        .{ .path = "gone", .kind = .whiteout },
    };
    const sections = [_]Section{
        .{ .index = 0, .tree = "/srv/project", .entries = &s0 },
        .{ .index = 1, .tree = "/tmp", .entries = &s1 },
    };
    const enc = try encode(testing.allocator, &sections);
    defer testing.allocator.free(enc);

    var r = try Reader.init(enc);
    const it0 = (try r.next()).?;
    try testing.expectEqual(@as(u32, 0), it0.section_index);
    try testing.expectEqualStrings("/srv/project", it0.tree);
    try testing.expectEqual(Kind.regular, it0.entry.kind);
    try testing.expectEqualStrings("a.txt", it0.entry.path);
    try testing.expectEqual(@as(u64, 3), it0.entry.size);
    try testing.expectEqualSlices(u8, &fillHash(1), &it0.entry.hash);

    const it1 = (try r.next()).?;
    try testing.expectEqual(Kind.dir, it1.entry.kind);
    try testing.expect(it1.entry.opaque_dir);

    const it2 = (try r.next()).?;
    try testing.expectEqual(Kind.symlink, it2.entry.kind);
    try testing.expectEqualStrings("a.txt", it2.entry.link);

    const it3 = (try r.next()).?;
    try testing.expectEqual(@as(u32, 1), it3.section_index);
    try testing.expectEqualStrings("/tmp", it3.tree);
    try testing.expectEqual(Kind.whiteout, it3.entry.kind);

    try testing.expectEqual(@as(?Reader.Item, null), try r.next());
}

test "the same file state always encodes to the same bytes and hash (SN-08)" {
    const entries = [_]Entry{
        .{ .path = "a", .kind = .regular, .mode = 0o600, .size = 1, .hash = fillHash(7) },
        .{ .path = "b", .kind = .regular, .mode = 0o600, .size = 2, .hash = fillHash(9) },
    };
    const sections = [_]Section{.{ .index = 0, .tree = "/x", .entries = &entries }};
    const a = try encode(testing.allocator, &sections);
    defer testing.allocator.free(a);
    const b = try encode(testing.allocator, &sections);
    defer testing.allocator.free(b);
    try testing.expectEqualSlices(u8, a, b);
    try testing.expectEqualSlices(u8, &hash(a), &hash(b));
}

test "encode refuses entries out of byte order (SN-08)" {
    const entries = [_]Entry{
        .{ .path = "b", .kind = .regular },
        .{ .path = "a", .kind = .regular },
    };
    const sections = [_]Section{.{ .index = 0, .tree = "/x", .entries = &entries }};
    try testing.expectError(error.ManifestMalformed, encode(testing.allocator, &sections));
}

test "the permission bits are masked to 0o777 (SN-03 drops suid, sgid, sticky)" {
    const entries = [_]Entry{.{ .path = "a", .kind = .regular, .mode = 0o7755 }};
    const sections = [_]Section{.{ .index = 0, .tree = "/x", .entries = &entries }};
    const enc = try encode(testing.allocator, &sections);
    defer testing.allocator.free(enc);
    var r = try Reader.init(enc);
    const it = (try r.next()).?;
    try testing.expectEqual(@as(u16, 0o755), it.entry.mode);
}

test "the reader rejects a truncated manifest" {
    const entries = [_]Entry{.{ .path = "a", .kind = .regular, .size = 1, .hash = fillHash(1) }};
    const sections = [_]Section{.{ .index = 0, .tree = "/x", .entries = &entries }};
    const enc = try encode(testing.allocator, &sections);
    defer testing.allocator.free(enc);
    // Any prefix short of the whole is malformed: either a field read runs past the end, or
    // the trailing-bytes check at the end fails.
    var r = try Reader.init(enc[0 .. enc.len - 1]);
    try testing.expectError(error.ManifestMalformed, drain(&r));
}

test "the reader rejects an unknown kind and a bad version" {
    const entries = [_]Entry{.{ .path = "a", .kind = .regular }};
    const sections = [_]Section{.{ .index = 0, .tree = "/x", .entries = &entries }};
    const enc = try encode(testing.allocator, &sections);
    defer testing.allocator.free(enc);
    // The kind byte sits after the version (4), section count (4), index (4), tree len (2),
    // tree ("/x", 2), entry count (4), path len (2), path ("a", 1) = 23.
    var bad_kind = try testing.allocator.dupe(u8, enc);
    defer testing.allocator.free(bad_kind);
    bad_kind[23] = 200;
    var r1 = try Reader.init(bad_kind);
    try testing.expectError(error.ManifestMalformed, drain(&r1));
    // A wrong version is refused at init.
    var bad_ver = try testing.allocator.dupe(u8, enc);
    defer testing.allocator.free(bad_ver);
    bad_ver[0] = 2;
    try testing.expectError(error.ManifestMalformed, Reader.init(bad_ver));
}

fn drain(r: *Reader) Error!void {
    while (try r.next()) |_| {}
}
