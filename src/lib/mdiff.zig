//! Comparing two points of a cell's history (05-snapshots sec. 8, DF-01, DF-03; R-LED-07). Each
//! point is a manifest (a snapshot identifier or a capture `seq`, resolved by `recover`); this
//! lists, per path in byte order, whether it was added, removed, modified or changed kind between
//! the two, with both content hashes. It reads the manifests only (blobs the caller already read),
//! so it works on an ended cell (DF-03). Output is escaped by the caller on print (SC-04). The
//! unified-content diff of text blobs (DF-02) is a later addition; this is the structural diff.

const std = @import("std");
const abi = @import("abi");
const recover = @import("recover.zig");
const source = @import("source.zig");
const Refusal = @import("client.zig").Refusal;

pub const Error = error{BadManifest} || std.mem.Allocator.Error;

/// Resolves both points of cell `id` to manifests (a snapshot id or a capture `seq`, `recover`),
/// reads them from `src` (CM-12), and returns the structural diff (DF-01, DF-03). Allocates in
/// `gpa` (an arena; `zc` frees it on exit).
pub fn diffPoints(src: source.Source, gpa: std.mem.Allocator, id: u64, a_spec: []const u8, b_spec: []const u8, refusal: *Refusal) anyerror![]Change {
    const ah = try recover.resolvePoint(src, gpa, id, a_spec, refusal);
    const bh = try recover.resolvePoint(src, gpa, id, b_spec, refusal);
    return diff(gpa, try source.blob(src, gpa, id, ah, ah, refusal), try source.blob(src, gpa, id, bh, bh, refusal));
}

pub const ChangeKind = enum { added, removed, modified, kind_changed };

/// One path that differs between the two points. `a`/`b` are its kind and content hash on each
/// side (hashes are zero for a non-regular entry); for `added` only `b` is set, for `removed` only
/// `a`.
pub const Change = struct {
    path: []const u8,
    change: ChangeKind,
    a_kind: abi.ManifestKind = .regular,
    b_kind: abi.ManifestKind = .regular,
    a_hash: [abi.entry_hash_len]u8 = std.mem.zeroes([abi.entry_hash_len]u8),
    b_hash: [abi.entry_hash_len]u8 = std.mem.zeroes([abi.entry_hash_len]u8),
};

const Side = struct {
    display: []const u8, // tree + "/" + path, for the listing
    kind: abi.ManifestKind,
    hash: [abi.entry_hash_len]u8,
    mode: u16,
    opaque_dir: bool,
    link: []const u8,
};

/// Whether two sides of the same path record the same file state: the kind, and every field the
/// manifest records for that kind (DF-01). A regular file compares by content hash and mode; a
/// symbolic link by its target; a directory by its opaque mark; others by kind and mode. So a
/// chmod, a symlink retarget or an opaque-flag flip -- each of which changes the snapshot id -- is
/// reported as modified, not missed.
fn sameState(x: Side, y: Side) bool {
    if (x.kind != y.kind or x.mode != y.mode) return false;
    return switch (x.kind) {
        .regular => std.mem.eql(u8, &x.hash, &y.hash),
        .symlink => std.mem.eql(u8, x.link, y.link),
        .dir => x.opaque_dir == y.opaque_dir,
        else => true,
    };
}

/// Compares manifests `a_bytes` and `b_bytes` and returns the changed paths in byte order. The
/// full path of an entry is its section tree joined with the entry path, so the same file under
/// the same upper directory compares across the two points. Allocates the result and the path
/// strings in `gpa`; the caller passes an arena and frees everything at once (`zc` does).
pub fn diff(gpa: std.mem.Allocator, a_bytes: []const u8, b_bytes: []const u8) Error![]Change {
    var a = std.StringArrayHashMapUnmanaged(Side){};
    defer a.deinit(gpa);
    var b = std.StringArrayHashMapUnmanaged(Side){};
    defer b.deinit(gpa);
    try load(gpa, a_bytes, &a);
    try load(gpa, b_bytes, &b);

    var out: std.ArrayListUnmanaged(Change) = .empty;
    // Removed, modified or kind-changed: every path in A, checked against B.
    for (a.keys(), a.values()) |key, sa| {
        if (b.get(key)) |sb| {
            if (sa.kind != sb.kind)
                try out.append(gpa, .{ .path = sa.display, .change = .kind_changed, .a_kind = sa.kind, .b_kind = sb.kind, .a_hash = sa.hash, .b_hash = sb.hash })
            else if (!sameState(sa, sb))
                try out.append(gpa, .{ .path = sa.display, .change = .modified, .a_kind = sa.kind, .b_kind = sb.kind, .a_hash = sa.hash, .b_hash = sb.hash });
        } else {
            try out.append(gpa, .{ .path = sa.display, .change = .removed, .a_kind = sa.kind, .a_hash = sa.hash });
        }
    }
    // Added: paths in B not in A.
    for (b.keys(), b.values()) |key, sb| {
        if (a.get(key) == null)
            try out.append(gpa, .{ .path = sb.display, .change = .added, .b_kind = sb.kind, .b_hash = sb.hash });
    }
    std.mem.sort(Change, out.items, {}, lessByPath);
    return out.items;
}

fn lessByPath(_: void, x: Change, y: Change) bool {
    return std.mem.lessThan(u8, x.path, y.path);
}

/// Loads a manifest into a map keyed by the section index and entry path -- the stable identity
/// of a file across the two points -- so a nested overlay tree cannot alias a sibling's path
/// (the display path `tree/path` can repeat across sections, the key cannot). The value records
/// every field the manifest holds, for the full comparison in `sameState`.
fn load(gpa: std.mem.Allocator, bytes: []const u8, map: *std.StringArrayHashMapUnmanaged(Side)) Error!void {
    var reader = abi.manifest.Reader.init(bytes) catch return error.BadManifest;
    while (reader.next() catch return error.BadManifest) |item| {
        const e = item.entry;
        const key = try std.fmt.allocPrint(gpa, "{d}\x00{s}", .{ item.section_index, e.path });
        const display = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ item.tree, e.path });
        try map.put(gpa, key, .{ .display = display, .kind = e.kind, .hash = e.hash, .mode = e.mode, .opaque_dir = e.opaque_dir, .link = e.link });
    }
}

/// The one-character mark for a change, for a listing: `+` added, `-` removed, `M` modified,
/// `T` kind changed (DF-01).
pub fn mark(c: ChangeKind) u8 {
    return switch (c) {
        .added => '+',
        .removed => '-',
        .modified => 'M',
        .kind_changed => 'T',
    };
}

// --- Tests ------------------------------------------------------------------------------

test "diff reports added, removed, modified and kind changes (DF-01)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();
    const h1: [abi.entry_hash_len]u8 = @splat(1);
    const h2: [abi.entry_hash_len]u8 = @splat(2);
    // Entries sorted by path (byte order), as a manifest requires (SN-08).
    const a_sections = [_]abi.ManifestSection{.{ .index = 0, .tree = "/t", .entries = &[_]abi.ManifestEntry{
        .{ .path = "gone", .kind = .regular, .hash = h1 },
        .{ .path = "keep", .kind = .regular, .hash = h1 },
        .{ .path = "mod", .kind = .regular, .hash = h1 },
    } }};
    const b_sections = [_]abi.ManifestSection{.{ .index = 0, .tree = "/t", .entries = &[_]abi.ManifestEntry{
        .{ .path = "keep", .kind = .regular, .hash = h1 },
        .{ .path = "mod", .kind = .regular, .hash = h2 },
        .{ .path = "new", .kind = .regular, .hash = h2 },
    } }};
    const ab = try abi.encodeManifest(gpa, &a_sections);
    const bb = try abi.encodeManifest(gpa, &b_sections);
    const changes = try diff(gpa, ab, bb);
    try std.testing.expectEqual(@as(usize, 3), changes.len); // gone, mod, new (keep unchanged)
    // Sorted by path: /t/gone (removed), /t/mod (modified), /t/new (added).
    try std.testing.expectEqualStrings("/t/gone", changes[0].path);
    try std.testing.expectEqual(ChangeKind.removed, changes[0].change);
    try std.testing.expectEqualStrings("/t/mod", changes[1].path);
    try std.testing.expectEqual(ChangeKind.modified, changes[1].change);
    try std.testing.expectEqualStrings("/t/new", changes[2].path);
    try std.testing.expectEqual(ChangeKind.added, changes[2].change);
}

test "diff detects a symlink retarget and a mode change, not only content (DF-01)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();
    const h: [abi.entry_hash_len]u8 = @splat(7);
    const a_sections = [_]abi.ManifestSection{.{ .index = 0, .tree = "/t", .entries = &[_]abi.ManifestEntry{
        .{ .path = "link", .kind = .symlink, .link = "x" },
        .{ .path = "reg", .kind = .regular, .hash = h, .mode = 0o644 },
    } }};
    const b_sections = [_]abi.ManifestSection{.{
        .index = 0,
        .tree = "/t",
        .entries = &[_]abi.ManifestEntry{
            .{ .path = "link", .kind = .symlink, .link = "y" }, // retargeted (same zero hash)
            .{ .path = "reg", .kind = .regular, .hash = h, .mode = 0o755 }, // chmod (same content hash)
        },
    }};
    const ab = try abi.encodeManifest(gpa, &a_sections);
    const bb = try abi.encodeManifest(gpa, &b_sections);
    const changes = try diff(gpa, ab, bb);
    try std.testing.expectEqual(@as(usize, 2), changes.len);
    try std.testing.expectEqualStrings("/t/link", changes[0].path);
    try std.testing.expectEqual(ChangeKind.modified, changes[0].change);
    try std.testing.expectEqualStrings("/t/reg", changes[1].path);
    try std.testing.expectEqual(ChangeKind.modified, changes[1].change);
}
