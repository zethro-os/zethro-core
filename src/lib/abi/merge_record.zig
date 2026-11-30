//! The record of a merge and of a revert (04-ledger LB-05; 05-snapshots MV-02, MV-11): one JSON
//! object a line, a line a path in the order applied, each path's state before and after. The
//! merge's entry names it in its detail; a revert reads it back to restore the host. Pure.

const std = @import("std");

pub const Kind = enum { absent, regular, symlink, dir };

/// A host object's state: `hash` the content's SHA-256 in hex for a regular file, `link` the
/// target of a symbolic link, `mode` the permission bits.
pub const State = struct {
    kind: Kind = .absent,
    mode: u16 = 0,
    hash: []const u8 = "",
    link: []const u8 = "",
};

pub const Line = struct { tree: []const u8, rel: []const u8, before: State, after: State };

pub const Error = error{BadRecord} || std.mem.Allocator.Error;

/// A record holds at most this many paths, and its blob at most 32 MiB (`blobput`'s bound).
pub const max_lines = 65536;

pub const detail_len = "approved record=".len + 64;

pub fn encode(gpa: std.mem.Allocator, lines: []const Line) Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    for (lines) |ln| {
        std.json.Stringify.value(ln, .{}, &out.writer) catch return error.OutOfMemory;
        out.writer.writeByte('\n') catch return error.OutOfMemory;
    }
    return out.toOwnedSlice();
}

/// Parses and validates a record (SC-01): every line a known shape, the tree absolute, the path
/// relative without `.` or `..`, a regular file's hash 64 hex, a link's target present, no mode
/// bit above the permission bits (MG-06).
pub fn parse(arena: std.mem.Allocator, bytes: []const u8) Error![]Line {
    var out: std.ArrayListUnmanaged(Line) = .empty;
    var it = std.mem.splitScalar(u8, bytes, '\n');
    while (it.next()) |text| {
        if (text.len == 0) continue;
        if (out.items.len == max_lines) return error.BadRecord;
        const ln = std.json.parseFromSliceLeaky(
            Line,
            arena,
            text,
            .{ .allocate = .alloc_always },
        ) catch return error.BadRecord;
        if (!valid(ln)) return error.BadRecord;
        try out.append(arena, ln);
    }
    return out.items; // empty for a merge that applies no path
}

/// Whether a line is one a record may hold (SC-01), as `parse` checks each.
/// No merge leaves a path absent (MV-16), so no line's after state is.
pub fn valid(ln: Line) bool {
    if (ln.after.kind == .absent) return false;
    return validPath(ln.tree, ln.rel) and validState(ln.before) and validState(ln.after);
}

fn validPath(
    tree: []const u8,
    rel: []const u8,
) bool {
    if (tree.len == 0 or tree[0] != '/' or rel.len == 0 or rel[0] == '/') return false;
    if (tree.len + rel.len >= std.fs.max_path_bytes) return false;
    if (std.mem.indexOfScalar(u8, tree, 0) != null or
        std.mem.indexOfScalar(u8, rel, 0) != null) return false;
    var c = std.mem.splitScalar(u8, rel, '/');
    while (c.next()) |name| {
        if (name.len == 0 or std.mem.eql(u8, name, ".") or
            std.mem.eql(u8, name, "..")) return false;
    }
    return true;
}

fn validState(s: State) bool {
    if (s.mode & ~@as(u16, 0o777) != 0 or
        std.mem.indexOfScalar(u8, s.link, 0) != null) return false;
    return switch (s.kind) {
        .absent, .dir => true,
        .regular => s.hash.len == 64 and isHex(s.hash),
        .symlink => s.link.len > 0 and s.link.len < std.fs.max_path_bytes,
    };
}

pub fn isHex(s: []const u8) bool {
    for (s) |ch| if (!std.ascii.isDigit(ch) and (ch < 'a' or ch > 'f')) return false;
    return true;
}

/// The record a `merge.approve` or `merge.revert` detail names, `record=<64 hex>` at its end; null
/// for a detail without one, as a 0.9.0 approval's (LB-05).
pub fn detailRecord(detail: []const u8) ?[32]u8 {
    const i = std.mem.indexOf(u8, detail, "record=") orelse return null;
    const hex = detail[i + "record=".len ..];
    if (hex.len != 64 or !isHex(hex)) return null;
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return null;
    return out;
}

/// The detail of a `merge.approve` that names its record (LB-05).
pub fn approveDetail(record: [32]u8, buf: *[detail_len]u8) []const u8 {
    return std.fmt.bufPrint(
        buf,
        "approved record={s}",
        .{&std.fmt.bytesToHex(record, .lower)},
    ) catch unreachable;
}
