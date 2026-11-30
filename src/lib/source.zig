//! Where `zc` reads a cell's stream and blobs from (10-interfaces CM-12): the daemon socket as
//! the caller, by `ledger.read`, `snap.read` and `blob.read`, or a copied ledger's files offline
//! (`--ledger-dir`, `--blobs-dir`). Either way every blob is checked against its hash before use,
//! so the daemon is trusted for availability, not for content.

const std = @import("std");
const abi = @import("abi");
const client = @import("client.zig");
const l = std.os.linux;

/// The blob store a copied ledger is read with when `--blobs-dir` is not given (LB-01).
pub const default_blobs_dir = "/var/lib/zcore/blobs";

pub const Error = error{ NoCapture, BadManifest, Blob, Io, Walk } || client.Error;

pub const Source = union(enum) {
    files: struct { ledger_dir: []const u8, blobs_dir: []const u8 },
    daemon: []const u8, // the socket
};

/// Calls `cb(ctx, entry)` for each entry of cell `id`'s stream in `seq` order; the entry's
/// `detail` is valid only during the call. A daemon refusal is `error.Refused`, its code and
/// detail in `refusal`.
pub fn entries(src: Source, gpa: std.mem.Allocator, id: u64, refusal: *client.Refusal, ctx: anytype, comptime cb: fn (@TypeOf(ctx), abi.LedgerEntry) anyerror!void) anyerror!void {
    switch (src) {
        .files => |f| {
            var seg: u32 = 0;
            while (readSeg(gpa, f.ledger_dir, id, seg)) |bytes| : (seg += 1) {
                defer gpa.free(bytes);
                var off: usize = 0;
                while (off + abi.entry_header_len <= bytes.len) {
                    const length = std.mem.readInt(u32, bytes[off + 4 ..][0..4], .little);
                    if (length < abi.entry_header_len or length > abi.entry_max or off + length > bytes.len) break;
                    const e = abi.decodeEntry(bytes[off .. off + length]) catch break;
                    off += length;
                    try cb(ctx, e);
                }
            }
        },
        .daemon => |sock| {
            var from: u64 = 0;
            while (true) {
                const Page = struct { entries: []const []const u8, next: u64 };
                const req = .{ .v = abi.wire.version, .id = @as(u64, 2), .op = "ledger.read", .cell = id, .from = from, .max = @as(u32, 16) };
                const page = try client.ask(Page, gpa, sock, req, refusal);
                for (page.entries) |h| {
                    const raw = try gpa.alloc(u8, h.len / 2);
                    defer gpa.free(raw);
                    try cb(ctx, abi.decodeEntry(std.fmt.hexToBytes(raw, h) catch return error.Protocol) catch return error.Protocol);
                }
                if (page.entries.len == 0 or page.next <= from) return;
                from = page.next;
            }
        },
    }
}

/// Blob `h` whole, checked against its hash: the manifest `snapshot` itself when `h` is it, else
/// a content blob it lists; `snapshot` must be named by cell `id`'s stream for the daemon.
pub fn blob(src: Source, gpa: std.mem.Allocator, id: u64, snapshot: [abi.entry_hash_len]u8, h: [abi.entry_hash_len]u8, refusal: *client.Refusal) Error![]u8 {
    const bytes = switch (src) {
        .files => |f| try readBlob(gpa, f.blobs_dir, h),
        .daemon => |sock| try pages(gpa, sock, id, snapshot, h, refusal),
    };
    var got: [abi.entry_hash_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &got, .{});
    if (!std.mem.eql(u8, &got, &h)) return error.Blob;
    return bytes;
}

/// A blob by pages of `snap.read` (the manifest) or `blob.read` (a content blob it lists).
fn pages(gpa: std.mem.Allocator, sock: []const u8, id: u64, snapshot: [abi.entry_hash_len]u8, h: [abi.entry_hash_len]u8, refusal: *client.Refusal) Error![]u8 {
    var snap_hex: [2 * abi.entry_hash_len]u8 = undefined;
    var blob_hex: [2 * abi.entry_hash_len]u8 = undefined;
    _ = std.fmt.bufPrint(&snap_hex, "{x}", .{snapshot}) catch unreachable; // 32 bytes, 64 digits
    _ = std.fmt.bufPrint(&blob_hex, "{x}", .{h}) catch unreachable;
    const is_manifest = std.mem.eql(u8, &snapshot, &h);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    while (true) {
        const Page = struct { bytes: []const u8, next: u64 };
        const req = .{ .v = abi.wire.version, .id = @as(u64, 2), .op = if (is_manifest) "snap.read" else "blob.read", .cell = id, .snapshot = &snap_hex, .blob = &blob_hex, .from = @as(u64, out.items.len), .max = @as(u32, 65536) };
        const page = try client.ask(Page, gpa, sock, req, refusal);
        if (page.bytes.len == 0) return out.items;
        const raw = try out.addManyAsSlice(gpa, page.bytes.len / 2);
        _ = std.fmt.hexToBytes(raw, page.bytes) catch return error.Protocol;
    }
}

/// `<blobs_dir>/<2 hex>/<64 hex>` (LB-01) whole, no link followed.
fn readBlob(gpa: std.mem.Allocator, blobs_dir: []const u8, h: [abi.entry_hash_len]u8) Error![]u8 {
    var rel: [abi.blob.rel_path_len]u8 = undefined;
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pbuf, "{s}/{s}", .{ blobs_dir, abi.blob.relPath(h, &rel) }, 0) catch return error.Io;
    return readFile(gpa, path) orelse error.Blob;
}

/// `<ledger_dir>/cells/<id>/<seg>.seg` whole, or null past the last segment.
fn readSeg(gpa: std.mem.Allocator, ledger_dir: []const u8, id: u64, seg: u32) ?[]u8 {
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pbuf, "{s}/cells/{d}/{d}.seg", .{ ledger_dir, id, seg }, 0) catch return null;
    return readFile(gpa, path);
}

/// A whole file, no link followed, or null.
pub fn readFile(gpa: std.mem.Allocator, path: [:0]const u8) ?[]u8 {
    const of = l.open(path.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (l.errno(of) != .SUCCESS) return null;
    const fd: l.fd_t = @intCast(of);
    defer _ = l.close(fd);
    const end = l.lseek(fd, 0, l.SEEK.END);
    if (l.errno(end) != .SUCCESS) return null;
    const buf = gpa.alloc(u8, @intCast(end)) catch return null;
    var off: usize = 0;
    while (off < buf.len) {
        const n = l.pread(fd, buf[off..].ptr, buf.len - off, @intCast(off));
        const e = l.errno(n);
        if (e == .INTR) continue;
        if (e != .SUCCESS or n == 0) {
            gpa.free(buf);
            return null;
        }
        off += n;
    }
    return buf;
}
