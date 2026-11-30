//! `zcore-worker blobput <blobs_root> <n>`: stores a model call's request and response bodies, or
//! a merge's pre image or record (05-snapshots MV-01), as blobs (08-models ML-02, 04-ledger
//! LB-01). The daemon writes no blob itself (OV-06), so for a profile that sets
//! `record_model_content` it runs this short-lived mode with the two sealed memory files the
//! gateway attached to its report on descriptors 3 and 4 (`n` 2; a merge's one, 1). Each is staged
//! through the blob store (temporary, sync, hash read back, rename), and the two blob names are
//! printed as one line, `<64 hex> <64 hex>` (one name for one file); the daemon checks they equal
//! the entry's hashes. The mode raises no capability: the store is the daemon user's own
//! directory.

const std = @import("std");
const abi = @import("abi");
const blobs = @import("blobs.zig");
const l = std.os.linux;

pub fn run(arena: std.mem.Allocator, args: []const [:0]const u8) !void {
    if (args.len != 4 or args[2].len == 0 or args[2][0] != '/') return error.Usage;
    const n: usize = if (std.mem.eql(
        u8,
        args[3],
        "1",
    )) 1 else if (std.mem.eql(u8, args[3], "2")) 2 else return error.Usage;
    var store = blobs.Store.init(args[2]);
    var line: [2 * (2 * blobs.hash_len) + 2]u8 = undefined;
    for (([_]l.fd_t{ 3, 4 })[0..n], 0..) |fd, i| {
        const h = try putFrom(&store, arena, fd);
        var hex: [2 * blobs.hash_len]u8 = undefined;
        abi.blob.hexLower(h, &hex);
        const off = i * (hex.len + 1);
        @memcpy(line[off .. off + hex.len], &hex);
        line[off + hex.len] = if (i + 1 < n) ' ' else '\n';
    }
    const used = n * (2 * blobs.hash_len + 1);
    var off: usize = 0;
    while (off < used) {
        const w = l.write(1, line[off..].ptr, used - off);
        if (l.errno(w) != .SUCCESS or w == 0) return error.Io;
        off += w;
    }
}

/// Stores the whole of `fd` as a blob: the gateway wrote the memory file and left its offset at
/// the end (the offset is shared through the passed descriptor), so it is rewound first.
/// Only a memory file sealed against every change and within the 32 MiB body bound is read (the
/// daemon checks the same before it runs this mode).
fn putFrom(store: *blobs.Store, gpa: std.mem.Allocator, fd: l.fd_t) ![blobs.hash_len]u8 {
    const all = 0x1 | 0x2 | 0x4 | 0x8; // F_SEAL_SEAL | SHRINK | GROW | WRITE
    const seals = l.fcntl(fd, 1034, 0); // F_GET_SEALS
    if (l.errno(seals) != .SUCCESS or seals & all != all) return error.NotSealed;
    const end = l.lseek(fd, 0, std.posix.SEEK.END);
    if (l.errno(end) != .SUCCESS or end > 32 * 1024 * 1024) return error.NotSealed;
    if (l.errno(l.lseek(fd, 0, std.posix.SEEK.SET)) != .SUCCESS) return error.Io;
    return store.putFd(gpa, fd);
}

test "blobput stores a file its writer left at its end, under the hash of all its bytes" {
    const t = std.testing;
    var dbuf: [64]u8 = undefined;
    const root = try std.fmt.bufPrintSentinel(&dbuf, "/tmp/zc-blobput-{d}", .{l.getpid()}, 0);
    _ = l.mkdir(root.ptr, 0o700);
    var store = blobs.Store.init(root);
    const m = l.memfd_create("t", l.MFD.ALLOW_SEALING);
    const fd: l.fd_t = @intCast(m);
    defer _ = l.close(fd);
    _ = l.write(fd, "body", 4); // the offset is now at the end, as the gateway leaves it
    try t.expectError(error.NotSealed, putFrom(&store, t.allocator, fd)); // only a sealed file
    _ = l.fcntl(fd, 1033, 0x1 | 0x2 | 0x4 | 0x8); // F_ADD_SEALS: SEAL, SHRINK, GROW, WRITE
    const h = try putFrom(&store, t.allocator, fd);
    var want: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("body", &want, .{});
    try t.expectEqualSlices(u8, &want, &h); // the blob name is the entry's hash (LB-01)
    try t.expect(store.has(h));
}
