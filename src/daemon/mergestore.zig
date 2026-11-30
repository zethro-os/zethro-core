//! The pre images and the record a merge hands the daemon before it applies anything
//! (05-snapshots MV-01 to MV-03): each a sealed memory file `zc` passes by descriptor, stored
//! in the blob store by `zcore-worker blobput` (OV-06, LB-02).

const std = @import("std");
const abi = @import("abi");
const op = @import("mergeop.zig");
const control = @import("control.zig");
const Config = @import("config.zig").Config;
const gw = @import("gatewayreport.zig");
const record = abi.merge_record;
const l = std.os.linux;

const Hex = [2 * abi.entry_hash_len]u8;

/// Stores each pre image `zc` hands over, then the record, which must name only the cell's
/// `write` trees and pre images this merge stored: another blob would give the requester a
/// descriptor to content not theirs on revert. At most one pre image a path the daemon sent.
/// Returns the record's hash; null with `why` the reason to refuse, or empty when the peer closed.
pub fn takeRecord(
    arena: std.mem.Allocator,
    cfg: Config,
    client: l.fd_t,
    trees: []const []const u8,
    paths: usize,
    why: *[]const u8,
) ?[abi.entry_hash_len]u8 {
    const F = struct { pre: []const u8 = "", record: bool = false, refuse: []const u8 = "" };
    var stored_here: std.ArrayListUnmanaged(Hex) = .empty;
    while (true) {
        why.* = "";
        var fd: l.fd_t = -1;
        const f = recvObjFd(arena, client, F, &fd) orelse return null;
        defer if (fd >= 0) {
            _ = l.close(fd);
        };
        why.* = if (f.refuse.len != 0) f.refuse else "merge: a pre image could not be stored";
        if (f.refuse.len != 0) return null;
        if (!f.record and stored_here.items.len == paths) {
            why.* = "merge: more pre images than paths";
            return null;
        }
        const stored = store(arena, cfg, fd) orelse return null;
        const hex = std.fmt.bytesToHex(stored, .lower);
        if (!f.record) {
            why.* = "merge: a pre image is not the content shown";
            if (!std.mem.eql(u8, &hex, f.pre)) return null;
            stored_here.append(arena, hex) catch return null;
            continue;
        }
        why.* = "merge: the record is not valid";
        const bytes = op.readBlob(arena, cfg.state_dir, stored) orelse return null;
        const lines = record.parse(arena, bytes) catch return null;
        why.* = "merge: the record names a tree or pre image it may not";
        for (lines) |ln| {
            if (!op.underWriteTree(ln.tree, trees)) return null;
            const pre = ln.before.kind == .regular;
            if (pre and !storedHere(stored_here.items, ln.before.hash)) return null;
        }
        return stored;
    }
}

/// Stores a sealed memory file as a blob with `zcore-worker blobput` (OV-06, LB-02).
pub fn store(arena: std.mem.Allocator, cfg: Config, fd: l.fd_t) ?[abi.entry_hash_len]u8 {
    if (fd < 0 or !gw.contentFdOk(fd)) return null;
    const root = std.fmt.allocPrintSentinel(arena, "{s}/blobs", .{cfg.state_dir}, 0) catch
        return null;
    var out: [1][abi.entry_hash_len]u8 = undefined;
    if (!gw.blobput(cfg.worker_path, root, &.{fd}, &out)) return null;
    return out[0];
}

fn storedHere(stored: []const Hex, hex: []const u8) bool {
    for (stored) |h| if (std.mem.eql(u8, &h, hex)) return true;
    return false;
}

/// Reads one JSON frame as `recvObj` does, and the descriptor it carries over `SCM_RIGHTS` into
/// `fd` (-1 for none), which arrives with the frame's first byte, read by `recvmsg` (SP-05).
fn recvObjFd(arena: std.mem.Allocator, client: l.fd_t, comptime T: type, fd: *l.fd_t) ?T {
    const hdr = comptime std.mem.alignForward(usize, @sizeOf(l.cmsghdr), l.cmsg_align);
    var len_buf: [4]u8 = undefined;
    var iov = [_]std.posix.iovec{.{ .base = &len_buf, .len = 1 }};
    var cbuf: [hdr + 8]u8 align(@alignOf(l.cmsghdr)) = undefined;
    var msg = l.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &cbuf,
        .controllen = cbuf.len,
        .flags = 0,
    };
    const held = @import("runs.zig").release(); // the runs go on while the client sends (OV-15)
    defer @import("runs.zig").relock(held);
    const rc = l.recvmsg(client, &msg, 0x40000000); // MSG_CMSG_CLOEXEC
    if (l.errno(rc) != .SUCCESS or rc == 0) return null;
    const ch: *const l.cmsghdr = @ptrCast(&cbuf);
    if (msg.controllen >= hdr + @sizeOf(l.fd_t) and ch.level == l.SOL.SOCKET and
        ch.type == l.SCM.RIGHTS)
        @memcpy(std.mem.asBytes(fd), cbuf[hdr..][0..@sizeOf(l.fd_t)]);
    if (control.readExact(client, len_buf[1..]) != .ok) return null;
    const len = abi.wire.frameLen(len_buf);
    if (len == 0 or len > abi.wire.max_frame) return null;
    const body = arena.alloc(u8, len) catch return null;
    if (control.readExact(client, body) != .ok) return null;
    const p = std.json.parseFromSlice(T, arena, body, .{}) catch return null; // SP-02
    return p.value;
}

test "a merge that hands over more pre images than paths is refused with the reason (MV-01)" {
    var pair: [2]l.fd_t = undefined;
    try std.testing.expectEqual(@as(usize, 0), l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &pair));
    defer for (pair) |fd| {
        _ = l.close(fd);
    };
    const m: l.fd_t = @intCast(l.memfd_create("pre", l.MFD.ALLOW_SEALING));
    defer _ = l.close(m);
    try std.testing.expect(control.sendFrameFd(pair[0], "{\"pre\":\"00\"}", m));
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var why: []const u8 = "";
    const cfg: Config = .{ .worker_path = "" }; // never run: refused before any store
    try std.testing.expect(takeRecord(arena.allocator(), cfg, pair[1], &.{}, 0, &why) == null);
    try std.testing.expectEqualStrings("merge: more pre images than paths", why);
}
