//! The host reads of a merge and its revert (05-snapshots MV-01, MV-05): the state of a host
//! object and its pre image, taken beneath a tree without following a link (MG-04).

const std = @import("std");
const l = std.os.linux;
const host = @import("mergehost.zig");
const t = std.testing;

test "a host object's state and its pre image, a sealed copy of its bytes (MV-01)" {
    var dbuf: [64]u8 = undefined;
    const root = try std.fmt.bufPrintSentinel(&dbuf, "/tmp/zc-mergehost-{d}", .{l.getpid()}, 0);
    _ = l.mkdir(root.ptr, 0o700);
    var fb: [96]u8 = undefined;
    const f = try std.fmt.bufPrintSentinel(&fb, "{s}/f", .{root}, 0);
    const fd: l.fd_t = @intCast(l.open(
        f.ptr,
        .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true },
        0o640,
    ));
    _ = l.write(fd, "bytes", 5);
    _ = l.close(fd);
    _ = l.fchmodat(l.AT.FDCWD, f.ptr, 0o640);
    var lb: [96]u8 = undefined;
    _ = l.symlink("f", (try std.fmt.bufPrintSentinel(&lb, "{s}/s", .{root}, 0)).ptr);

    const s = host.state(root, "f");
    try t.expectEqual(host.Kind.regular, s.kind);
    try t.expectEqual(@as(u16, 0o640), s.mode);
    var want: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("bytes", &want, .{});
    try t.expectEqualSlices(u8, &want, &s.hash);
    const ls = host.state(root, "s");
    try t.expectEqual(host.Kind.symlink, ls.kind);
    try t.expectEqualStrings("f", ls.link());
    try t.expectEqual(host.Kind.absent, host.state(root, "none").kind);

    const m = try host.preimage(root, "f", s.hash);
    defer _ = l.close(m);
    const seals = l.fcntl(m, 1034, 0); // F_GET_SEALS: sealed against every change
    try t.expectEqual(@as(usize, 0xf), seals & 0xf);
    var rb: [16]u8 = undefined;
    try t.expectEqual(@as(usize, 5), l.pread(m, &rb, rb.len, 0));
    try t.expectError(error.Changed, host.preimage(root, "f", @splat(0)));
    _ = l.unlink(f.ptr);
    _ = l.unlink((try std.fmt.bufPrintSentinel(&lb, "{s}/s", .{root}, 0)).ptr);
    _ = l.rmdir(root.ptr);
}
