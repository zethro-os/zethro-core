//! The revert's restore (05-snapshots MV-09, MV-16): a link given back never removes a file
//! of the user's that has the temporary's name.

const std = @import("std");
const l = std.os.linux;
const apply = @import("mergeapply.zig");
const t = std.testing;

test "a link's revert leaves a user's <name>.zcrevert and reports not restored (MV-16)" {
    var dbuf: [64]u8 = undefined;
    const root = try std.fmt.bufPrintSentinel(&dbuf, "/tmp/zc-mergeapply-{d}", .{l.getpid()}, 0);
    _ = l.mkdir(root.ptr, 0o700);
    var fb: [96]u8 = undefined;
    var ub: [96]u8 = undefined;
    const f = try std.fmt.bufPrintSentinel(&fb, "{s}/cfg", .{root}, 0);
    const user = try std.fmt.bufPrintSentinel(&ub, "{s}/cfg.zcrevert", .{root}, 0);
    for ([_][:0]const u8{ f, user }) |p| {
        const fd: l.fd_t = @intCast(l.open(p.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o644));
        _ = l.write(fd, "mine", 4);
        _ = l.close(fd);
    }
    // The merge made `cfg` a file over a link; the user has since made `cfg.zcrevert`.
    const State = @import("abi").merge_record.State;
    const before: State = .{ .kind = .symlink, .mode = 0o777, .link = "x" };
    try t.expect(!apply.restore(root, "cfg", before, .regular, -1));
    var stx: l.Statx = undefined;
    try t.expectEqual(@as(usize, 0), l.statx(l.AT.FDCWD, user.ptr, 0, .{ .SIZE = true }, &stx));
    try t.expectEqual(@as(u64, 4), stx.size); // the user's file, as it was
    _ = l.unlink(f.ptr);
    _ = l.unlink(user.ptr);
    _ = l.rmdir(root.ptr);
}
