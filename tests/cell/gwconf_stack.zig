//! The set-user-ID gateway takes no path from the user that starts it (11-packaging PK-03,
//! PK-05): a copy of `zmodel`, set-user-ID to an identity of its own as the package sets it, is
//! started by the daemon's user with and without paths in its arguments. Runs as root on a build
//! VM only, and only where no `/etc/zcore/models.zon` stands; elsewhere it reports not run.

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const install_env = @import("install_env.zig");
const er = @import("escape_kit.zig");

const note = stack.note;
const gateway_uid: u32 = 2002;
const dir = "/srv/zc-gwconf";
const bin = dir ++ "/zmodel";
const named = dir ++ "/named.zon";
const fixed = "/etc/zcore/models.zon";
const conf = ".{ .currency = \"USD\" }\n";

fn put(path: [:0]const u8, uid: u32, mode: l.mode_t) !void {
    const of = l.open(path.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    if (l.errno(of) != .SUCCESS) return error.Setup;
    const fd: l.fd_t = @intCast(of);
    defer _ = l.close(fd);
    _ = l.write(fd, conf, conf.len);
    if (l.errno(l.fchown(fd, uid, 0)) != .SUCCESS) return error.Setup;
    if (l.errno(l.fchmod(fd, mode)) != .SUCCESS) return error.Setup;
}

/// Starts the gateway as the daemon's user with `argv`, its three descriptors quiet pipes. Null
/// when it is still serving after a second, else its exit status.
fn start(argv: [*:null]const ?[*:0]const u8) !?u32 {
    var quiet: [2]l.fd_t = undefined;
    var empty: [2]l.fd_t = undefined;
    if (l.errno(l.pipe2(&quiet, .{})) != .SUCCESS) return error.Setup;
    if (l.errno(l.pipe2(&empty, .{})) != .SUCCESS) return error.Setup;
    _ = l.close(empty[1]); // the config pipe ends at once: an empty setup
    const pid: l.pid_t = @intCast(l.fork());
    if (pid == 0) {
        var high: [3]l.fd_t = undefined;
        const placed = [_]l.fd_t{ quiet[1], empty[0], quiet[0] };
        for (placed, &high) |fd, *h| h.* = @intCast(l.fcntl(fd, l.F.DUPFD, 16));
        for (high, 3..) |fd, at| _ = l.dup2(fd, @intCast(at));
        const none = [_]l.gid_t{0};
        _ = l.setgroups(0, &none);
        _ = l.setgid(stack.zid);
        _ = l.setuid(stack.zid);
        const envp = [_:null]?[*:0]const u8{};
        _ = l.execve(bin, argv, &envp);
        l.exit(127);
    }
    stack.sleepMs(1000);
    var st: u32 = 0;
    const done = l.waitpid(pid, @ptrCast(&st), l.W.NOHANG);
    if (done == 0) {
        _ = l.kill(pid, l.SIG.KILL);
        stack.reap(pid);
    }
    for ([_]l.fd_t{ quiet[0], quiet[1], empty[0] }) |fd| _ = l.close(fd);
    return if (done == 0) null else l.W.EXITSTATUS(st);
}

test "C07.5-gwconf the set-user-ID gateway reads its fixed file, whatever its caller names" {
    if (l.geteuid() != 0 or l.errno(l.access("zig-out/bin/zmodel", 0)) != .SUCCESS or
        l.errno(l.access(fixed, 0)) == .SUCCESS)
    {
        note("C07.5-gwconf: not run, wants root, the built zmodel and no " ++ fixed ++ "\n", .{});
        return error.SkipZigTest;
    }
    _ = l.mkdir(dir, 0o755);
    _ = l.mkdir("/etc/zcore", 0o755);
    er.hostRun(&.{ "/usr/bin/cp", "zig-out/bin/zmodel", bin });
    defer er.hostRun(&.{ "/usr/bin/rm", "-rf", dir, fixed });
    if (l.errno(l.chown(bin, gateway_uid, stack.zid)) != .SUCCESS) return error.Setup;
    if (l.errno(l.fchmodat(l.AT.FDCWD, bin, 0o4750)) != .SUCCESS) return error.Setup;
    // A file the gateway's identity can read, so that a gateway that took it would serve.
    try put(named, gateway_uid, 0o600);
    const bare = [_:null]?[*:0]const u8{ bin, "--serve" };
    const redirect = [_:null]?[*:0]const u8{ bin, "--serve", named, dir };

    const made = try install_env.write(); // the gateway's caller is the stack's daemon user
    defer install_env.remove(made);
    const no_fixed = try start(&redirect);
    note("C07.5-gwconf named, no fixed file: exit {?d}\n", .{no_fixed});
    try put(fixed, 0, 0o644);
    const served = try start(&bare);
    note("C07.5-gwconf no path named, fixed file of root: exit {?d}\n", .{served});
    const beside = try start(&redirect);
    note("C07.5-gwconf named beside the fixed file: exit {?d}\n", .{beside});
    // Readable by the gateway's identity alone: serving it shows the set-user-ID bit in force.
    try put(fixed, gateway_uid, 0o600);
    const own = try start(&bare);
    note("C07.5-gwconf fixed file the gateway's alone: exit {?d}\n", .{own});
    try put(fixed, stack.zid, 0o644);
    const theirs = try start(&bare);
    note("C07.5-gwconf fixed file of the daemon's user: exit {?d}\n", .{theirs});

    try std.testing.expectEqual(@as(?u32, 2), no_fixed);
    try std.testing.expectEqual(@as(?u32, null), served);
    try std.testing.expectEqual(@as(?u32, null), own);
    try std.testing.expectEqual(@as(?u32, 2), beside);
    try std.testing.expectEqual(@as(?u32, 2), theirs);
}
