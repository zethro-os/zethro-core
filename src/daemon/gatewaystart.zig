//! Starting and stopping a cell's model gateway (08-models sec. 1). The cell process binds the
//! gateway's loopback listener while still ns-root at build step 6 and hands it to the daemon
//! (`spawn.zig`, race-free); the daemon then forks `zmodel --serve`, the separate
//! gateway executable, with the report socket (gateway -> daemon, sequenced packets, GW-04) on
//! descriptor 3, the config pipe (daemon -> gateway: the granted roles, the budget remainder and
//! the content setting, GW-03) on 4, and that listener on 5. The gateway serves until the cell
//! ends. The daemon is never on the data path; it wires the socket and answers the reports.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const Config = @import("config.zig").Config;

/// A started gateway: its pid and `report`, the daemon's end of its report socket (the monitor
/// answers each `model.call` on it). The daemon owns and closes `report` at cell end.
pub const Gateway = struct { pid: l.pid_t, report: l.fd_t };

/// What the daemon sends the gateway at start (GW-03): the role lines (`role` or `role<TAB>pin`),
/// the remainder of the budget the cell's model capabilities draw from, and `record_model_content`.
pub const Setup = struct {
    roles: []const []const u8,
    budget: abi.cap.Budget = .{},
    content: bool = false,
    /// The server cells started for the cell, each by its server name and socket (MP-07).
    locals: []const Local = &.{},
};

/// A server cell's socket, as the gateway is told it
/// (`=local<TAB>name<TAB>socket<TAB>uid`, MP-06, MP-07).
pub const Local = struct { name: []const u8, sock: []const u8, uid: u32 };

/// Starts the gateway for a cell whose model capabilities grant `roles`, given the `listener` the
/// cell bound (GW-01). Returns the gateway, or null if the listener is absent or a step failed (the
/// cell then has no gateway and reaches no model, failing closed).
pub fn start(arena: std.mem.Allocator, cfg: Config, setup: Setup, listener: l.fd_t) ?Gateway {
    _ = arena;
    if (listener < 0) return null;
    var rp: [2]l.fd_t = undefined; // report: [0] the daemon's end, [1] the gateway's
    var cp: [2]l.fd_t = undefined; // config: [0] gateway reads, [1] daemon writes
    if (l.errno(l.socketpair(l.AF.UNIX, l.SOCK.SEQPACKET | l.SOCK.CLOEXEC, 0, &rp)) != .SUCCESS) return null;
    if (l.errno(l.pipe2(&cp, .{ .CLOEXEC = true })) != .SUCCESS) {
        closePair(rp);
        return null;
    }
    const srcs = [_]l.fd_t{ rp[1], cp[0], listener }; // placed at 3 (report), 4 (config), 5 (listener)
    const pid = spawnGateway(cfg, &srcs) orelse {
        closePair(rp);
        closePair(cp);
        return null;
    };
    _ = l.close(rp[1]);
    _ = l.close(cp[0]);
    writeSetup(cp[1], setup);
    _ = l.close(cp[1]);
    return .{ .pid = pid, .report = rp[0] };
}

/// Stops the gateway and closes the daemon's end of its report pipe, at cell end. A no-op for a
/// cell with no gateway (`null`).
pub fn end(gw: ?Gateway) void {
    const g = gw orelse return;
    if (g.pid > 0) {
        // Kill the whole process group: `zmodel` is a group leader (spawnGateway), so this reaps its
        // per-connection children too, including one mid-call that would otherwise outlive the cell.
        _ = l.kill(-g.pid, l.SIG.KILL);
        _ = l.kill(g.pid, l.SIG.KILL);
        var status: i32 = 0;
        while (l.errno(l.waitpid(g.pid, &status, 0)) == .INTR) {}
    }
    _ = l.close(g.report);
}

/// Writes the setup to the config pipe, one line each (the gateway's `readSetup`). A role is
/// letters, digits and hyphens, so the `=` lines are never read as one.
fn writeSetup(fd: l.fd_t, setup: Setup) void {
    for (setup.roles) |r| {
        _ = l.write(fd, r.ptr, r.len);
        _ = l.write(fd, "\n", 1);
    }
    var buf: [64]u8 = undefined;
    const b = std.fmt.bufPrint(&buf, "=budget\t{d}\t{d}\n", .{ setup.budget.tokens, setup.budget.money }) catch return;
    _ = l.write(fd, b.ptr, b.len);
    if (setup.content) _ = l.write(fd, "=content\n", 9);
    for (setup.locals) |s| { // MP-07: a name and a socket path hold no tab or newline
        _ = l.write(fd, "=local\t", 7);
        _ = l.write(fd, s.name.ptr, s.name.len);
        _ = l.write(fd, "\t", 1);
        _ = l.write(fd, s.sock.ptr, s.sock.len);
        var ub: [16]u8 = undefined;
        const uid = std.fmt.bufPrint(&ub, "\t{d}\n", .{s.uid}) catch return;
        _ = l.write(fd, uid.ptr, uid.len);
    }
}

/// Forks `zmodel --serve` (the separate capless gateway binary at `cfg.zmodel_path`)
/// with `srcs` placed at descriptors 3, 4, 5. Returns its pid, or null on a fork failure.
fn spawnGateway(cfg: Config, srcs: []const l.fd_t) ?l.pid_t {
    const argv = [_:null]?[*:0]const u8{ cfg.zmodel_path.ptr, "--serve" }; // PK-05: no path
    const envp = [_:null]?[*:0]const u8{};
    const fr = l.fork();
    if (l.errno(fr) != .SUCCESS) return null;
    if (@as(l.pid_t, @intCast(fr)) == 0) {
        _ = l.setpgid(0, 0); // a new process group, so the daemon can kill the gateway and its children
        placeFds(srcs);
        _ = l.execve(cfg.zmodel_path.ptr, &argv, &envp);
        l.exit(127);
    }
    return @intCast(fr);
}

/// Places `srcs[i]` at descriptor `3 + i` clobber-free (relocate high with `F_DUPFD_CLOEXEC`, then
/// `dup2` down), as `relaystart.placeFds`.
fn placeFds(srcs: []const l.fd_t) void {
    const base: l.fd_t = @intCast(3 + srcs.len);
    var tmp: [8]l.fd_t = undefined;
    for (srcs, 0..) |fd, i| {
        const r = l.fcntl(fd, l.F.DUPFD_CLOEXEC, @as(usize, @intCast(base)));
        _ = l.close(fd);
        tmp[i] = if (l.errno(r) == .SUCCESS) @intCast(r) else fd;
    }
    for (srcs, 0..) |_, i| _ = l.dup2(tmp[i], @intCast(3 + i));
    linux.closeFrom(base);
}

fn closePair(sp: [2]l.fd_t) void {
    _ = l.close(sp[0]);
    _ = l.close(sp[1]);
}

test "the setup names each server cell's socket to the gateway (MP-07)" {
    var p: [2]l.fd_t = undefined;
    try std.testing.expect(l.errno(l.pipe2(&p, .{})) == .SUCCESS);
    defer _ = l.close(p[0]);
    const sock = "/run/zmodel/9/server.sock";
    const locals = [_]Local{.{ .name = "cpu-1", .sock = sock, .uid = 200009 }};
    writeSetup(p[1], .{ .roles = &.{"coder"}, .budget = .{ .tokens = 5, .money = 7 }, .locals = &locals });
    _ = l.close(p[1]);
    var buf: [256]u8 = undefined;
    const n = l.read(p[0], &buf, buf.len);
    const want = "coder\n=budget\t5\t7\n=local\tcpu-1\t" ++ sock ++ "\t200009\n";
    try std.testing.expectEqualStrings(want, buf[0..n]);
}
