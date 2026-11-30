//! The daemon's side of a cell's writable layer and of the capture leaf (02-cells FV-09,
//! CG-04). The daemon holds no capability: the worker mounts a layer, and its `release` mode
//! unmounts it.

const std = @import("std");
const linux = @import("linux");
const Config = @import("config.zig").Config;
const l = std.os.linux;

/// Moves the calling process, a child before it runs the worker, into the cgroup `leaf`; false
/// when it could not, and the child then runs nothing.
pub fn enter(leaf: [:0]const u8) bool {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const procs = std.fmt.bufPrintSentinel(&buf, "{s}/cgroup.procs", .{leaf}, 0) catch return false;
    const of = l.open(procs.ptr, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (l.errno(of) != .SUCCESS) return false;
    defer _ = l.close(@intCast(of));
    return l.errno(l.write(@intCast(of), "0", 1)) == .SUCCESS;
}

/// Unmounts cell `id`'s writable layer, when one is mounted, by `zcore-worker release`. A layer
/// that stays costs memory until the daemon's mounts go; the failure is logged.
pub fn release(arena: std.mem.Allocator, cfg: Config, id: u64) void {
    const dir = std.fmt.allocPrintSentinel(arena, "{s}/cells/{d}", .{ cfg.state_dir, id }, 0) catch return;
    const argv = [_:null]?[*:0]const u8{ cfg.worker_path.ptr, "release", dir.ptr };
    const envp = [_:null]?[*:0]const u8{};
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) return;
    if (pid == 0) {
        linux.closeFrom(3);
        _ = l.execve(cfg.worker_path.ptr, &argv, &envp);
        l.exit(127);
    }
    var status: i32 = 0;
    while (l.errno(l.waitpid(@intCast(pid), &status, 0)) == .INTR) {}
    if (status != 0) std.debug.print("zcored: cell {d}: its writable layer was not released\n", .{id});
}
