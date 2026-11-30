//! The environment file of an install (01-overview OV-14, 11-packaging sec. 2), for a build VM
//! that has none: the worker and the gateway of the held suite's daemon take its identities
//! from it, as a package's do. Split from `escape_stack.zig` for the file line budget.

const std = @import("std");
const l = std.os.linux;

const env_file = "/etc/zcore/zcored.env";
const env_text = "ZCORE_SUBID_BASE=100000\nZCORE_HOST_ID=2001\n"; // as the stack's daemon is run

/// The file the helpers take the daemon's identities from (01-overview OV-14), written for the
/// stack's where the machine has none: true when this made it. A machine with another is not
/// written over, and the test reports not run.
pub fn write() !bool {
    _ = l.mkdir("/etc/zcore", 0o755);
    const old = l.open(env_file, .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(old) == .SUCCESS) {
        defer _ = l.close(@intCast(old));
        var buf: [256]u8 = undefined;
        const n = l.read(@intCast(old), &buf, buf.len);
        if (l.errno(n) == .SUCCESS and std.mem.eql(u8, buf[0..n], env_text)) return false;
        std.debug.print("T01 stack: not run, " ++ env_file ++ " names another install\n", .{});
        return error.SkipZigTest;
    }
    const how: l.O = .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true };
    const of = l.open(env_file, how, 0o644);
    if (l.errno(of) != .SUCCESS) return error.Setup;
    defer _ = l.close(@intCast(of));
    _ = l.fchmod(@intCast(of), 0o644);
    _ = l.write(@intCast(of), env_text, env_text.len);
    return true;
}

pub fn remove(made: bool) void {
    if (made) _ = l.unlink(env_file);
}
