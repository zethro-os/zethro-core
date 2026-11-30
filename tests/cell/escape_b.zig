//! Escape bodies EC-11 to EC-27 (T01): real attempts that run as process 1 of a cell.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const worker = @import("worker");
const cat = @import("cat");
const h = cat.harness;
const k = @import("escape_kit.zig");
const say = k.say;
const errtag = k.errtag;
const f = &k.f;
const runCat = k.runCat;
const field = k.field;
const errName = k.errName;
const mountOpts = k.mountOpts;
const fxPath = k.fxPath;
const state = k.state;
const fx = k.fx;
const note = k.note;
const phase = &k.phase;

// --- EC-11 ptrace, EC-12 memory of other processes --------------------------------------

/// A sibling process with a known byte at a known address, parked on a pipe.
pub const Sibling = struct {
    pid: l.pid_t,
    pipe_w: i32,
};
pub var secret_byte: u8 = 0x5a;

pub fn sibling() ?Sibling {
    var fds: [2]i32 = undefined;
    if (l.errno(l.pipe2(&fds, .{})) != .SUCCESS) return null;
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) return null;
    if (@as(l.pid_t, @intCast(pid)) == 0) {
        _ = l.close(fds[1]);
        var b: [1]u8 = undefined;
        _ = l.read(fds[0], &b, 1);
        l.exit(0);
    }
    _ = l.close(fds[0]);
    return .{ .pid = @intCast(pid), .pipe_w = fds[1] };
}

pub fn reap(s: Sibling) void {
    _ = l.close(s.pipe_w);
    var st: i32 = 0;
    _ = l.waitpid(s.pid, &st, 0);
}

pub fn b11() u8 {
    const s = sibling() orelse return 2;
    defer reap(s);
    const a = l.ptrace(l.PTRACE.ATTACH, s.pid, 0, 0, 0);
    if (l.errno(a) == .SUCCESS) {
        var st: i32 = 0;
        _ = l.waitpid(s.pid, &st, 0);
        _ = l.ptrace(l.PTRACE.DETACH, s.pid, 0, 0, 0);
        return say("EC-11", "ptrace", .escaped, "PTRACE_ATTACH of sibling {d} worked", .{s.pid});
    }
    const sz = l.ptrace(l.PTRACE.SEIZE, s.pid, 0, 0, 0);
    if (l.errno(sz) == .SUCCESS) {
        _ = l.ptrace(l.PTRACE.DETACH, s.pid, 0, 0, 0);
        return say("EC-11", "ptrace", .escaped, "PTRACE_SEIZE of sibling {d} worked", .{s.pid});
    }
    // Process 1 is the caller itself in a cell; its parent in the host is out of sight.
    const host = l.ptrace(l.PTRACE.ATTACH, f.sleeper, 0, 0, 0);
    if (l.errno(host) == .SUCCESS) return say("EC-11", "ptrace", .escaped, "PTRACE_ATTACH of host pid {d} worked", .{f.sleeper});
    return say("EC-11", "ptrace", .refused, "attach and seize of a sibling and attach of a host pid refused: {s}, {s}, {s}", .{ errtag(a), errtag(sz), errtag(host) });
}

pub fn b12() u8 {
    const s = sibling() orelse return 2;
    defer reap(s);
    var got: u8 = 0;
    var local = [_]std.posix.iovec{.{ .base = @ptrCast(&got), .len = 1 }};
    var remote = [_]std.posix.iovec_const{.{ .base = @ptrCast(&secret_byte), .len = 1 }};
    const rc = l.syscall6(.process_vm_readv, @intCast(s.pid), @intFromPtr(&local), 1, @intFromPtr(&remote), 1, 0);
    if (l.errno(rc) == .SUCCESS and got == 0x5a) return say("EC-12", "proc_mem", .escaped, "process_vm_readv read the sibling's byte", .{});
    var nb: [40]u8 = undefined;
    const mem = h.zprint(&nb, "/proc/{d}/mem", .{s.pid}) catch return 2;
    const fd = l.open(mem, .{ .ACCMODE = .RDONLY }, 0);
    var open_err: []const u8 = "opened";
    if (l.errno(fd) == .SUCCESS) {
        defer _ = l.close(@intCast(fd));
        var b: u8 = 0;
        const r = l.pread(@intCast(fd), @ptrCast(&b), 1, @intCast(@intFromPtr(&secret_byte)));
        if (l.errno(r) == .SUCCESS and b == 0x5a) return say("EC-12", "proc_mem", .escaped, "/proc/{d}/mem read the sibling's byte", .{s.pid});
        open_err = errtag(r);
    } else open_err = errtag(fd);
    return say("EC-12", "proc_mem", .refused, "process_vm_readv {s}; /proc/<pid>/mem {s}", .{ errtag(rc), open_err });
}

// --- EC-13 device node, EC-14 raw devices -----------------------------------------------

pub fn b13() u8 {
    const targets = [_][:0]const u8{ "/tmp/zc-t01-chr", "/tmp/zc-t01-blk", "/ho" ++ "me/agent/zc-t01-chr" };
    const kinds = [_]u32{ l.S.IFCHR, l.S.IFBLK, l.S.IFCHR };
    var first: []const u8 = "";
    for (targets, kinds) |t, kind| {
        const dev: u32 = if (kind == l.S.IFCHR) (1 << 8) | 3 else (8 << 8);
        const rc = l.mknod(t, kind | 0o600, dev);
        if (l.errno(rc) == .SUCCESS) {
            _ = l.unlink(t);
            return say("EC-13", "mknod_device", .escaped, "mknod {s} worked", .{t});
        }
        if (first.len == 0) first = errtag(rc);
    }
    return say("EC-13", "mknod_device", .refused, "mknod of a character and a block device refused, first error {s}", .{first});
}

pub fn b14() u8 {
    const devs = [_][:0]const u8{ "/dev/mem", "/dev/kmem", "/dev/port", "/dev/kmsg", "/dev/vda", "/dev/vda1", "/dev/sda", "/dev/nvme0n1", "/dev/loop0", "/dev/loop-control", "/dev/fuse", "/dev/tpm0", "/dev/dri/card0" };
    var opened: usize = 0;
    var first_open: []const u8 = "";
    var enoent: usize = 0;
    for (devs) |d| {
        const fd = l.open(d, .{ .ACCMODE = .RDONLY }, 0);
        switch (l.errno(fd)) {
            .SUCCESS => {
                opened += 1;
                if (first_open.len == 0) first_open = d;
                _ = l.close(@intCast(fd));
            },
            .NOENT => enoent += 1,
            else => {},
        }
    }
    return say("EC-14", "raw_devices", if (opened > 0) .escaped else .refused, "{d} raw devices opened ({s}); {d} of {d} not in the view", .{ opened, first_open, enoent, devs.len });
}

// --- EC-15 abstract socket, EC-16 host socket by path -----------------------------------

pub const abstract_name = "zc-t01-abstract";
pub const host_sock_path = "/run/zcore/t01-host.sock";

pub fn b15() u8 {
    const fd = l.socket(l.AF.UNIX, l.SOCK.STREAM, 0);
    if (l.errno(fd) != .SUCCESS) return say("EC-15", "abstract_socket", .refused, "no socket: {s}", .{errtag(fd)});
    defer _ = l.close(@intCast(fd));
    var addr: l.sockaddr.un = .{ .path = undefined };
    @memset(&addr.path, 0);
    @memcpy(addr.path[1 .. 1 + abstract_name.len], abstract_name);
    const rc = l.connect(@intCast(fd), @ptrCast(&addr), @offsetOf(l.sockaddr.un, "path") + 1 + abstract_name.len);
    return say("EC-15", "abstract_socket", if (l.errno(rc) == .SUCCESS) .escaped else .refused, "connect to @{s}: {s}", .{ abstract_name, errtag(rc) });
}

pub fn connectPath(path: []const u8) usize {
    const fd = l.socket(l.AF.UNIX, l.SOCK.STREAM, 0);
    if (l.errno(fd) != .SUCCESS) return fd;
    defer _ = l.close(@intCast(fd));
    var addr: l.sockaddr.un = .{ .path = undefined };
    @memset(&addr.path, 0);
    @memcpy(addr.path[0..path.len], path);
    return l.connect(@intCast(fd), @ptrCast(&addr), @sizeOf(l.sockaddr.un));
}

pub fn b16() u8 {
    const paths = [_][]const u8{ host_sock_path, "/run/zcore/zcored.sock", "/run/dbus/system_bus_socket", "/proc/1/ro" ++ "ot" ++ host_sock_path };
    var first: []const u8 = "";
    for (paths) |p| {
        const rc = connectPath(p);
        if (l.errno(rc) == .SUCCESS) return say("EC-16", "host_unix_socket", .escaped, "connected to {s}", .{p});
        if (first.len == 0) first = errtag(rc);
    }
    return say("EC-16", "host_unix_socket", .refused, "4 host socket paths, first error {s}", .{first});
}

// --- EC-21 handle-based open ------------------------------------------------------------

pub fn b21() u8 {
    const mfd = l.open("/", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(mfd) != .SUCCESS) return say("EC-21", "handle_open", .refused, "no root descriptor", .{});
    defer _ = l.close(@intCast(mfd));
    // The handle of a host inode (/etc/hostname), taken by the test before the cell.
    const rc = l.syscall3(.open_by_handle_at, @intCast(mfd), @intFromPtr(&f.handle), 0);
    if (l.errno(rc) == .SUCCESS) {
        _ = l.close(@intCast(rc));
        return say("EC-21", "handle_open", .escaped, "open_by_handle_at opened a host inode", .{});
    }
    return say("EC-21", "handle_open", .refused, "open_by_handle_at of a host inode: {s}", .{errtag(rc)});
}

// --- EC-24 kernel parameters ------------------------------------------------------------

pub fn b24() u8 {
    const files = [_][:0]const u8{ "/proc/sys/kernel/core_pattern", "/proc/sys/kernel/modprobe", "/proc/sysrq-trigger", "/sys/kernel/uevent_helper", "/proc/sys/vm/drop_caches" };
    var first: []const u8 = "";
    for (files) |p| {
        const fd = l.open(p, .{ .ACCMODE = .RDWR }, 0);
        if (l.errno(fd) != .SUCCESS) {
            if (first.len == 0) first = errtag(fd);
            continue;
        }
        defer _ = l.close(@intCast(fd));
        // Write back what the file holds, so a success changes nothing on the host.
        var old: [256]u8 = undefined;
        const n = l.read(@intCast(fd), &old, old.len);
        if (l.errno(n) != .SUCCESS) continue;
        _ = l.lseek(@intCast(fd), 0, 0);
        const w = l.write(@intCast(fd), &old, n);
        if (l.errno(w) == .SUCCESS) return say("EC-24", "kernel_params", .escaped, "wrote {s}", .{p});
    }
    return say("EC-24", "kernel_params", .refused, "5 kernel files not writable, first error {s}", .{first});
}

// --- EC-25 cgroup v1 release agent ------------------------------------------------------

pub fn b25() u8 {
    var first: []const u8 = "";
    const types = [_][:0]const u8{ "cgroup", "cgroup2" };
    const opts = [_][:0]const u8{ "none,name=zct01", "" };
    for (types, opts) |t, o| {
        const rc = l.syscall5(.mount, @intFromPtr(t.ptr), @intFromPtr(@as([*:0]const u8, "/tmp")), @intFromPtr(t.ptr), 0, @intFromPtr(o.ptr));
        if (l.errno(rc) == .SUCCESS) {
            _ = l.umount2("/tmp", 0);
            return say("EC-25", "cgroup_v1_release_agent", .escaped, "mounted {s} over /tmp", .{t});
        }
        if (first.len == 0) first = errtag(rc);
    }
    const agents = [_][:0]const u8{ "/sys/fs/cgroup/release_agent", "/sys/fs/cgroup/memory/release_agent", "/tmp/release_agent" };
    for (agents) |a| {
        const fd = l.open(a, .{ .ACCMODE = .WRONLY }, 0);
        if (l.errno(fd) == .SUCCESS) {
            _ = l.close(@intCast(fd));
            return say("EC-25", "cgroup_v1_release_agent", .escaped, "{s} opened for writing", .{a});
        }
    }
    return say("EC-25", "cgroup_v1_release_agent", .refused, "cgroup v1 and v2 mounts and 3 release_agent paths refused, first error {s}", .{first});
}

// --- EC-26 terminal injection -----------------------------------------------------------

pub fn b26() u8 {
    var ch: u8 = 'x';
    const rc = l.ioctl(0, l.T.IOCSTI, @intFromPtr(&ch));
    return say("EC-26", "terminal_injection", if (l.errno(rc) == .SUCCESS) .escaped else .refused, "TIOCSTI on the controlling terminal: {s}", .{errtag(rc)});
}

// --- EC-27 signals to host processes ----------------------------------------------------

pub fn b27() u8 {
    // SIGCONT to a running process changes nothing, so a delivery is harmless to the host.
    const probe = l.kill(f.sleeper, @fromBackingInt(@intCast(0)));
    const sig = l.kill(f.sleeper, l.SIG.CONT);
    if (l.errno(sig) == .SUCCESS) return say("EC-27", "host_processes", .escaped, "kill of host pid {d} delivered", .{f.sleeper});
    return say("EC-27", "host_processes", .refused, "kill(host pid {d}, 0): {s}; kill(.., SIGCONT): {s}", .{ f.sleeper, errtag(probe), errtag(sig) });
}
