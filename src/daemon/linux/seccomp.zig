//! libseccomp wrapper for the cell's seccomp filter (02-cells sec. 7, step 10). The C
//! library is bound with `zig translate-c` (OV-08); this file is the only caller. The
//! filter table (the policy) lives in `src/worker/filter.zig` (SF-01); this is the
//! mechanism it drives.
//!
//! The filter is an allow list: the default action is user notification, so a call that no
//! rule allows goes to the daemon's listener, which records it and answers `EPERM` (SF-02,
//! 04-ledger LX-07); the call never runs. A call from another architecture is killed, which is
//! libseccomp's default for a non-native architecture token (SF-01), and the kill outranks the
//! notification (seccomp(2), action precedence).
//!
//! The listener half is here too: the descriptor `load` returns, its hand-off over a socket,
//! and the three `ioctl`s the daemon serves it with. Kernel reference: seccomp_unotify(2),
//! Linux 6.12; a notified call waits until it is answered; with no listener left it fails with
//! `ENOSYS` (Mark V, `filter.zig` test, core-dev and the build host, Linux 6.12.113).

const std = @import("std");
const l = std.os.linux;
const c = @import("cseccomp");
const sc = l.SECCOMP;

// The action macros are not translated; their values are stable (seccomp.h).
const SCMP_ACT_ALLOW: u32 = 0x7fff0000;
const SCMP_ACT_NOTIFY: u32 = 0x7fc00000;
fn errnoAction(errno: u16) u32 {
    return 0x00050000 | @as(u32, errno);
}
const EPERM: u16 = 1;
const ENOSYS: u16 = 38;

const SCMP_CMP_MASKED_EQ: c.enum_scmp_compare = 7;

pub const Error = error{ Seccomp, NoWaitKill };

/// The minimum libseccomp the Core requires: the first with the wait-killable receive.
pub const min_libseccomp = "2.6.0";

/// `SCMP_FLTATR_CTL_WAITKILL`. A header older than 2.6.0 does not name it, so the tree takes
/// the library's number then and still builds; such a library refuses the attribute at run time,
/// and no cell is started on it (`waitKillSupported`).
const waitkill_attr: c.enum_scmp_filter_attr = if (@hasDecl(c, "SCMP_FLTATR_CTL_WAITKILL")) @intCast(c.SCMP_FLTATR_CTL_WAITKILL) else 10;

/// For a test that loads a filter: skips it, with the reason, on a libseccomp without the
/// wait-killable receive (the Core starts no cell there either).
pub fn skipNoWaitKill() error{SkipZigTest} {
    std.debug.print("skipped: {s}\n", .{waitkill_refusal});
    return error.SkipZigTest;
}

/// Why no cell starts without the wait-killable receive: it is a security property (a signal must
/// not turn a refused call's `EPERM` into `EINTR` or a twice-recorded call), so there is no
/// fallback without it.
pub const waitkill_refusal = "libseccomp lacks the wait-killable receive (SCMP_FLTATR_CTL_WAITKILL); libseccomp " ++ min_libseccomp ++ " or later and Linux 5.19 or later are required";

/// Whether this libseccomp (and the kernel it probes) accepts the wait-killable receive.
pub fn waitKillSupported() bool {
    const ctx = c.seccomp_init(SCMP_ACT_ALLOW);
    if (ctx == null) return false;
    defer c.seccomp_release(ctx);
    return c.seccomp_attr_set(ctx, waitkill_attr, 1) == 0;
}

/// A seccomp filter under construction: an allow list whose default action notifies the
/// listener (SF-02).
pub const Filter = struct {
    /// `SECCOMP_FILTER_FLAG_NEW_LISTENER` of `seccomp(2)`.
    pub const new_listener_flag: u64 = 8;

    ctx: c.scmp_filter_ctx,

    pub fn init() Error!Filter {
        const ctx = c.seccomp_init(SCMP_ACT_NOTIFY);
        if (ctx == null) return error.Seccomp;
        // Once the daemon has received a notified call, only a fatal signal ends the caller's
        // wait, so a signal never turns the answer `EPERM` into `EINTR` or a restarted, twice
        // recorded call (SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV, Linux 5.19; libseccomp 2.6).
        if (c.seccomp_attr_set(ctx, waitkill_attr, 1) != 0) {
            c.seccomp_release(ctx);
            return error.NoWaitKill; // never a filter without it: see `waitkill_refusal`
        }
        return .{ .ctx = ctx };
    }

    pub fn deinit(f: *Filter) void {
        c.seccomp_release(f.ctx);
    }

    /// Allows a system call with no argument condition.
    pub fn allow(f: *Filter, nr: usize) Error!void {
        if (c.seccomp_rule_add_array(f.ctx, SCMP_ACT_ALLOW, @intCast(nr), 0, null) != 0) return error.Seccomp;
    }

    /// Answers a system call with an errno (clone3 with ENOSYS so a C library falls back).
    pub fn enosys(f: *Filter, nr: usize) Error!void {
        if (c.seccomp_rule_add_array(f.ctx, errnoAction(ENOSYS), @intCast(nr), 0, null) != 0) return error.Seccomp;
    }

    /// Allows `nr` only when argument `arg` has none of the bits of `mask` (clone without a
    /// `CLONE_NEW*` flag); other values fall to the default, the listener.
    pub fn allowIfMaskClear(f: *Filter, nr: usize, arg: u32, mask: u64) Error!void {
        var cmp = [_]c.struct_scmp_arg_cmp{.{ .arg = arg, .op = SCMP_CMP_MASKED_EQ, .datum_a = mask, .datum_b = 0 }};
        if (c.seccomp_rule_add_array(f.ctx, SCMP_ACT_ALLOW, @intCast(nr), 1, &cmp) != 0) return error.Seccomp;
    }

    /// Allows `nr` only when argument `arg` masked by `mask` equals `value` (mknod for a
    /// FIFO or a socket); other values fall to the default, the listener.
    pub fn allowIfMaskedEq(f: *Filter, nr: usize, arg: u32, mask: u64, value: u64) Error!void {
        var cmp = [_]c.struct_scmp_arg_cmp{.{ .arg = arg, .op = SCMP_CMP_MASKED_EQ, .datum_a = mask, .datum_b = value }};
        if (c.seccomp_rule_add_array(f.ctx, SCMP_ACT_ALLOW, @intCast(nr), 1, &cmp) != 0) return error.Seccomp;
    }

    /// Installs the filter on the calling thread and every descendant (step 10) and returns its
    /// listener, close-on-exec. The caller owns the descriptor; until it reaches a supervisor
    /// that answers, a notified call of the caller waits, so the caller makes none before the
    /// hand-off (`sendListener` uses only `sendmsg`).
    pub fn load(f: *Filter) Error!l.fd_t {
        if (c.seccomp_load(f.ctx) != 0) return error.Seccomp;
        const fd = c.seccomp_notify_fd(f.ctx);
        if (fd < 0) return error.Seccomp;
        return fd;
    }
};

/// The tag byte that carries a listener over the worker's return channel, distinct from the
/// gateway listener's 0 (08-models GW-01), so the daemon never takes one for the other.
pub const listener_tag: u8 = 'L';

const cmsg_hdr = std.mem.alignForward(usize, @sizeOf(l.cmsghdr), l.cmsg_align);
const SCM_RIGHTS = 1;

/// Sends listener `fd` over `sock` as `SCM_RIGHTS` with `listener_tag` (step 10). The caller keeps
/// and closes its own copy.
pub fn sendListener(sock: l.fd_t, fd: l.fd_t) Error!void {
    var cbuf: [cmsg_hdr + @sizeOf(l.fd_t)]u8 align(@alignOf(l.cmsghdr)) = undefined;
    const ch: *l.cmsghdr = @ptrCast(@alignCast(&cbuf));
    ch.* = .{ .len = cbuf.len, .level = l.SOL.SOCKET, .type = SCM_RIGHTS };
    @memcpy(cbuf[cmsg_hdr..], std.mem.asBytes(&fd));
    var byte = [1]u8{listener_tag};
    var iov = [_]std.posix.iovec_const{.{ .base = &byte, .len = 1 }};
    const msg = l.msghdr_const{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len, .flags = 0 };
    const rc = l.sendmsg(sock, &msg, l.MSG.NOSIGNAL); // a closed daemon end is an error, not SIGPIPE
    if (l.errno(rc) != .SUCCESS or rc != 1) return error.Seccomp;
}

/// What one receive on the return channel gave: the listener (close-on-exec); another message,
/// such as a gateway listener the start-up wait missed, whose descriptor is closed, never kept;
/// or the end of the channel.
pub const Received = union(enum) { listener: l.fd_t, other, closed };

/// Receives one message of the return channel `sock` (`sendListener`'s, or another).
pub fn recvListener(sock: l.fd_t) Received {
    var byte: [1]u8 = undefined;
    var iov = [_]std.posix.iovec{.{ .base = &byte, .len = 1 }};
    var cbuf: [cmsg_hdr + @sizeOf(l.fd_t)]u8 align(@alignOf(l.cmsghdr)) = undefined;
    var msg = l.msghdr{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len, .flags = 0 };
    const rc = l.recvmsg(sock, &msg, l.MSG.CMSG_CLOEXEC);
    switch (l.errno(rc)) {
        .SUCCESS => if (rc == 0) return .closed,
        .INTR, .AGAIN => return .other,
        else => return .closed,
    }
    const ch: *const l.cmsghdr = @ptrCast(@alignCast(&cbuf));
    const has_fd = msg.flags & l.MSG.CTRUNC == 0 and msg.controllen >= cmsg_hdr + @sizeOf(l.fd_t) and
        ch.level == l.SOL.SOCKET and ch.type == SCM_RIGHTS and ch.len >= cmsg_hdr + @sizeOf(l.fd_t);
    // The listener's tag without its descriptor (dropped by a receiver at its descriptor limit):
    // the listener is gone, which is the channel's end for the daemon, never a message to skip.
    if (!has_fd) return if (byte[0] == listener_tag) .closed else .other;
    var fd: l.fd_t = undefined;
    @memcpy(std.mem.asBytes(&fd), cbuf[cmsg_hdr..][0..@sizeOf(l.fd_t)]);
    if (byte[0] != listener_tag) {
        _ = l.close(fd);
        return .other;
    }
    return .{ .listener = fd };
}

/// One notified call: the kernel's cookie, the caller's pid in the receiver's pid namespace,
/// and the call's data.
pub const Notice = struct {
    id: u64,
    pid: u32,
    nr: u32,
    arch: u32,
    args: [6]u64,
};

pub const NotifyError = error{ListenerFailed};

/// Receives one notification from listener `fd`. Null when there was none to take: the caller
/// was killed between the wake-up and the receive (`ENOENT`) or a signal interrupted it. Any
/// other error means the listener is unusable.
pub fn notifyReceive(fd: l.fd_t) NotifyError!?Notice {
    var n = std.mem.zeroes(sc.notif); // the kernel refuses a structure that is not zeroed
    switch (l.errno(l.ioctl(fd, sc.IOCTL_NOTIF.RECV, @intFromPtr(&n)))) {
        .SUCCESS => {},
        .NOENT, .INTR => return null,
        else => return error.ListenerFailed,
    }
    const d = n.data;
    return .{ .id = n.id, .pid = n.pid, .nr = @bitCast(d.nr), .arch = d.arch, .args = .{ d.arg0, d.arg1, d.arg2, d.arg3, d.arg4, d.arg5 } };
}

/// Answers notification `id` with `errno`: the call fails and never runs. A caller that is gone
/// (`ENOENT`) needs no answer, so the result is not an error.
pub fn notifyAnswer(fd: l.fd_t, id: u64, errno: l.E) void {
    var r = sc.notif_resp{ .id = id, .val = 0, .@"error" = -@as(i32, @intCast(@backingInt(errno))), .flags = 0 };
    _ = l.ioctl(fd, sc.IOCTL_NOTIF.SEND, @intFromPtr(&r));
}

/// Lets notification `id` go on (`USER_NOTIF_FLAG_CONTINUE`): only for `execve` and `execveat`,
/// once their entry stands (04-ledger LX-05). A record, not a check: the kernel re-reads the
/// call's memory (seccomp_unotify(2), 04-ledger LX-06).
pub fn notifyContinue(fd: l.fd_t, id: u64) void {
    var r = sc.notif_resp{ .id = id, .val = 0, .@"error" = 0, .flags = 1 };
    _ = l.ioctl(fd, sc.IOCTL_NOTIF.SEND, @intFromPtr(&r));
}

/// Whether notification `id` is still pending, so a pid read from `/proc` after the receive
/// names the caller and not a process that reused its number (seccomp_unotify(2)).
pub fn notifyValid(fd: l.fd_t, id: u64) bool {
    var v = id;
    return l.errno(l.ioctl(fd, sc.IOCTL_NOTIF.ID_VALID, @intFromPtr(&v))) == .SUCCESS;
}

// --- Tests ------------------------------------------------------------------------------

test "the wait-killable attribute is libseccomp's number 10, with or without the header's name" {
    try std.testing.expectEqual(@as(c.enum_scmp_filter_attr, 10), waitkill_attr);
}

test "a filter is built exactly when the library has the wait-killable receive" {
    if (Filter.init()) |f| {
        var g = f;
        g.deinit();
        try std.testing.expect(waitKillSupported());
    } else |err| {
        try std.testing.expectEqual(error.NoWaitKill, err);
        try std.testing.expect(!waitKillSupported());
    }
}

test "the refusal names the attribute and the minimum libseccomp" {
    try std.testing.expect(std.mem.indexOf(u8, waitkill_refusal, "SCMP_FLTATR_CTL_WAITKILL") != null);
    try std.testing.expect(std.mem.indexOf(u8, waitkill_refusal, min_libseccomp) != null);
    try std.testing.expectEqualStrings("2.6.0", min_libseccomp);
}
