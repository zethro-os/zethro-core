//! The end-to-end test of `denials.zig`: a real filter, its listener and one refused call
//! (02-cells SF-02, 04-ledger LX-07). Split for the file line budget (CS-04).

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const sd = abi.sys_deny;
const denials = @import("denials.zig");
const Listener = denials.Listener;
const Sink = denials.Sink;
const t = std.testing;

/// The filtered child of the end-to-end test: a filter that notifies every call but the few the
/// child needs, the listener handed over `ret` as the worker does at step 10, then one `ptrace`
/// (a call the cell's filter refuses) whose errno goes to `out`.
fn deniedChild(ret: l.fd_t, out: l.fd_t) noreturn {
    var f = linux.Seccomp.init() catch l.exit_group(1);
    const S = l.syscalls.X64;
    const needed = .{
        S.sendmsg, S.close, S.write,   S.exit_group, S.exit,           S.mmap,
        S.munmap,  S.brk,   S.madvise, S.futex,      S.rt_sigprocmask,
    };
    inline for (needed) |s| f.allow(@backingInt(s)) catch l.exit_group(2);
    const lfd = f.load() catch l.exit_group(3);
    linux.listener.sendListener(ret, lfd) catch l.exit_group(4);
    _ = l.close(lfd);
    const e: u16 = @backingInt(l.errno(l.syscall4(.ptrace, 0, 0, 0, 0)));
    _ = l.write(out, std.mem.asBytes(&e), 2);
    l.exit_group(0);
}

test "a refused call is one sys.deny line, and the call still fails with EPERM (SF-02, LX-07)" {
    if (!linux.listener.waitKillSupported()) return linux.listener.skipNoWaitKill();
    var sp: [2]l.fd_t = undefined;
    const stream = l.SOCK.STREAM | l.SOCK.CLOEXEC;
    try t.expect(l.errno(l.socketpair(l.AF.UNIX, stream, 0, &sp)) == .SUCCESS);
    var po: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.pipe2(&po, .{})) == .SUCCESS);
    defer _ = l.close(po[0]);
    const pid = l.fork();
    try t.expect(l.errno(pid) == .SUCCESS);
    if (pid == 0) deniedChild(sp[1], po[1]);
    _ = l.close(sp[1]);
    _ = l.close(po[1]);
    var sink = Sink{};
    var li = Listener.init(42, sp[0], 8, 8, 8, "", null, false);
    var got_errno: ?u16 = null;
    var turns: usize = 0;
    while (got_errno == null and turns < 200) : (turns += 1) {
        var pf = [_]l.pollfd{
            .{ .fd = li.pollFd(), .events = l.POLL.IN, .revents = 0 },
            .{ .fd = po[0], .events = l.POLL.IN, .revents = 0 },
        };
        _ = l.poll(&pf, 2, 50);
        if (pf[0].revents != 0) li.ready(pf[0].revents, &sink, 0);
        if (pf[1].revents & l.POLL.IN != 0) {
            var e: u16 = 0;
            if (l.read(po[0], std.mem.asBytes(&e), 2) == 2) got_errno = e;
        }
    }
    var st: i32 = 0;
    _ = l.waitpid(@intCast(pid), &st, 0);
    li.end(&sink, 1);
    try t.expectEqual(@as(?u16, @backingInt(l.E.PERM)), got_errno);
    try t.expect(sink.kinds_ok);
    try t.expectEqual(@as(usize, 1), sink.n);
    const d = sink.deny[0];
    try t.expectEqual(sd.Form.call, d.form);
    try t.expectEqualStrings("ptrace", d.name);
    try t.expectEqual(sd.Class.process_access, d.class);
    try t.expectEqual(sd.arch_x86_64, d.arch);
    try t.expectEqual(@as(u32, @intCast(pid)), d.pid); // no pid namespace: the host's pid
    try t.expect(!std.mem.allEqual(u8, &sink.content[0], 0)); // the keyed argument digest
}
