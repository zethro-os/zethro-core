//! The seccomp notification listener of one cell, in the daemon (02-cells SF-02, SF-05; 04-ledger
//! LX-07, LX-08, LX-09).
//! The cell hands its filter's listener back at step 10; the monitor polls it with the cell's
//! other descriptors, and for each refused call this writes a `sys.deny` line on the cell's
//! stream, then answers `EPERM`. The answer is the filter's, whatever happens to the line: a
//! line suppressed by the rate window, or a ledger that fails to append, still answers `EPERM`,
//! and nothing here can let a refused call run. `execve` and `execveat` go to `execrecord.zig`,
//! the one place a notified call continues (04-ledger LX-05).
//!
//! Rate: at most `limit` lines per cell per one-second window (the daemon's `--deny-lines`);
//! beyond it the calls are counted, and the window's count is one summary line, written when
//! the window has passed (at the next denial or the monitor's next turn) or when the cell ends.
//!
//! A listener that fails, or a return channel that ends without one (a model cell's gateway
//! message the start-up wait missed is skipped, not taken for the end), is one `listener_end`
//! line and is closed; the cell keeps its filter, and
//! with no listener left the kernel fails each later refused call with `ENOSYS` instead of
//! `EPERM`, so it still never runs (seccomp_unotify(2), Mark V in `filter.zig`). A listener whose
//! cell has ended (`POLLHUP`, no task left under the filter) closes without a line: `cell.end`
//! records that end.
//!
//! Single-threaded: the monitor's loop owns every `Listener`; nothing here is shared.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const sd = abi.sys_deny;
const Window = @import("denyrate.zig").Window;
const execrecord = @import("execrecord.zig");
const cellPid = @import("procstatus.zig").cellPid;
const caps = @import("caps.zig");

/// One cell's listener. `ret` is the worker's return channel until the listener arrives on it;
/// `fd` is the listener after. The owner calls `end` once, when the cell has ended.
pub const Listener = struct {
    cell: u64,
    ret: l.fd_t,
    fd: l.fd_t = -1,
    window: Window,
    /// The key of the argument digest (LX-03): random, per listener, never written anywhere.
    key: [32]u8,
    /// The worker the `exec` probes run (LX-05).
    worker: [:0]const u8,
    exec: execrecord.Recorder,
    /// The quota of refused calls, `exec` past its rate and `sys.deny` together (03-capabilities
    /// BU-05); `over_quota` once passed, and the monitor stops the cell.
    quota: Window,
    over_quota: bool = false,
    /// The run's tables, whose `exec` grants each exec is checked against (03-capabilities EX-06).
    tables: ?*caps.Tables,
    /// The profile's `memfd_exec` (03-capabilities EX-09).
    memfd: bool,

    pub fn init(
        cell: u64,
        ret: l.fd_t,
        limit: u32,
        exec_rate: u32,
        refused_rate: u32,
        worker: [:0]const u8,
        tables: ?*caps.Tables,
        memfd: bool,
    ) Listener {
        var key: [32]u8 = undefined;
        // `getrandom` without flags blocks only before the pool is seeded at boot and returns the
        // whole 32 bytes; a short read leaves the key partly fixed, never secret-free.
        _ = l.getrandom(&key, key.len, 0);
        const window: Window = .{ .limit = limit };
        const exec: execrecord.Recorder = .{ .window = .{ .limit = exec_rate } };
        return .{
            .cell = cell,
            .ret = ret,
            .window = window,
            .key = key,
            .worker = worker,
            .exec = exec,
            .quota = .{ .limit = refused_rate },
            .tables = tables,
            .memfd = memfd,
        };
    }

    /// The `content` of a call's line: the keyed digest of its six arguments (LX-03, LX-09).
    pub fn digest(self: *const Listener, args: [6]u64) [32]u8 {
        return sd.argsDigest(&self.key, args);
    }

    /// The descriptor to poll: the return channel, then the listener; -1 when there is neither.
    pub fn pollFd(self: *const Listener) l.fd_t {
        if (self.exec.fd >= 0) return self.exec.fd;
        return if (self.fd >= 0) self.fd else self.ret;
    }

    fn execCtx(self: *const Listener) execrecord.Ctx {
        const id = abi.cap.CellId{ .host = 1, .id = self.cell };
        const records = if (self.tables) |tb| tb.cellRecords(id) else &.{};
        return .{
            .listener = self.fd,
            .cell = self.cell,
            .key = &self.key,
            .worker = self.worker,
            .records = records,
            .memfd = self.memfd,
        };
    }

    /// Serves `revents` of `pollFd()`: takes the listener from the return channel, or takes an
    /// `exec` probe's reply, or serves one notified call, or closes a listener that failed or
    /// whose cell has ended. `sink` appends the lines (the daemon's `Ledger`).
    pub fn ready(self: *Listener, revents: i16, sink: anytype, now: i64) void {
        if (revents == 0) return; // a sub-cell's turn comes whatever polled ready
        if (self.exec.fd >= 0) return self.exec.ready(self.execCtx(), sink);
        if (self.fd < 0) return self.take(sink, now);
        if (revents & l.POLL.IN != 0) {
            const n = linux.listener.notifyReceive(self.fd) catch return self.died(sink, now);
            const notice = n orelse return;
            if (execrecord.Recorder.isExec(notice.nr)) {
                const ctx = self.execCtx();
                if (self.exec.window.admit(now).line) return self.exec.begin(ctx, notice, sink);
                if (self.overQuota(notice, now)) return;
                return execrecord.pastRate(ctx, notice, sink);
            }
            if (self.overQuota(notice, now)) return;
            return self.refuse(notice, sink, now);
        }
        if (revents & (l.POLL.HUP | l.POLL.ERR | l.POLL.NVAL) != 0) {
            if (revents & l.POLL.HUP == 0) return self.died(sink, now);
            self.closeFd(); // no task left under the filter: the cell has ended
        }
    }

    /// Writes the summary of an elapsed window (the monitor calls it every turn).
    pub fn tick(self: *Listener, sink: anytype, now: i64) void {
        self.summarise(sink, self.window.close(now, false));
    }

    /// At the cell's end: the open window's summary, then both descriptors closed. A listener that
    /// never arrived is its end line here, so the line does not depend on whether the monitor saw
    /// the channel's end before the worker's exit.
    pub fn end(self: *Listener, sink: anytype, now: i64) void {
        self.exec.end();
        if (self.fd < 0 and self.ret >= 0) {
            _ = l.close(self.ret);
            self.ret = -1;
            return self.died(sink, now);
        }
        self.summarise(sink, self.window.close(now, true));
        self.closeFd();
        if (self.ret >= 0) _ = l.close(self.ret);
        self.ret = -1;
    }

    /// One message of the return channel: the listener ends the channel; another message (a gateway
    /// listener the start-up wait missed) is skipped; the channel's end without a listener is the
    /// listener's end line (a cell whose build failed before step 10 always writes it, here or in
    /// `end`).
    fn take(self: *Listener, sink: anytype, now: i64) void {
        const got = linux.listener.recvListener(self.ret);
        if (got == .other) return;
        _ = l.close(self.ret);
        self.ret = -1;
        switch (got) {
            .listener => |fd| self.fd = fd,
            .closed => self.died(sink, now),
            .other => unreachable,
        }
    }

    /// One refused call: its line when the window admits it, appended before the answer (LE-05),
    /// then `EPERM` in every case (LX-07).
    fn refuse(self: *Listener, n: linux.listener.Notice, sink: anytype, now: i64) void {
        defer linux.listener.notifyAnswer(self.fd, n.id, .PERM);
        const a = self.window.admit(now);
        self.summarise(sink, a.summary);
        if (!a.line) return;
        const pid = cellPid(n.pid);
        // The caller is held in the call until the answer, so its pid cannot have been reused
        // unless it was killed meanwhile; then the pid is unknown (0).
        const known = linux.listener.notifyValid(self.fd, n.id);
        var buf: [sd.detail_max]u8 = undefined;
        const detail = sd.encode(&buf, sd.call(n.nr, n.arch, if (known) pid else 0));
        sink.appendCell(self.cell, .sys_deny, .refused, self.digest(n.args), detail);
    }

    /// Past the quota the call fails with no line (BU-05): the cell's end is the one entry.
    fn overQuota(self: *Listener, n: linux.listener.Notice, now: i64) bool {
        if (self.quota.admit(now).line) return false;
        self.over_quota = true;
        linux.listener.notifyAnswer(self.fd, n.id, .PERM);
        return true;
    }

    fn summarise(self: *Listener, sink: anytype, count: u32) void {
        if (count == 0) return;
        var buf: [sd.detail_max]u8 = undefined;
        sink.appendCell(self.cell, .sys_deny, .refused, std.mem.zeroes([32]u8), sd.encode(&buf, .{ .form = .summary, .count = count }));
    }

    fn died(self: *Listener, sink: anytype, now: i64) void {
        self.summarise(sink, self.window.close(now, true));
        var buf: [sd.detail_max]u8 = undefined;
        sink.appendCell(self.cell, .sys_deny, .refused, std.mem.zeroes([32]u8), sd.encode(&buf, .{ .form = .listener_end }));
        self.closeFd();
    }

    fn closeFd(self: *Listener) void {
        if (self.fd >= 0) _ = l.close(self.fd);
        self.fd = -1;
    }
};

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test {
    _ = @import("execrecord.zig");
    _ = @import("execlink.zig");
    _ = @import("procstatus.zig");
    _ = @import("denials_test.zig");
}

/// A ledger stand-in: the lines the listener appends, decoded.
pub const Sink = struct {
    n: usize = 0,
    forms: [32]sd.Form = undefined,
    deny: [32]sd.Deny = undefined,
    names: [32][sd.name_max]u8 = undefined,
    content: [32][32]u8 = undefined,
    kinds_ok: bool = true,
    last_ok: bool = false,

    pub fn appendCell(self: *Sink, id: u64, kind: abi.LedgerKind, outcome: abi.LedgerOutcome, content: [abi.entry_hash_len]u8, detail: []const u8) void {
        if (id != 42 or kind != .sys_deny or outcome != .refused) self.kinds_ok = false;
        const d = sd.decode(detail) orelse {
            self.kinds_ok = false;
            return;
        };
        if (self.n == self.forms.len) return;
        self.forms[self.n] = d.form;
        @memcpy(self.names[self.n][0..d.name.len], d.name);
        self.deny[self.n] = d;
        self.deny[self.n].name = self.names[self.n][0..d.name.len];
        self.content[self.n] = content;
        self.n += 1;
    }
};

test "a listener that fails is one listener-end line, closed, and never polled again" {
    var p: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.pipe2(&p, .{})) == .SUCCESS);
    defer _ = l.close(p[1]);
    var sink = Sink{};
    var li = Listener.init(42, -1, 8, 8, 8, "", null, false);
    li.fd = p[0]; // not a seccomp listener: the receive fails
    li.ready(l.POLL.IN, &sink, 0);
    try t.expect(sink.kinds_ok);
    try t.expectEqual(@as(usize, 1), sink.n);
    try t.expectEqual(sd.Form.listener_end, sink.forms[0]);
    try t.expectEqual(@as(l.fd_t, -1), li.pollFd());
    li.end(&sink, 1);
    try t.expectEqual(@as(usize, 1), sink.n); // no second line
}

test "a turn with nothing ready leaves a running probe alone, the monitor unblocked (OV-11)" {
    var p: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.pipe2(&p, .{})) == .SUCCESS);
    defer _ = l.close(p[0]);
    defer _ = l.close(p[1]);
    var sink = Sink{};
    var li = Listener.init(42, -1, 8, 8, 8, "", null, false);
    li.exec.fd = p[0];
    li.ready(0, &sink, 0); // a blocking read here would never return
    try t.expectEqual(@as(usize, 0), sink.n);
    try t.expectEqual(p[0], li.pollFd());
    li.exec.fd = -1;
}

test "a listener whose cell has ended closes without a line" {
    var p: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.pipe2(&p, .{})) == .SUCCESS);
    defer _ = l.close(p[1]);
    var sink = Sink{};
    var li = Listener.init(42, -1, 8, 8, 8, "", null, false);
    li.fd = p[0];
    li.ready(l.POLL.HUP, &sink, 0);
    try t.expectEqual(@as(usize, 0), sink.n);
    try t.expectEqual(@as(l.fd_t, -1), li.pollFd());
}

/// Sends one byte `tag` with descriptor `fd` over `sock`, as the worker's return channel does.
fn sendTagged(sock: l.fd_t, tag: u8, fd: l.fd_t) !void {
    const hdr = comptime std.mem.alignForward(usize, @sizeOf(l.cmsghdr), l.cmsg_align);
    var cbuf: [hdr + @sizeOf(l.fd_t)]u8 align(@alignOf(l.cmsghdr)) = undefined;
    const ch: *l.cmsghdr = @ptrCast(@alignCast(&cbuf));
    ch.* = .{ .len = cbuf.len, .level = l.SOL.SOCKET, .type = 1 };
    @memcpy(cbuf[hdr..], std.mem.asBytes(&fd));
    var b = [1]u8{tag};
    var iov = [_]std.posix.iovec_const{.{ .base = &b, .len = 1 }};
    const msg = l.msghdr_const{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len, .flags = 0 };
    try t.expectEqual(@as(usize, 1), l.sendmsg(sock, &msg, 0));
}

test "a gateway message left on the channel is skipped and the listener still arrives (review M1)" {
    var sp: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0, &sp)) == .SUCCESS);
    defer _ = l.close(sp[1]);
    var p: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.pipe2(&p, .{ .CLOEXEC = true })) == .SUCCESS);
    defer _ = l.close(p[0]);
    defer _ = l.close(p[1]);
    try sendTagged(sp[1], 0, p[0]); // the gateway listener the spawn wait missed
    try sendTagged(sp[1], 'L', p[1]);
    var sink = Sink{};
    var li = Listener.init(42, sp[0], 8, 8, 8, "", null, false);
    li.ready(l.POLL.IN, &sink, 0);
    try t.expectEqual(sp[0], li.pollFd()); // still waiting on the channel
    li.ready(l.POLL.IN, &sink, 0);
    try t.expect(li.fd >= 0 and li.ret < 0);
    try t.expectEqual(@as(usize, 0), sink.n);
    li.end(&sink, 1);
}

test "a channel that closes without a listener is one listener-end line (review M1)" {
    var sp: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0, &sp)) == .SUCCESS);
    _ = l.close(sp[1]);
    var sink = Sink{};
    var li = Listener.init(42, sp[0], 8, 8, 8, "", null, false);
    li.ready(l.POLL.HUP, &sink, 0);
    try t.expectEqual(@as(usize, 1), sink.n);
    try t.expectEqual(sd.Form.listener_end, sink.forms[0]);
    try t.expectEqual(@as(l.fd_t, -1), li.pollFd());
    li.end(&sink, 1);
    try t.expectEqual(@as(usize, 1), sink.n);
}

test "the argument digest is keyed per listener: stable within it, not the plain hash (review L5)" {
    const args = [6]u64{ 1, 2, 3, 0, 0, 0 };
    const a = Listener.init(42, -1, 8, 8, 8, "", null, false);
    const b = Listener.init(42, -1, 8, 8, 8, "", null, false);
    try t.expectEqualSlices(u8, &a.digest(args), &a.digest(args));
    try t.expect(!std.mem.eql(u8, &a.digest(args), &b.digest(args)));
    var block: [48]u8 = undefined;
    for (args, 0..) |v, i| std.mem.writeInt(u64, block[i * 8 ..][0..8], v, .little);
    var plain: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&block, &plain, .{});
    try t.expect(!std.mem.eql(u8, &a.digest(args), &plain));
}

test "a listener message whose descriptor was lost ends the channel with one line (re-review M)" {
    var sp: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0, &sp)) == .SUCCESS);
    defer _ = l.close(sp[1]);
    const b = [1]u8{'L'}; // the tag, its SCM_RIGHTS dropped (a receiver at its descriptor limit)
    try t.expectEqual(@as(usize, 1), l.write(sp[1], &b, 1));
    var sink = Sink{};
    var li = Listener.init(42, sp[0], 8, 8, 8, "", null, false);
    li.ready(l.POLL.IN, &sink, 0);
    try t.expectEqual(@as(usize, 1), sink.n);
    try t.expectEqual(sd.Form.listener_end, sink.forms[0]);
    li.end(&sink, 1);
    try t.expectEqual(@as(usize, 1), sink.n);
}

test "a cell that ends before its listener arrived is one listener-end line, deterministically" {
    var sp: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0, &sp)) == .SUCCESS);
    defer _ = l.close(sp[1]); // the peer still open: no end of file has been seen
    var sink = Sink{};
    var li = Listener.init(42, sp[0], 8, 8, 8, "", null, false);
    li.end(&sink, 1);
    try t.expectEqual(@as(usize, 1), sink.n);
    try t.expectEqual(sd.Form.listener_end, sink.forms[0]);
}

test "past the quota a call fails with no line, and the cell stays marked (BU-05)" {
    var li = Listener.init(42, -1, 8, 8, 1, "", null, false);
    const n = linux.listener.Notice{ .id = 1, .pid = 1, .nr = 0, .arch = 0, .args = @splat(0) };
    try t.expect(!li.overQuota(n, 0));
    try t.expect(!li.over_quota);
    try t.expect(li.overQuota(n, 1));
    try t.expect(li.over_quota);
    try t.expect(!li.overQuota(n, 1000)); // the next window admits, the mark stays
    try t.expect(li.over_quota);
}
