//! Reading the gateway's reports (08-models GW-04, ML-01, ML-02, MB-01 to MB-03). Each call is one
//! message on the sequenced-packet report socket: a `model_wire` frame and, as `SCM_RIGHTS`, the
//! acceptance socket and, when the profile records model content, the two bodies as sealed memory
//! files. The daemon stores the content through `zcore-worker blobput` (it writes no blob itself,
//! OV-06) and checks each blob is named by the entry's hash, appends and syncs the `model.call`
//! entry (LE-05), charges a settled call to the budget record, and only then writes the acceptance
//! byte. A refused reservation names the short dimension, which the daemon exhausts and stops the
//! cell on (BU-04, MB-03). Nothing in a report can write any other entry or reach any other state.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const caps = @import("caps.zig");
const Ledger = @import("ledger.zig").Ledger;

const mw = abi.model_wire;
const cmsg_hdr = std.mem.alignForward(usize, @sizeOf(l.cmsghdr), @sizeOf(usize));
const max_fds = 3; // the acceptance socket and the two content files (zmodel `report.max_fds`)
const accept: u8 = 1;
const refuse: u8 = 0;

/// What the monitor needs to serve a cell's gateway: its report socket, whether the profile records
/// model content, the worker that stores it, and the blob store's root.
pub const Io = struct {
    report: l.fd_t = -1,
    content: bool = false,
    worker_path: [:0]const u8 = "",
    blobs_root: [:0]const u8 = "",
};

pub const Reader = struct {
    io: Io,
    done: bool = false,
    /// Set when a call exhausted the token or money budget, or a reservation found it short: the
    /// run loop then stops the cell and reports this dimension (MB-03, R-MDL-02).
    exhausted: ?abi.Budget = null,
    /// What the settled calls charged, for `zc top` (10-interfaces CM-08).
    tokens_used: u64 = 0,
    money_used: u64 = 0,

    /// Serves one report; the socket polled readable, so the receive does not block.
    pub fn drain(self: *Reader, ledger: *Ledger, tables: *caps.Tables, cell_id: abi.cap.CellId) void {
        var frame: [2048]u8 = undefined;
        var fds: [max_fds]l.fd_t = .{ -1, -1, -1 };
        const got = recvReport(self.io.report, &frame, &fds) orelse {
            self.done = true; // the gateway closed its end (or the socket failed): stop watching
            return;
        };
        defer for (fds) |fd| {
            if (fd >= 0) _ = l.close(fd);
        };
        const ack = fds[0];
        // A report whose answer channel is not a sequenced-packet socket is not served: a pipe the
        // gateway filled could block the daemon's write (the gateway then withholds, GW-04).
        if (got.nfds == 0 or !ackFdOk(ack)) return;
        const reported = mw.decode(frame[0..got.len]) catch return; // no answer: the gateway withholds
        const stored = self.storeContent(reported, fds[1], fds[2], got.nfds);
        const call = recorded(reported, self.io.content, stored);
        var rebuf: [2048]u8 = undefined;
        const same = call.outcome == reported.outcome and call.content == reported.content;
        const detail = if (same) frame[0..got.len] else mw.encode(&rebuf, call) catch return;
        const outcome: abi.LedgerOutcome = @fromBackingInt(@intCast(@backingInt(call.outcome)));
        ledger.last_ok = false;
        ledger.appendCell(cell_id.id, .model_call, outcome, if (stored) call.prompt_hash else std.mem.zeroes([32]u8), detail);
        // ML-02: with the setting on, no response completes without its content (the profile's
        // setting decides, not the report; a refusal carries no content).
        const synced = ledger.recording() and ledger.last_ok and (stored or !self.io.content or call.outcome == .refused);
        if (call.outcome != .refused) {
            self.tokens_used +|= call.input +| call.output +| call.cache;
            self.money_used +|= call.cost;
            if (charge(tables, cell_id, call)) |dim| self.exhaust(dim);
        } else if (shortOf(call.short)) |dim| {
            exhaustRecord(tables, cell_id, dim);
            self.exhaust(dim);
        }
        answer(ack, if (synced) accept else refuse);
    }

    fn exhaust(self: *Reader, dim: abi.Budget) void {
        if (self.exhausted == null) self.exhausted = dim;
    }

    /// Stores the two content files as blobs when the profile records content and the report
    /// carries them, and checks the blob names equal the entry's hashes (LB-01). False otherwise.
    fn storeContent(self: *const Reader, call: mw.Call, req_fd: l.fd_t, resp_fd: l.fd_t, nfds: usize) bool {
        if (!call.content or !self.io.content or nfds != max_fds) return false;
        if (!contentFdOk(req_fd) or !contentFdOk(resp_fd)) return false; // ML-02: sealed, bounded
        var out: [2][32]u8 = undefined;
        if (!blobput(
            self.io.worker_path,
            self.io.blobs_root,
            &.{ req_fd, resp_fd },
            &out,
        )) return false;
        return std.mem.eql(u8, &out[0], &call.prompt_hash) and std.mem.eql(u8, &out[1], &call.resp_hash);
    }
};

/// The call the entry records: as reported, except that a call whose content the profile asked
/// for but could not be stored is recorded `failed` with the cause and no content (R-LED-05: the
/// call is always recorded; ML-02: its response is then withheld). Its usage is still charged.
fn recorded(call: mw.Call, want: bool, stored: bool) mw.Call {
    var c = call;
    if (call.outcome == .refused or !want) {
        c.content = false; // no content was asked for, or none goes with a refusal
        return c;
    }
    if (stored) return call;
    if (c.outcome == .allowed) c.outcome = .failed;
    c.content = false;
    c.reason = "content not stored";
    return c;
}

/// Whether `fd` is a content file the gateway may hand over (ML-02): a memory file sealed against
/// every change (only a shared-memory file takes seals, so a device, pipe or socket fails here)
/// and within the 32 MiB body bound. `blobput` then reads a fixed, bounded file and cannot block.
pub fn contentFdOk(fd: l.fd_t) bool {
    const F_GET_SEALS = 1034;
    const all = 0x1 | 0x2 | 0x4 | 0x8; // SEAL, SHRINK, GROW, WRITE
    const seals = l.fcntl(fd, F_GET_SEALS, 0);
    if (l.errno(seals) != .SUCCESS or seals & all != all) return false;
    const end = l.lseek(fd, 0, std.posix.SEEK.END);
    if (l.errno(end) != .SUCCESS) return false;
    return end <= 32 * 1024 * 1024;
}

/// Whether `fd` is an acceptance socket: a Unix sequenced-packet socket (GW-04).
fn ackFdOk(fd: l.fd_t) bool {
    const SO_DOMAIN = 39;
    return sockOpt(fd, l.SO.TYPE) == l.SOCK.SEQPACKET and sockOpt(fd, SO_DOMAIN) == l.AF.UNIX;
}

fn sockOpt(fd: l.fd_t, opt: u32) ?u32 {
    var v: u32 = 0;
    var len: l.socklen_t = @sizeOf(u32);
    if (l.errno(l.getsockopt(fd, l.SOL.SOCKET, opt, @ptrCast(&v), &len)) != .SUCCESS) return null;
    return v;
}

fn shortOf(short: u8) ?abi.Budget {
    return switch (short) {
        1 => .tokens,
        2 => .money,
        else => null,
    };
}

/// Writes the answer without blocking: a full or closed channel loses it, and the gateway then
/// withholds (GW-04); the daemon never waits on a gateway.
fn answer(fd: l.fd_t, byte: u8) void {
    if (fd < 0) return;
    _ = l.sendto(fd, (&byte)[0..1], 1, l.MSG.DONTWAIT | l.MSG.NOSIGNAL, null, 0);
}

const Got = struct { len: usize, nfds: usize };

/// Receives one report with its descriptors (close-on-exec), or null at end of stream or on a
/// failure. A message cut short (`MSG_TRUNC`/`MSG_CTRUNC`) is null and its descriptors closed.
fn recvReport(sock: l.fd_t, frame: []u8, fds: *[max_fds]l.fd_t) ?Got {
    var iov = [_]std.posix.iovec{.{ .base = frame.ptr, .len = frame.len }};
    var cbuf: [cmsg_hdr + max_fds * @sizeOf(l.fd_t)]u8 align(@alignOf(l.cmsghdr)) = undefined;
    var msg = l.msghdr{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len, .flags = 0 };
    const rc = l.recvmsg(sock, &msg, l.MSG.CMSG_CLOEXEC);
    if (l.errno(rc) != .SUCCESS) return null;
    // An empty message is the end of the stream unless it carried descriptors: then it is a
    // malformed report, whose descriptors are closed below and which gets no answer.
    if (rc == 0 and msg.controllen < cmsg_hdr) return null;
    var n: usize = 0;
    if (msg.controllen >= cmsg_hdr) {
        const ch: *const l.cmsghdr = @ptrCast(@alignCast(&cbuf));
        if (ch.level == l.SOL.SOCKET and ch.type == 0x01 and ch.len >= cmsg_hdr) { // SCM_RIGHTS
            n = @min((ch.len - cmsg_hdr) / @sizeOf(l.fd_t), max_fds);
            const data: [*]const u8 = @as([*]const u8, @ptrCast(&cbuf)) + cmsg_hdr;
            @memcpy(std.mem.sliceAsBytes(fds[0..n]), data[0 .. n * @sizeOf(l.fd_t)]);
        }
    }
    if (msg.flags & (l.MSG.TRUNC | l.MSG.CTRUNC) != 0 or n == 0 or rc == 0) {
        for (fds[0..n]) |fd| _ = l.close(fd);
        fds.* = .{ -1, -1, -1 };
        return .{ .len = 0, .nfds = 0 }; // decoded as malformed: no entry, no answer
    }
    return .{ .len = rc, .nfds = n };
}

/// Runs `zcore-worker blobput <root> <n>` with the `n` files (one or two) on descriptors 3 on, and
/// reads its line, their blob names in hex. True when all were stored. Also a merge's (05 MV-01).
pub fn blobput(
    worker_path: [:0]const u8,
    root: [:0]const u8,
    fds: []const l.fd_t,
    out: [][32]u8,
) bool {
    if (worker_path.len == 0 or root.len == 0 or fds.len == 0 or fds.len > 2 or
        out.len != fds.len) return false;
    const argv = [_:null]?[*:0]const u8{
        worker_path.ptr,
        "blobput",
        root.ptr,
        if (fds.len == 1) "1" else "2",
    };
    const envp = [_:null]?[*:0]const u8{};
    var pipe: [2]l.fd_t = undefined;
    if (l.errno(l.pipe2(&pipe, .{ .CLOEXEC = true })) != .SUCCESS) return false;
    const fr = l.fork();
    if (l.errno(fr) != .SUCCESS) {
        _ = l.close(pipe[0]);
        _ = l.close(pipe[1]);
        return false;
    }
    if (@as(l.pid_t, @intCast(fr)) == 0) {
        // Place the files at 3 on clobber-free (all above 4 first), stdout on the pipe.
        var high: [2]l.fd_t = undefined;
        for (fds, 0..) |fd, i| high[i] = @intCast(l.fcntl(fd, l.F.DUPFD, @as(usize, 10)));
        _ = l.dup2(pipe[1], 1);
        for (high[0..fds.len], 0..) |fd, i| _ = l.dup2(fd, @intCast(3 + i));
        linux.closeFrom(@intCast(3 + fds.len));
        _ = l.execve(worker_path.ptr, &argv, &envp);
        l.exit(127);
    }
    _ = l.close(pipe[1]);
    var line: [160]u8 = undefined;
    var n: usize = 0;
    while (n < line.len) {
        const r = l.read(pipe[0], line[n..].ptr, line.len - n);
        if (l.errno(r) == .INTR) continue;
        if (l.errno(r) != .SUCCESS or r == 0) break;
        n += r;
    }
    _ = l.close(pipe[0]);
    var status: i32 = 0;
    while (l.errno(l.waitpid(@intCast(fr), &status, 0)) == .INTR) {}
    const s: u32 = @bitCast(status);
    if (!l.W.IFEXITED(s) or l.W.EXITSTATUS(s) != 0) return false;
    return parseNames(line[0..n], out);
}

/// Parses `<64 hex>` once for each of `out`, space separated, ending in a newline.
fn parseNames(line: []const u8, out: [][32]u8) bool {
    var it = std.mem.tokenizeAny(u8, line, " \n");
    for (out) |*h| {
        const hex = it.next() orelse return false;
        if (hex.len != 64) return false;
        _ = std.fmt.hexToBytes(h, hex) catch return false;
    }
    return it.next() == null;
}

/// Charges a settled call to the cell's budget record (MB-02, MB-05): subtracts its tokens and its
/// cost. Returns the dimension the charge exhausted, or null. A cell with no budget record is not
/// charged (its gateway reserved from a zero remainder and refused every generating call).
fn charge(tables: *caps.Tables, cell_id: abi.cap.CellId, call: mw.Call) ?abi.Budget {
    return chargeBudget(budgetOf(tables, cell_id) orelse return null, call);
}

/// Subtracts a settled call from the budget record, both dimensions, down to zero. Returns the
/// first dimension the charge exhausted (tokens before money), or null.
fn chargeBudget(b: *abi.cap.Budget, call: mw.Call) ?abi.Budget {
    const tokens = call.input +| call.output +| call.cache;
    const out_tokens = tokens > b.tokens;
    const out_money = call.cost > b.money;
    b.tokens -|= tokens;
    b.money -|= call.cost;
    if (out_tokens) return .tokens;
    if (out_money) return .money;
    return null;
}

/// A refused reservation exhausts its dimension (BU-04).
fn exhaustRecord(tables: *caps.Tables, cell_id: abi.cap.CellId, dim: abi.Budget) void {
    const b = budgetOf(tables, cell_id) orelse return;
    switch (dim) {
        .tokens => b.tokens = 0,
        .money => b.money = 0,
        else => {},
    }
}

/// The cell's live budget record (a cell has one, `issueModels`; with several, the last).
pub fn budgetOf(tables: *caps.Tables, cell_id: abi.cap.CellId) ?*abi.cap.Budget {
    var handle: ?u32 = null;
    for (tables.cellRecords(cell_id)) |rec| {
        if (rec.type == .budget and rec.state == .live) handle = rec.handle;
    }
    const r = tables.get(cell_id, handle orelse return null) orelse return null;
    return &r.resource.budget;
}

fn hexRun(out: *[64]u8, pair: *const [2]u8) []const u8 {
    for (0..32) |i| @memcpy(out[2 * i .. 2 * i + 2], pair);
    return out;
}

test "parseNames reads two blob names and nothing more" {
    const t = std.testing;
    var out: [2][32]u8 = undefined;
    var ab: [64]u8 = undefined;
    var cd: [64]u8 = undefined;
    var zz: [64]u8 = undefined;
    const a = hexRun(&ab, "ab");
    const b = hexRun(&cd, "cd");
    var buf: [160]u8 = undefined;
    try t.expect(parseNames(try std.fmt.bufPrint(&buf, "{s} {s}\n", .{ a, b }), &out));
    try t.expectEqual(@as(u8, 0xcd), out[1][31]);
    try t.expect(!parseNames(try std.fmt.bufPrint(&buf, "{s}\n", .{a}), &out));
    try t.expect(!parseNames(try std.fmt.bufPrint(&buf, "{s} {s} x\n", .{ a, b }), &out));
    try t.expect(!parseNames(try std.fmt.bufPrint(&buf, "{s} {s}", .{ hexRun(&zz, "zz"), b }), &out));
}

test "a call whose content was not stored is still recorded, failed with the cause (R-LED-05)" {
    const t = std.testing;
    const z = std.mem.zeroes([32]u8);
    const c = mw.Call{ .outcome = .allowed, .role = "r", .model_id = "m", .backend = "b", .prompt_hash = z, .resp_hash = z, .input = 9, .output = 4, .content = true };
    const lost = recorded(c, true, false);
    try t.expectEqual(mw.Outcome.failed, lost.outcome);
    try t.expect(!lost.content);
    try t.expectEqualStrings("content not stored", lost.reason);
    try t.expectEqual(@as(u64, 9), lost.input); // the provider's usage is still charged
    try t.expect(recorded(c, true, true).content);
    // The profile's setting decides, not the report: a gateway that sends no content under the
    // setting is recorded as content not stored.
    var bare = c;
    bare.content = false;
    try t.expectEqualStrings("content not stored", recorded(bare, true, false).reason);
    // An already failed call keeps its outcome but loses the content flag and names the cause.
    var failed = c;
    failed.outcome = .failed;
    const f2 = recorded(failed, true, false);
    try t.expect(!f2.content);
    try t.expectEqualStrings("content not stored", f2.reason);
    // A refused call carries no content and is recorded as it is.
    var ref = c;
    ref.outcome = .refused;
    ref.content = false;
    ref.reason = "budget tokens";
    try t.expectEqualStrings("budget tokens", recorded(ref, true, false).reason);
    // Without the setting, content the gateway claims is not recorded.
    try t.expect(!recorded(c, false, false).content);
    try t.expectEqual(mw.Outcome.allowed, recorded(c, false, false).outcome);
}

test "only a sealed regular memory file is taken as content, and only a sequenced-packet socket as the acceptance" {
    const t = std.testing;
    var p: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.pipe2(&p, .{ .CLOEXEC = true })) == .SUCCESS);
    defer _ = l.close(p[0]);
    defer _ = l.close(p[1]);
    try t.expect(!contentFdOk(p[0]));
    try t.expect(!ackFdOk(p[1]));
    const zr = l.open("/dev/zero", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    const zfd: l.fd_t = @intCast(zr);
    defer _ = l.close(zfd);
    try t.expect(!contentFdOk(zfd));
    const m: l.fd_t = @intCast(l.memfd_create("c", l.MFD.CLOEXEC | l.MFD.ALLOW_SEALING));
    defer _ = l.close(m);
    _ = l.write(m, "body", 4);
    try t.expect(!contentFdOk(m)); // not sealed yet
    _ = l.fcntl(m, 1033, 0x1 | 0x2 | 0x4 | 0x8); // F_ADD_SEALS: SEAL, SHRINK, GROW, WRITE
    try t.expect(contentFdOk(m));
    var sp: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.SEQPACKET | l.SOCK.CLOEXEC, 0, &sp)) == .SUCCESS);
    defer _ = l.close(sp[0]);
    defer _ = l.close(sp[1]);
    try t.expect(ackFdOk(sp[1]));
    var st: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0, &st)) == .SUCCESS);
    defer _ = l.close(st[0]);
    defer _ = l.close(st[1]);
    try t.expect(!ackFdOk(st[1]));
}

test "a charge that exhausts the tokens still charges the money" {
    const t = std.testing;
    const z = std.mem.zeroes([32]u8);
    var b = abi.cap.Budget{ .tokens = 10, .money = 100 };
    const dim = chargeBudget(&b, .{ .outcome = .allowed, .role = "r", .model_id = "m", .backend = "b", .prompt_hash = z, .resp_hash = z, .input = 20, .cost = 30 });
    try t.expectEqual(abi.Budget.tokens, dim.?);
    try t.expectEqual(@as(u64, 0), b.tokens);
    try t.expectEqual(@as(u64, 70), b.money);
}
