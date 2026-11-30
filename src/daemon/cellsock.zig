//! The per-cell socket (10-interfaces sec. 1, HD-01): each cell has its own listening socket, bound
//! into its view at `/run/zcore/cell.sock`. The daemon takes the cell's identity from the accepting
//! socket, never from a message (R-API-03), so every request is already attributed to `cell`.
//!
//! This module is the op server: it reads JSON frames (`abi.wire`, SP-01), serves `hello`, `caps`
//! and `secret` (SE-02 `fd` delivery over `SCM_RIGHTS`), and holds the OV-10 check point. The other
//! effectful ops (`exec`, `spawn`, `stop`, `ledger.read`, `snap`) are refused until their increments.

const std = @import("std");
const abi = @import("abi");
const wire = abi.wire;
const cap = abi.cap;
const caps = @import("caps.zig");
const control = @import("control.zig");
const secrets = @import("secrets.zig");
const linux = @import("linux");
const Ledger = @import("ledger.zig").Ledger;
const l = std.os.linux;

/// The host path of a cell's own socket (HD-01): `<run>/cells/<id>.sock`, distinct per cell so the
/// accepting socket names the cell.
pub fn sockPath(arena: std.mem.Allocator, control_sock: []const u8, id: u64) ![:0]const u8 {
    const dir = std.fs.path.dirname(control_sock) orelse "/run/zcore";
    return std.fmt.allocPrintSentinel(arena, "{s}/cells/{d}.sock", .{ dir, id }, 0);
}

/// The OV-10 check point result: the looked-up record, or the code to refuse with.
pub const Checked = union(enum) {
    ok: cap.Record,
    deny: wire.Code,
};

/// The OV-10 check point (01-overview sec. 6): look a capability up by handle (HD-02) and check its
/// type and right -- missing handle `not_found`, revoked `revoked`, wrong type/right `denied`.
pub fn checkpoint(tables: *caps.Tables, cell: cap.CellId, handle: u32, want: cap.Type, right: cap.Right) Checked {
    const r = tables.get(cell, handle) orelse return .{ .deny = .not_found };
    if (r.state == .revoked) return .{ .deny = .revoked };
    if (r.type != want or !r.rights.contains(right)) return .{ .deny = .denied };
    return .{ .ok = r.* };
}

/// The most connections open on one cell's socket at once, and the per-connection frame buffer (a
/// larger frame closes the connection; the ops served are far smaller).
pub const max_conns = 8;
const conn_buf_len = 4 + 192 * 1024; // a `spawn` frame is the largest (02-cells DL-14)

/// One accepted connection: its non-blocking descriptor, whether it said `hello`, whether the peer
/// was checked, and the frame bytes read so far (SP-01).
pub const Conn = struct {
    fd: l.fd_t,
    /// The version of the connection's `hello`, 0 before it (SP-04, SP-12).
    greeted: u32 = 0,
    peer_ok: bool = false,
    len: usize = 0,
    buf: [conn_buf_len]u8 = undefined,
};

/// The connections open on one cell's socket. The daemon polls these in its monitor loop and serves
/// them without ever blocking it (OV-11): reads and writes are non-blocking, a write that cannot
/// finish closing the connection rather than stall the daemon.
pub const ConnSet = struct {
    conns: [max_conns]Conn = undefined,
    n: usize = 0,

    /// Accepts one pending connection when there is room (a full set drops it; it retries).
    pub fn acceptOne(self: *ConnSet, listener: l.fd_t) void {
        if (self.n == max_conns) return;
        const rc = l.accept4(listener, null, null, l.SOCK.NONBLOCK | l.SOCK.CLOEXEC);
        if (l.errno(rc) != .SUCCESS) return;
        self.conns[self.n] = .{ .fd = @intCast(rc) };
        self.n += 1;
    }

    /// Fills `out` with one pollfd per open connection (in order) and returns the count.
    pub fn fillPoll(self: *const ConnSet, out: []l.pollfd) usize {
        for (self.conns[0..self.n], 0..) |c, i| {
            out[i] = .{ .fd = c.fd, .events = l.POLL.IN, .revents = 0 };
        }
        return self.n;
    }

    /// Services every ready connection (in `fillPoll` order), then drops those that closed.
    /// `spawner` is the run's tree, which answers a `spawn` (02-cells DL-15), or `null`.
    pub fn serviceReady(self: *ConnSet, revents: []const l.pollfd, gpa: std.mem.Allocator, cell: cap.CellId, tables: *caps.Tables, store: *const secrets.Store, ledger: *Ledger, cell_uid: u32, spawner: anytype) void {
        for (self.conns[0..self.n], 0..) |*c, i| {
            if (i < revents.len and revents[i].revents != 0 and !service(c, gpa, cell, tables, store, ledger, cell_uid, spawner)) {
                _ = l.close(c.fd);
                c.fd = -1; // marked closed; compacted out below
            }
        }
        var w: usize = 0;
        var k: usize = 0;
        while (k < self.n) : (k += 1) {
            if (self.conns[k].fd != -1) {
                if (w != k) self.conns[w] = self.conns[k];
                w += 1;
            }
        }
        self.n = w;
    }

    pub fn closeAll(self: *ConnSet) void {
        for (self.conns[0..self.n]) |c| _ = l.close(c.fd);
        self.n = 0;
    }
};

/// Reads what is available on `conn` without blocking and answers every complete frame; false means
/// close the connection (peer closed, malformed/oversize frame, or a write that could not finish).
fn service(conn: *Conn, gpa: std.mem.Allocator, cell: cap.CellId, tables: *caps.Tables, store: *const secrets.Store, ledger: *Ledger, cell_uid: u32, spawner: anytype) bool {
    // The 0666 socket lets the cell (a subordinate uid) connect; confirm the peer is the cell's one
    // mapped uid (SO_PEERCRED, unforgeable), so no other host-local uid can fetch its secrets.
    if (!conn.peer_ok) {
        if ((linux.peerUid(conn.fd) orelse return false) != cell_uid) return false;
        conn.peer_ok = true;
    }
    if (conn.len == conn.buf.len) return false; // a frame larger than the buffer
    const got = l.read(conn.fd, conn.buf[conn.len..].ptr, conn.buf.len - conn.len);
    switch (l.errno(got)) {
        .SUCCESS => {},
        .AGAIN => return true, // nothing to read now
        else => return false,
    }
    if (got == 0) return false; // the peer closed
    conn.len += got;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    while (conn.len >= 4) {
        const flen = wire.frameLen(conn.buf[0..4].*);
        if (flen == 0 or flen > conn.buf.len - 4) return false; // malformed or too large
        if (conn.len < 4 + flen) return true; // the rest has not arrived
        _ = arena_state.reset(.retain_capacity);
        const reply = dispatch(arena_state.allocator(), &conn.greeted, cell, tables, store, conn.buf[4 .. 4 + flen]) orelse return false;
        if (reply.read) |rd| {
            if (@TypeOf(spawner) == @TypeOf(null)) return false; // no run's tree: never a cell's socket
            if (!@import("readops.zig").perCell(spawner, cell.id, conn.fd, rd)) return false; // a torn or unmade answer closes it
        } else if (reply.spawn) |sp| {
            if (@TypeOf(spawner) == @TypeOf(null)) {
                if (!send(conn.fd, errReply(arena_state.allocator(), sp.id, .unknown_op, "spawn") orelse return false)) return false;
            } else @import("subspawn.zig").handle(spawner, cell.id, conn.fd, sp, conn.greeted);
        } else if (!send(conn.fd, reply)) return false;
        // A delivered secret is ledgered by name only, never its value (SE-03, R-CAP-05).
        if (reply.deliver) |d| ledger.netEvent(cell.id, .secret_deliver, .allowed, d.handle, d.name);
        const used = 4 + flen;
        std.mem.copyForwards(u8, conn.buf[0 .. conn.len - used], conn.buf[used..conn.len]);
        conn.len -= used;
    }
    return true;
}

/// Sends a reply: a plain frame, or (secret `fd`) one with a sealed descriptor over `SCM_RIGHTS`.
fn send(fd: l.fd_t, reply: Reply) bool {
    if (reply.fd < 0) return writeFrame(fd, reply.body);
    const ok = control.sendFrameFd(fd, reply.body, reply.fd);
    _ = l.close(reply.fd);
    return ok;
}

/// One reply: the frame `body`, an optional descriptor to attach over `SCM_RIGHTS` (secret `fd`
/// delivery, -1 otherwise), and an optional `deliver` the caller ledgers (the name, not the value).
pub const Reply = struct {
    body: []u8,
    fd: l.fd_t = -1,
    deliver: ?Deliver = null,
    /// A `spawn` request (02-cells DL-14) the run's tree answers itself, after its checks.
    spawn: ?@import("subwire.zig").SpawnArgs = null,
    read: ?@import("subwire.zig").ReadOp = null, // a subtree read, the tree's (02-cells DL-29)
};

pub const Deliver = struct { handle: u32, name: []const u8 };

/// Parses one request frame and returns the reply, or null to close the connection (a bad frame, or
/// out of memory). The first request must be `hello` (SP-04); nothing else is served until greeted.
pub fn dispatch(arena: std.mem.Allocator, greeted: *u32, cell: cap.CellId, tables: *caps.Tables, store: *const secrets.Store, body: []const u8) ?Reply {
    const h = wire.head(arena, body) catch return errReply(arena, 0, .bad_message, "frame");
    const id = h.value.id;
    const op = h.value.op;
    if (greeted.* == 0 and !std.mem.eql(u8, op, "hello"))
        return errReply(arena, id, .bad_message, "hello first");
    if (std.mem.eql(u8, op, "hello")) { // once per connection: its version holds after (SP-12)
        if (greeted.* != 0) return errReply(arena, id, .bad_message, "hello again");
        return plain(hello(arena, greeted, id, cell, body));
    }
    if (h.value.v != greeted.*) return errReply(arena, id, .version, wire.version_mismatch); // SP-12
    if (std.mem.eql(u8, op, "caps")) return plain(capsOp(arena, id, cell, tables));
    if (std.mem.eql(u8, op, "secret")) return secretOp(arena, id, cell, tables, store, body);
    if (std.mem.eql(u8, op, "spawn")) { // the run's tree checks and answers it (02-cells DL-15)
        const req = wire.request(@import("subwire.zig").SpawnArgs, arena, body) catch return errReply(arena, id, .bad_message, "spawn");
        return .{ .body = &.{}, .spawn = req.value };
    }
    if (@import("subwire.zig").readOf(arena, op, body)) |rd| return if (rd) |r| .{ .body = &.{}, .read = r } else errReply(arena, id, .bad_message, op);
    // The other effectful ops (exec, stop, snap) arrive in their own increments.
    return errReply(arena, id, .unknown_op, op);
}

/// Serves `secret` (SE-02 `fd`): the OV-10 check point requires a `secret` capability with the `fd`
/// right (CK-03); the daemon hands the value back as a sealed read-only descriptor. The value is in
/// no response field, only the name, which the caller ledgers as `secret.deliver` (SE-03).
fn secretOp(arena: std.mem.Allocator, id: u64, cell: cap.CellId, tables: *caps.Tables, store: *const secrets.Store, body: []const u8) ?Reply {
    const req = wire.request(wire.Secret, arena, body) catch return errReply(arena, id, .bad_message, "secret");
    switch (checkpoint(tables, cell, req.value.handle, .secret, .fd)) {
        .deny => |code| return errReply(arena, id, code, "secret"),
        .ok => |rec| {
            const fd = store.deliver(rec.resource.secret);
            if (fd < 0) return errReply(arena, id, .not_found, "secret"); // missing or unreadable value
            const b = wire.encodeOk(arena, id, .{ .secret = rec.resource.secret }) catch {
                _ = l.close(fd);
                return null;
            };
            return .{ .body = b, .fd = fd, .deliver = .{ .handle = rec.handle, .name = rec.resource.secret } };
        },
    }
}

fn plain(body: ?[]u8) ?Reply { // a plain-body op result (no descriptor, no ledger entry)
    return .{ .body = body orelse return null };
}

fn hello(arena: std.mem.Allocator, greeted: *u32, id: u64, cell: cap.CellId, body: []const u8) ?[]u8 {
    const req = wire.request(wire.Hello, arena, body) catch return err(arena, id, .bad_message, "hello");
    const served = wire.negotiate(req.value.version) orelse
        return err(arena, id, .version, "unsupported protocol version");
    greeted.* = req.value.version;
    return wire.encodeOk(arena, id, .{ .version = served, .cell = cell.id }) catch null;
}

fn errReply(arena: std.mem.Allocator, id: u64, code: wire.Code, detail: []const u8) ?Reply {
    return plain(err(arena, id, code, detail));
}

/// `caps`: the cell's own live handles with type and rights (10-interfaces sec. 1); a revoked handle is not listed (HD-04).
fn capsOp(arena: std.mem.Allocator, id: u64, cell: cap.CellId, tables: *caps.Tables) ?[]u8 {
    const Entry = struct { handle: u32, type: []const u8, rights: []const []const u8 };
    const records = tables.cellRecords(cell);
    var list: std.ArrayList(Entry) = .empty;
    for (records) |r| {
        if (r.state != .live) continue;
        const rights = rightNames(arena, r.rights) catch return null;
        list.append(arena, .{ .handle = r.handle, .type = @tagName(r.type), .rights = rights }) catch return null;
    }
    return wire.encodeOk(arena, id, .{ .handles = list.items }) catch null;
}

fn rightNames(arena: std.mem.Allocator, set: cap.RightSet) ![]const []const u8 {
    var names: std.ArrayList([]const u8) = .empty;
    var it = set.iterator();
    while (it.next()) |r| try names.append(arena, @tagName(r));
    return names.items;
}

fn err(arena: std.mem.Allocator, id: u64, code: wire.Code, detail: []const u8) ?[]u8 {
    return wire.encodeErr(arena, id, code, detail) catch null;
}

// --- The frame transport over the connection descriptor (SP-01) -------------------------

/// Reads one frame body into `arena`, or null on a clean close or a malformed frame. (SP-01)
fn recvFrame(fd: l.fd_t, arena: std.mem.Allocator) ?[]u8 {
    var len_buf: [4]u8 = undefined;
    if (!readExact(fd, &len_buf)) return null;
    const len = wire.frameLen(len_buf);
    if (len == 0 or len > wire.max_frame) return null;
    const body = arena.alloc(u8, len) catch return null;
    if (!readExact(fd, body)) return null;
    return body;
}

/// Writes one frame: the 4-byte length prefix then the body (SP-01). False on a write error, which
/// the non-blocking caller treats as would-block and closes the connection rather than stall.
fn writeFrame(fd: l.fd_t, body: []const u8) bool {
    if (body.len > wire.max_frame) return false;
    var len_buf: [4]u8 = undefined;
    wire.putFrameLen(&len_buf, @intCast(body.len));
    return writeAll(fd, &len_buf) and writeAll(fd, body);
}

fn readExact(fd: l.fd_t, buf: []u8) bool {
    var i: usize = 0;
    while (i < buf.len) {
        const got = l.read(fd, buf[i..].ptr, buf.len - i);
        if (l.errno(got) != .SUCCESS or got == 0) return false;
        i += got;
    }
    return true;
}

fn writeAll(fd: l.fd_t, buf: []const u8) bool {
    var i: usize = 0;
    while (i < buf.len) {
        const got = l.write(fd, buf[i..].ptr, buf.len - i);
        if (l.errno(got) != .SUCCESS or got == 0) return false;
        i += got;
    }
    return true;
}

// --- Tests ------------------------------------------------------------------------------

const testing = std.testing;
const a_cell = cap.CellId{ .host = 1, .id = 7 };

fn pathRec(cell: cap.CellId, tree: []const u8, rights: cap.RightSet) cap.Record {
    return .{
        .cell = cell,
        .handle = 0,
        .type = .path,
        .resource = .{ .path = tree },
        .rights = rights,
        .origin = .profile,
    };
}

test "the OV-10 check point distinguishes not_found, revoked and denied" {
    var t = caps.Tables.init(testing.allocator);
    defer t.deinit();
    const h = try t.issue(pathRec(a_cell, "/w", cap.RightSet.initOne(.read)));
    try testing.expect(checkpoint(&t, a_cell, h, .path, .read) == .ok);
    try testing.expectEqual(wire.Code.not_found, checkpoint(&t, a_cell, 99, .path, .read).deny);
    try testing.expectEqual(wire.Code.denied, checkpoint(&t, a_cell, h, .path, .write).deny);
    try testing.expectEqual(wire.Code.denied, checkpoint(&t, a_cell, h, .exec, .read).deny);
    _ = t.revoke(a_cell, h);
    try testing.expectEqual(wire.Code.revoked, checkpoint(&t, a_cell, h, .path, .read).deny);
}

fn responseFor(arena: std.mem.Allocator, greeted: *u32, t: *caps.Tables, body: []const u8) []const u8 {
    const store = secrets.Store{};
    return dispatch(arena, greeted, a_cell, t, &store, body).?.body;
}

test "caps lists the cell's own live handles with type and rights" {
    var t = caps.Tables.init(testing.allocator);
    defer t.deinit();
    _ = try t.issue(pathRec(a_cell, "/w", cap.RightSet.initMany(&.{ .read, .write })));
    const revoked = try t.issue(pathRec(a_cell, "/x", cap.RightSet.initOne(.read)));
    _ = t.revoke(a_cell, revoked);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var greeted: u32 = 1;
    const resp = responseFor(arena.allocator(), &greeted, &t, "{\"v\":1,\"id\":5,\"op\":\"caps\"}");
    // One live handle (the revoked one is omitted), typed path with its two rights.
    try testing.expect(std.mem.indexOf(u8, resp, "\"handle\":1") != null);
    try testing.expect(std.mem.indexOf(u8, resp, "\"type\":\"path\"") != null);
    try testing.expect(std.mem.indexOf(u8, resp, "read") != null);
    try testing.expect(std.mem.indexOf(u8, resp, "write") != null);
    try testing.expect(std.mem.indexOf(u8, resp, "\"handle\":2") == null);
}

test "an unimplemented op is refused unknown_op after hello" {
    var t = caps.Tables.init(testing.allocator);
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var greeted: u32 = 1;
    const resp = responseFor(arena.allocator(), &greeted, &t, "{\"v\":1,\"id\":8,\"op\":\"exec\",\"handle\":1}");
    try testing.expect(std.mem.indexOf(u8, resp, "unknown_op") != null);
}

test "the per-cell socket path is under the control socket's directory" {
    const p = try sockPath(testing.allocator, "/run/zcore/zcored.sock", 7);
    defer testing.allocator.free(p);
    try testing.expectEqualStrings("/run/zcore/cells/7.sock", p);
}

test "a frame round-trips over a socket pair" {
    var fds: [2]i32 = undefined;
    const rc = l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &fds);
    try testing.expect(l.errno(rc) == .SUCCESS);
    defer _ = l.close(fds[0]);
    defer _ = l.close(fds[1]);
    try testing.expect(writeFrame(fds[0], "hello body"));
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const got = recvFrame(fds[1], arena.allocator()).?;
    try testing.expectEqualStrings("hello body", got);
}

test "service reads a frame and answers it, then keeps the connection" {
    var t = caps.Tables.init(testing.allocator);
    defer t.deinit();
    var fds: [2]i32 = undefined;
    try testing.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &fds)) == .SUCCESS);
    defer _ = l.close(fds[0]);
    defer _ = l.close(fds[1]);
    // The client writes a hello frame; the server end is serviced.
    try testing.expect(writeFrame(fds[0], "{\"v\":1,\"id\":1,\"op\":\"hello\",\"version\":1}"));
    var conn = Conn{ .fd = fds[1] };
    const store = secrets.Store{};
    var led = Ledger{};
    // The socketpair peer is this test process, so the expected uid is our own.
    try testing.expect(service(&conn, testing.allocator, a_cell, &t, &store, &led, l.getuid(), null));
    try testing.expect(conn.greeted == 1);
    try testing.expectEqual(@as(usize, 0), conn.len); // the frame was consumed
    // The client reads the response frame body.
    var len_buf: [4]u8 = undefined;
    try testing.expect(readExact(fds[0], &len_buf));
    const rbuf = try testing.allocator.alloc(u8, wire.frameLen(len_buf));
    defer testing.allocator.free(rbuf);
    try testing.expect(readExact(fds[0], rbuf));
    try testing.expectEqualStrings("{\"id\":1,\"ok\":{\"version\":2,\"cell\":7}}", rbuf);
}
