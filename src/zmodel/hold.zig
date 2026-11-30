//! Relaying a back end's response to the cell while holding back its end (08-models GW-04). The
//! response is buffered whole, bounded by `body_max` (MR-05), for the usage and the response hash
//! (MB-02, ML-01); of that buffer, all but the last `window` bytes are passed on as they arrive.
//! A response that is not streamed is held whole (`window` = `body_max`); a stream passes all but
//! its last `stream_window` bytes, which hold its final usage and stop events. The gateway reports
//! the call, and only when the daemon accepts the entry (on stable storage, LE-05) does it pass
//! the held bytes; otherwise the cell never receives a complete response. A response longer than
//! the bound is cut: nothing more reaches the cell, and the call settles at its reservation.

const std = @import("std");
const l = std.os.linux;

pub const body_max = 32 * 1024 * 1024;
pub const chunk_max = 64 * 1024;
pub const stream_window = 64 * 1024;

pub const Hold = struct {
    gpa: std.mem.Allocator,
    conn: l.fd_t,
    window: usize,
    /// The whole response as received, up to `body_max`.
    resp: std.ArrayListUnmanaged(u8) = .empty,
    /// How much of `resp` the cell has been given.
    sent: usize = 0,
    /// Set when the response outgrew the bound (or the buffer could not grow): fail closed.
    over: bool = false,
    /// False once a write to the cell failed: the rest is still read (to settle) but not sent.
    cell_ok: bool = true,

    /// `window` is how many trailing bytes are held: `body_max` for a response that is not
    /// streamed (all of it), `stream_window` for a stream (GW-04).
    pub fn init(gpa: std.mem.Allocator, conn: l.fd_t, window: usize) Hold {
        return .{ .gpa = gpa, .conn = conn, .window = window };
    }

    /// Whether the response outgrew the buffer kept of it (its usage is then not trusted, MB-02).
    pub fn cut(self: *const Hold) bool {
        return self.over;
    }

    pub fn deinit(self: *Hold) void {
        self.resp.deinit(self.gpa);
    }

    /// Takes the next bytes read from the back end and passes on what falls out of the window.
    pub fn feed(self: *Hold, bytes: []const u8) void {
        if (self.over) return;
        if (self.resp.items.len + bytes.len > body_max) {
            self.over = true;
            return;
        }
        self.resp.appendSlice(self.gpa, bytes) catch {
            self.over = true;
            return;
        };
        const len = self.resp.items.len;
        if (len > self.window) self.pass(len - self.window);
    }

    /// Ends the response: the held bytes are passed only if `accepted` and the response was not
    /// cut (GW-04).
    pub fn finish(self: *Hold, accepted: bool) void {
        if (accepted and !self.over) self.pass(self.resp.items.len);
    }

    /// Writes `resp[sent..upto]` to the cell.
    fn pass(self: *Hold, upto: usize) void {
        if (upto <= self.sent or !self.cell_ok) return;
        if (!writeAll(self.conn, self.resp.items[self.sent..upto])) self.cell_ok = false;
        self.sent = upto;
    }

    /// The response body (after the head) as buffered.
    pub fn body(self: *const Hold) []const u8 {
        const r = self.resp.items;
        if (std.mem.indexOf(u8, r, "\r\n\r\n")) |i| return r[i + 4 ..];
        return r;
    }

    /// The response's HTTP status code, or 0 if the head is not a status line.
    pub fn status(self: *const Hold) u16 {
        const r = self.resp.items;
        if (r.len < 12 or !std.mem.startsWith(u8, r, "HTTP/1.")) return 0;
        return std.fmt.parseInt(u16, r[9..12], 10) catch 0;
    }
};

pub fn writeAll(fd: l.fd_t, buf: []const u8) bool {
    var off: usize = 0;
    while (off < buf.len) {
        const w = l.write(fd, buf[off..].ptr, buf.len - off);
        if (l.errno(w) != .SUCCESS or w == 0) return false;
        off += @intCast(w);
    }
    return true;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

fn readNow(fd: l.fd_t, buf: []u8) usize {
    const r = l.recvfrom(fd, buf.ptr, buf.len, l.MSG.DONTWAIT, null, null);
    return if (l.errno(r) == .SUCCESS) @intCast(r) else 0;
}

test "a response that is not streamed is held whole until the entry is accepted" {
    var sp: [2]i32 = undefined;
    try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &sp)) == .SUCCESS);
    defer _ = l.close(sp[0]);
    defer _ = l.close(sp[1]);
    var h = Hold.init(t.allocator, sp[1], body_max);
    defer h.deinit();
    h.feed("HTTP/1.1 200 OK\r\n\r\n");
    h.feed("{\"a\":");
    h.feed("1}");
    var buf: [128]u8 = undefined;
    try t.expectEqual(@as(usize, 0), readNow(sp[0], &buf)); // nothing before the acceptance
    try t.expectEqualStrings("{\"a\":1}", h.body());
    try t.expectEqual(@as(u16, 200), h.status());
    try t.expect(!h.cut());
    h.finish(true);
    try t.expectEqualStrings("HTTP/1.1 200 OK\r\n\r\n{\"a\":1}", buf[0..readNow(sp[0], &buf)]);
}

test "a stream passes all but its last window, which waits for the acceptance" {
    var sp: [2]i32 = undefined;
    try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &sp)) == .SUCCESS);
    defer _ = l.close(sp[0]);
    defer _ = l.close(sp[1]);
    var h = Hold.init(t.allocator, sp[1], 4);
    defer h.deinit();
    h.feed("abcdef");
    var buf: [64]u8 = undefined;
    try t.expectEqualStrings("ab", buf[0..readNow(sp[0], &buf)]);
    h.feed("gh"); // a short last read: the window still holds the four last bytes
    try t.expectEqualStrings("cd", buf[0..readNow(sp[0], &buf)]);
    h.finish(true);
    try t.expectEqualStrings("efgh", buf[0..readNow(sp[0], &buf)]);
}

test "a refused acceptance drops what is held" {
    var sp: [2]i32 = undefined;
    try t.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &sp)) == .SUCCESS);
    defer _ = l.close(sp[0]);
    defer _ = l.close(sp[1]);
    var h = Hold.init(t.allocator, sp[1], body_max);
    defer h.deinit();
    h.feed("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
    h.feed("ok");
    h.finish(false);
    var buf: [128]u8 = undefined;
    try t.expectEqual(@as(usize, 0), readNow(sp[0], &buf));
}
