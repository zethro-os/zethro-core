//! The epoll set of a run's sub-cells (02-cells DL-22): the loop's `poll` holds it as one
//! descriptor, so the number of cells is not bound by the loop's array. `list` is written afresh
//! each turn, and the set is built again only when it differs from the last or `dirty` says a
//! descriptor number may have been reused, as closing removes a descriptor from the set by itself.
//! Level-triggered, and one `take` reads the whole set, as a set just built reports in index
//! order and would keep starving what lies past one wait's events. The run's `Tree` owns this.

const std = @import("std");
const l = std.os.linux;
const trace = @import("trace.zig");

/// The poll slots of one sub-cell in `list`.
pub const Slots = struct {
    at: usize = 0,
    conns: usize = 0,
    deny: bool = false,
    polled: bool = false,
};

pub const Set = struct {
    ep: l.fd_t = -1,
    /// This turn's descriptors, and in `revents` what the wait reported; what `Tree.serve` reads.
    list: std.ArrayListUnmanaged(l.pollfd) = .empty,
    built: std.ArrayListUnmanaged(l.fd_t) = .empty,
    /// A cell was added, so a number in `list` may be a new descriptor.
    dirty: bool = true,

    /// Makes the set hold `list`, by each one's index. What could not be added leaves `dirty` set,
    /// so the next turn tries again; a worker's `pidfd` of -1 is not a failure.
    pub fn sync(self: *Set, gpa: std.mem.Allocator) void {
        if (self.ep >= 0 and !self.dirty and same(self.built.items, self.list.items)) return;
        trace.emit(.poll_build, self.list.items.len, 0);
        defer trace.emit(.poll_built, self.built.items.len, 0);
        self.close();
        const rc = l.epoll_create1(l.EPOLL.CLOEXEC);
        if (l.errno(rc) != .SUCCESS) return;
        self.ep = @intCast(rc);
        self.built.clearRetainingCapacity();
        self.dirty = false;
        for (self.list.items, 0..) |p, i| {
            self.built.append(gpa, p.fd) catch return;
            var ev = l.epoll_event{ .events = l.EPOLL.IN, .data = .{ .u64 = i } };
            const added = l.errno(l.epoll_ctl(self.ep, l.EPOLL.CTL_ADD, p.fd, &ev));
            if (p.fd >= 0 and added != .SUCCESS) self.dirty = true;
        }
    }

    /// Writes one sub-cell's descriptors; one not listed is still watched each turn.
    pub fn addSub(self: *Set, gpa: std.mem.Allocator, s: @import("subcells.zig").Sub) Slots {
        if (!s.live or s.status != null) return .{};
        const at = self.list.items.len;
        self.list.ensureUnusedCapacity(gpa, 3 + s.conns.n) catch return .{};
        self.list.appendAssumeCapacity(entry(s.pidfd));
        self.list.appendAssumeCapacity(entry(s.listener));
        const c = s.conns.fillPoll(self.list.unusedCapacitySlice());
        self.list.items.len += c;
        const dfd = s.deny.pollFd();
        if (dfd >= 0) self.list.appendAssumeCapacity(entry(dfd));
        return .{ .at = at, .conns = c, .deny = dfd >= 0, .polled = true };
    }

    /// Moves what is ready into `list`'s `revents`; never waits.
    pub fn take(self: *Set) void {
        var evs: [64]l.epoll_event = undefined;
        var passes = self.list.items.len / evs.len + 1; // each wait rotates the ready list
        while (passes > 0) : (passes -= 1) {
            const n = l.epoll_wait(self.ep, &evs, evs.len, 0);
            if (l.errno(n) != .SUCCESS) return;
            for (evs[0..n]) |e| {
                const i: usize = @intCast(e.data.u64);
                const events: i32 = @bitCast(e.events);
                if (i < self.list.items.len) self.list.items[i].revents = @truncate(events);
            }
            if (n < evs.len) return;
        }
    }

    pub fn close(self: *Set) void {
        if (self.ep >= 0) _ = l.close(self.ep);
        self.ep = -1;
    }
};

fn entry(fd: l.fd_t) l.pollfd {
    return .{ .fd = fd, .events = l.POLL.IN, .revents = 0 };
}

fn same(built: []const l.fd_t, list: []const l.pollfd) bool {
    if (built.len != list.len) return false;
    for (built, list) |b, p| if (b != p.fd) return false;
    return true;
}

const t = std.testing;

test "the set reports by index, and is built again when a descriptor changes (DL-22)" {
    var a: [2]l.fd_t = undefined;
    var b: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.pipe2(&a, .{ .CLOEXEC = true })) == .SUCCESS);
    try t.expect(l.errno(l.pipe2(&b, .{ .CLOEXEC = true })) == .SUCCESS);
    var s = Set{};
    defer s.close();
    defer s.list.deinit(t.allocator);
    defer s.built.deinit(t.allocator);
    try s.list.append(t.allocator, .{ .fd = a[0], .events = l.POLL.IN, .revents = 0 });
    s.sync(t.allocator);
    const first = s.ep;
    s.sync(t.allocator);
    try t.expectEqual(first, s.ep); // unchanged, not built again
    try s.list.append(t.allocator, .{ .fd = b[0], .events = l.POLL.IN, .revents = 0 });
    s.sync(t.allocator);
    _ = l.write(b[1], "x", 1);
    s.take();
    try t.expectEqual(@as(i16, 0), s.list.items[0].revents);
    try t.expectEqual(@as(i16, l.POLL.IN), s.list.items[1].revents);
    s.dirty = true;
    s.sync(t.allocator);
    try t.expect(!s.dirty);
    for (a ++ b) |fd| _ = l.close(fd);
}

test "a set just built reports past one wait's events (DL-22)" {
    var p: [2]l.fd_t = undefined;
    try t.expect(l.errno(l.pipe2(&p, .{ .CLOEXEC = true })) == .SUCCESS);
    defer for (p) |fd| {
        _ = l.close(fd);
    };
    _ = l.write(p[1], "x", 1);
    var s = Set{};
    defer s.close();
    defer s.list.deinit(t.allocator);
    defer s.built.deinit(t.allocator);
    var dups: [100]l.fd_t = undefined;
    for (&dups) |*d| {
        d.* = @intCast(l.fcntl(p[0], l.F.DUPFD_CLOEXEC, 0));
        try s.list.append(t.allocator, entry(d.*));
    }
    defer for (dups) |fd| {
        _ = l.close(fd);
    };
    s.sync(t.allocator);
    s.take();
    for (s.list.items) |e| try t.expectEqual(@as(i16, l.POLL.IN), e.revents);
}
