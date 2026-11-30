//! The seccomp listeners one monitor serves (02-cells SF-05): the cell's, then one per server cell
//! (08-models MP-07), in the monitor's poll set. Single-threaded: the monitor owns the set.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const Listener = @import("denials.zig").Listener;
const caps = @import("caps.zig");

/// The listeners one monitor serves: its cell's and one per server cell (08-models MP-07).
pub const max_listeners = 1 + abi.models_conf.max_local;

/// The listeners one monitor serves: the cell's first, then one per server cell. Ending is
/// idempotent, so the owner both ends them where the order of entries needs it and defers it for
/// an early return.
pub const Set = struct {
    store: [max_listeners]Listener = undefined,
    n: usize = 0,

    pub fn init(
        cell: u64,
        ret: l.fd_t,
        limit: u32,
        rate: u32,
        refused: u32,
        worker: [:0]const u8,
        tables: *caps.Tables,
        memfd: bool,
    ) Set {
        var s = Set{ .n = 1 };
        s.store[0] = Listener.init(cell, ret, limit, rate, refused, worker, tables, memfd);
        return s;
    }

    /// Adds a listener for each started server cell (`id`, `deny_return`).
    pub fn addServers(
        self: *Set,
        servers: anytype,
        limit: u32,
        rate: u32,
        worker: [:0]const u8,
        tables: *caps.Tables,
    ) void {
        for (servers) |srv| if (srv.deny_return >= 0 and self.n < self.store.len) {
            const quota = abi.Profile.refused_default; // a server cell has no profile (BU-05)
            const ret = srv.deny_return;
            const id = srv.id;
            self.store[self.n] = Listener.init(id, ret, limit, rate, quota, worker, tables, false);
            self.n += 1;
        };
    }

    pub fn slice(self: *Set) []Listener {
        return self.store[0..self.n];
    }

    pub fn endAll(self: *Set, sink: anytype, now: i64) void {
        for (self.slice()) |*d| d.end(sink, now);
    }

    /// Ends the listener of cell `id` alone: a server cell's, once that cell is stopped and before
    /// its end entry, so its last refused calls are answered and summarised.
    pub fn endCell(self: *Set, id: u64, sink: anytype, now: i64) void {
        for (self.slice()) |*d| if (d.cell == id) d.end(sink, now);
    }
};

/// Fills one poll entry per listener into `pfds` and returns how many (at most `max_listeners`).
pub fn fillPoll(deny: []Listener, pfds: []l.pollfd) usize {
    const n = @min(deny.len, max_listeners, pfds.len);
    for (deny[0..n], pfds[0..n]) |*d, *pf| pf.* = .{ .fd = d.pollFd(), .events = l.POLL.IN, .revents = 0 };
    return n;
}

/// One monitor turn for every listener: serves those `pfds` (from `fillPoll`) marks ready, then
/// writes the summary of any elapsed rate window.
pub fn serve(deny: []Listener, pfds: []const l.pollfd, sink: anytype, now: i64) void {
    for (deny[0..pfds.len], pfds) |*d, pf| if (pf.revents != 0) d.ready(pf.revents, sink, now);
    for (deny) |*d| d.tick(sink, now);
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

/// A sink that takes no line; the test below expects none.
const NoLines = struct {
    pub fn appendCell(_: *NoLines, _: u64, _: abi.LedgerKind, _: abi.LedgerOutcome, _: [abi.entry_hash_len]u8, _: []const u8) void {
        @panic("no line expected");
    }
};

test "a server cell's listener ends on its own, before its end entry (review L1)" {
    var tables = caps.Tables.init(t.allocator);
    defer tables.deinit();
    var s = Set.init(1, -1, 8, 8, 8, "", &tables, false);
    const Srv = struct { id: u64, deny_return: l.fd_t };
    const servers = [_]Srv{ .{ .id = 7, .deny_return = -1 }, .{ .id = 8, .deny_return = 99999 } };
    s.addServers(&servers, 8, 8, "", &tables);
    try t.expectEqual(@as(usize, 2), s.n);
    s.store[1].ret = -1; // not a real channel
    var sink = NoLines{};
    s.endCell(8, &sink, 0);
    try t.expectEqual(@as(l.fd_t, -1), s.store[1].pollFd());
}
