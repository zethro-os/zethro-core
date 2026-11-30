//! The daemon's live runs (01-overview OV-15): each run's requester, top-level cell, tree and
//! server cells, the cell cap across every run (02-cells DL-22), and the ops handed to a run's
//! loop (10-interfaces CM-11). One lock orders the daemon's work; a run's loop and a
//! connection's thread hold it, and let go of it only for a wait that touches nothing shared.

const std = @import("std");
const c = std.c;
const l = std.os.linux;
const abi = @import("abi");
const subcells = @import("subcells.zig");
const revoke = @import("revoke.zig");

/// At most as many runs as cells (config's bound of `--max-cells`): each run holds a live cell.
pub const max_runs = 512;

var mutex: c.pthread_mutex_t = .{};
var cond: c.pthread_cond_t = .{};
threadlocal var holding = false;

pub fn lock() void {
    _ = c.pthread_mutex_lock(&mutex);
    holding = true;
}

pub fn unlock() void {
    holding = false;
    _ = c.pthread_mutex_unlock(&mutex);
}

/// Lets go of the lock for a wait that touches nothing shared, when this thread holds it; true
/// when it did, for `relock`.
pub fn release() bool {
    if (!holding) return false;
    unlock();
    return true;
}

pub fn relock(was: bool) void {
    if (was) lock();
}

/// Takes the lock for a short write when this thread does not hold it; true when it took it, for
/// `relock`'s opposite, `drop`.
pub fn hold() bool {
    if (holding) return false;
    lock();
    return true;
}

pub fn drop(took: bool) void {
    if (took) unlock();
}

/// An op that changes a cell, handed by a connection's thread to the loop of the run that holds
/// the cell, which answers it in its next turn (CM-11).
pub const Mail = struct {
    uid: u32,
    body: []const u8,
    arena: std.mem.Allocator,
    answer: ?[]u8 = null,
    done: bool = false,
    next: ?*Mail = null,

    /// Waits, letting go of the lock, until the run answered it or ended.
    pub fn wait(m: *const Mail) void {
        while (!m.done) {
            holding = false;
            _ = c.pthread_cond_wait(&cond, &mutex);
            holding = true;
        }
    }

    fn refuse(m: *Mail) void {
        const id = if (abi.wire.head(m.arena, m.body)) |h| h.value.id else |_| 0;
        m.answer = revoke.err(m.arena, id, .not_found, "cell");
        m.done = true;
    }
};

/// One live run, from its admission to its top-level cell's end; it lives in its thread's frame.
pub const Live = struct {
    uid: u32,
    root: u64 = 0,
    tree: ?*subcells.Tree = null,
    servers: []const u64 = &.{},
    /// The control of the loop's current incarnation; none while the cell is built.
    rev: ?*revoke.Server = null,
    /// An eventfd the loop polls: a mail was posted.
    wake: l.fd_t = -1,
    head: ?*Mail = null,
    tail: ?*Mail = null,

    /// The run's top-level cell, one of its server cells, or a sub-cell it made, ended or not.
    pub fn holds(self: *const Live, cell: u64) bool {
        if (cell == self.root) return true;
        if (std.mem.indexOfScalar(u64, self.servers, cell) != null) return true;
        const t = self.tree orelse return false;
        for (t.known.items) |k| if (k.id == cell) return true;
        return false;
    }

    /// The cells of the run the cap counts: its top-level cell and its live sub-cells.
    fn cells(self: *const Live) u32 {
        return 1 + if (self.tree) |t| t.liveCount() else 0;
    }

    pub fn post(self: *Live, m: *Mail) void {
        if (self.tail) |t| t.next = m else self.head = m;
        self.tail = m;
        if (self.wake >= 0) _ = l.write(self.wake, std.mem.asBytes(&@as(u64, 1)), 8);
    }

    /// The loop's turn for its mail: each op answered by the incarnation's control, in order.
    pub fn serveMail(self: *Live, rev: *revoke.Server) void {
        var n: u64 = 0;
        if (self.wake >= 0) _ = l.read(self.wake, std.mem.asBytes(&n), 8);
        var next = self.head; // the queue taken whole, so a mail posted meanwhile waits its turn
        self.head = null;
        self.tail = null;
        while (next) |m| {
            next = m.next;
            m.answer = rev.change(m.arena, m.uid, m.body);
            m.done = true;
        }
        _ = c.pthread_cond_broadcast(&cond);
    }
};

pub const Table = struct {
    runs: [max_runs]*Live = undefined,
    n: usize = 0,

    /// Admits `live` and gives it the next identifier, unless the daemon's cells are at `max`:
    /// then nothing is taken (DL-22).
    pub fn admit(self: *Table, live: *Live, max: u32, next: *u64) bool {
        if (self.n == max_runs or self.cells() >= max) return false;
        live.root = next.*;
        next.* += 1;
        self.runs[self.n] = live;
        self.n += 1;
        return true;
    }

    /// Removes a run that ended; an op still handed to it is `not_found`, as for any cell of no
    /// live run.
    pub fn remove(self: *Table, live: *Live) void {
        for (self.runs[0..self.n], 0..) |r, i| if (r == live) {
            self.runs[i] = self.runs[self.n - 1];
            self.n -= 1;
            break;
        };
        while (live.head) |m| {
            live.head = m.next;
            m.refuse();
        }
        live.tail = null;
        if (live.wake >= 0) _ = l.close(live.wake);
        live.wake = -1;
        _ = c.pthread_cond_broadcast(&cond);
    }

    pub fn cells(self: *const Table) u32 {
        var n: u32 = 0;
        for (self.runs[0..self.n]) |r| n += r.cells();
        return n;
    }

    /// The cells of every run but the one of top-level cell `root` (DL-15 step 5).
    pub fn cellsBesides(self: *const Table, root: u64) u32 {
        var n: u32 = 0;
        for (self.runs[0..self.n]) |r| if (r.root != root) {
            n += r.cells();
        };
        return n;
    }

    /// The live run of `uid` that holds `cell`; none for a cell of another uid's run (CM-11).
    pub fn holder(self: *Table, uid: u32, cell: u64) ?*Live {
        for (self.runs[0..self.n]) |r| if (r.uid == uid and r.holds(cell)) return r;
        return null;
    }

    pub fn all(self: *Table) []*Live {
        return self.runs[0..self.n];
    }
};

/// Waits until no run is left, as a stop's runs end (11-packaging US-04), and returns with the
/// lock held: whoever called it is the last to write.
pub fn awaitNone() void {
    while (true) : (_ = l.nanosleep(&.{ .sec = 0, .nsec = 20_000_000 }, null)) {
        lock();
        if (table.n == 0) return;
        unlock();
    }
}

/// The daemon's runs and its next cell identifier (OV-11), shared by every run under the lock.
pub var table: Table = .{};
pub var next_id: u64 = 1;
