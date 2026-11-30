//! The daemon's per-cell capability tables (03-capabilities sec. 4). Each cell has its own
//! table of records; a handle is a serial number into that one table (HD-02, HD-03). The
//! daemon looks a handle up only in the table of the cell whose socket carried it, so a
//! handle cannot be replayed across cells (R-CAP-02). A handle is never reused within a cell
//! (HD-04): a revoked record stays and fails with `revoked`.
//!
//! The tables are the daemon's live state; they equal the result of replaying the ledger
//! (CR-03, KV-04), which the ledger increment (C04) wires in. Here they are built and
//! revoked in process. A record's resource slices are owned by the caller (the per-cell
//! arena), not by the table.

const std = @import("std");
const abi = @import("abi");
const cap = abi.cap;
const Ledger = @import("ledger.zig").Ledger;

pub const Tables = struct {
    gpa: std.mem.Allocator,
    cells: std.AutoHashMapUnmanaged(cap.CellId, Cell) = .empty,

    const Cell = struct { records: std.ArrayListUnmanaged(cap.Record) = .empty };

    pub fn init(gpa: std.mem.Allocator) Tables {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *Tables) void {
        var it = self.cells.valueIterator();
        while (it.next()) |c| c.records.deinit(self.gpa);
        self.cells.deinit(self.gpa);
        self.* = undefined;
    }

    pub const IssueError = error{ InvalidRights, Unrecordable } || std.mem.Allocator.Error;

    /// Issues a record into its cell's table (CR-01), assigns the next serial handle (from 1,
    /// never reused), and returns it. `record.handle` is set by this call. The record's rights
    /// must be within its type's closed set (TY-01), and its form must fit a ledger entry
    /// (OV-12: a record that cannot be recorded does not exist), or it is refused.
    pub fn issue(self: *Tables, record: cap.Record) IssueError!u32 {
        if (!record.rightsValid()) return error.InvalidRights;
        if (!abi.capFits(record)) return error.Unrecordable;
        const gop = try self.cells.getOrPut(self.gpa, record.cell);
        if (!gop.found_existing) gop.value_ptr.* = .{};
        const c = gop.value_ptr;
        const handle: u32 = @intCast(c.records.items.len + 1);
        var r = record;
        r.handle = handle;
        try c.records.append(self.gpa, r);
        return handle;
    }

    pub const DeriveError = error{ Widening, NoSource, BadBudgetHandle } || IssueError;

    /// Derives a new record from a source handle, on spawn or `zc grant` (CR-01). The source
    /// must be a live record in `source.cell`. The requested record must be a subset of the
    /// source by its type's rule (AT-01, sec. 6); a widening is refused, a `cap.widen` entry
    /// names both records (AT-02), and nothing is created (R-CAP-03). A derived `model`
    /// capability's budget handle must name a live budget record in the derived record's own
    /// cell (sec. 6, `model`); this table check is the one `attenuates` leaves to derivation.
    /// On success the record is issued with origin `derived` and parent the source.
    pub fn derive(self: *Tables, led: *Ledger, source: cap.Ref, requested: cap.Record) DeriveError!u32 {
        const src_ptr = self.get(source.cell, source.handle) orelse return error.NoSource;
        if (src_ptr.state != .live) return error.NoSource;
        // By value: `issue` below may reallocate the source cell's list, and the check must
        // read a stable source (the `get` aliasing rule).
        const src = src_ptr.*;
        if (!cap.attenuates(src, requested)) {
            led.widened(requested, source);
            return error.Widening;
        }
        if (requested.type == .model) {
            const bh = requested.resource.model.budget_handle;
            const b = self.get(requested.cell, bh) orelse return error.BadBudgetHandle;
            if (b.state != .live or b.type != .budget) return error.BadBudgetHandle;
        }
        var r = requested;
        r.origin = .derived;
        r.parent = source;
        r.state = .live; // the trusted constructor issues a live record, whatever the caller set
        return self.issue(r);
    }

    /// The record named by `(cell, handle)`, or null. Looked up only in `cell`'s own table
    /// (HD-02): the same number from another cell names that cell's record or nothing.
    ///
    /// The returned pointer is into the cell's record list and is invalidated by a later
    /// `issue` into the same cell (the list may reallocate). Use it within one request and do
    /// not hold it across an `issue`; re-resolve by handle instead.
    pub fn get(self: *Tables, cell: cap.CellId, handle: u32) ?*cap.Record {
        const c = self.cells.getPtr(cell) orelse return null;
        if (handle == 0 or handle > c.records.items.len) return null;
        return &c.records.items[handle - 1];
    }

    /// The records of `cell`'s own table in handle order, or an empty slice when the cell has
    /// no table yet. The `caps` operation lists these (10-interfaces sec. 1). The slice is
    /// invalidated by a later `issue` into the same cell; read it within one request.
    pub fn cellRecords(self: *Tables, cell: cap.CellId) []const cap.Record {
        const c = self.cells.getPtr(cell) orelse return &.{};
        return c.records.items;
    }

    /// Whether `(cell, handle)` names a live record that grants `right` on `type`. A revoked
    /// or absent handle, or the wrong type, is not granted (HD-04).
    pub fn grants(self: *Tables, cell: cap.CellId, handle: u32, t: cap.Type, right: cap.Right) bool {
        const r = self.get(cell, handle) orelse return false;
        return r.state == .live and r.type == t and r.rights.contains(right);
    }

    /// Revokes `(cell, handle)` and all its descendants across the tables, in one step (RV-01),
    /// and returns how many records were revoked (the record plus its descendants; 0 if the
    /// handle is absent or already revoked). A revoked record keeps no live descendant (KV-03).
    pub fn revoke(self: *Tables, cell: cap.CellId, handle: u32) u32 {
        return self.revokeCollect(cell, handle, null);
    }

    /// `revoke`, and in addition appends every revoked record to `sink` (if given) so the caller
    /// can apply each type's kernel effect (sec. 8) and name the descendants in the ledger entry
    /// (RV-04). The revocation (a state change) always completes; a `sink` append that runs out
    /// of memory is dropped, so the reported list may be short -- the daemon sizes nothing by it.
    pub fn revokeCollect(self: *Tables, cell: cap.CellId, handle: u32, out: ?*std.ArrayListUnmanaged(cap.Record)) u32 {
        const r = self.get(cell, handle) orelse return 0;
        if (r.state == .revoked) return 0;
        r.state = .revoked;
        if (out) |o| o.append(self.gpa, r.*) catch {};
        return 1 + self.revokeChildrenOf(.{ .cell = cell, .handle = handle }, out);
    }

    fn revokeChildrenOf(self: *Tables, parent: cap.Ref, out: ?*std.ArrayListUnmanaged(cap.Record)) u32 {
        var revoked: u32 = 0;
        var it = self.cells.valueIterator();
        while (it.next()) |c| {
            for (c.records.items) |*rec| {
                if (rec.state != .live) continue;
                const p = rec.parent orelse continue;
                if (refEq(p, parent)) {
                    rec.state = .revoked;
                    if (out) |o| o.append(self.gpa, rec.*) catch {};
                    revoked += 1 + self.revokeChildrenOf(.{ .cell = rec.cell, .handle = rec.handle }, out);
                }
            }
        }
        return revoked;
    }
};

fn refEq(a: cap.Ref, b: cap.Ref) bool {
    return a.cell.host == b.cell.host and a.cell.id == b.cell.id and a.handle == b.handle;
}

/// Rebuilds the tables by replaying ledger `entries` (CR-03, KV-04): `cap.grant` issues a record
/// of the origin it names, `cap.derive` one under its source, and `cap.revoke` revokes a handle
/// and its descendants. Entries must be in ledger order, so the
/// serial handles are reproduced exactly; `host` is the holder cells' host number (an entry
/// carries only the cell id). Other kinds are ignored. The caller owns the returned tables and
/// keeps `entries` alive while using them (a path resource borrows an entry's detail bytes).
pub fn replay(gpa: std.mem.Allocator, entries: []const abi.LedgerEntry, host: u64) !Tables {
    var t = Tables.init(gpa);
    errdefer t.deinit();
    for (entries) |e| {
        const cell = cap.CellId{ .host = host, .id = e.cell };
        switch (e.kind) {
            .cap_grant => {
                const g = abi.decodeGranted(gpa, e.detail) catch continue;
                _ = try t.issue(.{ .cell = cell, .handle = 0, .type = g.grant.type, .resource = g.grant.resource, .rights = g.grant.rights, .origin = g.origin, .strict = g.grant.strict }); // LC-03
            },
            .cap_derive => {
                const d = abi.decodeDerived(gpa, e.detail) catch continue;
                const from = cap.Ref{ .cell = .{ .host = host, .id = d.cell }, .handle = d.handle };
                _ = try t.issue(.{ .cell = cell, .handle = 0, .type = d.grant.type, .resource = d.grant.resource, .rights = d.grant.rights, .origin = .derived, .parent = from, .strict = d.grant.strict });
            },
            .cap_revoke => _ = t.revoke(cell, e.handle),
            else => {},
        }
    }
    return t;
}

// --- Tests ------------------------------------------------------------------------------

const testing = std.testing;
const cell_a = cap.CellId{ .host = 1, .id = 1 };
const cell_b = cap.CellId{ .host = 1, .id = 2 };

fn pathRecord(cell: cap.CellId, tree: []const u8) cap.Record {
    return .{
        .cell = cell,
        .handle = 0,
        .type = .path,
        .resource = .{ .path = tree },
        .rights = cap.RightSet.initOne(.read),
        .origin = .profile,
    };
}

test "handles are serial from 1 and name the right record" {
    var t = Tables.init(testing.allocator);
    defer t.deinit();
    const h1 = try t.issue(pathRecord(cell_a, "/a"));
    const h2 = try t.issue(pathRecord(cell_a, "/b"));
    try testing.expectEqual(@as(u32, 1), h1);
    try testing.expectEqual(@as(u32, 2), h2);
    try testing.expectEqualStrings("/a", t.get(cell_a, 1).?.resource.path);
    try testing.expectEqualStrings("/b", t.get(cell_a, 2).?.resource.path);
}

test "a handle cannot be replayed across cells (HD-02, R-CAP-02)" {
    var t = Tables.init(testing.allocator);
    defer t.deinit();
    _ = try t.issue(pathRecord(cell_a, "/secret"));
    // Cell B has no table yet: handle 1 names nothing.
    try testing.expect(t.get(cell_b, 1) == null);
    // Cell B's own handle 1 names B's record, not A's.
    _ = try t.issue(pathRecord(cell_b, "/mine"));
    try testing.expectEqualStrings("/mine", t.get(cell_b, 1).?.resource.path);
    try testing.expectEqualStrings("/secret", t.get(cell_a, 1).?.resource.path);
    // An out-of-range handle names nothing.
    try testing.expect(t.get(cell_a, 99) == null);
    try testing.expect(t.get(cell_a, 0) == null);
}

test "revocation revokes descendants and never a different handle (RV-01, KV-03, HD-04)" {
    var t = Tables.init(testing.allocator);
    defer t.deinit();
    const h1 = try t.issue(pathRecord(cell_a, "/a"));
    // A child derived from h1 (in a sub-cell).
    var child = pathRecord(cell_b, "/a/sub");
    child.origin = .derived;
    child.parent = .{ .cell = cell_a, .handle = h1 };
    const hc = try t.issue(child);
    // A grandchild of the child.
    var grand = pathRecord(cell_b, "/a/sub/deep");
    grand.origin = .derived;
    grand.parent = .{ .cell = cell_b, .handle = hc };
    _ = try t.issue(grand);
    // An unrelated record that must stay live.
    const h_other = try t.issue(pathRecord(cell_a, "/other"));

    // Revoking h1 takes three records (itself, the child and the grandchild) in one step (RV-01);
    // the count is what the `cap.revoke` entry records (RV-04).
    try testing.expectEqual(@as(u32, 3), t.revoke(cell_a, h1));
    try testing.expectEqual(cap.State.revoked, t.get(cell_a, h1).?.state);
    try testing.expectEqual(cap.State.revoked, t.get(cell_b, hc).?.state);
    try testing.expectEqual(cap.State.revoked, t.get(cell_b, 2).?.state);
    try testing.expectEqual(cap.State.live, t.get(cell_a, h_other).?.state);
    // The revoked handle still names its own record, now failing checks (HD-04).
    try testing.expect(!t.grants(cell_a, h1, .path, .read));
    // Revoking again takes nothing (KV-03: no live descendant remains).
    try testing.expectEqual(@as(u32, 0), t.revoke(cell_a, h1));
}

test "revokeCollect reports every revoked record so the effect and entry can name them (RV-04)" {
    var t = Tables.init(testing.allocator);
    defer t.deinit();
    const h = try t.issue(pathRecord(cell_a, "/a"));
    var child = pathRecord(cell_a, "/a/sub");
    child.origin = .derived;
    child.parent = .{ .cell = cell_a, .handle = h };
    const hc = try t.issue(child);
    var out: std.ArrayListUnmanaged(cap.Record) = .empty;
    defer out.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 2), t.revokeCollect(cell_a, h, &out));
    try testing.expectEqual(@as(usize, 2), out.items.len);
    try testing.expectEqual(h, out.items[0].handle); // the record itself, first
    try testing.expectEqual(hc, out.items[1].handle); // then its descendant
    try testing.expect(out.items[0].type == .path);
}

test "grants checks type, right and live state" {
    var t = Tables.init(testing.allocator);
    defer t.deinit();
    const h = try t.issue(pathRecord(cell_a, "/a"));
    try testing.expect(t.grants(cell_a, h, .path, .read));
    try testing.expect(!t.grants(cell_a, h, .path, .write));
    try testing.expect(!t.grants(cell_a, h, .exec, .read));
}

// --- Derivation (C03.4): wiring attenuation into the table (AT-01, AT-02) ----------------

var sink: Ledger = .{};

fn modelRecord(cell: cap.CellId, roles: []const []const u8, budget_handle: u32) cap.Record {
    return .{
        .cell = cell,
        .handle = 0,
        .type = .model,
        .resource = .{ .model = .{ .roles = roles, .budget_handle = budget_handle } },
        .rights = cap.RightSet.initOne(.call),
        .origin = .profile,
    };
}

fn budgetRecord(cell: cap.CellId) cap.Record {
    return .{
        .cell = cell,
        .handle = 0,
        .type = .budget,
        .resource = .{ .budget = .{ .tokens = 1000 } },
        .rights = cap.RightSet.initOne(.consume),
        .origin = .profile,
    };
}

fn spawnRecord(cell: cap.CellId, depth: u8, count: u8) cap.Record {
    return .{
        .cell = cell,
        .handle = 0,
        .type = .spawn,
        .resource = .{ .spawn = .{ .depth = depth, .count = count } },
        .rights = cap.RightSet.initOne(.create),
        .origin = .profile,
    };
}

test "derive: a narrower path is issued as a derived child of its source (AT-01, AT-04)" {
    var t = Tables.init(testing.allocator);
    defer t.deinit();
    const h = try t.issue(pathRecord(cell_a, "/a"));
    const dh = try t.derive(&sink, .{ .cell = cell_a, .handle = h }, pathRecord(cell_b, "/a/sub"));
    const rec = t.get(cell_b, dh).?;
    try testing.expectEqual(cap.Origin.derived, rec.origin);
    try testing.expect(refEq(rec.parent.?, .{ .cell = cell_a, .handle = h }));
    try testing.expectEqualStrings("/a/sub", rec.resource.path);
}

test "derive: a widening is refused and nothing is created (AT-02, R-CAP-03)" {
    var t = Tables.init(testing.allocator);
    defer t.deinit();
    const h = try t.issue(pathRecord(cell_a, "/a"));
    // A tree outside the source's: refused, and cell B's table stays empty.
    try testing.expectError(error.Widening, t.derive(&sink, .{ .cell = cell_a, .handle = h }, pathRecord(cell_b, "/b")));
    try testing.expect(t.get(cell_b, 1) == null);
    // A rights widening (the source has read only): refused.
    var wider = pathRecord(cell_b, "/a/sub");
    wider.rights = cap.RightSet.initMany(&.{ .read, .write });
    try testing.expectError(error.Widening, t.derive(&sink, .{ .cell = cell_a, .handle = h }, wider));
    try testing.expect(t.get(cell_b, 1) == null);
}

test "derive: an absent or revoked source is refused" {
    var t = Tables.init(testing.allocator);
    defer t.deinit();
    try testing.expectError(error.NoSource, t.derive(&sink, .{ .cell = cell_a, .handle = 1 }, pathRecord(cell_b, "/x")));
    const h = try t.issue(pathRecord(cell_a, "/a"));
    _ = t.revoke(cell_a, h);
    try testing.expectError(error.NoSource, t.derive(&sink, .{ .cell = cell_a, .handle = h }, pathRecord(cell_b, "/a/sub")));
}

test "derive: a model's budget handle must name a live budget in the derived cell" {
    var t = Tables.init(testing.allocator);
    defer t.deinit();
    const src = try t.issue(modelRecord(cell_a, &.{ "planner", "coder" }, 0));
    const ref = cap.Ref{ .cell = cell_a, .handle = src };
    // No budget in cell B yet: a derived model naming any handle is refused, nothing created.
    try testing.expectError(error.BadBudgetHandle, t.derive(&sink, ref, modelRecord(cell_b, &.{"planner"}, 1)));
    try testing.expect(t.get(cell_b, 1) == null);
    // With a live budget in cell B, a role-subset model naming it is issued.
    const bh = try t.issue(budgetRecord(cell_b));
    const dh = try t.derive(&sink, ref, modelRecord(cell_b, &.{"planner"}, bh));
    try testing.expectEqual(cap.Type.model, t.get(cell_b, dh).?.type);
    // A role the source lacks is a widening, refused before the budget check.
    try testing.expectError(error.Widening, t.derive(&sink, ref, modelRecord(cell_b, &.{"root"}, bh)));
    // A revoked budget no longer counts.
    _ = t.revoke(cell_b, bh);
    try testing.expectError(error.BadBudgetHandle, t.derive(&sink, ref, modelRecord(cell_b, &.{"planner"}, bh)));
}

test "derive: a spawn ceiling cannot be widened (depth strictly less, count at most)" {
    var t = Tables.init(testing.allocator);
    defer t.deinit();
    const h = try t.issue(spawnRecord(cell_a, 3, 5));
    const ref = cap.Ref{ .cell = cell_a, .handle = h };
    _ = try t.derive(&sink, ref, spawnRecord(cell_b, 2, 5)); // depth 2 < 3, count 5 <= 5
    try testing.expectError(error.Widening, t.derive(&sink, ref, spawnRecord(cell_b, 3, 5))); // depth not less
    try testing.expectError(error.Widening, t.derive(&sink, ref, spawnRecord(cell_b, 2, 6))); // count greater
}
