//! Replay determinism (OV-11, R-ARCH-04): the daemon's decisions depend only on the profile, the
//! capability table, the ledger and the request -- not on chance or timing. These tests replay the
//! same profile through the decision pipeline (`profile_caps.plan`: parse, issue the capability
//! records, render the view) and assert the decision is identical every time -- the same records
//! in the same handle order and the same mounts in the same order -- so the same profile gives the
//! same decisions, as the done-when requires.

const std = @import("std");
const abi = @import("abi");
const cap = abi.cap;
const caps = @import("caps.zig");
const profile_caps = @import("profile_caps.zig");
const testing = std.testing;

const profile_src =
    \\.{
    \\    .version = 1,
    \\    .name = "coder",
    \\    .command = .{ "/usr/bin/git", "status" },
    \\    .paths = .{
    \\        .{ .tree = "/srv/project", .rights = .{ .read, .write }, .strict = false },
    \\        .{ .tree = "/usr/share/data", .rights = .{.read}, .strict = true },
    \\    },
    \\    .exec = .{
    \\        .{ .path = "/usr/bin/git", .sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", .args = .any },
    \\    },
    \\    .agent_sandbox = true,
    \\}
;

const Decision = struct {
    arena: *std.heap.ArenaAllocator,
    tables: caps.Tables,
    plan: profile_caps.Plan,
    records: []const cap.Record,
};

/// Runs the decision pipeline once in its own arena and table; the caller frees both with `drop`.
fn decide(gpa: std.mem.Allocator, cell: cap.CellId) !Decision {
    const arena = try gpa.create(std.heap.ArenaAllocator);
    arena.* = std.heap.ArenaAllocator.init(gpa);
    var tables = caps.Tables.init(gpa);
    const plan = try profile_caps.plan(gpa, arena.allocator(), &tables, cell, profile_src, "/var/lib/zcore/secrets", 1024);
    return .{ .arena = arena, .tables = tables, .plan = plan, .records = tables.cellRecords(cell) };
}

fn drop(gpa: std.mem.Allocator, d: *Decision) void {
    d.tables.deinit();
    d.arena.deinit();
    gpa.destroy(d.arena);
}

fn sameResource(x: cap.Resource, y: cap.Resource) bool {
    if (std.meta.activeTag(x) != std.meta.activeTag(y)) return false;
    return switch (x) {
        .path => |p| std.mem.eql(u8, p, y.path),
        .exec => |e| std.mem.eql(u8, e.path, y.exec.path) and std.mem.eql(u8, &e.hash, &y.exec.hash),
        else => true,
    };
}

test "the same profile gives the same capability decisions and view (OV-11, R-ARCH-04)" {
    const gpa = testing.allocator;
    const cell = cap.CellId{ .host = 1, .id = 1 };

    var a = try decide(gpa, cell);
    defer drop(gpa, &a);
    var b = try decide(gpa, cell);
    defer drop(gpa, &b);

    // The profile has two path records and one exec record; the decision must issue the same
    // records, in the same handle order, both times (serial handles, no hashed iteration).
    try testing.expectEqual(@as(usize, 4), a.records.len); // with the `own` ledger record (DL-28)
    try testing.expectEqual(a.records.len, b.records.len);
    for (a.records, b.records) |x, y| {
        try testing.expectEqual(x.handle, y.handle);
        try testing.expectEqual(x.type, y.type);
        try testing.expectEqual(x.origin, y.origin);
        try testing.expect(x.rights.eql(y.rights));
        try testing.expect(sameResource(x.resource, y.resource));
    }

    // ... and the same view: the same mounts in the same order, and the same sandbox decision.
    try testing.expectEqual(a.plan.agent_sandbox, b.plan.agent_sandbox);
    try testing.expectEqual(a.plan.mounts.len, b.plan.mounts.len);
    for (a.plan.mounts, b.plan.mounts) |m, n| {
        try testing.expectEqual(m.kind, n.kind);
        try testing.expectEqualStrings(m.source, n.source);
        try testing.expectEqualStrings(m.target, n.target);
        try testing.expectEqual(m.exec, n.exec);
    }
}

test "a widening derivation is refused the same way every replay (AT-02, OV-11)" {
    const gpa = testing.allocator;
    const cell = cap.CellId{ .host = 1, .id = 1 };
    // A default, not-live ledger: a refused derivation logs rather than writing (the decision is
    // the same; this isolates the attenuation decision from the ledger's I/O).
    var led: Ledger = .{};

    var round: usize = 0;
    while (round < 2) : (round += 1) {
        var tables = caps.Tables.init(gpa);
        defer tables.deinit();
        // A source read-only path capability (handle 1).
        const source = cap.Record{
            .cell = cell,
            .handle = 1,
            .type = .path,
            .resource = .{ .path = "/srv" },
            .rights = cap.RightSet.initOne(.read),
            .origin = .profile,
        };
        _ = try tables.issue(source);
        // Deriving a subset (read of a sub-tree) is allowed; widening to add write is refused.
        const subset = cap.Record{ .cell = cell, .handle = 0, .type = .path, .resource = .{ .path = "/srv/project" }, .rights = cap.RightSet.initOne(.read), .origin = .derived };
        const wider = cap.Record{ .cell = cell, .handle = 0, .type = .path, .resource = .{ .path = "/srv" }, .rights = cap.RightSet.initMany(&.{ .read, .write }), .origin = .derived };
        const ref = cap.Ref{ .cell = cell, .handle = 1 };
        try testing.expectEqual(@as(u32, 2), try tables.derive(&led, ref, subset));
        try testing.expectError(error.Widening, tables.derive(&led, ref, wider));
    }
}

const Ledger = @import("ledger.zig").Ledger;
