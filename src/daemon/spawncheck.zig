//! The checks of a `spawn` request (02-cells DL-15), steps 1 and 3 to 9, as pure functions over
//! the caller's records and the run's state: no effect, so a refusal leaves nothing built, issued
//! or allocated (EP-02). Step 2, the profile's validation, is the daemon's between steps 1 and 3
//! (CA-04). The sub-cell's deadline (DL-23), its ceilings (DL-20) and the budget arithmetic of
//! allocation and return (DL-18, DL-24) are here too, so the daemon only applies the plan.

const std = @import("std");
const abi = @import("abi");
const cap = abi.cap;

/// The step of DL-15 that refused, in its order; the number is the step's.
pub const Step = enum(u8) { handle = 1, profile = 2, types = 3, ceiling = 4, tree = 5, derive = 6, ceilings = 7, wall = 8, budget = 9 };

/// A refusal: its step, its reason, and at step 6 the index of the record that widened (AT-02).
pub const Refusal = struct { step: Step, reason: []const u8, record: ?usize = null };

/// What the sub-cell's profile asks for: its records other than its budget (held by the
/// sub-cell's identity), its process ceiling, its wall time, and its budget, whose
/// `memory_bytes` (0: the parent's) is its memory ceiling. The sub-cell's budget record is built
/// from `Plan.alloc`, never passed among `records`.
pub const Want = struct {
    records: []const cap.Record,
    processes: u32,
    /// Null: the parent's (04-ledger LX-13).
    exec_rate: ?u32 = null,
    refused_rate: ?u32 = null,
    wall_secs: u32,
    budget: cap.Budget = .{},
};

/// The run's state the checks read (DL-03, DL-15 step 5, DL-20, DL-23).
pub const Limits = struct {
    live_children: u32,
    tree_cells: u32,
    max_cells: u32,
    id_free: bool,
    parent_memory: u64,
    parent_pids: u32,
    parent_rate: u32,
    parent_quota: u32,
    now_ms: i64,
    parent_deadline_ms: i64,
};

/// An accepted request: for each wanted record the caller's handle it derives from (budget
/// records excepted: 0), the deadline, the ceilings, the amounts to allocate and their source.
pub const Plan = struct {
    sources: []u32,
    deadline_ms: i64,
    memory_max: u64,
    pids_max: u32,
    exec_rate: u32,
    refused_rate: u32,
    alloc: cap.Budget,
    /// The caller's CPU remainder before this allocation, the base of the child's rate (DL-18).
    cpu_remainder_ns: u64,
    budget_handle: u32,
};

pub const Outcome = union(enum) { ok: Plan, refused: Refusal };

/// Step 1: `handle` names a live `spawn` record of the caller with `create` (OV-10).
pub fn checkHandle(caller: []const cap.Record, handle: u32) ?Refusal {
    const r = find(caller, handle) orelse return .{ .step = .handle, .reason = "no such capability" };
    if (r.type != .spawn or !r.rights.contains(.create)) return .{ .step = .handle, .reason = "not a spawn capability with create" };
    return null;
}

/// The caller's live record with `handle`.
fn find(caller: []const cap.Record, handle: u32) ?cap.Record {
    for (caller) |r| if (r.handle == handle and r.state == .live) return r;
    return null;
}

fn refuse(step: Step, reason: []const u8) Outcome {
    return .{ .refused = .{ .step = step, .reason = reason } };
}

/// The caller's live record of `ty` whose rights include `right`, the first by handle.
fn firstOf(caller: []const cap.Record, ty: cap.Type, right: cap.Right) ?cap.Record {
    for (caller) |r| if (r.state == .live and r.type == ty and r.rights.contains(right)) return r;
    return null;
}

/// Steps 3 to 9, in order; the first failure refuses. `spawn_handle` passed step 1.
pub fn checkRest(arena: std.mem.Allocator, caller: []const cap.Record, spawn_handle: u32, want: Want, lim: Limits) Outcome {
    // 3. Only the delegable types of release 0.8 (DL-17).
    for (want.records) |r| switch (r.type) {
        .path, .exec, .spawn => {},
        .budget => return refuse(.types, "a budget is the profile's budget, not a record"),
        else => return refuse(.types, "type not delegable"),
    };
    if (want.budget.net_bytes != null) return refuse(.types, "type not delegable");
    // 4. The ceiling (DL-03): depth at least 1, fewer live sub-cells than the count.
    const sr = find(caller, spawn_handle) orelse return refuse(.ceiling, "no spawn capability");
    if (sr.type != .spawn or std.meta.activeTag(sr.resource) != .spawn) return refuse(.ceiling, "no spawn capability");
    const sp = sr.resource.spawn;
    if (sp.depth < 1 or lim.live_children >= sp.count) return refuse(.ceiling, "spawn ceiling reached");
    // 5. The run's tree bound and a free host identifier (DL-15, DL-19).
    if (lim.tree_cells >= lim.max_cells) return refuse(.tree, "the run's tree is full");
    if (!lim.id_free) return refuse(.tree, "no free host identifier");
    // 6. Every record derives from one of the caller's, all checked before any is issued (DL-16).
    const sources = arena.alloc(u32, want.records.len) catch return refuse(.derive, "out of memory");
    for (want.records, sources, 0..) |w, *src, i| {
        src.* = coverOf(caller, w) orelse return .{ .refused = .{ .step = .derive, .reason = "a capability the caller does not hold", .record = i } };
    }
    // 7. The ceilings: memory and processes at most the parent's (DL-20).
    const mem = if (want.budget.memory_bytes != 0) want.budget.memory_bytes else lim.parent_memory;
    if (mem > lim.parent_memory) return refuse(.ceilings, "memory above the parent's");
    if (want.processes > lim.parent_pids) return refuse(.ceilings, "processes above the parent's");
    const rate = want.exec_rate orelse lim.parent_rate;
    if (rate > lim.parent_rate) return refuse(.ceilings, "exec rate above the parent's");
    const quota = want.refused_rate orelse lim.parent_quota; // 03-capabilities BU-05
    if (quota > lim.parent_quota) return refuse(.ceilings, "refused rate above the parent's");
    // 8. The wall time: at least 1 s, no amount, inside the parent's deadline (DL-18, DL-23).
    if (want.wall_secs < 1) return refuse(.wall, "wall_secs below 1");
    if (want.budget.wall_ns != 0) return refuse(.wall, "wall time is a deadline, not an amount");
    if (lim.now_ms >= lim.parent_deadline_ms) return refuse(.wall, "the parent's deadline has passed");
    const own = std.math.add(i64, lim.now_ms, @as(i64, want.wall_secs) * 1000) catch lim.parent_deadline_ms;
    // 9. The budget, last, the only check that reserves (DL-18).
    const b = firstOf(caller, .budget, .allocate) orelse return refuse(.budget, "no budget with allocate");
    const rem = b.resource.budget;
    if (want.budget.cpu_ns > rem.cpu_ns or want.budget.tokens > rem.tokens or want.budget.money > rem.money)
        return refuse(.budget, "more than the remainder");
    return .{ .ok = .{
        .sources = sources,
        .deadline_ms = @min(own, lim.parent_deadline_ms),
        .memory_max = mem,
        .pids_max = want.processes,
        .exec_rate = rate,
        .refused_rate = quota,
        .alloc = .{ .cpu_ns = want.budget.cpu_ns, .tokens = want.budget.tokens, .money = want.budget.money },
        .cpu_remainder_ns = rem.cpu_ns,
        .budget_handle = b.handle,
    } };
}

/// The handle of a live caller record of the same type that `w` attenuates (03-capabilities
/// sec. 6, `abi.cap.attenuates`), null for none: a widening.
fn coverOf(caller: []const cap.Record, w: cap.Record) ?u32 {
    for (caller) |r| if (r.state == .live and r.type == w.type and cap.attenuates(r, w)) return r.handle;
    return null;
}

/// DL-18: subtracts an allocation from a remainder; false, changing nothing, when the remainder
/// no longer covers it (a charge between the check and the effect), never an underflow.
pub fn subtract(rem: *cap.Budget, a: cap.Budget) bool {
    if (a.cpu_ns > rem.cpu_ns or a.tokens > rem.tokens or a.money > rem.money) return false;
    rem.cpu_ns -= a.cpu_ns;
    rem.tokens -= a.tokens;
    rem.money -= a.money;
    return true;
}

/// DL-24: returns a sub-cell's remainder to its parent's. A return is at most what was allocated,
/// so the sum never exceeds what the parent held; the addition saturates rather than wraps.
pub fn giveBack(rem: *cap.Budget, back: cap.Budget) void {
    rem.cpu_ns +|= back.cpu_ns;
    rem.tokens +|= back.tokens;
    rem.money +|= back.money;
}

const t = std.testing;
const parent = cap.CellId{ .host = 1, .id = 1 };
const child = cap.CellId{ .host = 1, .id = 2 };

fn rec(cell: cap.CellId, handle: u32, ty: cap.Type, res: cap.Resource, rights: cap.RightSet) cap.Record {
    return .{ .cell = cell, .handle = handle, .type = ty, .resource = res, .rights = rights, .origin = .profile };
}

fn callerRecords() [4]cap.Record {
    return .{
        rec(parent, 1, .spawn, .{ .spawn = .{ .depth = 2, .count = 3 } }, cap.RightSet.initOne(.create)),
        rec(parent, 2, .budget, .{ .budget = .{ .cpu_ns = 100, .tokens = 1000, .money = 50 } }, cap.rightsOf(.budget)),
        rec(parent, 3, .path, .{ .path = "/srv/work" }, cap.RightSet.initMany(&.{ .read, .write })),
        rec(parent, 4, .exec, .{ .exec = .{ .path = "/usr/bin/true", .hash = @splat(7), .args = .any } }, cap.RightSet.initOne(.run)),
    };
}

fn okLimits() Limits {
    return .{ .live_children = 0, .tree_cells = 1, .max_cells = 16, .id_free = true, .parent_rate = 64, .parent_quota = 32, .parent_memory = 1 << 30, .parent_pids = 512, .now_ms = 1_000, .parent_deadline_ms = 61_000 };
}

fn okWant(records: []const cap.Record) Want {
    return .{ .records = records, .processes = 64, .wall_secs = 30, .budget = .{ .cpu_ns = 40, .tokens = 400, .money = 20 } };
}

test "step 1: only a live spawn record of the caller with create (DL-15)" {
    const c = callerRecords();
    try t.expect(checkHandle(&c, 1) == null);
    try t.expectEqual(Step.handle, checkHandle(&c, 2).?.step); // a budget record
    try t.expectEqual(Step.handle, checkHandle(&c, 99).?.step); // none
    var revoked = c;
    revoked[0].state = .revoked;
    try t.expectEqual(Step.handle, checkHandle(&revoked, 1).?.step);
}

test "an accepted spawn: its sources, deadline, ceilings and allocation (DL-15, DL-20, DL-23)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const c = callerRecords();
    const want = [_]cap.Record{
        rec(child, 0, .path, .{ .path = "/srv/work/sub" }, cap.RightSet.initOne(.read)),
        rec(child, 0, .exec, .{ .exec = .{ .path = "/usr/bin/true", .hash = @splat(7), .args = .any } }, cap.RightSet.initOne(.run)),
        rec(child, 0, .spawn, .{ .spawn = .{ .depth = 1, .count = 3 } }, cap.RightSet.initOne(.create)),
    };
    const out = checkRest(arena.allocator(), &c, 1, okWant(&want), okLimits());
    const p = out.ok;
    try t.expectEqualSlices(u32, &.{ 3, 4, 1 }, p.sources);
    try t.expectEqual(@as(i64, 31_000), p.deadline_ms); // now + 30 s, before the parent's
    try t.expectEqual(@as(u64, 1 << 30), p.memory_max); // none named: the parent's
    try t.expectEqual(@as(u32, 64), p.pids_max);
    try t.expectEqual(@as(u64, 400), p.alloc.tokens);
    try t.expectEqual(@as(u32, 2), p.budget_handle);
    var lim = okLimits();
    lim.parent_deadline_ms = 11_000;
    try t.expectEqual(@as(i64, 11_000), checkRest(arena.allocator(), &c, 1, okWant(&want), lim).ok.deadline_ms); // the parent's
}

fn refusedAt(want: Want, lim: Limits) !Step {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const c = callerRecords();
    return switch (checkRest(arena.allocator(), &c, 1, want, lim)) {
        .ok => error.TestUnexpectedResult,
        .refused => |r| r.step,
    };
}

test "each step refuses in its order, the first failure first (DL-15 steps 3 to 9)" {
    const net = [_]cap.Record{rec(child, 0, .net, .{ .net = .{ .hosts = &.{}, .ports = &.{}, .protocols = &.{} } }, cap.RightSet.initOne(.connect))};
    try t.expectEqual(Step.types, try refusedAt(okWant(&net), okLimits())); // DL-17
    var nb = okWant(&.{});
    nb.budget.net_bytes = 10;
    try t.expectEqual(Step.types, try refusedAt(nb, okLimits()));
    var full = okLimits();
    full.live_children = 3;
    try t.expectEqual(Step.types, try refusedAt(okWant(&net), full)); // step 3 before step 4
    try t.expectEqual(Step.ceiling, try refusedAt(okWant(&.{}), full));
    var tree = okLimits();
    tree.tree_cells = 16;
    try t.expectEqual(Step.tree, try refusedAt(okWant(&.{}), tree));
    var noid = okLimits();
    noid.id_free = false;
    try t.expectEqual(Step.tree, try refusedAt(okWant(&.{}), noid));
    const wide = [_]cap.Record{rec(child, 0, .path, .{ .path = "/etc" }, cap.RightSet.initOne(.read))};
    try t.expectEqual(Step.derive, try refusedAt(okWant(&wide), okLimits())); // AT-02
    const deep = [_]cap.Record{rec(child, 0, .spawn, .{ .spawn = .{ .depth = 2, .count = 1 } }, cap.RightSet.initOne(.create))};
    try t.expectEqual(Step.derive, try refusedAt(okWant(&deep), okLimits())); // depth not less
    var mem = okWant(&.{});
    mem.budget.memory_bytes = 2 << 30;
    try t.expectEqual(Step.ceilings, try refusedAt(mem, okLimits())); // DL-20
    var pids = okWant(&.{});
    pids.processes = 1000;
    try t.expectEqual(Step.ceilings, try refusedAt(pids, okLimits()));
    var w0 = okWant(&.{});
    w0.wall_secs = 0;
    try t.expectEqual(Step.wall, try refusedAt(w0, okLimits())); // at least 1
    var wb = okWant(&.{});
    wb.budget.wall_ns = 5;
    try t.expectEqual(Step.wall, try refusedAt(wb, okLimits())); // wall is no amount (DL-18)
    var late = okLimits();
    late.now_ms = late.parent_deadline_ms;
    try t.expectEqual(Step.wall, try refusedAt(okWant(&.{}), late)); // the parent's time is out
    var rich = okWant(&.{});
    rich.budget.tokens = 1001;
    try t.expectEqual(Step.budget, try refusedAt(rich, okLimits())); // DL-05
}

test "a spawn needs a budget record with allocate (DL-14, DL-18)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var c = callerRecords();
    c[1].rights = cap.RightSet.initOne(.consume);
    const out = checkRest(arena.allocator(), &c, 1, okWant(&.{}), okLimits());
    try t.expectEqual(Step.budget, out.refused.step);
}

test "allocation subtracts and a return gives back what was not used (DL-18, DL-24)" {
    var rem = cap.Budget{ .cpu_ns = 100, .tokens = 1000, .money = 50 };
    try t.expect(subtract(&rem, .{ .cpu_ns = 40, .tokens = 400, .money = 20 }));
    try t.expect(!subtract(&rem, .{ .money = 31 })); // more than is left: nothing changed
    try t.expectEqual(@as(u64, 30), rem.money);
    try t.expectEqual(@as(u64, 600), rem.tokens);
    try t.expectEqual(@as(u64, 60), rem.cpu_ns);
    giveBack(&rem, .{ .cpu_ns = 10, .tokens = 150, .money = 20 });
    try t.expectEqual(@as(u64, 750), rem.tokens);
    try t.expectEqual(@as(u64, 70), rem.cpu_ns);
    try t.expectEqual(@as(u64, 50), rem.money);
    var top = cap.Budget{ .tokens = std.math.maxInt(u64) };
    giveBack(&top, .{ .tokens = 1 }); // saturates, never wraps
    try t.expectEqual(@as(u64, std.math.maxInt(u64)), top.tokens);
}

test "a sub-cell's exec rate is its own within its parent's, or its parent's (LX-13)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = callerRecords();
    var w = okWant(&.{});
    try t.expectEqual(@as(u32, 64), checkRest(a, &c, 1, w, okLimits()).ok.exec_rate);
    w.exec_rate = 16;
    try t.expectEqual(@as(u32, 16), checkRest(a, &c, 1, w, okLimits()).ok.exec_rate);
    w.exec_rate = 65;
    try t.expectEqual(Step.ceilings, checkRest(a, &c, 1, w, okLimits()).refused.step);
}

test "a sub-cell's refused rate is its own within its parent's, or its parent's (BU-05)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = callerRecords();
    var w = okWant(&.{});
    try t.expectEqual(@as(u32, 32), checkRest(a, &c, 1, w, okLimits()).ok.refused_rate);
    w.refused_rate = 8;
    try t.expectEqual(@as(u32, 8), checkRest(a, &c, 1, w, okLimits()).ok.refused_rate);
    w.refused_rate = 33;
    try t.expectEqual(Step.ceilings, checkRest(a, &c, 1, w, okLimits()).refused.step);
}

test "the edges: depth 0, a revoked source, a budget record, the whole remainder, a far deadline" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var c = callerRecords();
    c[0].resource = .{ .spawn = .{ .depth = 0, .count = 3 } };
    try t.expectEqual(Step.ceiling, checkRest(arena.allocator(), &c, 1, okWant(&.{}), okLimits()).refused.step);
    c = callerRecords();
    c[2].state = .revoked; // the path source
    const sub = [_]cap.Record{rec(child, 0, .path, .{ .path = "/srv/work/sub" }, cap.RightSet.initOne(.read))};
    const r = checkRest(arena.allocator(), &c, 1, okWant(&sub), okLimits()).refused;
    try t.expectEqual(Step.derive, r.step);
    try t.expectEqual(@as(?usize, 0), r.record);
    c = callerRecords();
    const b = [_]cap.Record{rec(child, 0, .budget, .{ .budget = .{} }, cap.rightsOf(.budget))};
    try t.expectEqual(Step.types, checkRest(arena.allocator(), &c, 1, okWant(&b), okLimits()).refused.step);
    var all = okWant(&.{});
    all.budget = .{ .cpu_ns = 100, .tokens = 1000, .money = 50 }; // exactly the remainder
    try t.expect(checkRest(arena.allocator(), &c, 1, all, okLimits()) == .ok);
    var far = okLimits();
    far.now_ms = std.math.maxInt(i64) - 10;
    far.parent_deadline_ms = std.math.maxInt(i64);
    try t.expectEqual(std.math.maxInt(i64), checkRest(arena.allocator(), &c, 1, okWant(&.{}), far).ok.deadline_ms);
    const wide = [_]cap.Record{rec(child, 0, .path, .{ .path = "/etc" }, cap.RightSet.initOne(.read))};
    var both = okWant(&wide);
    both.budget.tokens = 5000;
    try t.expectEqual(Step.derive, checkRest(arena.allocator(), &c, 1, both, okLimits()).refused.step); // 6 before 9
}
