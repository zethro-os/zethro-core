//! Building a cell's capability table and view from its validated profile (03-capabilities
//! sec. 2, 4, 7). The daemon turns the profile's declared resources into the cell's initial
//! records (origin `.profile`, CR-01); the view (`render.zig`) and the per-cell socket
//! (`cellsock.zig`) then read the table: the `path` capabilities shape the file view, the `exec`
//! ones pin programs by hash (EX-01, EX-06), and `net`, `secret`, `model`, `budget`, `spawn`.

const std = @import("std");
const execrecord = @import("execrecord.zig");
const abi = @import("abi");
const cap = abi.cap;
const caps = @import("caps.zig");
const render = @import("render.zig");
const linux = @import("linux");
const secrets = @import("secrets.zig");

/// A cell's view plan, derived from its profile: the mounts the worker builds (CK-01), whether
/// the agent's own sandbox is enabled (ES-02), and the cell's nftables ruleset when it holds a
/// `net` capability (06-network, null otherwise).
pub const Plan = struct {
    mounts: []const abi.Mount,
    agent_sandbox: bool,
    nft_rules: ?[]const u8 = null,
    net_caps: usize = 0,
    net_ports: []const abi.NetPort = &.{},
    /// Each `net` capability as the relay needs it (handle, hosts, ports), in the order the
    /// firewall and the relay index them (port `i` is `net_cfg[i]`), so the relay names each
    /// connection's capability (NY-04) and each denial's (ND-01); sent on the config pipe.
    net_cfg: []const abi.relay_conf.Cap = &.{},
    /// The number of `model` capabilities the cell holds, and the role names they grant. When any,
    /// the daemon starts the gateway, passes these roles to it, and the cell may connect to the
    /// gateway port (08-models GW-01). Empty/zero otherwise.
    model_caps: usize = 0,
    model_roles: []const []const u8 = &.{},
    /// The profile's `record_model_content` (08-models ML-02), sent to the gateway (GW-03).
    model_content: bool = false,
    /// The profile's `net_bytes`, the bound the relay holds (06-network NY-10); null when unset.
    net_bytes: ?u64 = null,
    /// The cell's `exec` calls a second: the profile's, or the daemon's (04-ledger LX-13).
    exec_rate: u32,
    refused_rate: u32, // refused calls a second (03-capabilities BU-05)
    /// The profile's `memfd_exec` (03-capabilities EX-09).
    memfd_exec: bool = false,
    write_mib: ?u32 = null, // the profile's (02-cells FV-09)
};

/// Builds the cell's table and view plan from the run's profile source (already validated,
/// CA-04). An empty source is a no-rights cell: no records, and a plan of the runtime view and
/// scratch only. The path capabilities are issued into `tables` (CR-01) and rendered to mounts;
/// the records' resources and the mounts borrow `arena`. `scratch` is for the ZON parse only.
pub fn plan(scratch: std.mem.Allocator, arena: std.mem.Allocator, tables: *caps.Tables, cell: cap.CellId, source: []const u8, secrets_dir: [:0]const u8, rate_ceiling: u32) !Plan {
    var agent_sandbox = false;
    var exec_rate = rate_ceiling;
    var profile: ?abi.Profile = null;
    if (source.len > 0) {
        // The ZON parser's contract is a NUL-terminated source; the frame's bytes are not.
        const z = try arena.allocSentinel(u8, source.len, 0);
        @memcpy(z, source);
        const p = try abi.parseProfile(scratch, arena, z);
        exec_rate = p.exec_rate orelse rate_ceiling;
        if (exec_rate > rate_ceiling) return error.ExecRateAboveCeiling;
        try issue(arena, tables, cell, p);
        agent_sandbox = p.agent_sandbox;
        profile = p;
    }
    // The ledger records, fresh and last so no other handle moves (02-cells DL-28, TY-05).
    _ = try tables.issue(.{ .cell = cell, .handle = 0, .type = .ledger, .resource = .{ .ledger = .own }, .rights = cap.RightSet.initOne(.read), .origin = .runtime });
    if (profile) |p| if (p.spawn != null) {
        _ = try tables.issue(.{ .cell = cell, .handle = 0, .type = .ledger, .resource = .{ .ledger = .descendants }, .rights = cap.RightSet.initOne(.read), .origin = .runtime });
    };
    const records = tables.cellRecords(cell);
    const mounts = try render.renderMounts(arena, records);
    // Render the cell's firewall if it holds any `net` capability (06-network sec. 3, NF-05),
    // count them (the relay listens on one port per capability, NF-02), and collect the ports and
    // rights for the cell's Landlock rules (LL-06).
    var net_caps: usize = 0;
    var ports: std.ArrayListUnmanaged(abi.NetPort) = .empty;
    var cfg: std.ArrayListUnmanaged(abi.relay_conf.Cap) = .empty;
    for (records) |r| {
        if (r.type != .net or r.state != .live) continue;
        net_caps += 1;
        try cfg.append(arena, .{ .handle = r.handle, .hosts = r.resource.net.hosts, .ports = r.resource.net.ports, .mode = netMode(r.resource.net.protocols) });
        const connect = r.rights.contains(.connect);
        const listen = r.rights.contains(.listen);
        for (r.resource.net.ports) |p| try ports.append(arena, .{ .port = p, .connect = connect, .listen = listen });
    }
    if (profile) |p| try attachProxy(arena, p, cfg.items, secrets_dir);
    // Model capabilities: count them and collect the roles they grant; the cell reaches the gateway
    // on the loopback gateway port, so grant Landlock CONNECT_TCP to it (08-models GW-01, LL-06).
    var model_caps: usize = 0;
    for (records) |r| {
        if (r.type == .model and r.state == .live) model_caps += 1;
    }
    // The roles the gateway is told, each `role` or `role\tpin` (the profile's per-role model pin,
    // MM-04). Taken from the profile, which carries the pin the capability record does not.
    var roles: std.ArrayListUnmanaged([]const u8) = .empty;
    if (profile) |p| for (p.models) |m| {
        const line = if (m.pin) |pin| try std.fmt.allocPrint(arena, "{s}\t{s}", .{ m.role, pin }) else try arena.dupe(u8, m.role);
        try roles.append(arena, line);
    };
    if (model_caps > 0) try ports.append(arena, .{ .port = abi.gateway_port, .connect = true, .listen = false });
    const nft = if (net_caps > 0) try linux.renderNft(arena, records) else null;
    return .{ .mounts = mounts, .agent_sandbox = agent_sandbox, .nft_rules = nft, .net_caps = net_caps, .net_ports = ports.items, .net_cfg = cfg.items, .model_caps = model_caps, .model_roles = roles.items, .model_content = if (profile) |p| p.record_model_content else false, .net_bytes = if (profile) |p| p.budget.net_bytes else null, .exec_rate = exec_rate, .refused_rate = (if (profile) |p| p.refused_rate else null) orelse abi.Profile.refused_default, .memfd_exec = if (profile) |p| p.memfd_exec else false, .write_mib = if (profile) |p| p.write_mib else null };
}

/// The relay's protocol mode for a `net` capability (06-network sec. 2): `http-tls` if the
/// capability lists it, else `tls` if it lists that, else plain `tcp`. The relay enforces the mode:
/// SNI match for `tls`, TLS termination with a Host match for `http-tls` (NY-01/NY-03).
fn netMode(protocols: []const []const u8) abi.relay_conf.Mode {
    var tls = false;
    for (protocols) |p| {
        if (std.mem.eql(u8, p, "http-tls")) return .http_tls;
        if (std.mem.eql(u8, p, "tls")) tls = true;
    }
    return if (tls) .tls else .tcp;
}

/// Attaches a `proxy` secret to the `http-tls` relay capability whose host it names (06-network
/// NY-06). For each http-tls cap, the first profile secret with the `proxy` right whose host is one
/// of the cap's names has its value read from the host store and carried to the relay (one proxy
/// secret per capability; a cell with several needs several capabilities). The value travels only
/// over the config pipe and is never in a record, profile or ledger (SE-03, R-CAP-05).
fn attachProxy(arena: std.mem.Allocator, profile: abi.Profile, cfg: []abi.relay_conf.Cap, secrets_dir: [:0]const u8) !void {
    var store = secrets.Store.open(secrets_dir);
    defer store.close();
    for (cfg) |*c| {
        if (c.mode != .http_tls) continue;
        for (profile.secrets) |s| {
            var proxy = false;
            for (s.rights) |r| if (r == .proxy) {
                proxy = true;
            };
            if (!proxy) continue;
            const host = s.host orelse continue;
            const header = s.header orelse continue;
            if (!abi.net_host.nameMatches(c.hosts, host)) continue;
            const vbuf = try arena.alloc(u8, secrets.max_value);
            const value = store.read(s.name, vbuf) orelse continue;
            // A value with CR/LF cannot be a header line; refuse to attach it (a store misconfig)
            // rather than inject a byte that would break or smuggle into the upstream request.
            if (value.len == 0 or std.mem.indexOfAny(u8, value, "\r\n") != null) continue;
            c.secret = .{ .host = host, .header = header, .value = value };
            break;
        }
    }
}

/// Issues the profile's path capabilities into `tables` for `cell` (CR-01). Each profile path
/// becomes one `path` record carrying the profile's rights (read, write, exec map to the same
/// cell rights), origin `.profile`. The tree strings borrow the profile's storage.
pub fn issue(
    arena: std.mem.Allocator,
    tables: *caps.Tables,
    cell: cap.CellId,
    profile: abi.Profile,
) (caps.Tables.IssueError || error{ Unreadable, Linked })!void {
    for (profile.paths) |pth| {
        var rights = cap.RightSet.empty;
        for (pth.rights) |r| rights.insert(switch (r) {
            .read => .read,
            .write => .write,
            .exec => .exec,
        });
        _ = try tables.issue(.{
            .cell = cell,
            .handle = 0,
            .type = .path,
            .resource = .{ .path = pth.tree },
            .rights = rights,
            .origin = .profile,
            .strict = pth.strict,
        });
    }
    // The `exec` capabilities (EX-01): a binary's canonical path, its SHA-256, given or filled
    // here (EX-07), and an argument policy; checked at every exec (EX-06).
    for (profile.exec) |e| {
        const hash = try execrecord.pinOf(e.path, e.sha256);
        _ = try tables.issue(.{
            .cell = cell,
            .handle = 0,
            .type = .exec,
            .resource = .{ .exec = .{ .path = e.path, .hash = hash, .args = e.args } },
            .rights = cap.RightSet.initOne(.run),
            .origin = .profile,
        });
    }
    try issueSecrets(tables, cell, profile);
    try issueModels(arena, tables, cell, profile);
    // The `net` capabilities (06-network sec. 2): hosts, ports and protocols, with `connect` or
    // `listen` rights. The daemon renders these to the cell's nftables table (NF-01 to NF-05) and
    // the relay checks them (sec. 5); the validator has checked the fields are the closed sets.
    for (profile.net) |n| {
        var rights = cap.RightSet.empty;
        for (n.rights) |r| {
            if (std.mem.eql(u8, r, "connect")) rights.insert(.connect);
            if (std.mem.eql(u8, r, "listen")) rights.insert(.listen);
        }
        _ = try tables.issue(.{
            .cell = cell,
            .handle = 0,
            .type = .net,
            .resource = .{ .net = .{ .hosts = n.hosts, .ports = n.ports, .protocols = n.protocols } },
            .rights = rights,
            .origin = .profile,
        });
    }
}

/// Issues the profile's `secret` capabilities (03-capabilities sec. 10): a name and `fd`/`proxy`
/// delivery rights. Only the name is held; the value lives in the host store and is read at
/// delivery (SE-01/SE-03, R-CAP-05). `fd` delivery is served on the per-cell socket; `proxy`
/// delivery is attached to a matching `http-tls` relay capability (06-network NY-06).
fn issueSecrets(tables: *caps.Tables, cell: cap.CellId, profile: abi.Profile) caps.Tables.IssueError!void {
    for (profile.secrets) |s| {
        var rights = cap.RightSet.empty;
        for (s.rights) |r| rights.insert(switch (r) {
            .fd => .fd,
            .proxy => .proxy,
        });
        _ = try tables.issue(.{ .cell = cell, .handle = 0, .type = .secret, .resource = .{ .secret = s.name }, .rights = rights, .origin = .profile });
    }
}

/// Issues the cell's `budget` and `model` capabilities (03-capabilities sec. 10, 11; 08-models
/// MM-01). When the profile names any model or a `net_bytes`, one `budget` record carries its amounts
/// (tokens and money for model calls, the rest for completeness) and each model entry becomes a
/// `model` record naming its role and drawing from that budget's handle (the budget a call charges,
/// MB-01). The pin (MM-04) is checked at call time against the host config and is carried.
fn issueModels(arena: std.mem.Allocator, tables: *caps.Tables, cell: cap.CellId, profile: abi.Profile) caps.Tables.IssueError!void {
    // A `net_bytes` alone issues the budget too: the relay's reports are charged to it (NY-10);
    // so does `spawn`, whose sub-cells are allocated from it (02-cells DL-14). One record a cell.
    if (profile.spawn) |sp| _ = try tables.issue(.{ .cell = cell, .handle = 0, .type = .spawn, .resource = .{ .spawn = .{ .depth = sp.depth, .count = sp.count } }, .rights = cap.RightSet.initOne(.create), .origin = .profile });
    if (profile.models.len == 0 and profile.budget.net_bytes == null and profile.spawn == null) return;
    const b = profile.budget;
    const budget_handle = try tables.issue(.{
        .cell = cell,
        .handle = 0,
        .type = .budget,
        .resource = .{ .budget = .{
            .cpu_ns = b.cpu_s *| std.time.ns_per_s,
            .memory_bytes = b.memory_mib *| (1024 * 1024),
            .wall_ns = b.wall_s *| std.time.ns_per_s,
            .tokens = b.tokens,
            .money = b.money,
            .net_bytes = b.net_bytes,
        } },
        .rights = cap.rightsOf(.budget),
        .origin = .profile,
    });
    for (profile.models) |m| {
        const roles = arena.alloc([]const u8, 1) catch return error.OutOfMemory;
        roles[0] = m.role;
        _ = try tables.issue(.{
            .cell = cell,
            .handle = 0,
            .type = .model,
            .resource = .{ .model = .{ .roles = roles, .budget_handle = budget_handle } },
            .rights = cap.rightsOf(.model),
            .origin = .profile,
        });
    }
}

// --- Tests ------------------------------------------------------------------------------

const testing = std.testing;
const test_cell = cap.CellId{ .host = 1, .id = 3 };

test "an empty profile source is a no-rights plan: runtime view and scratch only" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tables = caps.Tables.init(arena);
    const p = try plan(testing.allocator, arena, &tables, test_cell, "", "/var/lib/zcore/secrets", 1024);
    try testing.expect(!p.agent_sandbox);
    try testing.expectEqual(@as(u32, 1024), p.refused_rate); // BU-05
    try testing.expectEqual(@as(usize, 3), p.mounts.len); // runtime + 2 scratch
    try testing.expectEqual(abi.MountKind.runtime_ro, p.mounts[0].kind);
    try testing.expectEqual(@as(usize, 1), tables.cellRecords(test_cell).len); // its `own` ledger record (DL-28)
}

test "a profile's path capabilities become records and view mounts" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tables = caps.Tables.init(arena);
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "demo",
        \\    .command = .{"/usr/bin/id"},
        \\    .agent_sandbox = true,
        \\    .paths = .{
        \\        .{ .tree = "/srv/project", .rights = .{ .read, .write } },
        \\        .{ .tree = "/opt/tools", .rights = .{ .read, .exec } },
        \\    },
        \\}
    ;
    const p = try plan(testing.allocator, arena, &tables, test_cell, src, "/var/lib/zcore/secrets", 1024);
    try testing.expect(p.agent_sandbox);

    const recs = tables.cellRecords(test_cell);
    try testing.expectEqual(@as(usize, 3), recs.len); // and the `own` ledger record, last (DL-28)
    try testing.expect(recs[0].type == .path and recs[0].rights.contains(.read) and recs[0].rights.contains(.write));
    try testing.expect(recs[1].rights.contains(.exec) and !recs[1].rights.contains(.write));
    try testing.expectEqual(cap.Origin.profile, recs[0].origin);

    // runtime + 2 path + 2 scratch, the write path an overlay, the exec path flagged for EXECUTE.
    try testing.expectEqual(@as(usize, 5), p.mounts.len);
    try testing.expectEqual(abi.MountKind.path_rw, p.mounts[1].kind);
    try testing.expectEqualStrings("/srv/project", p.mounts[1].source);
    try testing.expectEqual(abi.MountKind.path_ro, p.mounts[2].kind);
    try testing.expect(p.mounts[2].exec);
}

test "a profile's exec capabilities become exec records with the run right (EX-01)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tables = caps.Tables.init(arena);
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "pinned",
        \\    .command = .{"/usr/bin/git"},
        \\    .exec = .{
        \\        .{ .path = "/usr/bin/git", .sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", .args = .any },
        \\    },
        \\}
    ;
    _ = try plan(testing.allocator, arena, &tables, test_cell, src, "/var/lib/zcore/secrets", 1024);
    const recs = tables.cellRecords(test_cell);
    try testing.expectEqual(@as(usize, 2), recs.len); // and the `own` ledger record, last (DL-28)
    try testing.expectEqual(cap.Type.exec, recs[0].type);
    try testing.expect(recs[0].rights.contains(.run));
    try testing.expectEqualStrings("/usr/bin/git", recs[0].resource.exec.path);
    // The pin decodes from the 64 hex digits: the first byte is 0x01, the last 0xef.
    try testing.expectEqual(@as(u8, 0x01), recs[0].resource.exec.hash[0]);
    try testing.expectEqual(@as(u8, 0xef), recs[0].resource.exec.hash[cap.hash_len - 1]);
    // The mounts are the no-rights view (an exec capability is not a mount).
    try testing.expect(recs[0].resource.exec.args == .any);
}

test "a profile's model capabilities become model records drawing from a budget (MM-01)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tables = caps.Tables.init(arena);
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "m",
        \\    .command = .{"/usr/bin/id"},
        \\    .budget = .{ .tokens = 1000, .money = 5 },
        \\    .models = .{ .{ .role = "coder" }, .{ .role = "planner" } },
        \\}
    ;
    _ = try plan(testing.allocator, arena, &tables, test_cell, src, "/var/lib/zcore/secrets", 1024);
    const recs = tables.cellRecords(test_cell);
    // One budget record (the amounts) and two model records, each drawing from the budget handle.
    var budget: ?cap.Record = null;
    var models: usize = 0;
    for (recs) |r| {
        if (r.type == .budget) budget = r;
        if (r.type == .model) {
            models += 1;
            try testing.expect(r.rights.contains(.call));
            try testing.expectEqual(@as(usize, 1), r.resource.model.roles.len);
        }
    }
    try testing.expectEqual(@as(usize, 2), models);
    const b = budget orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 1000), b.resource.budget.tokens);
    try testing.expectEqual(@as(u64, 5), b.resource.budget.money);
    try testing.expect(b.rights.contains(.consume));
    // Each model's budget_handle names the budget record.
    for (recs) |r| if (r.type == .model) try testing.expectEqual(b.handle, r.resource.model.budget_handle);
}

test "a profile's net_bytes alone issues the budget it is charged to (NY-10)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tables = caps.Tables.init(arena);
    const with =
        \\.{ .version = 1, .name = "n", .command = .{"/usr/bin/id"}, .budget = .{ .net_bytes = 4096 } }
    ;
    _ = try plan(testing.allocator, arena, &tables, test_cell, with, "/var/lib/zcore/secrets", 1024);
    var n: usize = 0;
    for (tables.cellRecords(test_cell)) |r| if (r.type == .budget) {
        n += 1;
        try testing.expectEqual(@as(?u64, 4096), r.resource.budget.net_bytes);
    };
    try testing.expectEqual(@as(usize, 1), n);
    const other = cap.CellId{ .host = 1, .id = 4 };
    const without =
        \\.{ .version = 1, .name = "n", .command = .{"/usr/bin/id"} }
    ;
    _ = try plan(testing.allocator, arena, &tables, other, without, "/var/lib/zcore/secrets", 1024);
    for (tables.cellRecords(other)) |r| try testing.expect(r.type != .budget);
}
