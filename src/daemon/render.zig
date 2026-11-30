//! Rendering a cell's file view from its capability table (03-capabilities sec. 7, CK-01;
//! 02-cells sec. 5). The daemon turns the cell's `path` capabilities into the view mounts the
//! worker builds: the read-only runtime view, each path tree as a read-only bind or a write
//! overlay, and the scratch overlays. Rendered state is computed from the table only (CK-01).
//!
//! This is the mount list; the worker adds `/proc`, `/dev`, the generated `/etc` files and the
//! usr-merge links (step 4), and the per-capability Landlock rules (step 9) follow the same
//! table. The worker's step 1a maps the requester's trees.

const std = @import("std");
const abi = @import("abi");
const cap = abi.cap;

/// The runtime view tree (02-cells sec. 5): `/usr`, read-only.
pub const runtime_tree = abi.view_runtime;

/// The cell's scratch mounts (02-cells sec. 5).
pub const scratch_tmp = abi.view_tmp;
pub const agent_home = abi.view_home;

/// Renders the view mounts of a cell from its live `path` capability records: the runtime
/// view, each path tree (read-only bind, or overlay when it has the `write` right), and the
/// two scratch overlays. The order is the order the worker mounts them (02-cells sec. 5). A
/// revoked or non-path record contributes no mount.
pub fn renderMounts(arena: std.mem.Allocator, records: []const cap.Record) std.mem.Allocator.Error![]abi.Mount {
    var list: std.ArrayListUnmanaged(abi.Mount) = .empty;
    try list.append(arena, .{ .kind = .runtime_ro, .source = runtime_tree, .target = runtime_tree });
    for (records) |r| {
        if (r.state != .live or r.type != .path) continue;
        const tree = r.resource.path;
        const kind: abi.MountKind = if (r.rights.contains(.write)) .path_rw else .path_ro;
        // The host tree appears at the same path inside the cell (FV-01); the `exec` right
        // becomes Landlock `EXECUTE` on that tree in the worker (LL-04, TY-03).
        try list.append(arena, .{ .kind = kind, .source = tree, .target = tree, .exec = r.rights.contains(.exec) });
    }
    // Each live `exec` capability's file, for a Landlock rule on it alone (EX-10, LL-04); none in
    // a tree the cell writes, where it could move the file and write its own program into it.
    for (records) |r| {
        if (r.state != .live or r.type != .exec) continue;
        const file = r.resource.exec.path;
        if (writable(records, file)) continue;
        try list.append(arena, .{ .kind = .exec_file, .source = "", .target = file });
    }
    try list.append(arena, .{ .kind = .scratch, .source = "", .target = scratch_tmp });
    try list.append(arena, .{ .kind = .scratch, .source = "", .target = agent_home });
    return list.toOwnedSlice(arena);
}

/// Whether `path` lies in a tree the cell writes: a live path tree with `write`, or scratch.
fn writable(records: []const cap.Record, path: []const u8) bool {
    for (records) |r| {
        const rw = r.state == .live and r.type == .path and r.rights.contains(.write);
        if (rw and beneath(r.resource.path, path)) return true;
    }
    return beneath(scratch_tmp, path) or beneath(agent_home, path);
}

fn beneath(tree: []const u8, path: []const u8) bool {
    if (!std.mem.startsWith(u8, path, tree) or path.len <= tree.len) return false;
    return path[tree.len] == '/' or std.mem.eql(u8, tree, "/");
}

// --- Tests ------------------------------------------------------------------------------

const testing = std.testing;
const cell = cap.CellId{ .host = 1, .id = 5 };

fn pathRecord(tree: []const u8, write: bool, state: cap.State) cap.Record {
    var rights = cap.RightSet.initOne(.read);
    if (write) rights.insert(.write);
    return .{ .cell = cell, .handle = 1, .type = .path, .resource = .{ .path = tree }, .rights = rights, .origin = .profile, .state = state };
}

test "the view renders the runtime view, path capabilities and scratch" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const records = [_]cap.Record{
        pathRecord("/srv/project", true, .live),
        pathRecord("/usr/share/data", false, .live),
        pathRecord("/srv/revoked", true, .revoked), // skipped
        .{ .cell = cell, .handle = 9, .type = .exec, .resource = .{ .exec = .{ .path = "/usr/bin/sh", .hash = undefined, .args = .any } }, .rights = cap.RightSet.initOne(.run), .origin = .profile }, // its file (EX-10)
    };
    const mounts = try renderMounts(arena, &records);

    try testing.expectEqual(@as(usize, 6), mounts.len); // runtime + 2 path + exec file + 2 scratch
    try testing.expectEqual(abi.MountKind.runtime_ro, mounts[0].kind);
    try testing.expectEqualStrings(runtime_tree, mounts[0].target);
    try testing.expectEqual(abi.MountKind.path_rw, mounts[1].kind);
    try testing.expectEqualStrings("/srv/project", mounts[1].source);
    try testing.expectEqual(abi.MountKind.path_ro, mounts[2].kind);
    try testing.expectEqual(abi.MountKind.exec_file, mounts[3].kind);
    try testing.expectEqual(abi.MountKind.scratch, mounts[4].kind);
    try testing.expectEqualStrings(scratch_tmp, mounts[4].target);
    try testing.expectEqualStrings(agent_home, mounts[5].target);
}

test "a live exec capability renders its file for a rule of its own; others none (EX-10)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const run = cap.RightSet.initOne(.run);
    const exec = struct {
        fn of(path: []const u8, state: cap.State, r: cap.RightSet) cap.Record {
            const none: [cap.hash_len]u8 = @splat(0);
            const res: cap.Resource = .{ .exec = .{ .path = path, .hash = none, .args = .any } };
            return .{
                .cell = cell,
                .handle = 2,
                .type = .exec,
                .resource = res,
                .rights = r,
                .origin = .profile,
                .state = state,
            };
        }
    }.of;
    const records = [_]cap.Record{
        exec("/usr/bin/dash", .live, run),
        exec("/srv/t/old", .revoked, run), // revoked: no rule
        exec("/srv/project/tool", .live, run), // in a tree the cell writes: no rule
        exec("/tmp/tool", .live, run),
        pathRecord("/srv/project", true, .live), // a tree: its mount
    };
    const mounts = try renderMounts(arena_state.allocator(), &records);
    try testing.expectEqual(@as(usize, 5), mounts.len); // runtime, the tree, one file, scratch
    try testing.expectEqual(abi.MountKind.exec_file, mounts[2].kind);
    try testing.expectEqualStrings("/usr/bin/dash", mounts[2].target);
    try testing.expect(!mounts[2].exec and mounts[2].source.len == 0);
}

test "a rendered view is a valid build specification" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const records = [_]cap.Record{pathRecord("/srv/project", true, .live)};
    const mounts = try renderMounts(arena, &records);
    const spec: abi.BuildSpec = .{
        .identity = .{ .host = 1, .id = 5, .parent = 0, .profile = std.mem.zeroes([abi.profile_len]u8) },
        .zcore_host_id = 165536,
        .subid_base = 165536,
        .mounts = mounts,
        .hostname = "cell-5",
        .net = false,
        .agent_sandbox = false,
        .layer_bytes = 64 << 20,
    };
    try abi.validate(spec);
}

test "an empty table still renders the runtime view and scratch" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const mounts = try renderMounts(arena, &.{});
    try testing.expectEqual(@as(usize, 3), mounts.len);
    try testing.expectEqual(abi.MountKind.runtime_ro, mounts[0].kind);
    try testing.expectEqual(abi.MountKind.scratch, mounts[1].kind);
    try testing.expectEqual(abi.MountKind.scratch, mounts[2].kind);
}
