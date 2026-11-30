//! The cell profile `cell.zon` (10-interfaces sec. 2): the schema `Profile` and the public
//! entry to the validator (C03.1, R-API-04, R-SEC-03). A profile that does not validate
//! makes no cell (CA-04, EP-02); every refusal names the line and the reason.
//!
//! The validator walks the ZON intermediate representation so a semantic refusal carries the
//! source location of the offending node. It is the one part of `abi` that allocates:
//! parsing ZON needs an allocator, which the caller gives it; it keeps no global state. The
//! walk is in `profile_validate.zig` and `profile_sections.zig`; the typed `Profile` is the
//! shape the daemon parses a validated profile into (C03.2).

const std = @import("std");

/// A profile is at most 64 KiB (PZ-02).
pub const max_profile_bytes = 64 * 1024;

/// The limits of 10-interfaces sec. 2.
pub const max_command = 256;
pub const max_arg_bytes = 4096;
/// A view has at most `spec_max_mounts` entries: three of its own, the trees and the `exec` files.
pub const max_paths = @import("spec_wire.zig").spec_max_mounts - 3 - max_exec;
/// A tree's mount point is built in 256 bytes after the cell's directory (PZ-05).
pub const max_tree_bytes = 200;
pub const max_exec = 64;
pub const max_net = 32;
pub const max_net_hosts = 64;
pub const max_net_ports = 64;
pub const max_secrets = 32;
pub const max_models = 8;
pub const max_env = 64;
pub const max_name = 64;

/// The trees every cell's view mounts itself (02-cells sec. 5): the runtime view and the two
/// scratch trees. A profile's `paths` may not name one, lie in one or hold one (PZ-05).
pub const view_runtime = "/usr";
pub const view_tmp = "/tmp";
/// Assembled so the CS-02 private-path check does not match this fixed cell path.
pub const view_home = "/home" ++ "/agent";
/// What the worker makes for itself over the view after its trees: a tree there would be hidden
/// or the cell not built (PZ-05).
pub const view_made = [_][]const u8{ "/etc", "/proc", "/dev", "/run/zcore" };

// --- The schema (the daemon parses a validated profile into this, C03.2) ----------------

pub const PathRight = enum { read, write, exec };
pub const SecretRight = enum { fd, proxy };

pub const ArgPolicy = union(enum) {
    none,
    any,
    prefixes: []const []const []const u8,
};

pub const Path = struct {
    tree: []const u8,
    rights: []const PathRight,
    strict: bool = false,
};

pub const Exec = struct {
    path: []const u8,
    /// Null only with `fill_hashes` (03-capabilities EX-07).
    sha256: ?[]const u8 = null,
    args: ArgPolicy,
};

pub const Net = struct {
    hosts: []const []const u8,
    ports: []const u16,
    protocols: []const []const u8,
    rights: []const []const u8,
};

pub const Secret = struct {
    name: []const u8,
    rights: []const SecretRight,
    host: ?[]const u8 = null,
    header: ?[]const u8 = null,
};

pub const Model = struct {
    role: []const u8,
    pin: ?[]const u8 = null,
};

pub const Budget = struct {
    cpu_s: u64 = 0,
    memory_mib: u64 = 0,
    wall_s: u64 = 0,
    tokens: u64 = 0,
    money: u64 = 0,
    net_bytes: ?u64 = null,
};

pub const Spawn = struct {
    depth: u8,
    count: u8,
};

pub const Profile = struct {
    pub const refused_default: u32 = 1024;
    version: u16,
    name: []const u8,
    command: []const []const u8,
    paths: []const Path = &.{},
    exec: []const Exec = &.{},
    net: []const Net = &.{},
    secrets: []const Secret = &.{},
    models: []const Model = &.{},
    budget: Budget = .{},
    spawn: ?Spawn = null,
    processes: u32 = 512,
    /// Null: the daemon's, or a sub-cell's parent's (04-ledger LX-13).
    exec_rate: ?u32 = null,
    /// MiB the cell may hold in its writable layers; null: half its memory limit (FV-09).
    write_mib: ?u32 = null,
    /// Refused calls a second, `exec` and `sys.deny` together; null: `refused_default`, or a
    /// sub-cell's parent's (03-capabilities BU-05).
    refused_rate: ?u32 = null,
    capture_interval: u32 = 60,
    agent_sandbox: bool = false,
    fill_hashes: bool = false,
    memfd_exec: bool = false,
    record_model_content: bool = false,
    env: []const [2][]const u8 = &.{},
};

// --- The validator's result and public entry -------------------------------------------

/// Where a profile was refused and why. `line` is 1-based.
pub const Refusal = struct {
    line: usize,
    reason: []const u8,
};

pub const Result = union(enum) {
    ok,
    refused: Refusal,
};

/// Validates a `cell.zon` source (NUL-terminated, the ZON parser's contract). Returns
/// `.ok`, or `.refused` with the line and the reason of the first violation.
pub const validate = @import("profile_validate.zig").validate;

pub const ParseError = error{ OutOfMemory, Malformed };

/// Parses a validated profile source into the typed `Profile` (C03.2), the shape the daemon
/// builds a cell's capability table and view from. The source must already have passed
/// `validate`; the result borrows `arena`. Unknown fields are rejected (SP-02) as a second
/// line of defence behind the validator, which has already refused them.
pub fn parse(gpa: std.mem.Allocator, arena: std.mem.Allocator, source: [:0]const u8) ParseError!Profile {
    var diag: std.zon.parse.Diagnostics = undefined;
    return std.zon.parse.fromSlice(Profile, .{
        .gpa = gpa,
        .arena = arena,
        .source = source,
        .diagnostics = &diag,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => return error.Malformed,
    };
}

test "a validated profile parses into the typed shape" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "demo",
        \\    .command = .{"/usr/bin/id"},
        \\    .paths = .{
        \\        .{ .tree = "/srv/data", .rights = .{ .read, .exec } },
        \\    },
        \\}
    ;
    const prof = try parse(std.testing.allocator, arena, src);
    try std.testing.expectEqualStrings("demo", prof.name);
    try std.testing.expectEqual(@as(usize, 1), prof.paths.len);
    try std.testing.expectEqualStrings("/srv/data", prof.paths[0].tree);
    try std.testing.expectEqual(PathRight.read, prof.paths[0].rights[0]);
    try std.testing.expectEqual(PathRight.exec, prof.paths[0].rights[1]);
}

test {
    _ = @import("profile_validate.zig");
    _ = @import("profile_sections.zig");
    _ = @import("profile_test.zig");
    _ = @import("profile_trees_test.zig");
    _ = @import("net_host.zig");
}
