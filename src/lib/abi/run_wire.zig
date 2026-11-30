//! The run protocol (01-overview sec. 2): the shapes `zc` and the daemon agree on to run one
//! command in a cell. `run` is an op of the socket protocol (`wire.zig`): a JSON request frame
//! (`RunArgs`), a start response that hands back the command's output as a pipe descriptor
//! (SP-05), and a final `end` frame with how the cell ended (SP-06). The shapes and their pure
//! codecs are here (OV-09, no I/O); the socket transport is `lib` and the daemon.

const std = @import("std");
const wire = @import("wire.zig");

/// The daemon's control socket, where `zc` connects (01-overview sec. 2).
pub const daemon_sock = "/run/zcore/zcored.sock";

/// The largest argument vector a run carries, and the largest single argument.
pub const run_max_argv = 256;
pub const run_max_arg_len = 1 << 16;

/// Which budget a cell exceeded when it was stopped (02-cells sec. 8, BE-01).
pub const Budget = enum(u8) {
    wall,
    memory,
    pids,
    tokens,
    money,
    net_bytes,
    /// The quota of refused calls (03-capabilities BU-05).
    quota,
};

/// How a cell ended, carried back to `zc`.
pub const RunResult = union(enum) {
    /// The command exited with this status.
    exited: u8,
    /// The command was killed by this signal (not a budget).
    signalled: u8,
    /// The cell was stopped because it exceeded this budget.
    budget: Budget,
    /// The worker could not build the cell.
    worker_failed,
};

pub const RunError = error{ RunTooLong, RunMalformed };

/// The `run` request, parsed from a JSON frame with unknown fields rejected (SP-02). `argv[0]`
/// is the command binary; `wall_secs` bounds the cell's wall clock (BE-02). `profile` carries
/// the cell's `cell.zon` source (10-interfaces sec. 2); the daemon validates it (CA-04) and
/// builds the cell's capability table and view from it. An empty profile is a no-rights cell.
///
/// The same shape carries a `fork` request (`op` is `"fork"`, 05-snapshots sec. 6): `source` is
/// the cell to fork, `snapshot` its snapshot identifier (64 hex), and `profile` the forked cell's
/// profile (which carries the command, so `argv` is empty for a fork -- the daemon takes the
/// forked cell's command from the profile). For a `run`, `source` is 0 and `snapshot` empty.
pub const RunArgs = struct {
    v: u32,
    id: u64,
    op: []const u8,
    wall_secs: u32 = 0,
    argv: []const []const u8 = &.{},
    profile: []const u8 = &.{},
    source: u64 = 0,
    snapshot: []const u8 = &.{},
    /// The cell a `merge.show` operates on (05-snapshots sec. 9); 0 for a run/fork.
    cell: u64 = 0,
    /// The page of an `ls` or a `ledger.read` (02-cells DL-29, DL-31); 0 for the defaults.
    from: u64 = 0,
    max: u32 = 0,
    /// The content blob of a `blob.read` (10-interfaces CM-12), 64 hex.
    blob: []const u8 = &.{},
    /// The host seal a `ledger.verify` must find (10-interfaces CM-14), 64 hex; empty for none.
    head: []const u8 = &.{},
    /// The profile fragment of a `grant` (10-interfaces CM-09).
    capability: []const u8 = &.{},
    /// The merge entry a `merge.revert` names (05-snapshots MV-04), 64 hex, and the one path it
    /// reverts (MV-10), empty for all.
    merge: []const u8 = &.{},
    path: []const u8 = &.{},
};

/// The payload of a run's final `end` frame: a discriminated status with its one payload field.
/// The client parses this (unknown fields ignored for forward compatibility) into a `RunResult`.
pub const EndResult = struct {
    status: []const u8,
    code: ?u8 = null,
    budget: ?[]const u8 = null,
    /// From protocol version 2: the cause of the cell's end entry, e.g. `stop:host` (SP-11).
    cause: ?[]const u8 = null,
};

/// Maps a decoded `end` payload to a `RunResult`; an unknown status or budget is malformed.
pub fn resultFromEnd(e: EndResult) RunError!RunResult {
    if (std.mem.eql(u8, e.status, "exited")) return .{ .exited = e.code orelse 0 };
    if (std.mem.eql(u8, e.status, "signalled")) return .{ .signalled = e.code orelse 0 };
    if (std.mem.eql(u8, e.status, "worker_failed")) return .worker_failed;
    if (std.mem.eql(u8, e.status, "budget")) {
        const b = e.budget orelse return error.RunMalformed;
        return .{ .budget = std.meta.stringToEnum(Budget, b) orelse return error.RunMalformed };
    }
    return error.RunMalformed;
}

/// Encodes a run's final `end` frame body for a result (the daemon side, SP-06).
pub fn encodeEnd(gpa: std.mem.Allocator, id: u64, res: RunResult) error{OutOfMemory}![]u8 {
    return switch (res) {
        .exited => |c| wire.encodeEnd(gpa, id, .{ .status = "exited", .code = c }),
        .signalled => |s| wire.encodeEnd(gpa, id, .{ .status = "signalled", .code = s }),
        .budget => |b| wire.encodeEnd(gpa, id, .{ .status = "budget", .budget = @tagName(b) }),
        .worker_failed => wire.encodeEnd(gpa, id, .{ .status = "worker_failed" }),
    };
}

/// Encodes the `end` frame for a client of protocol version `client_v` (SP-11): with `cause`
/// for version 2 and above, the frame of version 1 otherwise.
pub fn encodeEndFor(gpa: std.mem.Allocator, id: u64, res: RunResult, cause: []const u8, client_v: u32) error{OutOfMemory}![]u8 {
    if (client_v < 2) return encodeEnd(gpa, id, res);
    return switch (res) {
        .exited => |c| wire.encodeEnd(gpa, id, .{ .status = "exited", .code = c, .cause = cause }),
        .signalled => |s| wire.encodeEnd(gpa, id, .{ .status = "signalled", .code = s, .cause = cause }),
        .budget => |b| wire.encodeEnd(gpa, id, .{ .status = "budget", .budget = @tagName(b), .cause = cause }),
        .worker_failed => wire.encodeEnd(gpa, id, .{ .status = "worker_failed", .cause = cause }),
    };
}

/// The `end` payload a client of version 1 parses, unknown fields rejected (SP-02).
const EndResultV1 = struct { status: []const u8, code: ?u8 = null, budget: ?[]const u8 = null };

test "a client of version 1 parses the end frame sent to it, strictly; one of 2 reads the cause (SP-11)" {
    const gpa = std.testing.allocator;
    const v1 = try encodeEndFor(gpa, 4, .{ .signalled = 9 }, "stop:host", 1);
    defer gpa.free(v1);
    const Old = struct { id: u64, end: EndResultV1 };
    const po = try std.json.parseFromSlice(Old, gpa, v1, .{});
    defer po.deinit();
    try std.testing.expectEqualStrings("signalled", po.value.end.status);
    try std.testing.expectEqual(@as(?u8, 9), po.value.end.code);
    const v2 = try encodeEndFor(gpa, 4, .{ .signalled = 9 }, "stop:host", 2);
    defer gpa.free(v2);
    const New = struct { id: u64, end: EndResult };
    const pn = try std.json.parseFromSlice(New, gpa, v2, .{});
    defer pn.deinit();
    try std.testing.expectEqualStrings("stop:host", pn.value.end.cause.?);
    try std.testing.expectEqual(RunResult{ .signalled = 9 }, try resultFromEnd(pn.value.end));
    // Why the cause is version-gated: a strict client of version 1 refuses the field.
    try std.testing.expectError(error.UnknownField, std.json.parseFromSlice(Old, gpa, v2, .{}));
}

test "a result round-trips through the end frame of the JSON protocol" {
    const gpa = std.testing.allocator;
    const cases = [_]RunResult{ .{ .exited = 7 }, .{ .signalled = 9 }, .{ .budget = .wall }, .{ .budget = .memory }, .{ .budget = .pids }, .{ .budget = .net_bytes }, .{ .budget = .quota }, .worker_failed };
    for (cases) |r| {
        const bytes = try encodeEnd(gpa, 3, r);
        defer gpa.free(bytes);
        const Frame = struct { id: u64, end: EndResult };
        const p = try std.json.parseFromSlice(Frame, gpa, bytes, .{});
        defer p.deinit();
        try std.testing.expectEqual(@as(u64, 3), p.value.id);
        try std.testing.expectEqual(r, try resultFromEnd(p.value.end));
    }
}

test "an unknown end status or budget is rejected, not misread" {
    try std.testing.expectError(error.RunMalformed, resultFromEnd(.{ .status = "nope" }));
    try std.testing.expectError(error.RunMalformed, resultFromEnd(.{ .status = "budget", .budget = "cpu" }));
    try std.testing.expectError(error.RunMalformed, resultFromEnd(.{ .status = "budget" }));
}
