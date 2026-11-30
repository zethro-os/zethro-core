//! The C ABI of `libzcore` (01-overview sec. 2, R-ARCH-06): the exported functions a C
//! caller uses, declared in `zcore.h`. They are thin wrappers over the library's Zig API
//! (`lib.zig`), so anything `zc` does another programme can do (OV-07). The wire form stays
//! `abi`'s; this file adds no protocol, only the boundary types C needs.
//!
//! In this form the library carries one operation, `run` (C02.5); the per-cell socket
//! operations (10-interfaces sec. 1) are added to both the Zig API and this ABI as they are
//! built. `zcore.h` and these signatures change together and only with a protocol revision.

const std = @import("std");
const lib = @import("lib.zig");
const abi = @import("abi");
const header = @import("zcore_header.zig");

/// Return codes (`zcore.h`, `zcore_status`). Zero is success; a negative value is an error.
pub const OK: c_int = 0;
pub const ERR_USAGE: c_int = -1;
pub const ERR_CONNECT: c_int = -2;
pub const ERR_SEND: c_int = -3;
pub const ERR_RECEIVE: c_int = -4;
pub const ERR_PROTOCOL: c_int = -5;
pub const ERR_INTERNAL: c_int = -6;

/// How a cell ended (`zcore.h`, `zcore_result`). `kind`: 0 exited, 1 signalled, 2 budget,
/// 3 the cell could not be built. `value`: the exit status, the signal, or the budget code
/// (`zcore_budget`); zero when the cell could not be built.
pub const Result = extern struct {
    kind: u8,
    value: u8,
};

/// Runs one command in a cell through the daemon at `sock` (null for the default socket) and
/// writes how the cell ended to `out`. `argv` is a null-terminated array of C strings;
/// `argv[0]` is the binary. The command's output is streamed to this process's standard
/// output. Returns `OK` and fills `out`, or a negative code; `out` is untouched on error.
export fn zcore_run(sock: ?[*:0]const u8, wall_secs: u32, argv: ?[*:null]const ?[*:0]const u8, out: ?*Result) c_int {
    const args = argv orelse return ERR_USAGE;
    const result_out = out orelse return ERR_USAGE;

    var n: usize = 0;
    while (args[n] != null) : (n += 1) {}
    if (n == 0 or n > abi.run_max_argv) return ERR_USAGE;

    const gpa = std.heap.page_allocator;
    const vec = gpa.alloc([]const u8, n) catch return ERR_INTERNAL;
    defer gpa.free(vec);
    for (0..n) |i| vec[i] = std.mem.sliceTo(args[i].?, 0);

    const sock_slice: []const u8 = if (sock) |s| std.mem.sliceTo(s, 0) else lib.default_sock;
    // The C ABI runs a no-rights cell for now; a profile parameter joins `zcore.h` with the
    // capability model's own surface (a later increment).
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var refusal: lib.client.Refusal = .{};
    const ran = lib.run(arena.allocator(), sock_slice, wall_secs, vec, &.{}, 1, &refusal) catch |err| return mapError(err);
    result_out.* = toResult(ran.result);
    return OK;
}

fn mapError(err: lib.RunError) c_int {
    return switch (err) {
        error.Connect => ERR_CONNECT,
        error.Send => ERR_SEND,
        error.Receive => ERR_RECEIVE,
        error.Protocol => ERR_PROTOCOL,
        // The daemon refused the run (its code and reason went to standard error); the C caller
        // sees a protocol-level refusal without a new header code (the header is revision-locked).
        error.Refused => ERR_PROTOCOL,
        error.RunTooLong, error.RunMalformed => ERR_INTERNAL,
    };
}

fn toResult(r: abi.RunResult) Result {
    return switch (r) {
        .exited => |c| .{ .kind = 0, .value = c },
        .signalled => |s| .{ .kind = 1, .value = s },
        .budget => |b| .{ .kind = 2, .value = @backingInt(b) },
        .worker_failed => .{ .kind = 3, .value = 0 },
    };
}

test "a null argument vector or output is a usage error" {
    try std.testing.expectEqual(ERR_USAGE, zcore_run(null, 1, null, null));
}

test "the result codes match the protocol" {
    try std.testing.expectEqual(@as(u8, 0), toResult(.{ .exited = 7 }).kind);
    try std.testing.expectEqual(@as(u8, 7), toResult(.{ .exited = 7 }).value);
    try std.testing.expectEqual(@as(u8, 2), toResult(.{ .budget = .wall }).kind);
    try std.testing.expectEqual(@as(u8, 3), toResult(.worker_failed).kind);
}

test "the generated header matches the library and the ABI (no drift)" {
    // Budget codes in the header mirror abi.Budget's order (wall, memory, pids).
    try std.testing.expectEqual(@as(u8, 0), @backingInt(abi.Budget.wall));
    try std.testing.expectEqual(@as(u8, 1), @backingInt(abi.Budget.memory));
    try std.testing.expectEqual(@as(u8, 2), @backingInt(abi.Budget.pids));
    // The header declares the exported function and the status range this file defines.
    try std.testing.expect(std.mem.indexOf(u8, header.text, "int zcore_run(") != null);
    try std.testing.expect(std.mem.indexOf(u8, header.text, "ZCORE_ERR_INTERNAL = -6") != null);
    try std.testing.expectEqual(@as(c_int, -6), ERR_INTERNAL);
}
