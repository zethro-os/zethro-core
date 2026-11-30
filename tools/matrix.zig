//! The matrix runner of 09-testing TL-01, in its first form (C02.2). It runs a test command
//! in a matrix cell and reports the result as one line (TL-03): exit 0 passed, 1 failed, 2
//! could not run (MX-04). Two backends:
//!
//!   - `local`: the command runs in the current environment. Before the cell exists this
//!     is the detect baseline of the escape suite (the owner's decision 5).
//!   - `incus`: the command runs inside a fresh incus system container, the matrix cell
//!     `deb13-container-ext4-none` (MX-01); the runner launches it, pushes the command,
//!     runs it, and deletes the container. When `incus` is absent the cell is reported not
//!     run, never passed (TK-01, MX-04).
//!
//! The runner starts every process with an argument vector, never a shell (ZC-03, TL-04).

const std = @import("std");

const Backend = enum { local, incus };

const usage =
    \\usage: matrix --backend local|incus [--image NAME] [--cell NAME] -- COMMAND [ARG ...]
    \\
;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);

    var backend: Backend = .local;
    var image: []const u8 = "images:debian/13";
    var cell: []const u8 = "deb13-container-ext4-none";
    var i: usize = 1;
    var command: []const []const u8 = &.{};
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--")) {
            command = args[i + 1 ..];
            break;
        } else if (std.mem.eql(u8, a, "--backend")) {
            backend = std.meta.stringToEnum(Backend, try value(args, &i)) orelse return fail("unknown backend");
        } else if (std.mem.eql(u8, a, "--image")) {
            image = try value(args, &i);
        } else if (std.mem.eql(u8, a, "--cell")) {
            cell = try value(args, &i);
        } else return fail(usage);
    }
    if (command.len == 0) return fail(usage);

    const result = switch (backend) {
        .local => runLocal(io, command),
        .incus => runIncus(arena, io, image, cell, command),
    } catch |err| {
        try report(io, cell, .could_not_run, @errorName(err));
        std.process.exit(2);
    };
    try report(io, cell, result.outcome, result.detail);
    std.process.exit(result.outcome.code());
}

const Outcome = enum {
    passed,
    failed,
    could_not_run,

    fn code(o: Outcome) u8 {
        return switch (o) {
            .passed => 0,
            .failed => 1,
            .could_not_run => 2,
        };
    }
};

const Result = struct { outcome: Outcome, detail: []const u8 };

/// Runs the command in the current environment and judges it by its exit status.
fn runLocal(io: std.Io, command: []const []const u8) !Result {
    var child = try std.process.spawn(io, .{ .argv = command });
    const term = try child.wait(io);
    return term4(term);
}

/// Runs the command inside a fresh incus container, then deletes the container whatever the
/// outcome. A missing `incus` is an error, which the caller reports as could-not-run.
fn runIncus(
    arena: std.mem.Allocator,
    io: std.Io,
    image: []const u8,
    cell: []const u8,
    command: []const []const u8,
) !Result {
    const name = try std.fmt.allocPrint(arena, "zc-{s}", .{cell});
    try incus(io, &.{ "incus", "launch", image, name, "--ephemeral" });
    defer incus(io, &.{ "incus", "delete", "--force", name }) catch {};

    // The command's first word is a local path to push into the container; the rest are
    // arguments it is run with there.
    const local_path = command[0];
    const in_container = "/usr/local/bin/zc-runner";
    const push_target = try std.fmt.allocPrint(arena, "{s}{s}", .{ name, in_container });
    try incus(io, &.{ "incus", "file", "push", local_path, push_target, "--mode=0755" });

    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(arena, &.{ "incus", "exec", name, "--", in_container });
    try argv.appendSlice(arena, command[1..]);
    var child = try std.process.spawn(io, .{ .argv = argv.items });
    const term = try child.wait(io);
    return term4(term);
}

/// Runs an incus control command and fails if it does not exit zero.
fn incus(io: std.Io, argv: []const []const u8) !void {
    var child = try std.process.spawn(io, .{ .argv = argv });
    const term = try child.wait(io);
    if (!term.success()) return error.IncusCommandFailed;
}

fn term4(term: std.process.Child.Term) Result {
    return switch (term) {
        .exited => |c| switch (c) {
            0 => .{ .outcome = .passed, .detail = "ok" },
            2 => .{ .outcome = .could_not_run, .detail = "the test reported it could not run" },
            else => .{ .outcome = .failed, .detail = "the test failed" },
        },
        else => .{ .outcome = .failed, .detail = "the test was signalled" },
    };
}

fn report(io: std.Io, cell: []const u8, outcome: Outcome, detail: []const u8) !void {
    var buf: [512]u8 = undefined;
    var out: std.Io.File.Writer = .init(.stdout(), io, &buf);
    const word = switch (outcome) {
        .passed => "passed",
        .failed => "failed",
        .could_not_run => "not run",
    };
    try out.interface.print("matrix: {s}: {s} ({s})\n", .{ cell, word, detail });
    try out.interface.flush();
}

/// The argument after a flag, advancing the index; a trailing flag is a usage error, never
/// an out-of-bounds read.
fn value(args: []const [:0]const u8, i: *usize) ![]const u8 {
    if (i.* + 1 >= args.len) return fail(usage);
    i.* += 1;
    return args[i.*];
}

fn fail(message: []const u8) error{Usage} {
    std.debug.print("{s}\n", .{message});
    return error.Usage;
}
