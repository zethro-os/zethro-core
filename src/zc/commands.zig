//! The commands of `zc` and the options each takes, the one table the parser reads and
//! `zc(1)` is checked against (10-interfaces CM-01, CM-13).

const std = @import("std");

pub const Command = struct { name: []const u8, options: []const []const u8 = &.{} };

const started = [_][]const u8{ "--wall", "--profile" };
const copied = [_][]const u8{ "--ledger-dir", "--blobs-dir" };

pub const table = [_]Command{
    .{ .name = "run", .options = &started },
    .{ .name = "ls" },
    .{ .name = "grant" },
    .{ .name = "revoke" },
    .{ .name = "ledger", .options = &(copied ++ [_][]const u8{ "--kind", "--seq-min", "--seq-max" }) },
    .{ .name = "ledger verify", .options = &.{ "--ledger-dir", "--keys-dir", "--head" } },
    .{ .name = "ledger head", .options = &.{ "--ledger-dir", "--keys-dir" } },
    .{ .name = "ledger keys", .options = &.{"--keys-dir"} },
    .{ .name = "replay", .options = &(copied ++ [_][]const u8{ "--from", "--to" }) },
    .{ .name = "recover", .options = &(copied ++ [_][]const u8{"--snapshot"}) },
    .{ .name = "snap" },
    .{ .name = "rollback" },
    .{ .name = "fork", .options = &started },
    .{ .name = "diff", .options = &copied },
    .{ .name = "merge", .options = &.{ "--approve", "--revert", "--path", "--list" } },
    .{ .name = "top", .options = &.{"--once"} },
    .{ .name = "trace" },
    .{ .name = "stop" },
};

/// The table's entry for `name`; null for a command `zc` has not.
pub fn find(name: []const u8) ?Command {
    for (table) |c| if (std.mem.eql(u8, c.name, name)) return c;
    return null;
}

/// The options of a command the table holds.
pub fn optionsOf(comptime name: []const u8) []const []const u8 {
    return comptime find(name).?.options;
}
