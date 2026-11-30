//! The lint tool of `zig build check` (11-packaging DR-02, DR-03; STANDARD check L).
//!
//! Run from the repository root. Reads every own file, runs every check, prints one line
//! per finding, `path:line: rule: message`, and exits 1 when there is any. `--release`
//! adds the unreferenced rule IDs of R-DOC-01, which only `zig build release` requires.
//! The read-only heritage is listed but not read; nothing is written.

const std = @import("std");
const lint = @import("lint/repo.zig");
const docs = @import("lint/docs.zig");
const names = @import("lint/names.zig");
const ids = @import("lint/ids.zig");
const code = @import("lint/code.zig");
const calls = @import("lint/calls.zig");
const tree = @import("lint/tree.zig");
const escape = @import("lint/escape.zig");

/// The checks of `zig build check`, document checks first in their numbered order.
const checks = [_]lint.Check{
    docs.ascii,         docs.tables,         ids.reqDefined,     ids.ruleOnce,
    ids.ruleDefined,    ids.closedOnce,      docs.lineLength,    names.figures,
    names.hosts,        ids.statusRows,      ids.heritage,       docs.sizes,
    names.agents,       code.imports,        code.cHeaders,      calls.shell,
    calls.kernel,       calls.unknownFields, calls.atomicWrites, calls.length,
    calls.privatePaths, tree.zigVersion,     tree.cLibraries,    tree.scripts,
    tree.buildSystems,  escape.catalogue,    names.emails,       names.ipv4,
    names.durations,
};

/// Directories that hold no own file: the repository, build caches and outputs.
const skipped_dirs = [_][]const u8{ ".git", ".zig-cache", "zig-out" };

/// Largest file read; a larger one is an error, never silently skipped (EP-01).
const max_file = 4 << 20;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    var release = false;
    for (args[1..]) |a| {
        if (!std.mem.eql(u8, a, "--release")) {
            std.debug.print("usage: lint [--release]\n", .{});
            std.process.exit(2);
        }
        release = true;
    }

    const repo = try readRepo(arena, io);
    var r: lint.Report = .{ .arena = arena };
    for (checks) |check| try check(&r, repo);
    if (release) try ids.uncited(&r, repo);

    var buf: [4096]u8 = undefined;
    var out: std.Io.File.Writer = .init(.stdout(), io, &buf);
    const w = &out.interface;
    for (r.findings.items) |f| try w.print("{s}:{d}: {s}: {s}\n", .{ f.path, f.line, f.rule, f.msg });
    try w.print("lint: {d} files, {d} findings\n", .{ repo.files.len, r.findings.items.len });
    try w.flush();
    if (r.findings.items.len > 0) std.process.exit(1);
}

/// Every file under the working directory but the skipped directories, sorted by path so
/// that the report is the same on every host. Symbolic links are neither followed nor read.
fn readRepo(arena: std.mem.Allocator, io: std.Io) !lint.Repo {
    var root = try std.Io.Dir.cwd().openDir(io, ".", .{ .iterate = true, .follow_symlinks = false });
    defer root.close(io);
    var walker = try root.walkSelectively(arena);
    defer walker.deinit();
    var files: std.ArrayList(lint.File) = .empty;
    var paths: std.ArrayList([]const u8) = .empty;
    while (try walker.next(io)) |entry| {
        switch (entry.kind) {
            .directory => if (!code.contains(&skipped_dirs, entry.path)) try walker.enter(io, entry),
            .file => {
                const path = try arena.dupe(u8, entry.path);
                try paths.append(arena, path);
                if (std.mem.startsWith(u8, path, "heritage/")) continue;
                const text = try entry.dir.readFileAlloc(io, entry.basename, arena, .limited(max_file));
                try files.append(arena, .{ .path = path, .text = text });
            },
            else => {},
        }
    }
    std.mem.sort(lint.File, files.items, {}, byPath);
    return .{ .files = files.items, .paths = paths.items };
}

fn byPath(_: void, a: lint.File, b: lint.File) bool {
    return std.mem.lessThan(u8, a.path, b.path);
}

test {
    _ = docs;
    _ = names;
    _ = ids;
    _ = code;
    _ = calls;
    _ = tree;
    _ = escape;
}
