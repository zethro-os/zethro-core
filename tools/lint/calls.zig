//! Code checks of STANDARD on Zig sources: ZC-03 no shell, ZC-07 kernel interfaces only in
//! `src/daemon/linux/`, TB-02 no unknown fields accepted, ZC-05 no direct file creation,
//! CS-04 file and function length, CS-02 no private path. Tokens come from the Zig parser,
//! so comments and strings are told apart from code.

const std = @import("std");
const lint = @import("repo.zig");
const Repo = lint.Repo;
const Report = lint.Report;
const Error = lint.Error;
const code = @import("code.zig");

/// String literals that name a shell, compared as written in the source with their quotes,
/// so that this list does not match itself.
const shell_literals = [_][]const u8{ "\"/bin/sh\"", "\"sh\"", "\"/bin/bash\"", "\"bash\"", "\"/usr/bin/env\"" };

/// Kernel interfaces wrapped in `src/daemon/linux/`, as identifiers and prefixes.
const kernel_names = [_][]const u8{
    "unshare",                "setns",      "mount",                   "umount",
    "umount2",                "pivot_root", "clone3",                  "prctl",
    "mount_setattr",          "open_tree",  "move_mount",              "fsopen",
    "fsmount",                "seccomp",    "landlock_create_ruleset", "landlock_add_rule",
    "landlock_restrict_self",
};
const kernel_prefixes = [_][]const u8{ "CLONE_NEW", "LANDLOCK_", "SECCOMP_" };

/// ZC-03: no process is started through a shell, in any own Zig file.
pub fn shell(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (!std.mem.endsWith(u8, f.path, ".zig")) continue;
        const tokens = try lint.tokenize(r.arena, f.text);
        for (tokens, 0..) |t, i| {
            const named = switch (t.tag) {
                .string_literal => code.contains(&shell_literals, t.text),
                .identifier => (eql(t.text, "system") or eql(t.text, "popen")) and
                    i > 0 and tokens[i - 1].tag == .period and
                    i + 1 < tokens.len and tokens[i + 1].tag == .l_paren,
                else => false,
            };
            if (named) try r.add(f.path, t.line, "ZC-03", "{s} starts a shell", .{t.text});
        }
    }
}

/// ZC-07: no code under `src/` outside `src/daemon/linux/` names a kernel interface the
/// wrappers own. Escape tests under `tests/` call them on purpose and are exempt.
pub fn kernel(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (!inSrc(f.path) or std.mem.startsWith(u8, f.path, "src/daemon/linux/")) continue;
        const tokens = try lint.tokenize(r.arena, f.text);
        for (tokens) |t| {
            const named = switch (t.tag) {
                .identifier => code.contains(&kernel_names, t.text) or hasPrefix(&kernel_prefixes, t.text),
                .string_literal => std.mem.startsWith(u8, t.text, "\"/sys/fs/cgroup"),
                else => false,
            };
            if (named) try r.add(f.path, t.line, "ZC-07", "{s} belongs to src/daemon/linux/", .{t.text});
        }
    }
}

/// TB-02: no parser under `src/` accepts unknown fields or parses into an untyped value.
pub fn unknownFields(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (!inSrc(f.path)) continue;
        const tokens = try lint.tokenize(r.arena, f.text);
        for (tokens, 0..) |t, i| {
            if (t.tag != .identifier or i + 2 >= tokens.len) continue;
            const a = tokens[i + 1];
            const b = tokens[i + 2];
            if (eql(t.text, "ignore_unknown_fields") and a.tag == .equal and eql(b.text, "true"))
                try r.add(f.path, t.line, "TB-02", "unknown fields accepted", .{});
            if (eql(t.text, "json") and a.tag == .period and eql(b.text, "Value"))
                try r.add(f.path, t.line, "TB-02", "untyped JSON value", .{});
        }
    }
}

/// ZC-05: no code under `src/` creates a file except through `createFileAtomic`.
pub fn atomicWrites(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (!inSrc(f.path)) continue;
        const tokens = try lint.tokenize(r.arena, f.text);
        for (tokens) |t| {
            if (t.tag == .identifier and eql(t.text, "createFile"))
                try r.add(f.path, t.line, "ZC-05", "createFile; use createFileAtomic", .{});
        }
    }
}

/// CS-04: a Zig file is at most 400 lines and a function at most 60.
pub fn length(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (!std.mem.endsWith(u8, f.path, ".zig")) continue;
        var lines = std.mem.countScalar(u8, f.text, '\n');
        if (f.text.len > 0 and f.text[f.text.len - 1] != '\n') lines += 1;
        if (lines > 400) try r.add(f.path, 0, "CS-04", "{d} lines, at most 400", .{lines});
        const source = try r.arena.dupeSentinel(u8, f.text, 0);
        const tree = try std.zig.Ast.parse(r.arena, source, .{});
        for (0..tree.nodes.len) |n| {
            const node: std.zig.Ast.Node.Index = @fromBackingInt(@intCast(n));
            if (tree.nodeTag(node) != .fn_decl) continue;
            const first = tree.tokenLocation(0, tree.firstToken(node)).line;
            const span = tree.tokenLocation(0, tree.lastToken(node)).line - first + 1;
            if (span > 60) try r.add(f.path, first + 1, "CS-04", "function of {d} lines, at most 60", .{span});
        }
    }
}

/// Paths that exist only on a private host, assembled so that this list does not match.
const private_paths = [_][]const u8{ "/ho" ++ "me/", "/ro" ++ "ot/", "/Us" ++ "ers/" };

/// CS-02: no code or build file names a path of a private host.
pub fn privatePaths(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (!lint.isCode(f.path)) continue;
        var lines: lint.Lines = .init(f.text);
        while (lines.next()) |line| {
            for (private_paths) |p| {
                if (std.mem.indexOf(u8, line, p) == null) continue;
                try r.add(f.path, lines.n, "CS-02", "names the private path {s}", .{p});
                break;
            }
        }
    }
}

fn inSrc(path: []const u8) bool {
    return std.mem.startsWith(u8, path, "src/") and std.mem.endsWith(u8, path, ".zig");
}

fn hasPrefix(prefixes: []const []const u8, name: []const u8) bool {
    for (prefixes) |p| {
        if (std.mem.startsWith(u8, name, p)) return true;
    }
    return false;
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

const count = lint.countFindings;

test "ZC-03 finds a shell" {
    try std.testing.expectEqual(@as(usize, 3), try count(shell, &.{
        .{ .path = "src/daemon/run.zig", .text = "const argv = .{ \"/bin/sh\", \"-c\", cmd };" },
        .{ .path = "tools/matrix.zig", .text = "const argv = .{ \"bash\", script };" },
        .{ .path = "src/zmodel/x.zig", .text = "_ = std.c.system(cmd);" },
    }, "ZC-03"));
    try std.testing.expectEqual(@as(usize, 0), try count(shell, &.{
        .{ .path = "src/daemon/run.zig", .text = "// never \"/bin/sh\"\nconst t = std.zig.system;" },
    }, "ZC-03"));
}

test "ZC-07 finds kernel interfaces outside the wrappers" {
    try std.testing.expectEqual(@as(usize, 3), try count(kernel, &.{
        .{ .path = "src/daemon/cell.zig", .text = "_ = linux.unshare(linux.CLONE_NEWNS);" },
        .{ .path = "src/worker/main.zig", .text = "const p = \"/sys/fs/cgroup/cells\";" },
    }, "ZC-07"));
    try std.testing.expectEqual(@as(usize, 0), try count(kernel, &.{
        .{ .path = "src/daemon/linux/ns.zig", .text = "_ = linux.unshare(linux.CLONE_NEWNS);" },
        .{ .path = "tests/escape/mount.zig", .text = "_ = linux.mount(a, b, c, 0, 0);" },
        .{ .path = "src/daemon/budget.zig", .text = "const amount = 1; // unshare" },
    }, "ZC-07"));
}

test "TB-02 finds unknown fields accepted and untyped parsing" {
    try std.testing.expectEqual(@as(usize, 2), try count(unknownFields, &.{
        .{ .path = "src/daemon/proto.zig", .text = "const o = .{ .ignore_unknown_fields = true };" },
        .{ .path = "src/zmodel/resp.zig", .text = "const v = std.json.Value;" },
    }, "TB-02"));
    try std.testing.expectEqual(@as(usize, 0), try count(unknownFields, &.{
        .{ .path = "src/daemon/proto.zig", .text = "const o = .{ .ignore_unknown_fields = false };" },
    }, "TB-02"));
}

test "ZC-05 finds direct file creation" {
    try std.testing.expectEqual(@as(usize, 1), try count(atomicWrites, &.{
        .{ .path = "src/daemon/state.zig", .text = "const f = try dir.createFile(io, name, .{});" },
        .{ .path = "src/daemon/seg.zig", .text = "const f = try dir.createFileAtomic(io, name, .{});" },
    }, "ZC-05"));
}

test "CS-04 finds a long file and a long function" {
    const long_fn = "fn f() void {\n" ++ lint.repeat("    _ = 0;\n", 59) ++ "}\n";
    const short_fn = "fn g() void {\n" ++ lint.repeat("    _ = 0;\n", 58) ++ "}\n";
    try std.testing.expectEqual(@as(usize, 2), try count(length, &.{
        .{ .path = "src/daemon/a.zig", .text = long_fn ++ short_fn },
        .{ .path = "src/daemon/b.zig", .text = lint.repeat("// x\n", 401) },
    }, "CS-04"));
}

test "CS-02 finds a private path" {
    try std.testing.expectEqual(@as(usize, 1), try count(privatePaths, &.{
        .{ .path = "build.zig", .text = "const p = \"/ho" ++ "me/someone/zig\";" },
        .{ .path = "docs/spec/01-x.md", .text = "/ho" ++ "me/x" },
    }, "CS-02"));
}
