//! Import rules of 01-overview sec. 4 (OV-06, OV-07, OV-08) and the module table: every
//! `@import` of a Zig file under `src/` or `tools/` names a module its module may import,
//! or a file inside its own module directory; C headers only where OV-08 places them.

const std = @import("std");
const lint = @import("repo.zig");
const Repo = lint.Repo;
const Report = lint.Report;
const Error = lint.Error;

/// The module table of 01-overview sec. 4.
pub const Module = struct {
    name: []const u8,
    dir: []const u8,
    imports: []const []const u8,
};

pub const modules = [_]Module{
    .{ .name = "abi", .dir = "src/lib/abi/", .imports = &.{"std"} },
    .{ .name = "linux", .dir = "src/daemon/linux/", .imports = &.{ "std", "abi", "cseccomp", "cnft" } },
    .{ .name = "daemon", .dir = "src/daemon/", .imports = &.{ "std", "abi", "linux" } },
    .{ .name = "worker", .dir = "src/worker/", .imports = &.{ "std", "abi", "linux" } },
    .{ .name = "lib", .dir = "src/lib/", .imports = &.{ "std", "abi" } },
    .{ .name = "zc", .dir = "src/zc/", .imports = &.{ "std", "lib" } },
    .{ .name = "zmodel", .dir = "src/zmodel/", .imports = &.{ "std", "abi", "ccurl" } },
    .{ .name = "tools", .dir = "tools/", .imports = &.{ "std", "abi" } },
};

/// The module whose directory holds `path`: the longest matching directory.
pub fn moduleOf(path: []const u8) ?*const Module {
    var best: ?*const Module = null;
    for (&modules) |*m| {
        if (!std.mem.startsWith(u8, path, m.dir)) continue;
        if (best == null or m.dir.len > best.?.dir.len) best = m;
    }
    return best;
}

/// 01-overview sec. 4 and OV-06, OV-07: imports follow the module table; a file import
/// stays inside the importing file's module.
pub fn imports(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (!std.mem.endsWith(u8, f.path, ".zig")) continue;
        const m = moduleOf(f.path) orelse {
            if (std.mem.startsWith(u8, f.path, "src/"))
                try r.add(f.path, 0, "01 sec. 4", "file outside every module", .{});
            continue;
        };
        const tokens = try lint.tokenize(r.arena, f.text);
        for (tokens, 0..) |t, i| {
            const name = lint.builtinArg(tokens, i, "@import") orelse continue;
            if (try importAllowed(r.arena, m, f.path, name)) continue;
            try r.add(f.path, t.line, "01 sec. 4", "module {s} may not import \"{s}\"", .{ m.name, name });
        }
    }
}

fn importAllowed(arena: std.mem.Allocator, m: *const Module, path: []const u8, name: []const u8) Error!bool {
    if (!std.mem.endsWith(u8, name, ".zig")) {
        if (std.mem.eql(u8, name, "builtin")) return true;
        for (m.imports) |allowed| {
            if (std.mem.eql(u8, name, allowed)) return true;
        }
        return false;
    }
    const target = try join(arena, std.fs.path.dirnamePosix(path) orelse "", name) orelse return false;
    return moduleOf(target) == m;
}

/// `dir/name` with `.` and `..` removed; null when it climbs above the root.
fn join(arena: std.mem.Allocator, dir: []const u8, name: []const u8) Error!?[]const u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    for ([_][]const u8{ dir, name }) |half| {
        var it = std.mem.tokenizeScalar(u8, half, '/');
        while (it.next()) |p| {
            if (std.mem.eql(u8, p, ".")) continue;
            if (!std.mem.eql(u8, p, "..")) {
                try parts.append(arena, p);
            } else if (parts.pop() == null) return null;
        }
    }
    return try std.mem.join(arena, "/", parts.items);
}

/// OV-08: a C library is bound with `zig translate-c` and imported only in the module that
/// owns it (libseccomp in `linux`, libcurl in `zmodel`). The cell firewall is not a linked
/// library -- `libnftables` is GPL-2.0-only and cannot be linked into the Apache-2.0 Core, so
/// `/usr/sbin/nft` is invoked as a subprocess (D-12, 06-network NF-05). `@cImport` is gone in
/// Zig 0.17, so this checks the binding's import name, not an `@cInclude`.
const c_binding = [_]struct { name: []const u8, module: []const u8 }{
    .{ .name = "cseccomp", .module = "linux" },
    .{ .name = "ccurl", .module = "zmodel" },
};

pub fn cHeaders(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (!std.mem.endsWith(u8, f.path, ".zig")) continue;
        const tokens = try lint.tokenize(r.arena, f.text);
        for (tokens, 0..) |t, i| {
            const name = lint.builtinArg(tokens, i, "@import") orelse continue;
            for (c_binding) |cb| {
                if (!std.mem.eql(u8, name, cb.name)) continue;
                const owner = if (moduleOf(f.path)) |m| m.name else "";
                if (!std.mem.eql(u8, owner, cb.module))
                    try r.add(f.path, t.line, "OV-08", "C binding \"{s}\" is only for module {s}", .{ cb.name, cb.module });
            }
        }
    }
}

pub fn contains(list: []const []const u8, item: []const u8) bool {
    for (list) |x| {
        if (std.mem.eql(u8, x, item)) return true;
    }
    return false;
}

const count = lint.countFindings;

test "module of a path" {
    try std.testing.expectEqualStrings("linux", moduleOf("src/daemon/linux/ns.zig").?.name);
    try std.testing.expectEqualStrings("daemon", moduleOf("src/daemon/main.zig").?.name);
    try std.testing.expectEqualStrings("abi", moduleOf("src/lib/abi/abi.zig").?.name);
    try std.testing.expect(moduleOf("src/other.zig") == null);
}

test "imports outside the module table are found" {
    try std.testing.expectEqual(@as(usize, 6), try count(imports, &.{
        // OV-06: the daemon never imports the worker.
        .{ .path = "src/daemon/main.zig", .text = "const w = @import(\"worker\");" },
        // OV-07: zc imports std and lib, never the kernel wrappers.
        .{ .path = "src/zc/main.zig", .text = "const l = @import(\"linux\");" },
        // A file import that enters another module's directory.
        .{ .path = "src/daemon/cell.zig", .text = "const l = @import(\"linux/ns.zig\");" },
        // A file import that leaves the module.
        .{ .path = "src/lib/abi/abi.zig", .text = "const x = @import(\"../lib.zig\");" },
        // abi imports only std.
        .{ .path = "src/lib/abi/abi.zig", .text = "const l = @import(\"linux\");" },
        // A file under src/ outside every module.
        .{ .path = "src/stray.zig", .text = "" },
    }, "01 sec. 4"));
    try std.testing.expectEqual(@as(usize, 0), try count(imports, &.{
        .{ .path = "src/daemon/main.zig", .text =
        \\const std = @import("std");
        \\const builtin = @import("builtin");
        \\const linux = @import("linux");
        \\const cell = @import("cell.zig");
        \\// @import("worker") in a comment is not an import
        },
        .{ .path = "src/zc/main.zig", .text = "const lib = @import(\"lib\");\nconst std = @import(\"std\");" },
        .{ .path = "tools/lint.zig", .text = "const r = @import(\"lint/repo.zig\");" },
        .{ .path = "tests/escape/mount.zig", .text = "const x = @import(\"anything\");" },
    }, "01 sec. 4"));
}

test "a C binding imported outside its module is found" {
    try std.testing.expectEqual(@as(usize, 2), try count(cHeaders, &.{
        .{ .path = "src/daemon/main.zig", .text = "const c = @import(\"cseccomp\");" },
        .{ .path = "src/zmodel/http.zig", .text = "const c = @import(\"cseccomp\");" },
    }, "OV-08"));
    try std.testing.expectEqual(@as(usize, 0), try count(cHeaders, &.{
        .{ .path = "src/daemon/linux/seccomp.zig", .text = "const c = @import(\"cseccomp\");" },
        .{ .path = "src/zmodel/http.zig", .text = "const c = @import(\"ccurl\");" },
    }, "OV-08"));
}
