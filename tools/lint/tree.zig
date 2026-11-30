//! Repository checks of STANDARD sec. 1: LG-01 the pinned Zig version, LG-02 no C source
//! and only the C libraries of D-12, linked only from `build.zig` (STYLE B19), LG-03 no
//! script but the maintainer scripts, LG-04 no other build system.

const std = @import("std");
const lint = @import("repo.zig");
const Repo = lint.Repo;
const Report = lint.Report;
const Error = lint.Error;
const code = @import("code.zig");

/// LG-01: `build.zig.zon` requires Zig 0.17.0 exactly.
pub fn zigVersion(r: *Report, repo: Repo) Error!void {
    const zon = repo.find("build.zig.zon") orelse return r.add("build.zig.zon", 0, "LG-01", "missing", .{});
    var lines: lint.Lines = .init(zon);
    while (lines.next()) |line| {
        if (std.mem.indexOf(u8, line, ".minimum_zig_version") == null) continue;
        if (std.mem.indexOf(u8, line, "\"0.17.0\"") != null) return;
        return r.add("build.zig.zon", lines.n, "LG-01", "the Zig version is 0.17.0", .{});
    }
    try r.add("build.zig.zon", 0, "LG-01", "no minimum_zig_version", .{});
}

const c_extensions = [_][]const u8{ ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".S", ".s", ".m" };

/// The C libraries of OV-08 by their link names.
const c_libraries = [_][]const u8{ "curl", "seccomp", "nftables" };

/// LG-02: no C, C++ or assembly source; `linkSystemLibrary` only in `build.zig` and only
/// for the libraries OV-08 assigns.
pub fn cLibraries(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (endsWithAny(f.path, &c_extensions)) try r.add(f.path, 0, "LG-02", "C or assembly source", .{});
        if (!std.mem.endsWith(u8, f.path, ".zig")) continue;
        const tokens = try lint.tokenize(r.arena, f.text);
        for (tokens, 0..) |t, i| {
            if (t.tag != .identifier or !std.mem.eql(u8, t.text, "linkSystemLibrary")) continue;
            if (!std.mem.eql(u8, f.path, "build.zig")) {
                try r.add(f.path, t.line, "LG-02", "libraries are linked in build.zig only", .{});
                continue;
            }
            if (i + 2 >= tokens.len or tokens[i + 2].tag != .string_literal) continue;
            const lit = tokens[i + 2].text;
            const name = lit[1 .. lit.len - 1];
            if (!code.contains(&c_libraries, name))
                try r.add(f.path, t.line, "LG-02", "library {s} is not one of D-12", .{name});
        }
    }
}

const script_extensions = [_][]const u8{ ".sh", ".bash", ".py", ".pl", ".rb" };
const maintainer_scripts = [_][]const u8{ "preinst", "postinst", "prerm", "postrm" };

/// LG-03: no shell or Python file except the Debian maintainer scripts, each at most 30
/// lines; `shellcheck` is run on them by the package build (11-packaging sec. 3).
pub fn scripts(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (!endsWithAny(f.path, &script_extensions) and !std.mem.startsWith(u8, f.text, "#!")) continue;
        if (!code.contains(&maintainer_scripts, std.fs.path.basenamePosix(f.path))) {
            try r.add(f.path, 0, "LG-03", "script outside the maintainer scripts", .{});
            continue;
        }
        const lines = std.mem.countScalar(u8, f.text, '\n');
        if (lines > 30) try r.add(f.path, 0, "LG-03", "{d} lines, at most 30", .{lines});
    }
}

const build_files = [_][]const u8{
    "Makefile",  "makefile",    "GNUmakefile", "CMakeLists.txt",
    "configure", "meson.build", "build.ninja", "SConstruct",
};
const build_extensions = [_][]const u8{ ".mk", ".cmake", ".ninja" };

/// LG-04: no Makefile and no other build system beside `build.zig`.
pub fn buildSystems(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        const base = std.fs.path.basenamePosix(f.path);
        if (code.contains(&build_files, base) or endsWithAny(base, &build_extensions))
            try r.add(f.path, 0, "LG-04", "build system other than build.zig", .{});
    }
}

fn endsWithAny(path: []const u8, suffixes: []const []const u8) bool {
    for (suffixes) |s| {
        if (std.mem.endsWith(u8, path, s)) return true;
    }
    return false;
}

const count = lint.countFindings;

test "LG-01 finds another Zig version" {
    try std.testing.expectEqual(@as(usize, 1), try count(zigVersion, &.{
        .{ .path = "build.zig.zon", .text = ".{ .minimum_zig_version = \"0.16.0\" }" },
    }, "LG-01"));
    try std.testing.expectEqual(@as(usize, 1), try count(zigVersion, &.{
        .{ .path = "README.md", .text = "" },
    }, "LG-01"));
    try std.testing.expectEqual(@as(usize, 0), try count(zigVersion, &.{
        .{ .path = "build.zig.zon", .text = ".{ .minimum_zig_version = \"0.17.0\" }" },
    }, "LG-01"));
}

test "LG-02 finds C sources and other libraries" {
    try std.testing.expectEqual(@as(usize, 3), try count(cLibraries, &.{
        .{ .path = "src/daemon/linux/shim.c", .text = "int x;" },
        .{ .path = "build.zig", .text = "zmodel.linkSystemLibrary(\"ssl\", .{});\n" ++
            "linux.linkSystemLibrary(\"seccomp\", .{});" },
        .{ .path = "src/zmodel/main.zig", .text = "// linkSystemLibrary(\"curl\") in a comment\n" ++
            "m.linkSystemLibrary(\"curl\", .{});" },
    }, "LG-02"));
}

test "LG-03 finds scripts" {
    try std.testing.expectEqual(@as(usize, 3), try count(scripts, &.{
        .{ .path = "tools/setup.sh", .text = "echo" },
        .{ .path = "tools/gen", .text = "#!/usr/bin/python3\n" },
        .{ .path = "pkg/debian/postinst", .text = "#!/bin/sh\n" ++ lint.repeat("true\n", 30) },
    }, "LG-03"));
    try std.testing.expectEqual(@as(usize, 0), try count(scripts, &.{
        .{ .path = "pkg/debian/prerm", .text = "#!/bin/sh\nset -e\n" },
    }, "LG-03"));
}

test "LG-04 finds other build systems" {
    try std.testing.expectEqual(@as(usize, 2), try count(buildSystems, &.{
        .{ .path = "Makefile", .text = "" },
        .{ .path = "src/CMakeLists.txt", .text = "" },
        .{ .path = "build.zig", .text = "" },
    }, "LG-04"));
}
