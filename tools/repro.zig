//! The reproducibility test of 11-packaging RE-04, run by `zig build repro`. It clones the
//! repository twice at `HEAD` into two directories of different names under a work directory,
//! builds each with `zig build install` and a global cache of its own, so the two builds share
//! nothing, and compares the SHA-256 of the two packages (RE-01). Every process starts with an
//! argument vector, never a shell (ZC-03). Exit 0 equal, 1 different, 2 could not run.
//!
//!   repro <zig> <repository> <work directory>

const std = @import("std");

const usage = "usage: repro <zig> <repository> <work directory>\n";
const deb_dir = "zig-out/deb";

pub fn main(init: std.process.Init) void {
    // Any failure to run is exit 2, never 1, which means the packages differ.
    run(init) catch |err| {
        std.debug.print("repro: could not run: {s}\n", .{@errorName(err)});
        std.process.exit(2);
    };
}

fn run(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 4) return fail(usage);
    const zig = args[1];
    const repo = args[2];
    const work = args[3];
    // A clone holds only what is committed: a tree with changes would not be what was tested.
    if (std.mem.trim(u8, try output(arena, io, &.{ "git", "-C", repo, "status", "--porcelain" }, null), " \n").len != 0)
        return fail("the tree has uncommitted changes; commit them first (RE-04)\n");
    try std.Io.Dir.cwd().deleteTree(io, work);
    try std.Io.Dir.cwd().createDirPath(io, work);
    const commit = std.mem.trim(u8, try output(arena, io, &.{ "git", "-C", repo, "rev-parse", "HEAD" }, null), " \n");
    // No `ZIG_*` setting of the caller (a shared cache above all) reaches the two builds.
    const env = init.environ_map;
    var k: usize = 0;
    while (k < env.keys().len) { // a removal moves the last key here, so look at it again
        if (std.mem.startsWith(u8, env.keys()[k], "ZIG_")) _ = env.swapRemove(env.keys()[k]) else k += 1;
    }
    var sums: [2][]const u8 = undefined;
    for (clones, 0..) |name, i| {
        const dir = try std.fs.path.join(arena, &.{ work, name });
        _ = try output(arena, io, &.{ "git", "clone", "-q", "--no-local", repo, dir }, null);
        _ = try output(arena, io, &.{ "git", "-C", dir, "checkout", "-q", commit }, null);
        // Caches of its own, local and global, so nothing is shared between the builds.
        const local = try std.fs.path.join(arena, &.{ dir, ".zig-cache" });
        try env.put("ZIG_GLOBAL_CACHE_DIR", try std.fs.path.join(arena, &.{ dir, ".zig-global-cache" }));
        _ = try outputEnv(arena, io, &.{ zig, "build", "install", "--cache-dir", local }, dir, env);
        const deb = try onlyDeb(arena, io, try std.fs.path.join(arena, &.{ dir, deb_dir }));
        sums[i] = try parseSum(try output(arena, io, &.{ "sha256sum", deb }, null));
        std.debug.print("repro: {s} {s} {s}\n", .{ name, sums[i], std.fs.path.basename(deb) });
    }
    std.debug.print("repro: commit {s}: {s}\n", .{ commit, verdict(sums[0], sums[1]) });
    std.process.exit(if (std.mem.eql(u8, verdict(sums[0], sums[1]), "equal")) 0 else 1);
}

/// The two clones: different names, so a source path that reached an output would differ.
const clones = [_][]const u8{ "one", "build-two" };

/// Runs `argv` in `cwd` (null: here) and returns its standard output; a non-zero exit fails.
fn output(arena: std.mem.Allocator, io: std.Io, argv: []const []const u8, cwd: ?[]const u8) ![]const u8 {
    return outputEnv(arena, io, argv, cwd, null);
}

fn outputEnv(arena: std.mem.Allocator, io: std.Io, argv: []const []const u8, cwd: ?[]const u8, env: ?*const std.process.Environ.Map) ![]const u8 {
    const r = std.process.run(arena, io, .{ .argv = argv, .cwd = if (cwd) |c| .{ .path = c } else .inherit, .environ_map = env }) catch |err| {
        std.debug.print("repro: {s}: {s}\n", .{ argv[0], @errorName(err) });
        std.process.exit(2);
    };
    switch (r.term) {
        .exited => |c| if (c == 0) return r.stdout,
        else => {},
    }
    std.debug.print("repro: {s} failed:\n{s}\n", .{ argv[0], r.stderr });
    std.process.exit(2);
}

/// The one package a build left in `dir`.
fn onlyDeb(arena: std.mem.Allocator, io: std.Io, dir: []const u8) ![]const u8 {
    var d = try std.Io.Dir.cwd().openDir(io, dir, .{ .iterate = true });
    defer d.close(io);
    var it = d.iterate();
    var found: ?[]const u8 = null;
    while (try it.next(io)) |e| {
        if (!std.mem.endsWith(u8, e.name, ".deb")) continue;
        if (found != null) return fail("more than one package\n");
        found = try std.fs.path.join(arena, &.{ dir, e.name });
    }
    return found orelse fail("no package\n");
}

/// The hash of a `sha256sum` line: its first field, 64 lowercase hex digits.
pub fn parseSum(line: []const u8) ![]const u8 {
    const h = std.mem.sliceTo(line, ' ');
    if (h.len != 64) return error.Malformed;
    for (h) |c| if (!std.ascii.isDigit(c) and !(c >= 'a' and c <= 'f')) return error.Malformed;
    return h;
}

/// `equal` when the two hashes are the same, `different` otherwise.
pub fn verdict(a: []const u8, b: []const u8) []const u8 {
    return if (std.mem.eql(u8, a, b)) "equal" else "different";
}

fn fail(msg: []const u8) error{Usage} {
    std.debug.print("repro: {s}", .{msg});
    std.process.exit(2);
}

test "a sha256sum line gives its hash; anything else is refused (RE-04)" {
    const h = "793c6680e6efb0a745cd2355172d79449787f9ca88c62ed3a09d5fc9ee71136c";
    try std.testing.expectEqualStrings(h, try parseSum(h ++ "  /w/one/zig-out/deb/zethro-core_0.0.0_amd64.deb\n"));
    try std.testing.expectError(error.Malformed, parseSum("abc  x\n"));
    try std.testing.expectError(error.Malformed, parseSum(""));
    try std.testing.expectError(error.Malformed, parseSum("793C6680E6EFB0A745CD2355172D79449787F9CA88C62ED3A09D5FC9EE71136C  x\n"));
}

test "the verdict is equal only for the same hash (RE-01)" {
    const a = "793c6680e6efb0a745cd2355172d79449787f9ca88c62ed3a09d5fc9ee71136c";
    const b = "7ffee92cfe74915865fee5f8915e206c9f0016f6caf6b27d3fa27479ea3ae20d";
    try std.testing.expectEqualStrings("equal", verdict(a, a));
    try std.testing.expectEqualStrings("different", verdict(a, b));
}
