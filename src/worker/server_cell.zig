//! The worker's part of a server cell (02-cells sec. 15, 08-models MP-08): the check of the two
//! descriptors the daemon passed before the cell is built (SV-03), the marker a failed check leaves
//! for the gateway (MP-09), the descriptor placement of step 7, and the Landlock rules by
//! descriptor. The rest of a server cell is a cell's construction, unchanged.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const ms = abi.model_server;

/// Where the daemon passes the executable and the model to the worker (SV-03).
pub const in_exe_fd: l.fd_t = 4;
pub const in_model_fd: l.fd_t = 5;

/// Whether the file behind `exe` and the one behind `model` hash to the server's values, each read
/// through its descriptor from its start (SV-03). A read error is a mismatch.
pub fn verify(server: abi.Server, exe: l.fd_t, model: l.fd_t) bool {
    return hashIs(exe, server.exe_sha256) and hashIs(model, server.model_sha256);
}

fn hashIs(fd: l.fd_t, want: [32]u8) bool {
    if (fd < 0) return false;
    if (l.errno(l.lseek(fd, 0, l.SEEK.SET)) != .SUCCESS) return false;
    const got = linux.hashFd(fd) catch return false;
    return std.crypto.timing_safe.eql([32]u8, got, want);
}

/// Leaves the `unverified` marker in the socket directory `dir` (MP-09). A marker that cannot be
/// written leaves the gateway waiting; the worker exits with `verify_failed` either way.
pub fn markUnverified(dir: []const u8) void {
    mark(dir, ms.unverified);
}

fn mark(dir: []const u8, comptime name: []const u8) void {
    var buf: [256]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&buf, "{s}/" ++ name, .{dir}, 0) catch return;
    const rc = l.open(path.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o644);
    if (l.errno(rc) == .SUCCESS) _ = l.close(@intCast(rc));
}

/// Leaves the `ended` marker when a built server cell has ended by itself (MP-09, SV-03).
pub fn markEnded(dir: []const u8) void {
    mark(dir, ms.ended);
}

/// The socket directory of a server specification: the source of its `server_sock` mount.
pub fn sockDir(spec: abi.BuildSpec) ?[]const u8 {
    for (spec.mounts) |m| if (m.kind == .server_sock) return m.source;
    return null;
}

/// Step 1 for a server cell (SV-03): the two descriptors must hash to the specification's values;
/// otherwise the marker is left and the worker ends with `verify_failed` before step 2.
pub fn check(spec: abi.BuildSpec) void {
    const server = spec.server orelse return;
    if (verify(server, in_exe_fd, in_model_fd)) return;
    if (sockDir(spec)) |dir| markUnverified(dir);
    l.exit(ms.verify_failed);
}

/// Step 7 for a server cell (SV-03): the model to descriptor 3 and the executable kept at 4, the
/// executable close-on-exec (the kernel opens it by its path before the descriptors close). The
/// caller closes every descriptor above `return_fd`, the worker's return channel.
pub fn placeFds() void {
    _ = l.dup2(in_model_fd, ms.model_fd); // 4 is already the executable
    _ = l.fcntl(ms.exe_fd, l.F.SETFD, @as(usize, l.FD_CLOEXEC));
}

/// Where a server cell's return channel sits from step 7 to step 10: above its two files.
pub const return_fd: l.fd_t = ms.exe_fd + 1;

/// The server cell's Landlock rules beyond the view's (SV-02, SV-03): read on the model's file and
/// read and execute on the executable's, by their descriptors, and making the socket in its
/// directory.
pub fn landlock(rs: *linux.Landlock) linux.Error!void {
    try rs.allowFd(ms.model_fd, linux.landlock_fs.READ_FILE);
    try rs.allowFd(ms.exe_fd, linux.landlock_fs.exec);
    try rs.allowPath(ms.cell_dir, linux.landlock_fs.read | linux.landlock_fs.MAKE_SOCK);
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

fn memFile(bytes: []const u8) !l.fd_t {
    const rc = l.memfd_create("server-cell-test", 0);
    try t.expect(l.errno(rc) == .SUCCESS);
    const fd: l.fd_t = @intCast(rc);
    try t.expectEqual(bytes.len, l.write(fd, bytes.ptr, bytes.len));
    _ = l.lseek(fd, 0, l.SEEK.SET);
    return fd;
}

fn sha(bytes: []const u8) [32]u8 {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &h, .{});
    return h;
}

test "both descriptors must hash to the configured values (SV-03)" {
    const server = abi.Server{ .exe_sha256 = sha("the server"), .model_sha256 = sha("the weights") };
    inline for (.{
        .{ "the server", "the weights", true },
        .{ "another server", "the weights", false }, // the executable does not match
        .{ "the server", "other weights", false }, // the model does not match
    }) |c| {
        const exe = try memFile(c[0]);
        defer _ = l.close(exe);
        const model = try memFile(c[1]);
        defer _ = l.close(model);
        try t.expectEqual(c[2], verify(server, exe, model));
    }
    // A descriptor that cannot be read is a mismatch, never a pass.
    try t.expect(!verify(server, -1, -1));
}

test "a failed check leaves the marker the gateway reads (MP-09)" {
    var dbuf: [64]u8 = undefined;
    const dir = try std.fmt.bufPrintSentinel(&dbuf, "/tmp/zc-sv-{d}", .{l.getpid()}, 0);
    _ = l.mkdir(dir.ptr, 0o700);
    defer _ = l.rmdir(dir.ptr);
    markUnverified(dir);
    var mbuf: [96]u8 = undefined;
    const marker = try std.fmt.bufPrintSentinel(&mbuf, "{s}/" ++ ms.unverified, .{dir}, 0);
    defer _ = l.unlink(marker.ptr);
    try t.expect(l.errno(l.faccessat(l.AT.FDCWD, marker.ptr, l.F_OK, 0)) == .SUCCESS);
}

test "a server cell that ends by itself leaves the ended marker (MP-09)" {
    var dbuf: [64]u8 = undefined;
    const dir = try std.fmt.bufPrintSentinel(&dbuf, "/tmp/zc-sve-{d}", .{l.getpid()}, 0);
    _ = l.mkdir(dir.ptr, 0o700);
    defer _ = l.rmdir(dir.ptr);
    markEnded(dir);
    var mbuf: [96]u8 = undefined;
    const marker = try std.fmt.bufPrintSentinel(&mbuf, "{s}/" ++ ms.ended, .{dir}, 0);
    defer _ = l.unlink(marker.ptr);
    try t.expect(l.errno(l.faccessat(l.AT.FDCWD, marker.ptr, l.F_OK, 0)) == .SUCCESS);
}

test "the socket directory is the source of the server_sock mount" {
    const mounts = [_]abi.Mount{
        .{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" },
        .{ .kind = .server_sock, .source = "/run/zmodel/9", .target = "/run/zmodel" },
    };
    var spec = abi.BuildSpec{ .identity = .{ .host = 1, .id = 9, .parent = 8, .profile = @splat(0) }, .zcore_host_id = 0, .subid_base = 0, .mounts = &mounts, .hostname = "cell-9", .net = false, .agent_sandbox = false, .layer_bytes = 64 << 20 };
    try t.expectEqualStrings("/run/zmodel/9", sockDir(spec).?);
    spec.mounts = mounts[0..1];
    try t.expect(sockDir(spec) == null);
}
