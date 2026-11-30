//! The worker's semantic check of a build specification it is given (02-cells sec. 3, OV-03,
//! SC-01, SC-02): the values are usable before any namespace is built. Pure, as `abi`.

const std = @import("std");
const abi = @import("abi.zig");
const BuildSpec = abi.BuildSpec;
const Mount = abi.Mount;
const profile_len = abi.profile_len;

pub const SpecError = error{
    NoView,
    HostnameEmpty,
    HostnameTooLong,
    HostnameNotLdh,
    SourceNotAbsolute,
    TargetNotAbsolute,
    PathHasDotDot,
    ScratchHasSource,
    StateDirInvalid,
    DuplicateTarget,
    NestedTarget,
    CellSockInvalid,
    /// A server cell's specification is not the shape of 02-cells SV-01.
    ServerShape,
    /// The writable layer is under a mebibyte (02-cells FV-09).
    LayerTooSmall,
    /// An `exec` file with a source or a tree's `exec` (03-capabilities EX-10).
    ExecFileShape,
};

/// The worker's semantic check of a specification it is given (OV-03, SC-01, SC-02): it checks the
/// values are usable before any namespace is built (not the wire validator, a later increment).
pub fn validate(spec: BuildSpec) SpecError!void {
    try validateHostname(spec.hostname);
    if (spec.layer_bytes < abi.layer_min) return error.LayerTooSmall;
    // The state directory is absolute and has no `..`; the cell's directory is built under it
    // (FV-02), so a relative or traversing base would escape it.
    if (spec.state_dir.len == 0 or spec.state_dir[0] != '/') return error.StateDirInvalid;
    if (hasDotDot(spec.state_dir)) return error.StateDirInvalid;
    // The per-cell socket, when present, is an absolute host path with no `..`: the worker
    // binds it into the view, so a relative or traversing path would name the wrong source.
    if (spec.cell_sock) |cs| {
        if (cs.len == 0 or cs[0] != '/' or hasDotDot(cs)) return error.CellSockInvalid;
    }
    var have_view = false;
    for (spec.mounts, 0..) |m, i| {
        if (m.target.len == 0 or m.target[0] != '/') return error.TargetNotAbsolute;
        if (hasDotDot(m.target)) return error.PathHasDotDot;
        // A file under a mount, never a mount of its own, so it shadows nothing (EX-10).
        if (m.kind == .exec_file) {
            if (m.source.len != 0 or m.exec) return error.ExecFileShape;
            continue;
        }
        // No two mounts share a target, and no target is nested inside another: either way
        // the mount order would silently shadow one of them, a correctness trap (FV-01).
        for (spec.mounts[0..i]) |prev| {
            if (std.mem.eql(u8, prev.target, m.target)) return error.DuplicateTarget;
            if (isPathPrefix(prev.target, m.target) or isPathPrefix(m.target, prev.target))
                return error.NestedTarget;
        }
        switch (m.kind) {
            .runtime_ro, .path_ro, .path_rw => {
                if (m.source.len == 0 or m.source[0] != '/') return error.SourceNotAbsolute;
                if (hasDotDot(m.source)) return error.PathHasDotDot;
                if (m.kind == .runtime_ro) have_view = true;
            },
            .scratch => if (m.source.len != 0) return error.ScratchHasSource,
            .server_sock => if (spec.server == null) return error.ServerShape,
            .exec_file => unreachable,
        }
    }
    if (!have_view) return error.NoView;
    if (spec.server != null) try serverShape(spec);
}

/// SV-01: a server cell has the runtime view and one socket directory, a numbered directory of the
/// run directory bound at its place in the cell; no network, gateway, per-cell socket or firewall;
/// and runs the executable's descriptor.
fn serverShape(spec: BuildSpec) SpecError!void {
    const ms = abi.model_server;
    if (spec.net or spec.gateway or spec.cell_sock != null or spec.nft_rules != null or spec.net_ports.len != 0 or spec.from_snapshot)
        return error.ServerShape;
    const cmd = spec.command orelse return error.ServerShape;
    if (!std.mem.eql(u8, cmd.exec_path, ms.exe_path) or !std.mem.eql(u8, cmd.interpreter, ms.interpreter)) return error.ServerShape;
    // The server's name, its host options (MP-10), then the fixed tail of MP-08.
    const tail = [_][]const u8{ "-m", ms.model_path, "--host", ms.cell_sock };
    if (cmd.argv.len < 1 + tail.len) return error.ServerShape;
    const opts = cmd.argv[1 .. cmd.argv.len - tail.len];
    if (opts.len > ms.max_args) return error.ServerShape;
    var buf: [ms.max_args][]const u8 = undefined;
    for (opts, 0..) |a, i| buf[i] = a;
    if (ms.argsCheck(buf[0..opts.len]) != null) return error.ServerShape;
    for (tail, cmd.argv[cmd.argv.len - tail.len ..]) |w, g| if (!std.mem.eql(u8, w, g)) return error.ServerShape;
    var socks: usize = 0;
    for (spec.mounts) |m| switch (m.kind) {
        .runtime_ro => {},
        .server_sock => {
            socks += 1;
            if (!std.mem.eql(u8, m.target, ms.cell_dir)) return error.ServerShape;
            const prefix = ms.run_dir ++ "/";
            if (!std.mem.startsWith(u8, m.source, prefix)) return error.ServerShape;
            const id = m.source[prefix.len..];
            if (id.len == 0 or id.len > 20) return error.ServerShape;
            for (id) |c| if (!std.ascii.isDigit(c)) return error.ServerShape;
        },
        else => return error.ServerShape,
    };
    if (socks != 1) return error.ServerShape;
}

fn validateHostname(name: []const u8) SpecError!void {
    if (name.len == 0) return error.HostnameEmpty;
    if (name.len > 64) return error.HostnameTooLong;
    for (name) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '-') return error.HostnameNotLdh;
    }
}

/// Whether `a` is a proper path prefix of `b` on a component boundary (both absolute, no `..`).
fn isPathPrefix(a: []const u8, b: []const u8) bool {
    if (b.len <= a.len) return false;
    if (!std.mem.startsWith(u8, b, a)) return false;
    return (a.len == 1 and a[0] == '/') or b[a.len] == '/'; // root, or a component boundary
}

/// Whether a path has a `..` component (the worker also resolves without symlinks via `openat2`).
fn hasDotDot(path: []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, path, '/');
    while (it.next()) |part| {
        if (std.mem.eql(u8, part, "..")) return true;
    }
    return false;
}

// --- Tests ------------------------------------------------------------------------------

test "a well-formed specification validates" {
    const mounts = [_]Mount{
        .{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" },
        .{ .kind = .path_rw, .source = "/srv/work", .target = "/work" },
        .{ .kind = .scratch, .source = "", .target = "/tmp" },
    };
    try validate(.{
        .identity = .{ .host = 1, .id = 7, .parent = 0, .profile = std.mem.zeroes([profile_len]u8) },
        .zcore_host_id = 900,
        .subid_base = 165536,
        .mounts = &mounts,
        .hostname = "cell-7",
        .net = false,
        .agent_sandbox = false,
        .layer_bytes = 64 << 20,
    });
}

test "validation rejects malformed specifications" {
    const base: BuildSpec = .{
        .identity = .{ .host = 1, .id = 1, .parent = 0, .profile = std.mem.zeroes([profile_len]u8) },
        .zcore_host_id = 900,
        .subid_base = 165536,
        .mounts = &.{},
        .hostname = "cell-1",
        .net = false,
        .agent_sandbox = false,
        .layer_bytes = 64 << 20,
    };
    try std.testing.expectError(error.NoView, validate(base));

    var s = base;
    s.hostname = "cell/1";
    s.mounts = &.{.{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" }};
    try std.testing.expectError(error.HostnameNotLdh, validate(s));

    s.hostname = "cell-1";
    s.mounts = &.{.{ .kind = .path_ro, .source = "relative", .target = "/x" }};
    try std.testing.expectError(error.SourceNotAbsolute, validate(s));

    s.mounts = &.{.{ .kind = .runtime_ro, .source = "/usr", .target = "/a/../b" }};
    try std.testing.expectError(error.PathHasDotDot, validate(s));

    s.mounts = &.{.{ .kind = .scratch, .source = "/x", .target = "/tmp" }};
    try std.testing.expectError(error.ScratchHasSource, validate(s));

    // Two mounts at the same target: the second would silently shadow the first.
    s.mounts = &.{
        .{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" },
        .{ .kind = .path_ro, .source = "/srv/x", .target = "/tmp" },
        .{ .kind = .scratch, .source = "", .target = "/tmp" },
    };
    try std.testing.expectError(error.DuplicateTarget, validate(s));

    // One target nested inside another: the mount order would silently shadow one of them.
    const usr = Mount{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" };
    s.mounts = &.{ usr, .{ .kind = .path_rw, .source = "/srv/w", .target = "/usr/local" } };
    try std.testing.expectError(error.NestedTarget, validate(s));

    // Nesting is on a component boundary only: a shared leading name is not a prefix.
    try std.testing.expect(isPathPrefix("/srv/a", "/srv/a/b"));
    try std.testing.expect(!isPathPrefix("/srv/a", "/srv/ax"));
    try std.testing.expect(!isPathPrefix("/srv/a", "/srv/a"));

    // An exec file lies in a mount and has no source (EX-10).
    const dash = Mount{ .kind = .exec_file, .source = "", .target = "/usr/bin/dash" };
    s.mounts = &.{ usr, dash };
    try validate(s);
    s.mounts = &.{ usr, .{ .kind = .exec_file, .source = "/x", .target = "/usr/bin/dash" } };
    try std.testing.expectError(error.ExecFileShape, validate(s));
    s.mounts = &.{ usr, .{ .kind = .exec_file, .source = "", .target = "/", .exec = true } };
    try std.testing.expectError(error.ExecFileShape, validate(s));
    s.mounts = &.{ usr, .{ .kind = .exec_file, .source = "", .target = "/usr/../x" } };
    try std.testing.expectError(error.PathHasDotDot, validate(s));

    // A relative or traversing state directory would escape the cell's directory (FV-02).
    s.mounts = &.{.{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" }};
    s.state_dir = "var/lib/zcore";
    try std.testing.expectError(error.StateDirInvalid, validate(s));
    s.state_dir = "/var/lib/../root";
    try std.testing.expectError(error.StateDirInvalid, validate(s));

    // A per-cell socket path, when present, is absolute with no `..`.
    s.state_dir = "/var/lib/zcore";
    s.cell_sock = "run/zcore/cell.sock";
    try std.testing.expectError(error.CellSockInvalid, validate(s));
    s.cell_sock = "/run/../etc/cell.sock";
    try std.testing.expectError(error.CellSockInvalid, validate(s));
}

fn serverSpec(mounts: []const Mount) BuildSpec {
    const S = struct {
        const argv = [_][:0]const u8{ "llama-server", "--threads", "4", "-m", "/proc/self/fd/3", "--host", "/run/zmodel/server.sock" };
    };
    return .{
        .identity = .{ .host = 1, .id = 9, .parent = 8, .profile = std.mem.zeroes([profile_len]u8) },
        .zcore_host_id = 900,
        .subid_base = 165536,
        .mounts = mounts,
        .hostname = "cell-9",
        .net = false,
        .agent_sandbox = false,
        .layer_bytes = 64 << 20,
        .command = .{ .exec_path = "/proc/self/fd/4", .interpreter = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", .argv = &S.argv },
        .server = .{ .exe_sha256 = @splat(1), .model_sha256 = @splat(2) },
    };
}

test "a server cell's specification is the shape of SV-01" {
    const usr = Mount{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" };
    const sock = Mount{ .kind = .server_sock, .source = "/run/zmodel/9", .target = "/run/zmodel" };
    try validate(serverSpec(&.{ usr, sock }));
    const E = error.ServerShape;
    // The socket directory is required, once, at its place, from a numbered directory of the run dir.
    try std.testing.expectError(E, validate(serverSpec(&.{usr})));
    try std.testing.expectError(E, validate(serverSpec(&.{ usr, sock, .{ .kind = .server_sock, .source = "/run/zmodel/10", .target = "/srv" } })));
    try std.testing.expectError(E, validate(serverSpec(&.{ usr, .{ .kind = .server_sock, .source = "/run/zmodel/9", .target = "/srv" } })));
    try std.testing.expectError(E, validate(serverSpec(&.{ usr, .{ .kind = .server_sock, .source = "/var/lib/zcore", .target = "/run/zmodel" } })));
    try std.testing.expectError(E, validate(serverSpec(&.{ usr, .{ .kind = .server_sock, .source = "/run/zmodel/9x", .target = "/run/zmodel" } })));
    try std.testing.expectError(E, validate(serverSpec(&.{ usr, .{ .kind = .server_sock, .source = "/run/zmodel/", .target = "/run/zmodel" } })));
    // No path capability, scratch or other mount besides the runtime view.
    try std.testing.expectError(E, validate(serverSpec(&.{ usr, sock, .{ .kind = .path_ro, .source = "/srv", .target = "/srv" } })));
    try std.testing.expectError(E, validate(serverSpec(&.{ usr, sock, .{ .kind = .scratch, .source = "", .target = "/tmp" } })));
    // No network, gateway, per-cell socket or firewall; the command is the executable's descriptor.
    var s = serverSpec(&.{ usr, sock });
    s.net = true;
    try std.testing.expectError(E, validate(s));
    s = serverSpec(&.{ usr, sock });
    s.gateway = true;
    try std.testing.expectError(E, validate(s));
    s = serverSpec(&.{ usr, sock });
    s.cell_sock = "/run/zcore/cells/9.sock";
    try std.testing.expectError(E, validate(s));
    s = serverSpec(&.{ usr, sock });
    s.nft_rules = "table inet x {}";
    try std.testing.expectError(E, validate(s));
    s = serverSpec(&.{ usr, sock });
    s.command.?.exec_path = "/usr/bin/python3";
    try std.testing.expectError(E, validate(s));
    s = serverSpec(&.{ usr, sock });
    s.command = null;
    try std.testing.expectError(E, validate(s));
    // The interpreter is the runtime view's, and the argument vector the server's own (MP-08, MP-10).
    s = serverSpec(&.{ usr, sock });
    s.command.?.interpreter = "/srv/ld.so";
    try std.testing.expectError(E, validate(s));
    const bad_argv = [_][]const [:0]const u8{
        &.{ "llama-server", "--port", "80", "-m", "/proc/self/fd/3", "--host", "/run/zmodel/server.sock" },
        &.{ "llama-server", "--threads", "4", "-m", "/srv/other.gguf", "--host", "/run/zmodel/server.sock" },
        &.{ "llama-server", "--threads", "4", "-m", "/proc/self/fd/3", "--host", "0.0.0.0" },
        &.{ "llama-server", "-m", "/proc/self/fd/3" },
    };
    for (bad_argv) |v| {
        s = serverSpec(&.{ usr, sock });
        s.command.?.argv = v;
        try std.testing.expectError(E, validate(s));
    }
    // A socket directory in a cell that is not a server cell.
    s = serverSpec(&.{ usr, sock });
    s.server = null;
    try std.testing.expectError(E, validate(s));
}

test "a server cell's specification round-trips with its hashes" {
    const mounts = [_]Mount{
        .{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" },
        .{ .kind = .server_sock, .source = "/run/zmodel/9", .target = "/run/zmodel" },
    };
    const argv = [_][:0]const u8{ "llama-server", "-m", "/proc/self/fd/3" };
    const spec: BuildSpec = .{
        .identity = .{ .host = 1, .id = 9, .parent = 8, .profile = std.mem.zeroes([abi.profile_len]u8) },
        .zcore_host_id = 900,
        .subid_base = 165536,
        .mounts = &mounts,
        .hostname = "cell-9",
        .net = false,
        .agent_sandbox = false,
        .layer_bytes = 64 << 20,
        .command = .{ .exec_path = "/proc/self/fd/4", .interpreter = "/lib/ld.so", .argv = &argv },
        .server = .{ .exe_sha256 = @splat(0xab), .model_sha256 = @splat(0xcd) },
    };
    var buf: [512]u8 = undefined;
    const bytes = try abi.encodeSpec(&buf, spec);
    try std.testing.expectEqual(abi.encodedSpecLen(spec), bytes.len);
    var ms: [abi.spec_max_mounts]Mount = undefined;
    var np: [abi.spec_max_net_ports]abi.NetPort = undefined;
    var av: [abi.run_max_argv][:0]const u8 = undefined;
    const got = try abi.decodeSpec(bytes, &ms, &av, &np);
    try std.testing.expectEqual(abi.MountKind.server_sock, got.mounts[1].kind);
    const sv = got.server orelse return error.TestExpectedServer;
    try std.testing.expectEqualSlices(u8, &spec.server.?.exe_sha256, &sv.exe_sha256);
    try std.testing.expectEqualSlices(u8, &spec.server.?.model_sha256, &sv.model_sha256);
    try std.testing.expectEqual(@as(u64, 8), got.identity.parent);
}

test "a specification names the size of its writable layer, a mebibyte at least (FV-09)" {
    const mounts = [_]abi.Mount{.{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" }};
    var spec = abi.BuildSpec{ .identity = .{ .host = 1, .id = 1, .parent = 0, .profile = @splat(0) }, .zcore_host_id = 900, .subid_base = 165536, .mounts = &mounts, .hostname = "cell-1", .net = false, .agent_sandbox = false, .layer_bytes = 1 << 20 };
    try validate(spec);
    for ([_]u64{ 0, (1 << 20) - 1 }) |short| {
        spec.layer_bytes = short;
        try std.testing.expectError(error.LayerTooSmall, validate(spec));
    }
}

test "the layer is the profile's size within the memory limit, or half of it (FV-09)" {
    const gib: u64 = 1 << 30;
    try std.testing.expectEqual(gib / 2, abi.layerBytes(null, gib));
    try std.testing.expectEqual(@as(u64, 4 << 20), abi.layerBytes(4, gib));
    try std.testing.expectEqual(gib / 4 * 3, abi.layerBytes(1 << 20, gib)); // a quarter kept
    try std.testing.expectEqual(@as(u64, 1 << 20), abi.layerBytes(null, 1 << 20));
}
