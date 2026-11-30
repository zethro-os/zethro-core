//! Who may start the worker and which identities and paths it takes (01-overview OV-14,
//! 02-cells FV-10).

const std = @import("std");
const abi = @import("abi");
const caller = @import("caller.zig");
const reqtree = @import("reqtree.zig");
const t = std.testing;

test "the environment file gives both identities or nothing (OV-14)" {
    const got = caller.parse("ZCORE_SUBID_BASE=2147483648\nZCORE_HOST_ID=997\n").?;
    try t.expectEqual(@as(u32, 997), got.zcore_uid);
    try t.expectEqual(@as(u32, 2147483648), got.subid_base);
    try t.expect(caller.parse("ZCORE_HOST_ID=997\n") == null);
    try t.expect(caller.parse("ZCORE_HOST_ID=x\nZCORE_SUBID_BASE=1\n") == null);
    // The line the daemon alone reads is passed over.
    const more = "ZCORE_SUBID_BASE=1\nZCORE_HOST_ID=2\nZCORE_CLIENT_GID=3\n";
    try t.expectEqual(@as(u32, 2), caller.parse(more).?.zcore_uid);
}

test "a path is under the state root only on a component boundary (OV-14)" {
    try caller.underState("/var/lib/zcore");
    try caller.underState("/var/lib/zcore/cells/7");
    const bad = [_][]const u8{
        "/var/lib/zcorex",
        "/var/lib/zcorexy",
        "/var/lib/zcore-old/cells/7",
        "/srv/zcore",
        "/var/lib/zcore/../x",
        "/var/lib/zcore/./x",
        "/var/lib/zcore//x",
        "/var/lib/zcore/",
        "var/lib/zcore",
        "",
    };
    for (bad) |path| try t.expectError(error.OutsideState, caller.underState(path));
}

const inst = caller.Install{ .zcore_uid = 997, .subid_base = 200000 };
const state = "/var/lib/zcore";

const Args = [9][:0]const u8;

fn capture(base: [:0]const u8, id: [:0]const u8, blobs: [:0]const u8, dir: [:0]const u8) Args {
    return .{ "zcore-worker", "capture", base, id, "1", blobs, dir, "copy", "0:/tmp" };
}

test "no mode runs for a real user that is not the daemon's (OV-14)" {
    const modes = [_][:0]const u8{
        "revoke", "capture",   "restore", "release", "relaysock",
        "nftadd", "execprobe", "blobput", "7",
    };
    for (modes) |mode| {
        const args = [_][:0]const u8{ "zcore-worker", mode, "x" };
        try t.expectError(error.NotDaemon, caller.admit(inst, 1000, &args));
        try t.expectError(error.NotDaemon, caller.admit(inst, 0, &args));
    }
}

test "a capture and a restore take the installed identities and paths under the root (OV-14)" {
    const good = capture("200000", "997", state ++ "/blobs", state ++ "/cells/3");
    try caller.admit(inst, 997, &good);
    var restore = good;
    restore[1] = "restore";
    try caller.admit(inst, 997, &restore);
    const wrong = [_]Args{
        capture("100000", "997", state ++ "/blobs", state ++ "/cells/3"),
        capture("200000", "0", state ++ "/blobs", state ++ "/cells/3"),
    };
    for (wrong) |args| try t.expectError(error.Mismatch, caller.admit(inst, 997, &args));
    const outside = [_]Args{
        capture("200000", "997", "/etc", state ++ "/cells/3"),
        capture("200000", "997", state ++ "/blobs", "/srv/u"),
    };
    for (outside) |args| try t.expectError(error.OutsideState, caller.admit(inst, 997, &args));
    try t.expectError(error.Usage, caller.admit(inst, 997, good[0..4]));
}

test "a release and a blob store stay under the state root (OV-14)" {
    for ([_][:0]const u8{ "release", "blobput" }) |mode| {
        const good = [_][:0]const u8{ "zcore-worker", mode, state ++ "/cells/3" };
        try caller.admit(inst, 997, &good);
        const bad = [_][:0]const u8{ "zcore-worker", mode, "/srv/other/cells/3" };
        try t.expectError(error.OutsideState, caller.admit(inst, 997, &bad));
    }
}

fn spec(mounts: []const abi.Mount, requester: ?abi.Requester) abi.BuildSpec {
    return .{
        .identity = .{ .host = 1, .id = 3, .parent = 0, .profile = @splat(0) },
        .zcore_host_id = 997,
        .subid_base = 200000,
        .mounts = mounts,
        .hostname = "cell-3",
        .net = false,
        .agent_sandbox = false,
        .layer_bytes = 1 << 20,
        .requester = requester,
    };
}

test "a build takes the installed identities and a state directory under the root (OV-14)" {
    const mounts = [_]abi.Mount{.{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" }};
    var s = spec(&mounts, null);
    try caller.checkSpec(inst, s);
    s.state_dir = "/tmp/state";
    try t.expectError(error.OutsideState, caller.checkSpec(inst, s));
    s = spec(&mounts, null);
    s.zcore_host_id = 0;
    try t.expectError(error.Mismatch, caller.checkSpec(inst, s));
    s = spec(&mounts, null);
    s.subid_base = 100000;
    try t.expectError(error.Mismatch, caller.checkSpec(inst, s));
}

test "a path tree without a requester is built in test builds alone (FV-10)" {
    const view = abi.Mount{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" };
    const who = abi.Requester{ .uid = 1000, .gid = 1000 };
    for ([_]abi.MountKind{ .path_ro, .path_rw }) |kind| {
        const mounts = [_]abi.Mount{ view, .{ .kind = kind, .source = "/srv/x", .target = "/x" } };
        try t.expect(!reqtree.admitted(spec(&mounts, null), false));
        try t.expect(reqtree.admitted(spec(&mounts, null), true));
        try t.expect(reqtree.admitted(spec(&mounts, who), false));
    }
    const bare = [_]abi.Mount{ view, .{ .kind = .scratch, .source = "", .target = "/tmp" } };
    try t.expect(reqtree.admitted(spec(&bare, null), false));
}

test "a NUL byte in a specification's string is refused, not cut short (OV-14)" {
    const mounts = [_]abi.Mount{.{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" }};
    const nul = "/usr/..\x00";
    const nul_target = [_]abi.Mount{.{ .kind = .runtime_ro, .source = "/usr", .target = nul }};
    var outside = spec(&mounts, null);
    outside.state_dir = "/var/lib/zcore/..\x00";
    for ([_]abi.BuildSpec{ outside, spec(&nul_target, null) }) |s| {
        var buf: [1024]u8 = undefined;
        var mount_store: [abi.spec_max_mounts]abi.Mount = undefined;
        var argv_store: [abi.run_max_argv][:0]const u8 = undefined;
        var port_store: [abi.spec_max_net_ports]abi.NetPort = undefined;
        const bytes = try abi.encodeSpec(&buf, s);
        const got = abi.decodeSpec(bytes, &mount_store, &argv_store, &port_store);
        try t.expectError(error.SpecMalformed, got);
    }
}
