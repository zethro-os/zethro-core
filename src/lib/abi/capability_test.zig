//! Tests of the capability model (C03.2): the closed right sets (TY-01) and the attenuation
//! rules (sec. 6, AT-03), with a positive and a negative case per type.

const std = @import("std");
const testing = std.testing;
const cap = @import("capability.zig");
const profile = @import("profile.zig");

const cell_a = cap.CellId{ .host = 1, .id = 7 };

fn rec(t: cap.Type, resource: cap.Resource, rights: cap.RightSet) cap.Record {
    return .{ .cell = cell_a, .handle = 1, .type = t, .resource = resource, .rights = rights, .origin = .profile };
}

test "a type's rights are a closed set (TY-01)" {
    const r = rec(.exec, .{ .exec = .{ .path = "/a", .hash = undefined, .args = .any } }, cap.RightSet.initOne(.run));
    try testing.expect(r.rightsValid());
    const bad = rec(.exec, .{ .exec = .{ .path = "/a", .hash = undefined, .args = .any } }, cap.RightSet.initOne(.write));
    try testing.expect(!bad.rightsValid());
}

test "path attenuation: beneath and a subset of rights" {
    const rw = cap.RightSet.initMany(&.{ .read, .write });
    const ro = cap.RightSet.initOne(.read);
    const src = rec(.path, .{ .path = "/srv/project" }, rw);
    const below = rec(.path, .{ .path = "/srv/project/sub" }, ro);
    try testing.expect(cap.attenuates(src, below));
    // Widening the tree is refused.
    const above = rec(.path, .{ .path = "/srv" }, ro);
    try testing.expect(!cap.attenuates(src, above));
    // Widening the rights is refused.
    const more = rec(.path, .{ .path = "/srv/project" }, cap.RightSet.initMany(&.{ .read, .write, .exec }));
    try testing.expect(!cap.attenuates(src, more));
}

test "pathBeneath" {
    try testing.expect(cap.pathBeneath("/a/b", "/a"));
    try testing.expect(cap.pathBeneath("/a", "/a"));
    try testing.expect(cap.pathBeneath("/anything", "/"));
    try testing.expect(!cap.pathBeneath("/ab", "/a")); // not a component boundary
    try testing.expect(!cap.pathBeneath("/a", "/a/b"));
}

test "exec attenuation: path and hash equal, args a subset" {
    var h: [cap.hash_len]u8 = @splat(0xaa);
    const run = cap.RightSet.initOne(.run);
    const src = rec(.exec, .{ .exec = .{ .path = "/usr/bin/git", .hash = h, .args = .any } }, run);
    const same = rec(.exec, .{ .exec = .{ .path = "/usr/bin/git", .hash = h, .args = .none } }, run);
    try testing.expect(cap.attenuates(src, same));
    // A changed hash is refused.
    h[0] = 0xbb;
    const changed = rec(.exec, .{ .exec = .{ .path = "/usr/bin/git", .hash = h, .args = .none } }, run);
    try testing.expect(!cap.attenuates(src, changed));
}

test "argument policy subset (PZ-01)" {
    try testing.expect(cap.argPolicySubset(.any, .none));
    try testing.expect(cap.argPolicySubset(.any, .any));
    try testing.expect(!cap.argPolicySubset(.none, .any));
    const status = [_][]const u8{"status"};
    const prefixes = [_][]const []const u8{&status};
    try testing.expect(cap.argPolicySubset(.any, .{ .prefixes = &prefixes }));
    try testing.expect(!cap.argPolicySubset(.{ .prefixes = &prefixes }, .any));
    // .none permits the empty vector, which a prefix policy without an empty prefix does not
    // accept, so .none is NOT a subset of such a policy (sound rule, PZ-01 revision).
    try testing.expect(!cap.argPolicySubset(.{ .prefixes = &prefixes }, .none));
    const empty = [_][]const u8{};
    const with_empty = [_][]const []const u8{&empty};
    try testing.expect(cap.argPolicySubset(.{ .prefixes = &with_empty }, .none));
}

test "net attenuation: hosts beneath, ports a subset" {
    const connect = cap.RightSet.initOne(.connect);
    const src_hosts = [_][]const u8{"example.org"};
    const src_ports = [_]u16{ 80, 443 };
    const src_proto = [_][]const u8{"tls"};
    const src = rec(.net, .{ .net = .{ .hosts = &src_hosts, .ports = &src_ports, .protocols = &src_proto } }, connect);
    const d_hosts = [_][]const u8{"api.example.org"};
    const d_ports = [_]u16{443};
    const d = rec(.net, .{ .net = .{ .hosts = &d_hosts, .ports = &d_ports, .protocols = &src_proto } }, connect);
    try testing.expect(cap.attenuates(src, d));
    // A host outside the source is refused.
    const bad_hosts = [_][]const u8{"example.com"};
    const bad = rec(.net, .{ .net = .{ .hosts = &bad_hosts, .ports = &d_ports, .protocols = &src_proto } }, connect);
    try testing.expect(!cap.attenuates(src, bad));
}

test "hostBeneath" {
    try testing.expect(cap.hostBeneath("api.example.org", "example.org"));
    try testing.expect(cap.hostBeneath("example.org", "example.org"));
    try testing.expect(!cap.hostBeneath("notexample.org", "example.org"));
    try testing.expect(!cap.hostBeneath("example.org", "api.example.org"));
}

test "secret attenuation: the name is equal" {
    const fd = cap.RightSet.initOne(.fd);
    const src = rec(.secret, .{ .secret = "registry-token" }, cap.RightSet.initMany(&.{ .fd, .proxy }));
    const d = rec(.secret, .{ .secret = "registry-token" }, fd);
    try testing.expect(cap.attenuates(src, d));
    const other = rec(.secret, .{ .secret = "other-token" }, fd);
    try testing.expect(!cap.attenuates(src, other));
}

test "model attenuation: roles a subset" {
    const call = cap.RightSet.initOne(.call);
    const src_roles = [_][]const u8{ "coder", "planner" };
    const src = rec(.model, .{ .model = .{ .roles = &src_roles, .budget_handle = 3 } }, call);
    const d_roles = [_][]const u8{"coder"};
    const d = rec(.model, .{ .model = .{ .roles = &d_roles, .budget_handle = 4 } }, call);
    try testing.expect(cap.attenuates(src, d));
    const bad_roles = [_][]const u8{"embedder"};
    const bad = rec(.model, .{ .model = .{ .roles = &bad_roles, .budget_handle = 4 } }, call);
    try testing.expect(!cap.attenuates(src, bad));
}

test "budget attenuation: every amount at most the source (KV-06)" {
    const consume = cap.RightSet.initOne(.consume);
    const src = rec(.budget, .{ .budget = .{ .cpu_ns = 1000, .tokens = 100, .net_bytes = 500 } }, cap.RightSet.initMany(&.{ .consume, .allocate }));
    const d = rec(.budget, .{ .budget = .{ .cpu_ns = 400, .tokens = 100, .net_bytes = 200 } }, consume);
    try testing.expect(cap.attenuates(src, d));
    const over = rec(.budget, .{ .budget = .{ .cpu_ns = 2000 } }, consume);
    try testing.expect(!cap.attenuates(src, over));
    // An unlimited (null) net_bytes derived from a bounded source is a widening: refused.
    const wants_unlimited = rec(.budget, .{ .budget = .{ .net_bytes = null } }, consume);
    try testing.expect(!cap.attenuates(src, wants_unlimited));
    // A finite net_bytes narrowing an unlimited source is a subset: allowed.
    const unbounded_src = rec(.budget, .{ .budget = .{ .net_bytes = null } }, consume);
    const wants_bound = rec(.budget, .{ .budget = .{ .net_bytes = 10 } }, consume);
    try testing.expect(cap.attenuates(unbounded_src, wants_bound));
}

test "spawn attenuation: shallower and no wider" {
    const create = cap.RightSet.initOne(.create);
    const src = rec(.spawn, .{ .spawn = .{ .depth = 3, .count = 10 } }, create);
    const d = rec(.spawn, .{ .spawn = .{ .depth = 2, .count = 10 } }, create);
    try testing.expect(cap.attenuates(src, d));
    const same_depth = rec(.spawn, .{ .spawn = .{ .depth = 3, .count = 1 } }, create);
    try testing.expect(!cap.attenuates(src, same_depth));
    const wider = rec(.spawn, .{ .spawn = .{ .depth = 2, .count = 11 } }, create);
    try testing.expect(!cap.attenuates(src, wider));
}

test "a different type never attenuates" {
    const src = rec(.spawn, .{ .spawn = .{ .depth = 3, .count = 10 } }, cap.RightSet.initOne(.create));
    const d = rec(.path, .{ .path = "/a" }, cap.RightSet.initOne(.read));
    try testing.expect(!cap.attenuates(src, d));
}
