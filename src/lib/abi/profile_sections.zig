//! The per-section checks of the profile validator (10-interfaces sec. 2): one function per
//! field group, plus the scalar predicates (LDH, hex, canonical path, environment names).
//! Each takes the `Walker` of `profile_validate.zig` and reports through `w.refuse`.

const std = @import("std");
const Index = std.zig.Zoir.Node.Index;

const p = @import("profile.zig");
const v = @import("profile_validate.zig");
const net_host = @import("net_host.zig");
const pathBeneath = @import("capability.zig").pathBeneath;

const Walker = v.Walker;
const Error = v.Error;

pub fn paths(w: *Walker, idx: Index) Error!void {
    const r = try w.asArray(idx, "paths must be a list");
    if (r.len > p.max_paths) return w.refuse(idx, "at most 61 path entries");
    var trees: [p.max_paths][]const u8 = undefined;
    var i: u32 = 0;
    while (i < r.len) : (i += 1) {
        const entry = try w.asStruct(r.at(i), "a path entry is a struct");
        var have_tree = false;
        var have_rights = false;
        for (entry.names, 0..) |n, j| {
            const val = entry.vals.at(@intCast(j));
            const fname = n.get(w.zoir);
            if (std.mem.eql(u8, fname, "tree")) {
                const tree = try w.asString(val, "tree must be a string");
                try canonicalAbs(w, tree, val);
                if (tree.len > p.max_tree_bytes) return w.refuse(val, "a tree is at most 200 bytes");
                try mountable(w, tree, trees[0..i], val);
                trees[i] = tree;
                have_tree = true;
            } else if (std.mem.eql(u8, fname, "rights")) {
                try rightSet(w, val, &.{ "read", "write", "exec" }, "a path right is read, write or exec");
                have_rights = true;
            } else if (std.mem.eql(u8, fname, "strict")) {
                _ = try w.asBool(val, "strict must be a boolean");
            } else return w.refuse(val, "unknown field in a path entry");
        }
        if (!have_tree or !have_rights) return w.refuse(r.at(i), "a path entry needs tree and rights");
    }
}

/// A tree the worker can mount beside the view's own and those of the entries before: it is
/// none of them nor of what the worker makes, lies in none and holds none (10-interfaces PZ-05,
/// 02-cells FV-01).
fn mountable(w: *Walker, tree: []const u8, earlier: []const []const u8, idx: Index) Error!void {
    for ([_][]const u8{ p.view_runtime, p.view_tmp, p.view_home }) |own| if (overlap(tree, own))
        return w.refuse(idx, "a tree may not be, hold or lie in /usr, /tmp or the cell's home");
    for (p.view_made) |made| if (overlap(tree, made))
        return w.refuse(idx, "a tree may not be, hold or lie in /etc, /proc, /dev or /run/zcore");
    for (earlier) |other| if (overlap(tree, other))
        return w.refuse(idx, "a tree may not repeat, hold or lie in an earlier entry's tree");
}

fn overlap(a: []const u8, b: []const u8) bool {
    return pathBeneath(a, b) or pathBeneath(b, a);
}

pub fn execs(w: *Walker, idx: Index, fill: bool) Error!void {
    const r = try w.asArray(idx, "exec must be a list");
    if (r.len > p.max_exec) return w.refuse(idx, "at most 64 exec entries");
    var i: u32 = 0;
    while (i < r.len) : (i += 1) {
        const entry = try w.asStruct(r.at(i), "an exec entry is a struct");
        var have_path = false;
        var have_sha = false;
        var have_args = false;
        for (entry.names, 0..) |n, j| {
            const val = entry.vals.at(@intCast(j));
            const fname = n.get(w.zoir);
            if (std.mem.eql(u8, fname, "path")) {
                const path = try w.asString(val, "path must be a string");
                try canonicalAbs(w, path, val);
                if (path.len > 4000) return w.refuse(val, "an exec path is 4000 bytes at most");
                have_path = true;
            } else if (std.mem.eql(u8, fname, "sha256")) {
                try hex64(w, try w.asString(val, "sha256 must be a string"), val);
                have_sha = true;
            } else if (std.mem.eql(u8, fname, "args")) {
                try argPolicy(w, val);
                have_args = true;
            } else return w.refuse(val, "unknown field in an exec entry");
        }
        const at = r.at(i);
        if (!have_path or !have_args) return w.refuse(at, "an exec entry needs path and args");
        if (!have_sha and !fill) return w.refuse(at, "an exec entry needs sha256, or fill_hashes");
    }
}

fn argPolicy(w: *Walker, idx: Index) Error!void {
    switch (idx.get(w.zoir)) {
        .enum_literal => |e| {
            const t = e.get(w.zoir);
            if (!std.mem.eql(u8, t, "none") and !std.mem.eql(u8, t, "any"))
                return w.refuse(idx, "args is .none, .any or .{ .prefixes = ... }");
        },
        .struct_literal => |s| {
            if (s.names.len != 1 or !std.mem.eql(u8, s.names[0].get(w.zoir), "prefixes"))
                return w.refuse(idx, "args is .none, .any or .{ .prefixes = ... }");
            const list = try w.asArray(s.vals.at(0), "prefixes is a list of argument vectors");
            var i: u32 = 0;
            while (i < list.len) : (i += 1) {
                const vec = try w.asArray(list.at(i), "each prefix is an argument vector");
                var k: u32 = 0;
                while (k < vec.len) : (k += 1) _ = try w.asString(vec.at(k), "a prefix argument is a string");
            }
        },
        else => return w.refuse(idx, "args is .none, .any or .{ .prefixes = ... }"),
    }
}

pub fn nets(w: *Walker, idx: Index) Error!void {
    const r = try w.asArray(idx, "net must be a list");
    if (r.len > p.max_net) return w.refuse(idx, "at most 32 net entries");
    var i: u32 = 0;
    while (i < r.len) : (i += 1) try netEntry(w, r.at(i));
}

/// One `net` capability (06-network sec. 2): `hosts`, `ports`, `protocols` and `rights`, all
/// required. Hosts are DNS names, `*.suffix` patterns or canonical IP prefixes; ports are 1 to
/// 65535; protocols and rights are the closed sets. The daemon renders hosts into the cell's
/// nftables ruleset (NF-05), so a host that is not a valid form is refused here, not written raw.
fn netEntry(w: *Walker, idx: Index) Error!void {
    const entry = try w.asStruct(idx, "a net entry is a struct");
    var have_hosts = false;
    var have_ports = false;
    var have_protocols = false;
    var have_rights = false;
    for (entry.names, 0..) |n, j| {
        const val = entry.vals.at(@intCast(j));
        const fname = n.get(w.zoir);
        if (std.mem.eql(u8, fname, "hosts")) {
            try netHosts(w, val);
            have_hosts = true;
        } else if (std.mem.eql(u8, fname, "ports")) {
            try netPorts(w, val);
            have_ports = true;
        } else if (std.mem.eql(u8, fname, "protocols")) {
            try strSet(w, val, &.{ "tcp", "tls", "http-tls" }, "a net protocol is tcp, tls or http-tls");
            have_protocols = true;
        } else if (std.mem.eql(u8, fname, "rights")) {
            try strSet(w, val, &.{ "connect", "listen" }, "a net right is connect or listen");
            have_rights = true;
        } else return w.refuse(val, "unknown field in a net entry");
    }
    if (!have_hosts or !have_ports or !have_protocols or !have_rights)
        return w.refuse(idx, "a net entry needs hosts, ports, protocols and rights");
}

fn netHosts(w: *Walker, idx: Index) Error!void {
    const reason = "a host is a lower-case DNS name, a *.suffix pattern, or a canonical IP prefix";
    const r = try w.asArray(idx, "hosts is a list of 1 to 64 names or IP prefixes");
    if (r.len == 0 or r.len > p.max_net_hosts) return w.refuse(idx, "hosts is a list of 1 to 64 names or IP prefixes");
    var i: u32 = 0;
    while (i < r.len) : (i += 1) {
        if (!net_host.valid(try w.asString(r.at(i), reason))) return w.refuse(r.at(i), reason);
    }
}

fn netPorts(w: *Walker, idx: Index) Error!void {
    const reason = "a port is 1 to 65535";
    const r = try w.asArray(idx, "ports is a list of 1 to 64 numbers");
    if (r.len == 0 or r.len > p.max_net_ports) return w.refuse(idx, "ports is a list of 1 to 64 numbers");
    var i: u32 = 0;
    while (i < r.len) : (i += 1) {
        const port = try w.asInt(r.at(i), u32, reason);
        if (port < 1 or port > 65535) return w.refuse(r.at(i), reason);
    }
}

pub fn secrets(w: *Walker, idx: Index) Error!void {
    const r = try w.asArray(idx, "secrets must be a list");
    if (r.len > p.max_secrets) return w.refuse(idx, "at most 32 secret entries");
    var i: u32 = 0;
    while (i < r.len) : (i += 1) {
        const entry = try w.asStruct(r.at(i), "a secret entry is a struct");
        var have_name = false;
        var have_rights = false;
        for (entry.names, 0..) |n, j| {
            const val = entry.vals.at(@intCast(j));
            const fname = n.get(w.zoir);
            if (std.mem.eql(u8, fname, "name")) {
                try ldh(w, try w.asString(val, "a secret name must be a string"), val, "a secret name is 1 to 64 letters, digits or hyphens");
                have_name = true;
            } else if (std.mem.eql(u8, fname, "rights")) {
                try rightSet(w, val, &.{ "fd", "proxy" }, "a secret right is fd or proxy");
                have_rights = true;
            } else if (std.mem.eql(u8, fname, "host")) {
                _ = try w.asString(val, "a secret host must be a string");
            } else if (std.mem.eql(u8, fname, "header")) {
                _ = try w.asString(val, "a secret header must be a string");
            } else return w.refuse(val, "unknown field in a secret entry");
        }
        if (!have_name or !have_rights) return w.refuse(r.at(i), "a secret entry needs name and rights");
    }
}

pub fn models(w: *Walker, idx: Index) Error!void {
    const r = try w.asArray(idx, "models must be a list");
    if (r.len > p.max_models) return w.refuse(idx, "at most 8 model entries");
    var i: u32 = 0;
    while (i < r.len) : (i += 1) {
        const entry = try w.asStruct(r.at(i), "a model entry is a struct");
        var have_role = false;
        for (entry.names, 0..) |n, j| {
            const val = entry.vals.at(@intCast(j));
            const fname = n.get(w.zoir);
            if (std.mem.eql(u8, fname, "role")) {
                try ldh(w, try w.asString(val, "a role must be a string"), val, "a role is 1 to 64 letters, digits or hyphens");
                have_role = true;
            } else if (std.mem.eql(u8, fname, "pin")) {
                if (!w.isNull(val)) try hex64(w, try w.asString(val, "pin is null or a 64 hex SHA-256"), val);
            } else return w.refuse(val, "unknown field in a model entry");
        }
        if (!have_role) return w.refuse(r.at(i), "a model entry needs a role");
    }
}

pub fn budget(w: *Walker, idx: Index) Error!void {
    const s = try w.asStruct(idx, "budget is a struct");
    for (s.names, 0..) |n, j| {
        const val = s.vals.at(@intCast(j));
        const fname = n.get(w.zoir);
        if (std.mem.eql(u8, fname, "net_bytes")) {
            if (!w.isNull(val)) _ = try w.asInt(val, u64, "net_bytes is a non-negative integer or null");
        } else if (std.mem.eql(u8, fname, "cpu_s") or std.mem.eql(u8, fname, "memory_mib") or
            std.mem.eql(u8, fname, "wall_s") or std.mem.eql(u8, fname, "tokens") or std.mem.eql(u8, fname, "money"))
        {
            _ = try w.asInt(val, u64, "a budget value is a non-negative integer");
        } else return w.refuse(val, "unknown field in budget");
    }
}

pub fn spawn(w: *Walker, idx: Index) Error!void {
    if (w.isNull(idx)) return;
    const s = try w.asStruct(idx, "spawn is null or a struct");
    var have_depth = false;
    var have_count = false;
    for (s.names, 0..) |n, j| {
        const val = s.vals.at(@intCast(j));
        const fname = n.get(w.zoir);
        if (std.mem.eql(u8, fname, "depth")) {
            const d = try w.asInt(val, u8, "depth is 1 to 8");
            if (d < 1 or d > 8) return w.refuse(val, "depth is 1 to 8");
            have_depth = true;
        } else if (std.mem.eql(u8, fname, "count")) {
            const c = try w.asInt(val, u8, "count is 1 to 64");
            if (c < 1 or c > 64) return w.refuse(val, "count is 1 to 64");
            have_count = true;
        } else return w.refuse(val, "unknown field in spawn");
    }
    if (!have_depth or !have_count) return w.refuse(idx, "spawn needs depth and count");
}

pub fn env(w: *Walker, idx: Index) Error!void {
    const r = try w.asArray(idx, "env must be a list");
    if (r.len > p.max_env) return w.refuse(idx, "at most 64 environment pairs");
    var i: u32 = 0;
    while (i < r.len) : (i += 1) {
        const pair = try w.asArray(r.at(i), "an environment entry is a name and value");
        if (pair.len != 2) return w.refuse(r.at(i), "an environment entry is a name and value");
        try envName(w, try w.asString(pair.at(0), "an environment name must be a string"), pair.at(0));
        const value = try w.asString(pair.at(1), "an environment value must be a string");
        if (value.len > p.max_arg_bytes) return w.refuse(pair.at(1), "an environment value is at most 4096 bytes");
        for (value) |c| if (c < 0x20 or c > 0x7e) return w.refuse(pair.at(1), "an environment value is printable ASCII");
    }
}

// --- scalar predicates ---

pub fn ldh(w: *Walker, s: []const u8, idx: Index, reason: []const u8) Error!void {
    if (s.len < 1 or s.len > p.max_name) return w.refuse(idx, reason);
    for (s) |c| if (!std.ascii.isAlphanumeric(c) and c != '-') return w.refuse(idx, reason);
}

fn envName(w: *Walker, s: []const u8, idx: Index) Error!void {
    const reason = "an environment name is [A-Z_][A-Z0-9_]* at most 64 bytes";
    if (s.len < 1 or s.len > p.max_name) return w.refuse(idx, reason);
    if (!(s[0] == '_' or (s[0] >= 'A' and s[0] <= 'Z'))) return w.refuse(idx, reason);
    for (s) |c| if (!(c == '_' or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9'))) return w.refuse(idx, reason);
}

fn hex64(w: *Walker, s: []const u8, idx: Index) Error!void {
    const reason = "a SHA-256 is 64 lower-case hex digits";
    if (s.len != 64) return w.refuse(idx, reason);
    for (s) |c| if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return w.refuse(idx, reason);
}

/// A canonical absolute path: begins with '/', no empty, '.' or '..' component, no trailing
/// slash (except the root itself).
fn canonicalAbs(w: *Walker, s: []const u8, idx: Index) Error!void {
    const reason = "a path is canonical and absolute";
    if (s.len == 0 or s[0] != '/' or std.mem.indexOfScalar(u8, s, 0) != null)
        return w.refuse(idx, reason);
    if (std.mem.eql(u8, s, "/")) return;
    if (s[s.len - 1] == '/') return w.refuse(idx, reason);
    var it = std.mem.splitScalar(u8, s[1..], '/');
    while (it.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return w.refuse(idx, reason);
    }
}

/// A set of enum-literal rights, each one of `allowed`, no value outside it.
fn rightSet(w: *Walker, idx: Index, comptime allowed: []const []const u8, reason: []const u8) Error!void {
    const r = try w.asArray(idx, reason);
    var i: u32 = 0;
    while (i < r.len) : (i += 1) {
        const right = try w.asEnum(r.at(i), reason);
        var ok = false;
        inline for (allowed) |a| {
            if (std.mem.eql(u8, right, a)) ok = true;
        }
        if (!ok) return w.refuse(r.at(i), reason);
    }
}

/// A set of string values, each one of `allowed`, no value outside it. The `net` protocols and
/// rights are strings in the schema (unlike the enum-literal path and secret rights).
fn strSet(w: *Walker, idx: Index, comptime allowed: []const []const u8, reason: []const u8) Error!void {
    const r = try w.asArray(idx, reason);
    var i: u32 = 0;
    while (i < r.len) : (i += 1) {
        const s = try w.asString(r.at(i), reason);
        var ok = false;
        inline for (allowed) |a| {
            if (std.mem.eql(u8, s, a)) ok = true;
        }
        if (!ok) return w.refuse(r.at(i), reason);
    }
}
