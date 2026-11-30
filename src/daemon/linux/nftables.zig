//! Rendering a cell's `net` capabilities to an nftables ruleset (06-network sec. 3, NF-01 to
//! NF-05, ZC-07). The text is generated here and applied by running `/usr/sbin/nft -f <file>` as a
//! subprocess (NF-05): `libnftables` is GPL-2.0-only and is not linked into the Apache-2.0 Core
//! (D-12). No part of a rule comes from a cell except through the validated fields of sec. 2
//! (hosts, ports, protocols), and the output is checked with `nft -c` in the tests.
//!
//! One `inet zcore` table: for each `net` capability an IPv4 and an IPv6 set, a `redir` chain
//! (`nat output`) that redirects an allowed TCP destination to the capability's relay port, and a
//! `filter` chain (`filter output`, policy drop) that accepts loopback and redirected traffic and
//! logs then rejects the rest. A prefix host fills the set now; a name host's addresses are added
//! by the resolver at run time (C06.2), so a name capability starts with an empty set.
//!
//! Pure: it builds text into a caller buffer, no I/O and no global state (ZC-02, OV-09).

const std = @import("std");
const abi = @import("abi");
const cap = abi.cap;

/// The first `127.0.0.1`/`::1` port the relay listens on; capability *i* uses `relay_base + i`
/// (NF-02). A u16, so the base plus the capability count must not overflow (checked by the caller
/// through the capability-count bound, profile `max_net`).
pub const relay_base: u16 = 10800;

pub const Error = error{ TooManyCaps, Malformed } || std.mem.Allocator.Error;

/// Renders the `net` capabilities among `records` to an nftables ruleset, allocated in `gpa`. The
/// capabilities are taken in table order; capability *i* (counting only `net` records) redirects
/// to `relay_base + i`. Only live records are rendered. An empty result (no `net` capability) is a
/// valid empty table, which still denies everything by the drop policy.
pub fn render(gpa: std.mem.Allocator, records: []const cap.Record) Error![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, "table inet zcore {\n");

    var idx: usize = 0;
    for (records) |r| {
        if (r.type != .net or r.state != .live) continue;
        if (idx >= 64) return error.TooManyCaps; // profile `max_net`; keeps `relay_base + idx` a u16
        try renderSet(gpa, &out, idx, r.resource.net, .v4);
        try renderSet(gpa, &out, idx, r.resource.net, .v6);
        idx += 1;
    }

    try out.appendSlice(gpa, "\tchain redir {\n\t\ttype nat hook output priority -100; policy accept;\n");
    idx = 0;
    for (records) |r| {
        if (r.type != .net or r.state != .live) continue;
        if (r.rights.contains(.connect)) try renderRedir(gpa, &out, idx, r.resource.net);
        idx += 1;
    }
    try out.appendSlice(gpa, "\t}\n");

    // The filter chain: loopback and the redirected connections pass; everything else is logged
    // (for the relay's `net.deny`, ND-01) and rejected (NF-03). `ct status dnat` is set only by
    // the redirects above, so it accepts by connection state, not by destination.
    try out.appendSlice(gpa, "\tchain filter {\n\t\ttype filter hook output priority 0; policy drop;\n");
    try out.appendSlice(gpa, "\t\toif \"lo\" accept\n\t\tct status dnat accept\n\t\tlog group 1\n\t\treject\n\t}\n");

    try out.appendSlice(gpa, "}\n");
    return out.toOwnedSlice(gpa);
}

const Family = enum { v4, v6 };

/// One of the capability's two sets (NF-01): an `ipv4_addr`/`ipv6_addr` set with `flags interval`
/// (a prefix is one element) and `timeout` (a resolved name address is added with the answer's TTL
/// by the resolver's set update, NR-02). A name host adds no element here at render time.
fn renderSet(gpa: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), idx: usize, net: cap.Resource.Net, fam: Family) Error!void {
    const kind = if (fam == .v4) "ipv4_addr" else "ipv6_addr";
    const suffix = if (fam == .v4) "v4" else "v6";
    try out.print(gpa, "\tset c{d}{s} {{\n\t\ttype {s}\n\t\tflags interval, timeout\n", .{ idx, suffix, kind });
    const want: HostKind = if (fam == .v4) .v4 else .v6;
    var first = true;
    for (net.hosts) |h| {
        if (classify(h) != want) continue;
        try out.appendSlice(gpa, if (first) "\t\telements = { " else ", ");
        try out.appendSlice(gpa, h); // a prefix host, validated canonical (sec. 2); no cell text
        first = false;
    }
    if (!first) try out.appendSlice(gpa, " }\n");
    try out.appendSlice(gpa, "\t}\n");
}

/// The redirect rules for the capability (NF-02): an allowed TCP destination in the set, on a
/// listed port, is redirected to the capability's relay port. An empty set matches nothing.
fn renderRedir(gpa: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), idx: usize, net: cap.Resource.Net) Error!void {
    const port = relay_base + @as(u16, @intCast(idx));
    try redirLine(gpa, out, "ip", idx, "v4", net.ports, port);
    try redirLine(gpa, out, "ip6", idx, "v6", net.ports, port);
}

fn redirLine(gpa: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), l3: []const u8, idx: usize, suffix: []const u8, ports: []const u16, relay_port: u16) Error!void {
    try out.print(gpa, "\t\t{s} daddr @c{d}{s} tcp dport {{ ", .{ l3, idx, suffix });
    for (ports, 0..) |p, i| try out.print(gpa, "{s}{d}", .{ if (i == 0) "" else ", ", p });
    try out.print(gpa, " }} redirect to :{d}\n", .{relay_port});
}

/// Which family a host belongs to: a `:` makes it an IPv6 prefix, a `/` with a `.` an IPv4 prefix,
/// anything else a DNS name (whose addresses the resolver adds at run time, C06.2). The fields are
/// validated at issue time (sec. 2); this only sorts them into the two sets.
pub const HostKind = enum { v4, v6, name };

pub fn classify(h: []const u8) HostKind {
    if (std.mem.indexOfScalar(u8, h, ':') != null) return .v6;
    if (std.mem.indexOfScalar(u8, h, '/') != null and std.mem.indexOfScalar(u8, h, '.') != null) return .v4;
    return .name;
}

// --- Tests ------------------------------------------------------------------------------

const testing = std.testing;

fn netRecord(hosts: []const []const u8, ports: []const u16, rights: cap.RightSet) cap.Record {
    return .{
        .cell = .{ .host = 1, .id = 1 },
        .handle = 0,
        .type = .net,
        .resource = .{ .net = .{ .hosts = hosts, .ports = ports, .protocols = &.{"tls"} } },
        .rights = rights,
        .origin = .profile,
    };
}

test "classify sorts prefixes and names" {
    try testing.expectEqual(HostKind.v4, classify("192.0.2.0/24"));
    try testing.expectEqual(HostKind.v6, classify("2001:db8::/32"));
    try testing.expectEqual(HostKind.name, classify("api.example.com"));
    try testing.expectEqual(HostKind.name, classify("*.npmjs.org"));
}

test "render emits a table, a per-capability set and redirect, and the drop filter (NF-01 to NF-03)" {
    const gpa = testing.allocator;
    const recs = [_]cap.Record{
        netRecord(&.{ "192.0.2.0/24", "2001:db8::/32", "api.example.com" }, &.{ 443, 8080 }, cap.RightSet.initOne(.connect)),
    };
    const text = try render(gpa, &recs);
    defer gpa.free(text);
    // The table and the capability's sets.
    try testing.expect(std.mem.indexOf(u8, text, "table inet zcore {") != null);
    try testing.expect(std.mem.indexOf(u8, text, "set c0v4 {") != null);
    try testing.expect(std.mem.indexOf(u8, text, "192.0.2.0/24") != null);
    try testing.expect(std.mem.indexOf(u8, text, "2001:db8::/32") != null);
    // The name host adds no element (the resolver fills it later).
    try testing.expect(std.mem.indexOf(u8, text, "api.example.com") == null);
    // The redirect to the capability's relay port (relay_base + 0) and the port list.
    try testing.expect(std.mem.indexOf(u8, text, "redirect to :10800") != null);
    try testing.expect(std.mem.indexOf(u8, text, "tcp dport { 443, 8080 }") != null);
    // The filter chain.
    try testing.expect(std.mem.indexOf(u8, text, "policy drop;") != null);
    try testing.expect(std.mem.indexOf(u8, text, "ct status dnat accept") != null);
    try testing.expect(std.mem.indexOf(u8, text, "log group 1") != null);
}

test "a capability without connect is redirected by nothing" {
    const gpa = testing.allocator;
    const recs = [_]cap.Record{netRecord(&.{"192.0.2.0/24"}, &.{443}, cap.RightSet.initOne(.listen))};
    const text = try render(gpa, &recs);
    defer gpa.free(text);
    try testing.expect(std.mem.indexOf(u8, text, "set c0v4 {") != null); // the set is still declared
    try testing.expect(std.mem.indexOf(u8, text, "redirect to :") == null); // but nothing redirects
}

test "no net capability renders an empty table that still denies by policy" {
    const gpa = testing.allocator;
    const text = try render(gpa, &.{});
    defer gpa.free(text);
    try testing.expect(std.mem.indexOf(u8, text, "table inet zcore {") != null);
    try testing.expect(std.mem.indexOf(u8, text, "policy drop;") != null);
    try testing.expect(std.mem.indexOf(u8, text, "set c0") == null);
}
