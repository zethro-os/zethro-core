//! Validation of a `net` capability host (06-network sec. 2): a lower-case DNS name, a `*.suffix`
//! pattern, or a canonical IPv4/IPv6 prefix. Pure, no allocation. This is load-bearing for NF-05:
//! the nftables renderer writes an IPv4/IPv6 host verbatim into the cell's ruleset, so a host that
//! reaches it must contain only address characters and name nothing broader than it says. A host
//! is classified exactly as `nftables.classify` classifies it (a ':' is IPv6, a '/' with a '.' is
//! IPv4, anything else a DNS name), so a host this accepts renders into the set it belongs to.

const std = @import("std");

/// Whether `s` is a valid net host in one of the three forms.
pub fn valid(s: []const u8) bool {
    if (std.mem.indexOfScalar(u8, s, ':') != null) return ip6Prefix(s);
    if (std.mem.indexOfScalar(u8, s, '/') != null and std.mem.indexOfScalar(u8, s, '.') != null) return ip4Prefix(s);
    return dnsName(s);
}

/// A lower-case DNS name (`api.example.com`) or a `*.suffix` pattern (`*.npmjs.org`, one or more
/// labels after the star): LDH labels, each 1 to 63 bytes and not hyphen-bounded, at most 253
/// bytes, at least two labels, and no IP literal as a name (the last label is not all digits).
pub fn dnsName(s: []const u8) bool {
    if (s.len == 0 or s.len > 253) return false;
    const rest = if (std.mem.startsWith(u8, s, "*.")) s[2..] else s;
    if (rest.len == 0) return false;
    var it = std.mem.splitScalar(u8, rest, '.');
    var labels: usize = 0;
    var last: []const u8 = "";
    while (it.next()) |label| {
        if (label.len == 0 or label.len > 63) return false;
        if (label[0] == '-' or label[label.len - 1] == '-') return false;
        for (label) |c| if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-')) return false;
        last = label;
        labels += 1;
    }
    if (labels < 2) return false; // a bare label (and a numeric-only name) is not a reachable host
    for (last) |c| if (c < '0' or c > '9') return true; // a non-digit in the last label: a real name
    return false; // an all-digit last label is an IP literal written as a name -- refused
}

/// A canonical IPv4 prefix `a.b.c.d/len`: four canonical decimal octets, `len` 0 to 32, host bits
/// zero (so `192.0.2.0/24` is accepted, `192.0.2.1/24` is not).
pub fn ip4Prefix(s: []const u8) bool {
    const slash = std.mem.indexOfScalar(u8, s, '/') orelse return false;
    const plen = decInt(s[slash + 1 ..], 32) orelse return false;
    var octs: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, s[0..slash], '.');
    var n: usize = 0;
    while (it.next()) |o| {
        if (n == 4) return false;
        octs[n] = decInt(o, 255) orelse return false;
        n += 1;
    }
    if (n != 4) return false;
    const a = (@as(u32, octs[0]) << 24) | (@as(u32, octs[1]) << 16) | (@as(u32, octs[2]) << 8) | octs[3];
    const host: u32 = if (plen == 32) 0 else (@as(u32, 0xFFFFFFFF) >> @intCast(plen));
    return a & host == 0;
}

/// Whether a resolver query name `qname` (lower-case, no trailing dot) matches one of a
/// capability's `hosts` (06-network NR-02): an exact DNS name, or a `*.suffix` pattern that `qname`
/// falls under (strictly below the suffix -- the bare suffix itself does not match `*.suffix`). IP
/// prefixes never match a name.
pub fn nameMatches(hosts: []const []const u8, qname: []const u8) bool {
    for (hosts) |h| {
        if (std.mem.startsWith(u8, h, "*.")) {
            const suffix = h[1..]; // ".npmjs.org"
            if (qname.len > suffix.len and std.mem.endsWith(u8, qname, suffix)) return true;
        } else if (std.mem.eql(u8, h, qname)) {
            return true;
        }
    }
    return false;
}

/// A parsed IP prefix (06-network sec. 3), for matching a destination against a capability's
/// address set in the relay (ND-01 attribution). `bytes[0..4]` for IPv4, all 16 for IPv6.
pub const Prefix = struct {
    bytes: [16]u8 = std.mem.zeroes([16]u8),
    len: u8 = 0,
    v6: bool = false,

    /// Whether `addr` (4 bytes for IPv4, 16 for IPv6; the family must match) is inside the prefix.
    pub fn contains(self: Prefix, addr: []const u8) bool {
        if (addr.len != (@as(usize, if (self.v6) 16 else 4))) return false;
        var bit: usize = 0;
        while (bit < self.len) : (bit += 1) {
            const mask = @as(u8, 0x80) >> @intCast(bit % 8);
            if ((self.bytes[bit / 8] ^ addr[bit / 8]) & mask != 0) return false;
        }
        return true;
    }
};

/// Parses a canonical IPv4/IPv6 prefix host into its bytes and length, or null if `s` is a DNS
/// name (which has no static address here -- the resolver fills those, C06.2 slice 4). Classified
/// like `valid`/`nftables.classify`.
pub fn parsePrefix(s: []const u8) ?Prefix {
    if (std.mem.indexOfScalar(u8, s, ':') != null) {
        const slash = std.mem.indexOfScalar(u8, s, '/') orelse return null;
        var p = Prefix{ .v6 = true, .len = decInt(s[slash + 1 ..], 128) orelse return null };
        if (!parseIp6(s[0..slash], &p.bytes)) return null;
        return p;
    }
    if (std.mem.indexOfScalar(u8, s, '/') != null and std.mem.indexOfScalar(u8, s, '.') != null) {
        const slash = std.mem.indexOfScalar(u8, s, '/').?;
        var p = Prefix{ .v6 = false, .len = decInt(s[slash + 1 ..], 32) orelse return null };
        var it = std.mem.splitScalar(u8, s[0..slash], '.');
        var n: usize = 0;
        while (it.next()) |o| {
            if (n == 4) return null;
            p.bytes[n] = decInt(o, 255) orelse return null;
            n += 1;
        }
        if (n != 4) return null;
        return p;
    }
    return null;
}

/// A canonical IPv6 prefix `addr/len`: a lower-case address (one `::` run at most, groups without
/// leading zeros), `len` 0 to 128, host bits zero.
pub fn ip6Prefix(s: []const u8) bool {
    const slash = std.mem.indexOfScalar(u8, s, '/') orelse return false;
    const plen = decInt(s[slash + 1 ..], 128) orelse return false;
    var bytes: [16]u8 = undefined;
    if (!parseIp6(s[0..slash], &bytes)) return false;
    var bit: usize = plen;
    while (bit < 128) : (bit += 1) {
        if (bytes[bit / 8] & (@as(u8, 0x80) >> @intCast(bit % 8)) != 0) return false;
    }
    return true;
}

/// Parses `s` into 16 bytes. Only `[0-9a-f:]` (so no rule metacharacter can reach the ruleset),
/// at most one `::`, each group 1 to 4 lower-case hex digits without a leading zero.
fn parseIp6(s: []const u8, out: *[16]u8) bool {
    for (s) |c| if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or c == ':')) return false;
    var groups = std.mem.zeroes([8]u16);
    if (std.mem.indexOf(u8, s, "::")) |pos| {
        var head: [8]u16 = undefined;
        var tail: [8]u16 = undefined;
        var hc: usize = 0;
        var tc: usize = 0;
        if (!parseGroups(s[0..pos], &head, &hc)) return false;
        if (!parseGroups(s[pos + 2 ..], &tail, &tc)) return false;
        if (hc + tc > 7) return false; // the `::` must stand for at least one zero group
        for (0..hc) |i| groups[i] = head[i];
        for (0..tc) |i| groups[8 - tc + i] = tail[i];
    } else {
        var gc: usize = 0;
        if (!parseGroups(s, &groups, &gc) or gc != 8) return false;
    }
    for (groups, 0..) |g, i| {
        out[2 * i] = @intCast(g >> 8);
        out[2 * i + 1] = @intCast(g & 0xff);
    }
    return true;
}

/// Parses the colon-separated hex groups of `part` into `buf`, setting `count`. An empty `part`
/// (the text on one side of a leading/trailing `::`) is zero groups; any empty group is malformed.
fn parseGroups(part: []const u8, buf: *[8]u16, count: *usize) bool {
    count.* = 0;
    if (part.len == 0) return true;
    var it = std.mem.splitScalar(u8, part, ':');
    while (it.next()) |g| {
        if (count.* == buf.len or g.len == 0 or g.len > 4) return false;
        if (g.len > 1 and g[0] == '0') return false; // canonical: no leading zero in a group
        var v: u16 = 0;
        for (g) |c| v = v * 16 + hexDigit(c);
        buf[count.*] = v;
        count.* += 1;
    }
    return true;
}

fn hexDigit(c: u8) u16 {
    return if (c <= '9') c - '0' else c - 'a' + 10;
}

/// A canonical non-negative decimal integer 0 to `max`: no leading zero (so `0` is fine, `00`/`01`
/// are not), one to three digits.
fn decInt(s: []const u8, max: u16) ?u8 {
    if (s.len == 0 or s.len > 3) return null;
    if (s.len > 1 and s[0] == '0') return null;
    var v: u16 = 0;
    for (s) |c| {
        if (c < '0' or c > '9') return null;
        v = v * 10 + (c - '0');
    }
    if (v > max) return null;
    return @intCast(v);
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "valid IPv4 prefixes, canonical and host-bits-zero" {
    try t.expect(valid("192.0.2.0/24"));
    try t.expect(valid("127.0.0.0/8"));
    try t.expect(valid("0.0.0.0/0"));
    try t.expect(valid("203.0.113.5/32"));
    try t.expect(!valid("192.0.2.1/24")); // host bits set
    try t.expect(!valid("192.0.2.0/33")); // len out of range
    try t.expect(!valid("192.0.02.0/24")); // leading zero
    try t.expect(!valid("256.0.0.0/8")); // octet out of range
    try t.expect(!valid("192.0.2/24")); // too few octets
}

test "valid IPv6 prefixes, canonical and host-bits-zero" {
    try t.expect(valid("2001:db8::/32"));
    try t.expect(valid("::/0"));
    try t.expect(valid("fe80::/10"));
    try t.expect(!valid("2001:db8::1/32")); // host bits set
    try t.expect(!valid("2001:db8::/129")); // len out of range
    try t.expect(!valid("2001:0db8::/32")); // leading zero in a group
    try t.expect(!valid("2001:DB8::/32")); // upper-case
    try t.expect(!valid("2001:db8:::/32")); // malformed
}

test "DNS names and suffix patterns" {
    try t.expect(valid("api.example.com"));
    try t.expect(valid("*.npmjs.org"));
    try t.expect(valid("a-b.example.io"));
    try t.expect(!valid("Example.com")); // upper-case
    try t.expect(!valid("-bad.example.com")); // hyphen-bounded label
    try t.expect(!valid("localhost")); // single label
    try t.expect(!valid("192.0.2.1")); // IP literal as a name
    try t.expect(!valid("a..b.com")); // empty label
}

test "parsePrefix and contains match a destination to a capability's set (ND-01)" {
    const p4 = parsePrefix("192.0.2.0/24") orelse return error.TestUnexpectedResult;
    try t.expect(!p4.v6 and p4.len == 24);
    try t.expect(p4.contains(&[_]u8{ 192, 0, 2, 7 }));
    try t.expect(!p4.contains(&[_]u8{ 192, 0, 3, 7 }));
    try t.expect(!p4.contains(&[_]u8{ 192, 0, 2 })); // wrong length
    const p6 = parsePrefix("2001:db8::/32") orelse return error.TestUnexpectedResult;
    try t.expect(p6.v6 and p6.len == 32);
    var a: [16]u8 = std.mem.zeroes([16]u8);
    a[0] = 0x20;
    a[1] = 0x01;
    a[2] = 0x0d;
    a[3] = 0xb8;
    a[15] = 0x09;
    try t.expect(p6.contains(&a));
    a[1] = 0x02; // a byte inside the /32 prefix now differs
    try t.expect(!p6.contains(&a));
    try t.expect(parsePrefix("api.example.com") == null); // a name has no static address
}

test "nameMatches: exact and *.suffix (NR-02)" {
    const hosts = [_][]const u8{ "api.example.com", "*.npmjs.org", "192.0.2.0/24" };
    try t.expect(nameMatches(&hosts, "api.example.com"));
    try t.expect(nameMatches(&hosts, "registry.npmjs.org"));
    try t.expect(nameMatches(&hosts, "a.b.npmjs.org"));
    try t.expect(!nameMatches(&hosts, "npmjs.org")); // the bare suffix is not under *.npmjs.org
    try t.expect(!nameMatches(&hosts, "evilnpmjs.org"));
    try t.expect(!nameMatches(&hosts, "api.example.org"));
    try t.expect(!nameMatches(&hosts, "example.com"));
}

test "no rule metacharacter is ever a valid host (NF-05 injection guard)" {
    try t.expect(!valid("192.0.2.0/24}")); // nft set/table close
    try t.expect(!valid("192.0.2.0/24;")); // statement separator
    try t.expect(!valid("192.0.2.4 accept")); // whitespace / injected keyword
    try t.expect(!valid("2001:db8::/32\n")); // newline
    try t.expect(!valid("ex ample.com")); // space in a name
}
