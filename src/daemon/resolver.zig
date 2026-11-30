//! The relay's resolver (06-network sec. 4), split out of `relay.zig` for the line budget. The
//! capless relay answers DNS on `127.0.0.53:53` in the cell's namespace (the socket a worker bound
//! there): a query is parsed with the RFC 1035 limits (NR-05, a malformed one dropped); a name
//! matching a capability is resolved through the host's own resolver and answered (NR-02), any
//! other name is `REFUSED` (NR-03); every query is reported to the daemon as `net.resolve` (NR-04).
//! Before answering a matched name, the resolved addresses are added to the capability's nft set --
//! the relay asks the daemon over its report pipe and waits for the ack -- so a later connection to
//! them is redirected to the relay (NR-02). Resolution is inline (`getaddrinfo`), which stalls only
//! this cell's own new accepts, bounded by the resolver timeout; async resolution is carried.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const nw = abi.net_wire;

const resolve_ttl: u16 = 60; // the set-element and answer TTL (NF-01 lower bound); real TTL carried
const max_resolve_per_sec = 100;
var sec_start: i64 = 0;
var sec_count: u32 = 0;

/// Answers one DNS query on `dns_fd` and reports it. `report_fd` is the relay's report pipe to the
/// daemon; `ack_fd` is where the daemon confirms a set-add.
pub fn handle(dns_fd: l.fd_t, caps: []const abi.relay_conf.Cap, report_fd: l.fd_t, ack_fd: l.fd_t) void {
    var qbuf: [512]u8 = undefined;
    var from: l.sockaddr.in = undefined;
    var fromlen: l.socklen_t = @sizeOf(l.sockaddr.in);
    const r = l.recvfrom(dns_fd, &qbuf, qbuf.len, 0, @ptrCast(&from), &fromlen);
    if (l.errno(r) != .SUCCESS) return;
    var nb: [abi.dns.max_name]u8 = undefined;
    const q = abi.dns.parseQuery(qbuf[0..@intCast(r)], &nb) orelse return;
    var idx: ?usize = null;
    for (caps, 0..) |cp, i| {
        if (abi.net_host.nameMatches(cp.hosts, q.name)) {
            idx = i;
            break;
        }
    }
    var rbuf: [600]u8 = undefined;
    const reply = (if (idx) |mi| answer(mi, q, &rbuf, report_fd, ack_fd) else abi.dns.buildRcode(&rbuf, q, abi.dns.Rcode.refused)) orelse return;
    _ = l.sendto(dns_fd, reply.ptr, reply.len, 0, @ptrCast(&from), fromlen);
    // Ledger the query (NR-04); always answered, but the entry is capped per second like denials so
    // a flood cannot drive unbounded ledger syncs (ordinary use ledgers every query).
    if (!rateAllow()) return;
    var dbuf: [300]u8 = undefined;
    const detail = nw.encodeResolve(&dbuf, q.qtype, q.name) catch return;
    frame(report_fd, @backingInt(abi.LedgerKind.net_resolve), if (idx != null) 0 else 1, 0, detail);
}

/// Builds the reply for a matched name (capability `index`): an A/AAAA answer from the host
/// resolver, or `NOERROR` no-data for another type or when resolution is empty (NR-02, NR-03).
/// Before answering, the resolved addresses are added to the capability's nft set (`setAdd`).
fn answer(index: usize, q: abi.dns.Query, rbuf: []u8, report_fd: l.fd_t, ack_fd: l.fd_t) ?[]u8 {
    if (q.qtype != abi.dns.Type.a and q.qtype != abi.dns.Type.aaaa)
        return abi.dns.buildRcode(rbuf, q, abi.dns.Rcode.noerror);
    var store: [8][16]u8 = undefined;
    var slices: [8][]const u8 = undefined;
    const na = resolveInto(q, &store, &slices);
    if (na == 0) return abi.dns.buildRcode(rbuf, q, abi.dns.Rcode.noerror);
    setAdd(index, slices[0..na], report_fd, ack_fd);
    return abi.dns.buildAnswer(rbuf, q, slices[0..na], resolve_ttl);
}

/// Asks the daemon to add the resolved addresses to capability `index`'s nft set and waits for its
/// ack before returning, so the set holds them before the answer is sent (NR-02). Addresses are
/// formatted from their bytes (safe IP text).
fn setAdd(index: usize, addrs: []const []const u8, report_fd: l.fd_t, ack_fd: l.fd_t) void {
    var texts: [8][]const u8 = undefined;
    var tbuf: [8][40]u8 = undefined;
    var n: usize = 0;
    for (addrs) |a| {
        if (n == texts.len) break;
        texts[n] = addrText(a, &tbuf[n]);
        n += 1;
    }
    var dbuf: [512]u8 = undefined;
    const detail = nw.encodeSetAdd(&dbuf, resolve_ttl, texts[0..n]) catch return;
    frame(report_fd, nw.kind_set_add, 0, @intCast(index), detail);
    var b: [1]u8 = undefined; // the daemon's ack: the set now holds the addresses
    while (true) {
        const rr = l.read(ack_fd, &b, 1);
        if (l.errno(rr) == .INTR) continue;
        break;
    }
}

/// Resolves `q`'s name through the host's resolver configuration (NR-02), writing up to 8 addresses
/// of the query's family into `store`/`slices`. Returns how many. Inline `getaddrinfo`, asked for
/// both families and filtered here (NR-06): asked for IPv6 alone, the host's files miss a name
/// they know by IPv4 only and pass it on to its DNS server, whose timeout the cell then waits.
fn resolveInto(q: abi.dns.Query, store: *[8][16]u8, slices: *[8][]const u8) usize {
    var nz: [abi.dns.max_name + 1]u8 = undefined;
    @memcpy(nz[0..q.name.len], q.name);
    nz[q.name.len] = 0;
    var hints = std.mem.zeroes(std.c.addrinfo);
    hints.family = l.AF.UNSPEC;
    hints.socktype = l.SOCK.STREAM;
    var res: ?*std.c.addrinfo = null;
    if (std.c.getaddrinfo(@ptrCast(&nz), null, &hints, &res) != @as(std.c.EAI, @fromBackingInt(@intCast(0)))) return 0;
    defer if (res) |rp| std.c.freeaddrinfo(rp);
    var count: usize = 0;
    var it = res;
    while (it) |ai| : (it = ai.next) {
        if (count == store.len) break;
        const sa = ai.addr orelse continue;
        if (ai.family == l.AF.INET and q.qtype == abi.dns.Type.a) {
            const in: *const l.sockaddr.in = @ptrCast(@alignCast(sa));
            @memcpy(store[count][0..4], std.mem.asBytes(&in.addr)[0..4]);
            slices[count] = store[count][0..4];
            count += 1;
        } else if (ai.family == l.AF.INET6 and q.qtype == abi.dns.Type.aaaa) {
            const in6: *const l.sockaddr.in6 = @ptrCast(@alignCast(sa));
            @memcpy(store[count][0..16], in6.addr[0..16]);
            slices[count] = store[count][0..16];
            count += 1;
        }
    }
    return count;
}

/// Formats an address (4 or 16 bytes) as IP text: dotted IPv4, or full (uncompressed) colon-hex
/// IPv6 -- both accepted by nft, both free of any rule metacharacter.
fn addrText(a: []const u8, buf: []u8) []const u8 {
    if (a.len == 16) {
        var off: usize = 0;
        for (0..8) |i| {
            const g = (@as(u16, a[2 * i]) << 8) | a[2 * i + 1];
            const part = std.fmt.bufPrint(buf[off..], "{s}{x}", .{ if (i == 0) "" else ":", g }) catch return buf[0..off];
            off += part.len;
        }
        return buf[0..off];
    }
    return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ a[0], a[1], a[2], a[3] }) catch "0.0.0.0";
}

/// Writes one framed report to the relay's report pipe (a dropped write is ignored; the daemon has
/// gone and the relay is about to stop). `outcome_raw` 0 = allowed, 1 = refused.
fn frame(report_fd: l.fd_t, kind_raw: u16, outcome_raw: u8, handle_val: u32, detail: []const u8) void {
    var fbuf: [640]u8 = undefined;
    const f = nw.encodeFrameRaw(&fbuf, kind_raw, outcome_raw, handle_val, detail) catch return;
    _ = l.write(report_fd, f.ptr, f.len);
}

fn rateAllow() bool {
    const now = nowMs();
    if (now - sec_start >= 1000) {
        sec_start = now;
        sec_count = 0;
    }
    if (sec_count >= max_resolve_per_sec) return false;
    sec_count += 1;
    return true;
}

fn nowMs() i64 {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.MONOTONIC, &ts);
    return ts.sec * 1000 + @divTrunc(ts.nsec, 1_000_000);
}
