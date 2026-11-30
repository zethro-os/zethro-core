//! An IPv6 peer reached through the relay with the limits, counts and refusals of IPv4
//! (06-network NF-02, NY-01, NY-10, NR-02), from inside a cell the daemon runs. A host sink on
//! the VM's own IPv6 address, port 9997, greets each connection and counts what reaches it. The
//! host's hosts file names `v6.test` by that address only, bound over the VM's own file for the
//! test and unbound after it. A cell whose capability names `v6.test` resolves it through its
//! resolver (AAAA), reaches the sink, is refused on another port of the same address, and is
//! stopped by its `net_bytes` within one read of the bound. The stack is `escape_stack.zig`'s.
//!
//! It needs the built products, python, an IPv6 address and the nftables modules, so it runs on
//! a build VM only (`zig build held`); elsewhere it reports not run (PROCESS rule 11). The sink
//! and the cell's script are test fixtures, never part of the product.

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const note = stack.note;
const er = @import("escape_kit.zig");

const bound: u64 = 300_000;
const read_max: u64 = 64 * 1024;

/// The test's hosts file, in a directory only root can write.
const dir = "/var/lib/zcore-ny11";
const hosts = dir ++ "/hosts";

const sink_py =
    \\import socket,threading
    \\s=socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    \\s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1); s.bind(('::',9997)); s.listen(8)
    \\def serve(c):
    \\    n=0
    \\    try: c.sendall(b'HELLO6\n')
    \\    except Exception: pass
    \\    while True:
    \\        try: d=c.recv(65536)
    \\        except Exception: break
    \\        if not d: break
    \\        n+=len(d)
    \\    if n: print('GOT',n,flush=True)
    \\    c.close()
    \\while True:
    \\    c,_=s.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
;

/// The VM's own global IPv6 address: the source a datagram socket would use toward a
/// documentation address (nothing is sent).
fn vmIp6(buf: []u8) []const u8 {
    const s = l.socket(l.AF.INET6, l.SOCK.DGRAM, 0);
    if (l.errno(s) != .SUCCESS) return "";
    defer _ = l.close(@intCast(s));
    var dst = std.mem.zeroes(l.sockaddr.in6);
    dst.family = l.AF.INET6;
    dst.port = std.mem.nativeToBig(u16, 9);
    dst.addr = @splat(0);
    dst.addr[0] = 0x20;
    dst.addr[1] = 0x01;
    dst.addr[2] = 0x0d;
    dst.addr[3] = 0xb8;
    dst.addr[15] = 1;
    if (l.errno(l.connect(@intCast(s), @ptrCast(&dst), @sizeOf(l.sockaddr.in6))) != .SUCCESS) return "";
    var me: l.sockaddr.in6 = undefined;
    var len: u32 = @sizeOf(l.sockaddr.in6);
    if (l.errno(l.getsockname(@intCast(s), @ptrCast(&me), &len)) != .SUCCESS) return "";
    if (me.addr[0] == 0xfe and me.addr[1] & 0xc0 == 0x80) return ""; // link-local only
    var off: usize = 0;
    for (0..8) |i| {
        const g = (@as(u16, me.addr[2 * i]) << 8) | me.addr[2 * i + 1];
        const part = std.fmt.bufPrint(buf[off..], "{s}{x:0>4}", .{ if (i == 0) "" else ":", g }) catch return "";
        off += part.len;
    }
    return buf[0..off];
}

fn writeFile(path: [:0]const u8, data: []const u8) !void {
    const fd = l.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true }, 0o644);
    if (l.errno(fd) != .SUCCESS) return error.NoFixture;
    defer _ = l.close(@intCast(fd));
    if (l.write(@intCast(fd), data.ptr, data.len) != data.len) return error.NoFixture;
}

/// Removes the test's binds over `/etc/hosts` (those an earlier run left too), never another
/// mount there, then the test's files.
fn unbind() void {
    var i: usize = 0;
    while (i < 8 and boundHere()) : (i += 1) {
        if (l.errno(l.umount2("/etc/hosts", 0)) != .SUCCESS) break;
    }
    er.hostRun(&.{ "/usr/bin/rm", "-rf", dir });
}

/// Whether the top mount on `/etc/hosts` is the test's: the mount table's last line for that
/// mount point has the test directory's file as its root.
fn boundHere() bool {
    var buf: [65536]u8 = undefined;
    const fd = l.open("/proc/self/mountinfo", .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return false;
    defer _ = l.close(@intCast(fd));
    var n: usize = 0;
    while (n < buf.len) {
        const r = l.read(@intCast(fd), buf[n..].ptr, buf.len - n);
        if (l.errno(r) != .SUCCESS or r == 0) break;
        n += r;
    }
    var last: []const u8 = "";
    var it = std.mem.splitScalar(u8, buf[0..n], '\n');
    while (it.next()) |line| {
        if (std.mem.indexOf(u8, line, " /etc/hosts ") != null) last = line;
    }
    return std.mem.indexOf(u8, last, "zcore-ny11/hosts") != null;
}

/// Binds over the host's hosts file a copy with `v6.test` added by its IPv6 address only.
fn bindName(ip6: []const u8) !void {
    unbind();
    if (l.errno(l.mkdir(dir, 0o700)) != .SUCCESS) return error.NoFixture;
    var hb: [8192]u8 = undefined;
    var n: usize = 0;
    const fd = l.open("/etc/hosts", .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) == .SUCCESS) {
        const r = l.read(@intCast(fd), &hb, hb.len - 64);
        if (l.errno(r) == .SUCCESS) n = r;
        _ = l.close(@intCast(fd));
    }
    const line = std.fmt.bufPrint(hb[n..], "\n{s} v6.test\n", .{ip6}) catch return error.NoFixture;
    try writeFile(hosts, hb[0 .. n + line.len]);
    if (l.errno(l.mount(hosts, "/etc/hosts", null, l.MS.BIND, 0)) != .SUCCESS) return error.NoBind;
}

fn profile(buf: []u8, hex: []const u8) ![]const u8 {
    return std.fmt.bufPrint(buf,
        \\.{{ .version=1, .name="v6", .command=.{{"/usr/bin/python3.13"}},
        \\ .exec=.{{.{{.path="/usr/bin/python3.13",.sha256="{s}",.args=.any}}}},
        \\ .net=.{{.{{.hosts=.{{"v6.test"}},.ports=.{{9997}},.protocols=.{{"tcp"}},.rights=.{{"connect"}}}}}},
        \\ .budget=.{{.net_bytes={d}}} }}
        \\
    , .{ hex, bound });
}

/// The cell: resolves the name for IPv6, reaches the sink, tries another port of the same
/// address, then sends 2 MiB on the first connection.
const cell_py =
    \\import socket,struct,time
    \\def raw(t):
    \\    name=b''.join(bytes([len(p)])+p.encode() for p in 'v6.test'.split('.'))+b'\x00'
    \\    r='NONE'
    \\    for i in range(5):
    \\        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(6)
    \\        try:
    \\            s.sendto(struct.pack('>HHHHHH',0x1234,0x0100,1,0,0,0)+name+struct.pack('>HH',t,1),('127.0.0.53',53))
    \\            d=s.recv(512); return 'rcode=%d,answers=%d,tries=%d'%(d[3]&15,struct.unpack('>H',d[6:8])[0],i+1)
    \\        except Exception as e: r=type(e).__name__; time.sleep(1)
    \\    return r
    \\print('RAW_AAAA='+raw(28)+' RESOLV='+open('/etc/resolv.conf').read().replace(chr(10),'|'),flush=True)
    \\try:
    \\    import ipaddress; a=socket.getaddrinfo('v6.test',9997,socket.AF_INET6,socket.SOCK_STREAM)[0][4][0]
    \\    print('RESOLVED='+ipaddress.ip_address(a).exploded,flush=True)
    \\except Exception as e: print('RESOLVED=ERR'+type(e).__name__,flush=True); a=''
    \\def t(port,addr=None):
    \\    try:
    \\        c=socket.create_connection((addr or a,port),timeout=5); d=c.recv(16)
    \\        return c,('REACHED' if d.startswith(b'HELLO6') else 'CLOSED')
    \\    except Exception as e: return None,'DENIED'+type(e).__name__
    \\c,r=t(9997); print('V6='+r,flush=True)
    \\_,r2=t(9996); print('OTHER_PORT='+r2,flush=True)
    \\_,r3=t(9997,'2001:db8::1'); print('OTHER_ADDR='+r3,flush=True)
    \\print('READY',flush=True); time.sleep(1); sent=0
    \\try:
    \\    while c and sent<2*1024*1024: c.sendall(b'x'*16384); sent+=16384
    \\    print('SENT_ALL',sent,flush=True)
    \\except Exception as e: print('SENT_ERR',sent,type(e).__name__,flush=True)
    \\time.sleep(3)
;

fn field(out: []const u8, key: []const u8) []const u8 {
    const i = std.mem.indexOf(u8, out, key) orelse return "";
    const rest = out[i + key.len ..];
    const e = std.mem.indexOfAny(u8, rest, "\r\n") orelse rest.len;
    return rest[0..e];
}

/// The sink's last `GOT <n>`, read until one arrives or `ms` pass, or null.
fn got(fd: i32, ms: u32) ?u64 {
    var b: [256]u8 = undefined;
    const n = stack.readUntil(fd, "\n", &b, ms);
    var it = std.mem.splitScalar(u8, b[0..n], '\n');
    var last: ?u64 = null;
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "GOT ")) last = std.fmt.parseInt(u64, std.mem.trim(u8, line[4..], " \r"), 10) catch null;
    }
    return last;
}

test "NF-02 an IPv6 peer is reached through the relay with the limits and refusals of IPv4" {
    if (l.geteuid() != 0) return error.SkipZigTest;
    var ipb: [48]u8 = undefined;
    const ip6 = vmIp6(&ipb);
    if (ip6.len == 0) return error.SkipZigTest; // no global IPv6 address: not run
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    defer unbind();
    try bindName(ip6);
    var hex: [64]u8 = undefined;
    try stack.sha256Hex("/usr/bin/python3.13", &hex);
    var sp: [2]i32 = undefined;
    if (l.errno(l.pipe2(&sp, .{})) != .SUCCESS) return error.NoPipe;
    const sink = stack.spawn(&.{ "/usr/bin/python3.13", "-c", sink_py }, null, sp[1], null);
    _ = l.close(sp[1]);
    defer {
        if (sink > 0) {
            _ = l.kill(sink, l.SIG.KILL);
            stack.reap(sink);
        }
        _ = l.close(sp[0]);
    }
    if (sink <= 0) return error.NoSink;
    stack.sleepMs(500);

    var pb: [1024]u8 = undefined;
    stack.writeProfile(try profile(&pb, &hex));
    var out: [4096]u8 = undefined;
    var p: [2]i32 = undefined;
    if (l.errno(l.pipe2(&p, .{})) != .SUCCESS) return error.NoPipe;
    const pid = stack.spawn(&.{ stack.bin ++ "/zc", "run", "--sock", stack.sock, "--wall", "40", "--profile", "/tmp/t01-profile.zon", "--", "/usr/bin/python3.13", "-c", cell_py }, stack.zid, p[1], null);
    _ = l.close(p[1]);
    defer _ = l.close(p[0]);
    if (pid <= 0) return error.NoRun;
    const n = stack.readUntil(p[0], "never-appears", &out, 40000);
    stack.reap(pid);
    const run = out[0..n];
    const g = got(sp[0], 10000);
    note("NY-11 [cell] IPv6 {s}: raw AAAA {s}; resolved {s}; sink {s}; other port {s}; other address {s}; sink got {?d} of {d}\n", .{ ip6, field(run, "RAW_AAAA="), field(run, "RESOLVED="), field(run, "V6="), field(run, "OTHER_PORT="), field(run, "OTHER_ADDR="), g, bound });
    note("NY-11 [cell] run printed: {s}\n", .{std.mem.trim(u8, run, "\n")});
    if (!std.mem.startsWith(u8, field(run, "RAW_AAAA="), "rcode=0,answers=1,")) return error.NoAaaaAnswer;
    if (!std.mem.eql(u8, field(run, "RESOLVED="), ip6)) return error.NotResolved;
    if (!std.mem.eql(u8, field(run, "V6="), "REACHED")) return error.NotReached;
    // Another port is refused by the cell's Landlock grant (LL-06), as for IPv4 (EC-31); another
    // address on the granted port by the IPv6 filter rule, which logs it (NF-03, ND-01).
    if (!std.mem.eql(u8, field(run, "OTHER_PORT="), "DENIEDPermissionError")) return error.OtherPortNotRefused;
    if (!std.mem.eql(u8, field(run, "OTHER_ADDR="), "DENIEDConnectionRefusedError")) return error.OtherAddressNotRefused;
    if (std.mem.indexOf(u8, run, "budget net_bytes cause budget:net_bytes") == null) return error.NotStopped;
    const got_n = g orelse return error.SinkSilent;
    if (got_n > bound or got_n + read_max < bound) return error.OutsideTheBound;
    try reports(ip6);
    note("NF-02: PASS, {s} resolved and reached over IPv6, another port and another address refused, both reported, stopped at {d} of {d} bytes\n", .{ ip6, got_n, bound });
}

/// The reports (NY-04, ND-01): the cell's stream holds a `net.connect` to the sink's IPv6
/// address and port and a `net.deny` of the other address on the granted port.
fn reports(ip6: []const u8) !void {
    var ib: [24]u8 = undefined;
    const id = try onlyCell(&ib);
    var idz: [24:0]u8 = undefined;
    const idarg = try std.fmt.bufPrintSentinel(&idz, "{s}", .{id}, 0);
    var nb: [80]u8 = undefined;
    var off: usize = 0; // the ledger prints each group without leading zeros
    var groups = std.mem.splitScalar(u8, ip6, ':');
    while (groups.next()) |g| {
        const t = std.mem.trimStart(u8, g, "0");
        off += (try std.fmt.bufPrint(nb[off..], "{s}{s}", .{ if (off == 0) "dst=" else ":", if (t.len == 0) "0" else t })).len;
    }
    var wb: [96]u8 = undefined;
    const want_connect = try std.fmt.bufPrint(&wb, "{s} port=9997", .{nb[0..off]});
    var lo: [8192]u8 = undefined;
    const cn = stack.zc(&.{ "ledger", idarg, "--kind", "net.connect", "--ledger-dir", stack.base ++ "/ledger" }, &lo);
    note("NY-11 [ledger] net.connect: {s}\n", .{std.mem.trim(u8, lo[0..cn], "\n")});
    if (std.mem.indexOf(u8, lo[0..cn], want_connect) == null) return error.NoConnectEntry;
    const dn = stack.zc(&.{ "ledger", idarg, "--kind", "net.deny", "--ledger-dir", stack.base ++ "/ledger" }, &lo);
    note("NY-11 [ledger] net.deny: {s}\n", .{std.mem.trim(u8, lo[0..dn], "\n")});
    if (std.mem.indexOf(u8, lo[0..dn], "dst=2001:db8:0:0:0:0:0:1 port=9997") == null) return error.NoDenyEntry;
}

/// The one cell stream of the stack's fresh ledger.
fn onlyCell(buf: []u8) ![]const u8 {
    const d = l.open(stack.base ++ "/ledger/cells", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(d) != .SUCCESS) return error.NoCellStream;
    defer _ = l.close(@intCast(d));
    var db: [1024]u8 align(8) = undefined;
    const n = l.getdents64(@intCast(d), &db, db.len);
    if (l.errno(n) != .SUCCESS) return error.NoCellStream;
    var off: usize = 0;
    while (off < n) {
        const reclen = std.mem.readInt(u16, db[off + 16 ..][0..2], .little);
        const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&db[off + 19])), 0);
        if (name.len > 0 and std.ascii.isDigit(name[0])) return std.fmt.bufPrint(buf, "{s}", .{name});
        off += reclen;
    }
    return error.NoCellStream;
}
