//! The relay's resolver answers an AAAA query without a slow host lookup (06-network NR-06),
//! from inside a cell the daemon runs. The name is in the host's `/etc/hosts` with an IPv4
//! address only, and the host's DNS server never answers: a separate IPv6 lookup of the name
//! would fall through `/etc/hosts` to that server and wait for its timeout. Both are bound over
//! the VM's own files for the test and unbound after it; the stack is `escape_stack.zig`'s.
//!
//! It needs the built products, python and the nftables modules, so it runs on a build VM only
//! (`zig build held`); elsewhere it reports not run (PROCESS rule 11).

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const note = stack.note;
const er = @import("escape_kit.zig");

/// The test's files, in a directory only root can write.
const dir = "/var/lib/zcore-nr06";
const resolv = dir ++ "/resolv.conf";
const hosts = dir ++ "/hosts";

fn writeFile(path: [:0]const u8, data: []const u8) !void {
    const fd = l.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true }, 0o644);
    if (l.errno(fd) != .SUCCESS) return error.NoFixture;
    defer _ = l.close(@intCast(fd));
    if (l.write(@intCast(fd), data.ptr, data.len) != data.len) return error.NoFixture;
}

fn vmIp(buf: []u8) []const u8 {
    const s = l.socket(l.AF.INET, l.SOCK.DGRAM, 0);
    if (l.errno(s) != .SUCCESS) return "";
    defer _ = l.close(@intCast(s));
    const dst: l.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, 9), .addr = std.mem.nativeToBig(u32, 0x01010101) };
    if (l.errno(l.connect(@intCast(s), @ptrCast(&dst), @sizeOf(l.sockaddr.in))) != .SUCCESS) return "";
    var me: l.sockaddr.in = undefined;
    var len: u32 = @sizeOf(l.sockaddr.in);
    if (l.errno(l.getsockname(@intCast(s), @ptrCast(&me), &len)) != .SUCCESS) return "";
    const a: [4]u8 = @bitCast(me.addr);
    return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ a[0], a[1], a[2], a[3] }) catch "";
}

/// Removes every bind of an earlier run left in place, then the test's files.
fn unbind() void {
    for ([_][:0]const u8{ "/etc/hosts", "/etc/resolv.conf" }) |path| {
        var i: usize = 0;
        while (i < 8 and l.errno(l.umount2(path, 0)) == .SUCCESS) : (i += 1) {}
    }
    er.hostRun(&.{ "/usr/bin/rm", "-rf", dir });
}

/// Binds over the host's own a resolver configuration whose server never answers, and the
/// host's hosts file with `aaaa.test` added by IPv4 only; `unbind` undoes it.
fn bindNames(ip: []const u8) !void {
    unbind();
    if (l.errno(l.mkdir(dir, 0o700)) != .SUCCESS) return error.NoFixture;
    try writeFile(resolv, "nameserver 192.0.2.53\noptions timeout:3 attempts:1\n");
    var hb: [8192]u8 = undefined;
    var n: usize = 0;
    const fd = l.open("/etc/hosts", .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) == .SUCCESS) {
        const r = l.read(@intCast(fd), &hb, hb.len - 64);
        if (l.errno(r) == .SUCCESS) n = r;
        _ = l.close(@intCast(fd));
    }
    const line = std.fmt.bufPrint(hb[n..], "\n{s} aaaa.test\n", .{ip}) catch return error.NoFixture;
    try writeFile(hosts, hb[0 .. n + line.len]);
    if (l.errno(l.mount(resolv, "/etc/resolv.conf", null, l.MS.BIND, 0)) != .SUCCESS) return error.NoBind;
    if (l.errno(l.mount(hosts, "/etc/hosts", null, l.MS.BIND, 0)) != .SUCCESS) return error.NoBind;
}

/// The control: the host's own lookup of the name for IPv6 alone, its milliseconds. It must be
/// slow, or the server is not silent and the test proves nothing.
const host_py =
    \\import socket,time
    \\t0=time.time()
    \\try: socket.getaddrinfo('aaaa.test',None,socket.AF_INET6)
    \\except Exception: pass
    \\print('HOST6',int((time.time()-t0)*1000),flush=True)
;

fn hostLookupMs() u32 {
    var p: [2]i32 = undefined;
    if (l.errno(l.pipe2(&p, .{})) != .SUCCESS) return 0;
    const pid = stack.spawn(&.{ "/usr/bin/python3.13", "-c", host_py }, null, p[1], null);
    _ = l.close(p[1]);
    defer _ = l.close(p[0]);
    if (pid <= 0) return 0;
    var b: [128]u8 = undefined;
    const n = stack.readUntil(p[0], "\n", &b, 20000);
    stack.reap(pid);
    const f = field(b[0..n], "HOST6 ");
    return std.fmt.parseInt(u32, f, 10) catch 0;
}

const client_py =
    \\import socket,struct,time
    \\def q(t):
    \\    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(8)
    \\    name=b''.join(bytes([len(p)])+p.encode() for p in 'aaaa.test'.split('.'))+b'\x00'
    \\    pkt=struct.pack('>HHHHHH',0x1234,0x0100,1,0,0,0)+name+struct.pack('>HH',t,1)
    \\    t0=time.time(); s.sendto(pkt,('127.0.0.53',53))
    \\    try:
    \\        d=s.recv(512); r='rcode=%d,answers=%d'%(d[3]&15,struct.unpack('>H',d[6:8])[0])
    \\    except Exception: r='TIMEOUT'
    \\    return r,int((time.time()-t0)*1000)
    \\for name,t in (('AAAA',28),('A',1)):
    \\    r,ms=q(t); print(name,r,ms)
    \\t0=time.time()
    \\try:
    \\    ip=socket.getaddrinfo('aaaa.test',9999,socket.AF_UNSPEC,socket.SOCK_STREAM)[0][4][0]
    \\    c=socket.create_connection((ip,9999),timeout=3); c.sendall(b'x')
    \\    print('CONNECT','REACHED' if c.recv(16) else 'CLOSED',int((time.time()-t0)*1000))
    \\except Exception as e: print('CONNECT','ERR:'+type(e).__name__,int((time.time()-t0)*1000))
;

fn field(out: []const u8, key: []const u8) []const u8 {
    var it = std.mem.splitScalar(u8, out, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, key)) return std.mem.trim(u8, line[key.len..], " \r");
    }
    return "(absent)";
}

/// The milliseconds at the end of a `<result> <ms>` field.
fn ms(f: []const u8) u32 {
    const sp = std.mem.lastIndexOfScalar(u8, f, ' ') orelse return std.math.maxInt(u32);
    return std.fmt.parseInt(u32, f[sp + 1 ..], 10) catch std.math.maxInt(u32);
}

test "NR-06 an AAAA query is answered without a slow host lookup, from inside a cell" {
    if (l.getuid() != 0 or l.errno(l.access("zig-out/bin/zcored", 0)) != .SUCCESS) {
        note("NR-06: not run, it needs root and the built products (zig build)\n", .{});
        return error.SkipZigTest;
    }
    var ipb: [16]u8 = undefined;
    const ip = vmIp(&ipb);
    if (ip.len == 0) return error.NoVmIp;
    defer unbind();
    try bindNames(ip);
    const host6 = hostLookupMs();
    note("NR-06 [host] an IPv6-only lookup of aaaa.test took {d} ms\n", .{host6});
    if (host6 < 2000) return error.ServerNotSilent;
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    var hex: [64]u8 = undefined;
    try stack.sha256Hex("/usr/bin/python3.13", &hex);
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try std.fmt.bufPrint(&pb,
        \\.{{ .version=1, .name="nr06", .command=.{{"/usr/bin/python3.13"}},
        \\ .exec=.{{.{{.path="/usr/bin/python3.13",.sha256="{s}",.args=.any}}}},
        \\ .net=.{{.{{.hosts=.{{"aaaa.test"}},.ports=.{{9999}},.protocols=.{{"tcp"}},.rights=.{{"connect"}}}}}} }}
        \\
    , .{hex}));
    var out: [2048]u8 = undefined;
    const n = stack.zc(&.{ "run", "--sock", stack.sock, "--wall", "40", "--profile", "/tmp/t01-profile.zon", "--", "/usr/bin/python3.13", "-c", client_py }, &out);
    const o = out[0..n];
    const aaaa = field(o, "AAAA ");
    const a = field(o, "A ");
    const conn = field(o, "CONNECT ");
    note("NR-06 [cell] AAAA={s} A={s} CONNECT={s}\n", .{ aaaa, a, conn });
    if (!std.mem.startsWith(u8, a, "rcode=0,answers=1 ") or !std.mem.startsWith(u8, conn, "REACHED")) return error.ControlDidNotResolve;
    // NOERROR with no address, at once: the host's DNS server was never asked.
    if (!std.mem.startsWith(u8, aaaa, "rcode=0,answers=0 ") or ms(aaaa) >= 1000) return error.SlowAaaa;
    note("NR-06: PASS, AAAA answered in {d} ms, A in {d} ms, the name reached\n", .{ ms(aaaa), ms(a) });
}
