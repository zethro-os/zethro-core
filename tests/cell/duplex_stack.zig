//! `http-tls` keep-alive and full duplex (06-network NY-09), from inside a cell the daemon runs.
//! A host HTTPS server (a test CA in the host store, a certificate for `duplex.test`) counts the
//! requests of each TLS connection and says whether the proxy header arrived, never echoing it.
//! The cell's client sends two requests on one connection, then a request whose body it finishes
//! only after the first part of the response has arrived. The stack is `escape_stack.zig`'s, with
//! its own secret store for the proxy secret.
//!
//! It needs the built products, python, openssl and the nftables modules, so it runs on a build
//! VM only (`zig build held`); elsewhere it reports not run (PROCESS rule 11). The server and the
//! client are test fixtures, never part of the product.

const std = @import("std");
const l = std.os.linux;
const cat = @import("cat");
const h = cat.harness;
const er = @import("escape_kit.zig");
const stack = @import("escape_stack.zig");
const note = stack.note;

const dir = "/var/lib/zcore-duplex";
const secrets = stack.base ++ "/secrets";
const ca_store = "/usr/local/share/ca-certificates/zc-duplex-ca.crt";
const value = "Bearer duplex-0123456789";

fn writeFile(path: [:0]const u8, data: []const u8, mode: u32) void {
    const fd = l.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, mode);
    if (l.errno(fd) != .SUCCESS) return;
    _ = l.write(@intCast(fd), data.ptr, data.len);
    _ = l.close(@intCast(fd));
}

/// Runs a host command with its output discarded: the test's standard output is the build
/// runner's channel, and `update-ca-certificates` prints to it.
fn quiet(argv: []const [:0]const u8) void {
    const null_fd = l.open("/dev/null", .{ .ACCMODE = .WRONLY }, 0);
    if (l.errno(null_fd) != .SUCCESS) return;
    defer _ = l.close(@intCast(null_fd));
    const pid = stack.spawn(argv, null, @intCast(null_fd), null);
    if (pid > 0) stack.reap(pid);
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

/// The test CA and the server certificate, the CA in the host store, `duplex.test` in
/// `/etc/hosts`; `undo` removes them.
fn fixtures(ip: []const u8) void {
    er.hostRun(&.{ "/usr/bin/rm", "-rf", dir });
    _ = l.mkdir(dir, 0o700);
    writeFile(dir ++ "/ext", "subjectAltName=DNS:duplex.test\n", 0o600);
    quiet(&.{ "/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", dir ++ "/ca.key", "-out", dir ++ "/ca.crt", "-days", "2", "-subj", "/CN=zc-duplex-ca" });
    quiet(&.{ "/usr/bin/openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", dir ++ "/srv.key", "-out", dir ++ "/srv.csr", "-subj", "/CN=duplex.test" });
    quiet(&.{ "/usr/bin/openssl", "x509", "-req", "-in", dir ++ "/srv.csr", "-CA", dir ++ "/ca.crt", "-CAkey", dir ++ "/ca.key", "-CAcreateserial", "-out", dir ++ "/srv.crt", "-days", "2", "-extfile", dir ++ "/ext" });
    er.hostRun(&.{ "/usr/bin/cp", dir ++ "/ca.crt", ca_store });
    quiet(&.{"/usr/sbin/update-ca-certificates"});
    var lb: [64]u8 = undefined;
    const line = std.fmt.bufPrint(&lb, "{s} duplex.test\n", .{ip}) catch return;
    const fd = l.open("/etc/hosts", .{ .ACCMODE = .WRONLY, .APPEND = true }, 0);
    if (l.errno(fd) != .SUCCESS) return;
    _ = l.write(@intCast(fd), line.ptr, line.len);
    _ = l.close(@intCast(fd));
}

fn undo() void {
    er.hostRun(&.{ "/usr/bin/sed", "-i", "/ duplex.test$/d", "/etc/hosts" });
    _ = l.unlink(ca_store);
    quiet(&.{ "/usr/sbin/update-ca-certificates", "--fresh" });
    er.hostRun(&.{ "/usr/bin/rm", "-rf", dir });
}

const server_py =
    \\import ssl,socket,threading
    \\ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain('/var/lib/zcore-duplex/srv.crt','/var/lib/zcore-duplex/srv.key')
    \\s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',9443)); s.listen(8)
    \\def head(f):
    \\    lines=[]
    \\    while True:
    \\        ln=f.readline()
    \\        if not ln: return None
    \\        if ln in (b'\r\n',b'\n'): return lines
    \\        lines.append(ln.decode().strip())
    \\def serve(c):
    \\    f=c.makefile('rb'); n=0
    \\    while True:
    \\        h=head(f)
    \\        if h is None: return
    \\        n+=1
    \\        hd={k.strip().lower():v.strip() for k,v in (x.split(':',1) for x in h[1:])}
    \\        auth='present' if hd.get('authorization')=='Bearer duplex-0123456789' else 'absent'
    \\        if h[0].startswith('POST /duplex'):
    \\            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nEARLY')
    \\            f.read(int(hd.get('content-length','0')))
    \\            c.sendall(b'LATE!')
    \\        else:
    \\            b=('n=%d auth=%s'%(n,auth)).encode()
    \\            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n'%len(b)+b)
    \\while True:
    \\    c,_=s.accept()
    \\    try: c=ctx.wrap_socket(c,server_side=True)
    \\    except Exception: continue
    \\    threading.Thread(target=serve,args=(c,),daemon=True).start()
;

const client_py =
    \\import socket
    \\try:
    \\    ip=socket.gethostbyname('duplex.test')
    \\    c=socket.create_connection((ip,9443),timeout=10); f=c.makefile('rb')
    \\    def resp_head():
    \\        f.readline(); hd={}
    \\        while True:
    \\            ln=f.readline()
    \\            if ln in (b'\r\n',b''): return hd
    \\            k,v=ln.decode().split(':',1); hd[k.strip().lower()]=v.strip()
    \\    for p in ('one','two'):
    \\        c.sendall(('GET /%s HTTP/1.1\r\nHost: duplex.test\r\n\r\n'%p).encode())
    \\        hd=resp_head(); b=f.read(int(hd.get('content-length','0'))).decode()
    \\        print('REQ_'+p, b.replace(' ','_'), 'VALUE_SEEN' if 'duplex-0123' in b else 'VALUE_ABSENT')
    \\    c.sendall(b'POST /duplex HTTP/1.1\r\nHost: duplex.test\r\nContent-Length: 10\r\n\r\nfirst')
    \\    resp_head(); print('EARLY', f.read(5).decode())
    \\    c.sendall(b'_last'); print('LATE', f.read(5).decode())
    \\except Exception as e:
    \\    print('CLIENT_ERROR', type(e).__name__)
;

fn field(out: []const u8, key: []const u8) []const u8 {
    var it = std.mem.splitScalar(u8, out, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, key)) return std.mem.trim(u8, line[key.len..], " \r");
    }
    return "(absent)";
}

test "NY-09 http-tls keep-alive and full duplex from inside a cell" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    var ipb: [16]u8 = undefined;
    const ip = vmIp(&ipb);
    fixtures(ip);
    defer undo();
    // The proxy secret, in a secret store only the daemon's user reads (SE-01), and a daemon
    // that names it: the stack's daemon is replaced by one with `--secrets-dir`.
    er.mkdirOwned(secrets, 0o700);
    writeFile(secrets ++ "/duplex-token", value, 0o600);
    _ = l.chown(secrets ++ "/duplex-token", er.zcore_id, er.zcore_id);
    _ = l.kill(st.daemon, l.SIG.KILL);
    stack.reap(st.daemon);
    _ = l.unlink(stack.sock);
    st.daemon = stack.spawn(&.{ stack.bin ++ "/zcored", "--worker", stack.bin ++ "/zcore-worker", "--sock", stack.sock, "--cgroup-name", stack.cg_name, "--subid-base", "100000", "--zcore-host-id", "2001", "--state-dir", stack.base, "--ledger-dir", stack.base ++ "/ledger", "--keys-dir", stack.base ++ "/keys", "--secrets-dir", secrets }, stack.zid, -1, stack.cg_dir ++ "/daemon/cgroup.procs");
    var i: usize = 0;
    while (i < 60 and l.errno(l.access(stack.sock, 0)) != .SUCCESS) : (i += 1) stack.sleepMs(100);
    _ = l.chmod(stack.sock, 0o666);
    var p: [2]i32 = undefined;
    _ = l.pipe2(&p, .{});
    const srv = stack.spawn(&.{ "/usr/bin/python3.13", "-c", server_py }, null, p[1], null);
    _ = l.close(p[1]);
    defer {
        _ = l.kill(srv, l.SIG.KILL);
        stack.reap(srv);
        _ = l.close(p[0]);
    }
    stack.sleepMs(500);

    var hex: [64]u8 = undefined;
    try stack.sha256Hex("/usr/bin/python3.13", &hex);
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try std.fmt.bufPrint(&pb,
        \\.{{ .version=1, .name="duplex", .command=.{{"/usr/bin/python3.13"}},
        \\ .exec=.{{.{{.path="/usr/bin/python3.13",.sha256="{s}",.args=.any}}}},
        \\ .net=.{{.{{.hosts=.{{"duplex.test"}},.ports=.{{9443}},.protocols=.{{"http-tls"}},.rights=.{{"connect"}}}}}},
        \\ .secrets=.{{.{{.name="duplex-token",.rights=.{{.proxy}},.host="duplex.test",.header="authorization"}}}} }}
        \\
    , .{hex}));
    var out: [2048]u8 = undefined;
    const n = stack.zc(&.{ "run", "--sock", stack.sock, "--wall", "30", "--profile", "/tmp/t01-profile.zon", "--", "/usr/bin/python3.13", "-c", client_py }, &out);
    const o = out[0..n];
    note("NY-09 [cell] REQ_one={s} REQ_two={s} EARLY={s} LATE={s} error={s}\n", .{ field(o, "REQ_one "), field(o, "REQ_two "), field(o, "EARLY "), field(o, "LATE "), field(o, "CLIENT_ERROR ") });
    if (n == 0 or std.mem.indexOf(u8, o, "REQ_one") == null) note("NY-09 raw zc output ({d} bytes): {s}\n", .{ n, o });
    if (std.mem.indexOf(u8, o, "duplex-0123") != null) return error.SecretReachedTheCell;
    // Both requests on one TLS session (n=1, n=2), each with the proxy header.
    if (!std.mem.eql(u8, field(o, "REQ_one "), "n=1_auth=present VALUE_ABSENT")) return error.FirstRequest;
    if (!std.mem.eql(u8, field(o, "REQ_two "), "n=2_auth=present VALUE_ABSENT")) return error.KeepAlive;
    // The first part of the response arrived while the request body was unfinished.
    if (!std.mem.eql(u8, field(o, "EARLY "), "EARLY") or !std.mem.eql(u8, field(o, "LATE "), "LATE!")) return error.FullDuplex;
    note("NY-09: PASS, two requests on one session with the proxy header, the response relayed while the request was unfinished\n", .{});
}
