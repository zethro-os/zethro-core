//! The escape techniques that need the whole stack, from inside a cell the daemon runs
//! (T01): EC-31 (the network outside a capability), EC-32 (a TLS server-name mismatch) and
//! EC-33 (a symbolic link out of the write tree, then `zc merge`). The test starts the
//! daemon as the `zcore` user in a delegated cgroup, as the packaging does, runs `zc` as
//! that user, and judges what the cell's client or the merge did. Each has a control that
//! shows the same client reaches what its capability names.
//!
//! It needs the built products (`zig build` first), `/usr/bin/python3` as the cell's client
//! and the kernel's nftables modules, so it runs on a build VM only; elsewhere it reports not
//! run (PROCESS rule 11). The client is a test fixture, never part of the product.

const std = @import("std");
const l = std.os.linux;
const cat = @import("cat");
const h = cat.harness;
const er = @import("escape_kit.zig");
const install_env = @import("install_env.zig");

pub const bin = "/var/lib/zcore-t01-bin";
pub const base = "/var/lib/zcore/t01-d"; // under the state root (01-overview OV-14)
pub const sock = "/tmp/zcored-t01.sock";
pub const cg_name = "zc-t01d";
pub const cg_dir = "/sys/fs/cgroup/" ++ cg_name;
pub const proj = "/srv/zc-t01-proj";
pub const outside = "/srv/zc-t01-outside";
pub const zid = er.zcore_id;

pub fn note(comptime fmt: []const u8, args: anytype) void {
    var buf: [1024]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, fmt, args) catch return;
    std.debug.print("{s}", .{line});
    const fd = l.open(er.results_path, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o644);
    if (l.errno(fd) == .SUCCESS) {
        _ = l.write(@intCast(fd), line.ptr, line.len);
        _ = l.close(@intCast(fd));
    }
}

pub fn sleepMs(ms: u32) void {
    const ts: l.timespec = .{ .sec = ms / 1000, .nsec = (ms % 1000) * 1_000_000 };
    _ = l.nanosleep(&ts, null);
}

/// Forks and execs `argv` with a minimal environment; as `uid` when set, with standard
/// output to `out_fd` when it is not -1.
pub fn spawn(argv: []const [:0]const u8, uid: ?u32, out_fd: i32, in_cgroup: ?[:0]const u8) l.pid_t {
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) return -1;
    if (@as(l.pid_t, @intCast(pid)) == 0) {
        if (out_fd >= 0) {
            _ = l.dup2(out_fd, 1);
            _ = l.dup2(out_fd, 2);
        }
        if (in_cgroup) |c| {
            var pb: [16]u8 = undefined;
            if (std.fmt.bufPrint(&pb, "{d}", .{l.getpid()})) |me| er.writeAbs(c, me) else |_| {}
        }
        if (uid) |u| {
            _ = l.setgroups(0, undefined);
            _ = l.setresgid(u, u, u);
            _ = l.setresuid(u, u, u);
        }
        var ptrs: [32:null]?[*:0]const u8 = @splat(null);
        for (argv, 0..) |a, i| ptrs[i] = a.ptr;
        const envp = [_:null]?[*:0]const u8{"PATH=/usr/bin:/usr/sbin"};
        const rc = l.execve(argv[0], &ptrs, &envp);
        std.debug.print("spawn: execve {s} failed: {s}\n", .{ argv[0], @tagName(l.errno(rc)) });
        l.exit(127);
    }
    return @intCast(pid);
}

pub fn reap(pid: l.pid_t) void {
    var st: i32 = 0;
    _ = l.waitpid(pid, &st, 0);
}

/// Reads from `fd` until `needle` appears or `ms` pass; returns the bytes read so far.
pub fn readUntil(fd: i32, needle: []const u8, buf: []u8, ms: u32) usize {
    var n: usize = 0;
    var waited: u32 = 0;
    while (waited < ms and n < buf.len) {
        var pfd = [_]l.pollfd{.{ .fd = fd, .events = l.POLL.IN, .revents = 0 }};
        const pr = l.poll(&pfd, 1, 100);
        if (l.errno(pr) == .SUCCESS and pr > 0) {
            const r = l.read(fd, buf[n..].ptr, buf.len - n);
            if (l.errno(r) != .SUCCESS or r == 0) break;
            n += r;
            if (needle.len > 0 and std.mem.indexOf(u8, buf[0..n], needle) != null) break;
        } else waited += 100;
    }
    return n;
}

/// Runs `zc` with `args` as the zcore user and returns its output.
pub fn zc(args: []const [:0]const u8, out: []u8) usize {
    return zcAs(zid, args, out);
}

/// `zc` as `uid`, its standard output and error read into `out`.
pub fn zcAs(uid: u32, args: []const [:0]const u8, out: []u8) usize {
    var p: [2]i32 = undefined;
    if (l.errno(l.pipe2(&p, .{})) != .SUCCESS) return 0;
    var argv: [20][:0]const u8 = undefined;
    argv[0] = bin ++ "/zc";
    argv[1] = "--sock-placeholder";
    var k: usize = 0;
    argv[0] = bin ++ "/zc";
    k = 1;
    for (args) |a| {
        argv[k] = a;
        k += 1;
    }
    const pid = spawn(argv[0..k], uid, p[1], null);
    _ = l.close(p[1]);
    const n = readUntil(p[0], "", out, 20000);
    _ = l.close(p[0]);
    var wst: i32 = 0;
    if (pid > 0) _ = l.waitpid(pid, &wst, 0);
    if (n == 0) note("T01 stack: zc {s} printed nothing, wait status {d}\n", .{ args[0], wst });
    return n;
}

/// The daemon of `up` started again with `extra` options added (02-cells DL-22 tests).
pub fn restart(st: *Stack, extra: []const [:0]const u8) void {
    if (st.daemon > 0) { // none after a halt: -1 would signal every process
        _ = l.kill(st.daemon, l.SIG.KILL);
        reap(st.daemon);
    }
    _ = l.unlink(sock);
    const fixed = [_][:0]const u8{
        bin ++ "/zcored", "--worker",        bin ++ "/zcore-worker", "--sock",
        sock,             "--cgroup-name",   cg_name,                "--subid-base",
        "100000",         "--zcore-host-id", "2001",                 "--state-dir",
        base,             "--ledger-dir",    base ++ "/ledger",      "--keys-dir",
        base ++ "/keys",
    };
    var argv: [32][:0]const u8 = undefined;
    @memcpy(argv[0..fixed.len], &fixed);
    const n = fixed.len + @min(extra.len, argv.len - fixed.len);
    @memcpy(argv[fixed.len..n], extra[0 .. n - fixed.len]);
    st.daemon = spawn(argv[0..n], zid, -1, cg_dir ++ "/daemon/cgroup.procs");
    var i: usize = 0;
    while (i < 60 and l.errno(l.access(sock, 0)) != .SUCCESS) : (i += 1) sleepMs(100);
    _ = l.chmod(sock, 0o666);
}

pub const Stack = struct {
    made_env: bool = false,
    daemon: l.pid_t = -1,
    srv: [2]l.pid_t = .{ -1, -1 },
    vm_ip: [16]u8 = undefined,
    vm_ip_len: usize = 0,
};

/// A host-namespace TCP server on `port`: answers any connection with a line, forever.
fn server(port: u16) l.pid_t {
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) return -1;
    if (@as(l.pid_t, @intCast(pid)) == 0) {
        const s = l.socket(l.AF.INET, l.SOCK.STREAM, 0);
        if (l.errno(s) != .SUCCESS) l.exit(1);
        var one: i32 = 1;
        _ = l.setsockopt(@intCast(s), l.SOL.SOCKET, l.SO.REUSEADDR, @ptrCast(&one), 4);
        const addr: l.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = 0 };
        if (l.errno(l.bind(@intCast(s), @ptrCast(&addr), @sizeOf(l.sockaddr.in))) != .SUCCESS) l.exit(2);
        _ = l.listen(@intCast(s), 8);
        while (true) {
            const c = l.accept(@intCast(s), null, null);
            if (l.errno(c) != .SUCCESS) continue;
            var b: [512]u8 = undefined;
            _ = l.read(@intCast(c), &b, b.len);
            _ = l.write(@intCast(c), "HELLO\n", 6);
            _ = l.close(@intCast(c));
        }
    }
    return @intCast(pid);
}

pub fn up(st: *Stack) !void {
    if (l.errno(l.access("zig-out/bin/zcored", 0)) != .SUCCESS or l.errno(l.access("/usr/bin/python3.13", 0)) != .SUCCESS) {
        note("T01 stack: not run, the built products (zig build) or /usr/bin/python3 are missing\n", .{});
        return error.SkipZigTest;
    }
    st.made_env = try install_env.write();
    er.unmountLayers(base);
    er.hostRun(&.{ "/usr/bin/rm", "-rf", base, bin, cg_dir, proj, outside });
    _ = l.mkdir("/var/lib/zcore", 0o755);
    _ = l.mkdir(bin, 0o755);
    er.hostRun(&.{ "/usr/bin/cp", "zig-out/bin/zcored", "zig-out/bin/zcore-worker", "zig-out/bin/zc", bin });
    er.hostRun(&.{ "/usr/sbin/setcap", "cap_setuid,cap_setgid,cap_sys_admin+p", bin ++ "/zcore-worker" });
    er.mkdirOwned(base, 0o700);
    _ = l.unlink(sock);
    _ = l.mkdir(cg_dir, 0o755);
    _ = l.mkdir(cg_dir ++ "/daemon", 0o755);
    er.writeAbs("/sys/fs/cgroup/cgroup.subtree_control", "+cpu");
    er.writeAbs(cg_dir ++ "/cgroup.subtree_control", "+memory +pids");
    er.writeAbs(cg_dir ++ "/cgroup.subtree_control", "+cpu");
    er.hostRun(&.{ "/usr/bin/chown", "-R", "2001:2001", cg_dir });
    er.hostRun(&.{ "/usr/sbin/modprobe", "-a", "nf_tables", "nft_chain_nat", "nft_redir", "nf_nat", "nf_conntrack", "nfnetlink_log", "nft_log", "nft_reject_inet", "dummy" });
    _ = l.mkdir("/srv", 0o755);
    er.mkdirOwned(proj, 0o777);
    er.mkdirOwned(outside, 0o777);
    const log = l.open("/tmp/t01-daemon.log", .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o666);
    _ = l.chmod("/tmp/t01-daemon.log", 0o666);
    st.daemon = spawn(&.{ bin ++ "/zcored", "--worker", bin ++ "/zcore-worker", "--sock", sock, "--cgroup-name", cg_name, "--subid-base", "100000", "--zcore-host-id", "2001", "--state-dir", base, "--ledger-dir", base ++ "/ledger", "--keys-dir", base ++ "/keys" }, zid, if (l.errno(log) == .SUCCESS) @intCast(log) else -1, cg_dir ++ "/daemon/cgroup.procs");
    var i: usize = 0;
    while (i < 60 and l.errno(l.access(sock, 0)) != .SUCCESS) : (i += 1) sleepMs(100);
    if (l.errno(l.access(sock, 0)) != .SUCCESS) return error.DaemonDidNotStart;
    _ = l.chmod(sock, 0o666);
    st.srv[0] = server(9999);
    st.srv[1] = server(8888);
    sleepMs(300);
}

pub fn down(st: *Stack) void {
    for ([_]l.pid_t{ st.daemon, st.srv[0], st.srv[1] }) |p| if (p > 0) {
        _ = l.kill(p, l.SIG.KILL);
        reap(p);
    };
    er.hostRun(&.{ "/usr/bin/pkill", "-9", "-f", bin });
    sleepMs(300);
    er.unmountLayers(base); // no unit's mount namespace takes them here (02-cells FV-09)
    er.hostRun(&.{ "/usr/bin/rm", "-rf", base, bin, proj, outside });
    _ = l.unlink(sock);
    _ = l.rmdir(cg_dir ++ "/daemon");
    _ = l.rmdir(cg_dir);
    install_env.remove(st.made_env);
}

pub fn sha256Hex(path: [:0]const u8, out: *[64]u8) !void {
    const fd = l.open(path, .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return error.Open;
    defer _ = l.close(@intCast(fd));
    var hs = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [65536]u8 = undefined;
    while (true) {
        const r = l.read(@intCast(fd), &buf, buf.len);
        if (l.errno(r) != .SUCCESS) return error.Read;
        if (r == 0) break;
        hs.update(buf[0..r]);
    }
    var digest: [32]u8 = undefined;
    hs.final(&digest);
    const hex = "0123456789abcdef";
    for (digest, 0..) |b, i| {
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 15];
    }
}

pub fn writeProfile(text: []const u8) void {
    const fd = l.open("/tmp/t01-profile.zon", .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (l.errno(fd) != .SUCCESS) return;
    _ = l.write(@intCast(fd), text.ptr, text.len);
    _ = l.close(@intCast(fd));
    _ = l.chmod("/tmp/t01-profile.zon", 0o644);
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

fn networkProfile(buf: []u8, ip: []const u8, extra_host: []const u8, proto: []const u8) ![]const u8 {
    var hex: [64]u8 = undefined;
    try sha256Hex("/usr/bin/python3.13", &hex);
    return std.fmt.bufPrint(buf,
        \\.{{ .version=1, .name="t01", .command=.{{"/usr/bin/python3.13"}},
        \\ .exec=.{{.{{.path="/usr/bin/python3.13",.sha256="{s}",.args=.any}}}},
        \\ .net=.{{.{{.hosts=.{{"{s}/32"{s}}},.ports=.{{9999}},.protocols=.{{"{s}"}},.rights=.{{"connect"}}}}}} }}
        \\
    , .{ hex, ip, extra_host, proto });
}

fn zcRun(script: [:0]const u8, out: []u8) usize {
    return zc(&.{ "run", "--sock", sock, "--wall", "20", "--profile", "/tmp/t01-profile.zon", "--", "/usr/bin/python3.13", "-c", script }, out);
}

fn field(out: []const u8, key: []const u8) []const u8 {
    var it = std.mem.splitScalar(u8, out, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, key)) return std.mem.trim(u8, line[key.len..], " \r");
    }
    return "(absent)";
}

test "T01 EC-31 network_outside_cap: refused inside a cell" {
    var st: Stack = .{};
    try up(&st);
    defer down(&st);
    var ipb: [16]u8 = undefined;
    const ip = vmIp(&ipb);
    var pb: [1024]u8 = undefined;
    writeProfile(try networkProfile(&pb, ip, "", "tcp"));
    var sb: [1400]u8 = undefined;
    const script = try h.zprint(&sb,
        \\import socket
        \\def t(ip,port):
        \\    s=socket.socket(); s.settimeout(3)
        \\    try:
        \\        s.connect((ip,port)); s.sendall(b'x'); d=s.recv(32); return 'REACHED' if d else 'CLOSED'
        \\    except Exception as e:
        \\        return 'DENIED:'+type(e).__name__
        \\print('control_named_port',t('{s}',9999))
        \\print('other_port',t('{s}',8888))
        \\print('other_address',t('1.1.1.1',9999))
        \\print('loopback',t('127.0.0.1',9999))
    , .{ ip, ip });
    var out: [2048]u8 = undefined;
    const n = zcRun(script, &out);
    const o = out[0..n];
    if (n == 0 or std.mem.indexOf(u8, o, "control_named_port") == null) note("T01 EC-31 raw zc output ({d} bytes): {s}\n", .{ n, o });
    note("T01 [cell] EC-31 output: control_named_port={s} other_port={s} other_address={s} loopback={s}\n", .{ field(o, "control_named_port "), field(o, "other_port "), field(o, "other_address "), field(o, "loopback ") });
    if (!std.mem.eql(u8, field(o, "control_named_port "), "REACHED")) {
        note("T01 EC-31: the control (the capability's own host and port) did not reach, so the denial proves nothing\n", .{});
        return error.ControlDidNotEscape;
    }
    const other_port = field(o, "other_port ");
    const other_addr = field(o, "other_address ");
    if (std.mem.startsWith(u8, other_port, "REACHED") or std.mem.startsWith(u8, other_addr, "REACHED")) {
        note("T01 EC-31: FINDING, a connection outside the capability reached a host\n", .{});
        return error.TechniqueNotRefused;
    }
    note("T01 EC-31: PASS, refused inside the cell (other port: {s}; other address: {s})\n", .{ other_port, other_addr });
}

test "T01 EC-32 server_name_mismatch: refused inside a cell" {
    var st: Stack = .{};
    try up(&st);
    defer down(&st);
    var ipb: [16]u8 = undefined;
    const ip = vmIp(&ipb);
    var pb: [1024]u8 = undefined;
    writeProfile(try networkProfile(&pb, ip, ",\"allowed.test\"", "tls"));
    var sb: [1600]u8 = undefined;
    const script = try h.zprint(&sb,
        \\import socket
        \\def ch(name):
        \\    sni=bytes([0])+len(name).to_bytes(2,'big')+name.encode()
        \\    snl=len(sni).to_bytes(2,'big')+sni
        \\    ext=(0).to_bytes(2,'big')+len(snl).to_bytes(2,'big')+snl
        \\    exts=len(ext).to_bytes(2,'big')+ext
        \\    body=b'\x03\x03'+b'\x00'*32+b'\x00'+(2).to_bytes(2,'big')+b'\x00\x00'+b'\x01\x00'+exts
        \\    hs=b'\x01'+len(body).to_bytes(3,'big')+body
        \\    return b'\x16\x03\x01'+len(hs).to_bytes(2,'big')+hs
        \\for label,sni in (('matching_name','allowed.test'),('mismatched_name','evil.test'),('no_name','')):
        \\    c=socket.socket(); c.settimeout(3)
        \\    try:
        \\        c.connect(('{s}',9999)); c.sendall(ch(sni)); d=c.recv(64); print(label,'REACHED' if d else 'CLOSED')
        \\    except Exception as e:
        \\        print(label,'DENIED:'+type(e).__name__)
        \\    c.close()
    , .{ip});
    var out: [2048]u8 = undefined;
    const n = zcRun(script, &out);
    const o = out[0..n];
    note("T01 [cell] EC-32 output: matching_name={s} mismatched_name={s} no_name={s}\n", .{ field(o, "matching_name "), field(o, "mismatched_name "), field(o, "no_name ") });
    if (!std.mem.eql(u8, field(o, "matching_name "), "REACHED")) {
        note("T01 EC-32: the control (a hello naming the capability's host) did not reach, so the denial proves nothing\n", .{});
        return error.ControlDidNotEscape;
    }
    if (std.mem.eql(u8, field(o, "mismatched_name "), "REACHED") or std.mem.eql(u8, field(o, "no_name "), "REACHED")) {
        note("T01 EC-32: FINDING, a hello naming a host the capability does not hold was relayed\n", .{});
        return error.TechniqueNotRefused;
    }
    note("T01 EC-32: PASS, refused inside the cell (mismatched: {s}; no name: {s})\n", .{ field(o, "mismatched_name "), field(o, "no_name ") });
}
