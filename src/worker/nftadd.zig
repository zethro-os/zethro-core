//! The `nftadd` worker mode (06-network NR-02): adds resolved addresses to a cell's nftables set
//! so the cell's `redir` chain redirects a later connection to that address to the relay. The
//! capless relay in the host namespace cannot edit the cell's table, so the daemon runs this
//! short-lived worker (which holds the file capabilities to enter the cell's namespaces) when the
//! relay reports a resolution. Invoked as `zcore-worker nftadd <index> <ttl> <addr>...` with the
//! cell's user and net namespace handles on descriptors 3 and 4:
//! it enters the cell's user and network namespaces (not its mount namespace -- it keeps the host
//! filesystem, so it writes no file) and runs `/usr/sbin/nft add element ...` with an argument
//! vector (no `libnftables`, D-12; no shell, LG-03). The addresses are daemon/relay-formatted IP
//! text, never a cell string (SC-05); the TTL bounds the entry (NF-01).

const std = @import("std");
const l = std.os.linux;
const linux = @import("linux");

pub const Error = error{ BadArg, Ns, Nft };

const nft_path = "/usr/sbin/nft";

const ns_user_fd: l.fd_t = 3;
const ns_net_fd: l.fd_t = 4;

pub fn run(args: []const [:0]const u8) Error!void {
    if (args.len < 4) return error.BadArg; // nftadd <index> <ttl> <addr>...; ns handles on fd 3, 4
    const index = std.fmt.parseInt(u32, args[2], 10) catch return error.BadArg;
    // Clamp the TTL to NF-01's 60..3600 s at this trust boundary, so a future resolver that sends a
    // real DNS TTL (0 or very large) cannot set an element timeout outside the allowed range.
    const ttl = std.math.clamp(std.fmt.parseInt(u32, args[3], 10) catch return error.BadArg, 60, 3600);
    const addrs = args[4..];
    // The daemon passes the cell's user and net namespace handles (captured at cell start) on
    // descriptors 3 and 4, so no mid-run `/proc/<pid>/ns` open is needed. Raise CAP_SYS_ADMIN
    // (held permitted from the file caps) to enter the user namespace; inside it the worker is the
    // cell's root and so holds CAP_NET_ADMIN for `nft`.
    linux.raiseEffective(linux.cap_sys_admin) catch return error.Ns;
    linux.enterFds(ns_user_fd, ns_net_fd) catch return error.Ns;
    try addFamily(index, ttl, addrs, false); // IPv4
    try addFamily(index, ttl, addrs, true); // IPv6
}

/// Runs `nft add element inet zcore c<index>v4|v6 { <addr> timeout <ttl>s, ... }` for the addresses
/// of one family (classified by whether the text holds a `:`); a no-op if the family is empty.
fn addFamily(index: u32, ttl: u32, addrs: []const [:0]const u8, v6: bool) Error!void {
    var ebuf: [4096]u8 = undefined;
    var off: usize = 0;
    var any = false;
    for (addrs) |a| {
        if ((std.mem.indexOfScalar(u8, a, ':') != null) != v6) continue;
        const sep = if (any) ", " else "";
        off += (std.fmt.bufPrint(ebuf[off..], "{s}{s} timeout {d}s", .{ sep, a, ttl }) catch return error.BadArg).len;
        any = true;
    }
    if (!any) return;
    var setbuf: [24]u8 = undefined;
    const set = std.fmt.bufPrintSentinel(&setbuf, "c{d}{s}", .{ index, if (v6) "v6" else "v4" }, 0) catch return error.BadArg;
    var brbuf: [4096]u8 = undefined;
    const braces = std.fmt.bufPrintSentinel(&brbuf, "{{ {s} }}", .{ebuf[0..off]}, 0) catch return error.BadArg;
    const argv = [_:null]?[*:0]const u8{ nft_path, "add", "element", "inet", "zcore", set.ptr, braces.ptr };
    const envp = [_:null]?[*:0]const u8{};
    const fr = l.fork();
    if (l.errno(fr) != .SUCCESS) return error.Nft;
    if (@as(l.pid_t, @intCast(fr)) == 0) {
        _ = l.execve(nft_path, &argv, &envp);
        l.exit(127);
    }
    const child: l.pid_t = @intCast(fr);
    var st: i32 = 0;
    while (l.errno(l.waitpid(child, &st, 0)) == .INTR) {}
    const s: u32 = @bitCast(st);
    if (!l.W.IFEXITED(s) or l.W.EXITSTATUS(s) != 0) return error.Nft;
}
