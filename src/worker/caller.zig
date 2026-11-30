//! Who may start the worker and what it takes from its caller (01-overview OV-02, OV-03,
//! OV-14, 02-cells CB-06): only the daemon's user, in every mode; the identities it maps only
//! as the root-owned environment file of the package names them; state only under the state
//! root. Nothing of this comes from a build specification or an argument vector.

const std = @import("std");
const abi = @import("abi");
const l = std.os.linux;

pub const Install = abi.install.Install;
pub const parse = abi.install.parse;

pub const Error = error{ NoInstall, NotDaemon, Mismatch, OutsideState, Usage };

/// The installed identities. The file must be a regular file of root's that neither its group
/// nor others may write, opened without following a link.
pub fn install() Error!Install {
    const how: l.O = .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true };
    const rc = l.open(abi.install.env_path, how, 0);
    if (l.errno(rc) != .SUCCESS) return error.NoInstall;
    const fd: l.fd_t = @intCast(rc);
    defer _ = l.close(fd);
    var st: l.Statx = undefined;
    const mask: l.STATX = .{ .TYPE = true, .MODE = true, .UID = true };
    if (l.errno(l.statx(fd, "", l.AT.EMPTY_PATH, mask, &st)) != .SUCCESS) return error.NoInstall;
    if (!l.S.ISREG(st.mode) or st.uid != 0 or st.mode & 0o022 != 0) return error.NoInstall;
    var buf: [512]u8 = undefined;
    const n = l.read(fd, &buf, buf.len);
    if (l.errno(n) != .SUCCESS or n == buf.len) return error.NoInstall;
    return parse(buf[0..n]) orelse error.NoInstall;
}

pub fn underState(path: []const u8) Error!void {
    if (!abi.install.underState(path)) return error.OutsideState;
}

fn identities(inst: Install, zcore_host_id: u32, subid_base: u32) Error!void {
    if (zcore_host_id != inst.zcore_uid or subid_base != inst.subid_base) return error.Mismatch;
}

/// The checks that need only the argument vector, for a caller of real user `uid`: the caller
/// in every mode, and what `capture`, `restore`, `release` and `blobput` name.
pub fn admit(inst: Install, uid: u32, args: []const [:0]const u8) Error!void {
    if (!abi.install.callerOk(inst, uid)) return error.NotDaemon;
    const mode = if (args.len >= 2) args[1] else return;
    if (std.mem.eql(u8, mode, "capture") or std.mem.eql(u8, mode, "restore")) {
        if (args.len < 7) return error.Usage;
        const base = std.fmt.parseInt(u32, args[2], 10) catch return error.Mismatch;
        const host = std.fmt.parseInt(u32, args[3], 10) catch return error.Mismatch;
        try identities(inst, host, base);
        try underState(args[5]); // the blob store
        try underState(args[6]); // the cell's directory
    }
    if (std.mem.eql(u8, mode, "release") or std.mem.eql(u8, mode, "blobput")) {
        if (args.len < 3) return error.Usage;
        try underState(args[2]);
    }
}

/// A build's specification: the installed identities, and its state under the root.
pub fn checkSpec(inst: Install, spec: abi.BuildSpec) Error!void {
    try identities(inst, spec.zcore_host_id, spec.subid_base);
    try underState(spec.state_dir);
}
