//! The Landlock ruleset of 02-cells sec. 6 (step 9). Landlock is a kernel interface (ZC-07),
//! used through its three system calls with the UAPI structures of `linux/landlock.h`; there
//! is no library to bind. On Linux 6.12 the ABI is 6, which handles every file-system access
//! right and the TCP and scope rights below (PA-02).
//!
//! The ruleset handles every right, so a right not granted by a rule is denied everywhere
//! (LL-01). The caller grants read on the view, write on the scratch trees, and no TCP port
//! without a `net` capability (LL-06), then restricts itself. `no_new_privs` (step 8) lets
//! the unprivileged cell user enforce it.

const std = @import("std");
const l = std.os.linux;

pub const Error = error{Landlock};

// Access-right bits (linux/landlock.h, ABI 6).
pub const ACCESS_FS = struct {
    pub const EXECUTE: u64 = 1 << 0;
    pub const WRITE_FILE: u64 = 1 << 1;
    pub const READ_FILE: u64 = 1 << 2;
    pub const READ_DIR: u64 = 1 << 3;
    pub const REMOVE_DIR: u64 = 1 << 4;
    pub const REMOVE_FILE: u64 = 1 << 5;
    pub const MAKE_CHAR: u64 = 1 << 6;
    pub const MAKE_DIR: u64 = 1 << 7;
    pub const MAKE_REG: u64 = 1 << 8;
    pub const MAKE_SOCK: u64 = 1 << 9;
    pub const MAKE_FIFO: u64 = 1 << 10;
    pub const MAKE_BLOCK: u64 = 1 << 11;
    pub const MAKE_SYM: u64 = 1 << 12;
    pub const REFER: u64 = 1 << 13;
    pub const TRUNCATE: u64 = 1 << 14;
    pub const IOCTL_DEV: u64 = 1 << 15;
    /// Every file-system right of ABI 6; the ruleset handles them all (LL-01).
    pub const all: u64 = (1 << 16) - 1;
    /// Read of a file or directory (LL-02).
    pub const read: u64 = READ_FILE | READ_DIR;
    /// Read and execute, for the command's binary and the ELF interpreter (LL-04, EX-05).
    pub const exec: u64 = READ_FILE | EXECUTE;
    /// Write of a path capability with write, `/tmp` and the cell home (LL-03); never
    /// `MAKE_CHAR` or `MAKE_BLOCK`.
    pub const write: u64 = read | WRITE_FILE | TRUNCATE | MAKE_REG | MAKE_DIR | MAKE_SYM |
        MAKE_FIFO | MAKE_SOCK | REMOVE_FILE | REMOVE_DIR | REFER;
    /// The `/dev` nodes and the pts (02-cells sec. 5): read and write their content and issue
    /// terminal ioctls, but never create a device node (no `MAKE_CHAR`/`MAKE_BLOCK`); `/dev`
    /// is `noexec` by its mount. `/dev/shm` gets the full `write` set, as a scratch tmpfs.
    pub const dev: u64 = read | WRITE_FILE | IOCTL_DEV;
};

pub const ACCESS_NET = struct {
    pub const BIND_TCP: u64 = 1 << 0;
    pub const CONNECT_TCP: u64 = 1 << 1;
    pub const all: u64 = BIND_TCP | CONNECT_TCP;
};

pub const SCOPE = struct {
    pub const ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    pub const SIGNAL: u64 = 1 << 1;
    pub const all: u64 = ABSTRACT_UNIX_SOCKET | SIGNAL;
};

const RULE_PATH_BENEATH: usize = 1;
const RULE_NET_PORT: usize = 2;

const ruleset_attr = extern struct {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
};

const path_beneath_attr = extern struct {
    allowed_access: u64,
    parent_fd: i32,
};

const net_port_attr = extern struct {
    allowed_access: u64,
    port: u64,
};

const O_PATH: u32 = 0o10000000;

/// A Landlock ruleset under construction. It handles every right and every scope of ABI 6,
/// so anything not granted is denied; the TCP rights are handled too, and granting no port
/// denies all TCP (LL-06).
pub const Ruleset = struct {
    fd: l.fd_t,

    pub fn init() Error!Ruleset {
        var attr: ruleset_attr = .{
            .handled_access_fs = ACCESS_FS.all,
            .handled_access_net = ACCESS_NET.all,
            .scoped = SCOPE.all,
        };
        const rc = l.syscall3(.landlock_create_ruleset, @intFromPtr(&attr), @sizeOf(ruleset_attr), 0);
        if (l.errno(rc) != .SUCCESS) return error.Landlock;
        return .{ .fd = @intCast(rc) };
    }

    pub fn deinit(r: *Ruleset) void {
        _ = l.close(r.fd);
    }

    /// Grants `access` on the tree beneath `path` (a path of the cell's view). The path is
    /// opened `O_PATH` without following a final symbolic link.
    pub fn allowPath(r: *Ruleset, path: [*:0]const u8, access: u64) Error!void {
        const fd = l.open(path, .{ .ACCMODE = .RDONLY, .PATH = true, .NOFOLLOW = true }, 0);
        if (l.errno(fd) != .SUCCESS) return error.Landlock;
        defer _ = l.close(@intCast(fd));
        var attr: path_beneath_attr = .{ .allowed_access = access, .parent_fd = @intCast(fd) };
        const rc = l.syscall4(.landlock_add_rule, @bitCast(@as(isize, r.fd)), RULE_PATH_BENEATH, @intFromPtr(&attr), 0);
        if (l.errno(rc) != .SUCCESS) return error.Landlock;
    }

    /// Grants `access` on the regular file at `path`, a path of the cell's view, and on nothing
    /// else: a path that holds no regular file, a directory among them, gets no rule
    /// (03-capabilities EX-10). Opened `O_PATH` without following a final symbolic link.
    pub fn allowFile(r: *Ruleset, path: [*:0]const u8, access: u64) Error!void {
        const how: l.O = .{ .ACCMODE = .RDONLY, .PATH = true, .NOFOLLOW = true, .CLOEXEC = true };
        const fd = l.open(path, how, 0);
        if (l.errno(fd) != .SUCCESS) return;
        defer _ = l.close(@intCast(fd));
        var st: l.Statx = undefined;
        const rc = l.statx(@intCast(fd), "", l.AT.EMPTY_PATH, .{ .TYPE = true }, &st);
        if (l.errno(rc) != .SUCCESS) return error.Landlock;
        if (l.S.ISREG(st.mode)) try r.allowFd(@intCast(fd), access);
    }

    /// Grants `access` on the file behind the open descriptor `fd`, a file outside the view the cell
    /// holds by descriptor (02-cells SV-03); only file rights apply to a file.
    pub fn allowFd(r: *Ruleset, fd: l.fd_t, access: u64) Error!void {
        var attr: path_beneath_attr = .{ .allowed_access = access, .parent_fd = fd };
        const rc = l.syscall4(.landlock_add_rule, @bitCast(@as(isize, r.fd)), RULE_PATH_BENEATH, @intFromPtr(&attr), 0);
        if (l.errno(rc) != .SUCCESS) return error.Landlock;
    }

    /// Grants `access` (CONNECT_TCP and/or BIND_TCP) on TCP `port` (06-network: a `net`
    /// capability's port; the cell may connect to or bind that port, the nftables rules and the
    /// relay confining which address, NF-02). Without such a rule all TCP is denied (LL-06).
    pub fn allowNetPort(r: *Ruleset, port: u16, access: u64) Error!void {
        var attr: net_port_attr = .{ .allowed_access = access, .port = port };
        const rc = l.syscall4(.landlock_add_rule, @bitCast(@as(isize, r.fd)), RULE_NET_PORT, @intFromPtr(&attr), 0);
        if (l.errno(rc) != .SUCCESS) return error.Landlock;
    }

    /// Enforces the ruleset on the calling thread and its descendants (LL-01). Needs
    /// `no_new_privs` (step 8), which the unprivileged cell user has set.
    pub fn restrictSelf(r: *Ruleset) Error!void {
        const rc = l.syscall2(.landlock_restrict_self, @bitCast(@as(isize, r.fd)), 0);
        if (l.errno(rc) != .SUCCESS) return error.Landlock;
    }
};
