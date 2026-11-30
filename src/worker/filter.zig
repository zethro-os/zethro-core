//! The seccomp filter table of 02-cells sec. 7 (SF-01): the policy that the `linux` seccomp
//! builder renders. An allow list, so the default is deny: a call not allowed goes to the
//! daemon's listener, which records it as `sys.deny` and answers `EPERM` (SF-02, 04-ledger
//! LX-07); the classes of sec. 7 that are not listed here are thereby denied, and the specific
//! conditional rules follow. `execve` and `execveat` are not listed, so they reach the listener
//! too, which records them and lets them go on (04-ledger LX-04, LX-05). The filter is generated
//! for x86-64 only; a call of another architecture is killed.

const std = @import("std");
const linux = @import("linux");
const l = std.os.linux;
const S = l.syscalls.X64;

fn nr(comptime name: [:0]const u8) usize {
    return @intCast(@backingInt(@field(S, name)));
}

/// The allowed classes of sec. 7: files, memory, processes, signals, time reading, and
/// sockets of the three permitted families. A C library's own start-up calls are included.
/// `clone`, `clone3`, `mknod`, `mknodat` and `personality` are conditional and handled
/// below, not here. `ioctl` is not on the allow list: it is allowed below only for the three
/// generic descriptor commands of SF-04, so every other command, `TIOCSTI` and `TIOCLINUX`
/// among them (SL-02), is denied. The denied classes of sec. 7 are absent.
const allowed = [_][:0]const u8{
    // Files and directories.
    "read",                   "write",              "open",                    "close",
    "stat",                   "fstat",              "lstat",                   "newfstatat",
    "statx",                  "lseek",              "pread64",                 "pwrite64",
    "readv",                  "writev",             "preadv",                  "pwritev",
    "preadv2",                "pwritev2",           "access",                  "faccessat",
    "faccessat2",             "openat",             "openat2",                 "creat",
    "truncate",               "ftruncate",          "fallocate",               "getdents",
    "getdents64",             "getcwd",             "chdir",                   "fchdir",
    "rename",                 "renameat",           "renameat2",               "mkdir",
    "mkdirat",                "rmdir",              "link",                    "linkat",
    "unlink",                 "unlinkat",           "symlink",                 "symlinkat",
    "readlink",               "readlinkat",         "chmod",                   "fchmod",
    "fchmodat",               "chown",              "fchown",                  "lchown",
    "fchownat",               "umask",              "fcntl",                   "flock",
    "fsync",                  "fdatasync",          "sync",                    "syncfs",
    "sync_file_range",        "fadvise64",          "dup",                     "dup2",
    "dup3",                   "pipe",               "pipe2",                   "splice",
    "tee",                    "vmsplice",           "copy_file_range",         "sendfile",
    "poll",                   "ppoll",              "select",                  "pselect6",
    "epoll_create",           "epoll_create1",      "epoll_ctl",               "epoll_wait",
    "epoll_pwait",            "epoll_pwait2",       "eventfd",                 "eventfd2",
    "signalfd",               "signalfd4",          "timerfd_create",          "timerfd_settime",
    "timerfd_gettime",        "inotify_init",       "inotify_init1",           "inotify_add_watch",
    "inotify_rm_watch",       "memfd_create",       "close_range",             "utime",
    "utimes",                 "futimesat",          "utimensat",               "getxattr",
    "lgetxattr",              "fgetxattr",          "setxattr",                "lsetxattr",
    "fsetxattr",              "listxattr",          "llistxattr",              "flistxattr",
    "removexattr",            "lremovexattr",       "fremovexattr",
    // Memory.
               "mmap",
    "munmap",                 "mprotect",           "mremap",                  "msync",
    "mincore",                "madvise",            "brk",                     "mlock",
    "mlock2",                 "munlock",            "mlockall",                "munlockall",
    "pkey_mprotect",          "pkey_alloc",         "pkey_free",               "membarrier",
    "process_madvise",
    // Processes, scheduling, identity.
           "fork",               "vfork",                   "exit",
    "exit_group",             "wait4",              "waitid",                  "getpid",
    "getppid",                "gettid",             "getpgrp",                 "getpgid",
    "setpgid",                "getsid",             "setsid",                  "getuid",
    "geteuid",                "getgid",             "getegid",                 "setuid",
    "setgid",                 "setreuid",           "setregid",                "setresuid",
    "getresuid",              "setresgid",          "getresgid",               "setfsuid",
    "setfsgid",               "getgroups",          "setgroups",               "capget",
    "capset",                 "prctl",              "arch_prctl",              "set_tid_address",
    "set_robust_list",        "get_robust_list",    "rseq",                    "sched_yield",
    "sched_getaffinity",      "sched_setaffinity",  "sched_getparam",          "sched_setparam",
    "sched_getscheduler",     "sched_setscheduler", "sched_get_priority_max",  "sched_get_priority_min",
    "sched_rr_get_interval",  "sched_getattr",      "sched_setattr",           "getpriority",
    "setpriority",            "getrlimit",          "setrlimit",               "prlimit64",
    "getrusage",              "getcpu",             "uname",                   "sysinfo",
    "times",                  "restart_syscall",    "futex",                   "get_mempolicy",
    // Signals.
    "rt_sigaction",           "rt_sigprocmask",     "rt_sigreturn",            "rt_sigpending",
    "rt_sigtimedwait",        "rt_sigqueueinfo",    "rt_sigsuspend",           "rt_tgsigqueueinfo",
    "sigaltstack",            "kill",               "tkill",                   "tgkill",
    "pidfd_open",             "pidfd_send_signal",  "pause",                   "alarm",
    "getitimer",              "setitimer",
    // Time reading.
             "gettimeofday",            "time",
    "clock_gettime",          "clock_getres",       "clock_nanosleep",         "nanosleep",
    // Sockets of AF_UNIX, AF_INET, AF_INET6 (`socket` and `socketpair` by family, in `install`).
    "socket",                 "socketpair",         "connect",                 "accept",
    "accept4",                "bind",               "listen",                  "shutdown",
    "getsockname",            "getpeername",        "setsockopt",              "getsockopt",
    "sendto",                 "recvfrom",           "sendmsg",                 "recvmsg",
    "sendmmsg",               "recvmmsg",
    // System V IPC (the cell has its own IPC namespace).
              "shmget",                  "shmat",
    "shmctl",                 "shmdt",              "semget",                  "semop",
    "semctl",                 "msgget",             "msgsnd",                  "msgrcv",
    "msgctl",
    // Randomness, and the cell narrowing itself further (07-security, sec. 7 allows these).
                    "getrandom",          "landlock_create_ruleset", "landlock_add_rule",
    "landlock_restrict_self",
};

// Conditional-rule constants. The namespace-flag mask is the cell's own clone flags, which
// the `linux` module owns (ZC-07); a cell may clone only without any of them.
const clone_ns_mask: u64 = linux.all_clone_ns;
const S_IFMT: u64 = 0o170000;
const S_IFIFO: u64 = 0o010000;
const S_IFSOCK: u64 = 0o140000;

/// Builds and installs the cell's seccomp filter (step 10) and hands its listener to the daemon
/// over the return channel `ret`, then closes both. The cell keeps no copy: a process of the cell
/// holding the listener could answer its own denied calls. Nothing between the load and the
/// hand-off makes a denied call.
pub fn install(ret: linux.fd_t) linux.Error!void {
    defer _ = l.close(ret);
    var f = try linux.Seccomp.init();
    defer f.deinit();
    inline for (allowed) |name| {
        const by_family = comptime std.mem.eql(u8, name, "socket") or
            std.mem.eql(u8, name, "socketpair");
        if (by_family) continue;
        try f.allow(nr(name));
    }
    // `socket` of AF_UNIX, AF_INET, AF_INET6 only, `socketpair` of AF_UNIX (sec. 7, SL-03).
    inline for ([_]u32{ l.AF.UNIX, l.AF.INET, l.AF.INET6 }) |fam| {
        try f.allowIfMaskedEq(nr("socket"), 0, 0xffffffff, fam);
    }
    try f.allowIfMaskedEq(nr("socketpair"), 0, 0xffffffff, l.AF.UNIX);
    // `clone3` returns ENOSYS so a C library falls back to `clone`, whose flags are read.
    try f.enosys(nr("clone3"));
    // `clone` only without a CLONE_NEW* flag.
    try f.allowIfMaskClear(nr("clone"), 0, clone_ns_mask);
    // `seccomp` without `SECCOMP_FILTER_FLAG_NEW_LISTENER` (arg 1): with no listener left a filter
    // of the cell's own could answer `CONTINUE` for a call this one refuses (04-ledger LX-08).
    try f.allowIfMaskedEq(nr("seccomp"), 1, linux.Seccomp.new_listener_flag, 0);
    // `personality` only for the default (PER_LINUX, 0) and the query value (sec. 7 denies
    // other personalities, which could set READ_IMPLIES_EXEC or ADDR_NO_RANDOMIZE).
    try f.allowIfMaskedEq(nr("personality"), 0, 0xffffffff_ffffffff, 0);
    try f.allowIfMaskedEq(nr("personality"), 0, 0xffffffff_ffffffff, 0xffffffff);
    // `mknod`/`mknodat` only for a FIFO or a socket (the mode is arg 1, resp. arg 2).
    try f.allowIfMaskedEq(nr("mknod"), 1, S_IFMT, S_IFIFO);
    try f.allowIfMaskedEq(nr("mknod"), 1, S_IFMT, S_IFSOCK);
    try f.allowIfMaskedEq(nr("mknodat"), 2, S_IFMT, S_IFIFO);
    try f.allowIfMaskedEq(nr("mknodat"), 2, S_IFMT, S_IFSOCK);
    // `ioctl` only for FIONBIO, FIOCLEX, FIONCLEX (SF-04): the generic descriptor commands the
    // kernel serves before any driver, each the effect of an allowed `fcntl` (a socket timeout
    // is `ioctl(FIONBIO)` in the CPython runtime). The command (arg 1) is compared whole.
    inline for ([_]u32{ FIONBIO, FIOCLEX, FIONCLEX }) |cmd| try f.allowIfMaskedEq(nr("ioctl"), 1, 0xffffffff_ffffffff, cmd);
    const listener = try f.load();
    defer _ = l.close(listener);
    try linux.listener.sendListener(ret, listener);
}

// --- Tests ------------------------------------------------------------------------------

/// The `ioctl` commands of SF-04, and three the filter keeps refusing (SL-02, a terminal read,
/// and the neighbouring command that reaches a driver's `fasync`), from `asm-generic/ioctls.h`.
const FIONBIO: u32 = 0x5421;
const FIOCLEX: u32 = 0x5451;
const FIONCLEX: u32 = 0x5450;
const TIOCSTI: u32 = 0x5412;
const TCGETS: u32 = 0x5401;
const FIOASYNC: u32 = 0x5452;

/// In a forked child, installs the cell's filter, handing the listener over `ret` as step 10
/// does, and tries each `ioctl` on a socket the child owns; the exit status carries one bit per
/// expectation that failed (0 means all held).
fn ioctlProbe(ret: l.fd_t) u8 {
    const s: l.fd_t = @intCast(l.socket(l.AF.UNIX, l.SOCK.STREAM, 0));
    install(ret) catch return 0xff;
    var bad: u8 = 0;
    var one: c_int = 1;
    if (l.errno(l.ioctl(s, FIONBIO, @intFromPtr(&one))) != .SUCCESS) bad |= 0x01;
    if (l.errno(l.ioctl(s, FIOCLEX, 0)) != .SUCCESS) bad |= 0x02;
    if (l.errno(l.ioctl(s, FIONCLEX, 0)) != .SUCCESS) bad |= 0x04;
    if (l.errno(l.ioctl(s, TIOCSTI, @intFromPtr(&one))) != .PERM) bad |= 0x08;
    if (l.errno(l.ioctl(s, TCGETS, 0)) != .PERM) bad |= 0x10;
    if (l.errno(l.ioctl(s, FIOASYNC, @intFromPtr(&one))) != .PERM) bad |= 0x80; // reaches `fasync`
    // The whole argument is compared: FIONBIO with a high bit set is another command.
    if (l.errno(l.syscall3(.ioctl, @intCast(s), (@as(usize, 1) << 32) | FIONBIO, @intFromPtr(&one))) != .PERM) bad |= 0x20;
    // The fcntl equivalent stays allowed.
    if (l.errno(l.fcntl(s, l.F.SETFL, 0o4000)) != .SUCCESS) bad |= 0x40;
    return bad;
}

/// Forks `probe` with one end of a socket pair as its return channel and, as the daemon does,
/// takes the listener from it and answers every notified call `EPERM` until the child exits.
/// Returns the child's exit status, or 0xfe when no listener arrived.
fn runAnswered(comptime probe: fn (l.fd_t) u8) !u8 {
    var sp: [2]l.fd_t = undefined;
    try std.testing.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0, &sp)) == .SUCCESS);
    const pid = l.fork();
    try std.testing.expect(l.errno(pid) == .SUCCESS);
    if (pid == 0) l.exit_group(probe(sp[1]));
    _ = l.close(sp[1]);
    defer _ = l.close(sp[0]);
    const lfd = switch (linux.listener.recvListener(sp[0])) {
        .listener => |fd| fd,
        else => {
            _ = l.kill(@intCast(pid), l.SIG.KILL);
            var reaped: i32 = 0;
            _ = l.waitpid(@intCast(pid), &reaped, 0);
            return 0xfe;
        },
    };
    defer _ = l.close(lfd);
    while (true) {
        var pf = [_]l.pollfd{.{ .fd = lfd, .events = l.POLL.IN, .revents = 0 }};
        _ = l.poll(&pf, 1, 100);
        if (pf[0].revents & l.POLL.IN != 0) {
            if (linux.listener.notifyReceive(lfd) catch null) |n| linux.listener.notifyAnswer(lfd, n.id, .PERM);
        }
        if (pf[0].revents & l.POLL.HUP != 0) break; // the child has exited
    }
    var status: i32 = 0;
    _ = l.waitpid(@intCast(pid), &status, 0);
    const st: u32 = @bitCast(status);
    try std.testing.expect(l.W.IFEXITED(st));
    return l.W.EXITSTATUS(st);
}

test "a cell may use the generic descriptor ioctls and no other (SF-04, SL-02)" {
    if (!linux.listener.waitKillSupported()) return linux.listener.skipNoWaitKill();
    try std.testing.expectEqual(@as(u8, 0), try runAnswered(ioctlProbe));
}

/// In a forked child, installs the cell's filter and opens a socket of each family: the three of
/// sec. 7 open, the others refused (SL-03); one bit per expectation that failed.
fn familyProbe(ret: l.fd_t) u8 {
    install(ret) catch return 0xff;
    var bad: u8 = 0;
    for ([_]u32{ l.AF.UNIX, l.AF.INET, l.AF.INET6 }) |fam| {
        if (l.errno(l.socket(fam, l.SOCK.STREAM, 0)) != .SUCCESS) bad |= 0x01;
    }
    for ([_]u32{ l.AF.VSOCK, l.AF.NETLINK, l.AF.ALG, l.AF.PACKET }) |fam| {
        if (l.errno(l.socket(fam, l.SOCK.RAW, 0)) != .PERM) bad |= 0x02;
    }
    var sp: [2]l.fd_t = undefined;
    if (l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &sp)) != .SUCCESS) bad |= 0x04;
    if (l.errno(l.socketpair(l.AF.NETLINK, l.SOCK.RAW, 0, &sp)) != .PERM) bad |= 0x08;
    return bad;
}

test "a cell opens sockets of AF_UNIX, AF_INET and AF_INET6 only (02-cells sec. 7, SL-03)" {
    if (!linux.listener.waitKillSupported()) return linux.listener.skipNoWaitKill();
    try std.testing.expectEqual(@as(u8, 0), try runAnswered(familyProbe));
}

/// Installs the filter, then closes the return channel without the listener reaching anyone, and
/// makes a denied call: with no listener the kernel answers `ENOSYS` (seccomp_unotify(2)), so the
/// call still never runs. Exit 0 when it held.
fn orphanProbe(ret: l.fd_t) u8 {
    var f = linux.Seccomp.init() catch return 1;
    defer f.deinit();
    inline for ([_][:0]const u8{ "close", "exit_group", "munmap", "brk", "mmap" }) |name| f.allow(nr(name)) catch return 2;
    const lfd = f.load() catch return 3;
    _ = l.close(lfd);
    _ = l.close(ret);
    return if (l.errno(l.syscall4(.ptrace, 0, 0, 0, 0)) == .NOSYS) 0 else 4;
}

test "with no listener left a denied call fails with ENOSYS and never runs (seccomp_unotify(2))" {
    if (!linux.listener.waitKillSupported()) return linux.listener.skipNoWaitKill();
    var sp: [2]l.fd_t = undefined;
    try std.testing.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0, &sp)) == .SUCCESS);
    defer _ = l.close(sp[0]);
    const pid = l.fork();
    try std.testing.expect(l.errno(pid) == .SUCCESS);
    if (pid == 0) l.exit_group(orphanProbe(sp[1]));
    _ = l.close(sp[1]);
    var status: i32 = 0;
    _ = l.waitpid(@intCast(pid), &status, 0);
    const st: u32 = @bitCast(status);
    try std.testing.expect(l.W.IFEXITED(st));
    try std.testing.expectEqual(@as(u32, 0), l.W.EXITSTATUS(st));
}
