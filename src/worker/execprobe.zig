//! The `execprobe` worker mode (04-ledger LX-05, LX-10, LX-11): what one notified `execve` or
//! `execveat` names, for its `exec` entry. The daemon holds no capability and cannot open the
//! cell's files, so it starts this for each call, with the call on its arguments:
//!   zcore-worker execprobe <pid> <dirfd> <path> <argv> <flags>
//! and reads the reply (`abi.exec_entry`) on descriptor 3. No reply means the call fails (LX-12).
//! A file the probe cannot open is a call it cannot record, so the reply fails that call with the
//! open's errno, `EACCES` among them: an execute-only file of an owner the namespace does not map
//! would run with no hash.
//!
//! Everything here is the cell's: the memory, the path, the file. The probe enters the caller's
//! user and mount namespaces, where it is the cell's root and the host gives it nothing, opens the
//! file, then clears every capability before it reads a byte of the file or the vector. Path and
//! vector reads are bounded; the file's is not, and the cell's end kills it (07-security SL-15). A
//! `/proc` path of the caller is taken from the host's `/proc`, and only in its exact form, since
//! the probe is not in the cell's pid namespace (07-security BD-03). Mark V: Linux 6.12.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const xe = abi.exec_entry;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Error = error{ BadArg, NoNamespace, Unreadable };

const reply_fd: l.fd_t = 3;
const path_limit = 4096; // PATH_MAX
/// The kernel's bound on a vector, three quarters of `_STK_LIM` (fs/exec.c): past it `execve`
/// fails `E2BIG`, so a longer one never needs its hash.
const vector_max = 6 * 1024 * 1024;
const chunk_len = 64 * 1024;
const too_long = -@as(l.fd_t, @backingInt(l.E.NAMETOOLONG));

pub fn run(args: []const [:0]const u8) Error!void {
    if (args.len != 7) return error.BadArg;
    const parse = std.fmt.parseInt;
    const pid = parse(l.pid_t, args[2], 10) catch return error.BadArg;
    const dirfd = parse(i32, args[3], 10) catch return error.BadArg;
    const path_ptr = parse(u64, args[4], 10) catch return error.BadArg;
    const argv_ptr = parse(u64, args[5], 10) catch return error.BadArg;
    const raw = parse(u32, args[6], 10) catch return error.BadArg;
    const flags: l.EXECVEAT = @bitCast(raw);
    if (pid <= 0) return error.BadArg;

    const proc = l.open("/proc", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (l.errno(proc) != .SUCCESS) return error.NoNamespace;
    const procfd: l.fd_t = @intCast(proc);
    linux.enterView(pid) catch return error.NoNamespace;
    var nb: [32]u8 = undefined;
    const mem_path = std.fmt.bufPrintSentinel(&nb, "{d}/mem", .{pid}, 0) catch return error.BadArg;
    const mem_rc = l.openat(procfd, mem_path.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (l.errno(mem_rc) != .SUCCESS) return error.Unreadable;
    const mem: l.fd_t = @intCast(mem_rc);

    var text: [path_limit]u8 = undefined;
    const path = try readPath(mem, path_ptr, &text);
    linux.followAs(abi.cell_uid, abi.cell_gid) catch return error.NoNamespace;
    var e = xe.Exec{ .path = path };
    const file = openTarget(procfd, pid, path, dirfd, flags, &e);
    linux.dropHostCaps() catch return error.NoNamespace; // nothing past this line holds a capability
    e.args = try hashArgs(mem, argv_ptr, &e.argc);

    var link: [path_limit]u8 = undefined;
    var arg: [path_limit]u8 = undefined;
    var arg_link: [path_limit]u8 = undefined;
    var out: [xe.reply_max]u8 = undefined;
    out[0] = 0;
    out[1..xe.reply_fixed].* = @splat(0);
    if (file >= 0) {
        try describe(procfd, file, &e, &link, out[1..xe.reply_fixed]);
        if (e.unread) out[0] = @backingInt(l.E.ACCES); // the kernel's, and a `PATH` search goes on
        if (e.via == .loader) loadedProgram(procfd, pid, mem, argv_ptr, &e, &arg, &arg_link);
    } else {
        e.unread = true;
        out[0] = @intCast(-file);
    }
    const detail = xe.encode(out[xe.reply_fixed..][0..xe.detail_max], e);
    const len = xe.reply_fixed + detail.len;
    if (l.write(reply_fd, &out, len) != len) return error.Unreadable;
}

/// The path of the call, without its terminating zero. A path that cannot be read, or that has no
/// end within `path_limit`, makes the call fail, as it would in the kernel.
fn readPath(mem: l.fd_t, addr: u64, out: []u8) Error![]const u8 {
    const n = l.pread(mem, out.ptr, out.len, @bitCast(addr)); // past `off_t`: `EINVAL`
    if (l.errno(n) != .SUCCESS or n == 0) return error.Unreadable;
    const end = std.mem.indexOfScalar(u8, out[0..n], 0) orelse return error.Unreadable;
    return out[0..end];
}

/// The digest of the vector at `argv` in the caller's memory, each string with its zero, and its
/// count. A null `argv` is an empty vector, as in the kernel. Bounded by `vector_max`.
fn hashArgs(mem: l.fd_t, argv: u64, argc: *u32) Error![xe.hash_len]u8 {
    var h = Sha256.init(.{});
    var left: usize = vector_max;
    var at = argv;
    while (argv != 0) {
        var word: [8]u8 = undefined;
        if (l.pread(mem, &word, 8, @bitCast(at)) != 8) return error.Unreadable;
        const ptr = std.mem.readInt(u64, &word, .little);
        if (ptr == 0) break;
        left = std.math.sub(usize, left, 8) catch return error.Unreadable;
        try hashString(mem, ptr, &h, &left);
        at = std.math.add(u64, at, 8) catch return error.Unreadable;
        argc.* += 1;
    }
    var out: [xe.hash_len]u8 = undefined;
    h.final(&out);
    return out;
}

fn hashString(mem: l.fd_t, start: u64, h: *Sha256, left: *usize) Error!void {
    var chunk: [4096]u8 = undefined;
    var addr = start;
    while (left.* > 0) {
        const n = l.pread(mem, &chunk, @min(chunk.len, left.*), @bitCast(addr));
        if (l.errno(n) != .SUCCESS or n == 0) return error.Unreadable;
        const end = std.mem.indexOfScalar(u8, chunk[0..n], 0);
        const take = if (end) |e| e + 1 else n;
        h.update(chunk[0..take]);
        left.* -= take;
        if (end != null) return;
        addr = std.math.add(u64, addr, take) catch return error.Unreadable;
    }
    return error.Unreadable;
}

/// `/proc/self/...` and `/proc/thread-self/...` name the caller, and read in the cell they would
/// name the probe: the part after them, when it is exactly `exe` or `fd/<digits>`. Anything else,
/// `..` among it, stays a path of the cell, and fails there if it names the caller another way or
/// crosses a `/proc` link.
fn callerProc(path: []const u8) ?[]const u8 {
    const rest = for ([_][]const u8{ "/proc/self/", "/proc/thread-self/" }) |p| {
        if (std.mem.startsWith(u8, path, p)) break path[p.len..];
    } else return null;
    if (std.mem.eql(u8, rest, "exe")) return rest;
    return if (std.mem.startsWith(u8, rest, "fd/") and digits(rest[3..])) rest else null;
}

fn digits(s: []const u8) bool {
    if (s.len == 0 or s.len > 10) return false;
    for (s) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

/// Opens what the call names as the caller would, or the negative errno. Sets the descriptor route
/// of `e`.
fn openTarget(
    procfd: l.fd_t,
    pid: l.pid_t,
    path: []const u8,
    dirfd: i32,
    flags: l.EXECVEAT,
    e: *xe.Exec,
) l.fd_t {
    const read: l.O = .{ .ACCMODE = .RDONLY, .NONBLOCK = true, .NOCTTY = true, .CLOEXEC = true };
    var pb: [path_limit]u8 = undefined;
    if (path.len == 0) {
        if (!flags.EMPTY_PATH) return -@as(l.fd_t, @backingInt(l.E.NOENT));
        e.via = .fd;
        const name = std.fmt.bufPrintSentinel(&pb, "{d}/fd/{d}", .{ pid, dirfd }, 0);
        return openProc(procfd, name, read);
    }
    if (callerProc(path)) |rest| {
        e.via = if (rest[0] == 'f') .fd else .path;
        return openProc(procfd, std.fmt.bufPrintSentinel(&pb, "{d}/{s}", .{ pid, rest }, 0), read);
    }
    var at = read;
    at.NOFOLLOW = flags.SYMLINK_NOFOLLOW;
    const z = std.fmt.bufPrintSentinel(&pb, "{s}", .{path}, 0) catch return too_long;
    if (path[0] == '/') return fdOf(linux.openNoMagic(l.AT.FDCWD, z.ptr, at));
    var bb: [32]u8 = undefined;
    const base = if (dirfd == l.AT.FDCWD)
        std.fmt.bufPrintSentinel(&bb, "{d}/cwd", .{pid}, 0)
    else
        std.fmt.bufPrintSentinel(&bb, "{d}/fd/{d}", .{ pid, dirfd }, 0);
    const dir = openProc(procfd, base, .{ .PATH = true, .CLOEXEC = true });
    if (dir < 0) return dir;
    defer _ = l.close(dir);
    return fdOf(linux.openNoMagic(dir, z.ptr, at));
}

fn openProc(procfd: l.fd_t, name: std.fmt.BufPrintError![:0]u8, how: l.O) l.fd_t {
    const z = name catch return too_long;
    return fdOf(l.openat(procfd, z.ptr, how, 0));
}

fn fdOf(rc: usize) l.fd_t {
    const e = l.errno(rc);
    return if (e == .SUCCESS) @intCast(rc) else -@as(l.fd_t, @backingInt(e));
}

/// Fills the path, the way in and the hash from the open `file`. Only a regular file is read: a
/// pipe would never end. Anything else is `unread`, and the call fails: a cell could swap the
/// target between this read and the kernel's. A file that cannot be read to its end fails the call.
fn describe(
    procfd: l.fd_t,
    file: l.fd_t,
    e: *xe.Exec,
    link: []u8,
    content: *[xe.hash_len]u8,
) Error!void {
    var st: l.Statx = undefined;
    const rc = l.statx(file, "", l.AT.EMPTY_PATH, .{ .TYPE = true, .NLINK = true }, &st);
    if (l.errno(rc) != .SUCCESS or !l.S.ISREG(st.mode)) {
        e.unread = true;
        return;
    }
    var nb: [32]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&nb, "self/fd/{d}", .{file}, 0) catch
        return error.Unreadable;
    const n = l.readlinkat(procfd, name.ptr, link.ptr, link.len);
    if (l.errno(n) == .SUCCESS) e.path = link[0..n];
    if (st.nlink == 0) {
        e.via = .memfd;
    } else if (isLoader(file)) {
        e.via = .loader; // by any path or descriptor: it runs only granted (EX-08)
    }
    try hashFile(file, content);
}

/// The program a loader call runs, its first argument as a path, opened as the caller would and
/// hashed into `e` (03-capabilities EX-08). None found leaves `e.loaded` empty: the call fails.
fn loadedProgram(
    procfd: l.fd_t,
    pid: l.pid_t,
    mem: l.fd_t,
    argv: u64,
    e: *xe.Exec,
    text: *[path_limit]u8,
    link: []u8,
) void {
    var word: [8]u8 = undefined;
    if (argv == 0 or l.pread(mem, &word, 8, @bitCast(argv +| 8)) != 8) return;
    const ptr = std.mem.readInt(u64, &word, .little);
    if (ptr == 0) return;
    const path = readPath(mem, ptr, text) catch return;
    if (!programArg(path)) return;
    var p = xe.Exec{ .path = path };
    const file = openTarget(procfd, pid, path, l.AT.FDCWD, @bitCast(@as(u32, 0)), &p);
    if (file < 0) return;
    defer _ = l.close(file);
    describe(procfd, file, &p, link, &e.loaded_content) catch return;
    if (!p.unread and p.via != .memfd) e.loaded = p.path; // a `memfd` is EX-09's
}

/// Whether a loader's first argument names a program as the loader opens it: a path with a `/`,
/// not an option and not a bare name, which the loader searches for in its library path.
fn programArg(arg: []const u8) bool {
    return arg.len > 0 and arg[0] != '-' and std.mem.indexOfScalar(u8, arg, '/') != null;
}

fn isLoader(file: l.fd_t) bool {
    var ehdr: [xe.ehdr_len]u8 = undefined;
    if (l.pread(file, &ehdr, ehdr.len, 0) != ehdr.len) return false;
    const span = xe.phdrSpan(&ehdr) orelse return false;
    var ph: [xe.phdrs_max]u8 = undefined;
    if (l.pread(file, &ph, span.len, @bitCast(span.off)) != span.len) return false;
    return xe.noInterpreter(ph[0..span.len]);
}

fn hashFile(file: l.fd_t, out: *[xe.hash_len]u8) Error!void {
    var h = Sha256.init(.{});
    var chunk: [chunk_len]u8 = undefined;
    while (true) {
        const n = l.read(file, &chunk, chunk.len);
        if (l.errno(n) != .SUCCESS) return error.Unreadable;
        if (n == 0) break;
        h.update(chunk[0..n]);
    }
    h.final(out);
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "a loader's first argument names its program only as a path (EX-08)" {
    try t.expect(programArg("/usr/bin/true"));
    try t.expect(programArg("./a.out"));
    try t.expect(!programArg("a.out")); // searched in the library path, not opened here
    try t.expect(!programArg(""));
    try t.expect(!programArg("--list"));
    try t.expect(!programArg("-v"));
}

test "a path names the caller only in its exact form (07-security BD-03)" {
    try t.expectEqualStrings("fd/3", callerProc("/proc/self/fd/3").?);
    try t.expectEqualStrings("fd/12", callerProc("/proc/thread-self/fd/12").?);
    try t.expectEqualStrings("exe", callerProc("/proc/self/exe").?);
    try t.expect(callerProc("/proc/self/../../etc/passwd") == null);
    try t.expect(callerProc("/proc/self/fd/3/../x") == null);
    try t.expect(callerProc("/proc/self/fd/") == null);
    try t.expect(callerProc("/dev/fd/3") == null);
    try t.expect(callerProc("/proc/./self/fd/3") == null);
    try t.expect(callerProc("/proc/self/cwd/x") == null);
    try t.expect(callerProc("/usr/bin/true") == null);
}

test "the vector is read to its null, bounded, each string with its zero" {
    const how: l.O = .{ .ACCMODE = .RDONLY, .CLOEXEC = true };
    const fd: l.fd_t = @intCast(l.open("/proc/self/mem", how, 0));
    defer _ = l.close(fd);
    const a: [:0]const u8 = "one";
    const b: [:0]const u8 = "two";
    const v = [_:0]usize{ @intFromPtr(a.ptr), @intFromPtr(b.ptr) };
    var argc: u32 = 0;
    const got = try hashArgs(fd, @intFromPtr(&v), &argc);
    try t.expectEqual(@as(u32, 2), argc);
    var want: [32]u8 = undefined;
    Sha256.hash("one\x00two\x00", &want, .{});
    try t.expectEqual(want, got);
    var none: u32 = 0;
    _ = try hashArgs(fd, 0, &none);
    try t.expectEqual(@as(u32, 0), none);
    try t.expectError(error.Unreadable, hashArgs(fd, 8, &none));
    var buf: [16]u8 = undefined;
    try t.expectError(error.Unreadable, readPath(fd, 8, &buf));
    try t.expectEqualStrings("one", try readPath(fd, @intFromPtr(a.ptr), &buf));
}
