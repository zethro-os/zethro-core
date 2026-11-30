//! The `sys.deny` entry's typed detail (04-ledger sec. 2 LE-02, sec. 7 LX-07; 02-cells SF-02).
//! The daemon writes one per call a cell's seccomp filter refuses, one summary per rate window
//! beyond the per-cell limit, and one when a cell's listener ended before its cell. Pure: layout,
//! validation and the call tables only.
//!
//! No argument value is stored (LX-03): an argument may be a pointer, a length or a key handle of
//! the cell's, so the entry's `content` field carries only an HMAC-SHA-256 of the six-argument
//! block under a key of the cell's listener, never kept: two lines of a cell compare, and a small
//! argument cannot be recovered from the digest by trying values.
//! The call's name and class come from the tables below, never from the cell.
//!
//! Layout, little endian: `form` u8, `class` u8, `name_len` u8, reserved u8 (0), `arch` u32
//! (`AUDIT_ARCH_*`), `nr` u32, `pid` u32 (the caller in the cell's pid namespace, 0 if unknown),
//! `count` u32 (a summary's refused calls beyond the limit), then `name_len` name bytes.

const std = @import("std");

/// What a line records.
pub const Form = enum(u8) { call = 0, summary = 1, listener_end = 2 };

/// The denied rows of 02-cells sec. 7, by the treatment's subject; `unlisted` is a call the
/// allow list does not name, the default deny.
pub const Class = enum(u8) {
    unlisted = 0,
    namespace = 1,
    mounts = 2,
    process_access = 3,
    device_node = 4,
    kernel_interface = 5,
    keyring = 6,
    kernel_admin = 7,
    clock = 8,
    file_handle = 9,
    io_port = 10,
    ioctl = 11,
};

/// `AUDIT_ARCH_X86_64` of `linux/audit.h`: `EM_X86_64` (62) with the 64-bit and little-endian
/// bits, the only architecture the filter lets through (SF-01).
pub const arch_x86_64: u32 = 0xc000003e;

pub const name_max = 32;
pub const fixed_len = 20;
pub const detail_max = fixed_len + name_max;

/// One line's detail; `name` borrows the table or, on decode, the entry.
pub const Deny = struct {
    form: Form,
    class: Class = .unlisted,
    arch: u32 = 0,
    nr: u32 = 0,
    pid: u32 = 0,
    count: u32 = 0,
    name: []const u8 = "",
};

/// The line of one refused call: its name and class from the tables (empty and `unlisted` for a
/// number the table does not know).
pub fn call(nr: u32, arch: u32, pid: u32) Deny {
    return .{ .form = .call, .class = classOf(nr), .arch = arch, .nr = nr, .pid = pid, .name = nameOf(nr) };
}

/// Encodes `d` into `buf`; the name is cut to `name_max` (no x86-64 call name is longer).
pub fn encode(buf: *[detail_max]u8, d: Deny) []const u8 {
    const n = @min(d.name.len, name_max);
    buf[0] = @backingInt(d.form);
    buf[1] = @backingInt(d.class);
    buf[2] = @intCast(n);
    buf[3] = 0;
    std.mem.writeInt(u32, buf[4..8], d.arch, .little);
    std.mem.writeInt(u32, buf[8..12], d.nr, .little);
    std.mem.writeInt(u32, buf[12..16], d.pid, .little);
    std.mem.writeInt(u32, buf[16..20], d.count, .little);
    @memcpy(buf[fixed_len .. fixed_len + n], d.name[0..n]);
    return buf[0 .. fixed_len + n];
}

/// Decodes a detail, refusing an unknown form or class, a non-zero reserved byte, a length that
/// disagrees with `name_len`, or a name byte outside `[a-z0-9_]` (LE-02, LE-03). The name borrows
/// `bytes`.
pub fn decode(bytes: []const u8) ?Deny {
    if (bytes.len < fixed_len) return null;
    const form = std.enums.fromInt(Form, bytes[0]) orelse return null;
    const class = std.enums.fromInt(Class, bytes[1]) orelse return null;
    const n = bytes[2];
    if (bytes[3] != 0 or n > name_max or bytes.len != fixed_len + n) return null;
    const name = bytes[fixed_len..];
    for (name) |c| if (!(std.ascii.isLower(c) or std.ascii.isDigit(c) or c == '_')) return null;
    return .{
        .form = form,
        .class = class,
        .arch = std.mem.readInt(u32, bytes[4..8], .little),
        .nr = std.mem.readInt(u32, bytes[8..12], .little),
        .pid = std.mem.readInt(u32, bytes[12..16], .little),
        .count = std.mem.readInt(u32, bytes[16..20], .little),
        .name = name,
    };
}

/// The entry's `content`: HMAC-SHA-256 under `key` of the six arguments, little endian, so that
/// two lines under one key compare without the values being kept (LX-03).
pub fn argsDigest(key: *const [32]u8, args: [6]u64) [32]u8 {
    var block: [48]u8 = undefined;
    for (args, 0..) |a, i| std.mem.writeInt(u64, block[i * 8 ..][0..8], a, .little);
    var out: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&out, &block, key);
    return out;
}

const S = std.os.linux.syscalls.X64;

/// The x86-64 name of call `nr`, or empty for a number the table does not know.
pub fn nameOf(nr: u32) []const u8 {
    const e = std.enums.fromInt(S, nr) orelse return "";
    return std.enums.tagName(S, e) orelse "";
}

/// The rows of 02-cells sec. 7 that deny, call by call. `clone` reaches the listener only with a
/// `CLONE_NEW*` flag, `mknod`/`mknodat` only for a device, `personality` only for a value other
/// than the default, `ioctl` only for a command other than the three of SF-04.
const rows = [_]struct { Class, []const []const u8 }{
    .{ .namespace, &.{ "unshare", "setns", "clone" } },
    .{ .mounts, &.{ "mount", "umount2", "pivot_root", "move_mount", "open_tree", "fsopen", "fsconfig", "fsmount", "fspick", "mount_setattr" } },
    .{ .process_access, &.{ "ptrace", "process_vm_readv", "process_vm_writev", "kcmp", "pidfd_getfd" } },
    .{ .device_node, &.{ "mknod", "mknodat" } },
    .{ .kernel_interface, &.{ "bpf", "perf_event_open", "userfaultfd", "io_uring_setup", "io_uring_enter", "io_uring_register" } },
    .{ .keyring, &.{ "keyctl", "add_key", "request_key" } },
    .{ .kernel_admin, &.{ "init_module", "finit_module", "delete_module", "kexec_load", "kexec_file_load", "reboot", "swapon", "swapoff", "acct", "quotactl" } },
    .{ .clock, &.{ "settimeofday", "clock_settime", "clock_adjtime", "adjtimex" } },
    .{ .file_handle, &.{ "open_by_handle_at", "name_to_handle_at" } },
    .{ .io_port, &.{ "ioperm", "iopl", "personality" } },
    .{ .ioctl, &.{"ioctl"} },
};

/// The class of call `nr` (02-cells sec. 7), `unlisted` when no denied row names it.
pub fn classOf(nr: u32) Class {
    inline for (rows) |row| {
        inline for (row[1]) |name| if (nr == @backingInt(@field(S, name))) return row[0];
    }
    return .unlisted;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

fn nrOf(comptime name: []const u8) u32 {
    return @intCast(@backingInt(@field(S, name)));
}

test "a denied call's line names the call, its class, the architecture and the pid in the cell" {
    var buf: [detail_max]u8 = undefined;
    const d = call(nrOf("unshare"), arch_x86_64, 7);
    try t.expectEqualStrings("unshare", d.name);
    try t.expectEqual(Class.namespace, d.class);
    const bytes = encode(&buf, d);
    const back = decode(bytes) orelse return error.TestUnexpectedResult;
    try t.expectEqual(Form.call, back.form);
    try t.expectEqual(Class.namespace, back.class);
    try t.expectEqual(nrOf("unshare"), back.nr);
    try t.expectEqual(arch_x86_64, back.arch);
    try t.expectEqual(@as(u32, 7), back.pid);
    try t.expectEqualStrings("unshare", back.name);
}

test "the line carries no argument value: its only argument field is the hash of the block" {
    var buf: [detail_max]u8 = undefined;
    const secret: u64 = 0x5ec2e75ec2e75ec2;
    const args = [6]u64{ secret, 0, 0, 0, 0, 0 };
    const bytes = encode(&buf, call(nrOf("keyctl"), arch_x86_64, 1));
    try t.expect(std.mem.indexOf(u8, bytes, std.mem.asBytes(&secret)) == null);
    const key: [32]u8 = @splat(7);
    const h = argsDigest(&key, args);
    try t.expect(!std.mem.eql(u8, &h, &argsDigest(&key, .{ 0, 0, 0, 0, 0, 0 })));
    try t.expect(std.mem.indexOf(u8, &h, std.mem.asBytes(&secret)) == null);
}

test "every denied row of 02-cells sec. 7 has its class; an unlisted call is unlisted" {
    try t.expectEqual(Class.mounts, classOf(nrOf("mount")));
    try t.expectEqual(Class.mounts, classOf(nrOf("fsopen")));
    try t.expectEqual(Class.process_access, classOf(nrOf("ptrace")));
    try t.expectEqual(Class.device_node, classOf(nrOf("mknodat")));
    try t.expectEqual(Class.kernel_interface, classOf(nrOf("io_uring_setup")));
    try t.expectEqual(Class.keyring, classOf(nrOf("add_key")));
    try t.expectEqual(Class.kernel_admin, classOf(nrOf("kexec_load")));
    try t.expectEqual(Class.clock, classOf(nrOf("clock_settime")));
    try t.expectEqual(Class.file_handle, classOf(nrOf("open_by_handle_at")));
    try t.expectEqual(Class.io_port, classOf(nrOf("personality")));
    try t.expectEqual(Class.ioctl, classOf(nrOf("ioctl")));
    try t.expectEqual(Class.namespace, classOf(nrOf("clone")));
    try t.expectEqual(Class.unlisted, classOf(nrOf("syslog")));
    try t.expectEqual(Class.unlisted, classOf(99999));
    try t.expectEqualStrings("", call(99999, arch_x86_64, 1).name);
}

test "the summary and the listener-end lines round-trip" {
    var buf: [detail_max]u8 = undefined;
    const s = decode(encode(&buf, .{ .form = .summary, .count = 4242 })) orelse return error.TestUnexpectedResult;
    try t.expectEqual(Form.summary, s.form);
    try t.expectEqual(@as(u32, 4242), s.count);
    const e = decode(encode(&buf, .{ .form = .listener_end })) orelse return error.TestUnexpectedResult;
    try t.expectEqual(Form.listener_end, e.form);
}

test "decode refuses a bad form, class, length, reserved byte or name (LE-03)" {
    var buf: [detail_max]u8 = undefined;
    const good = encode(&buf, call(nrOf("unshare"), arch_x86_64, 2));
    var bad: [detail_max]u8 = undefined;
    @memcpy(bad[0..good.len], good);
    bad[0] = 9; // form
    try t.expect(decode(bad[0..good.len]) == null);
    @memcpy(bad[0..good.len], good);
    bad[1] = 200; // class
    try t.expect(decode(bad[0..good.len]) == null);
    @memcpy(bad[0..good.len], good);
    bad[3] = 1; // reserved
    try t.expect(decode(bad[0..good.len]) == null);
    @memcpy(bad[0..good.len], good);
    bad[fixed_len] = 'U'; // a name byte outside [a-z0-9_]
    try t.expect(decode(bad[0..good.len]) == null);
    try t.expect(decode(good[0 .. good.len - 1]) == null); // name length disagrees
    try t.expect(decode(good[0 .. fixed_len - 1]) == null); // shorter than the fixed part
}
