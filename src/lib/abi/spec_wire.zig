//! The wire form of a `BuildSpec` on the daemon-to-worker pipe (02-cells sec. 3). The daemon
//! writes it to the worker's standard input; the worker decodes and validates it as untrusted
//! input (OV-03, TB-02). A compact length-prefixed binary form, not the JSON of the external
//! sockets (SP-01): this pipe is internal and both ends are built from this one file.
//!
//! Pure: no allocation, no I/O, no global state (OV-09). The decoder borrows the input buffer
//! and the caller's storage, and checks every length, count and enum value before use (A4),
//! so a short, overlong or garbled message is refused, never misread.

const std = @import("std");
const abi = @import("abi.zig");
const BuildSpec = abi.BuildSpec;
const Mount = abi.Mount;
const Command = abi.Command;
const MountKind = abi.MountKind;

/// The most mounts a specification may carry, a decode-side safety bound: the runtime view and the
/// scratch trees, and a profile's at most 61 trees and 64 `exec` files (10-interfaces).
pub const spec_max_mounts = 128;

const magic = [4]u8{ 'Z', 'C', 'S', '2' };

pub const SpecWireError = error{ SpecTooLong, SpecMalformed };

/// The exact number of bytes `encodeSpec` writes for `s`. The daemon sizes its buffer by this.
pub fn encodedSpecLen(s: BuildSpec) usize {
    var n: usize = 4 + 56 + 4 + 4 + 2 + 8; // magic, identity, the two ids, flag bytes, layer
    n += strLen(s.hostname) + strLen(s.state_dir) + 4; // + the mount count
    for (s.mounts) |m| n += 1 + 1 + strLen(m.source) + strLen(m.target);
    if (s.command) |c| {
        n += strzLen(c.exec_path) + strzLen(c.interpreter) + 4; // + the argv count
        for (c.argv) |a| n += strzLen(a);
    }
    if (s.cell_sock) |cs| n += strLen(cs);
    if (s.nft_rules) |r| n += strLen(r);
    if (s.net_ports.len != 0) n += 4 + s.net_ports.len * 3; // count, then port(u16)+flags(u8) each
    if (s.server != null) n += 64; // the two hashes of a server cell (02-cells SV-03)
    if (s.requester != null) n += 8;
    return n;
}

/// The most `net` ports a specification may carry (a decode-side bound): `max_net` capabilities,
/// each with up to a handful of ports.
pub const spec_max_net_ports = 512;

fn strLen(s: []const u8) usize {
    return 4 + s.len;
}

fn strzLen(s: []const u8) usize {
    return 4 + s.len + 1; // the length, the bytes and the trailing sentinel
}

/// Encodes `s` into `buf`, returning the bytes written; `buf` must hold `encodedSpecLen(s)`.
pub fn encodeSpec(buf: []u8, s: BuildSpec) SpecWireError![]u8 {
    if (buf.len < encodedSpecLen(s)) return error.SpecTooLong;
    if (s.mounts.len > spec_max_mounts) return error.SpecTooLong;
    var w = Cursor{ .buf = buf, .i = 0 };
    w.bytes(&magic);
    w.u64v(s.identity.host);
    w.u64v(s.identity.id);
    w.u64v(s.identity.parent);
    w.bytes(&s.identity.profile);
    w.u32v(s.zcore_host_id);
    w.u32v(s.subid_base);
    var flags: u8 = 0;
    if (s.net) flags |= 1;
    if (s.agent_sandbox) flags |= 2;
    if (s.command != null) flags |= 4;
    if (s.cell_sock != null) flags |= 8;
    if (s.from_snapshot) flags |= 16;
    if (s.nft_rules != null) flags |= 32;
    if (s.net_ports.len != 0) flags |= 64;
    if (s.gateway) flags |= 128;
    w.u8v(flags);
    // The second flag byte: bit 0 a server cell, bit 1 a requester.
    w.u8v(@as(u8, if (s.server != null) 1 else 0) | @as(u8, if (s.requester != null) 2 else 0));
    w.u64v(s.layer_bytes);
    w.str(s.hostname);
    w.str(s.state_dir);
    w.u32v(@intCast(s.mounts.len));
    for (s.mounts) |m| {
        w.u8v(@backingInt(m.kind));
        w.u8v(@intFromBool(m.exec));
        w.str(m.source);
        w.str(m.target);
    }
    if (s.command) |c| {
        if (c.argv.len > abi.run_max_argv) return error.SpecTooLong;
        w.strz(c.exec_path);
        w.strz(c.interpreter);
        w.u32v(@intCast(c.argv.len));
        for (c.argv) |a| w.strz(a);
    }
    if (s.cell_sock) |cs| w.str(cs);
    if (s.nft_rules) |r| w.str(r);
    if (s.net_ports.len != 0) {
        if (s.net_ports.len > spec_max_net_ports) return error.SpecTooLong;
        w.u32v(@intCast(s.net_ports.len));
        for (s.net_ports) |p| {
            w.u16v(p.port);
            w.u8v((if (p.connect) @as(u8, 1) else 0) | (if (p.listen) @as(u8, 2) else 0));
        }
    }
    if (s.server) |sv| {
        w.bytes(&sv.exe_sha256);
        w.bytes(&sv.model_sha256);
    }
    if (s.requester) |u| {
        w.u32v(u.uid);
        w.u32v(u.gid);
    }
    return buf[0..w.i];
}

/// Decodes a specification from `bytes`, borrowing it for the strings and the caller's
/// `mount_store` and `argv_store` for the variable-length slices. No allocation.
pub fn decodeSpec(
    bytes: []const u8,
    mount_store: []Mount,
    argv_store: [][:0]const u8,
    net_port_store: []abi.NetPort,
) SpecWireError!BuildSpec {
    var r = Reader{ .buf = bytes, .i = 0 };
    if (!std.mem.eql(u8, try r.take(4), &magic)) return error.SpecMalformed;
    var id: abi.Identity = undefined;
    id.host = try r.u64v();
    id.id = try r.u64v();
    id.parent = try r.u64v();
    @memcpy(&id.profile, try r.take(abi.profile_len));
    const zcore_host_id = try r.u32v();
    const subid_base = try r.u32v();
    const flags = try r.u8v();
    const flags2 = try r.u8v();
    if (flags2 & ~@as(u8, 3) != 0) return error.SpecMalformed; // reserved bits are zero
    const layer_bytes = try r.u64v();
    const hostname = try r.str();
    const state_dir = try r.str();
    const mounts = try decodeMounts(&r, mount_store);
    var command: ?Command = null;
    if (flags & 4 != 0) command = try decodeCommand(&r, argv_store);
    var cell_sock: ?[]const u8 = null;
    if (flags & 8 != 0) cell_sock = try r.str();
    var nft_rules: ?[]const u8 = null;
    if (flags & 32 != 0) nft_rules = try r.str();
    var net_ports: []const abi.NetPort = &.{};
    if (flags & 64 != 0) net_ports = try decodeNetPorts(&r, net_port_store);
    var server: ?abi.Server = null;
    if (flags2 & 1 != 0) {
        var sv: abi.Server = undefined;
        @memcpy(&sv.exe_sha256, try r.take(32));
        @memcpy(&sv.model_sha256, try r.take(32));
        server = sv;
    }
    var requester: ?abi.Requester = null;
    if (flags2 & 2 != 0) requester = .{ .uid = try r.u32v(), .gid = try r.u32v() };
    if (r.i != bytes.len) return error.SpecMalformed; // no trailing bytes
    return .{
        .identity = id,
        .zcore_host_id = zcore_host_id,
        .subid_base = subid_base,
        .mounts = mounts,
        .hostname = hostname,
        .net = flags & 1 != 0,
        .agent_sandbox = flags & 2 != 0,
        .layer_bytes = layer_bytes,
        .state_dir = state_dir,
        .command = command,
        .cell_sock = cell_sock,
        .from_snapshot = flags & 16 != 0,
        .gateway = flags & 128 != 0,
        .nft_rules = nft_rules,
        .net_ports = net_ports,
        .server = server,
        .requester = requester,
    };
}

fn decodeNetPorts(r: *Reader, store: []abi.NetPort) SpecWireError![]const abi.NetPort {
    const count = try r.u32v();
    if (count > store.len or count > spec_max_net_ports) return error.SpecMalformed;
    var k: usize = 0;
    while (k < count) : (k += 1) {
        const port = try r.u16v();
        const fl = try r.u8v();
        if (fl & ~@as(u8, 0b11) != 0) return error.SpecMalformed;
        store[k] = .{ .port = port, .connect = fl & 1 != 0, .listen = fl & 2 != 0 };
    }
    return store[0..count];
}

fn decodeMounts(r: *Reader, store: []Mount) SpecWireError![]const Mount {
    const count = try r.u32v();
    if (count > store.len or count > spec_max_mounts) return error.SpecMalformed;
    var k: usize = 0;
    while (k < count) : (k += 1) {
        const kind = try r.u8v();
        if (kind > @backingInt(MountKind.exec_file)) return error.SpecMalformed;
        const exec = try r.u8v();
        if (exec > 1) return error.SpecMalformed;
        store[k] = .{
            .kind = @fromBackingInt(@intCast(kind)),
            .source = try r.str(),
            .target = try r.str(),
            .exec = exec == 1,
        };
    }
    return store[0..count];
}

fn decodeCommand(r: *Reader, store: [][:0]const u8) SpecWireError!Command {
    const exec_path = try r.strz();
    const interpreter = try r.strz();
    const count = try r.u32v();
    if (count > store.len or count > abi.run_max_argv) return error.SpecMalformed;
    var j: usize = 0;
    while (j < count) : (j += 1) store[j] = try r.strz();
    return .{ .exec_path = exec_path, .interpreter = interpreter, .argv = store[0..count] };
}

/// A write cursor over a caller buffer sized by `encodedSpecLen`; bounds are the caller's.
const Cursor = struct {
    buf: []u8,
    i: usize,

    fn bytes(c: *Cursor, b: []const u8) void {
        @memcpy(c.buf[c.i..][0..b.len], b);
        c.i += b.len;
    }
    fn u8v(c: *Cursor, v: u8) void {
        c.buf[c.i] = v;
        c.i += 1;
    }
    fn u16v(c: *Cursor, v: u16) void {
        std.mem.writeInt(u16, c.buf[c.i..][0..2], v, .little);
        c.i += 2;
    }
    fn u32v(c: *Cursor, v: u32) void {
        std.mem.writeInt(u32, c.buf[c.i..][0..4], v, .little);
        c.i += 4;
    }
    fn u64v(c: *Cursor, v: u64) void {
        std.mem.writeInt(u64, c.buf[c.i..][0..8], v, .little);
        c.i += 8;
    }
    fn str(c: *Cursor, s: []const u8) void {
        c.u32v(@intCast(s.len));
        c.bytes(s);
    }
    fn strz(c: *Cursor, s: []const u8) void {
        c.u32v(@intCast(s.len));
        c.bytes(s);
        c.u8v(0);
    }
};

/// A read cursor that checks every take against the remaining bytes (A4), so no length from
/// the message is ever trusted past the buffer.
const Reader = struct {
    buf: []const u8,
    i: usize,

    fn take(r: *Reader, n: usize) SpecWireError![]const u8 {
        if (n > r.buf.len - r.i) return error.SpecMalformed;
        defer r.i += n;
        return r.buf[r.i..][0..n];
    }
    fn u8v(r: *Reader) SpecWireError!u8 {
        return (try r.take(1))[0];
    }
    fn u16v(r: *Reader) SpecWireError!u16 {
        return std.mem.readInt(u16, (try r.take(2))[0..2], .little);
    }
    fn u32v(r: *Reader) SpecWireError!u32 {
        return std.mem.readInt(u32, (try r.take(4))[0..4], .little);
    }
    fn u64v(r: *Reader) SpecWireError!u64 {
        return std.mem.readInt(u64, (try r.take(8))[0..8], .little);
    }
    fn str(r: *Reader) SpecWireError![]const u8 {
        const s = try r.take(try r.u32v());
        // A system call would end it at a NUL, short of what was checked (OV-14).
        if (std.mem.indexOfScalar(u8, s, 0) != null) return error.SpecMalformed;
        return s;
    }
    /// A sentinel-terminated string: the bytes, then a byte that must be the sentinel, so the
    /// borrowed slice is a valid `[:0]const u8` without a copy.
    fn strz(r: *Reader) SpecWireError![:0]const u8 {
        const s = try r.str();
        if ((try r.take(1))[0] != 0) return error.SpecMalformed;
        return s.ptr[0..s.len :0];
    }
};

test "a full specification round-trips through its codec" {
    const mounts = [_]Mount{
        .{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" },
        .{ .kind = .path_rw, .source = "/srv/work", .target = "/work", .exec = true },
        .{ .kind = .scratch, .source = "", .target = "/tmp" },
        .{ .kind = .exec_file, .source = "", .target = "/usr/bin/dash" }, // EX-10
    };
    const argv = [_][:0]const u8{ "/usr/bin/echo", "hello" };
    var profile: [abi.profile_len]u8 = undefined;
    for (&profile, 0..) |*b, i| b.* = @intCast(i);
    const spec: BuildSpec = .{
        .identity = .{ .host = 3, .id = 7, .parent = 2, .profile = profile },
        .zcore_host_id = 900,
        .subid_base = 165536,
        .mounts = &mounts,
        .hostname = "cell-7",
        .net = true,
        .agent_sandbox = true,
        .layer_bytes = 64 << 20,
        .command = .{ .exec_path = "/usr/bin/echo", .interpreter = "/lib/ld.so", .argv = &argv },
        .cell_sock = "/run/zcore/cells/7.sock",
        .from_snapshot = true,
        .requester = .{ .uid = 3001, .gid = 3002 },
    };
    var buf: [512]u8 = undefined;
    const bytes = try encodeSpec(&buf, spec);
    try std.testing.expectEqual(encodedSpecLen(spec), bytes.len);
    var mount_store: [spec_max_mounts]Mount = undefined;
    var np_store: [spec_max_net_ports]abi.NetPort = undefined;
    var argv_store: [abi.run_max_argv][:0]const u8 = undefined;
    const got = try decodeSpec(bytes, &mount_store, &argv_store, &np_store);
    try std.testing.expectEqual(spec.identity, got.identity);
    try std.testing.expectEqual(@as(u32, 900), got.zcore_host_id);
    try std.testing.expectEqual(abi.Requester{ .uid = 3001, .gid = 3002 }, got.requester.?);
    try std.testing.expect(got.net and got.agent_sandbox);
    try std.testing.expectEqualStrings("cell-7", got.hostname);
    try std.testing.expectEqual(@as(usize, 4), got.mounts.len);
    try std.testing.expectEqual(MountKind.exec_file, got.mounts[3].kind);
    try std.testing.expect(got.mounts[1].exec);
    try std.testing.expectEqualStrings("/srv/work", got.mounts[1].source);
    try std.testing.expectEqualStrings("/usr/bin/echo", got.command.?.exec_path);
    try std.testing.expectEqualStrings("hello", got.command.?.argv[1]);
    // The decoded sentinel string is usable as a C string of the same length.
    try std.testing.expectEqual(@as(usize, 13), std.mem.len(got.command.?.exec_path.ptr));
    try std.testing.expectEqualStrings("/run/zcore/cells/7.sock", got.cell_sock.?);
    try std.testing.expect(got.from_snapshot); // the snapshot-materialized build flag (bit 16)
    try std.testing.expectEqual(@as(u64, 64 << 20), got.layer_bytes);
}

test "a specification with no command round-trips" {
    const mounts = [_]Mount{.{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" }};
    const spec: BuildSpec = .{
        .identity = .{ .host = 1, .id = 1, .parent = 0, .profile = std.mem.zeroes([abi.profile_len]u8) },
        .zcore_host_id = 0,
        .subid_base = 165536,
        .mounts = &mounts,
        .hostname = "cell-1",
        .net = false,
        .agent_sandbox = false,
        .layer_bytes = 64 << 20,
    };
    var buf: [256]u8 = undefined;
    const bytes = try encodeSpec(&buf, spec);
    var mount_store: [spec_max_mounts]Mount = undefined;
    var np_store: [spec_max_net_ports]abi.NetPort = undefined;
    var argv_store: [abi.run_max_argv][:0]const u8 = undefined;
    const got = try decodeSpec(bytes, &mount_store, &argv_store, &np_store);
    try std.testing.expect(got.command == null);
    try std.testing.expectEqualStrings("/var/lib/zcore", got.state_dir);
}

test "a malformed specification is refused, not misread" {
    const mounts = [_]Mount{.{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" }};
    const spec: BuildSpec = .{
        .identity = .{ .host = 1, .id = 1, .parent = 0, .profile = std.mem.zeroes([abi.profile_len]u8) },
        .zcore_host_id = 0,
        .subid_base = 165536,
        .mounts = &mounts,
        .hostname = "cell-1",
        .net = false,
        .agent_sandbox = false,
        .layer_bytes = 64 << 20,
    };
    var buf: [256]u8 = undefined;
    const bytes = try encodeSpec(&buf, spec);
    var ms: [spec_max_mounts]Mount = undefined;
    var np_store: [spec_max_net_ports]abi.NetPort = undefined;
    var av: [abi.run_max_argv][:0]const u8 = undefined;

    // A buffer too small to encode into.
    var tiny: [8]u8 = undefined;
    try std.testing.expectError(error.SpecTooLong, encodeSpec(&tiny, spec));
    const E = error.SpecMalformed;
    // A truncated message, and a bad magic.
    try std.testing.expectError(E, decodeSpec(bytes[0 .. bytes.len - 1], &ms, &av, &np_store));
    var bad = buf;
    bad[0] = 'X';
    try std.testing.expectError(E, decodeSpec(bad[0..bytes.len], &ms, &av, &np_store));
    // A trailing byte beyond the message.
    var extra: [256]u8 = undefined;
    @memcpy(extra[0..bytes.len], bytes);
    try std.testing.expectError(E, decodeSpec(extra[0 .. bytes.len + 1], &ms, &av, &np_store));
    // A mount store with no room.
    var none: [0]Mount = undefined;
    try std.testing.expectError(E, decodeSpec(bytes, &none, &av, &np_store));
}
