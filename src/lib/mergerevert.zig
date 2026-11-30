//! The requester side of `zc merge CELL --revert HASH` (05-snapshots sec. 10). The daemon hands
//! `zc` each path of the merge, the last applied first, with its pre image (MV-04); `zc` checks
//! every path against the host before it writes any (MV-05), skips a path already at its state
//! before the merge (MV-12), and restores the rest through `mergeapply.zig` (MV-09), the one
//! place that writes host files. The daemon records the revert or the refusal (MV-11, MV-15).

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const lib = @import("lib.zig");
const apply = @import("mergeapply.zig");
const host = @import("mergehost.zig");
const mc = @import("mergeclient.zig");
const record = abi.merge_record;
const Refusal = @import("client.zig").Refusal;

const Path = struct { line: record.Line, blob: l.fd_t = -1, skip: bool = false };

/// Reverts the merge whose entry is `merge_hex` (64 hex) on `cell`'s stream, or its one `path`
/// (MV-10); returns the hash of the `merge.revert` entry.
pub fn run(
    gpa: std.mem.Allocator,
    sock: []const u8,
    cell: u64,
    merge_hex: []const u8,
    path: []const u8,
    refusal: *Refusal,
) mc.Error![]const u8 {
    const fd = lib.connect(sock) catch return error.Connect;
    defer _ = l.close(fd);
    try lib.hello(gpa, fd);
    const req = std.json.Stringify.valueAlloc(gpa, .{
        .v = abi.wire.version,
        .id = @as(u64, 2),
        .op = "merge.revert",
        .cell = cell,
        .merge = merge_hex,
        .path = path,
    }, .{}) catch return error.Send;
    try lib.sendFrame(fd, req);
    const paths = try collect(gpa, fd, refusal);
    defer for (paths) |p| if (p.blob >= 0) {
        _ = l.close(p.blob);
    };
    for (paths) |*p| {
        const s = host.state(
            p.line.tree,
            p.line.rel,
        );
        if (same(s, p.line.after)) continue;
        p.skip = same(
            s,
            p.line.before,
        );
        if (!p.skip) return refuse(
            gpa,
            fd,
            "revert: changed on the host since the merge: ",
            p.line,
            refusal,
        );
    }
    for (paths) |p| if (!p.skip and
        !apply.restore(p.line.tree, p.line.rel, p.line.before, p.line.after.kind, p.blob))
        return refuse(gpa, fd, "revert: not restored: ", p.line, refusal);
    const body = std.json.Stringify.valueAlloc(gpa, .{ .restored = true }, .{}) catch
        return error.Send;
    try lib.sendFrame(fd, body);
    return mc.recvEntry(gpa, fd, refusal);
}

/// The paths the daemon sends until `done`, each file's pre image descriptor after its line.
fn collect(gpa: std.mem.Allocator, fd: l.fd_t, refusal: *Refusal) mc.Error![]Path {
    const F = struct {
        id: u64 = 0,
        done: bool = false,
        pre: bool = false,
        line: ?record.Line = null,
        err: ?Refusal = null,
    };
    var out: std.ArrayListUnmanaged(Path) = .empty;
    errdefer for (out.items) |p| if (p.blob >= 0) {
        _ = l.close(p.blob);
    };
    while (true) {
        var pfd: l.fd_t = -1;
        const body = lib.recvFrameFd(gpa, fd, &pfd) catch return error.Protocol;
        const last = if (out.items.len > 0) &out.items[out.items.len - 1] else null;
        const keep = pfd >= 0 and last != null and last.?.blob < 0;
        const f = std.json.parseFromSliceLeaky(
            F,
            gpa,
            body,
            .{ .allocate = .alloc_always },
        ) catch null;
        if (f == null or !f.?.pre or !keep) if (pfd >= 0) {
            _ = l.close(pfd); // a descriptor no line asked for
        };
        const g = f orelse return error.Protocol;
        if (g.err) |e| {
            refusal.* = e;
            return error.Refused;
        }
        if (g.done) return out.items;
        if (g.pre and keep) {
            last.?.blob = pfd;
        } else if (g.line) |ln| {
            if (!record.valid(ln)) return error.Protocol; // as the record is checked (SC-01)
            try out.append(gpa, .{ .line = ln });
        } else return error.Protocol;
    }
}

/// Whether the host object is in the recorded state (MV-05): its kind, and a file's mode and
/// content, a link's target.
fn same(
    s: host.State,
    r: record.State,
) bool {
    return switch (r.kind) {
        .absent => s.kind == .absent,
        .dir => s.kind == .dir,
        .symlink => s.kind == .symlink and std.mem.eql(
            u8,
            s.link(),
            r.link,
        ),
        .regular => s.kind == .regular and s.mode == r.mode and
            std.mem.eql(u8, &std.fmt.bytesToHex(s.hash, .lower), r.hash),
    };
}

fn refuse(
    gpa: std.mem.Allocator,
    fd: l.fd_t,
    why: []const u8,
    ln: record.Line,
    refusal: *Refusal,
) mc.Error {
    const path = std.fmt.allocPrint(gpa, "{s}/{s}", .{ ln.tree, ln.rel }) catch
        return error.OutOfMemory;
    return mc.refuseMerge(gpa, fd, why, path, refusal);
}
