//! The details of `cap.grant` and `cap.derive` (04-ledger LC-03): what each puts before the
//! record `cap_wire.zig` encodes. A grant names the granting uid, 0 but for `zc grant`, and
//! the record's origin; a derived record names its source. Pure, as `cap_wire.zig` is.

const std = @import("std");
const cap = @import("capability.zig");
const wire = @import("cap_wire.zig");
const ledger = @import("ledger_wire.zig");
const Kind = ledger.Kind;

/// The granting uid (u32) and the origin (one byte).
const grant_head = 5;
/// The source's cell id (u64) and handle (u32); its host is the holder's.
const derive_head = 12;

pub const Entry = struct { kind: Kind, detail: []const u8 };
pub const Granted = struct { uid: u32, origin: cap.Origin, grant: wire.Grant };
pub const Derived = struct { cell: u64, handle: u32, grant: wire.Grant };

/// Whether `record` can be recorded: its form fits an entry's detail after the longer of the
/// two heads, whichever it will have.
pub fn fits(record: cap.Record) bool {
    var buf: [ledger.max_detail - derive_head]u8 = undefined;
    _ = wire.encode(record, &buf) catch return false;
    return true;
}

/// The entry of a new record, its detail written into `buf`; `uid` is the granting one. A
/// derived record without its source is refused.
pub fn encode(record: cap.Record, uid: u32, buf: []u8) wire.Error!Entry {
    if (buf.len < derive_head) return error.GrantTooLong;
    if (record.origin == .derived) {
        const from = record.parent orelse return error.GrantMalformed;
        std.mem.writeInt(u64, buf[0..8], from.cell.id, .little);
        std.mem.writeInt(u32, buf[8..12], from.handle, .little);
        const rest = try wire.encode(record, buf[derive_head..]);
        return .{ .kind = .cap_derive, .detail = buf[0 .. derive_head + rest.len] };
    }
    std.mem.writeInt(u32, buf[0..4], uid, .little);
    buf[4] = @backingInt(record.origin);
    const rest = try wire.encode(record, buf[grant_head..]);
    return .{ .kind = .cap_grant, .detail = buf[0 .. grant_head + rest.len] };
}

/// A `cap.grant` detail; the record borrows it, as `cap_wire.decode` says.
pub fn decodeGranted(gpa: std.mem.Allocator, detail: []const u8) wire.Error!Granted {
    if (detail.len < grant_head) return error.GrantMalformed;
    const origin = std.enums.fromInt(cap.Origin, detail[4]) orelse return error.GrantMalformed;
    if (origin == .derived) return error.GrantMalformed; // a `cap.derive`, with its source
    const uid = std.mem.readInt(u32, detail[0..4], .little);
    if ((origin == .grant) != (uid != 0)) return error.GrantMalformed;
    return .{
        .uid = uid,
        .origin = origin,
        .grant = try wire.decode(gpa, detail[grant_head..]),
    };
}

/// A `cap.derive` detail; the record borrows it.
pub fn decodeDerived(gpa: std.mem.Allocator, detail: []const u8) wire.Error!Derived {
    if (detail.len < derive_head) return error.GrantMalformed;
    return .{
        .cell = std.mem.readInt(u64, detail[0..8], .little),
        .handle = std.mem.readInt(u32, detail[8..12], .little),
        .grant = try wire.decode(gpa, detail[derive_head..]),
    };
}
