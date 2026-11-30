//! The ledger's entries of a cell's file state (05-snapshots): a capture and a failed one
//! (SN-11), a snapshot, a rollback and a fork. Methods of `ledger.zig`'s `Ledger`.

const std = @import("std");
const abi = @import("abi");
const ledger = @import("ledger.zig");
const Ledger = ledger.Ledger;

/// Records a file capture (`file.capture`): the manifest's hash in `content` (SN-08) and the
/// dir/file/byte counts in the detail. Blobs and manifest are stored first (LB-02, LB-03).
pub fn captured(self: *Ledger, cell: u64, manifest_hash: [abi.entry_hash_len]u8, dirs: u32, files: u64, bytes: u64) void {
    if (!self.recording()) return ledger.line("file.capture cell={d} dirs={d} files={d} bytes={d}", .{ cell, dirs, files, bytes });
    counted(self, cell, .file_capture, manifest_hash, dirs, files, bytes);
}

/// Records a snapshot (`snap.create`, SN-07): the full manifest's hash in `content` -- the
/// snapshot id (SN-08) -- and the dir/file/byte counts in the detail; the manifest is a blob,
/// so a stream and its blobs reproduce it (LB-03).
pub fn snapCreated(self: *Ledger, cell: u64, manifest_hash: [abi.entry_hash_len]u8, dirs: u32, files: u64, bytes: u64) void {
    if (!self.recording()) return ledger.line("snap.create cell={d} dirs={d} files={d} bytes={d}", .{ cell, dirs, files, bytes });
    counted(self, cell, .snap_create, manifest_hash, dirs, files, bytes);
}

fn counted(self: *Ledger, cell: u64, kind: abi.LedgerKind, manifest_hash: [abi.entry_hash_len]u8, dirs: u32, files: u64, bytes: u64) void {
    const s = self.cells.getPtr(cell) orelse return;
    var buf: [20]u8 = undefined;
    std.mem.writeInt(u32, buf[0..4], dirs, .little);
    std.mem.writeInt(u64, buf[4..12], files, .little);
    std.mem.writeInt(u64, buf[12..20], bytes, .little);
    var e = ledger.blankFor(self.host_id, kind, cell, 0);
    e.content = manifest_hash;
    e.detail = buf[0..20];
    self.record(s, e, @tagName(kind), true);
}

/// Records a rollback request (`cell.rollback`, RB-01): the target snapshot id in `content`,
/// appended before the processes stop and the file state is replaced (request, capture, restart).
pub fn rolledBack(self: *Ledger, cell: u64, snapshot: [abi.entry_hash_len]u8) void {
    if (!self.recording()) return ledger.line("cell.rollback cell={d}", .{cell});
    const s = self.cells.getPtr(cell) orelse return;
    var e = ledger.blankFor(self.host_id, .cell_rollback, cell, 0);
    e.content = snapshot;
    self.record(s, e, "cell.rollback", true);
}

/// Records a fork on the new cell's stream as its first content entry (`snap.fork`, FK-03): the
/// snapshot id in `content`, and the source cell and its `snap.create` `seq` in the detail.
pub fn forked(self: *Ledger, new_cell: u64, source_cell: u64, source_seq: u64, snapshot: [abi.entry_hash_len]u8) void {
    if (!self.recording()) return ledger.line("snap.fork cell={d} source={d} source_seq={d}", .{ new_cell, source_cell, source_seq });
    const s = self.cells.getPtr(new_cell) orelse return;
    var buf: [16]u8 = undefined;
    std.mem.writeInt(u64, buf[0..8], source_cell, .little);
    std.mem.writeInt(u64, buf[8..16], source_seq, .little);
    var e = ledger.blankFor(self.host_id, .snap_fork, new_cell, source_cell);
    e.content = snapshot;
    e.detail = buf[0..16];
    self.record(s, e, "snap.fork", true);
}
