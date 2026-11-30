//! The snapshot staging back end (05-snapshots sec. 4). A back end only stages the changed files;
//! the hashing, blob storage and manifest are common code (SB-03), so every back end yields the
//! same blobs, manifests and identifiers for the same file state (SB-02). This pure module names
//! the back ends and classifies a file system by its `statfs` magic (OV-09, no I/O here); the
//! daemon probes `/var/lib/zcore` at start and records the result with `host.start` (SB-01).

const std = @import("std");

/// The staging back ends (sec. 4), chosen by the file system of the blob store:
/// - `btrfs`: each cell directory is a subvolume, staged by one read-only subvolume snapshot;
/// - `reflink`: a file system with `FICLONE` (such as xfs with reflink), staged by one clone per
///   changed file;
/// - `copy`: anything else (such as ext4), staged by a plain copy -- the fall-back (SB-01).
/// Both `btrfs` and `reflink` clone rather than copy, so the store attempts `FICLONE` for each;
/// `copy` streams the bytes. The identifiers do not depend on the back end (SB-02).
pub const BackEnd = enum(u8) {
    copy,
    reflink,
    btrfs,

    pub fn name(b: BackEnd) []const u8 {
        return @tagName(b);
    }

    /// The back end a name denotes, or null if the name is not one (the caller rejects it). Used
    /// to pass the daemon's chosen back end to the capture worker on its argument vector.
    pub fn fromName(s: []const u8) ?BackEnd {
        if (std.mem.eql(u8, s, "copy")) return .copy;
        if (std.mem.eql(u8, s, "reflink")) return .reflink;
        if (std.mem.eql(u8, s, "btrfs")) return .btrfs;
        return null;
    }

    /// Whether the back end stages by cloning extents (`FICLONE`) rather than copying bytes. The
    /// blob store tries a clone for these and falls back to a copy if the clone is refused.
    pub fn clones(b: BackEnd) bool {
        return b == .reflink or b == .btrfs;
    }
};

// `statfs` magic numbers of the file systems the back ends map to (Linux `magic.h`). Verified on
// Linux 6.12 (mark V in 05-snapshots sec. 4); a magic not listed falls back to `copy` (SB-01).
pub const btrfs_magic: i64 = 0x9123683E;
pub const xfs_magic: i64 = 0x58465342;

/// Classifies a file system by its `statfs` `f_type` into the back end it uses (SB-01). An
/// unrecognised file system (ext4, tmpfs, overlay, ...) falls back to `copy`; a reflink-capable
/// file system that is not xfs still works, because the store attempts the clone regardless and
/// falls back -- the classification only names what `host.start` records.
pub fn fromStatfsType(f_type: i64) BackEnd {
    return switch (f_type) {
        btrfs_magic => .btrfs,
        xfs_magic => .reflink,
        else => .copy,
    };
}

// --- Tests ------------------------------------------------------------------------------

test "the file-system magic maps to its back end, else copy (SB-01)" {
    try std.testing.expectEqual(BackEnd.btrfs, fromStatfsType(btrfs_magic));
    try std.testing.expectEqual(BackEnd.reflink, fromStatfsType(xfs_magic));
    try std.testing.expectEqual(BackEnd.copy, fromStatfsType(0xEF53)); // ext4
    try std.testing.expectEqual(BackEnd.copy, fromStatfsType(0x01021994)); // tmpfs
}

test "only the cloning back ends clone" {
    try std.testing.expect(!BackEnd.copy.clones());
    try std.testing.expect(BackEnd.reflink.clones());
    try std.testing.expect(BackEnd.btrfs.clones());
    try std.testing.expectEqualStrings("reflink", BackEnd.reflink.name());
}

test "a back-end name round-trips, and an unknown name is rejected" {
    try std.testing.expectEqual(BackEnd.copy, BackEnd.fromName("copy").?);
    try std.testing.expectEqual(BackEnd.btrfs, BackEnd.fromName("btrfs").?);
    try std.testing.expectEqual(@as(?BackEnd, null), BackEnd.fromName("zfs"));
}
