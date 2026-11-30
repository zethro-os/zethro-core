//! Probing the blob store's file system to choose the snapshot staging back end (05-snapshots
//! sec. 4, SB-01). The daemon calls this once at start with the state directory; the result is
//! recorded with `host.start` (sec. 4) and passed to the capture worker, which stages accordingly.
//! A file system this build does not recognise falls back to `copy`, a degrade (01-overview sec.
//! 5); the classification itself is `abi`'s (SB-03), so the daemon and the worker agree.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");

// `statfs(2)` fills a 120-byte structure on 64-bit Linux whose first field, `f_type`, is the
// file-system magic (a signed long). Only that field is read here, so the structure is a byte
// buffer and the magic is the first little-endian i64.
const statfs_len = 120;

/// Probes the file system of `state_dir` and returns the staging back end to use (SB-01). On any
/// error (the directory absent at start, `statfs` unavailable) the back end is `copy`, the safe
/// fall-back that works on every file system.
pub fn probe(state_dir: [:0]const u8) abi.BackEnd {
    var buf: [statfs_len]u8 align(8) = undefined;
    const rc = l.syscall2(.statfs, @intFromPtr(state_dir.ptr), @intFromPtr(&buf));
    if (l.errno(rc) != .SUCCESS) return .copy;
    const f_type = std.mem.readInt(i64, buf[0..8], .little);
    return abi.backEndFromStatfsType(f_type);
}
