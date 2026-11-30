//! Peer credentials of a connected Unix socket (10-interfaces SP-10, 05-snapshots MG-02). Kept
//! apart from `linux.zig` for the line budget (CS-04) and re-exported there.

const std = @import("std");
const l = std.os.linux;
const linux = @import("linux.zig");

const SOL_SOCKET: usize = 1;
const SO_PEERCRED: usize = 17;
pub const ucred = extern struct { pid: i32, uid: u32, gid: u32 };

/// The user id of the process on the other end of a connected Unix socket (`SO_PEERCRED`), which
/// the kernel records at connect time and a peer cannot forge. The daemon takes the requester of
/// a cell from this, never from a message (R-API-03), and checks it before an operation that names
/// another cell (SP-10, MG-02). Null if the option cannot be read.
pub fn peerUid(fd: linux.fd_t) ?u32 {
    return if (peerCred(fd)) |c| c.uid else null;
}

/// The peer's whole `SO_PEERCRED`; `peerUid` says what it is for.
pub fn peerCred(fd: linux.fd_t) ?ucred {
    var cred: ucred = undefined;
    var len: u32 = @sizeOf(ucred);
    const sock: usize = @bitCast(@as(isize, fd));
    const rc = l.syscall5(.getsockopt, sock, SOL_SOCKET, SO_PEERCRED, @intFromPtr(&cred), @intFromPtr(&len));
    return if (l.errno(rc) == .SUCCESS) cred else null;
}
