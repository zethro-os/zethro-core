//! Hashing an executable's content for an `exec` capability (03-capabilities sec. 9, EX-02).
//! The daemon hashes the binary at validation; the worker opens it and hashes it again from
//! the open descriptor, then bind-mounts that descriptor's file, so the inode that was
//! hashed is the one the cell runs. A changed binary gives a different hash and fails the
//! build (R-CAP-06).

const std = @import("std");
const l = std.os.linux;

pub const hash_len = 32;
pub const Error = error{Read};

/// SHA-256 of all the bytes the descriptor yields from its current offset to end of file.
/// Precondition: `fd` is positioned at the start of the file (a freshly opened descriptor is;
/// the daemon and the worker both open the binary anew before hashing, EX-02). The whole file
/// is hashed; a short read is continued and an interrupted read (EINTR) is retried.
pub fn hashFd(fd: l.fd_t) Error![hash_len]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [64 * 1024]u8 = undefined;
    while (true) {
        const n = l.read(fd, &buf, buf.len);
        switch (l.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.Read,
        }
        if (n == 0) break;
        h.update(buf[0..n]);
    }
    var out: [hash_len]u8 = undefined;
    h.final(&out);
    return out;
}

test "hashFd equals the content's SHA-256, and a change shows" {
    const content = "the cell runs exactly this binary\n";
    var fds: [2]l.fd_t = undefined;
    try std.testing.expectEqual(l.E.SUCCESS, l.errno(l.pipe2(&fds, .{})));
    _ = l.write(fds[1], content, content.len);
    _ = l.close(fds[1]);
    const got = try hashFd(fds[0]);
    _ = l.close(fds[0]);

    var want: [hash_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(content, &want, .{});
    try std.testing.expectEqualSlices(u8, &want, &got);

    var changed: [hash_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("a different binary\n", &changed, .{});
    try std.testing.expect(!std.mem.eql(u8, &changed, &got));
}
