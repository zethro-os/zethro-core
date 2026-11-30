//! The host secret store (03-capabilities SE-01, R-SEC-05): a secret is held by the host in a file
//! readable only by the daemon; only its name appears in a profile or the ledger (SE-03). The store
//! is a directory of one file per secret name, owner `zcore`, mode 0600. The daemon reads a value by
//! name to deliver it -- as a sealed memory descriptor to the cell (SE-02 `fd`) or as a proxy header
//! the relay adds (SE-02 `proxy`, 06-network NY-06). The value never enters the cell's environment,
//! arguments, profile, build specification or ledger content (SE-03, R-CAP-05, TB-03).

const std = @import("std");
const l = std.os.linux;

/// The largest secret value the store delivers. A secret is a token or key, not a file; this bounds
/// the read and the delivered descriptor.
pub const max_value = 64 * 1024;

/// The store, a descriptor on the secret directory (or -1 when the directory is absent, which makes
/// every delivery fail closed). The daemon opens it once at start and reads through it, so a secret
/// is always resolved against this directory and never a path a cell could influence (SC-11).
pub const Store = struct {
    dir_fd: l.fd_t = -1,

    /// Opens the secret directory. A missing directory yields a store that denies every delivery
    /// (no secrets configured), not an error: a profile may name no secret.
    pub fn open(dir: [:0]const u8) Store {
        const rc = l.open(dir.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
        return .{ .dir_fd = if (l.errno(rc) == .SUCCESS) @intCast(rc) else -1 };
    }

    pub fn close(self: *Store) void {
        if (self.dir_fd >= 0) _ = l.close(self.dir_fd);
        self.dir_fd = -1;
    }

    /// Reads the value of secret `name` into `buf`, or null if the store is absent, the name is not
    /// a valid secret name, the file is missing, or the value does not fit. The file is opened
    /// through the directory descriptor without following a symbolic link (SC-11).
    pub fn read(self: Store, name: []const u8, buf: []u8) ?[]const u8 {
        if (self.dir_fd < 0 or !validName(name)) return null;
        var nz: [65]u8 = undefined;
        if (name.len >= nz.len) return null;
        @memcpy(nz[0..name.len], name);
        nz[name.len] = 0;
        const rc = l.openat(self.dir_fd, @ptrCast(&nz), .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0);
        if (l.errno(rc) != .SUCCESS) return null;
        const fd: l.fd_t = @intCast(rc);
        defer _ = l.close(fd);
        var n: usize = 0;
        while (n < buf.len) {
            const r = l.read(fd, buf[n..].ptr, buf.len - n);
            if (l.errno(r) != .SUCCESS) return null;
            if (r == 0) break;
            n += @intCast(r);
        }
        if (n == buf.len) return null; // did not reach end of file: too large
        return buf[0..n];
    }

    /// Whether the store holds secret `name`, by opening it without reading it (10-interfaces CM-09).
    pub fn holds(self: Store, name: []const u8) bool {
        if (self.dir_fd < 0 or !validName(name)) return false;
        var nz: [65]u8 = undefined;
        @memcpy(nz[0..name.len], name);
        nz[name.len] = 0;
        const rc = l.openat(self.dir_fd, @ptrCast(&nz), .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0);
        if (l.errno(rc) != .SUCCESS) return false;
        _ = l.close(@intCast(rc));
        return true;
    }

    /// Delivers secret `name` as a sealed, read-only memory descriptor (SE-02 `fd`): the value is
    /// written to an anonymous `memfd`, which is then sealed against writing, growing and shrinking
    /// and rewound, so the holder can only read the exact bytes. Returns the descriptor, or -1 on
    /// any failure. The caller passes it to the cell over `SCM_RIGHTS` and closes its own copy.
    pub fn deliver(self: Store, name: []const u8) l.fd_t {
        var vbuf: [max_value]u8 = undefined;
        const val = self.read(name, &vbuf) orelse return -1;
        const mrc = l.memfd_create("zc-secret", l.MFD.CLOEXEC | l.MFD.ALLOW_SEALING);
        if (l.errno(mrc) != .SUCCESS) return -1;
        const fd: l.fd_t = @intCast(mrc);
        if (!writeAll(fd, val)) {
            _ = l.close(fd);
            return -1;
        }
        const seals = l.F.SEAL_SEAL | l.F.SEAL_WRITE | l.F.SEAL_GROW | l.F.SEAL_SHRINK;
        if (l.errno(l.fcntl(fd, l.F.ADD_SEALS, seals)) != .SUCCESS) {
            _ = l.close(fd);
            return -1;
        }
        if (l.errno(l.lseek(fd, 0, l.SEEK.SET)) != .SUCCESS) {
            _ = l.close(fd);
            return -1;
        }
        return fd;
    }
};

/// A secret name is the LDH name the profile validator already accepted (1 to 64 letters, digits or
/// hyphens). Rechecked here so the store never opens a path with `/`, `.` or a leading dash as a
/// name, regardless of how the record was built (defence in depth, SC-02).
pub fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false;
    for (name) |c| {
        const ok = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '-';
        if (!ok) return false;
    }
    return true;
}

fn writeAll(fd: l.fd_t, buf: []const u8) bool {
    var off: usize = 0;
    while (off < buf.len) {
        const w = l.write(fd, buf[off..].ptr, buf.len - off);
        if (l.errno(w) != .SUCCESS or w == 0) return false;
        off += @intCast(w);
    }
    return true;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "validName accepts LDH names and rejects path characters" {
    try t.expect(validName("registry-token"));
    try t.expect(validName("Tok3n"));
    try t.expect(!validName(""));
    try t.expect(!validName("a/b"));
    try t.expect(!validName("../etc/shadow"));
    try t.expect(!validName("a.b"));
}

test "the store reads a value and delivers it as a sealed, read-only memfd" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dfd: l.fd_t = tmp.dir.handle;
    // Write the secret file through the directory descriptor (owner-only, mode 0600).
    const wrc = l.openat(dfd, "api-key", .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    try t.expect(l.errno(wrc) == .SUCCESS);
    const wfd: l.fd_t = @intCast(wrc);
    try t.expect(writeAll(wfd, "s3cr3t-value"));
    _ = l.close(wfd);
    const store = Store{ .dir_fd = dfd };

    var vbuf: [64]u8 = undefined;
    try t.expectEqualStrings("s3cr3t-value", store.read("api-key", &vbuf) orelse return error.TestUnexpectedResult);
    try t.expect(store.read("missing", &vbuf) == null);
    try t.expect(store.read("../secrets", &vbuf) == null);

    const fd = store.deliver("api-key");
    try t.expect(fd >= 0);
    defer _ = l.close(fd);
    // The descriptor reads back the exact value.
    var rb: [64]u8 = undefined;
    const got = l.read(fd, &rb, rb.len);
    try t.expectEqual(@as(usize, 12), got);
    try t.expectEqualStrings("s3cr3t-value", rb[0..12]);
    // The seal forbids writing: a write fails.
    try t.expect(l.errno(l.write(fd, "x", 1)) != .SUCCESS);
}
