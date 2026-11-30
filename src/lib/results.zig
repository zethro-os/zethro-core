//! What each `zc` command prints (10-interfaces CM-04 to CM-06): one record type a command, its
//! JSON form with `v` first, and its text rendered by the one `text` function of that type from
//! the record alone, so the text says nothing the record does not. Fields are only ever added at
//! a record's end within a protocol version (CM-05).

const std = @import("std");
const abi = @import("abi");

const W = std.Io.Writer;
const v_now = abi.wire.version;

/// `zc run` and `zc fork` (SP-11): how the cell ended; `fork` also names its source.
pub const Run = struct {
    v: u32 = v_now,
    cell: u64,
    status: []const u8,
    code: ?u32 = null,
    budget: ?[]const u8 = null,
    cause: ?[]const u8 = null,
    source: ?u64 = null,

    pub fn text(s: Run, w: *W) W.Error!void {
        try w.print("cell {d} {s}", .{ s.cell, s.status });
        if (s.code) |c| try w.print(" code {d}", .{c});
        if (s.budget) |b| try w.print(" budget {s}", .{b});
        if (s.cause) |c| try w.print(" cause {s}", .{c});
        if (s.source) |c| try w.print(" source {d}", .{c});
    }
};

/// One cell of `zc ls` (02-cells DL-31): `command` in hex, shown decoded and escaped (CM-02).
pub const LsCell = struct { id: u64, parent: u64, state: []const u8, cause: []const u8, command: []const u8 };

pub const Ls = struct {
    v: u32 = v_now,
    cells: []const LsCell,

    /// The cells as a tree, a child below its parent and indented by depth (DL-32).
    pub fn text(s: Ls, w: *W) W.Error!void {
        for (s.cells) |c| if (c.parent == 0 or !hasCell(s.cells, c.parent)) try lsTree(s.cells, c, 0, w);
    }
};

fn hasCell(cells: []const LsCell, id: u64) bool {
    for (cells) |c| if (c.id == id) return true;
    return false;
}

fn lsTree(cells: []const LsCell, c: LsCell, depth: usize, w: *W) W.Error!void {
    if (depth > 64) return;
    try w.splatByteAll(' ', 2 * depth);
    try w.print("{d} {s} {s} ", .{ c.id, c.state, c.cause });
    try escapeHexTo(w, c.command);
    try w.writeByte('\n');
    var i = cells.len; // children oldest first
    while (i > 0) {
        i -= 1;
        if (cells[i].parent == c.id and cells[i].id != c.id) try lsTree(cells, cells[i], depth + 1, w);
    }
}

pub const Grant = struct {
    v: u32 = v_now,
    cell: u64,
    handle: u32,

    pub fn text(s: Grant, w: *W) W.Error!void {
        try w.print("cell {d} handle {d}", .{ s.cell, s.handle });
    }
};

pub const Revoke = struct {
    v: u32 = v_now,
    cell: u64,
    revoked: []const u32,

    pub fn text(s: Revoke, w: *W) W.Error!void {
        try w.print("cell {d} revoked", .{s.cell});
        for (s.revoked) |h| try w.print(" {d}", .{h});
    }
};

/// A ledger entry as a JSON line, keys in the order of sec. 6 (JX-01), `v` the entry's version.
/// Its text is the human line of `ledger_dump`, which also decodes the detail.
pub const LedgerLine = struct {
    v: u16,
    seq: u64,
    time: u64,
    cell: u64,
    parent: u64,
    handle: u32,
    time_utc: []const u8,
    kind: []const u8,
    host: []const u8,
    profile: []const u8,
    content: []const u8,
    prev: []const u8,
    hash: []const u8,
    outcome: []const u8,
    detail: []const u8,
};

pub const Verify = struct {
    v: u32 = v_now,
    ok: bool,
    streams: u32,
    entries: u64,
    failure: ?[]const u8 = null,

    pub fn text(s: Verify, w: *W) W.Error!void {
        try w.print("ok {} streams {d} entries {d}", .{ s.ok, s.streams, s.entries });
        if (s.failure) |f| try w.print(" failure {s}", .{f});
    }
};

/// The latest host seal (CM-14): its segment and its hash in hex, kept off the host.
pub const Head = struct {
    v: u32 = v_now,
    segment: u32,
    seal: []const u8,

    pub fn text(s: Head, w: *W) W.Error!void {
        try w.print("segment {d} seal {s}", .{ s.segment, s.seal });
    }
};

pub const Keys = struct {
    v: u32 = v_now,
    host: []const u8,
    ed25519: []const u8,
    ml_dsa_65: []const u8,

    pub fn text(s: Keys, w: *W) W.Error!void {
        try w.print("host {s}\ned25519 {s}\nml_dsa_65 {s}", .{ s.host, s.ed25519, s.ml_dsa_65 });
    }
};

pub const Snap = struct {
    v: u32 = v_now,
    cell: u64,
    snapshot: []const u8,

    pub fn text(s: Snap, w: *W) W.Error!void {
        try w.print("cell {d} snapshot {s}", .{ s.cell, s.snapshot });
    }
};

pub const Rollback = Snap;

pub const Change = struct { path: []const u8, change: []const u8 };

pub const Diff = struct {
    v: u32 = v_now,
    cell: u64,
    a: []const u8,
    b: []const u8,
    changes: []const Change,

    pub fn text(s: Diff, w: *W) W.Error!void {
        try w.print("cell {d} a {s} b {s}", .{ s.cell, s.a, s.b });
        for (s.changes) |c| {
            try w.print("\n{s} ", .{c.change});
            try escapeTo(w, c.path);
        }
    }
};

pub const Merge = struct {
    v: u32 = v_now,
    cell: u64,
    hash: []const u8,
    applied: []const []const u8,
    conflicts: []const []const u8,
    refused: []const []const u8,

    pub fn text(s: Merge, w: *W) W.Error!void {
        try w.print("cell {d} hash {s}", .{ s.cell, s.hash });
        inline for (.{ "applied", "conflicts", "refused" }) |name| {
            try w.print("\n{s}", .{name});
            for (@field(s, name)) |p| {
                try w.writeByte(' ');
                try escapeTo(w, p);
            }
        }
    }
};

/// A merge reverted (05-snapshots MV-11): the `merge.revert` entry's hash first.
pub const Revert = struct {
    v: u32 = v_now,
    cell: u64,
    merge: []const u8,
    entry: []const u8,

    pub fn text(s: Revert, w: *W) W.Error!void {
        try w.print("revert: {s}\ncell {d} merge {s}", .{ s.entry, s.cell, s.merge });
    }
};

/// A merge of a run as `zc merge --list` prints it (MV-13).
pub const MergeItem = struct {
    hash: []const u8,
    paths: usize,
    state: []const u8,
    standing: []const []const u8,
};

/// The merges of a run, newest first (MV-13).
pub const Merges = struct {
    v: u32 = v_now,
    cell: u64,
    merges: []const MergeItem,

    pub fn text(s: Merges, w: *W) W.Error!void {
        try w.print("cell {d}", .{s.cell});
        for (s.merges) |m| {
            try w.print("\n{s} {d} paths {s}", .{ m.hash, m.paths, m.state });
            for (m.standing) |p| {
                try w.writeAll("\n  standing ");
                try escapeTo(w, p);
            }
        }
    }
};

pub const Recover = struct {
    v: u32 = v_now,
    cell: u64,
    snapshot: ?[]const u8 = null,
    files: u64,
    bytes: u64,

    pub fn text(s: Recover, w: *W) W.Error!void {
        try w.print("cell {d}", .{s.cell});
        if (s.snapshot) |x| try w.print(" snapshot {s}", .{x});
        try w.print(" files {d} bytes {d}", .{ s.files, s.bytes });
    }
};

pub const Replay = struct {
    v: u32 = v_now,
    cell: u64,
    from: []const u8,
    to: []const u8,
    files: u64,
    bytes: u64,

    pub fn text(s: Replay, w: *W) W.Error!void {
        try w.print("cell {d} from {s} to {s} files {d} bytes {d}", .{ s.cell, s.from, s.to, s.files, s.bytes });
    }
};

/// One cell of `zc top` (CM-08), from the daemon's memory.
pub const TopCell = struct {
    id: u64,
    parent: u64,
    state: []const u8,
    tokens_used: u64,
    money_used: u64,
    budget_left: struct { tokens: u64, money: u64 },
    wall_left_ms: u64,
    last_seq: u64,
    last_kind: []const u8,
};

pub const Top = struct {
    v: u32 = v_now,
    cells: []const TopCell,

    pub fn text(s: Top, w: *W) W.Error!void {
        try w.writeAll("id parent state tokens_used money_used tokens_left money_left wall_left_ms last_seq last_kind");
        for (s.cells) |c| try w.print("\n{d} {d} {s} {d} {d} {d} {d} {d} {d} {s}", .{ c.id, c.parent, c.state, c.tokens_used, c.money_used, c.budget_left.tokens, c.budget_left.money, c.wall_left_ms, c.last_seq, c.last_kind });
    }
};

/// `zc trace` (10-interfaces sec. 8): the ring, oldest first.
pub const Trace = struct {
    v: u32 = v_now,
    capacity: u64,
    written: u64,
    records: []const abi.trace.Line,

    pub fn text(s: Trace, w: *W) W.Error!void {
        try w.print("capacity {d} written {d}", .{ s.capacity, s.written });
        for (s.records) |r| {
            try w.print("\n{d} ", .{r.time});
            try escapeTo(w, r.event);
            try w.print(" {d} {d}", .{ r.a, r.b });
        }
    }
};

pub const Stop = struct {
    v: u32 = v_now,
    cell: u64,
    state: []const u8,

    pub fn text(s: Stop, w: *W) W.Error!void {
        try w.print("cell {d} {s}", .{ s.cell, s.state });
    }
};

/// A failure (CM-04): a daemon code of sec. 5, or `zc`'s own `usage`, `unreachable`, `protocol`.
pub const Failure = struct {
    v: u32 = v_now,
    @"error": struct { code: []const u8, detail: []const u8 },

    pub fn text(s: Failure, w: *W) W.Error!void {
        try w.print("{s}: ", .{s.@"error".code});
        try escapeTo(w, s.@"error".detail);
    }
};

/// `obj` as one JSON object (null fields left out, CM-06) or as its text, ending in a newline.
pub fn render(gpa: std.mem.Allocator, obj: anytype, json: bool) error{OutOfMemory}![]u8 {
    var a = W.Allocating.init(gpa);
    errdefer a.deinit();
    const as_json = json or !@hasDecl(@TypeOf(obj), "text"); // a ledger line's text is `ledger_dump`'s
    if (as_json) {
        std.json.Stringify.value(obj, .{ .emit_null_optional_fields = false }, &a.writer) catch return error.OutOfMemory;
    } else if (@hasDecl(@TypeOf(obj), "text")) obj.text(&a.writer) catch return error.OutOfMemory;
    if (a.written().len == 0 or a.written()[a.written().len - 1] != '\n') a.writer.writeByte('\n') catch return error.OutOfMemory;
    return a.toOwnedSlice();
}

/// Bytes outside 0x20 to 0x7E as `\xNN` (CM-02, SC-04).
fn escapeTo(w: *W, bytes: []const u8) W.Error!void {
    for (bytes) |b| {
        if (b >= 0x20 and b <= 0x7e) try w.writeByte(b) else try w.print("\\x{x:0>2}", .{b});
    }
}

/// Hex text decoded, then escaped; an odd or non-hex string is shown as it is.
fn escapeHexTo(w: *W, hex: []const u8) W.Error!void {
    var buf: [512]u8 = undefined;
    const n = @min(hex.len / 2, buf.len);
    const raw = std.fmt.hexToBytes(buf[0..n], hex[0 .. 2 * n]) catch return escapeTo(w, hex);
    try escapeTo(w, raw);
}

/// `escapeHexTo` into a new string, for the tests of the render rule.
pub fn escapeHex(gpa: std.mem.Allocator, hex: []const u8) error{OutOfMemory}![]u8 {
    var a = W.Allocating.init(gpa);
    escapeHexTo(&a.writer, hex) catch return error.OutOfMemory;
    return a.toOwnedSlice();
}
