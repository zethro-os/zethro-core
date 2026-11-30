//! The capability model (03-capabilities sec. 2, 3, 6): the record a capability lives in,
//! the eight types with their rights and resources as closed sets (TY-01), and the pure
//! attenuation checks that decide whether one record is a subset of another (AT-03). The
//! per-cell tables that hold records and the exec pinning are built on this (daemon side).
//!
//! Pure: types and functions only, no allocation, no I/O (OV-09). Slices in a resource are
//! borrowed from the table that owns the record.

const std = @import("std");
const profile = @import("profile.zig");

/// The length of a content hash (SHA-256).
pub const hash_len = 32;

/// The eight capability types (sec. 3).
pub const Type = enum(u8) { path, exec, net, secret, model, budget, spawn, ledger };

/// How a record came to be (sec. 2).
pub const Origin = enum(u8) { profile, runtime, grant, derived };

/// A record changes state once, from live to revoked (CR-02).
pub const State = enum(u8) { live, revoked };

/// A cell's stream of the ledger it may read (TY-05).
pub const LedgerStream = enum(u8) { own, descendants };

/// Every right any type defines. Each type allows only a subset (`rightsOf`), so a right
/// outside its type is refused at validation (TY-01).
pub const Right = enum(u8) {
    read,
    write,
    exec,
    run,
    connect,
    listen,
    fd,
    proxy,
    call,
    consume,
    allocate,
    create,
};

pub const RightSet = std.enums.EnumSet(Right);

/// The closed set of rights a type defines (sec. 3).
pub fn rightsOf(t: Type) RightSet {
    return switch (t) {
        .path => RightSet.initMany(&.{ .read, .write, .exec }),
        .exec => RightSet.initOne(.run),
        .net => RightSet.initMany(&.{ .connect, .listen }),
        .secret => RightSet.initMany(&.{ .fd, .proxy }),
        .model => RightSet.initOne(.call),
        .budget => RightSet.initMany(&.{ .consume, .allocate }),
        .spawn => RightSet.initOne(.create),
        .ledger => RightSet.initOne(.read),
    };
}

/// Budget amounts per dimension (BU-01); money is millionths of the host currency (TY-04).
/// An absent dimension is zero, except `net_bytes`, which null leaves unenforced.
pub const Budget = struct {
    cpu_ns: u64 = 0,
    memory_bytes: u64 = 0,
    wall_ns: u64 = 0,
    tokens: u64 = 0,
    money: u64 = 0,
    net_bytes: ?u64 = null,
};

/// The resource a record names, typed by `Type` (sec. 2, 3).
pub const Resource = union(Type) {
    /// A canonical absolute path (the tree).
    path: []const u8,
    exec: Exec,
    net: Net,
    /// The name of a host secret (sec. 10).
    secret: []const u8,
    model: Model,
    budget: Budget,
    spawn: Spawn,
    ledger: LedgerStream,

    pub const Exec = struct {
        path: []const u8,
        hash: [hash_len]u8,
        args: profile.ArgPolicy,
    };
    pub const Net = struct {
        hosts: []const []const u8,
        ports: []const u16,
        protocols: []const []const u8,
    };
    pub const Model = struct {
        /// The roles the capability may call.
        roles: []const []const u8,
        /// The handle of the budget it draws from, in the same cell.
        budget_handle: u32,
    };
    pub const Spawn = struct { depth: u8, count: u8 };
};

/// The identity of the cell that holds a record (02-cells sec. 1), enough to key a table.
pub const CellId = struct {
    host: u64,
    id: u64,
};

/// A reference to a record: the holder and its handle. Used for `parent` (CR-02) and in
/// refusals (AT-02).
pub const Ref = struct {
    cell: CellId,
    handle: u32,
};

/// One capability (sec. 2). `handle` is a 32-bit serial within the holder's table, from 1.
pub const Record = struct {
    cell: CellId,
    handle: u32,
    type: Type,
    resource: Resource,
    rights: RightSet,
    origin: Origin,
    parent: ?Ref = null,
    state: State = .live,
    /// A `strict` capability (profile `strict`, PA-08): when revoked, the cell is stopped rather
    /// than the mount detached (RV-02). Only `path`/`exec` profile entries set it.
    strict: bool = false,
    issued: u64 = 0,

    /// Whether the record's rights are all within its type's closed set (TY-01).
    pub fn rightsValid(r: Record) bool {
        return r.rights.subsetOf(rightsOf(r.type));
    }
};

// --- Attenuation (sec. 6): is `derived` a subset of `source`? (AT-01, AT-03) -------------

/// Whether a derived record is a subset of its source by the rule of its type (sec. 6). Both
/// must be the same type; the rights must be a subset, and the resource must satisfy the
/// per-type rule. A widening is not a subset and is refused by the caller (AT-02).
pub fn attenuates(source: Record, derived: Record) bool {
    if (source.type != derived.type) return false;
    // Each resource's union tag must match its record's type; a record whose tag and type
    // disagree is malformed and attenuates nothing (rather than reading the wrong field).
    if (std.meta.activeTag(source.resource) != source.type) return false;
    if (std.meta.activeTag(derived.resource) != derived.type) return false;
    if (!derived.rights.subsetOf(source.rights)) return false;
    return switch (source.resource) {
        .path => |tree| pathBeneath(derived.resource.path, tree),
        .exec => |e| execSubset(e, derived.resource.exec),
        .net => |n| netSubset(n, derived.resource.net),
        .secret => |name| std.mem.eql(u8, name, derived.resource.secret),
        .model => |m| modelSubset(m, derived.resource.model),
        .budget => |b| budgetSubset(b, derived.resource.budget),
        .spawn => |s| derived.resource.spawn.depth < s.depth and derived.resource.spawn.count <= s.count,
        // ledger records are not derived (TY-05); a ledger "derivation" is never a subset.
        .ledger => false,
    };
}

/// A canonical path `a` is the tree `b` or lies beneath it, compared component by component
/// (sec. 6, `path`). Both are canonical absolute paths.
pub fn pathBeneath(a: []const u8, b: []const u8) bool {
    if (std.mem.eql(u8, a, b)) return true;
    if (std.mem.eql(u8, b, "/")) return true; // everything is beneath the root
    // `a` is beneath `b` when `a` starts with `b` followed by a path separator.
    if (a.len <= b.len) return false;
    if (!std.mem.startsWith(u8, a, b)) return false;
    return a[b.len] == '/';
}

fn execSubset(source: Resource.Exec, derived: Resource.Exec) bool {
    if (!std.mem.eql(u8, source.path, derived.path)) return false;
    if (!std.mem.eql(u8, &source.hash, &derived.hash)) return false;
    return argPolicySubset(source.args, derived.args);
}

/// Every argument vector the derived policy accepts is accepted by the source policy. PZ-01
/// states `.none` is a subset of every policy, but `.none` permits the empty argument vector,
/// which a prefix policy without an empty prefix does not accept; treating `.none` as a subset
/// there would grant a mediated invocation the source cannot make. This takes the sound rule:
/// `.none` is a subset only when the source accepts the empty vector. (PZ-01 recommended for
/// revision; see the evidence.)
pub fn argPolicySubset(source: profile.ArgPolicy, derived: profile.ArgPolicy) bool {
    return switch (derived) {
        .none => sourceAcceptsEmpty(source),
        .any => source == .any, // .any is a subset only of .any
        .prefixes => |dp| switch (source) {
            .any => true,
            .none => false,
            .prefixes => |sp| prefixesSubset(dp, sp),
        },
    };
}

/// Whether a source policy accepts the empty argument vector (the one `.none` permits).
fn sourceAcceptsEmpty(source: profile.ArgPolicy) bool {
    return switch (source) {
        .none, .any => true,
        .prefixes => |sp| for (sp) |pre| {
            if (pre.len == 0) break true;
        } else false,
    };
}

/// Prefix policy A is a subset of B when every prefix of A begins with some prefix of B
/// (PZ-01).
fn prefixesSubset(a: []const []const []const u8, b: []const []const []const u8) bool {
    for (a) |pa| {
        var covered = false;
        for (b) |pb| {
            if (prefixBeginsWith(pa, pb)) {
                covered = true;
                break;
            }
        }
        if (!covered) return false;
    }
    return true;
}

/// Argument vector `pa` begins with `pb`: `pb` is no longer and every element matches.
fn prefixBeginsWith(pa: []const []const u8, pb: []const []const u8) bool {
    if (pb.len > pa.len) return false;
    for (pb, 0..) |seg, i| if (!std.mem.eql(u8, seg, pa[i])) return false;
    return true;
}

/// Every host of `derived` is equal to or beneath a host of `source`, and its ports and
/// protocols are subsets (sec. 6, `net`). Host matching is by name for now; address-prefix
/// containment arrives with the network increment (C06).
fn netSubset(source: Resource.Net, derived: Resource.Net) bool {
    for (derived.hosts) |dh| {
        var covered = false;
        for (source.hosts) |sh| {
            if (hostBeneath(dh, sh)) {
                covered = true;
                break;
            }
        }
        if (!covered) return false;
    }
    if (!u16SliceSubset(derived.ports, source.ports)) return false;
    return strSliceSubset(derived.protocols, source.protocols);
}

/// Host `a` equals `b` or is a subdomain of `b` (`x.b` is beneath `b`).
pub fn hostBeneath(a: []const u8, b: []const u8) bool {
    if (std.mem.eql(u8, a, b)) return true;
    return a.len > b.len + 1 and a[a.len - b.len - 1] == '.' and std.mem.endsWith(u8, a, b);
}

fn modelSubset(source: Resource.Model, derived: Resource.Model) bool {
    return strSliceSubset(derived.roles, source.roles);
    // The budget handle is not compared here (the handles name records in different cells).
    // That it names a live budget the derived record's own cell holds is checked by the table
    // when the model capability is created (`caps.derive`, sec. 6, `model`).
}

/// Every amount of `derived` is at most the source's (sec. 6, `budget`; the subtraction from
/// the source's remainder is the table's, sec. 11). `net_bytes` null means unenforced.
pub fn budgetSubset(source: Budget, derived: Budget) bool {
    if (derived.cpu_ns > source.cpu_ns) return false;
    if (derived.memory_bytes > source.memory_bytes) return false;
    if (derived.wall_ns > source.wall_ns) return false;
    if (derived.tokens > source.tokens) return false;
    if (derived.money > source.money) return false;
    // net_bytes null means unenforced, i.e. unlimited (BU-01), unlike the other dimensions.
    // An unlimited derived amount is a subset only of an unlimited source; a finite derived
    // amount is a subset of an unlimited source, or of a finite source it does not exceed.
    if (derived.net_bytes) |dn| {
        if (source.net_bytes) |sn| {
            if (dn > sn) return false;
        }
    } else if (source.net_bytes != null) {
        return false; // unlimited derived from a bounded source is a widening
    }
    return true;
}

fn u16SliceSubset(a: []const u16, b: []const u16) bool {
    for (a) |x| {
        var in = false;
        for (b) |y| if (x == y) {
            in = true;
            break;
        };
        if (!in) return false;
    }
    return true;
}

fn strSliceSubset(a: []const []const u8, b: []const []const u8) bool {
    for (a) |x| {
        var in = false;
        for (b) |y| if (std.mem.eql(u8, x, y)) {
            in = true;
            break;
        };
        if (!in) return false;
    }
    return true;
}

test {
    _ = @import("capability_test.zig");
}
