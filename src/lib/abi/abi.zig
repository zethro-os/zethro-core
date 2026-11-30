//! Definitions two executables must agree on (01-overview sec. 4). Types, constants and pure
//! functions only: no allocation, no I/O, no global state (OV-09). The one exception is the profile
//! validator (`profile.zig`), which parses ZON and so takes an allocator; it keeps no global state.
//! The build specification (the daemon-to-worker message, 02-cells sec. 3) has its wire form in
//! `spec_wire.zig`; the worker decodes and validates it as untrusted input (OV-03, TB-02).

const std = @import("std");

/// The `cell.zon` profile schema and its validator (10-interfaces sec. 2, R-API-04).
pub const Profile = @import("profile.zig").Profile;
pub const PathRight = @import("profile.zig").PathRight;
pub const validateProfile = @import("profile.zig").validate;
pub const parseProfile = @import("profile.zig").parse;
pub const view_runtime = @import("profile.zig").view_runtime;
pub const view_tmp = @import("profile.zig").view_tmp;
pub const view_home = @import("profile.zig").view_home;
pub const ProfileRefusal = @import("profile.zig").Refusal;
pub const ProfileResult = @import("profile.zig").Result;

/// The capability model: records, the eight types and the attenuation rules (03-capabilities).
pub const cap = @import("capability.zig");

/// The relay's resolver message validator (06-network sec. 4) and its report-channel wire (sec. 5,
/// 7): the capless relay frames each event to the daemon, which writes it to the ledger.
pub const dns = @import("dns.zig");
pub const net_wire = @import("net_wire.zig");
pub const sys_deny = @import("sys_deny.zig");
pub const exec_entry = @import("exec_entry.zig");
pub const trace = @import("trace.zig");
pub const relay_conf = @import("relay_conf.zig");
pub const net_host = @import("net_host.zig");
pub const tls_hello = @import("tls_hello.zig");
pub const http_head = @import("http_head.zig");
pub const models_conf = @import("models_conf.zig");
pub const model_req = @import("model_req.zig");
pub const model_wire = @import("model_wire.zig");
pub const model_budget = @import("model_budget.zig");
pub const model_fields = @import("model_fields.zig");
pub const model_server = @import("model_server.zig");

/// The build specification's wire form on the daemon-to-worker pipe (`spec_wire.zig`).
pub const encodeSpec = @import("spec_wire.zig").encodeSpec;
pub const decodeSpec = @import("spec_wire.zig").decodeSpec;
pub const encodedSpecLen = @import("spec_wire.zig").encodedSpecLen;
pub const SpecWireError = @import("spec_wire.zig").SpecWireError;
pub const spec_max_mounts = @import("spec_wire.zig").spec_max_mounts;
pub const spec_max_net_ports = @import("spec_wire.zig").spec_max_net_ports;

/// A profile hash: the SHA-256 of the validated `cell.zon` bytes (CL-01, R-CELL-06).
pub const profile_len = 32;

/// The cell's identity (02-cells sec. 1). Fixed when the cell is requested.
pub const Identity = struct {
    host: u64,
    id: u64,
    parent: u64,
    profile: [profile_len]u8,
};

/// How one entry of the view is mounted (02-cells sec. 5).
pub const MountKind = enum(u8) {
    /// Part of the runtime view: a read-only bind, `nosuid`, `nodev`.
    runtime_ro,
    /// A path capability without write: a read-only bind, `nosuid`, `nodev`.
    path_ro,
    /// A path capability with write: an overlay whose lower is the host tree.
    path_rw,
    /// Scratch (`/tmp` and the cell's home directory): an overlay over an empty lower.
    scratch,
    /// A server cell's socket directory: a read-write bind, `nosuid`, `nodev`, `noexec`, the one
    /// host directory a cell writes without an overlay (02-cells SV-02).
    server_sock,
    /// The file of an `exec` capability: nothing is mounted, and Landlock grants `EXECUTE` on that
    /// file alone, at `target` (03-capabilities EX-10). No source.
    exec_file,
};

/// One mount of the cell's view. `source` is the host tree for a bind or an overlay lower (empty
/// for scratch); `target` is the path inside the cell. `exec` is set when the path capability
/// carries the `exec` right (TY-03), so the worker grants Landlock `EXECUTE` on the tree (LL-04).
pub const Mount = struct {
    kind: MountKind,
    source: []const u8,
    target: []const u8,
    exec: bool = false,
};

/// The size of the subordinate-identifier range the package reserves for `zcore` (CB-06).
pub const subid_count: u32 = 65536;
/// The cell's own user and group inside its namespace (CL-04).
pub const cell_uid: u32 = 1000;
pub const cell_gid: u32 = 1000;

/// The loopback TCP port the model gateway listens on inside a cell's netns (08-models GW-01).
pub const gateway_port: u16 = 8740;

/// The command a cell runs: the binary the worker execs (step 11) and its argument vector.
/// The interpreter is the runtime view's; the worker grants EXECUTE on both (LL-04, EX-05).
pub const Command = struct {
    exec_path: [:0]const u8,
    interpreter: [:0]const u8,
    argv: []const [:0]const u8,
};

/// What makes a cell a server cell (02-cells sec. 15): the SHA-256 the executable (descriptor 4)
/// and the model file (descriptor 5) must hash to before the cell is built (SV-03).
pub const Server = struct {
    exe_sha256: [32]u8,
    model_sha256: [32]u8,
};

/// The least a writable layer may be, and its size for a cell of `memory_max` bytes whose
/// profile asks `write_mib`: that, or half the memory limit, never above three quarters of it,
/// so that the capture has memory beside a full layer (FV-09, CG-04).
pub const layer_min: u64 = 1 << 20;
pub fn layerBytes(write_mib: ?u32, memory_max: u64) u64 {
    const asked = if (write_mib) |m| @as(u64, m) << 20 else memory_max / 2;
    return @max(layer_min, @min(asked, memory_max - memory_max / 4));
}

pub const BuildSpec = struct {
    identity: Identity,
    /// The host identifier of `zcore`, mapped to cell 0 (CB-07).
    zcore_host_id: u32,
    /// The first identifier of the reserved subordinate range (CB-06).
    subid_base: u32,
    /// The view, in the order the worker mounts it (02-cells sec. 5).
    mounts: []const Mount,
    /// The cell's host name, `cell-<id>` (step 5).
    hostname: []const u8,
    /// Whether the cell has a network beyond loopback (step 6, a `net` capability).
    net: bool,
    /// A `model` cell: the cell binds the gateway listener while ns-root and hands it up (GW-01).
    gateway: bool = false,
    /// Whether the agent's own sandbox is enabled (ES-02); user namespaces are always denied.
    agent_sandbox: bool,
    /// The size of the cell's writable layer, a tmpfs the worker mounts on its directory
    /// (02-cells FV-09). No default: a specification that left it out would bound nothing.
    layer_bytes: u64,
    /// The base directory of the cell state the worker writes (FV-02): the cell's directory is
    /// `<state_dir>/cells/<id>/`. A test points it at a writable directory of its own.
    state_dir: []const u8 = "/var/lib/zcore",
    /// The command to exec (step 11); null runs a test body instead (the held-mode tests).
    command: ?Command = null,
    /// The host path of the cell's own listening socket, which the worker binds into the view
    /// at `/run/zcore/cell.sock` (10-interfaces sec. 1, HD-01). The daemon creates and owns the
    /// socket; null leaves the cell without one (the held-mode tests, which have no daemon).
    cell_sock: ?[]const u8 = null,
    /// Whether the cell's `upper/` directories were materialized from a snapshot before the
    /// build (rollback step 4 and fork FK-03, 05-snapshots): the worker then keeps them (it
    /// still clears `work/` and `root/`), so the overlay mounts over the restored upper. Without
    /// it the build starts from an empty upper (the ephemeral-overlay default).
    from_snapshot: bool = false,
    /// The cell's nftables ruleset (06-network sec. 3), rendered by the daemon from its `net`
    /// capabilities (`linux.renderNft`); null when the cell has none. When present, the worker
    /// brings up `zc0` and applies the ruleset with `/usr/sbin/nft -f` in the cell's network
    /// namespace before the command runs (NF-04, NF-05). `net` is set with it.
    nft_rules: ?[]const u8 = null,
    /// The TCP ports of the cell's `net` capabilities and whether each allows connect/listen, so
    /// the worker grants the matching Landlock rule (a cell with `ACCESS_NET` handled but no port
    /// rule cannot open any TCP connection, LL-06). The nftables rules confine the address.
    net_ports: []const NetPort = &.{},
    /// A server cell (02-cells sec. 15, 08-models MP-03): the hashes its two descriptors must match.
    server: ?Server = null,
    /// From `SO_PEERCRED`: path capabilities' trees are opened as this user and group and mapped
    /// to the cell's (02-cells step 1a). Null for a server cell and the held-mode tests.
    requester: ?Requester = null,
};

pub const Requester = struct { uid: u32, gid: u32 };

/// A TCP port a `net` capability names, with its rights (06-network sec. 2); the worker turns it
/// into a Landlock `CONNECT_TCP`/`BIND_TCP` rule.
pub const NetPort = struct { port: u16, connect: bool, listen: bool };

/// CB-06: the host identifier for cell `id` is `subid_base + (id mod 65536)`. The caller
/// skips an identifier still used by a cell that has not ended; this gives the base value.
pub fn cellHostId(subid_base: u32, id: u64) u32 {
    return subid_base + @as(u32, @intCast(id % subid_count));
}

/// The worker's check of a specification (OV-03); in `spec_validate.zig`.
pub const SpecError = @import("spec_validate.zig").SpecError;
pub const validate = @import("spec_validate.zig").validate;

// --- The run protocol (01-overview sec. 2) ---------------------------------------------
//
// The shapes are `run_wire.zig`; its names are re-exported here so a caller reaches them as
// `abi` (01-overview sec. 4). `run` is an op of the socket protocol (`wire.zig`); the socket
// transport is `lib` for the client and the daemon for the server.
pub const daemon_sock = @import("run_wire.zig").daemon_sock;
pub const run_max_argv = @import("run_wire.zig").run_max_argv;
pub const run_max_arg_len = @import("run_wire.zig").run_max_arg_len;
pub const Budget = @import("run_wire.zig").Budget;
pub const RunResult = @import("run_wire.zig").RunResult;
pub const RunError = @import("run_wire.zig").RunError;
pub const RunArgs = @import("run_wire.zig").RunArgs;
pub const EndResult = @import("run_wire.zig").EndResult;
pub const resultFromEnd = @import("run_wire.zig").resultFromEnd;
pub const encodeEnd = @import("run_wire.zig").encodeEnd;
pub const encodeEndFor = @import("run_wire.zig").encodeEndFor;

// --- The socket protocol (10-interfaces sec. 1) ----------------------------------------
//
// The JSON frame protocol of the daemon and per-cell sockets lives in `wire.zig`; like the
// profile validator it parses external input and so takes an allocator (SP-02, TB-02).
pub const wire = @import("wire.zig");

// --- The ledger entry (04-ledger sec. 2) -----------------------------------------------
//
// The entry's fixed binary form, the kinds table, the LE-03 validator and the LE-01 hash are
// `ledger_wire.zig`; re-exported so the daemon and `zc ledger verify` reach them as `abi`.
pub const LedgerEntry = @import("ledger_wire.zig").Entry;
pub const LedgerKind = @import("ledger_wire.zig").Kind;
pub const LedgerOutcome = @import("ledger_wire.zig").Outcome;
pub const LedgerError = @import("ledger_wire.zig").EntryError;
pub const encodeEntry = @import("ledger_wire.zig").encodeEntry;
pub const decodeEntry = @import("ledger_wire.zig").decodeEntry;
pub const encodedEntryLen = @import("ledger_wire.zig").encodedEntryLen;
pub const hashEntry = @import("ledger_wire.zig").hashEntry;
pub const walkChain = @import("ledger_wire.zig").walk;
pub const walkChainFrom = @import("ledger_wire.zig").walkFrom;
pub const Walk = @import("ledger_wire.zig").Walk;
pub const WalkStatus = @import("ledger_wire.zig").WalkStatus;
pub const entry_header_len = @import("ledger_wire.zig").header_len;
pub const entry_max = @import("ledger_wire.zig").max_entry;
pub const entry_hash_len = @import("ledger_wire.zig").hash_len;
pub const max_detail = @import("ledger_wire.zig").max_detail;

// The details of `cap.grant` and `cap.derive` (LC-03, KV-04): `cap_entry.zig`, over
// `cap_wire.zig`'s form of a record.
pub const encodeCapEntry = @import("cap_entry.zig").encode;
pub const decodeGranted = @import("cap_entry.zig").decodeGranted;
pub const decodeDerived = @import("cap_entry.zig").decodeDerived;
pub const capFits = @import("cap_entry.zig").fits;

// The blob store's naming and the capture manifest (04-ledger LB-01, 05-snapshots SN-03,
// SN-08), defined once here so the worker that writes and the library that reads agree (C05.1).
pub const blob = @import("blob.zig");
pub const manifest = @import("manifest.zig");
pub const merge_record = @import("merge_record.zig");
pub const encodeManifest = @import("manifest.zig").encode;
pub const ManifestReader = @import("manifest.zig").Reader;
pub const ManifestSection = @import("manifest.zig").Section;
pub const ManifestEntry = @import("manifest.zig").Entry;
pub const ManifestKind = @import("manifest.zig").Kind;
pub const ManifestError = @import("manifest.zig").Error;
pub const hashManifest = @import("manifest.zig").hash;

// The snapshot staging back end and its file-system classification (05-snapshots sec. 4, SB-01
// to SB-03), defined once here so the daemon that probes and the worker that stages agree.
pub const BackEnd = @import("back_end.zig").BackEnd;
pub const backEndFromStatfsType = @import("back_end.zig").fromStatfsType;

// The segment seal and its hybrid signature (04-ledger sec. 4) are `ledger_seal.zig`.
pub const Seal = @import("ledger_seal.zig").Seal;
pub const SealKeys = @import("ledger_seal.zig").Keys;
pub const SealPubKeys = @import("ledger_seal.zig").PubKeys;
pub const signSeal = @import("ledger_seal.zig").sign;
pub const verifySeal = @import("ledger_seal.zig").verify;
pub const encodeSeal = @import("ledger_seal.zig").encodeSeal;
pub const decodeSeal = @import("ledger_seal.zig").decodeSeal;
pub const hashSeal = @import("ledger_seal.zig").hashSeal;
pub const pubKeysToBytes = @import("ledger_seal.zig").pubKeysToBytes;
pub const pubKeysFromBytes = @import("ledger_seal.zig").pubKeysFromBytes;
pub const seal_pub_bytes_len = @import("ledger_seal.zig").pub_bytes_len;
pub const seal_len = @import("ledger_seal.zig").seal_len;
pub const seal_seed_len = @import("ledger_seal.zig").seed_len;
pub const seal_key_id = @import("ledger_seal.zig").key_id;
pub const hostId = @import("ledger_seal.zig").hostId;
pub const endsInSeal = @import("ledger_seal.zig").endsInSeal;
pub const cutShort = @import("ledger_check.zig").cutShort;
/// One stream checked over its segments (04-ledger sec. 10), for `zc` and the daemon (CM-12).
pub const ledger_check = @import("ledger_check.zig");
// What the package installed, which the worker and the gateway check their caller by (OV-14).
pub const install = @import("install.zig");

test "cell host identifier wraps within the reserved range (CB-06)" {
    try std.testing.expectEqual(@as(u32, 165536), cellHostId(165536, 0));
    try std.testing.expectEqual(@as(u32, 165537), cellHostId(165536, 1));
    try std.testing.expectEqual(@as(u32, 165536), cellHostId(165536, subid_count));
    try std.testing.expectEqual(@as(u32, 165537), cellHostId(165536, subid_count + 1));
}

test {
    _ = @import("profile.zig");
    _ = @import("capability.zig");
    _ = @import("spec_wire.zig");
    _ = @import("spec_validate.zig");
    _ = @import("run_wire.zig");
    _ = @import("wire.zig");
    _ = @import("ledger_wire.zig");
    _ = @import("ledger_seal.zig");
    _ = @import("ledger_check.zig");
    _ = @import("ledger_check_test.zig");
    _ = @import("cap_wire.zig");
    _ = @import("cap_entry_test.zig");
    _ = @import("merge_record_test.zig");
    _ = @import("cap_wire_test.zig");
    _ = @import("ledger_mutation_test.zig");
    _ = @import("manifest.zig");
    _ = @import("blob.zig");
    _ = @import("back_end.zig");
    _ = @import("dns.zig");
    _ = @import("net_wire.zig");
    _ = @import("sys_deny.zig");
    _ = @import("exec_entry.zig");
    _ = @import("relay_conf.zig");
    _ = @import("tls_hello.zig");
    _ = @import("http_head.zig");
    _ = .{ @import("models_conf.zig"), @import("model_req.zig"), @import("model_wire.zig"), @import("model_budget.zig"), @import("model_fields.zig"), @import("model_server.zig") };
}
