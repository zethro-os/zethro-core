# 10 Interfaces

Specification chapter 10. Revision 27, 2026-11-30. Depends on: 01-overview to 09-testing.
Groups: API, TEL.

Everything a programme or a person uses to talk to the Core: the socket protocol and its
versions, the `cell.zon` profile, the host's `models.zon`, the `zc` commands, the error
codes, the JSON lines export of the ledger, per-cell telemetry and the daemon's trace
buffers. Formats here are defined once in `abi` (01-overview sec. 4) and validated where
they enter (07-security sec. 3).

## 1. Socket protocol

| Socket | Path | Who connects | Identity from |
|---|---|---|---|
| Daemon socket | `/run/zcore/zcored.sock`, mode 0660, group `zcore-users` | `zc` and programmes using the library | `SO_PEERCRED` of the connection |
| Per-cell socket | `/run/zcore/cell.sock` inside the cell (HD-01) | Processes of the cell, through the library | The socket that accepted (HD-01) |
| Status channel | A Unix socket pair between the daemon and a cell's process 1 | The worker, then process 1 | The pair itself |
| Gateway control | Per cell: a pipe from the daemon and a sequenced-packet socket pair to it, passed to `zmodel` at start (08-models sec. 1, GW-03, GW-04) | The daemon, which made both | The pair itself |

| # | Rule |
|---|---|
| SP-01 | Every message is a frame: a 4-byte little-endian length, then that many bytes of one JSON object, at most 1 MiB. A longer or malformed frame closes the connection. |
| SP-02 | Every object is parsed into a typed value with `std.json` and unknown fields rejected (`ignore_unknown_fields` false, TB-02); a value outside its allow-list is refused with `bad_message` and the field's name. |
| SP-03 | Requests carry `"v"` (protocol version), `"id"` (a client counter) and `"op"`. A response carries the same `"id"` and either `"ok"` with the result or `"err"` with a code of sec. 5 and a detail. |
| SP-04 | The first request on a connection is `hello` with the client's version N. Daemon version M accepts N equal to M or to M - 1 and answers with M; any other N is refused with `version` (R-API-02). A daemon of version M + 1 therefore serves clients of version M. |
| SP-05 | Descriptors travel only as `SCM_RIGHTS` with the request or response that names them: tree descriptors of `run` (CA-06), the terminal of a cell, sealed secrets (SE-02), blob descriptors of `merge` (BD-12). A message that names a descriptor it does not carry, or carries one it does not name, is refused. |
| SP-06 | No op of release 0.9 is a stream: `ledger.read` is paged on `next` (02-cells DL-29) and `top` is one request, one answer (CM-08). |
| SP-07 | A cell's terminal never passes through the daemon: `run` with a terminal returns the master side of a pseudo-terminal of the cell's own `devpts`, opened by the worker before step 10, and `zc` relays it (07-security SL-01). |
| SP-08 | The protocol version starts at 1 and changes only with a revision of this chapter that lists the change. |
| SP-11 | A `run` ends with a frame `"end"` holding `status` (`exited`, `signalled`, `budget`, `worker_failed`) and its `code` or `budget`. From version 2 it also holds `cause`, the cause of the cell's `cell.end` entry as recorded (02-cells sec. 2), such as `stop:host` or `stop:host capture:truncated` (11-packaging US-04). `cause` is sent only to a client whose request carried version 2, so a client of version 1 receives the frame it always parsed, unknown fields still rejected (SP-02, SP-04). |
| SP-13 | The `end` frame that answers a `spawn` (02-cells DL-21) carries the spawn request's `"id"`, the sub-cell's `cell` and the fields of SP-11, `cause` included for a client of version 2. |
| SP-12 | Every request after the `hello` carries in `"v"` the version the client gave in its `hello`; a request whose `"v"` differs is refused with `version` and the detail `request version differs from the hello`, and nothing of it is done. A connection has one `hello`; a second is refused with `bad_message`. This holds for the requests of SP-03 on the daemon socket, its control connections and the per-cell socket; the later frames of a `merge` conversation are not requests and carry no `"v"`. |

Operations on the daemon socket:

| Op | Arguments | Result | Ledger |
|---|---|---|---|
| `hello` | `version` | `version` | - |
| `run` | Profile bytes, tree descriptors, argument vector, `tty` | Cell `id`; terminal or pipe descriptors | `cell.request`, `cell.start` |
| `ls` | `from`, `max` (at most 64) | The caller's cells, newest first: `id`, `parent`, `state`, `cause`, `command` in hex; `next` (02-cells DL-31) | - |
| `stop` | `cell` | `cell` (CM-07) | `cell.end` |
| `grant` | `cell`, one capability in profile form (CM-09) | `handle` | `cap.grant` |
| `revoke` | `cell`, `handle` | Revoked handles | `cap.revoke` |
| `ledger.read` | `cell`, `from`, `max` (at most 16) | Entries as stored, in hex, and `next` (02-cells DL-29, DL-31) | - |
| `ledger.verify` | `cell`, `head` (optional, 64 hex digits) | LV-01 for the host stream and that cell's: `ok`, `streams`, `entries`, `failure` (CM-12, CM-14) | - |
| `ledger.head` | - | `segment`, and `seal` in hex: the latest seal of the host stream (04-ledger LV-05, CM-14) | - |
| `ledger.keys` | - | `host`, `ed25519`, `ml_dsa_65` in hex (CM-10) | - |
| `snap.read` | `cell`, `snapshot`, `from`, `max` (at most 65536) | The manifest's bytes in hex, and `next`, when the cell's stream names it (DL-33, CM-12) | - |
| `blob.read` | `cell`, `snapshot`, `blob`, `from`, `max` (at most 65536) | A content blob's bytes in hex, and `next`, when the manifest `snapshot` of the cell lists it (CM-12) | - |
| `snap` | `cell` | Snapshot identifier | `file.capture`, `snap.create` |
| `rollback` | `cell`, snapshot | - | `cell.rollback` and what follows |
| `fork` | `cell`, snapshot, optional profile | New cell `id` | `snap.fork` |
| `merge.show` | `cell`, optional snapshot | Change set and blob descriptors | `merge.show` when `zc` reports the hash |
| `merge.approve` | `cell`, point, diff hash | - | `merge.approve` |
| `merge.result` | `cell`, per-path results | - | `merge.result` |
| `top` | - | The run's tree for its requester (CM-08) | - |
| `trace` | - | The daemon's trace ring (sec. 8) | - |

Operations on the per-cell socket:

| Op | Arguments | Result | Ledger |
|---|---|---|---|
| `hello` | `version` | `version`, own cell `id` | - |
| `caps` | - | Own handles with type and rights | - |
| `exec` | `handle` of an exec capability, argument vector | Process ID | `exec` |
| `secret` | `handle` of a secret capability with `fd` | Sealed descriptor | `secret.deliver` |
| `spawn` | `handle` of a spawn capability, profile bytes, `wall_secs` | Sub-cell `id` and its output descriptor; later an `end` frame (02-cells DL-21) | `spawn.request`, `budget.alloc`, `cell.request`; `spawn.refuse` |
| `stop` | Descendant `cell` | - | `cell.end` |
| `ledger.read` | `handle` of a ledger record, own or a descendant's `cell`, `from`, `max` (at most 16) | Entries as stored, in hex, and `next`; `not_found` outside the subtree (02-cells DL-29) | - |
| `tree` | `handle` of the `descendants` record, `from`, `max` (at most 64) | The caller's subtree: `id`, `parent`, `state`, `cause`; `next` (02-cells DL-30) | - |
| `snap.read` | `handle` of the `descendants` record, `cell`, `snapshot`, `from`, `max` (at most 65536) | A descendant's snapshot manifest bytes in hex, and `next` (02-cells DL-33) | - |
| `snap` | Own or a descendant's `cell` | Snapshot identifier | `snap.create` |

| # | Rule |
|---|---|
| SP-09 | `exec` on the per-cell socket is the path on which the argument policy is enforced (EX-04): the daemon checks the vector against the policy, then sends it over the status channel to process 1, which forks and executes it in the cell. |
| SP-10 | Every operation that names a cell other than the caller's own checks the relation first: the daemon socket's caller must be the requester of the cell's top-level ancestor (MG-02); the per-cell socket's caller must be an ancestor (R-DEL-03). |

## 2. Profile `cell.zon`

A profile is a ZON file parsed with `std.zon.parse.fromSlice` into the type `abi.Profile`,
unknown fields rejected; a refusal names the line and the reason (R-API-04).

```zig
.{
    .version = 1,
    .name = "example",
    // Reason and rule for each capability entry (PF-01).
    .command = .{"/usr/bin/sh"},
    .paths = .{
        // Working tree of the task (R-CELL-02).
        .{ .tree = "/home/user/project", .rights = .{ .read, .write }, .strict = false },
    },
    .exec = .{
        // Shell of the task (R-CAP-06).
        .{ .path = "/usr/bin/sh", .sha256 = "<64 hex>", .args = .any },
        // Version control, status only.
        .{
            .path = "/usr/bin/git",
            .sha256 = "<64 hex>",
            .args = .{ .prefixes = .{.{"status"}} },
        },
    },
    .net = .{
        // Package registry (R-NET-02).
        .{
            .hosts = .{"registry.example.org"},
            .ports = .{443},
            .protocols = .{"tls"},
            .rights = .{"connect"},
        },
    },
    .secrets = .{
        // Registry token, added by the relay (R-CAP-05).
        .{
            .name = "registry-token",
            .rights = .{.proxy},
            .host = "registry.example.org",
            .header = "authorization",
        },
    },
    .models = .{
        // Model calls of the agent (R-MDL-06).
        .{ .role = "coder", .pin = null },
    },
    .budget = .{
        .cpu_s = 3600,
        .memory_mib = 4096,
        .wall_s = 7200,
        .tokens = 2000000,
        .money = 5000000,
        .net_bytes = null,
    },
    .spawn = null,
    .processes = 512,
    .capture_interval = 60,
    .agent_sandbox = false,
    .record_model_content = false,
    .env = .{.{ "LANG", "C.UTF-8" }},
}
```

| Field | Type and limits | Rule |
|---|---|---|
| `version` | 1 | Profile format version |
| `name` | LDH, 1 to 64 bytes | A label, shown nowhere by `zc`; not an identity |
| `command` | Argument vector, 1 to 256 strings, each at most 4,096 bytes | `command[0]` must be the path of an `exec` capability |
| `paths` | At most 61 entries: `tree` canonical absolute path of at most 200 bytes (PZ-05); `rights` subset of `read`, `write`, `exec`; `strict` | 03-capabilities sec. 3; RV-02 |
| `exec` | At most 64 entries: `path` canonical; `sha256` 64 lower-case hex digits, absent only with `fill_hashes`; `args` | EX-01, EX-07; sec. 2.1 |
| `fill_hashes` | Boolean, default `false`: the daemon hashes each `exec` path without a `sha256` at the request | EX-07 |
| `memfd_exec` | Boolean, default `false`: the cell may run a file with no name left | EX-09 |
| `net` | At most 32 entries: fields of 06-network sec. 2 | 06-network |
| `secrets` | At most 32 entries: `name` (SR-03); `rights` subset of `fd`, `proxy`; for `proxy`, `host` and `header` | 03-capabilities sec. 10; NY-06 |
| `models` | At most 8 entries: `role` LDH; `pin` null or a SHA-256 | MM-01, MM-04 |
| `budget` | `cpu_s`, `wall_s` seconds; `memory_mib` MiB; `tokens`; `money` millionths of the host currency; `net_bytes` bytes or null | BU-01; absent fields are zero, `net_bytes` null is not enforced |
| `spawn` | null, or `.{ .depth = 1..8, .count = 1..64 }` | 02-cells sec. 10 |
| `processes` | 16 to 65,536; default 512. A sub-cell's ceiling; the top-level cell's is the daemon's `--pids-max`, as its memory is `--mem-max` and its wall time `zc run --wall` (09-testing AG-06) | BE-02 |
| `exec_rate` | `exec` calls a second, 1 to 65,536, at most the daemon's `--exec-rate`; absent: the daemon's, 1,024 by default | 04-ledger LX-13 |
| `write_mib` | MiB the cell may hold in its writable layers, 1 to 1,048,576, never above three quarters of the cell's memory limit; absent: half that limit | 02-cells FV-09 |
| `refused_rate` | Refused calls a second, `exec` past its rate and `sys.deny` together, 1 to 65,536; absent: 1,024, or a sub-cell's parent's | 03-capabilities BU-05 |
| `capture_interval` | Seconds, 0 or 10 to 3,600; default 60; 0 turns the periodic capture off | SN-04 |
| `agent_sandbox` | Boolean, default `false` | ES-02 |
| `record_model_content` | Boolean, default `false` | ML-02 |
| `env` | At most 64 pairs: name `[A-Z_][A-Z0-9_]*` at most 64 bytes; value printable ASCII at most 4,096 bytes | PZ-03 |

### 2.1 Argument policy

| `args` | Accepts `command[1..]` or an `exec` request's arguments when |
|---|---|
| `.none` | There are none |
| `.any` | Always |
| `.{ .prefixes = .{ P1, P2, ... } }` | They begin with one of the prefixes, each a list of strings compared exactly |

| # | Rule |
|---|---|
| PZ-01 | Subset order for derivation (03-capabilities sec. 6): `.none` is a subset of every policy; a prefix policy is a subset of `.any`; prefix policy A is a subset of prefix policy B when every prefix of A begins with some prefix of B. |
| PZ-02 | A profile is at most 64 KiB. Every capability entry is preceded by a comment line (PF-01); the lint tool checks this for the files under `profiles/` and `tests/`. |
| PZ-03 | As built the command's environment is empty, and none of this is done (plan row C11.5-unbuilt). Environment values are given to the command only; the daemon refuses a profile in which a value equals a secret the host holds (SE-03). `PATH`, `HOME=/home/agent` and `TERM` (from `zc`, validated) are set by the daemon unless the profile names them. |
| PZ-04 | A profile names no secret value, no host path outside its capabilities, and no setting of the cell's boundaries: there is no field that weakens 02-cells. |
| PZ-05 | A `paths` tree is none of `/usr`, `/tmp` and `/home/agent`, lies in none and holds none, `/` among those that do, and no two entries name one tree or one inside another: every cell mounts the three, and a mount inside another would hide it (02-cells FV-01). The same holds of `/etc`, `/proc`, `/dev` and `/run/zcore`, so `/run` too, which the worker makes for itself after the trees are in place: a tree there is hidden or the cell not built, and one of `/etc` left the worker's mount in the daemon's namespace (plan row C02.14-treeprop). The validator refuses each at its line; the worker's own check refuses a view that breaks the rule for the first three. The bounds of `paths` are the worker's too: a view has at most 64 mounts, three its own, and each mount point is built in a bounded buffer. |

## 3. Host configuration `models.zon`

`/etc/zcore/models.zon`, parsed into `abi.models_conf.Config` the same way (08-models
sec. 5). It has no version; an unknown field is refused.

```zig
.{
    .currency = "USD",
    .providers = .{
        .{
            .name = "remote-1",
            .base_url = "https://provider.example",
            .key_file = "remote-1",
            .auth_header = "Authorization",
        },
    },
    .local = .{
        .{
            .name = "cpu-1",
            .kind = "llama.cpp",
            .exe = "/opt/model-server/server",
            .exe_sha256 = "<64 hex>",
            .model = "/opt/model-server/coder.model",
            .model_sha256 = "<64 hex>",
            .device = "cpu",
            .args = .{ "--ctx-size", "4096" },
            .memory_max = 0,
        },
    },
    .roles = .{
        .{
            .role = "coder",
            .backend = "cpu-1",
            .model_id = "coder-local",
            .names = .{"coder"},
            .price = .{ .input = 0, .output = 0, .cache = 0 },
        },
    },
}
```

| Field | Type and limits |
|---|---|
| `currency` | ISO 4217 code, three upper-case letters |
| `providers` | Each: `name`, not empty, given once; `base_url`, beginning `https://`; `key_file`, a bare file name under `/var/lib/zmodel/keys/` (SR-02), whose content is the header's value; `auth_header`, a bare header name, `Authorization` when absent |
| `local` | At most 8, each: `name`, LDH, not a provider's, given once; `kind` `llama.cpp` or `vllm`; `exe` and `model`, absolute paths, with `exe_sha256` and `model_sha256`, 64 hex digits; `device` `cpu`, as when absent, or `intel-gpu`; `args`, at most 64 strings, each a host option of 08-models MP-10 followed by its decimal value; `memory_max`, the server cell's memory bound in bytes, `--server-mem-max` when absent or 0 and never above it (MP-07). `endpoint` and `peer_uid` are set by the gateway from what the daemon sends it, and refused in the file |
| `roles` | Each: `role`, not empty, given once; `backend`, the name of a provider or a local server; `model_id`, sent to the back end; `names`, at least one, the request names accepted, each by one role (MM-02); `price` with `input`, `output` and `cache`, millionths per million tokens; a role lacking one refuses its calls (MB-04) |

| # | Rule |
|---|---|
| HZ-01 | A role whose back end does not serve a format refuses calls on that format's route (MR-04); the configuration is valid regardless, so that a role can serve one route only. |
| HZ-02 | The daemon and the gateway read the configuration when a model cell starts; a change takes effect at the next model cell and is recorded as 08-models MM-05 states: with `host.start` at the daemon's start, with `host.degrade` naming the new hash when it is made while the daemon runs. The gateway reads the file a moment after the daemon, so a change inside that moment is recorded at the next model cell. |

## 4. Commands

Every command has `--json`, which prints the result as one JSON object (R-API-01, CM-04).
Exit status: 0 done, 1 refused or failed, 2 bad usage, 3 the
daemon cannot be reached.

| Command | Does | Op |
|---|---|---|
| `zc run [--profile F] [--wall S] -- ARGV...` | Starts a cell and relays its output until it ends; `--tty` and `--detach` are a limit of release 0.9 | `run` |
| `zc ls [--json]` | Lists the caller's cells as a tree: id, state, cause, command (02-cells DL-32) | `ls` |
| `zc grant CELL FILE` | Grants the one capability described in FILE, a profile fragment | `grant` |
| `zc revoke CELL HANDLE` | Revokes a capability and its descendants | `revoke` |
| `zc ledger CELL [--seq-min N] [--seq-max N] [--kind K] [--json]` | Prints entries, the detail in hex; following a stream is not served in release 0.9 (02-cells DL-32) | `ledger.read` |
| `zc ledger verify CELL [--head HASH]` | Verifies the host stream and the cell's stream and seals | `ledger.verify` |
| `zc ledger head` | Prints the segment and hash of the latest host seal, to be kept off the host (CM-14) | `ledger.head` |
| `zc ledger keys` | Prints the host's public keys and identifier | `ledger.keys` |
| `zc replay --from ID --to ID CELL DEST` | Materializes a point into an empty directory, written by `zc` (RP-04, CM-12) | `ledger.read`, `snap.read`, `blob.read` |
| `zc recover CELL [--snapshot ID] DEST` | Recovers a cell's last capture, or a snapshot its stream names, into DEST (CM-12) | `ledger.read`, `snap.read`, `blob.read` |
| `zc snap CELL` | Takes a snapshot | `snap` |
| `zc rollback CELL SNAPSHOT` | Rolls a cell back | `rollback` |
| `zc fork --profile F [--wall S] CELL SNAPSHOT` | Forks a sibling cell under profile F, required as built (05-snapshots FK-02) | `fork` |
| `zc diff CELL A B` | Compares two points | `ledger.read`, `snap.read` |
| `zc merge CELL [SNAPSHOT] [--approve HASH]` | Shows the diff and its hash; applies it after approval (05-snapshots sec. 9) | `merge.*` |
| `zc merge CELL --revert HASH [--path P]` | Reverts a merge of the run, whole or one path (05-snapshots sec. 10) | `merge.revert`, `merge.refuse` |
| `zc merge CELL --list` | The merges of the run, newest first, with their state (MV-13) | - |
| `zc trace` | Prints the daemon's trace ring, oldest first, one line an event; `--json` the records. For the daemon's user and root (sec. 8) | `trace` |
| `zc top [--once]` | Shows the live tree with budgets, rates and last entry (R-DEL-05) | `top` |
| `zc stop CELL` | Stops a cell and its subtree | `stop` |

| # | Rule |
|---|---|
| CM-01 | `zc` validates every argument before it sends a request (SC-01); CELL is a decimal `id`, SNAPSHOT 64 hex digits, POINT a snapshot or a `seq`, HANDLE a decimal number. |
| CM-02 | Text output escapes bytes outside 0x20 to 0x7E (SC-04); `--json` output is written by one JSON encoder. |
| CM-03 | Without `--approve`, `zc merge` asks on the terminal and applies only after the owner types the first 12 hex digits of the diff hash; without a terminal it only shows. |
| CM-04 | Every command prints its result as text, and with `--json` as exactly one JSON object on standard output, last; `zc ledger` prints one object a line, `zc top` without `--once` one object a line an answer. `zc run` and `zc fork` relay the cell's output on standard output, and with `--json` on standard error, so the object stays alone on standard output. Each command's text is rendered by one pure function of `lib` from that object's type, the only writer of its standard output: the object is the result, and the text says nothing the object does not; the relayed output, `zc merge`'s question (CM-03) and `zc top`'s redrawn screen are not results. Exit status: `zc run` and `zc fork` exit as the command did (its status; 128 plus the signal; 137 for a budget), every other command 0 done, 1 refused or failed, 2 bad usage, 3 the daemon cannot be reached. A failure is `{"v":...,"error":{"code":...,"detail":...}}` with `--json`, the code and detail on standard error without; besides the daemon's codes (sec. 5) `zc` names its own: `usage`, `unreachable`, `protocol`. |
| CM-05 | CM-04's objects are `zc`'s printed results, not the wire (the wire keeps SP-02 and SP-08). Each carries `"v"`, the protocol version `zc` speaks; `zc ledger`'s lines are sec. 6's, whose `v` is the entry's version, and carry no other. Within one version an object only gains fields, each added at its end and named in a revision of this chapter; none is removed, renamed or given another type; a consumer ignores fields it does not know. Field names are lower case with underscores; integers are JSON integers; strings pass through the one JSON encoder (JX-01), and bytes that are not text (hashes, commands, details) are lower-case hex. |
| CM-06 | The objects, each with `v`: `trace` `{capacity, written, records:[{time, event, a, b}]}`; `run` and `fork` `{cell, status, code?, budget?, cause?}` as SP-11 (`fork` also `source`); `ls` `{cells:[{id, parent, state, cause, command}]}` (02-cells DL-31); `grant` `{cell, handle}`; `revoke` `{cell, revoked:[handle]}`; `ledger` the lines of sec. 6; `ledger verify` `{ok, streams, entries, failure?}`; `ledger head` `{segment, seal}` with `seal` in hex; `ledger keys` `{host, ed25519, ml_dsa_65}` in hex; `snap` `{cell, snapshot}`; `rollback` `{cell, snapshot}`; `diff` `{cell, a, b, changes:[{path, change}]}`, `change` one of `added`, `removed`, `modified`, `kind`; `merge` `{cell, hash, applied:[path], conflicts:[path], refused:[path]}`; `revert` `{cell, merge, entry}`; `merges` `{cell, merges:[{hash, paths, state, standing:[path]}]}`; `recover` `{cell, snapshot?, files, bytes}`; `replay` `{cell, from, to, files, bytes}`; `top` `{cells:[...]}` (CM-08); `stop` `{cell, state}`. A field marked `?` is left out when it has no value. |
| CM-07 | `zc stop CELL` asks the daemon to stop a running cell of one of the caller's runs (CM-11): the cell and its subtree end, the cell with the cause `stop:requester`, fixed at the request (02-cells CL-05), its descendants with `parent:<id>` (DL-25); a stopped sub-cell returns its remainder to its parent (DL-24). The answer `{cell, state:"stopping"}` comes at once; the end is seen with `zc ls`. A stop and a pending `rollback` in one turn: the stop wins, the rollback is not performed. A server cell is refused with `denied`; a cell of the caller's that has ended while its run is live is `state`; any other cell, a cell of another uid's run or of a run that has ended among them, is `not_found`. A host's stop after it leaves the cause `stop:requester`. |
| CM-08 | `zc top [--once]` shows the trees of the caller's runs (R-DEL-05), each run's top-level cell, its server cells and its sub-cells in turn, from the daemon's memory, no file read: for each cell, server cells included, its `id`, `parent`, `state` (`running` or `ended`, 02-cells DL-30), `tokens_used` and `money_used` (charged by the gateway, ML-01), `budget_left` (`tokens`, `money`), `wall_left_ms`, and `last_seq` and `last_kind` of its last entry. CPU is not counted in release 0.9 (DL-18). The daemon answers one `top` request on any connection with the cells of the runs the peer's uid requested, a run whose top-level cell is being built or built again by a rollback once it runs, and `{cells:[]}` when it requested none that is live; `zc top` opens a connection, asks, and closes, once a second until interrupted, or once with `--once`. Rates are the client's: the change of `tokens_used` and `money_used` between two answers. |
| CM-09 | `zc grant CELL FILE` gives a run's top-level cell one `secret` capability with the `fd` right (03-capabilities SE-02): FILE is a profile fragment `.{ .secrets = .{ .{ .name = "...", .rights = .{ .fd } } } }`, one entry, validated as a profile's `secrets` (CA-04), sent as the string `capability`. It is issued with origin `grant` and recorded as `cap.grant` carrying the origin and the granting uid (04-ledger). Every other type is refused with `denied`: `path`, `exec` and `net` because the running cell's mounts and Landlock ruleset are fixed at build (02-cells sec. 3, sec. 6); `secret` with `proxy`, `model` and `budget` because the relay, the gateway and the budgets are fixed at start; `spawn` and `ledger` because a cell's spawning and its `descendants` record come with its profile (DL-14, DL-28). A sub-cell is not granted to (DL-04). Revoking a granted secret refuses its further deliveries, the effect recorded as `refuse` (RV-04); a descriptor already delivered stays open (RV-02). For a cell of no live run of the caller's, or a secret the host's store does not hold, `grant` is `not_found`. |
| CM-10 | `zc ledger keys` asks the daemon (`ledger.keys`), which answers the public keys and host identifier it holds; `--keys-dir DIR` reads `DIR/public` instead, for verifying a ledger offline (04-ledger LK-02). `zc ledger verify --ledger-dir` takes the keys it expects from that file too, of `--keys-dir DIR` or, without it, of `/var/lib/zcore/keys`, and fails `not_found` when it cannot read it (04-ledger LV-03). |
| CM-11 | Every op that names a cell to change it (`stop`, `grant`, `revoke`, `snap`, `rollback`) is served by the run that holds the cell among the live runs whose top-level cell the peer's uid (`SO_PEERCRED`) requested (SP-10); a cell no such run holds, a cell of another uid's run included, is `not_found`, the same answer as for no cell, so that lookup is the requester check. The op is handed to that run's monitor loop, which answers it in its next turn, as it served the op itself before (01-overview OV-15). Every other op is served on the connection's own thread. A uid holds at most 4 connections at once that are not a run's; one past that is accepted, answered `unavailable` and closed, so no uid's connections shut out another's; a connection idle for 10 s is closed; a `run` or `fork` is a connection's first request after the `hello`, and on a connection that served another it is `state`. |
| CM-12 | `zc ledger verify`, `zc diff`, `zc replay` and `zc recover` read through the daemon socket as the caller, and read only: the daemon answers `ledger.read`, `ledger.verify`, `snap.read` and `blob.read` for a cell whose top-level ancestor the caller requested, and `not_found` for any other (02-cells DL-29, SP-10). `zc` resolves a point (a snapshot its stream names, or the `seq` of a `file.capture` or `snap.create`) and replays from the entries of `ledger.read`, reads the manifests with `snap.read` and the content with `blob.read`, verifies each blob against its hash, and writes DEST itself, as the caller, never following a link (05-snapshots RP-04). Each request reads a bounded part, so the daemon serves them between and during runs. `ledger.verify` checks the host stream (its keys and its record of the cell's seals, 04-ledger LC-02) and the one cell's stream. With `--ledger-dir DIR` (and `--blobs-dir DIR`) `zc` reads a copied ledger's files instead, offline, as `--keys-dir` (CM-10), and `ledger verify` then checks every stream; its `--keys-dir` goes only with `--ledger-dir`, since the daemon verifies with its own keys. |
| CM-13 | The parser reads one table of the commands and the options each takes, and refuses a command that is not in it. `zc(1)` has an entry for each command of the table, its options exactly the command's, and names `--json` and `--sock`, which every command takes. A unit test compares the commands and options of the page with the table both ways (11-packaging DR-01); it does not check the arguments, their order or which are required. |
| CM-14 | `zc ledger head` asks the daemon (`ledger.head`) for the latest seal of its host stream, `not_found` when it has sealed none. With `--ledger-dir DIR`, and `--keys-dir` as CM-10 has it, `zc` checks the host stream of a copy and prints its latest seal; a stream that does not verify, or holds no seal, prints the record of `ledger verify` with `ok` false and exits 1. `--head HASH`, 64 hex digits, goes with both forms of `ledger verify` and requires that seal among those of the host stream (04-ledger LV-05). |
| CM-15 | CELL names the run in every form of `zc merge` (05-snapshots MV-04, MV-13): the cell whose stream holds the merge entry; HASH of `--revert` is the 64 hex of a `merge.approve` entry, printed by the merge that wrote it and by `--list`; P is a path of that merge as `--list` prints it. A merge prints `merge: <entry hash>` when its entry is written. |

## 5. Error codes

| Code | Meaning |
|---|---|
| `bad_message` | Frame or field invalid (SP-01, SP-02) |
| `version` | Protocol version not served (SP-04) |
| `unknown_op` | No such operation on this socket |
| `not_found` | No such cell, handle, snapshot or point visible to the caller; every cell outside the caller's subtree or its cells (02-cells DL-29, DL-31) |
| `denied` | No capability, or not the requester or ancestor (SP-10) for `merge.*` and `fork`; `stop`, `grant`, `revoke`, `snap` and `rollback` answer `not_found` for a cell of no run of the caller's (CM-11), and `ls`, `ledger.read`, `tree` and `snap.read` answer `not_found` (02-cells DL-29) |
| `widen` | A derivation would widen a right (AT-02) |
| `revoked` | The handle is revoked (HD-04) |
| `budget` | A budget or ceiling is exhausted or would be |
| `state` | The cell is not in a state that allows the operation (02-cells sec. 2) |
| `invalid_profile` | The profile does not validate; detail has the line and the reason |
| `conflict` | A merge hash does not match what was shown (MG-03) |
| `unavailable` | The daemon is starting or halting (01-overview sec. 5); the daemon's cells are at their cap (02-cells DL-22); a uid's connections at their bound (CM-11) |

| # | Rule |
|---|---|
| EE-01 | A code never changes meaning; a new condition gets a new code with a revision of this chapter. The detail is ASCII, at most 160 bytes, and names no secret (EP-04). |

## 6. JSON lines export

One JSON object per entry, in `seq` order, written by `zc ledger --json` and read by the
expectation files (09-testing sec. 3).

| Key | Value |
|---|---|
| `v` | Entry `version` |
| `seq`, `time`, `cell`, `parent`, `handle` | Integers as stored |
| `time_utc` | `time` as `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ` |
| `kind` | The kind's name as in 04-ledger sec. 1, for example `net.connect` |
| `host`, `profile`, `content`, `prev`, `hash` | Lower-case hex; `hash` is the entry's own hash (LE-01) |
| `outcome` | `allowed`, `refused` or `failed` |
| `detail` | The stored detail in lower-case hex; an object of the kind's fields, `fields`, is added after it in a later revision (CM-05) |

| # | Rule |
|---|---|
| JX-01 | Keys appear in the order of the table; numbers are integers, never floating point; strings from a cell are encoded by the JSON encoder and never reinterpreted. |
| JX-02 | The export is derived from the stored entry and can be recomputed; it is not itself signed. |

## 7. Telemetry

| Metric | Source | Unit |
|---|---|---|
| `cpu` | `cpu.stat` `usage_usec` | Nanoseconds |
| `memory_peak` | `memory.peak` | Bytes |
| `io_read`, `io_write` | `io.stat` | Bytes |
| `net_in`, `net_out` | Relay (NY-05) | Bytes |
| `syscalls` | Per class of 02-cells sec. 7 | Count |
| `tokens_in`, `tokens_out`, `cost` | Gateway (ML-01) | Count; millionths |
| `budget_left` | Daemon | Per dimension |

| # | Rule |
|---|---|
| TM-01 | `zc top --json` gives the tree fields of CM-08 (R-DEL-05); the further metrics of this table are C10.1's. |
| TM-02 | OpenMetrics text is served on `/run/zcore/metrics.sock`, mode 0660, group `zcore-users`, for a local collector; metric names are `zcore_cell_<metric>` with labels `cell` and `parent` (R-TEL-03). |
| TM-03 | Nothing is pushed to any destination by the Core in release 1.0; a collector reads the socket. A push export would need a capability type that D-03 does not have, and is not specified (R-TEL-03). |
| TM-04 | System call counts by class for allowed calls need an eBPF program, which needs `CAP_BPF` and `CAP_PERFMON` that no process of the Core holds; the privilege and the process that would hold it are decided by C10.1 before its code. Until then only denied calls are counted, from `sys.deny` entries. Mark K. |

## 8. Daemon trace buffers

| # | Rule |
|---|---|
| TT-01 | The daemon's own events go to one ring, every thread's (01-overview OV-15), of a fixed size from `--trace-records` (16 to 4,096, default 1,024), in memory only, in the 32-byte record of heritage 14 sec. 2 (time, event, thread, flags, two words); `CLOCK_MONOTONIC` nanoseconds take the place of the time-stamp counter (R-TEL-02). The `trace` op answers the daemon's user and root, `denied` otherwise, as the records name every requester's cells; it reads the ring on the same thread, so the header and reader protocol of heritage 14 are not used. |
| TT-02 | A thread writes the ring under the daemon's lock, which a connection's thread takes for the record when it does not hold it (OV-15). Event classes are not built, so none can be disabled (R-TEL-02 asks it; release 0.9). |
| TT-03 | Events: request received and answered, on the daemon socket and a control connection and not the per-cell socket; ledger append, ledger sync, seal; worker started, and ended where its exit is seen; relay started; cgroup event, a cell's cgroup killed; their numbers are fixed in `abi` and never reused. Records carry identifiers and lengths, never content (heritage 14 TR-04). |

## Revisions

| Rev | Date | Change |
|---|---|---|
| 27 | 2026-11-30 | C02.15-parallel. CM-07 to CM-09 and CM-11: the caller's runs, several at once; a cell of another's run `not_found`, not `denied`; an op that changes a cell handed to its run's loop; at most 4 connections a uid. Sec. 5: `denied` and `unavailable` as built. TT-01, TT-02: the ring every thread's, under the daemon's lock. The header's revision, which said 25, set. |
| 26 | 2026-11-27 | C05.9-revert. `zc merge --revert` and `--list`; CM-15, new: CELL, HASH and P of the revert; the `revert` object of CM-06. |
| 25 | 2026-11-27 | C05.7-snapbusy. PZ-05, new: the trees a profile may not name, the view's and those the worker makes. Sec. 2 as the code is: at most 61 trees of at most 200 bytes, the example's `net` strings, `name`, `processes`, PZ-03's status. Sec. 3 the format of `models.zon` as built, with an example. |
| 24 | 2026-11-26 | C11.4-helpers. The daemon socket and the metrics socket of group `zcore-users`. |
| 23 | 2026-11-26 | C04.8-failclosed. The profile field `write_mib`. |
| 22 | 2026-11-26 | C04.7-format. CM-14 and the `ledger.head` op: the latest host seal; `--head` on `ledger verify`. |
| 21 | 2026-11-26 | C04.5-verifykey. CM-10, CM-12: the keys an offline `ledger verify` expects, and `--keys-dir` with it. |
| 20 | 2026-11-25 | C11.2-docs. CM-13: the commands and options of `zc(1)` held to the parser's table by a test; the `fork` row as built, `--wall` taken and `--profile` required. |
| 19 | 2026-11-25 | C11.2-package. SP-06, CM-08 and the `run` and `ledger` rows: the limits stated of release 0.9, no rule changed. |
| 18 | 2026-11-18 | C03.3-exec-loader. `memfd_exec` (03-capabilities EX-09). |
| 17 | 2026-11-18 | C03.3-exec-enforce. `exec` entries' `sha256` absent with `fill_hashes` (03-capabilities EX-07). |
| 16 | 2026-11-17 | C03.3-exec-quota. The profile key `refused_rate` (03-capabilities BU-05). |
| 15 | 2026-11-05 | C10.2, by the owner's instruction: TT-01 to TT-03 as built, one ring, its size, no header, no class; `zc trace`; the `trace` object of CM-06. R-TEL-02 is not met as written. |
| 14 | 2026-11-03 | C09.3-b, by the owner's instruction: CM-12, `ledger verify`, `diff`, `replay` and `recover` through the daemon socket as the caller, read only, by `ledger.read`, `ledger.verify`, `snap.read` and `blob.read`; the `diff` and `replay` ops removed (`zc` computes them); `zc recover` names its cell; `zc diff` without `--content` (DF-02 is later). |
| 13 | 2026-11-03 | C09.3 on the second builder's review: CM-04 to CM-12 rewritten, the run and fork output, the exit statuses, the client codes, the render rule; objects versioned and only grown; every object named; `stop`, `top` and `grant` defined, `grant` to `secret` `fd` on the top-level cell; the control connection checked against the requester (CM-11); `ledger keys` from the daemon; SP-06 without streams; the export's `detail` in hex. |
| 12 | 2026-11-03 | C09.3, the design before the code: CM-04 to CM-10, every command one object with `--json`, fields only added within a version, the objects, `stop`, `top`, `grant`, `ledger keys`. |
| 11 | 2026-11-03 | C09.2 on review: handles, pages and bounds of `ls`, `ledger.read`, `tree`; `snap.read`; SP-06 without `ledger --follow`; `not_found` for reads outside the subtree, `denied` for changes. |
| 10 | 2026-11-03 | C09.2. `ls`, `ledger.read` and `tree`: their arguments and answers (02-cells DL-29 to DL-32). |
| 9 | 2026-11-03 | C09.1, after the design review. SP-13: the `end` frame of a `spawn` names its request and the sub-cell. |
| 8 | 2026-11-03 | C09.1. The `spawn` row: its handle, wall time, answer and entries (02-cells DL-14 to DL-21). |
| 7 | 2026-11-03 | C08.2. HZ-02: the configuration is read at each model cell's start, a change recorded as 08-models MM-05 states. |
| 6 | 2026-11-03 | C02.8-tidy. SP-12: a request whose version differs from its `hello` is refused. |
| 5 | 2026-11-03 | C02.8-stop. Protocol version 2 (SP-08): SP-11, the `run` end frame gains `cause` for a client of version 2; a client of version 1 gets the frame of version 1. |
| 4 | 2026-11-02 | C08.1-srvmem. The `local` row: `memory_max` (08-models MP-07). |
| 3 | 2026-11-02 | C08.1. The `local` row: `args` are the closed list of host options of 08-models MP-10. |
| 2 | 2026-11-02 | C07.2. The gateway control row names the per-cell descriptors the daemon passes the gateway it spawns per cell (08-models rev 4, 11-packaging rev 5), not a shared `/run/zcore/zmodel.sock`. |
| 1 | 2026-10-23 | First revision |
