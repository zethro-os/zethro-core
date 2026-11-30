# 04 Ledger

Specification chapter 4. Revision 18, 2026-11-28. Depends on: 01-overview, 02-cells,
03-capabilities. Related: 05-snapshots (file captures), 06-network, 08-models,
10-interfaces (export format). Groups: LED.

What is recorded, the entry and its encoding, the chain, segments and their signatures, the
blob store, the host keys, how a ledger is verified, and how an entry is made durable. The
ledger is the authoritative record of every cell (D-05): the capability tables, the cell
states and the file state of every cell can be rebuilt from it (CR-03, R-SNP-04).

## 1. What is recorded

A boundary crossing is an operation that leaves the cell, changes what the cell may do, or
changes the cell's file state as the host sees it. Reads of the read-only view are not
crossings: the view is fixed and recorded in the cell's `cell.start` entry.

| Class | Entries | Source | Release |
|---|---|---|---|
| Cell | `cell.request`, `cell.start`, `cell.freeze`, `cell.thaw`, `cell.rollback`, `cell.end` with cause | Daemon (02-cells sec. 2) | 0.3 |
| Capability | `cap.grant`, `cap.derive`, `cap.revoke`, `cap.widen` (refused) | Daemon (03-capabilities) | 0.3 |
| Exec | `exec` with the way the program came in, its path as seen in the cell, the content hash of the file, the caller and its parent, and a keyed hash of the argument vector | Seccomp user notification (sec. 7) | 0.3 |
| Denied call | `sys.deny` with the system call and its class | Seccomp user notification (sec. 7) | 0.3 |
| Budget | `budget.alloc`, `budget.return`, `budget.exhausted` | Daemon | 0.3 |
| Files | `file.capture`: the changes of the cell's overlays since the previous capture, as blobs | Daemon (05-snapshots sec. 2) | 0.4 |
| Snapshot | `snap.create`, `snap.fork`, `merge.show`, `merge.approve`, `merge.result`, `merge.revert`, `merge.refuse` | Daemon (05-snapshots) | 0.4 |
| Network | `net.resolve`, `net.connect`, `net.deny`, `net.close` with byte counts | Relay (06-network) | 0.5 |
| Secret | `secret.deliver` with the name and the handle, never the value | Daemon, relay, gateway | 0.5 |
| Model | `model.call` with model, prompt hash, response hash, tokens, cost, and content when the profile says so | Gateway (08-models) | 0.6 |
| Spawn | `spawn.request`, `spawn.refuse` | Daemon (02-cells sec. 10) | 0.8 |
| Host | `host.start`, `host.degrade`, `host.stop`, `host.key` | Daemon | 0.3 |

| # | Rule |
|---|---|
| LX-01 | Every boundary crossing of a cell is an entry (R-LED-01). An operation the Core cannot observe is not a crossing it can record; such operations are listed in sec. 9 with the reason, and in 07-security. |
| LX-02 | A refused operation is recorded as well as an allowed one, with the capability that was asked for or that would have allowed it. |
| LX-03 | No entry contains a secret, an environment variable value, or file content. File content is in blobs (sec. 5); model content is in blobs only when the profile asks for it (R-LED-05). |

## 2. Entry

An entry is encoded in a fixed binary form defined once in `abi`; JSON lines are an export
of it (10-interfaces), never the stored form. Integers are little endian.

| Field | Bytes | Content |
|---|---|---|
| `version` | 2 | Encoding version, 1 |
| `kind` | 2 | Entry kind: the number of a row of sec. 1, from a table in `abi` that only grows |
| `length` | 4 | Bytes of the whole entry |
| `seq` | 8 | Position in the stream, from 0, without gaps |
| `time` | 8 | Nanoseconds since 1970-01-01 UTC, `CLOCK_REALTIME`, read once per request (OV-11) |
| `host` | 16 | Host identifier (sec. 6) |
| `cell` | 8 | Cell `id` |
| `parent` | 8 | Parent cell `id`, 0 for none |
| `profile` | 32 | SHA-256 of the cell's profile |
| `handle` | 4 | Capability used or asked for; 0 for none |
| `outcome` | 1 | 0 allowed, 1 refused, 2 failed |
| `reserved` | 3 | 0 |
| `content` | 32 | SHA-256 of the operation's content (blob, argument vector, request); zero if none |
| `prev` | 32 | Hash of the previous entry of the stream; zero for `seq` 0 |
| `detail` | `length` - 160 | Typed fields of the kind, at most 4,096 bytes, layout per kind in `abi` |

| # | Rule |
|---|---|
| LE-01 | The hash of an entry is SHA-256 of 16 bytes, `zcore-entry-v1` and two zero bytes, then its whole encoding, `prev` included. |
| LE-02 | Every field of `detail` is typed and bounded; strings are length-prefixed bytes, validated as the kind requires (paths canonical, names by allow-list). Bytes from a cell are stored as given and escaped only on output (SC-04). |
| LE-03 | An entry is parsed by a validator that rejects unknown kinds, lengths out of range and non-zero reserved bytes before any field is used (TB-02). |
| LE-04 | The cell identity fields make every entry self-describing: it names its host, cell, parent and profile (R-CELL-06). |

## 3. Streams and the chain

| Stream | File directory | Holds |
|---|---|---|
| Host | `/var/lib/zcore/ledger/host/` | `host.*` entries, one `seal` record of every segment of every cell stream, and a line of every merge of an ended cell (LS-06) |
| Cell | `/var/lib/zcore/ledger/cells/<id>/` | Every entry the cell causes |

| # | Rule |
|---|---|
| LC-01 | Each stream is a hash chain: entry `seq` n carries the hash of entry n - 1 (R-LED-02). |
| LC-02 | Every seal of a cell segment (sec. 4) is also an entry of the host stream, so that the deletion of a whole cell stream, or of its last segments, breaks the host chain's record of it. |
| LC-03 | A sub-cell's stream begins with a `cell.request` entry whose `parent` is the parent's cell; its `handle` stays the requester's uid, here the top-level cell's requester's, which the SP-10 checks of `fork` and `merge` read; and its detail is the `seq` of the parent's `spawn.request` entry (a little-endian u64) followed by the command. On the parent's stream, in this order before the answer: `spawn.request` (content the SHA-256 of the sub-cell's profile; detail the sub-cell's id, the spawn handle and the deadline in milliseconds from the request), then `budget.alloc` (detail the sub-cell's id, the source budget handle and the CPU nanoseconds, tokens and money allocated, each a little-endian u64); `budget.return` has the layout of `budget.alloc` with the amounts returned; A server cell's `cell.request` names in `handle` the requester of its model cell (02-cells DL-31). A `cap.grant` of a `ledger` record carries its selector as its one byte, 0 `own` and 1 `descendants` (02-cells DL-28). A `cap.grant` and a `cap.derive` name in their header's `parent` the parent cell of the holder, 0 for none. A `cap.grant`'s detail is the granting uid (a little-endian u32, 0 but for a record issued by `zc grant`, 10-interfaces CM-09), the record's origin (one byte: 0 `profile`, 1 `runtime`, 2 `grant`) and the record; its `outcome` is `allowed`. A record derived from another (03-capabilities CR-01) is a `cap.derive` instead: the source's cell `id` (u64), the source's handle (u32) and the record. Replay issues each with that origin, a derived one under its source (KV-04). A record keeps an `exec` capability's argument prefixes. A capability whose record does not fit an entry is not issued, and the run, the spawn or the grant that asked for it is refused. A record with a right, a `strict` value or bytes its form has not, or a `cap.grant` whose uid does not fit its origin, is refused (LE-03). `spawn.refuse` has the step of 02-cells DL-15 (one byte), then the reason in ASCII, and its `handle` the count of refusals answered without an entry since the last. The tree of streams follows the tree of cells (R-DEL-01). |
| LC-04 | Ledger directories are owned by `zcore`, mode 0700; files mode 0600. No cell's view contains them (CV-03). |

## 4. Segments and signatures

A stream is stored as numbered segment files, `<n>.seg`, each a run of entries closed by a
seal.

| Seal field | Content |
|---|---|
| `label` | 16 bytes, `zcore-seal-v1` and three zero bytes: what is signed, and the version of the format |
| `host` | Host identifier, 16 bytes (sec. 6) |
| `stream` | Host or cell `id` |
| `segment` | Segment number |
| `first`, `last` | `seq` of the first and last entry |
| `head` | Hash of the last entry |
| `previous` | Hash of the previous segment's seal; zero for segment 0 |
| `key` | Identifier of the host key pair used (sec. 6); 1 in release 0.9 (LS-07) |
| `ed25519` | Ed25519 signature over the fields above, 128 bytes, little endian, in this order |
| `mldsa65` | ML-DSA-65 signature over the fields above |

| # | Rule |
|---|---|
| LS-01 | A segment is sealed when it reaches 4 MiB, when its cell ends, when the daemon stops, and 60 s after its first unsealed entry. The unsealed tail of a stream is therefore at most 60 s old while the daemon runs. |
| LS-02 | Signatures are hybrid: a seal is valid only if both signatures verify (R-LED-03, heritage 17 sec. 9). The hash of a seal is SHA-256 of 16 bytes, `zcore-sealid-v1` and one zero byte, then the whole seal, signatures included. No hash of an entry is taken under that prefix, nor of a seal under an entry's (LE-01). |
| LS-03 | Ed25519 is `std.crypto.sign.Ed25519`; ML-DSA-65 is `std.crypto.sign.mldsa.MLDSA65` of Zig 0.17.0, which meets the condition of R-LED-03 under which the standard library replaces `libssl3`. No own algorithm is written (SC-07). |
| LS-04 | A sealed segment is never written again. Sealing writes the seal to a temporary file, syncs it, appends it to the segment, syncs the segment, then appends its host entry (ZC-05, sec. 8). A new segment is created exclusively, never over a file of its name, and the stream's directory is synced after it; after a stream's directory is made, its parent is synced. |
| LS-05 | Segments are not compressed and not deleted by the Core in release 1.0; retention and backup are the host's (L-05). |
| LS-06 | A `merge.show`, `merge.approve`, `merge.result`, `merge.revert` or `merge.refuse` of a cell that has ended goes on that cell's own stream, so that `zc ledger` of the cell shows it: the stream is reopened in a new segment for that one entry, which is sealed at once and mirrored (LC-02), and closed again; no sealed segment is written (LS-04). The host stream keeps its line of the entry, naming the cell. A segment may then follow the one that holds `cell.end`, so a reader of the end walks every segment. A stream with no directory is not created. Limits: a crash between a seal and its mirror leaves `zc ledger verify` failing `seal has no host entry`, as for the seal of `cell.end`, and nothing repairs it; a crash or a write failure between the entry and its seal leaves the entry unsealed until the cell's next merge, and an unsealed tail is adopted, not begun anew. Each entry reads and hashes the whole stream, so a long merge history costs in proportion. |
| LS-07 | Release 0.9 has one key pair, `key` 1. Verification refuses a seal that names another key, and one whose `host` is not the identifier of the keys it is checked with (LK-03). |

## 5. Blobs

| # | Rule |
|---|---|
| LB-01 | File content, model content kept by policy, and snapshot manifests are blobs: stored once under `/var/lib/zcore/blobs/<first two hex digits>/<SHA-256 in hex>`, named by the SHA-256 of their bytes. |
| LB-02 | A blob is written to a temporary name in the same directory, synced, hashed again from the file, then renamed, and the directory that holds its name is synced; a prefix directory just made has its parent synced too (ZC-05). An existing blob is not written again. |
| LB-03 | The blob store and the streams together are the ledger: any file a cell wrote at a capture point can be recovered from them alone (R-LED-04). |
| LB-04 | A blob is never deleted while any stream refers to it. |
| LB-05 | A merge's pre images and its record are blobs (05-snapshots MV-01, MV-02). The record is one JSON object a line, a line a path in the order applied: `tree`, `rel`, and `before` and `after`, each `{kind, mode, hash, link}` with `kind` one of `absent`, `regular`, `symlink`, `dir`. `merge.approve` names it in its detail as `approved record=<64 hex>`; a `merge.approve` whose detail is `approved` alone, of a ledger written before 05-snapshots revision 8, names no record and its merge is not reverted. `merge.revert` has `content` the hash of the `merge.approve` it reverts and detail `requester=<uid> record=<64 hex>`, a record of the paths restored in the same form. `merge.refuse` has `content` the hash the command named, for an approval the diff hash shown, and the reason as detail. The blob store writes them as it writes every blob (LB-02), from descriptors `zc` hands the daemon (05-snapshots MG-01). |

## 6. Host identity and keys

| # | Rule |
|---|---|
| LK-01 | At its first start the daemon generates one Ed25519 and one ML-DSA-65 key pair from the operating system's random source. This is the only use of randomness by the Core, and it is not a decision (OV-11). |
| LK-02 | Private keys are in `/var/lib/zcore/keys/`, owner `zcore`, mode 0600, or in the host's keyring when it has one (R-SEC-05). They never appear in a log, an entry or an export. Beside them the daemon writes the public half, `/var/lib/zcore/keys/public`, mode 0644, at every start: the host identifier and both public keys in hexadecimal, one per line (`host`, `ed25519`, `ml-dsa-65`), so the ledger stays verifiable when the seed is removed by hand (LK-06). The two keys are the bytes of the `host.key` detail and `host` their identifier (LK-03). A `public` naming another host, an earlier install's, is moved to `public-<its host>` first, never overwritten; a failure to write it is logged and changes nothing else. |
| LK-03 | The host identifier is the first 16 bytes of SHA-256 over the two public keys. The public keys are exported by `zc ledger keys` for independent verification. |
| LK-04 | A new key pair is recorded by a `host.key` entry signed with the old pair and the new; earlier seals keep verifying with the key they name. Not built in release 0.9, which has one pair (LS-07). |
| LK-05 | The one secret on disk is a 32-byte seed. Each pair is generated from a seed of its own derived from it, HMAC-SHA-256 under it of the bytes `zcore ed25519 v1` and of `zcore ml-dsa-65 v1`. The daemon makes a seed only where no file of that name is, and syncs the directory after it names it. A seed file that is not a regular file of the daemon's user, closed to group and others and 32 bytes long, or that cannot be read, is left as it is and gives no keys. |
| LK-06 | A purge keeps the seed with the ledger (11-packaging MS-04), so a reinstall on the same host derives the same keys and starts over the kept ledger. A clean start is the operator removing `/var/lib/zcore` by hand; the daemon still refuses to start over a host stream that does not verify under its keys (LE-10). The kept files belong to `zcore`'s uid, not its name: an operator who removes the user removes `/var/lib/zcore` with it, or a later account given that uid owns the seed. |

## 7. Exec and denied calls

| # | Rule |
|---|---|
| LX-04 | The seccomp filter of 02-cells sec. 7 routes `execve`, `execveat` and every denied class to user notification. The listener descriptor is created by the cell's process 1 at step 10 and sent to the daemon over the worker's return channel; process 1 keeps no copy (02-cells SF-05), so a restarted daemon does not take it back (OV-13 for the listener is not built). |
| LX-05 | For `execve` and `execveat` the daemon appends the `exec` entry on the cell's stream, then lets the call continue, in that order, so an entry stands before the program runs. It holds no capability and cannot read the cell's files (OV-02, 02-cells FV-06), and a hash of a file takes as long as the file is, so for each call it starts a short-lived `zcore-worker execprobe` and goes on serving the monitor (OV-11); the cell's calls under that listener wait, one at a time. The probe enters the caller's user and mount namespaces, roots itself in the cell's view, reads the path and the argument vector from `/proc/<pid>/mem` (the command's own first exec is made dumpable to allow it, as it still has the worker's memory), opens the file as the caller's working directory and the call's flags name it, clears every capability, then hashes it through the descriptor. What is enforced is unchanged: Landlock decides whether the file may run (LL-04), and the entry's `outcome` 0 says the call was passed on, not that the kernel ran it. |
| LX-06 | A process of the cell can change its argument memory or the file between the probe's read and the kernel's own; the entry then records what the probe read, not necessarily what ran. The `content` field is the hash of the file as the probe opened it. Past the checks of LX-12 and LX-13 the entry bounds nothing; 07-security SL-06 and SL-14 state the limits. Mark K. |
| LX-07 | For a denied class the daemon appends `sys.deny` and answers `EPERM`. The call never runs. |
| LX-08 | With no listener left (the daemon's ended, or the daemon stopped), a notified call fails with `ENOSYS` and never runs (seccomp_unotify(2); Mark V, 02-cells SF-05). A refused call is therefore never run unrecorded; while the listener is live it fails with `EPERM`, after it with `ENOSYS`. |
| LX-09 | A `sys.deny` entry's `detail` is laid out once in `abi` (`src/lib/abi/sys_deny.zig`): a form (one call, a rate-window summary with its count, or the listener's end), the class, the architecture, the call's number, the caller's pid in the cell and the call's x86-64 name from the daemon's table, validated `[a-z0-9_]`. `outcome` is `refused`; `content` is an HMAC-SHA-256 of the six-argument block under a random key of the cell's listener, never stored, so two entries of a cell compare and no argument can be recovered by trying values (LX-03). |
| LX-10 | An `exec` entry's `detail` is laid out once in `abi` (`src/lib/abi/exec_entry.zig`): `via`, flags, the path's length, the caller's pid in the cell, its parent's pid in the cell (0 when the caller is process 1), the argument count, `args`, then the path. The path is the opened file's as the cell sees it, so a link or a relative path reads as its target, or the call's own text when no file was opened; at most 4,000 bytes, longer cut with a flag. `content` is the file's SHA-256, zero with the flag `unread` when no regular file could be opened, and an entry with `unread` is never `allowed`; the flag `hash` marks a call refused because that SHA-256 is not the granted program's (03-capabilities EX-06), and `ungranted` one refused because its way in is not granted (EX-08, EX-09). A call through the loader adds, after the path, the program's SHA-256, the length of its path and the path, under the flag `loaded`; the two paths together are at most 4,000 bytes, longer cut with `cut`. `args` is an HMAC-SHA-256, under the key of the cell's listener (LX-09), of the SHA-256 of the argument vector, each string with its terminating zero: two entries of a cell compare, and neither an argument nor a guess at one can be checked from the entry (LX-03). The environment is not read. A cell chooses `path` and can read `content` from a file of its own making, so what it writes there is in the clear (LX-03 is about what the Core puts in an entry). |
| LX-11 | `via` says which way the program came in: `path`, a file named by a path; `fd`, a descriptor of a named file, by `execveat` with an empty path or by `/proc/self/fd/N` or `/proc/thread-self/fd/N`; `memfd`, a descriptor of a file with no name left, a `memfd` or an unlinked file; `loader`, an ELF file that is position independent and names no interpreter, the ELF loader run by path (07-security SL-14), which a static position-independent program also reads as, unless an `exec` capability names it by path and hash: it is then `path` (03-capabilities EX-08). `loader` wins over a descriptor's route (03-capabilities EX-08). The program a loader goes on to map, its first argument, is named in the entry after the loader (LX-10, 03-capabilities EX-08). |
| LX-12 | A call whose path or vector cannot be read, a vector past the kernel's own bound of 6 MiB, a file that cannot be read to its end, a probe that fails, or an entry that cannot be appended: the call fails with `EPERM` and does not run, with an `exec` entry of `outcome` 2 when one can be written. A file the probe cannot open fails the call with the open's errno, so a program never runs on a path the probe could not follow: this is a condition of the record, not a capability check, and it refuses a path that reaches the caller's own `/proc` entries by any form but those of LX-11, or that crosses a `/proc` link (`RESOLVE_NO_MAGICLINKS`), a link in the cell to such a path among them. `ENOENT` and `ENOTDIR` make no entry, since a path that names nothing starts nothing, and a search of `PATH` works as it does. The probe walks a path as the cell's user, with `CAP_DAC_OVERRIDE` in the cell's namespace, so a check on the follower reads as for the caller. `EACCES` fails the call like any other errno, with its entry; a target that is not a regular file fails with `EACCES`, as it would in the kernel: a file the probe cannot read, an execute-only file whose owner or group the cell's namespace does not map, would run with no hash, so it does not run in a cell. A caller killed while its call waits ran nothing and makes no entry. With no listener left LX-08 applies: `execve` fails with `ENOSYS`, and the filter refuses the cell a listener of its own (02-cells sec. 7). |
| LX-13 | `exec` calls have a rate of their own: at most `--exec-rate` calls per cell per one-second window take a probe, 1,024 by default, in a window of their own, so that neither storm spends the other's lines. That option is the daemon's ceiling as well as the default: a profile's `exec_rate` sets a cell's rate within it (10-interfaces sec. 2), and a profile above it does not run. A sub-cell's rate is never above its parent's, and with no `exec_rate` it is its parent's (02-cells DL-20). A server cell has the daemon's. The window counts calls, so an `execvp` search spends one line of the limit per directory though a miss makes no entry. A program is recorded or it does not run: a call past the limit starts no probe, fails with `EPERM`, and is one `exec` entry of `outcome` refused, `via` `path`, the flag `unread`, no path, `content` zero, its pids set. Nothing is summarised, so a refused call's line is outside the limit: a cell can write one synced entry per refused call, up to its quota of refused calls; past it the cell is stopped (03-capabilities BU-05, 07-security SL-15). |

## 8. Durability

| # | Rule |
|---|---|
| LE-05 | Append, sync, acknowledge (OV-12, ZC-06): an entry is written with one `write` to the open segment, `fdatasync` follows, and only then is the request answered or the notified call let through. |
| LE-06 | Entries of concurrent requests are ordered by `seq` when they are appended; one `fdatasync` may cover several entries, and each is acknowledged after it. |
| LE-07 | On start the daemon reads every segment of each stream it opens. What a write cut short by a crash leaves after the last whole entry of the open segment is removed (it was never acknowledged): less than an entry's header; a seal short of its length; at most one entry's room, never written, all zero; or one entry whose own length runs past the end. A length changed to run past the end within one entry's room of an open segment's end reads as the last of these: the unsealed tail carries no signature (LV-02). A verification failure, with nothing removed, and the cell is stopped (EP-01): a complete entry whose `prev` does not match; a segment number missing below a later one; anything else after a segment's last whole entry, a whole seal that the entries do not run up to among it; a whole seal that is not the segment's own; and a stream's last seal when its `host`, its `key` or a signature does not verify. |
| LE-08 | The cost of an entry to the cell is the time from the request to its acknowledgement; the target is 50 microseconds on the reference box (R-LED-06, 01-overview sec. 7). The ledger is on no data path of a cell: file writes are captured at points (05-snapshots), network bytes are counted in the relay. |
| LE-09 | A ledger append, sync or seal that fails, a stream that cannot be created or begun, and a segment that cannot be rolled halt the daemon: it freezes every cell, logs one line naming what failed, and exits with status 74 without answering anything. An entry therefore stands before its effect, or there is no effect. A stream of a cell that fails verification when it is reopened is not a write that failed: its cell is stopped and nothing is appended to it (LE-07). |
| LE-10 | The daemon starts only with its host keys and an open host stream, verified with those keys (LK-05, LE-07). Without either it logs one line naming the directory and exits non-zero. A ledger that writes nothing exists in test builds only (07-security TH-01). |

## 9. What is not recorded

| Operation | Why not | Where stated |
|---|---|---|
| Reads of the read-only view | Not a crossing (sec. 1); the view is recorded at `cell.start` | This section |
| Each write into an overlay as it happens | Writes stay in the cell until a capture; the capture records the result at each capture point. Content written and overwritten between two captures is not recorded. | 05-snapshots sec. 2 |
| File operations Landlock or a read-only mount refuses | Linux 6.12 reports them to the process only; Landlock audit records arrive with ABI 7 | 07-security |
| Signals and IPC inside the cell | Inside the boundary | - |
| Code a cell maps and enters without `execve` | The kernel sees no exec; the loader's own mapping is the case LX-11 can show the start of | 07-security SL-14 |
| An interpreter named by a `#!` line | The kernel starts it within the one call: the entry names the script | LX-11 |

## 10. Verification

| # | Rule |
|---|---|
| LV-01 | `zc ledger verify` checks, for every stream: every entry validates (LE-03); `seq` has no gap; every `prev` matches; every `host.key` entry holds the keys the verifier expects (LV-03); every seal's stream, segment, `head`, `first`, `last` and `previous` match its segment, and its `host` and `key` are as LS-07 asks; after a segment's last whole entry stands its seal or, in the last segment, only what LE-07 removes; a segment that is there and cannot be read fails; both signatures of every seal verify with the expected keys; every cell seal has its host entry. It reports the first failure with stream, segment and `seq`. |
| LV-02 | A changed byte, a deleted entry or a reordering anywhere in a sealed segment is detected (R-LED-02); in the unsealed tail it is detected by the chain, and the report says the tail is unsealed. As built the report does not say so; a part not yet sealed carries no signature, so whoever writes the files can write entries there that verify. Nor does it look past the first segment of a stream that it cannot find: a segment removed with every later one left in place goes unnoticed when nothing it still checks needs them (plan row C04.5-verifyrest), unless a head given with `--head` is among what was cut (LV-05). |
| LV-03 | Verification needs only the ledger files and the public keys the verifier expects; it runs on another host. Those keys are the daemon's (LK-02), never the ledger's: the daemon verifies with the pair it loaded from its key file, `zc` with the `public` file of the directory `--keys-dir` names, a copy of the daemon's, by default `/var/lib/zcore/keys`. Without them nothing verifies. |
| LV-04 | Replaying the entries of a stream rebuilds the cell's capability table, its states and, with the blobs, its file state at every capture point (CR-03, R-ARCH-04, R-SNP-04). |
| LV-05 | `zc ledger head` gives the segment and the hash of the latest seal of the host stream: asked of the daemon, or read from a copy whose host stream it checks first (LV-01). `zc ledger verify --head HASH` fails unless a seal of the host stream that it checks has that hash. Nothing inside the files names their latest seal, so a ledger cut back to an earlier one verifies without it. A head kept off the host and given back shows the cut. It says nothing of what came after it. |

## Revisions

| Rev | Date | Change |
|---|---|---|
| 18 | 2026-11-28 | C03.8-execright. LX-11: a static position-independent program an `exec` capability names is `path`. |
| 17 | 2026-11-27 | C04.10-reinstall, by the owner. LK-06, new: a reinstall starts over the kept ledger with the kept seed; the files belong to the uid. LK-02's reason for the public half; LE-10: the stream verified with the keys. |
| 16 | 2026-11-27 | C05.9-revert. Kinds `merge.revert` and `merge.refuse`; LS-06 takes them; LB-05, new: the record of a merge and of a revert. |
| 15 | 2026-11-26 | C04.8-failclosed. LE-09: a write that fails halts; LE-10: no start without keys and a host stream. |
| 14 | 2026-11-26 | C04.7-format, the format of release 0.9.0; no ledger written before it verifies. LE-01, LS-02: prefixes of entry and seal hashes. Sec. 4: `label` and `host` signed; LS-07: one key; LS-04, LB-02: creation and directory syncs. LC-03: `cap.derive`, and `cap.grant`'s parent cell, uid and origin. LK-05: two derived seeds, a seed made only where none is. LE-07: what recovery refuses and what it removes. LC-03: prefixes kept, a record that fits no entry refused, strict decoding. LV-01, LV-02, LV-05: the head. |
| 13 | 2026-11-26 | C04.5-verifykey. LV-01, LV-03: the expected keys, never the ledger's; a seal's stream and segment compared. LV-02: what is not built. |
| 12 | 2026-11-18 | C03.3-exec-loader. LX-10: `ungranted`, the loaded program; LX-11. |
| 11 | 2026-11-18 | C03.3-exec-enforce. LX-10: the flag `hash`. |
| 10 | 2026-11-17 | C03.3-exec-quota. LX-13: refused entries bounded by the quota of 03-capabilities BU-05. |
| 9 | 2026-11-05 | C03.3-exec. LX-04, LX-05, LX-06: `exec` entries built, by a short-lived probe in the cell's namespaces; LX-10 to LX-13: the detail, the way a program came in, what fails closed, the rate; sec. 9. Builder decisions, owner to confirm. |
| 8 | 2026-11-04 | C06.5-mergestream. LS-06: an ended cell's merge on its own stream, in a new sealed segment, and on the host stream. |
| 7 | 2026-11-03 | C09.3. LC-03: a granted record's `cap.grant` carries its origin and the granting uid. |
| 6 | 2026-11-03 | C09.2. LC-03: a server cell's `cell.request` names its requester; the `ledger` grant's selector byte. |
| 5 | 2026-11-03 | C09.1. LC-03: the sub-cell's `cell.request` keeps the requester's uid in `handle` and names the `seq` of `spawn.request` in its detail; the `spawn.refuse` layout; the layouts of `spawn.request`, `budget.alloc` and `budget.return`. |
| 4 | 2026-11-03 | C02.7-key: LK-02, the public half written beside the private half, `keys/public`. |
| 3 | 2026-11-03 | C02.7: LK-01, the keys are generated at the daemon's first start (as the daemon does, `keys.loadOrCreate`), not by the package at installation (11-packaging sec. 3). |
| 2 | 2026-11-02 | C08.1-sf02: LX-04 the listener goes over the worker's return channel and process 1 keeps no copy; LX-08 a call with no listener fails `ENOSYS` (it no longer waits: no process of the cell holds the listener); LX-09 the `sys.deny` detail. Builder decisions, owner to confirm (02-cells rev 8). |
| 1 | 2026-10-23 | First revision |
