# 05 Snapshots

Specification chapter 5. Revision 7, 2026-11-27. Depends on: 02-cells, 03-capabilities,
04-ledger. Groups: SNP.

How a cell's file state is captured, named and stored; the back ends that store it; how a
cell is rolled back, forked and replayed; how two points are compared; and how changes
leave a cell, which they do only through `zc merge`. A cell's file state is the content of
its overlay upper directories (02-cells sec. 5); the host trees beneath them are never
written by a cell.

## 1. Overlay state

| # | Rule |
|---|---|
| SN-01 | Every overlay of a cell is mounted with `userxattr`, `redirect_dir=off`, `metacopy=off` and `index=off`, so that its upper directory holds only these forms: directories, regular files, symbolic links, FIFOs, sockets, whiteouts (character device 0:0) and opaque directories (attribute `user.overlay.opaque` set to `y`). Mark V for the whiteout and opaque forms, K for the options. |
| SN-02 | The upper directory of a mounted overlay is never changed by the Core; Linux leaves the result of such changes undefined. It is read only while the cell is frozen, and replaced only after the overlay is gone (sec. 5). |
| SN-03 | Recorded per path: kind, permission bits (no set-user-ID, set-group-ID or sticky bit), size, SHA-256 of content for regular files, target for symbolic links, the opaque mark for directories. Owners are not recorded: every file of an upper directory belongs to the cell user. Extended attributes other than the opaque mark are not recorded in release 1.0. |

## 2. Capture

A capture records the changes of every upper directory of a cell since the previous capture
as one `file.capture` entry and the blobs it names (04-ledger sec. 5).

| Step | Action |
|---|---|
| 1 | Freeze the cell (`cgroup.freeze`); wait for `frozen 1` (SN-13) |
| 2 | `syncfs` on the file system of the cell's directory |
| 3 | Walk every upper directory. A path whose inode, size and change time equal the previous capture's is unchanged; the change time cannot be set by a process. Every other regular file is staged by the back end (sec. 4). |
| 4 | Thaw the cell |
| 5 | Hash the staged files, store them as blobs, write the manifest of the changes as a blob, append the `file.capture` entry with the freeze time |

| # | Rule |
|---|---|
| SN-04 | Captures happen at: every snapshot, every `zc merge`, before every rollback, at cell end, and every `capture_interval` seconds of the profile (default 60; 0 turns the periodic capture off). The periodic capture is not built. |
| SN-05 | The cell is frozen only for steps 1 to 4. The capture time of R-SNP-01 is measured from the freeze to the thaw. |
| SN-06 | Writes between two captures are recorded as their result at the second capture; a file written and then removed between captures does not appear (04-ledger sec. 9). |

## 3. Snapshot

| # | Rule |
|---|---|
| SN-07 | `zc snap <cell>` makes a capture, then writes the full manifest of every upper directory at that point as a blob. The snapshot's identifier is the SHA-256 of that manifest; the `snap.create` entry records it (R-SNP-01). |
| SN-08 | A manifest lists, per upper directory (by its index and tree of 02-cells sec. 5), the paths in byte order with the fields of SN-03. Its encoding is defined once in `abi`; the same file state always gives the same manifest and identifier. |
| SN-09 | Snapshots are not deleted by the Core in release 1.0 (LS-05). |
| SN-11 | A capture that fails, one a deadline cut off among them, is a `file.capture` entry of outcome failed with no manifest and its reason. A failed capture stops its cell with the cause `capture` (02-cells sec. 2) and keeps its writable layer; one cut off by the host's stop keeps that stop's cause (11-packaging US-04), and one cut off by any other deadline stops with `capture` too. A failed capture is no point of the cell's history: a `merge`, a `recover` and a replay take the last that gave a manifest. After a `snap`'s capture fails no rollback is taken. A cell whose client goes away once its command may run is captured like any other. |
| SN-12 | The walk bounds no depth. It refuses a tree whose regular files are together longer than the file system that holds them, so that a file with holes cannot make the blob store take more than the layer's bound (02-cells FV-09). The layer's inode count bounds the entries, and the capture's cgroup its memory (CG-04). |
| SN-13 | The wait of step 1 for a `zc snap` lasts at most 5 s by the monotonic clock. A task whose `execve` or `execveat` the daemon has taken for its check (04-ledger LX-05) waits for the answer in a wait that only a fatal signal ends (02-cells SF-05), which the freezer cannot stop, so its cell does not reach `frozen 1` while the answer is owed, however long the wait. While it waits, therefore, the daemon finishes the checks it owes in the cells it freezes, the cell's and its sub-cells', and answers each as its loop would, its entry first; it takes no new call, and the freezer stops a task whose call it has not taken. The 5 s cover those checks and the freeze of every process. Past them the capture fails (SN-11), so a check that reads for longer fails the snapshot (07-security SL-15). Mark V: Linux 6.12, `tests/cell/snapbusy_stack.zig`. |
| SN-10 | Capture and snapshot of 1 GiB of changed files take under 2 s on the reference box with the `btrfs` and `reflink` back ends (R-SNP-01). The `copy` back end is measured, its figure recorded in the evidence, and marked as not meeting the target (owner decision on the C01.2 findings; 09-testing BM-03). No figure is improved by skipping the freeze. |

## 4. Back ends

| Back end | Used when `/var/lib/zcore` is | Staging in capture step 3 | Mark |
|---|---|---|---|
| `btrfs` | btrfs | Each cell directory is a subvolume; one read-only snapshot of it while frozen | K |
| `reflink` | A file system with `FICLONE`, such as xfs | One `FICLONE` per changed file | K |
| `copy` | Anything else, such as ext4 | `copy_file_range` per changed file | K |

| # | Rule |
|---|---|
| SB-01 | The daemon chooses the back end at start by probing `/var/lib/zcore` and records it with `host.start`; a fall back to `copy` is a degrade (01-overview sec. 5). |
| SB-02 | Every back end gives the same manifests, blobs, identifiers and entries for the same file state (R-SNP-05). The matrix runs the same scenario on each and compares the identifiers. |
| SB-03 | A back end only stages; hashing, blob storage and manifests are common code. |
| SB-04 | The writable layers are tmpfs (02-cells FV-09), from which no file system clones extents into the blob store, so every capture copies. The `reflink` and `btrfs` back ends are chosen and recorded as before and stage as `copy` does. |

## 5. Rollback

| Step | Action |
|---|---|
| 1 | Append `cell.rollback` with the target snapshot; the cell enters `rolling back` (02-cells sec. 2) |
| 2 | Capture (SN-04), so that the state left behind stays in the ledger |
| 3 | End every sub-cell with cause `rollback:<id>`; kill every process of the cell (`cgroup.kill`); wait for the cgroup to empty, which removes the overlays with the mount namespace |
| 4 | Replace each upper directory by the snapshot's content, materialized from blobs by the back end; empty the work directories |
| 5 | Build the cell again with a new worker, the same identity and the current capability table; start its command |

| # | Rule |
|---|---|
| RB-01 | The cell's processes are stopped before its file state changes, and the ledger records the request, the capture and the restart (R-SNP-02). |
| RB-04 | A rollback whose capture before it fails is refused: nothing is restored, the failed capture is recorded, and the cell is stopped with the cause `capture`, its writable layer as it was (SN-11). |
| RB-02 | Rollback keeps the cell's identity and stream; it is the one case in which a cell is built again (02-cells CL-07). Capabilities revoked before the rollback stay revoked; consumed budgets are not returned. |
| RB-03 | A snapshot of another cell is not a rollback target; that is a fork. |

## 6. Fork

| # | Rule |
|---|---|
| FK-01 | `zc fork <cell> <snapshot>` creates a new cell, a sibling of the source: the same parent, a new `id`, its own stream (R-SNP-03). |
| FK-02 | Its capabilities are derived from the source's records by the rules of 03-capabilities sec. 6, unchanged or narrowed by an optional profile; a widening is refused (AT-02). Budgets are allocated from the common parent, or for a top-level cell from the requester's profile. As built the profile is required, and a `net`, secret, model or spawn capability in it, or `fill_hashes`, refuses the fork. A fork has `memfd_exec` (03-capabilities EX-09) only when the source cell had it. As built the daemon proves that in one case, the fork's profile being, byte for byte, the one the source was requested with, whose SHA-256 the source's `cell.request` holds; any other profile that sets it is refused as a widening, one narrower than the source's too (plan row C05.5). `memfd_exec` is no capability record, so that refusal makes no `cap.widen`: the record of it is the new cell's `cell.end`, cause `worker_failed`. Not compared yet (plan row C05.5): `strict`, so a fork can leave it off a path the source marked, and a revocation of it in the fork detaches the mount instead of stopping the cell (03-capabilities RV-02); and `exec_rate` and `refused_rate`, which are the fork's profile's within the daemon's bounds. |
| FK-03 | Its upper directories are materialized from the snapshot before it is built. Its stream begins with `snap.fork`, naming the source stream, the `seq` of the source's `snap.create` and the snapshot identifier. |

## 7. Replay

| # | Rule |
|---|---|
| RP-01 | Starting from a snapshot's manifest, applying the `file.capture` entries of the stream in `seq` order gives the manifest at every later capture point. Replay reads only the ledger: streams and blobs (LB-03). |
| RP-02 | Replay from a snapshot to a later snapshot of the same cell gives a manifest whose identifier equals the later snapshot's; since blobs are named by their content, equal identifiers mean equal bytes (R-SNP-04). The test compares identifiers and then every materialized byte. |
| RP-03 | Replay across a rollback starts again from the rollback's target snapshot at the `cell.rollback` entry. |
| RP-04 | Replay can materialize a point into an empty directory the requester names; the files are written by `zc` as the requester, never by the daemon. Not checked yet: `zc` does not refuse a directory that is not empty, and overwrites a file of the same name (plan row C05.5). |

## 8. Diff

| # | Rule |
|---|---|
| DF-01 | `zc diff <cell> <a> <b>` compares two points of one cell, each a snapshot identifier or the `seq` of a capture, and lists per path: added, removed, modified, or kind changed, with both content hashes. |
| DF-02 | `--content` adds a unified diff of text files, computed by `zc` from the blobs. Text is UTF-8 without NUL bytes; anything else is shown by hash only. Output is escaped (SC-04). Not built (plan row C05.5). |
| DF-03 | `zc diff` reads the ledger only; it works on an ended cell. |

## 9. Merge

Decision of the project owner (recorded in `docs/execution_plan.md`, entry C01.2): nothing
leaves a cell by itself. `zc merge` copies the cell's overlay changes into the requester's
tree, only under paths where the cell holds a `path` capability with `write`, after the
owner has seen the diff; the ledger records the diff hash and the approval. R-API-01 lists
`zc merge` since requirements revision 4.

| Step | Who | Action |
|---|---|---|
| 1 | `zc` | Requests a merge of the cell's current state, or of a named snapshot |
| 2 | Daemon | Checks the requester (MG-02); makes a capture for the current state; sends the changes of the upper directories of `write` path capabilities only, as a manifest and read-only blob descriptors |
| 3 | `zc` | Opens each tree as the requester and compares every change with the host file as it is now; shows the diff; computes the diff hash |
| 4 | `zc`, daemon | `merge.show` records the capture point and the diff hash |
| 5 | Owner | Approves the diff interactively, or with `--approve <diff hash>` |
| 6 | Daemon | Checks that the approved hash is the one shown for this cell and point; appends `merge.approve` with the requester and the hash |
| 7 | `zc` | Applies each change (MG-04 to MG-07); reports the result per path |
| 8 | Daemon | Appends `merge.result` with the per-path results as reported by `zc` |

| # | Rule |
|---|---|
| MG-01 | No file reaches the host from a cell except by `zc merge`. The daemon never writes a host tree; it holds no right to (OV-02). |
| MG-02 | Only the requester of the cell may merge it: the user whose `zc` started the top-level cell, as `SO_PEERCRED` shows; for a sub-cell, the requester of its top-level ancestor. |
| MG-03 | The diff hash is SHA-256 over the canonical list, in byte order of paths, of (path, host content hash before or `absent`, cell content hash after or `removed`, permission bits). What is applied is exactly what was shown: `zc` refuses to apply when the list it would apply hashes differently. |
| MG-04 | Paths are applied only beneath the tree of a `write` path capability, through a descriptor of the tree's root and `openat2` with `RESOLVE_BENEATH` and `RESOLVE_NO_SYMLINKS`. `/tmp` and `/home/agent` of the cell are never merged. |
| MG-05 | A file is written to a temporary name in its directory, synced and renamed (ZC-05). Before the rename `zc` checks that the host file still has the content hash shown; a file changed since is skipped and reported as a conflict. |
| MG-06 | Set-user-ID, set-group-ID and sticky bits are never set. A symbolic link is created only if its target, resolved from its directory, stays beneath the tree; otherwise it is refused and reported. FIFOs and sockets are not merged. |
| MG-07 | A whiteout or an opaque directory becomes deletions; the diff lists every host path it removes, one by one, so that the owner sees each. Not built: `zc merge` refuses a deletion and reports it (plan row C05.5). |
| MG-08 | `merge.result` records what `zc` reports; the daemon cannot observe the host writes. The authority for the change is the owner's approval of step 5, which the ledger records. |
| MG-09 | After a merge the cell keeps its overlays unchanged; a later merge shows only what differs from the host at that time. |

## 10. Revert

A merge applied to the host can be reversed from the record alone. The record is
the merge entry and the pre images it names in the blob store.

| # | Rule |
|---|---|
| MV-01 | Pre image. At zc merge --approve HASH, before any host object is replaced, the daemon stores the host's current object at each path of the change set in the blob store: a regular file as its bytes, a symbolic link as its target, a path that does not exist as absent. The store completes and is synced before the first host object changes. |
| MV-02 | Merge entry. The merge entry records, for each path of the change set, the kind, mode and hash of the host object before the merge and after it, absent recorded as absent, in the order the paths were applied. The entry hash is the HASH a revert names. |
| MV-03 | Atomic record. If the pre image store or the entry append fails, the merge applies nothing and is refused with the reason. A merge entry that exists therefore names a complete pre image. |
| MV-04 | Command. zc merge --revert HASH names a merge entry of the run. The daemon reads the entry and the pre images, performs the checks of MV-05 to MV-08, and only then writes to the host. |
| MV-05 | Host unchanged. For every path of the merge, the host object must equal the entry's after state in kind, mode and hash, absent included. One path that differs refuses the whole revert, applies nothing, and the reason names the first such path. |
| MV-06 | Latest wins. A path merged by a later merge of the same run, or by a merge of another run on the same host tree, is reverted only by that later merge. A revert of an earlier merge is refused while any later merge touching one of its paths stands unreverted, and the reason names that merge's hash. |
| MV-07 | Once. A merge already reverted is refused with the reason. A revert entry is not a merge entry and cannot be reverted. |
| MV-08 | Rights. The requester of the revert must hold the write capability on every tree the merge wrote, as for the merge. The check happens before MV-05. |
| MV-09 | Apply. Each path is restored to its before state through the same checked parent descriptor merge uses, by temporary and rename for files and links, by unlink for a path that was absent before. A directory the merge created is removed when it is empty after its contents are restored, in reverse creation order. No other directory is removed. |
| MV-10 | Partial. zc merge --revert HASH --path P reverts one path of the merge under MV-05 to MV-09 for that path. The merge is then partly reverted; MV-06 and MV-07 apply per path from then on. |
| MV-11 | Entry. A completed revert, whole or partial, is a merge.revert entry naming the merge hash, the paths restored with their before and after hashes, and the requester. It is written after the last host object is restored and synced. |
| MV-12 | Crash. A revert interrupted after MV-04 passed and before MV-11 leaves each path either unchanged or fully restored, never half written. On the next zc merge --revert HASH the checks of MV-05 accept a path already at its before state and skip it, so a repeated command completes the revert. |
| MV-13 | List. zc merge --list prints every merge entry of the run, newest first, with hash, number of paths, and the state whole, partly reverted or reverted, and for a partly reverted merge the paths still standing. |
| MV-14 | Purge. Pre images live in the blob store and survive purge with it (MS-04). A revert after reinstall needs the ledger, the blob store and the host's keys of the run, and nothing else. |
| MV-15 | Exit. --approve or --revert with a hash that names no entry of the run exits non zero with the reason. Every refusal of this section exits non zero, applies nothing, and is recorded as a merge.refuse entry with the reason. |
| MV-16 | Deletion. A merge applies no deletion (MG-05), so a before state of absent occurs only for a path the merge created, and a revert never deletes a path that existed before the merge. |

## Revisions

| Rev | Date | Change |
|---|---|---|
| 9 | 2026-11-27 | C04.10-reinstall, by the owner: MV-14 names the host's keys with the ledger and the blob store (04-ledger LK-06). |
| 8 | 2026-11-27 | C05.9-revert, by the owner: sec. 10, Revert, MV-01 to MV-16, word for word as the owner gave them but for the prefix, MV for MR, which chapter 08 holds. |
| 7 | 2026-11-27 | C05.7-snapbusy. SN-13, new: the bound of step 1's wait, and the checks the daemon finishes within it. |
| 6 | 2026-11-26 | C04.8-failclosed. SN-11: a failed capture recorded and its cell stopped; SN-12: no depth bound, a size bound; SB-04; RB-04. |
| 5 | 2026-11-26 | C11.2-package. FK-02: a fork has `memfd_exec` only when the source had it; how the daemon proves it, the record of the refusal, and what is not compared yet. |
| 4 | 2026-11-25 | C11.2-docs. SN-04, DF-02 and MG-07 marked unbuilt; FK-02 and RP-04 state what the code does; no rule changed. |
| 3 | 2026-10-23 | Sec. 9 cites R-API-01 as amended by requirements revision 4 |
| 2 | 2026-10-23 | SN-10: the target applies to `btrfs` and `reflink`; `copy` is measured and marked as not meeting it (owner decision on the C01.2 findings) |
| 1 | 2026-10-23 | First revision |
