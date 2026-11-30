# DL-20-tidy: the plan tidied

On the owner's brief. Branch `dev/DL-20-tidy` from `main` at `50ce182`, not stacked.
**Closes:** none. Docs only (PROCESS rule 20): no VM run, no review.

## 1. What was written

| Brief item | What |
|---|---|
| 1 DL-20 row | Not changed: the plan has no conflict text (sec. 4) |
| 2 Carried sweep | `docs/execution_plan.md` rev 43: every carried item a taker (sec. 2), ten rows opened, this row |
| 3 Rules | `docs/PROCESS.md` rev 8: rules 18 to 21, word for word as the owner gave them |
| 4 Branches | Sec. 3 |

## 2. Carried items and their takers

Every Carried section of `evidence/*.md`, and the brief's items. A taker that is an earlier row
built the item, by its own evidence; a new row checks each item against the tree first.

| Item | Source | Taker |
|---|---|---|
| US-03, the daemon under the unit | C02.7 | C02.8-unit |
| MS-03, the gateway's retained real uid | C02.7, C07.2 | C07.4-gw |
| RE-01 to RE-04; the install and removal matrix | C02.7 | C10.5 |
| A silent client (review #3) | C02.8-stop | C02.8-silent |
| Review 2 #3 temporaries, #5 the request's `v` | C02.8-stop | C02.8-tidy |
| Review #9 captures at a stop, #4 one latch, #6 server cells | C02.8-stop | C02.8-rest |
| Review #1 `blobs/.tmp.*`, #4 one prefix | C02.8-tidy | C02.8-rest |
| CB-03, signals forwarded by process 1 | C02.8-unit | C02.8-rest |
| A stop that ends a running cell at once | C02.8-unit | C02.8-stop |
| The relay after a rollback | C02.8-unit, C06.1-netbytes, C06.4-relayorder | C06.6-net |
| Exec entry through the loader (R-1) | C03.3-exec | C07.3-loader |
| The hash's cost on every exec (R-2) | C03.3-exec | C10.4 |
| The second review of sec. 11 | C03.3-exec | C03.3-exec-review |
| btrfs and reflink back ends; recovery, replay, diff, fork | C05.1 | C05.2, C05.3 |
| `host.degrade` on a failed capture; bounded workers; SN-04 | C05.1, C05.2 | C05.5 |
| SN-10 measured; whiteouts; RB-03; subvolume staging | C05.2 | C05.5 |
| Fork and merge | C05.3 | C05.3 (`evidence/C05.3-fork.md`, `C05.3-merge.md`) |
| `zc diff --content`; zero-length replay | C05.3 | C05.5 |
| Review #11, #14, #15 | C06.1-ipv6 | C06.6-net |
| Review #13, the relay start; #7 readiness | C06.1-ipv6, C06.1-netbytes, T01-o1 | C06.4-relayorder |
| Review #4, DNS bytes | C06.1-netbytes | C06.6-net |
| Review #5, `errdefer` in the stack | C06.2-aaaa | C06.6-net |
| NY-01 re-check; IPv6; `net_bytes`; slow AAAA | C06.2, C06.3 | C06.1-dst, C06.1-ipv6, C06.1-netbytes, C06.2-aaaa |
| `resolv.conf`; forked resolution; resolver TCP | C06.2, C06.2-nr02 | C06.6-net |
| `nftadd` reap; `placeFds`; TTL; ND-03 `net.deny` | C06.2-nr02 | C06.6-net |
| `tls` and `http-tls` checks | C06.2-nr02 | C06.3 |
| Review #12, a partial write counted | C06.3-duplex | C06.1-netbytes |
| Review #10, non-blocking writes | C06.3-duplex | C06.6-net |
| Review #2, `idle` on `http-tls` | C06.3-idle | C06.6-net |
| Chunked body, keep-alive; idle bound | C06.3 | C06.3-duplex, C06.3-idle |
| Link-local multicast logged | C06.3 | C06.6-net |
| Review #5, a late gateway listener | C06.4-relayorder | C06.6-net |
| The `zmodel` user | C07.1 | C07.1-zmodel (evidence; no status row) |
| MB-01; MR-02; streamed usage; 32 MiB; `zc model` | C07.1, C07.2 | C07.4-gw |
| GW-04 order, MB-04 | C07.1 | C07.2 |
| MP-02, MP-03 | C07.1, C07.2 | C08.1 |
| The rest of the package | C07.1-zmodel | C02.7 |
| `blobput` reap; `settimeout` `EPERM` | C07.2 | C07.4-gw |
| Intel GPU | C08.1 | C08.3 |
| SF-02 | C08.1 | C08.1-sf02 |
| `memory_max` per server | C08.1 | C08.1-srvmem |
| Shared servers | C08.1 | C08.6-srv |
| A leftover server cgroup | C08.1 | C02.8-rest |
| Review findings 1 to 5 | C08.1-srvmem | C08.6-srv |
| GW-04 and ML-02 intermittent | C08.1-srvmem | C08.5-gwrace |
| The configuration read once | C08.2 | C08.6-srv |
| `Content-Length` repeated or not digits | C08.4-te | C07.4-gw |
| The daemon wiring | C09.1 | C09.1-b |
| Review #4; #6; #7 | C09.1-b | C09.1-limits; C09.1-order; C09.1-restart |
| Refusal rate per tree, not per cell (review #8); #11 | C09.1-b | C09.1-refrate |
| The rest of C09.3 | C09.3 | C09.3-b |
| Review #5, the epoch on every staged file | C10.5 | C10.6-tools |
| Review #7, separators in a write path source | T01-o1 | T01-o3 |
| `applyRegular` and a host link (review #2) | T01-o2 | T01-o3 |
| The full forbidden word list in the lint | The brief | C10.6-tools |

## 3. Remote branches not in `main`

`origin/dev/C02.1`, `origin/dev/C06.2`, `origin/dev/C08.1-srvmem`, `origin/dev/T01`; none touched.

## 4. What this does not meet, for the owner

Item 1: `docs/execution_plan.md` on `50ce182` holds no conflict markers and no DL-20 text kept
both ways; the four merges forward left row C09.1-limits as `docs-rule17` wrote it;
`evidence/C09.1-cpu.md` names no conflict; `evidence/C09.1-b.md` has no sec. 9 (DL-20's top-level
rule is its D-3 and sec. 7, review #4). The four unmerged branches of sec. 3 hold no markers either.

## 5. Builder decisions, owner to confirm

| # | Decision | Why |
|---|---|---|
| D-1 | Items without a taker grouped by area into five rows, each checking its items first | Some may be built since; one row per item would be some forty rows |
| D-2 | New rows in release 0.9, after C03.3-exec | Before C10.1, as the brief's preface asks |
| D-3 | The lint row names `tools/lint/names.zig` | The word list is there, not in `tools/lint.zig` |
| D-4 | C03.3-exec R-3 to R-6 not swept | They are findings for the owner, not carried items |

## 6. Gates

`zig build ci` in a plain clone (`git clone`, not a worktree), Zig 0.17.0:

```
59d75d1  ci exit 1; 478/478 tests passed; lint: 397 files, 11 findings, check 7 (fixed 2/n)
bef1087  ci exit 0; 56/56 steps; 478/478 tests passed; lint: 397 files, 0 findings
```

## 7. Diff size

Against `50ce182`, with this section: 4 files changed, 254 insertions(+), 2 deletions(-).
