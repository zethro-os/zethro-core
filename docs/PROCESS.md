# Zethro Core Process

Revision 10, 2026-11-26. For whoever builds an increment of Zethro Core. The repository
is the only memory of the project; the builder follows this file.

## 1. Reading order

| Order | Document | Read |
|---|---|---|
| 1 | `docs/PROCESS.md` | All |
| 2 | `docs/execution_plan.md` | Section 1 (status), 2, 3, and the increment's entry in 4 |
| 3 | `docs/STANDARD.md` and `docs/STYLE.md` | All |
| 4 | `docs/spec/` | The chapters on the increment's **Read** line |
| 5 | `docs/REQUIREMENTS.md` | The requirements on the **Closes** line and the decisions they cite |

The increment to work on is the first row of the status table that is not `accepted`.

## 2. Rules

| # | Rule |
|---|---|
| 1 | One increment at a time. Do what its task list names; report anything else as a deviation. |
| 2 | Tests and expectation files are committed before the code they test. |
| 3 | Own code is Zig 0.17.0; POSIX shell only where `docs/STANDARD.md` LG-03 allows; no Makefile; `zig build` is the only entry point. |
| 4 | No kernel module, no root in a cell, no shell in the product. The daemon holds the minimum privilege and drops it in the worker. |
| 5 | A setting, a package or a file enters the system only after its chapter names it, with the rule ID in a comment. |
| 6 | Requirements are not edited to fit the work; a requirement that cannot be met is reported with the reason. |
| 7 | Security checklist SC-01 to SC-13 on every line: allow-list validation, argument vectors, checksums before unpacking, atomic validated writes, no secrets in logs. |
| 8 | A security setting is never weakened to make a test pass; the test or the chapter is corrected, with the reason. |
| 9 | Plain ASCII in code, configuration and documents. |
| 10 | `main` moves only by merging an accepted increment. Nothing is pushed to a public remote without the project owner's instruction. |
| 11 | A test that cannot run on this machine (no QEMU, no hardware) is reported as not run, never as passed. |
| 12 | Stop and report, rather than try again, when the same test has failed three times, when a security setting would have to be weakened, or when a requirement cannot be met as written. |
| 13 | Every increment ends with `evidence/<increment>.md`: the commands run, their output trimmed to the result lines, the matrix cells by identifier. No claim without its evidence line. |
| 14 | Each increment has a budget from its size: S the same day, M the next day, L within the week, reported in the session only, never in a committed file. Report at half; stop at the limit with what stands and what remains. |
| 15 | Every commit message ends with the trailer `Authored-By: Geo & team` and nothing else. No tool or model name and no budget, duration or work figure appears in any committed file, commit message or pull request. A commit-msg hook enforces the trailer. |
| 16 | In overnight mode the periodic log is one file per increment, `evidence/overnight/<increment>.md`, not a shared `evidence/overnight.md`; and an increment touches only its own status row in `docs/execution_plan.md`. Stacked branches then never conflict on the overnight log or the status table. |
| 17 | Code rules. Smallest diff that meets the rule, no code the increment did not ask for, no abstraction with one caller, no option nobody set, no comment that restates the line. Every input validated before use, programs run by argument vector never a shell, paths absolute and no symbolic link followed on a write, least privilege by user, cgroup, filter and Landlock, no secret in a log, a ledger line or an error. Typed errors with names that read as reasons, one place maps them to exit codes. Files under four hundred lines, functions under sixty, lines under one hundred columns. A review finding of padding, duplication or an unvalidated input is fixed before push. The diff size in lines is in every report. |
| 18 | Review rule. The second builder review is a read only subagent spawned in this session with a written brief: the head named, the files named, the rules named, the goals in order, findings with severity, file and line, scenario and smallest fix, under four hundred words, known items excluded. Findings go into the evidence file under a Review section, each fixed or recorded with its reason, and the report counts them by severity. |
| 19 | Carried items rule. Every item carried out of an increment names the increment that takes it or gets a plan row in the same plan commit. No carried item without an owner row. |
| 20 | Docs only rule. A docs only increment closes on lint and ci in a clean worktree, no VM run and no review, unless a chapter rule's meaning changes, then one review of the wording. Every plan change bumps the revision and writes a row, docs only included. |
| 21 | Record or refuse. Every boundary crossing is recorded in the ledger or refused and the refusal recorded, there is no third outcome. |

## 3. Commands

| Command | Does |
|---|---|
| `zig build` | Daemon, command, library, model gateway, package |
| `zig build ci` | Format, lint, compile every executable and the library, unit tests (what Actions runs; no escape suite or matrix). Compiling the products means an executable-only compile error can no longer pass CI (11-packaging BL-07). |
| `zig build check` | `ci`, validation, escape tests, quick container matrix |
| `zig build matrix` | The full matrix: Debian 13, Ubuntu LTS, Zethro OS; container and VM; with and without btrfs and GPU |
| `zig build release` | Everything, signed; refuses on any failure |

## 4. Machines

| Role | Use |
|---|---|
| Build host | Builds and tests; two identical hosts, the same installation, configuration, keys and tool versions, kept so by the same setup script; one runs the nightly full matrix. Work continues on either from the last push: `git pull` first, `git push` of every branch last. |
| Development VM | `core-dev`, an incus VM on a build host, where the privileged worker is built and verified (marks V) |
| GPU host | Local model serving tests on the Intel GPU path when it has one; otherwise CPU backend only |
| Remote provider | Repository of record: organisation `zethro-os`, private until it goes public at release 0.9.0 on 1 December 2026. `main` is protected: the builder pushes `dev/<increment>` and opens a pull request; only the project owner merges. `zig build ci` runs in Actions on every push; the matrix runs on the hosts. |

The repository of record is never the only copy: a nightly `git bundle` of every repository
goes to a second machine. Nothing exists on a build host that is not on the remote or in a
bundle by the end of the day.

## 5. Identities

| Address | Use |
|---|---|
| `zethro.nest@gmail.com` | The public identity: commit author, GitHub organisation, licence contact, website |

Commits are authored `Geo <zethro.nest@gmail.com>`
and end with the trailer `Authored-By: Geo & team` and nothing else. No tool or model
name and no budget, duration or work figure appears in any committed file, commit
message or pull request.

## 6. When blocked

| Situation | Do |
|---|---|
| A kernel fact (Landlock ABI, cgroup controller, seccomp behaviour) is uncertain | Verify it on a Linux 6.12 system and in the kernel documentation; record it in the chapter with the mark V; never guess into a security boundary |
| The chapter and the plan disagree | Stop; report both texts |
| A cell boundary breaks a required function | Report; propose the capability that would allow it; never widen a default |
| The increment is larger than its size | Deliver the part that stands alone and passes; say what remains |

## 7. Revisions

| Rev | Date | Change |
|---|---|---|
| 10 | 2026-11-26 | Sec. 4: the repository goes public at release 0.9.0 on 1 December 2026, by the owner; before, private until 1.0. |
| 9 | 2026-11-17 | Sec. 4 by role, without names, places or hardware; the internal address removed; rule 14's sizes in words; rule 15 and sec. 5 without the words the lint now refuses here (C11.2-scrub). |
| 8 | 2026-11-17 | Rules 18 to 21, the review, carried items, docs only and record or refuse rules, word for word as the owner gave them (DL-20-tidy). |
| 7 | 2026-11-03 | Rule 17: files under four hundred lines, as `docs/STANDARD.md` CS-04 and the lint, by the owner's instruction. |
| 6 | 2026-11-03 | Rule 17 added, the owner's code rules, word for word as the owner gave them. |
| 5 | 2026-11-01 | Commands (sec. 3): `zig build ci` row added and `check` restated as `ci` plus the escape suite and matrix. `ci` now compiles every executable and the library, not only their unit-test builds, so an executable-only compile error can no longer pass CI (11-packaging BL-07; owner's process change after a `waitpid` type error in the relay's `--relay` path passed `ci` and failed only the VM build). |
| 4 | 2026-10-30 | Rule 16 added: overnight mode keeps one log file per increment (`evidence/overnight/<increment>.md`) and each increment touches only its own plan status row, so stacked branches do not conflict on the overnight log or the status table. |
| 3 | 2026-10-23 | Rule 15 added, word for word from `docs/PROCESS.md` rule 15 of the repository `zethro-os/zethro-os`, branch `main`, commit `17ec20d` |
