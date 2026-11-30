# Zethro Core

A supervisor for software agents on Linux. An agent runs in a cell: a process tree that
holds no rights at creation and acquires each one as an explicit, attenuable, recorded
capability. A signed ledger records what crosses the cell boundary, for audit, replay and
comparison, with exceptions. An operation the file rules refuse makes no entry, nor does
each write as it happens (`docs/spec/04-ledger.md` sec. 9). A connection that the port
rules refuse, or that a cell with no network capability tries, makes none either. An `exec`
entry whose outcome is allowed says the start was passed on, not that it ran. A cell's
file state can be snapshotted, rolled back and forked. Models, local or remote, are reached
through capabilities and budgets, as files and network are. A cell may create sub-cells
whose rights and budgets are derived from, and never exceed, its own.

One Debian package holds the daemon (`zcored`) and its worker, the command (`zc`), the
library (`libzcore`, Zig with a C header) and the model gateway (`zmodel`). It needs Linux
6.12 or later. It installs its units disabled.

The shipped profile, `profiles/coding-agent.zon`, is for a command-line coding agent that
talks to the model gateway in the messages format. No agent is packaged. An operator copies
the profile and sets the hash of the agent's program, as `docs/agent-profile.md` states.

    zc run --profile my-agent.zon -- <agent command>
    zc top
    zc ledger <cell>
    zc snap <cell>
    zc fork --profile <fork profile> <cell> <snapshot>
    zc diff <cell> <snapshot-a> <snapshot-b>
    zc merge <cell>

A fork needs a profile of its own. It names the fork's command, has no network, secret, model
or spawn capability, does not set `fill_hashes`, and has no `path` or `exec` entry wider than
the source's. It may set `memfd_exec` only when it is, byte for byte, the profile the source
was requested with; any other profile that sets it is refused, a narrower one too.

## Status

Release 0.9.0. Built:

- cells under namespaces, Landlock, a system call filter and cgroups;
- capabilities with attenuation and revocation, and sub-cells;
- the signed ledger, its verification and replay;
- snapshots, rollback, fork, diff, recovery and merge;
- network rules by address and name, with a relay and a resolver, and secrets by
  descriptor or by proxy;
- the model gateway, with remote providers and a local model server in a cell of its own;
- the commands of `zc(1)`, `zc top` among them.

It has been tested on Debian 13 with Linux 6.12. Not run: the full matrix of
`docs/spec/09-testing.md`, the local model server on a GPU, and the reference tasks as the
gate of release 0.9. A test agent of the tree has done the first of those tasks.

Not built, among what the chapters describe:

- for the top-level cell, the wall time comes from `zc run --wall`, not the profile,
  memory and process limits from the daemon's options, and CPU time is not read
  (09-testing AG-06);
- an exec capability's argument policy is not enforced, and the command is the one
  `zc run` names;
- sub-cells hold no network, secret or model capability;
- revoking a network capability stops the cell;
- a fork's profile holds no network, secret, model or spawn capability, and its `strict`
  marks, `exec_rate` and `refused_rate` are not compared with the source's;
- a merge applies no deletion, which is refused and reported, and `zc diff` shows paths and
  not content;
- `zc recover` and `zc replay` do not check that their destination is empty, and they
  overwrite a file of the same name;
- periodic captures, per-cell telemetry export and a vLLM server.

The limits the design keeps are in `docs/spec/07-security.md` sec. 7. The open work is in
`docs/execution_plan.md`.

## Documents

| Document | Content |
|---|---|
| `docs/REQUIREMENTS.md` | What the Core must be: sources, decisions, releases, requirements |
| `docs/spec/` | How: one chapter per subject, numbered rules |
| `docs/agent-profile.md` | The coding agent's profile, in plain words |
| `docs/execution_plan.md` | In what order: increments with evidence |
| `docs/STANDARD.md` | How code is written |
| `docs/PROCESS.md` | How an increment is built, reviewed and merged |
| `heritage/` | The Zethro kernel design the Core inherits from |

## Licence

Apache License 2.0, in `LICENSE`. Copyright 2026 George Vasilache, as `NOTICE` states.
The libraries and tools it uses, with their licences, are in `docs/dependencies.md`.
