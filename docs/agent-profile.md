# The coding agent's profile

Revision 3, 2026-11-25. The file is `profiles/coding-agent.zon`, and the package ships it in
`/usr/share/zethro-core/profiles/`. The rules behind this page are `docs/spec/09-testing.md`,
AG-01 to AG-14.

A coding agent is a program that reads a repository, asks a model what to change, and changes
it. Under this profile it does that inside a cell. Nothing it does reaches the repository on the
host until a person has approved the change.

## What the agent may do

| Capability | What it gives | Why |
|---|---|---|
| The tree `/srv/coding-agent/repository`, read, write and run | The agent reads and edits a private copy of the repository, and can run what it builds there | Editing is its work, and a compiled test is a file it wrote |
| The tree `/opt/zig`, read and run | The compiler | It has to run the repository's tests. Every file in that tree is readable, so never name a tree shared with other work |
| The program `/usr/local/bin/coding-agent` | The agent itself | It is the cell's command |
| The model role `coder` | Calls to the model, through the gateway | The host decides which model serves the role, so the same profile works with a local or a remote one |
| The budget | A limit of `tokens` and of money | A call past the limit is refused and the cell stops, with the limit named |

It also has what every cell has, a private `/tmp` and home directory. They leave its view when it
ends, are kept in the capture, are returned by `zc recover`, and are never merged.

## What the agent may not do

It may not change anything on the host. Everything it writes stays in the cell until a merge.

It may not reach the network. It can connect to the model gateway on its own loopback and to
nothing else. The gateway holds any provider key, so the agent never sees one. With a remote role
the text of the repository it sends does leave the host, through the gateway.

It may not read a secret. The profile names none.

It may not start sub-cells.

It may not read a file its requester could not read. The requester's files appear as its own and
keep their modes, a file of another owner keeps what its mode gives the requester's primary
group or everyone, and a right that comes through a supplementary group does not reach the cell. A tree the requester does not
own is read-only inside, even with a write right in the profile.

It may not start a program outside the two trees above, its own command aside. The system's
program loader and a program held in memory are refused too, since the profile grants
neither. A static position-independent program reads as the loader, and a file with no name
left reads as one held in memory, so neither runs. The other programs of the two trees run,
one the agent wrote included, so this is not a list of all that can run. Treat what the agent
runs as code you did not write, inside walls that hold whatever it is.

These checks read a file and the call's arguments just before the kernel reads them for
itself. A program that changes either in between gets past the checks, and the entry then
names what was checked, not what ran (03-capabilities EX-06, 04-ledger LX-06). The file and
network rules of the cell still apply to what runs.

## What is not enforced yet

Be sure of these before you rely on the profile.

The command is the one you give `zc run`, not the one in the profile, so give the same one. The
hash is compared with the program at every start (03-capabilities EX-06); with the zeros of the
shipped file the agent does not run, so set the `sha256sum` of your binary first.

Only `tokens` binds a cell today, and money when the role has a price. The wall time comes from
`zc run --wall`, which defaults to five minutes, so pass the profile's figure. Memory and the
process count come from the daemon's `--mem-max` and `--pids-max`, set once for the whole host,
the second for server cells too. A server cell's memory is `--server-mem-max` or the host's
`memory_max`. The CPU figure is not read.

## What the ledger shows afterwards

`zc ledger CELL` lists the cell's entries, and `zc ledger verify CELL` checks that none has been
changed.

Every model call is an entry with its role, model, token counts and the hashes of what was sent
and received, the last in the detail that `--json` prints. The text itself is not kept, because
`record_model_content` is `false`.

A call the system call filter refused is an entry, at most 64 a second and then a summary, so what
a compiler tried and went without is there to read. A refusal by the file or network rules makes
no entry of its own. A program start those rules refuse can already have an `exec` entry whose
outcome is allowed, which says the check passed it on, not that it ran (04-ledger LX-05).

The ledger shows what the cell ran, within the limit above. In the part of RF-08 about program
starts, a comparison with the kernel's audit log agreed on an earlier build, picking the
cells' processes by their users and not their cgroup. Every program it starts is an `exec` entry
before it runs, with its path as the cell sees it, the hash of the file, the process that started
it and that process's parent, a hash of its arguments, and the way it came in, by `path`, `fd`,
`memfd` or `loader`. The entry of a call through the ELF loader names the loader and then the
program it was given. This profile grants neither the loader nor a program held in memory, so
both calls are refused and their entries say so. A program that cannot be recorded does not
run, so `exec` calls past 1,024 a second and a file that cannot be read to its end fail. A call
is refused too when the bytes at a granted path differ from its hash.

Files are recorded as they stood when the cell ended. That capture is one `file.capture` entry
with counts and a hash. The paths of the repository are in the listing of `zc merge`, and
`zc recover` writes out everything the cell changed, its `/tmp` and home included. A file written and removed
while the cell ran, such as the compiler's cache, does not appear, and neither do the versions
of a file between the first edit and the last.

A merge is entries on the cell's own stream, `merge.show` each time it is shown, then
`merge.approve` and `merge.result`, and the host's stream keeps a line of each.

## How an operator copies the profile

As root, once.

1. Install the agent at a path under `/usr/local/bin` and the compiler or other tools in a tree of
   their own.
2. Write `/etc/zcore/models.zon` with a role whose `names` hold `coder` and which states all
   three prices. A local server and its model must be owned by root, and the server's libraries
   installed.
3. Set the limits with a drop-in for `zcored.service`. It clears `ExecStart=` and gives the line
   again with `--mem-max` in bytes and `--pids-max` added, keeping the unit's variables. The
   reference run held two gibibytes and 256 processes.
4. Run `systemctl daemon-reload`, then `systemctl enable --now zcored.service`. The package leaves
   the unit disabled, and a later restart ends every running cell.
5. Add the operator to group `zcore-users`, which takes effect at their next login. Treat that as trust
   in the person, because the group reaches the daemon's socket.

As the operator, for each repository.

1. Copy `/usr/share/zethro-core/profiles/coding-agent.zon` to a file of your own.
2. Set the tree to your repository. You must own its root, or it is read-only inside.
3. Set the command, its argument policy and the program's path, and put the program's `sha256sum`
   in place of the zeros.
4. Set the budget. Keep it small, since it is the one limit a model cannot talk its way past.
5. Run the agent, with the same command as the profile and its wall time. The reference agent's
   command is this.

   ```
   zc run --wall 1800 --profile my-agent.zon -- /usr/local/bin/coding-agent TREE sum.zig sum_test.zig
   ```

6. Read `zc merge CELL`. It lists paths, not content. Before you approve, run `zc recover CELL DIR`
   into an empty directory of your own and compare its files with the repository.
7. Approve with `zc merge CELL --approve HASH`. A file keeps its execute bit, so what you approve
   can then run on your machine as you. A deletion in the cell is refused and reported, not merged.
   A stopped run may leave a compiler's cache in the listing, and should not be approved.
