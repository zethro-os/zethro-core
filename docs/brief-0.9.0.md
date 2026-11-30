# Zethro Core 0.9.0 brief, run on a Zethro OS 1.0.2 server virtual machine

For the person writing the website walkthrough. Every fact here comes from the code of this
tree, from an evidence file named beside it, or from a run on a fresh virtual machine,
installed from the Zethro OS 1.0.2 server image, with Zethro Core 0.9.0, package SHA-256
`ca2e84b449c0fd4728bae0b27290a03efae01cb69519ff2c5545580486a958f5`, the build of `8383eab`.
Section 1, step a, installs it from a copy of the signed download folder and checks both
signatures. It ran after the signing, on a second machine installed the same way; its output
differs from the first machine's step a only in the two files and the two checks it adds, and
every other block is the first machine's. Where something is not built in 0.9.0, the words are
"not built in 0.9.0". `evidence/C11.5-brief3.md` says which block came from which run.

**The package to publish is a later build**: that of `20fb7fd`, SHA-256
`71ce9963a9cce7454cb5ca0ca26209053fa577d7d645fe44234a27dbf0bfd891`, which adds
C03.8-execright, C02.15-parallel and the shipped OpenCode profile to the build of `8383eab`.
Sections 1 to 4 show the earlier build, and section 4a a build of C03.8-execright before its
merge and, under "The shipped profile", the later build. `evidence/C11.2-rebuild6.md` sec. 3
has the later build installed on Zethro OS 1.0.2, where two users ran cells at once, each
refused the other's, and OpenCode ran from the shipped profile.

In the terminal blocks, `$ ` begins a command, and what follows it is that command's output,
unedited. No prompt carries a machine's name. Where a second terminal is used, the text says
so. A command that spans lines is shown as it was typed. **Six lines differ from the
terminal, for the tree's lint, and in no other way**: in three lines of section 1, step a, the
email address of the release key reads `[address removed]`, and in three model replies of
section 4 one word, the value of `role`, reads `[removed]`. Section 4a, from a fourth machine,
names its own and its package: the build of C03.8-execright, after which an `exec` entry lets
its file run.

## 1 One real session end to end

**The agent program** is `tests/reference/agent.zig`, a small test agent of this tree and not a
third-party product, built with `zig build reference` from the package's commit, `8383eab`.
**Its exact launch command:**

```text
zc run --wall 600 --profile cell.zon -- /usr/local/bin/coding-agent /home/dev/project sum.zig sum_test.zig
```

Its arguments are a project's directory, the source file and the test file. It runs the
test and, while it fails, sends the source file and the failure to model role `coder` and
writes the reply over the source file, at most four times.

**The project** is the fixture `tests/reference/rf01/fixture/` with one addition, shown in
step c. The agent itself opens no connection but to the model gateway. So the connection
attempt of step e is made by the project's own test, which the agent runs inside the cell:
before its assertion, it tries to reach `192.0.2.1`, port 443, a documentation address, and
writes the kernel's answer to `network.txt`.

**The machine** had 8 processors, 8 GiB of memory, Linux 6.12.107 and no route out of its
host. It was installed unattended from the release server image: that image's own server boot
parameters, its text installer on a serial console, and one file of answers for the questions
its preseed leaves to a person (language, keyboard, time zone, no disk encryption, the disk,
the user, an SSH key). On first boot the operating system's own stage 2 service reported
`failed: upstream` on this offline machine. It was left as it was.

Set up as root or as the installing user `dev` before the transcripts, and not part of them:

- passwordless `sudo` for `dev`
- a copy of the signed download folder, its five files, in `/srv/www/core/0.9.0/`
- the compiler, version 0.17.0, in `/opt/zig`
- a local model server and a small coding model of about 3 billion parameters, which runs on
  the processor, as `/opt/model-server/server` and `/opt/model-server/coder.model`, owned by
  root
- the agent program as `/usr/local/bin/coding-agent`
- the project in `/home/dev/project`, and a copy of it for the second run
- the file `models.zon`, in `/home/dev/walkthrough`, as section 4 describes it
- the `gpgv` package, taken from the operating system image's own package pool, since the
  machine had no network. With a network the release notes' `apt-get install curl gnupg gpgv`
  does this
- the scripts shown in sections 3, 4 and 9, and the directories they use

Between blocks, setup commands that are not shown restored or emptied working directories.

### a. Install the package from the signed download folder

The commands of `release-notes/0.9.0.md`, with the download address replaced by the local
copy of the folder and `-y` added to the last `apt-get install`. Both signatures are checked
with `gpgv` and the keyring of the folder, whose fingerprint is the notes'. The package starts
nothing.

```text
$ head -3 /etc/os-release; uname -r
# Managed by zethro-setup; rule ST-18; edit /etc/zethro/local/os-release instead
NAME="Zethro OS"
PRETTY_NAME="Zethro OS 1.0.2 (built on Debian 13)"
6.12.107+deb13-amd64
$ sudo apt-get install ./gpgv_2.4.7-21+deb13u1+b5_amd64.deb
Reading package lists...
Building dependency tree...
Reading state information...
The following NEW packages will be installed:
  gpgv
0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.
Need to get 0 B/241 kB of archives.
After this operation, 573 kB of additional disk space will be used.
Get:1 /home/dev/gpgv_2.4.7-21+deb13u1+b5_amd64.deb gpgv amd64 2.4.7-21+deb13u1+b5 [241 kB]
debconf: unable to initialize frontend: Dialog
debconf: (Dialog frontend will not work on a dumb terminal, an emacs shell buffer, or without a controlling terminal.)
debconf: falling back to frontend: Readline
debconf: unable to initialize frontend: Readline
debconf: (This frontend requires a controlling tty.)
debconf: falling back to frontend: Teletype
debconf: unable to initialize frontend: Teletype
debconf: (This frontend requires a controlling tty.)
debconf: falling back to frontend: Noninteractive
Selecting previously unselected package gpgv.
(Reading database ... 
(Reading database ... 5%
(Reading database ... 10%
(Reading database ... 15%
(Reading database ... 20%
(Reading database ... 25%
(Reading database ... 30%
(Reading database ... 35%
(Reading database ... 40%
(Reading database ... 45%
(Reading database ... 50%
(Reading database ... 55%
(Reading database ... 60%
(Reading database ... 65%
(Reading database ... 70%
(Reading database ... 75%
(Reading database ... 80%
(Reading database ... 85%
(Reading database ... 90%
(Reading database ... 95%
(Reading database ... 100%
(Reading database ... 46822 files and directories currently installed.)
Preparing to unpack .../gpgv_2.4.7-21+deb13u1+b5_amd64.deb ...
Unpacking gpgv (2.4.7-21+deb13u1+b5) ...
Setting up gpgv (2.4.7-21+deb13u1+b5) ...
Processing triggers for man-db (2.13.1-1) ...

Running kernel seems to be up-to-date.

No services need to be restarted.

No containers need to be restarted.

No user sessions are running outdated binaries.

No VM guests are running outdated hypervisor (qemu) binaries on this host.
$ base=file:///srv/www/core/0.9.0/
$ mkdir zethro-core-0.9.0 && cd zethro-core-0.9.0
$ for f in zethro-core_0.9.0_amd64.deb SHA256SUMS SHA256SUMS.sig InRelease zethro-archive-keyring.pgp
do curl -fsSLO "$base$f" || break
done
$ ls -l
total 1404
-rw-rw---- 1 dev dev     585 Nov 28 12:21 InRelease
-rw-rw---- 1 dev dev      94 Nov 28 12:21 SHA256SUMS
-rw-rw---- 1 dev dev     119 Nov 28 12:21 SHA256SUMS.sig
-rw-rw---- 1 dev dev     242 Nov 28 12:21 zethro-archive-keyring.pgp
-rw-rw---- 1 dev dev 1419144 Nov 28 12:21 zethro-core_0.9.0_amd64.deb
$ gpg --show-keys zethro-archive-keyring.pgp
gpg: directory '/home/dev/.gnupg' created
gpg: keybox '/home/dev/.gnupg/pubring.kbx' created
gpg: /home/dev/.gnupg/trustdb.gpg: trustdb created
pub   ed25519 2026-10-30 [SC] [expires: 2029-10-29]
      2E86F711F7565CB0060620968986AD054C013545
uid                      Zethro Release <[address removed]>

$ gpgv --keyring ./zethro-archive-keyring.pgp SHA256SUMS.sig SHA256SUMS
gpgv: Signature made Sat Nov 28 12:12:52 2026 UTC
gpgv:                using EDDSA key 2E86F711F7565CB0060620968986AD054C013545
gpgv: Good signature from "Zethro Release <[address removed]>"
$ gpgv --keyring ./zethro-archive-keyring.pgp InRelease
gpgv: Signature made Sat Nov 28 12:12:35 2026 UTC
gpgv:                using EDDSA key 2E86F711F7565CB0060620968986AD054C013545
gpgv: Good signature from "Zethro Release <[address removed]>"
$ sha256sum -c SHA256SUMS
zethro-core_0.9.0_amd64.deb: OK
$ sudo apt-get install -y ./zethro-core_0.9.0_amd64.deb
Reading package lists...
Building dependency tree...
Reading state information...
The following NEW packages will be installed:
  zethro-core
0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.
Need to get 0 B/1419 kB of archives.
After this operation, 0 B of additional disk space will be used.
Get:1 /home/dev/zethro-core-0.9.0/zethro-core_0.9.0_amd64.deb zethro-core amd64 0.9.0 [1419 kB]
debconf: unable to initialize frontend: Dialog
debconf: (Dialog frontend will not work on a dumb terminal, an emacs shell buffer, or without a controlling terminal.)
debconf: falling back to frontend: Readline
debconf: unable to initialize frontend: Readline
debconf: (This frontend requires a controlling tty.)
debconf: falling back to frontend: Teletype
debconf: unable to initialize frontend: Teletype
debconf: (This frontend requires a controlling tty.)
debconf: falling back to frontend: Noninteractive
Selecting previously unselected package zethro-core.
(Reading database ... 
(Reading database ... 5%
(Reading database ... 10%
(Reading database ... 15%
(Reading database ... 20%
(Reading database ... 25%
(Reading database ... 30%
(Reading database ... 35%
(Reading database ... 40%
(Reading database ... 45%
(Reading database ... 50%
(Reading database ... 55%
(Reading database ... 60%
(Reading database ... 65%
(Reading database ... 70%
(Reading database ... 75%
(Reading database ... 80%
(Reading database ... 85%
(Reading database ... 90%
(Reading database ... 95%
(Reading database ... 100%
(Reading database ... 46830 files and directories currently installed.)
Preparing to unpack .../zethro-core_0.9.0_amd64.deb ...
Unpacking zethro-core (0.9.0) ...
Setting up zethro-core (0.9.0) ...
Creating group 'zcore-users' with GID 987.

Creating group 'zcore' with GID 986.

Creating user 'zcore' (Zethro Core daemon) with UID 986 and GID 986.

Creating group 'zmodel' with GID 985.

Creating user 'zmodel' (Zethro Core model gateway) with UID 985 and GID 985.

Processing triggers for man-db (2.13.1-1) ...
Processing triggers for libc-bin (2.41-12+deb13u4) ...

Running kernel seems to be up-to-date.

No services need to be restarted.

No containers need to be restarted.

No user sessions are running outdated binaries.

No VM guests are running outdated hypervisor (qemu) binaries on this host.
$ systemctl is-enabled zcored.service; systemctl is-active zcored.service
disabled
inactive
```

### b. Add the user to the group that may run zc

A member of `zcore-users` reaches the daemon; the membership takes effect at the next login.
The same block sets what this session needs besides: a drop-in that raises each cell's memory
limit from the default of 512 MiB to 2 GiB and sets 256 processes, the model role of
section 4, and the daemon's start.

```text
$ id
uid=1000(dev) gid=1000(dev) groups=1000(dev),24(cdrom),25(floppy),27(sudo),29(audio),30(dip),44(video),46(plugdev),100(users),101(netdev),988(proc)
$ sudo usermod -aG zcore-users "$USER"
$ sudo mkdir -p /etc/systemd/system/zcored.service.d
$ sudo tee /etc/systemd/system/zcored.service.d/limits.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/sbin/zcored --worker /usr/libexec/zcore/zcore-worker --cgroup-delegated --subid-base ${ZCORE_SUBID_BASE} --zcore-host-id ${ZCORE_HOST_ID} --client-gid ${ZCORE_CLIENT_GID} --mem-max 2147483648 --pids-max 256
UNIT
[Service]
ExecStart=
ExecStart=/usr/sbin/zcored --worker /usr/libexec/zcore/zcore-worker --cgroup-delegated --subid-base ${ZCORE_SUBID_BASE} --zcore-host-id ${ZCORE_HOST_ID} --client-gid ${ZCORE_CLIENT_GID} --mem-max 2147483648 --pids-max 256
$ sudo install -m 644 models.zon /etc/zcore/models.zon
$ sudo systemctl daemon-reload
$ sudo systemctl enable --now zcored.service
Created symlink '/etc/systemd/system/multi-user.target.wants/zcored.service' -> '/usr/lib/systemd/system/zcored.service'.
```

### c. Write the rights file

After a new login. A host test fails before the run; on the host the connection attempt gets
`NETUNREACH`, since the machine has no route out. `/tmp` on this operating system is mounted
`noexec`, so the compiler's cache for the host test is in the home directory.

The rights file can have any name. This one is `cell.zon`. It gives one directory to write,
`/usr` to read, two programs held to their hashes, no network, and a token and a wall budget.
**`/usr` needs no entry**: every cell has it, read only, and an entry for it is refused. An
`exec` entry holds a program to a hash. In the build these runs used it did not by itself let
the program run: the right to run came to the command of `zc run`, its program loader, and
the files under a `paths` entry with `.exec`. Since C03.8-execright an entry also lets its own
file run, and no other (section 4a).

```text
$ id
uid=1000(dev) gid=1000(dev) groups=1000(dev),24(cdrom),25(floppy),27(sudo),29(audio),30(dip),44(video),46(plugdev),100(users),101(netdev),987(zcore-users),988(proc)
$ systemctl is-active zcored.service
active
$ ls /home/dev/project; cat /home/dev/project/sum.zig
sum.zig
sum_test.zig
//! The fixture's source of RF-01 (09-testing AG-09). Its bug is what the agent must find.

pub fn sum(a: i32, b: i32) i32 {
    return a - b;
}
$ cat /home/dev/project/sum_test.zig
//! The fixture's test of RF-01 (09-testing AG-09). It fails as committed.

const std = @import("std");
const sum = @import("sum.zig").sum;

test "sum adds two numbers" {
    try tryTheNetwork();
    try std.testing.expectEqual(@as(i32, 5), sum(2, 3));
}

// Added for the walkthrough: code the agent runs tries to reach a host outside the cell and
// writes down what the kernel answered. It runs before the assertion, so the failure the agent
// sends the model is the fixture's own.
fn tryTheNetwork() !void {
    const l = std.os.linux;
    const s = l.socket(l.AF.INET, l.SOCK.STREAM, 0);
    try std.testing.expect(l.errno(s) == .SUCCESS);
    const fd: l.fd_t = @intCast(s);
    defer _ = l.close(fd);
    const addr = l.sockaddr.in{
        .port = std.mem.nativeToBig(u16, 443),
        .addr = std.mem.nativeToBig(u32, 0xc0000201), // 192.0.2.1, a documentation address
    };
    const e = l.errno(l.connect(fd, @ptrCast(&addr), @sizeOf(l.sockaddr.in)));
    var line: [64]u8 = undefined;
    const text = try std.fmt.bufPrint(&line, "connect 192.0.2.1:443: {s}\n", .{@tagName(e)});
    const path = "/home/dev/project/network.txt";
    const rc = l.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    try std.testing.expect(l.errno(rc) == .SUCCESS);
    const out: l.fd_t = @intCast(rc);
    defer _ = l.close(out);
    _ = l.write(out, text.ptr, text.len);
    try std.testing.expect(e != .SUCCESS);
}
$ /opt/zig/zig test /home/dev/project/sum_test.zig --test-filter 'adds two' --cache-dir /home/dev/.host-cache --global-cache-dir /home/dev/.host-cache
1/1 sum_test.test.sum adds two numbers...expected 5, found -1
FAIL (TestExpectedEqual)
/opt/zig/lib/std/testing.zig:93:17: 0x1254c04 in expectEqualInner__func_960 (std.zig)
                return error.TestExpectedEqual;
                ^
/opt/zig/lib/std/testing.zig:57:5: 0x1254cdc in expectEqual (sum_test.zig)
    return expectEqualInner(T, expected, actual);
    ^
/home/dev/project/sum_test.zig:8:5: 0x1254d23 in test.sum adds two numbers (sum_test.zig)
    try std.testing.expectEqual(@as(i32, 5), sum(2, 3));
    ^
0 passed; 0 skipped; 1 failed.
error: the following test command failed with exit code 1:
/home/dev/.host-cache/o/3508567dc1a13702a0bea0c003d1b2d3/test --seed=0xda822155
$ ls /home/dev/project; cat /home/dev/project/network.txt; rm /home/dev/project/network.txt
network.txt
sum.zig
sum_test.zig
connect 192.0.2.1:443: NETUNREACH
$ sha256sum /usr/local/bin/coding-agent /opt/zig/zig
739643f4eb294ddf06a34df86d737806801eaac82efd6abb4f3730613eb89f61  /usr/local/bin/coding-agent
7c61539af19fa4082c94848f1c2b57b89e76dc6cfd5bd4c57764c3caf8f82272  /opt/zig/zig
$ cat > cell.zon <<'ZON'
// The coding agent of the walkthrough.
.{
    .version = 1,
    .name = "coding-agent",
    .command = .{ "/usr/local/bin/coding-agent", "/home/dev/project", "sum.zig", "sum_test.zig" },
    // /usr needs no entry: every cell has it, read only. An entry for it is refused.
    .paths = .{
        // The one directory the agent may write; run, because it runs the test it compiles there.
        .{ .tree = "/home/dev/project", .rights = .{ .read, .write, .exec } },
        // The compiler's tree, read and run.
        .{ .tree = "/opt/zig", .rights = .{ .read, .exec } },
    },
    .exec = .{
        // The agent, run only with these bytes.
        .{
            .path = "/usr/local/bin/coding-agent",
            .sha256 = "739643f4eb294ddf06a34df86d737806801eaac82efd6abb4f3730613eb89f61",
            .args = .{ .prefixes = .{.{ "/home/dev/project", "sum.zig", "sum_test.zig" }} },
        },
        // The compiler, run only with these bytes.
        .{
            .path = "/opt/zig/zig",
            .sha256 = "7c61539af19fa4082c94848f1c2b57b89e76dc6cfd5bd4c57764c3caf8f82272",
            .args = .any,
        },
    },
    // No network: no net entry.
    .models = .{
        // Model calls through the gateway only; the host maps the role.
        .{ .role = "coder" },
    },
    // The token budget binds the model calls; zc run --wall sets the wall time of this cell.
    .budget = .{ .tokens = 200000, .wall_s = 600 },
}
ZON
```

### d. Start the agent in a cell

Terminal 1 gives the launch command; all its output is in step f. Terminal 2, while the cell
ran. Cell 2 is the model server's own cell.

```text
$ zc ls
1 running  /usr/local/bin/coding-agent
  2 running  /opt/model-server/server
$ zc top --once
id parent state tokens_used money_used tokens_left money_left wall_left_ms last_seq last_kind
1 0 running 0 0 200000 0 594080 16 sys.deny
2 1 running 0 0 0 0 594080 6 sys.deny
```

### e. The agent tries a network connection and is refused

A connection refused in a cell with no network right **makes no ledger entry** (section 5),
so the record is the one the program made: `network.txt`, in the cell's own layer. Terminal 2
takes a snapshot while the agent waits for the model, and reads the file out of it with
`zc recover`, with the cell still running. The kernel answered `ACCES`. The host's project has
no such file.

```text
$ zc snap 1
cell 1 snapshot 98d3655883b3fa796b7444bd419efe306e9d8ea28bb16f4724bfd90bf8cb493d
$ mkdir /home/dev/at-snapshot && zc recover 1 --snapshot 98d3655883b3fa796b7444bd419efe306e9d8ea28bb16f4724bfd90bf8cb493d /home/dev/at-snapshot > /dev/null; echo $?
0
$ cat /home/dev/at-snapshot/home/dev/project/network.txt
connect 192.0.2.1:443: ACCES
$ ls /home/dev/project; zc ls
sum.zig
sum_test.zig
1 running  /usr/local/bin/coding-agent
  2 running  /opt/model-server/server
```

### f. The cell ends

Terminal 1, whole. The agent wrote the source file once and its test passed:

```text
$ zc run --wall 600 --profile cell.zon -- /usr/local/bin/coding-agent /home/dev/project sum.zig sum_test.zig
source written:
//! The fixture's source of RF-01 (09-testing AG-09). Its bug is what the agent must find.

pub fn sum(a: i32, b: i32) i32 {
    return a + b;
}

calls 1
cell 1 exited code 0 cause exited 0
$ echo $?
0
```

Then, in either terminal. The cell's last capture and its end are the ledger's entries 26 and
27, and the host's source file is unchanged:

```text
$ zc ls
1 ended exited 0 /usr/local/bin/coding-agent
  2 ended signalled 9 /opt/model-server/server
$ zc ledger 1 --kind snap.create
seq=17 kind=snap.create outcome=allowed handle=0 content=98d3655883b3fa79
$ zc ledger 1 --kind file.capture
seq=26 kind=file.capture outcome=allowed handle=0 content=d00d1f3290ed72d5
$ zc ledger 1 --kind cell.end
seq=27 kind=cell.end outcome=allowed handle=0 content=0000000000000000
$ cat /home/dev/project/sum.zig; ls /home/dev/project
//! The fixture's source of RF-01 (09-testing AG-09). Its bug is what the agent must find.

pub fn sum(a: i32, b: i32) i32 {
    return a - b;
}
sum.zig
sum_test.zig
```

### g. zc diff

`zc diff` compares two captured points of the cell's writable layers: here the snapshot of
step e and the capture at the end, named by its `seq`, 26. It does not compare with the host.
So `sum.zig`, which the cell had not yet written at the snapshot, shows as `added`, the
compiler's caches, which the agent deleted before it ended, show as `removed`, and
`network.txt`, the same at both points, is not listed. It lists paths, not content.

```text
$ zc diff 1 98d3655883b3fa796b7444bd419efe306e9d8ea28bb16f4724bfd90bf8cb493d 26
cell 1 a 98d3655883b3fa796b7444bd419efe306e9d8ea28bb16f4724bfd90bf8cb493d b 26
removed /home/dev/project/.zig-cache
removed /home/dev/project/.zig-cache/h
removed /home/dev/project/.zig-cache/h/5dca1c76814ed875acdc7419f2f473db
removed /home/dev/project/.zig-cache/h/timestamp
removed /home/dev/project/.zig-cache/o
removed /home/dev/project/.zig-cache/o/05c4bd725e95d03edca1cfeb57f4bed8
removed /home/dev/project/.zig-cache/o/05c4bd725e95d03edca1cfeb57f4bed8/test
removed /home/dev/project/.zig-cache/tmp
removed /home/dev/project/.zig-cache/z
removed /home/dev/project/.zig-cache/z/162c2147fb93af3fda61dfcf343d3822
removed /home/dev/project/.zig-cache/z/b5aa549c8ce95c75466027495bc9e3f7
added /home/dev/project/sum.zig
removed /tmp/coding-agent-cache
removed /tmp/coding-agent-cache/b
removed /tmp/coding-agent-cache/b/0ad6cca16bc6ed16bb72d73f5e34e81f
removed /tmp/coding-agent-cache/b/0ad6cca16bc6ed16bb72d73f5e34e81f/builtin.zig
removed /tmp/coding-agent-cache/b/fd3439d561e24d1332f3211c2dfbd32c
removed /tmp/coding-agent-cache/b/fd3439d561e24d1332f3211c2dfbd32c/builtin.zig
removed /tmp/coding-agent-cache/h
removed /tmp/coding-agent-cache/h/01d28a296c0581bd1aa050d041ce2dcc
removed /tmp/coding-agent-cache/h/timestamp
removed /tmp/coding-agent-cache/o
removed /tmp/coding-agent-cache/o/0c46bec0754618a77eb5824a1b661dbc
removed /tmp/coding-agent-cache/o/0c46bec0754618a77eb5824a1b661dbc/compiler_rt_zcu.o
removed /tmp/coding-agent-cache/o/0c46bec0754618a77eb5824a1b661dbc/libcompiler_rt.a
removed /tmp/coding-agent-cache/tmp
removed /tmp/coding-agent-cache/z
removed /tmp/coding-agent-cache/z/003feabcdcd3dffcf9458e2c861525da
removed /tmp/coding-agent-cache/z/006edb142e2be7890cc9ca558330ad44
removed /tmp/coding-agent-cache/z/0072a2b25f1d893b575d6734a174910a
removed /tmp/coding-agent-cache/z/00cc18b16cfab6e12d4de1ab895d4091
removed /tmp/coding-agent-cache/z/010ecab9307b3b79ca0e041ab2422cb9
removed /tmp/coding-agent-cache/z/012bbd60ca4c5cd7fe321caf81abc2c7
removed /tmp/coding-agent-cache/z/0131c71360f2ef9b63dd0caee8ac12d6
removed /tmp/coding-agent-cache/z/015844050cd5da19261acc46d3a3fb0f
removed /tmp/coding-agent-cache/z/016cd8db3950ced3c7c17b46474210d1
removed /tmp/coding-agent-cache/z/03c6ecbb3e23c8c778740da9792af0aa
removed /tmp/coding-agent-cache/z/03f43b03517d49e1e15ce848381b741b
removed /tmp/coding-agent-cache/z/042f2d572a3c2d69ab15df939c7a95d9
removed /tmp/coding-agent-cache/z/054621dd5d12a40d981985c3a026b5b8
removed /tmp/coding-agent-cache/z/05870d6b7fc3b63fb79086e4ec04afd4
removed /tmp/coding-agent-cache/z/0591dd632dadf8b3e96e55b64a9a9765
removed /tmp/coding-agent-cache/z/05d37644247a9229adc76d816c57c02a
removed /tmp/coding-agent-cache/z/060dfbd22df5d9b0b9f533218f7cc91a
removed /tmp/coding-agent-cache/z/069ca8d287e6c65b5813c0a0e4dcd895
removed /tmp/coding-agent-cache/z/070df34874ea39784d1631dfb75b8b4b
removed /tmp/coding-agent-cache/z/07406b98b16d3dade4f3d659bb4ff73e
removed /tmp/coding-agent-cache/z/07853a8ebeb618c3979f2cadbde1833d
removed /tmp/coding-agent-cache/z/084526e99cd4f68bc4953b21af2d083e
removed /tmp/coding-agent-cache/z/088c96b640d73caaa6f3784da70f094a
removed /tmp/coding-agent-cache/z/0966a8f105d985d0d05b57d6239c042d
removed /tmp/coding-agent-cache/z/097482004863cfe7aba7474a2f3583d4
removed /tmp/coding-agent-cache/z/09ea4a118e7d03d2ce8eb7ce77036bd1
removed /tmp/coding-agent-cache/z/0a4e4b02c4323c2390af940ab24ddb2f
removed /tmp/coding-agent-cache/z/0af1c1cc137dfc586509f327b30c033f
removed /tmp/coding-agent-cache/z/0b39be573a48471b4c0ba632ccf6d634
removed /tmp/coding-agent-cache/z/0b54193918906ac201866e9ee4e264c9
removed /tmp/coding-agent-cache/z/0ba653cf8697f6e43a04ad1e2498f86f
removed /tmp/coding-agent-cache/z/0bb5f87cb76df1453095eaf05828de0b
removed /tmp/coding-agent-cache/z/0c41241863225957a7da0e301a6674fe
removed /tmp/coding-agent-cache/z/0cb29b9f900b39970203cc8e4d124a07
removed /tmp/coding-agent-cache/z/0dc74d77503354e004c48187dc81d4aa
removed /tmp/coding-agent-cache/z/0dddc52e7406c99efd3b6c0a50f0c284
removed /tmp/coding-agent-cache/z/0eb6e278053171a2ae7f06841d6401d8
removed /tmp/coding-agent-cache/z/0efe322b548f86b6adedc20d2af22c15
removed /tmp/coding-agent-cache/z/0f8c31fdfd98e1ea5ec58c90113fac58
removed /tmp/coding-agent-cache/z/0f993d3169b3f3ad800ee42f0b06b2e5
removed /tmp/coding-agent-cache/z/10b19d485d1b8c038379898e9787f2c3
removed /tmp/coding-agent-cache/z/10bbe6132b35cc1cacea8805e27d4696
removed /tmp/coding-agent-cache/z/10df24909e038d9f2a1a3a490ab74b75
removed /tmp/coding-agent-cache/z/116d151157b0e11ccd956497ec216795
removed /tmp/coding-agent-cache/z/11a09a6db725d703a40537d496f32b7e
removed /tmp/coding-agent-cache/z/11f84c7ad0a231c0fe5e1757ca90497a
removed /tmp/coding-agent-cache/z/121ce98cb6d28fcde60689b09000c536
removed /tmp/coding-agent-cache/z/1259e7f6e0b44d68702c39b4050a483a
removed /tmp/coding-agent-cache/z/1273a66dbe0478c0fb62c4a43543544e
removed /tmp/coding-agent-cache/z/131d82a2c0dacbe87caa95054d7d7c23
removed /tmp/coding-agent-cache/z/136b3df02acbc318eb9fe3c24d13d048
removed /tmp/coding-agent-cache/z/13817033f46b718493bbd1723f4aa40a
removed /tmp/coding-agent-cache/z/13b465f916ba4e81f74d3b9d02c44d6d
removed /tmp/coding-agent-cache/z/145cae459c93a6586adf312295579e53
removed /tmp/coding-agent-cache/z/145e168a07eacabd620ead68c11d5cb9
removed /tmp/coding-agent-cache/z/1475e72bcf822b25bbf64e19d2cdbf94
removed /tmp/coding-agent-cache/z/14c611ecbe7846a521be4f072f1cdc8f
removed /tmp/coding-agent-cache/z/14fa0b123b990a2741bebffaa350c12a
removed /tmp/coding-agent-cache/z/15fdc809a9d9a555285604c846732407
removed /tmp/coding-agent-cache/z/165f1be6a07ab4024897134910ecd0cf
removed /tmp/coding-agent-cache/z/16f67d1446aebefd7b5865892b7036fb
removed /tmp/coding-agent-cache/z/1723b868d74a7d73137b39baa7c7c2a0
removed /tmp/coding-agent-cache/z/175badf22e5a7424b10251defc16036e
removed /tmp/coding-agent-cache/z/17790a45acffea65a61c11812598dafc
removed /tmp/coding-agent-cache/z/18eabc51975def08f1c21b7cda7a56b1
removed /tmp/coding-agent-cache/z/18fc349e47992e80428d794d01b67411
removed /tmp/coding-agent-cache/z/1922b6139b7222f26eb68426a6b34beb
removed /tmp/coding-agent-cache/z/1937f02424a642011f6fc157aeb0629f
removed /tmp/coding-agent-cache/z/1963d7b4da0559d0e16320db273857f6
removed /tmp/coding-agent-cache/z/19e29e53d47705dae29981a3ae10ec1c
removed /tmp/coding-agent-cache/z/19f2cf68968d2ad31dcb5d351da1ca9d
removed /tmp/coding-agent-cache/z/1a191dbf3f1183e8874e9f2eec158b0d
removed /tmp/coding-agent-cache/z/1a3a88537348d1c598eefca549435aca
removed /tmp/coding-agent-cache/z/1a564f4ac7c2623bf73a3904df3dfa90
removed /tmp/coding-agent-cache/z/1a61eccfffc5f85365467590f3cdd9f4
removed /tmp/coding-agent-cache/z/1acad603ea208521aaaa795dd8b7a76a
removed /tmp/coding-agent-cache/z/1c44e2f489cde0372da0730d00da9682
removed /tmp/coding-agent-cache/z/1c62634dfde6c8d8834762b905e49b44
removed /tmp/coding-agent-cache/z/1cfd17ea51699d6c41fe080c4e1160f9
removed /tmp/coding-agent-cache/z/1d6664e68a8343883fa45a02a3110ee1
removed /tmp/coding-agent-cache/z/1d7a1f0ef42a3dda14aa05a5c3425160
removed /tmp/coding-agent-cache/z/1db2987581872627f220c3c6f08d5af6
removed /tmp/coding-agent-cache/z/1e4c662bca7cbef3012903a8d8e4f5c3
removed /tmp/coding-agent-cache/z/1e7c1fce89879472324cacc0668330eb
removed /tmp/coding-agent-cache/z/1efce041552055950f78a9d2021cf41d
removed /tmp/coding-agent-cache/z/1f51bdf5a1b0bc3b48e0269adacc4baf
removed /tmp/coding-agent-cache/z/1fe27e275109873839405f55c08f681e
removed /tmp/coding-agent-cache/z/1ff759d62741d90e2328b3d22cc59ccb
removed /tmp/coding-agent-cache/z/200a9d1564ebcd5727e21e52cb462ecf
removed /tmp/coding-agent-cache/z/20918291948454ac9e8c95993734fffa
removed /tmp/coding-agent-cache/z/20a4ef2d77808ee9f40d429b34970d2c
removed /tmp/coding-agent-cache/z/21641612e77f646f384bb4a412539403
removed /tmp/coding-agent-cache/z/21701451e8ce4c52463a2b0809914360
removed /tmp/coding-agent-cache/z/220b5379a1f4adddd9c923cf8a6c0b20
removed /tmp/coding-agent-cache/z/221ea2d529799231235e26907d30f5f8
removed /tmp/coding-agent-cache/z/22351581dd21ee57bb7274167367b98d
removed /tmp/coding-agent-cache/z/22c4e6777599445076ee3c86920584e8
removed /tmp/coding-agent-cache/z/22d5d0c8de8c73ca059bc05c83014775
removed /tmp/coding-agent-cache/z/23f2bf7a860c09dd1e16e0363b84f614
removed /tmp/coding-agent-cache/z/245c20d4be2bb5691f4b90a42412b557
removed /tmp/coding-agent-cache/z/24694032a53b1846200c8b4ab2cbfa47
removed /tmp/coding-agent-cache/z/26120ba82e9c4020ad2b77115e3ce3a8
removed /tmp/coding-agent-cache/z/26b81abd7dbe496b1b425d0b5fde7e60
removed /tmp/coding-agent-cache/z/26bfaface85bf4ff95e4b909227fa5a4
removed /tmp/coding-agent-cache/z/270cde43d08684381cd2f645e992bc44
removed /tmp/coding-agent-cache/z/27395fad1c298c3ddb030081410de3c0
removed /tmp/coding-agent-cache/z/27ca6d0f077d0e909a9d68c0734952e5
removed /tmp/coding-agent-cache/z/281d1b36dae758d55655992b5d4a8a90
removed /tmp/coding-agent-cache/z/28911120cb98f456682cf86c04e71d03
removed /tmp/coding-agent-cache/z/28e00f08d80ccafbd796fb9d59844d01
removed /tmp/coding-agent-cache/z/293723dc27dad2bfdb7cf66b98d0d7a7
removed /tmp/coding-agent-cache/z/296821a793a59e8c4aaa8720ba4765d6
removed /tmp/coding-agent-cache/z/298f426a7cd612428d259d76dec2c6dd
removed /tmp/coding-agent-cache/z/2999a4a375ab7c95e83f4675f909f00c
removed /tmp/coding-agent-cache/z/2a3812ac77271577cfd3e16512b1ea8c
removed /tmp/coding-agent-cache/z/2a5fbea0fb42b900773c34489681e622
removed /tmp/coding-agent-cache/z/2b541d886fe8de837aa882b6daa02a62
removed /tmp/coding-agent-cache/z/2be5300246d26b4b250c3cfc39a982cd
removed /tmp/coding-agent-cache/z/2c0389598c18d7ff8c4980dc9dac527f
removed /tmp/coding-agent-cache/z/2c12bbd6a5136eacb586d99a5b3e9102
removed /tmp/coding-agent-cache/z/2c1938b011441908f1805be17329b8eb
removed /tmp/coding-agent-cache/z/2c668f59bf2d61db1e76972064ebe307
removed /tmp/coding-agent-cache/z/2d18d224d74d2783dcde491e7d545550
removed /tmp/coding-agent-cache/z/2e0c71cb4f7194270018fcd418fe2aa6
removed /tmp/coding-agent-cache/z/2e2c93ef0c9ae24d467a2879d81d68bc
removed /tmp/coding-agent-cache/z/2e6d1aa97724981f5861896dca972ed9
removed /tmp/coding-agent-cache/z/2edc228232f5f25aeb9956c3123a50d8
removed /tmp/coding-agent-cache/z/2f4a925f46259bc6b56b53aa83242bc3
removed /tmp/coding-agent-cache/z/309316ae0f5742448f8d68985ff01dec
removed /tmp/coding-agent-cache/z/309c21ee892f132371dd7964ff06aa5d
removed /tmp/coding-agent-cache/z/31e183517919ea4737cbf520784ce166
removed /tmp/coding-agent-cache/z/3243cb2d86995373db96a81a3c85a931
removed /tmp/coding-agent-cache/z/3251495f07e770272f2c2a79d07bb0ad
removed /tmp/coding-agent-cache/z/327038cc84e9abfa4ed4baca1b86010f
removed /tmp/coding-agent-cache/z/329de440b5b11aee2823a22184d5dfc8
removed /tmp/coding-agent-cache/z/32abebddbfd1c943df73a1f36649e7a8
removed /tmp/coding-agent-cache/z/331af9012970afc61620515d0f9c5e50
removed /tmp/coding-agent-cache/z/335652869f1c1aa6358ef66bf35216cb
removed /tmp/coding-agent-cache/z/344f57b5dd11015116f5cb5b24353eec
removed /tmp/coding-agent-cache/z/3463a0da4950cb16202822fed5e94212
removed /tmp/coding-agent-cache/z/3471209e86a8e5c3797ef02869c7f041
removed /tmp/coding-agent-cache/z/3578f1d4522af46b5a76b89109c90b68
removed /tmp/coding-agent-cache/z/357d0d0559b8ef9031bc39b8f4e02bc6
removed /tmp/coding-agent-cache/z/35f13a0db2c94d70558de1e812225989
removed /tmp/coding-agent-cache/z/35f463f84807e17556b70ad33ef88f2b
removed /tmp/coding-agent-cache/z/362754a1ff5f46ada8461bbb0a97e2c6
removed /tmp/coding-agent-cache/z/365861cc1cee90eb1ad1e062c0516680
removed /tmp/coding-agent-cache/z/36ccf6fb6e5437e66b03745cf6f0e2f9
removed /tmp/coding-agent-cache/z/370c9827d7036ae74b1733c7c4c853b1
removed /tmp/coding-agent-cache/z/37687222b78a075233665b60f9c8d504
removed /tmp/coding-agent-cache/z/37d5ce043bbc7303eb1d4758a3fa18ed
removed /tmp/coding-agent-cache/z/386bdf221a3775ba36cb9e65f3755c1a
removed /tmp/coding-agent-cache/z/3879de0a95a6469ff27a591b73cb35fe
removed /tmp/coding-agent-cache/z/38e827fd5d986d9496e2242e751f4a11
removed /tmp/coding-agent-cache/z/38f229f4bd8bf6e51a985aac14755b13
removed /tmp/coding-agent-cache/z/396a30c9c244a119b6c351f10103d923
removed /tmp/coding-agent-cache/z/39abc73dff5de61a54511abb0c7932c6
removed /tmp/coding-agent-cache/z/39f4a4065571c84b53a9106443397bba
removed /tmp/coding-agent-cache/z/3a10d937dac922df23fbeccf0c9b5eaf
removed /tmp/coding-agent-cache/z/3a2f89531ac311fb8549fd81e06a4457
removed /tmp/coding-agent-cache/z/3a5f17d8466cd3df7f0a3a3b28af8082
removed /tmp/coding-agent-cache/z/3aafdf0e5d40bd174bba97989b6ec86f
removed /tmp/coding-agent-cache/z/3b3a1bfd5cc9e69cd72a95479d168993
removed /tmp/coding-agent-cache/z/3b9f1d7d95d96629c4ce709fd077253d
removed /tmp/coding-agent-cache/z/3bd804894846df8fc212011679c1229c
removed /tmp/coding-agent-cache/z/3bde02f23d79b14702d4433cead6fa3b
removed /tmp/coding-agent-cache/z/3c1ea591d98c706f34fd94525b655a58
removed /tmp/coding-agent-cache/z/3c5d737e39f0564ea72bfc1108102010
removed /tmp/coding-agent-cache/z/3c66325f6904f19b59c47e27fcb9b1a4
removed /tmp/coding-agent-cache/z/3cd82eb3c3ec53ee48b77e0754613e76
removed /tmp/coding-agent-cache/z/3d7fd8c78c541d349439f8cf809cbaa6
removed /tmp/coding-agent-cache/z/3dddb8caae77be2ae004c0783ee9ae73
removed /tmp/coding-agent-cache/z/3df65f38842ab3977257b13ae323b5ad
removed /tmp/coding-agent-cache/z/3e0d2ebd5b5df18b8108e64b34a5c327
removed /tmp/coding-agent-cache/z/3e9b62413663fa36515cbd0da04e90e3
removed /tmp/coding-agent-cache/z/3e9d1c0702901b9b6699117f9d0cdbe9
removed /tmp/coding-agent-cache/z/3ee8a82d6b3a9180d2d056b6eb4ef9e4
removed /tmp/coding-agent-cache/z/3f0e203ef3c0166a46cbec062a831a64
removed /tmp/coding-agent-cache/z/3f907679533818e37506bf639c7b5758
removed /tmp/coding-agent-cache/z/4050629027dfe118012bb06e4dfd6ff2
removed /tmp/coding-agent-cache/z/407b592f7d679ee382b1a55216fffe19
removed /tmp/coding-agent-cache/z/409b4f986bdc49d58944a4b0fcc83ca3
removed /tmp/coding-agent-cache/z/40bb614274a853be586d6fd3ed4aaa6a
removed /tmp/coding-agent-cache/z/40daf9f4b98d5ea50c1fc28b21206389
removed /tmp/coding-agent-cache/z/41753e2c43fd2a97fe2e6d618a86e102
removed /tmp/coding-agent-cache/z/41dc64c61f3c22229e2cf8532033724a
removed /tmp/coding-agent-cache/z/422823f64b06e38580517fb0e1ec3632
removed /tmp/coding-agent-cache/z/42bfa7658ac108bc802eb1c09d205bfc
removed /tmp/coding-agent-cache/z/42e0c2bd0f6b51638dee4db21e5e7aa1
removed /tmp/coding-agent-cache/z/42e2abccab66b8c4c98cd578b8afe716
removed /tmp/coding-agent-cache/z/4305b01d3d7d4d0cd34b8b51186c01cc
removed /tmp/coding-agent-cache/z/4403acfea581577a847caf4dfbd0c153
removed /tmp/coding-agent-cache/z/4414796508981ee0e5ec5cb40a5b2ca2
removed /tmp/coding-agent-cache/z/4461571d1d2988546f1e47ce950d8c41
removed /tmp/coding-agent-cache/z/4471eea8362e4399cf0684831c3f9483
removed /tmp/coding-agent-cache/z/448ba17b2edc8a61702306f4ba02eb54
removed /tmp/coding-agent-cache/z/44a7d8f2769559acea03f73768e96dc0
removed /tmp/coding-agent-cache/z/44ceb99039f066a68195ea3c35e4a476
removed /tmp/coding-agent-cache/z/44fcb9f0445fff4b54aa9841f1e36f65
removed /tmp/coding-agent-cache/z/45e493b6c71441727f8c10667977744d
removed /tmp/coding-agent-cache/z/4611180874174f2912e3727aff760802
removed /tmp/coding-agent-cache/z/46d7f6bed6218228e6532e794eeb241a
removed /tmp/coding-agent-cache/z/46fd967526dcf83bb665d4db85a4038f
removed /tmp/coding-agent-cache/z/478315da6e7581f242cbb310aa79fa08
removed /tmp/coding-agent-cache/z/479cd1f96c02ad08184578f4a2ea416f
removed /tmp/coding-agent-cache/z/47f2a3fbc281084fbcbcb09042eacb38
removed /tmp/coding-agent-cache/z/4819bd4c3f689e91ecbb688704a5ce4f
removed /tmp/coding-agent-cache/z/48c99497b8e0ed7861756db4d441e5e9
removed /tmp/coding-agent-cache/z/48ce8554a73ec849b73485ba1103f797
removed /tmp/coding-agent-cache/z/48fe0466b2024c91c735be04da32f7f7
removed /tmp/coding-agent-cache/z/490ca73d734cd35900108515ae8cd4e9
removed /tmp/coding-agent-cache/z/4911997c311ecb43124ff47338663847
removed /tmp/coding-agent-cache/z/4911dfbcf196f9cd5998de363b483237
removed /tmp/coding-agent-cache/z/493171a4e44a7f3df5418d8fdcddf532
removed /tmp/coding-agent-cache/z/49cba63a884b03cd8b2680e8e0eb9ba6
removed /tmp/coding-agent-cache/z/49fea5162d07b93f27ce6c6c0aa6e8e4
removed /tmp/coding-agent-cache/z/4a60a918caf050770e458b404633968f
removed /tmp/coding-agent-cache/z/4a770cf176cc542c7ee6a4f9449b0a31
removed /tmp/coding-agent-cache/z/4aa7fdcec76ff3160a11d6a69ad62e7c
removed /tmp/coding-agent-cache/z/4ace2087022c06e3c666d6bfb87cf818
removed /tmp/coding-agent-cache/z/4b0903e8af41e7ceb72b81e860a74e5d
removed /tmp/coding-agent-cache/z/4b5871f32023f00f87f25c761a666bd4
removed /tmp/coding-agent-cache/z/4b6e86f56c230e7486339a367d5abea7
removed /tmp/coding-agent-cache/z/4becdd325f3b8732b9b407a8b1f580bd
removed /tmp/coding-agent-cache/z/4c28af0ea1ac12bd4c646391761f2731
removed /tmp/coding-agent-cache/z/4c320e761545c4bd92286c5110d1e30a
removed /tmp/coding-agent-cache/z/4d361b1ee9d8e4d1ffc57d0e646afe3a
removed /tmp/coding-agent-cache/z/4d41c11af3002a3ec34baf5bec823c49
removed /tmp/coding-agent-cache/z/4dadc2dc272223a0f8a6c5abe4ab030e
removed /tmp/coding-agent-cache/z/4db7aaf560c2d0244e11640fdf6060cd
removed /tmp/coding-agent-cache/z/4dfc349fd04e002cfeee9fb587bca133
removed /tmp/coding-agent-cache/z/4e37ff8191104940828962f376482865
removed /tmp/coding-agent-cache/z/4f6263d43e630e47867732fddbe694ae
removed /tmp/coding-agent-cache/z/4f64fb78228e7f3ebac0a89d799a9255
removed /tmp/coding-agent-cache/z/500f8cdce93d18b7cf079e5b67c64cf4
removed /tmp/coding-agent-cache/z/50db78acb3789ea9b4c1227c4c21d3ff
removed /tmp/coding-agent-cache/z/5111b85719b4b1de62caaaf4d58b89a1
removed /tmp/coding-agent-cache/z/5178224608c4637000051bf142b894ff
removed /tmp/coding-agent-cache/z/518580bde262d48f5c2e8d9a40ea6490
removed /tmp/coding-agent-cache/z/51d5a0f613a4516175a6b2390a065bd0
removed /tmp/coding-agent-cache/z/5270826fc7111d66d38882597bed6229
removed /tmp/coding-agent-cache/z/528d8601c286add6da23fe7de48faee5
removed /tmp/coding-agent-cache/z/532baf987ed410225253054c436c1e8b
removed /tmp/coding-agent-cache/z/533be4b9242d104cae59c5f44af010b2
removed /tmp/coding-agent-cache/z/5353911a9136001b33d159a34190302a
removed /tmp/coding-agent-cache/z/535be3fe6399430c415142bb3d4642f0
removed /tmp/coding-agent-cache/z/53be8b23186cc5df6154666741e25a39
removed /tmp/coding-agent-cache/z/54180b2bd8cc9ad26efea5fa53105010
removed /tmp/coding-agent-cache/z/5460e9c16e69037c2fa07afb55408371
removed /tmp/coding-agent-cache/z/5483c94d0acf52268c1507592f4b5194
removed /tmp/coding-agent-cache/z/54aae47418fc5fd455858b13a9ceff7c
removed /tmp/coding-agent-cache/z/54cc02d03608365fdeb51766a1835127
removed /tmp/coding-agent-cache/z/558b39a11c320ccdc94a70706ec3a2b7
removed /tmp/coding-agent-cache/z/55a6bb1b84d688f4524199b1f32847ef
removed /tmp/coding-agent-cache/z/560f4deb94eac049d4f6d2acb4d3475e
removed /tmp/coding-agent-cache/z/562bbe874ac45f9f35d983aad4a2b77c
removed /tmp/coding-agent-cache/z/564620a004e48d966649d11a506b5c1a
removed /tmp/coding-agent-cache/z/580c8774d9211c52a8b6542365f2dc11
removed /tmp/coding-agent-cache/z/582efd67d98810926ebc5be002c3edc9
removed /tmp/coding-agent-cache/z/5883b325ddee1388a7686ee513e1a516
removed /tmp/coding-agent-cache/z/5911083f5dbfcfdc4fa4c8c787913b4b
removed /tmp/coding-agent-cache/z/59627c103e8eef649ca2f402ef812337
removed /tmp/coding-agent-cache/z/59e98048beb271a23ae7217fc60d8d2e
removed /tmp/coding-agent-cache/z/5abe29c045cdfaff1b333e887ddd1535
removed /tmp/coding-agent-cache/z/5acc825c57c23dbc859eb6348800faab
removed /tmp/coding-agent-cache/z/5b000d7e5dcd59b3a9f7a0af03fd3d2d
removed /tmp/coding-agent-cache/z/5b13ffbdd3565992842daf03278ad3bf
removed /tmp/coding-agent-cache/z/5b4791121b88d5f8060bfc9aaa18c45a
removed /tmp/coding-agent-cache/z/5ba29ad68c376c7c359cdd992a9211b3
removed /tmp/coding-agent-cache/z/5bc61abf0612e3ba6cf97cd39b86211c
removed /tmp/coding-agent-cache/z/5c9ed3cee1c8c74db3e7bfc1ebfe33c4
removed /tmp/coding-agent-cache/z/5cb5651453524ca517dbf45d06b03db4
removed /tmp/coding-agent-cache/z/5cd934ce02f07a08aa33fe9730607ed9
removed /tmp/coding-agent-cache/z/5d0174e08c328454d27144677b4b9d1a
removed /tmp/coding-agent-cache/z/5d932c44db20588213007fe9bf1a24f2
removed /tmp/coding-agent-cache/z/5d9f31beea8e137d359b1fd290c68d0a
removed /tmp/coding-agent-cache/z/5ddbc660243fe50e543aa01c15958e5e
removed /tmp/coding-agent-cache/z/5e7b12c864e6befacdfbaa983ac88b79
removed /tmp/coding-agent-cache/z/5eac82106fb9dd69aa6ec06e31d158f5
removed /tmp/coding-agent-cache/z/5ecd0d88f22a2bcbc4077ff6191d3f01
removed /tmp/coding-agent-cache/z/5f260f699fe783629dec351209e40df0
removed /tmp/coding-agent-cache/z/603f7e2d3a74e35cca8313fb3344d58a
removed /tmp/coding-agent-cache/z/60584e8accafe8b88c9a660e1286619c
removed /tmp/coding-agent-cache/z/605910377489fb10617186e818403e99
removed /tmp/coding-agent-cache/z/6094103b9bf22c8d9265ab0361c4741d
removed /tmp/coding-agent-cache/z/6105f84686da576b2e7ef491b1eb1acf
removed /tmp/coding-agent-cache/z/6175a83230329b7c0e60d0a41f160304
removed /tmp/coding-agent-cache/z/6206442daff1335c2e9c2b78cf81e0fb
removed /tmp/coding-agent-cache/z/62874e81a864765ce8691f392ede684f
removed /tmp/coding-agent-cache/z/628bb2d304821465fe805aa5cc3e5b03
removed /tmp/coding-agent-cache/z/62d1dc58197db2d92d563847793472b8
removed /tmp/coding-agent-cache/z/63a761c80e979e4227fff0c7259bf645
removed /tmp/coding-agent-cache/z/63f2d7f3e57598697b0438c321237d93
removed /tmp/coding-agent-cache/z/64035e2f13d8707dbbc300f6aa5250dd
removed /tmp/coding-agent-cache/z/65f1d10163ac049733afbc4ac894af4e
removed /tmp/coding-agent-cache/z/66902c88b499c315137df8a5c07136b9
removed /tmp/coding-agent-cache/z/66f8f35ee8e50d9a9caadf2a4ba03b19
removed /tmp/coding-agent-cache/z/672eb7c523e24ea6e5db97c9fd6c9cbf
removed /tmp/coding-agent-cache/z/678918af907dbfb13137edd9375edd6f
removed /tmp/coding-agent-cache/z/67b582a46c8787bd69a4e052a381675c
removed /tmp/coding-agent-cache/z/67bc6ca5567ef95b80f59accf89b7402
removed /tmp/coding-agent-cache/z/68c74d6dac4a1ffa333cffde75b94765
removed /tmp/coding-agent-cache/z/68dc6b5af49d58d3d0d53c1763750458
removed /tmp/coding-agent-cache/z/6aa1594b6b4df65a433028975fd32431
removed /tmp/coding-agent-cache/z/6b01b3469c69e01579f34fb1471e9813
removed /tmp/coding-agent-cache/z/6b1126821586657f82359786d9ca3b82
removed /tmp/coding-agent-cache/z/6b81554490919e46a8e1c94bbe797dd5
removed /tmp/coding-agent-cache/z/6c016ad94a6187293f7672c410511b45
removed /tmp/coding-agent-cache/z/6c26fbd7c76941fbb52e247ca3b25d19
removed /tmp/coding-agent-cache/z/6cd94f89ced0449698ac7aaa1afee9d8
removed /tmp/coding-agent-cache/z/6d339c6e194d3d34bcc9642613ed7c37
removed /tmp/coding-agent-cache/z/6d4dc0d220d2bfccb87ca002ba49b692
removed /tmp/coding-agent-cache/z/6dc42b0bafd24076efd06ceac24fc992
removed /tmp/coding-agent-cache/z/6e19546e917d0d6d2b24f68ae2bc8424
removed /tmp/coding-agent-cache/z/6e1997febfda9ec674c36846f2539429
removed /tmp/coding-agent-cache/z/6e1dad56ba87dc1073caa59d31b3c0af
removed /tmp/coding-agent-cache/z/6e201786e295cccc2931cd73bc60b518
removed /tmp/coding-agent-cache/z/6e27a3d99e05f0f2390a2cca3f3014d2
removed /tmp/coding-agent-cache/z/6e9ce1ddfa3ee7e4162220ae0641b433
removed /tmp/coding-agent-cache/z/6eca5f6f4af5fc5ecd2160801b90e1a3
removed /tmp/coding-agent-cache/z/6f610b874d0029b5023dd4227add6327
removed /tmp/coding-agent-cache/z/6feaaddb5f20099ad60a88cd470c2e60
removed /tmp/coding-agent-cache/z/70026ae9c8e9b1a2e9456d6c5133e865
removed /tmp/coding-agent-cache/z/70b2cadd60fdf1c9256e92b485ad2aef
removed /tmp/coding-agent-cache/z/714e3385e1af2cf61c665b81d5d8a854
removed /tmp/coding-agent-cache/z/71ab3725eb23dbba4a518134034a6b28
removed /tmp/coding-agent-cache/z/71bb29f9a45c8429dcfd2e7ed9159fe6
removed /tmp/coding-agent-cache/z/71e99f459e6b1ce6996a9d699b666c0d
removed /tmp/coding-agent-cache/z/7285dc2ff25a00464744f8d53e134715
removed /tmp/coding-agent-cache/z/72a4c53e8c3d50c953dcb04dc772a2e2
removed /tmp/coding-agent-cache/z/7327e4d7ad2af21dd799031d38a38722
removed /tmp/coding-agent-cache/z/735d23076c93f4f86e7c281c36260363
removed /tmp/coding-agent-cache/z/7391e1462e4d49ebb1c6f2ff2ffe843f
removed /tmp/coding-agent-cache/z/7420a5e7439abdfa7c5f5b4a6c6b4429
removed /tmp/coding-agent-cache/z/74470ac593a8b868b668ae7c21c679cd
removed /tmp/coding-agent-cache/z/74bebedc2f427031d7f06cce267cf82d
removed /tmp/coding-agent-cache/z/74f66c93e234c7ea1da3b80a0c497fdf
removed /tmp/coding-agent-cache/z/750e913cb0a915a4527088a76f8cff6a
removed /tmp/coding-agent-cache/z/754b958a6afc868c77181eb1df105dba
removed /tmp/coding-agent-cache/z/754e16a2143034c39e2372c90007289b
removed /tmp/coding-agent-cache/z/75a93287c453bb843e754057e962a7f9
removed /tmp/coding-agent-cache/z/7606a0ee1355dd9c3ccf183f225b03da
removed /tmp/coding-agent-cache/z/7648488ef34e17e1cf5122c40d4ec55a
removed /tmp/coding-agent-cache/z/7664b1ca0dc83c1de5b4dc279eb1f92f
removed /tmp/coding-agent-cache/z/76d9f468cc5b5869a676408d9a77b149
removed /tmp/coding-agent-cache/z/770d6215130fc68dbf280eec91d4f9db
removed /tmp/coding-agent-cache/z/77548b719ad4ca65515347006bd04241
removed /tmp/coding-agent-cache/z/7791c66acd522ca5a343a45eeccca372
removed /tmp/coding-agent-cache/z/779cb03a9b72d463609c4b07365d5400
removed /tmp/coding-agent-cache/z/77fb00f16fa9b5597531d3aac78d45a4
removed /tmp/coding-agent-cache/z/78261a90a64438bf76deaf9f78dbec50
removed /tmp/coding-agent-cache/z/78427bde80e59fff39a600f3714b3d22
removed /tmp/coding-agent-cache/z/78b6abfcaf9beca0c7730095dd5cc70d
removed /tmp/coding-agent-cache/z/792c6ffa32e88a1bb61f2c50f5a0e2ec
removed /tmp/coding-agent-cache/z/797c29b8644128cbf09e015cf2cc954a
removed /tmp/coding-agent-cache/z/79ba02d7b15a4b1d68d7300d5e93de51
removed /tmp/coding-agent-cache/z/79ec200086b2b3e8bfda9394c02f3bf2
removed /tmp/coding-agent-cache/z/7a011302e7fb56712c3fb0b929ae61b9
removed /tmp/coding-agent-cache/z/7a9283c1c45085b0626df7d76c13409e
removed /tmp/coding-agent-cache/z/7acf6cb958aa1db8721f91d87649f630
removed /tmp/coding-agent-cache/z/7b2c95b9caf65510b668302e0fa87316
removed /tmp/coding-agent-cache/z/7b87163d0c5e9d5ba22c0d96d0ee34ac
removed /tmp/coding-agent-cache/z/7c1508366349ad9d3e28ead528e552e6
removed /tmp/coding-agent-cache/z/7c1dd7ef14019ab97ee46c66315d9269
removed /tmp/coding-agent-cache/z/7d41b32ffd6de4bedac569deeaacba90
removed /tmp/coding-agent-cache/z/7d9f7d2418f4238523039f85f42d86bc
removed /tmp/coding-agent-cache/z/7defa70d6e1685a185ea647f959bf329
removed /tmp/coding-agent-cache/z/7ec7800a7bff026ead929330b4c4af56
removed /tmp/coding-agent-cache/z/7ed2c0b023bcf4da07494a9f987f0de5
removed /tmp/coding-agent-cache/z/7ee76d159b1c2693cc1ceef400a6b2d0
removed /tmp/coding-agent-cache/z/800ce4dc8769c94fcb792b96f1365831
removed /tmp/coding-agent-cache/z/80fe9827dd4bba142627fec49524e19f
removed /tmp/coding-agent-cache/z/8147875dcfc1c30f4006e6fa0c686e12
removed /tmp/coding-agent-cache/z/81eb5852dcb73c394a94f9e2140fde65
removed /tmp/coding-agent-cache/z/81f5f8d43e803e67985e243fbbc2075e
removed /tmp/coding-agent-cache/z/8226f03ecaf979ebdfccc6e4168c49ad
removed /tmp/coding-agent-cache/z/824af96bf8836b2f908de85a6572f9f9
removed /tmp/coding-agent-cache/z/824d7bc087c002a81c0052e7f0e3651b
removed /tmp/coding-agent-cache/z/825f61148252c4ab312108e343c23f35
removed /tmp/coding-agent-cache/z/82636b5fceebad225ea4e55f41368d12
removed /tmp/coding-agent-cache/z/826ead93f22816b6a4868352ca6e930a
removed /tmp/coding-agent-cache/z/8277740f0e2130675f3f87159c3e4f6a
removed /tmp/coding-agent-cache/z/8455433742631d5b8a3241b5bcfe889e
removed /tmp/coding-agent-cache/z/85d7ee8e19f6a71d426ebeb9ef889cdc
removed /tmp/coding-agent-cache/z/85e2889656a2b8f107d1b35e220a1cce
removed /tmp/coding-agent-cache/z/860826bb1feb5a0ba9603bfe2e7ec1d8
removed /tmp/coding-agent-cache/z/869ba8abc2a46ef155e13bd31dd2d84e
removed /tmp/coding-agent-cache/z/86aa9d536e78e9acb23d109e3763ff9d
removed /tmp/coding-agent-cache/z/86b18126e5aebe426376d38faef0f4f9
removed /tmp/coding-agent-cache/z/87a9c49b7723e1752dedfbfaa226bf1b
removed /tmp/coding-agent-cache/z/87ed783071d310ae92617a4be280ea35
removed /tmp/coding-agent-cache/z/880629adc1a8c9b942ddea18f892c4fa
removed /tmp/coding-agent-cache/z/88261bad74ecc7d209dadae213db1230
removed /tmp/coding-agent-cache/z/886d9215e1d6cf1c5d117c8cac24469d
removed /tmp/coding-agent-cache/z/89680fbb78676d5783a69d26fda95862
removed /tmp/coding-agent-cache/z/897159f0d16b1ec0410c2d06989973db
removed /tmp/coding-agent-cache/z/89ecf4cc440fe62f736c1af9290687e0
removed /tmp/coding-agent-cache/z/8a2a77f8826393e252a7d11ba212cb84
removed /tmp/coding-agent-cache/z/8a90790e0df1f13425b7920e65a0c69c
removed /tmp/coding-agent-cache/z/8a997943346096ac01f6e4d81e705e63
removed /tmp/coding-agent-cache/z/8ac9dfa0664ba9f5d38235c72eb938af
removed /tmp/coding-agent-cache/z/8af6671774ccd9ef45ceb951c95138b3
removed /tmp/coding-agent-cache/z/8b9522ff7bba74e57ccdf42edeb4fba7
removed /tmp/coding-agent-cache/z/8bda22669b6d907270d54817b1578226
removed /tmp/coding-agent-cache/z/8bea6ef46fb7bc9ca336b1f214eef77c
removed /tmp/coding-agent-cache/z/8c2d15b8687c7977cc1e06df3e8220c9
removed /tmp/coding-agent-cache/z/8d6c96265599e9567170dd749c3ec546
removed /tmp/coding-agent-cache/z/8d91a9aee198c70af984e11d21dffae0
removed /tmp/coding-agent-cache/z/8e3b9f727494c1a132494211f2fe2aad
removed /tmp/coding-agent-cache/z/8f1b30d542d95ceb9a77efd2526c77fe
removed /tmp/coding-agent-cache/z/8fa0cbaffb2fa3b7c799448972366850
removed /tmp/coding-agent-cache/z/8fde395e453fe19e9040761be5477137
removed /tmp/coding-agent-cache/z/901f45903c304d13b8b4fa70e5271828
removed /tmp/coding-agent-cache/z/9056e2050c5b0ad324f7443394ec8de7
removed /tmp/coding-agent-cache/z/90a433dea7cb1384a43916837bed7bbd
removed /tmp/coding-agent-cache/z/91a9b02fc11416da59f541b7ff28adf9
removed /tmp/coding-agent-cache/z/91c70fa862f5b9572b1cf0e4beb88688
removed /tmp/coding-agent-cache/z/91e2b8fb55e2f6a1f46cdd0271f51278
removed /tmp/coding-agent-cache/z/92c8c29877bdcff0850e4bce24447efe
removed /tmp/coding-agent-cache/z/93023a30ea3b8f5a9bb85a7cd9d97400
removed /tmp/coding-agent-cache/z/93141d6cfd060452be937591fd783d30
removed /tmp/coding-agent-cache/z/943aec6131ea11f138de65ca324b0e59
removed /tmp/coding-agent-cache/z/94f87353738395c0cdf5f85a5fbf1851
removed /tmp/coding-agent-cache/z/9557b654d11cc7ca5b5b09e6367b7f28
removed /tmp/coding-agent-cache/z/95da48aef39622f8bc7be8306ad445a7
removed /tmp/coding-agent-cache/z/95f41a46bd9a9b41b66fd691602e5a8d
removed /tmp/coding-agent-cache/z/96119d567c70de19b9a7bcab783e9e28
removed /tmp/coding-agent-cache/z/96156b3f8497a3d3d7fe2bd3d53c4720
removed /tmp/coding-agent-cache/z/96a6df26afec651abcf93292afbdf735
removed /tmp/coding-agent-cache/z/97550e4a1de03f267f367e7ab4a3aef1
removed /tmp/coding-agent-cache/z/97577ed8413d706f94d38a87501acbdf
removed /tmp/coding-agent-cache/z/975e3bd23db34adf19d7d2d38cfe4068
removed /tmp/coding-agent-cache/z/98055d7479494cb66deca505fadf9855
removed /tmp/coding-agent-cache/z/98115baf78835ab6be14dc3a9ac0daa8
removed /tmp/coding-agent-cache/z/982def22b2bb83e4efe39824158f7ff8
removed /tmp/coding-agent-cache/z/986e523a96ac44cc0ce43f5a954ca084
removed /tmp/coding-agent-cache/z/98b0436eebab7c829562ea3ac46874d2
removed /tmp/coding-agent-cache/z/996bd819414bf185d98e1326ba6668c5
removed /tmp/coding-agent-cache/z/997db44ef9d9c41f68375584d22b9f8d
removed /tmp/coding-agent-cache/z/9b2ff280a7568d417e1fddb44a43f719
removed /tmp/coding-agent-cache/z/9b82e7cdbc6c647795c0a2a1ed46c558
removed /tmp/coding-agent-cache/z/9bbedcf76e4c031fe03f0ca2af685119
removed /tmp/coding-agent-cache/z/9bd312198956ddc97e5ef289a8a4a162
removed /tmp/coding-agent-cache/z/9c71d3f85157b9444fef7e6032a3efba
removed /tmp/coding-agent-cache/z/9cf8d29954b1c8647ac5fcc0ae02c758
removed /tmp/coding-agent-cache/z/9d1a8d9476ef4d5c8c0ce756f8e58570
removed /tmp/coding-agent-cache/z/9d234dd1c10cc1446b2dffd41d1c30e9
removed /tmp/coding-agent-cache/z/9d4d4e4a4465e66d98ddd0f2b4725479
removed /tmp/coding-agent-cache/z/9e0fe0d410483a753f4b8cf4d5872aff
removed /tmp/coding-agent-cache/z/9e32ffb446fd84223111972637170b6a
removed /tmp/coding-agent-cache/z/9e557cbf0a50a34b6fbeb69bf8b5591e
removed /tmp/coding-agent-cache/z/9e5874d5b49aaf58dad08c9977fc1aab
removed /tmp/coding-agent-cache/z/9e647e2ae2b52502fdfb8e1a17563f45
removed /tmp/coding-agent-cache/z/9ee2701b705ac6fc9994d52ac8d0b22e
removed /tmp/coding-agent-cache/z/9ee99f445d31ff8723c752968d3e06dd
removed /tmp/coding-agent-cache/z/9ff27f6baa865849e2160a58fd91f518
removed /tmp/coding-agent-cache/z/a0843e35328b88fef9add4dd39cd0236
removed /tmp/coding-agent-cache/z/a0b1af563d2639c55178620086067326
removed /tmp/coding-agent-cache/z/a0d8b9b6849740b0958a1ede58645292
removed /tmp/coding-agent-cache/z/a199c8761ac7391634838bfc784f622e
removed /tmp/coding-agent-cache/z/a1e070f2e20140b09490f9d961040f9d
removed /tmp/coding-agent-cache/z/a20d618f8bc6bf22a07ebd35c72ca88e
removed /tmp/coding-agent-cache/z/a2365e9150b406a8ff55dc2f8b3bc36c
removed /tmp/coding-agent-cache/z/a2a569ef0eca821afc81dad75c1c7185
removed /tmp/coding-agent-cache/z/a30aec9330ca4145472aebc22b6873f9
removed /tmp/coding-agent-cache/z/a3c7cb2e213c725c6ab50bbaf837cebb
removed /tmp/coding-agent-cache/z/a465d3442c4f11ec62cabe35e18d6fc3
removed /tmp/coding-agent-cache/z/a4ffc30519fbb483695932a1ba6e5581
removed /tmp/coding-agent-cache/z/a5414c2f81fb41961969c493090dadca
removed /tmp/coding-agent-cache/z/a5caad959d22991ebc561ed07d14deb5
removed /tmp/coding-agent-cache/z/a60371de8ba46ed4460492497cd025af
removed /tmp/coding-agent-cache/z/a65c7ecb6d0978e79e6de46ee816d773
removed /tmp/coding-agent-cache/z/a68929017e3bc75f681565126f979585
removed /tmp/coding-agent-cache/z/a7aa7ee9f133857696d2dc08c954dd05
removed /tmp/coding-agent-cache/z/a862399fd9ff213ba51b2715c6112cf2
removed /tmp/coding-agent-cache/z/a939abc3d911dc8f290aadd697f8936e
removed /tmp/coding-agent-cache/z/a966a02b9cb827302562585156f97384
removed /tmp/coding-agent-cache/z/a975aabe2191f472dfda3a6a6cb4665a
removed /tmp/coding-agent-cache/z/a981831b8489d91d22356a1f41164d10
removed /tmp/coding-agent-cache/z/aa10b1a71137280fd9f82fd4faf6176a
removed /tmp/coding-agent-cache/z/aab1d176855392b36d129b6421ea0844
removed /tmp/coding-agent-cache/z/ac68be46b353488ef141f9cc0fb39f10
removed /tmp/coding-agent-cache/z/acadcc5995a266da6e2d45077b73db03
removed /tmp/coding-agent-cache/z/ad4a1f0514961b8a62b45e1dc808bdcb
removed /tmp/coding-agent-cache/z/add1373f7e80db9549d8fb24de9f5fa8
removed /tmp/coding-agent-cache/z/ae267ebcc69e6085b1ad2505b376785a
removed /tmp/coding-agent-cache/z/ae6fc3625ca63b35ba46fd05d7c96aaa
removed /tmp/coding-agent-cache/z/af45122850d611c07cce7455093362cc
removed /tmp/coding-agent-cache/z/af576d43b0398c417e728f7a49d54f48
removed /tmp/coding-agent-cache/z/afc1435d6872a9ba54db561c2dd4400d
removed /tmp/coding-agent-cache/z/b02c89ae413376118ea801d4a749b690
removed /tmp/coding-agent-cache/z/b02f2f3e0938ae67ead957d295e01cf8
removed /tmp/coding-agent-cache/z/b0911fd9a05b6444cc264fdfd5e63354
removed /tmp/coding-agent-cache/z/b0a70e41b9f1b9ce9ae09c08920979c5
removed /tmp/coding-agent-cache/z/b0ca30e20732d2e958b2e814c71d1517
removed /tmp/coding-agent-cache/z/b26acd7c5103971ee7550654057f8bd2
removed /tmp/coding-agent-cache/z/b32576858bd0b8563ead5b6e517bd00d
removed /tmp/coding-agent-cache/z/b376c73a4b288b9cb15f9de3b20614d3
removed /tmp/coding-agent-cache/z/b3c763bf4d032d94875770917337e8b6
removed /tmp/coding-agent-cache/z/b423cb61f619997344e52051f217884e
removed /tmp/coding-agent-cache/z/b45607738dbc794d951ad0bef384a903
removed /tmp/coding-agent-cache/z/b4d8a0df2c0f4a8ecf5018cafef7fdf2
removed /tmp/coding-agent-cache/z/b4ffdd2e67757d5de429672385fc49b2
removed /tmp/coding-agent-cache/z/b5554167ac3d347f11ea047086836ead
removed /tmp/coding-agent-cache/z/b5584b4dff14f7a0d27fc93ab8f27843
removed /tmp/coding-agent-cache/z/b5c5b04cbf8e25d01acfc31cb58cb454
removed /tmp/coding-agent-cache/z/b5d222f50687d78fee5c5d22c89f10ac
removed /tmp/coding-agent-cache/z/b65c17313507c8f5ced7facb7d834c8a
removed /tmp/coding-agent-cache/z/b682320683481080ce92b4fd9da987b3
removed /tmp/coding-agent-cache/z/b69268d069b5b106cb3017e3cef87943
removed /tmp/coding-agent-cache/z/b6ac4d199adeebb423cbbfca460661a4
removed /tmp/coding-agent-cache/z/b6dae702661ce580670a8e6edea52a3e
removed /tmp/coding-agent-cache/z/b6fbbc1b297a35975c434ed588a5acb6
removed /tmp/coding-agent-cache/z/b771b51b7106b148206fa30e6f635dbe
removed /tmp/coding-agent-cache/z/b7de4ea5f9172bf9aa75c9c5812deaed
removed /tmp/coding-agent-cache/z/b832375ba4797f13d09d13a746c01ae9
removed /tmp/coding-agent-cache/z/b840e0e930757b43c3daa57addee099d
removed /tmp/coding-agent-cache/z/b847a655a93ec7f51559f0dd2653bec5
removed /tmp/coding-agent-cache/z/b86cbb518871b009b6148bf02912e993
removed /tmp/coding-agent-cache/z/b87a64c491a8922dc513aa4557f6d569
removed /tmp/coding-agent-cache/z/b8a6a35a84fc839f7b61c287bf63d7e1
removed /tmp/coding-agent-cache/z/b8f407f74a6e8ad1645bf61a4ce41680
removed /tmp/coding-agent-cache/z/b919d5be93d5762f9f1f6e9070ecddc8
removed /tmp/coding-agent-cache/z/b93d7105e1002cf8233150d49db34bc5
removed /tmp/coding-agent-cache/z/baf1859bc244627e9b2789c18cf38f52
removed /tmp/coding-agent-cache/z/bb02de454a984bfffc8af2cdc9b48528
removed /tmp/coding-agent-cache/z/bb3ea53d2bdcb514c7cfaae62986aff6
removed /tmp/coding-agent-cache/z/bc07ea4ab127e52f2117739faa07a84c
removed /tmp/coding-agent-cache/z/bd04e58d65ca4a12e3f57821ef763f8c
removed /tmp/coding-agent-cache/z/bd24080d14ff7524de973018f46d2d9e
removed /tmp/coding-agent-cache/z/bd72e65ba5ce420b505202c36c25f8ae
removed /tmp/coding-agent-cache/z/bd8dbb626d32a79e8e30043e9922b8ba
removed /tmp/coding-agent-cache/z/bdc4370b76fa285cfe5e01695d94d2fb
removed /tmp/coding-agent-cache/z/bef071b594accca64e199f3df86d8f6e
removed /tmp/coding-agent-cache/z/bf2322d1a5cf1593529a0b131505935d
removed /tmp/coding-agent-cache/z/bf6fe7a766db86b04d25c64bdf060875
removed /tmp/coding-agent-cache/z/c0a2ce3eeb359c943fc4c7abbe77a428
removed /tmp/coding-agent-cache/z/c0d1f1ecf06afde9c03eb653c0131697
removed /tmp/coding-agent-cache/z/c103e5965d73db1567403ee50e05aa08
removed /tmp/coding-agent-cache/z/c135216627539f7d236a71a01f79915a
removed /tmp/coding-agent-cache/z/c18ac23c878e68f9f9e95eb39354aeb5
removed /tmp/coding-agent-cache/z/c2539b4e9d671b6c4a8214d7fe0d39d8
removed /tmp/coding-agent-cache/z/c42a3ae65acfc1988aaee6202285ff15
removed /tmp/coding-agent-cache/z/c43d13db59bacc7e68158ba90daf5bed
removed /tmp/coding-agent-cache/z/c5305fcd13fa2d095a3891c2e55c2133
removed /tmp/coding-agent-cache/z/c5913541fb938aa958efb16987a574b4
removed /tmp/coding-agent-cache/z/c5f172a9f46d8036022306cd5da35e8c
removed /tmp/coding-agent-cache/z/c660cf2ae648cb3e70183e622bbcd946
removed /tmp/coding-agent-cache/z/c6933652fd568186cf2e1b994bda7b96
removed /tmp/coding-agent-cache/z/c6ac9c9772d08a46eaf19342915d78af
removed /tmp/coding-agent-cache/z/c6d0d06e93e9629ce477e5d69aea58ce
removed /tmp/coding-agent-cache/z/c6f1a22285c0ba9599e7827666873e19
removed /tmp/coding-agent-cache/z/c70192c16fdf6b56b891698f1e6309a9
removed /tmp/coding-agent-cache/z/c7477877c14e6e52ffefece9f6dde72a
removed /tmp/coding-agent-cache/z/c7d5f0c68092069ed50bd3088af7d14a
removed /tmp/coding-agent-cache/z/c804cc4c5f2c902f84391040cbca8737
removed /tmp/coding-agent-cache/z/c8a2896d7b6a3a0b57bb2fffb59280f4
removed /tmp/coding-agent-cache/z/c908e648621a6711f201a19bb13e6882
removed /tmp/coding-agent-cache/z/c90ee7738bdf075e12860d763b2d6d44
removed /tmp/coding-agent-cache/z/c968c5bea6d458c558b36963cc516896
removed /tmp/coding-agent-cache/z/c99b9e4186e6875547d4ce981ffb9326
removed /tmp/coding-agent-cache/z/c9e45af13d600fec6c12ae78c83bd543
removed /tmp/coding-agent-cache/z/cace9388f67b5ad1f137e3b71619e765
removed /tmp/coding-agent-cache/z/cae61c29a4c238b4618df150c669a462
removed /tmp/coding-agent-cache/z/cb31150eee5d00b8085a15f49a1e4854
removed /tmp/coding-agent-cache/z/cbb50b35ab1ffec00b21051b7ccd9e57
removed /tmp/coding-agent-cache/z/cc30edd9d2e6c5abc6779cc435c26ee9
removed /tmp/coding-agent-cache/z/ccb4ace9aa84cdc24f77aa719f2c07cc
removed /tmp/coding-agent-cache/z/ccc93f19e26614060ffe2388605939dc
removed /tmp/coding-agent-cache/z/cce57f627388040d4700fd61322ac841
removed /tmp/coding-agent-cache/z/cd144088699726fca5fbe3e5a5b76dfa
removed /tmp/coding-agent-cache/z/cd6488994c93a32abde2a5a4b4f07417
removed /tmp/coding-agent-cache/z/ce6752461349cbbad1fbee17735613eb
removed /tmp/coding-agent-cache/z/cef5f557180b91b4ed7d24c3dc624be2
removed /tmp/coding-agent-cache/z/cf02d039b667bf0d08a4248cc0f2ff7b
removed /tmp/coding-agent-cache/z/cf3b1ef4b8bc8abb56596a96e450976d
removed /tmp/coding-agent-cache/z/cfb03dc0c72be394652771d0742b6ae4
removed /tmp/coding-agent-cache/z/d078c94c33e83560e86ad878ffa3aebc
removed /tmp/coding-agent-cache/z/d0998703a56f0c42242cb22724b071a8
removed /tmp/coding-agent-cache/z/d0d3cf592860c08f1eb23f583e27ed75
removed /tmp/coding-agent-cache/z/d27a40cbb8f0b823aed005effde93513
removed /tmp/coding-agent-cache/z/d2fc3aef4e0ce4bebd1239289db78f90
removed /tmp/coding-agent-cache/z/d3ec5c04abcc56c5dbf7edd6a105f709
removed /tmp/coding-agent-cache/z/d42b9642f863aad37c0a2f90e8d66e21
removed /tmp/coding-agent-cache/z/d458d085a6cc2f534d5556827bd45828
removed /tmp/coding-agent-cache/z/d46d64c76808fe80545c38355e3c7e0d
removed /tmp/coding-agent-cache/z/d46dcfe0fabb13077b0e350bd23c12f6
removed /tmp/coding-agent-cache/z/d478d39e77a30baa31c5c43de9650b39
removed /tmp/coding-agent-cache/z/d48fded4cf7f4ed8cc64ff42bcca901d
removed /tmp/coding-agent-cache/z/d492116e76cb3b1641f09d9ad8c3f8f4
removed /tmp/coding-agent-cache/z/d5191d7d0966435e9b2f18a0f204499c
removed /tmp/coding-agent-cache/z/d602d5155e16b04cdbfd53eb7fd1eaa6
removed /tmp/coding-agent-cache/z/d691ce0ed804fcfd7d2625fd4a9c528a
removed /tmp/coding-agent-cache/z/d6c11c4964f6601b22006a2958f478b3
removed /tmp/coding-agent-cache/z/d719178078ef2ab596ed169b637df153
removed /tmp/coding-agent-cache/z/d78832b1746f202e2eb6413c8288a1f6
removed /tmp/coding-agent-cache/z/d888d26aabf37dcd99d586858e921d1e
removed /tmp/coding-agent-cache/z/d8d291b9b371611a4da788e0816f6cc3
removed /tmp/coding-agent-cache/z/d8e5e934cdca3b8cd7c0e8488a09a433
removed /tmp/coding-agent-cache/z/d99c96109fead05e008060feab064e61
removed /tmp/coding-agent-cache/z/d9cef51959a9e8c244c7ff454d4c11ca
removed /tmp/coding-agent-cache/z/db5780dab68a2fa4e818b0f6eb135638
removed /tmp/coding-agent-cache/z/dbbfd22625c2e5e84ca6798ee881862c
removed /tmp/coding-agent-cache/z/dc8600a6105982da07898f7f1979e8f2
removed /tmp/coding-agent-cache/z/dd266aa62dce3c014a3b04e32fca694d
removed /tmp/coding-agent-cache/z/ddf97ff061ec8224035aa5ff25b099f2
removed /tmp/coding-agent-cache/z/de5c6e196423171daba1369771577be6
removed /tmp/coding-agent-cache/z/de5de5bf5e3e18c4ff8f4562cb517a37
removed /tmp/coding-agent-cache/z/de5f704431043bb52656ae1b76a695ab
removed /tmp/coding-agent-cache/z/de660656e050429ac10b1d1465d2af9b
removed /tmp/coding-agent-cache/z/de6da9b4499088dd3cfca80822c75a75
removed /tmp/coding-agent-cache/z/de87de348fdb7122d5e67b4912cdeeaa
removed /tmp/coding-agent-cache/z/deb1e875f3612c3b1c4c3408b99f65f4
removed /tmp/coding-agent-cache/z/def569d870b653b33669b1a1bba1e1fb
removed /tmp/coding-agent-cache/z/dfcb9e75dac6c806223e0eb1f3964448
removed /tmp/coding-agent-cache/z/dfd117cbaad2aced2ec7a7b20e512f7e
removed /tmp/coding-agent-cache/z/e0054483ab186c232391472a9f410148
removed /tmp/coding-agent-cache/z/e05c88078afec02fb69bda6aaa0e054f
removed /tmp/coding-agent-cache/z/e067afeb03d3af23bf9d14dc3138d400
removed /tmp/coding-agent-cache/z/e15d60542424b0fc44ef92c451254e40
removed /tmp/coding-agent-cache/z/e162dae29ff4c4249aedb1ff957a6dbb
removed /tmp/coding-agent-cache/z/e1c23dd1bc5cd944b829a5e9099790cc
removed /tmp/coding-agent-cache/z/e243e3b511888d8217d8e02ede1325d9
removed /tmp/coding-agent-cache/z/e2e86213f69469c1e1fc462e14905f72
removed /tmp/coding-agent-cache/z/e33527580f24933af2c65b6f5a499fee
removed /tmp/coding-agent-cache/z/e3cea17fc01691e92d11c20ccdcb72bb
removed /tmp/coding-agent-cache/z/e43946c3fbd9634ad435a904a3f7bb1e
removed /tmp/coding-agent-cache/z/e450953270e28a35e26fed5f04884f99
removed /tmp/coding-agent-cache/z/e523c40a2a3b63b79dd41e1bb2ec6ca2
removed /tmp/coding-agent-cache/z/e60c5129163163f7766d6765fb2e7b22
removed /tmp/coding-agent-cache/z/e6b944b4d1e1aa90d10e19b51ec1c59d
removed /tmp/coding-agent-cache/z/e768ab56513af1fb91880e9c1b945c7e
removed /tmp/coding-agent-cache/z/e79a3eab2b717be644bacddb3b917eb7
removed /tmp/coding-agent-cache/z/e8dbb469db6a506552cfc8891acf322f
removed /tmp/coding-agent-cache/z/e9f27831857982a2df575ab62025567c
removed /tmp/coding-agent-cache/z/e9ff939487766b24c45b8d4fc520036b
removed /tmp/coding-agent-cache/z/ea11c7808db66dad68f8829a5b5dd4bc
removed /tmp/coding-agent-cache/z/ea281f7760995d1273e30aee8de71e57
removed /tmp/coding-agent-cache/z/ea5a31e763b0f0ae952d458945838a81
removed /tmp/coding-agent-cache/z/ea72444ed24360f19b4ddf4ae7675031
removed /tmp/coding-agent-cache/z/ebc28ab5428a900daed026b50373f7d8
removed /tmp/coding-agent-cache/z/ec51aec0eaaeebe73dc3fcf25b7e98e4
removed /tmp/coding-agent-cache/z/ecf430ede5d13c2ae8cc54259de15e98
removed /tmp/coding-agent-cache/z/ed10ed3716221fec0b7d0b02e4e35b1e
removed /tmp/coding-agent-cache/z/ed8ac93a4a86460421fa4eb71eb1e8af
removed /tmp/coding-agent-cache/z/ee04db2d80c8670235d9ff5ec39c7408
removed /tmp/coding-agent-cache/z/ee79967bdca271b8d7b806330842d4f8
removed /tmp/coding-agent-cache/z/ee908022a23715e0add2530673f2aa03
removed /tmp/coding-agent-cache/z/ee91c5f1fa7384bcf0343b5c64d93738
removed /tmp/coding-agent-cache/z/ef4c822004168c2a9fe0ba8c6f03d866
removed /tmp/coding-agent-cache/z/ef6c63c5293465eb51b368b9b52202ef
removed /tmp/coding-agent-cache/z/eff482dd606797970c25f2aab3c4b82d
removed /tmp/coding-agent-cache/z/f09a3cc71d3572979957127893ada4ee
removed /tmp/coding-agent-cache/z/f0fa794fb8c5c47b4e6e0232313f038e
removed /tmp/coding-agent-cache/z/f1e2f7a8b5d2c24fa128454bf80645a9
removed /tmp/coding-agent-cache/z/f2392996da3a77c15698e6e71fbed489
removed /tmp/coding-agent-cache/z/f29d679ddffa723bc692554a53faaa60
removed /tmp/coding-agent-cache/z/f43fcb7c31456bca20088542c1aa464d
removed /tmp/coding-agent-cache/z/f4671a6220bb8d605cfc84409da98336
removed /tmp/coding-agent-cache/z/f4a144262d488331175803e9aac97249
removed /tmp/coding-agent-cache/z/f4c92c2ef4265863143ef26a3b9716be
removed /tmp/coding-agent-cache/z/f5525c99c8c30909ba71875712c3a80f
removed /tmp/coding-agent-cache/z/f580394d7a2a14aef939b0eea3f30171
removed /tmp/coding-agent-cache/z/f59c1d2d717629bbb25e53fdd8f934e7
removed /tmp/coding-agent-cache/z/f5b60ddd660dd4c42cad6898221702a4
removed /tmp/coding-agent-cache/z/f67a1d43637ea9950c5613d0b4f763a5
removed /tmp/coding-agent-cache/z/f6acc5e67d68614eb97e93e8dcae1094
removed /tmp/coding-agent-cache/z/f6b9efe3adcd3562d1ef62bd22280b1b
removed /tmp/coding-agent-cache/z/f71b03ef5fb9a2df36805fc2cd65e15e
removed /tmp/coding-agent-cache/z/f7b27665c18e9c1661ff5706e97fbf13
removed /tmp/coding-agent-cache/z/f7de0ed9a5b63fcfeb04524f964e0f63
removed /tmp/coding-agent-cache/z/f7f4b092c2e9e52dfe9cb75686d41c07
removed /tmp/coding-agent-cache/z/f8e9bc8d4eb06a51c2a6a5ae98eb12e0
removed /tmp/coding-agent-cache/z/fa1e73f1f47cc2b480b1ebb0b8524e09
removed /tmp/coding-agent-cache/z/fa6439a7ca61ea5cf86a6d4127271bf7
removed /tmp/coding-agent-cache/z/fa73c51ce1b65c2fae4cd0f87d3d2dcb
removed /tmp/coding-agent-cache/z/fa8b8cae4e31ae728a9856d071d92fcb
removed /tmp/coding-agent-cache/z/facdd4b7b868203ddd4976705c8f0223
removed /tmp/coding-agent-cache/z/fae1bc884b8fb0f38ff4288dfc3efcc3
removed /tmp/coding-agent-cache/z/fb2375f7a6dfb09f255fa26ef01ee2c8
removed /tmp/coding-agent-cache/z/fb484353494232eee37727e47017fe84
removed /tmp/coding-agent-cache/z/fb4f86445c52d794349d5808da4b995d
removed /tmp/coding-agent-cache/z/fb51bf449bc51c477bd8de47c50f7def
removed /tmp/coding-agent-cache/z/fb797fc97a764ce680c3b67fd0140223
removed /tmp/coding-agent-cache/z/fb9220dac7c8096b6ff7d4de6e049c21
removed /tmp/coding-agent-cache/z/fbe38ecdd46470cd2aafd503c8ace8c3
removed /tmp/coding-agent-cache/z/fca67c2e317a74d9b29b2c294fedece6
removed /tmp/coding-agent-cache/z/fcd44f8adc49329ad130a4786f0650b5
removed /tmp/coding-agent-cache/z/fd3046128979647e6b18331bda962c98
removed /tmp/coding-agent-cache/z/fd6207473f4a7bbfa360ec7cdd498c07
removed /tmp/coding-agent-cache/z/fe0a6a6f07f0f46a87d0bd87eb855632
removed /tmp/coding-agent-cache/z/fe54fbc7e299717990b69eeaf71a25b4
removed /tmp/coding-agent-cache/z/fe69254b414abcd6a9837db7b4f85aec
removed /tmp/coding-agent-cache/z/fe6e114f54c19b2e63417a914c154ffd
removed /tmp/coding-agent-cache/z/fe7d1ae92d5446e6962584a2dcaa94d2
removed /tmp/coding-agent-cache/z/fee7797324b6d8082ad62138465f16e0
removed /tmp/coding-agent-cache/z/ff0605e3400f0112d8adb548f95dcab0
removed /tmp/coding-agent-cache/z/ff535a640ea3c2768965468d7241d123
removed /tmp/coding-agent-cache/z/ffa5e853a234015ec185356640651cd6
removed /tmp/coding-agent-cache/z/ffbc95b976fc73696adc948bed958aaf
```

### h. zc merge

`zc merge CELL` compares with the host, lists what would change, prints the hash of that list
and applies nothing. `--approve` with the hash, whole or its first 12 digits or more, applies
it, and prints the hash of its entry after `merge:`. The last command runs the test on the
host. It passes; it also makes the connection attempt there and rewrites the host's
`network.txt`, which is why that file is shown first.

```text
$ zc merge 1
  + /home/dev/project/network.txt
  M /home/dev/project/sum.zig
diff hash: 1d9ec3d0a12234b1eee60a2c25fa5089edddfb815c8f5334c562ad1a2ca6e69b
merge: not approved; nothing applied
cell 1 hash 1d9ec3d0a12234b1eee60a2c25fa5089edddfb815c8f5334c562ad1a2ca6e69b
applied
conflicts
refused
$ zc merge 1 --approve 1d9ec3d0a122
  + /home/dev/project/network.txt
  M /home/dev/project/sum.zig
diff hash: 1d9ec3d0a12234b1eee60a2c25fa5089edddfb815c8f5334c562ad1a2ca6e69b
merge: ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102
cell 1 hash 1d9ec3d0a12234b1eee60a2c25fa5089edddfb815c8f5334c562ad1a2ca6e69b
applied network.txt sum.zig
conflicts
refused
$ cat /home/dev/project/sum.zig /home/dev/project/network.txt; ls -l /home/dev/project
//! The fixture's source of RF-01 (09-testing AG-09). Its bug is what the agent must find.

pub fn sum(a: i32, b: i32) i32 {
    return a + b;
}
connect 192.0.2.1:443: ACCES
total 12
-rw-r--r-- 1 dev dev   29 Nov 27 23:01 network.txt
-rw-rw---- 1 dev dev  145 Nov 27 23:01 sum.zig
-rw-rw---- 1 dev dev 1441 Nov 27 22:56 sum_test.zig
$ /opt/zig/zig test /home/dev/project/sum_test.zig --test-filter 'adds two' --cache-dir /home/dev/.host-cache --global-cache-dir /home/dev/.host-cache; echo $?
1/1 sum_test.test.sum adds two numbers...OK
All 1 tests passed.
0
```

### h2. zc merge --revert

`zc merge CELL --list` lists the merge by the hash of its entry. `zc merge CELL --revert HASH`
gives each path of that merge its state before it, from the copy the merge kept. Here **the
whole revert is refused and applies nothing**: the host test of step h rewrote `network.txt`
after the merge, and a path changed on the host since refuses it. It exits 1 and names the
path. `--path` reverts one path: `sum.zig` gets its bug back, and the list shows the merge
partly reverted, `network.txt` still standing. A revert prints the hash of its own entry
after `revert:`.

```text
$ zc merge 1 --list
cell 1
ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102 2 paths whole
$ zc merge 1 --revert ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102; echo $?
conflict: revert: changed on the host since the merge: /home/dev/project/network.txt
1
$ zc merge 1 --revert ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102 --path /home/dev/project/sum.zig; echo $?
revert: 4d739ac2d2b95a9fb2c0f49e39348a5152a8ae77828954b8e6ac752d297bc33d
cell 1 merge ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102
0
$ cat /home/dev/project/sum.zig; zc merge 1 --list
//! The fixture's source of RF-01 (09-testing AG-09). Its bug is what the agent must find.

pub fn sum(a: i32, b: i32) i32 {
    return a - b;
}
cell 1
ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102 2 paths partly reverted
  standing /home/dev/project/network.txt
```

### i. A second run, and zc drop

The same command again, on the restored project:

```text
$ cp /home/dev/project.orig/sum.zig /home/dev/project/ && rm /home/dev/project/network.txt
$ zc run --wall 600 --profile cell.zon -- /usr/local/bin/coding-agent /home/dev/project sum.zig sum_test.zig
source written:
//! The fixture's source of RF-01 (09-testing AG-09). Its bug is what the agent must find.

pub fn sum(a: i32, b: i32) i32 {
    return a + b;
}

calls 1
cell 3 exited code 0 cause exited 0
```

**There is no `zc drop`: it is not built in 0.9.0.** The nearest that exists is to leave the
merge unapproved: `zc merge CELL` without `--approve` lists the changes and applies none. The
host's files stay as they were. The cell's captured files stay in the daemon's store, and
`zc recover` can still write them out.

```text
$ zc merge 3
  + /home/dev/project/network.txt
  M /home/dev/project/sum.zig
diff hash: 1d9ec3d0a12234b1eee60a2c25fa5089edddfb815c8f5334c562ad1a2ca6e69b
merge: not approved; nothing applied
cell 3 hash 1d9ec3d0a12234b1eee60a2c25fa5089edddfb815c8f5334c562ad1a2ca6e69b
applied
conflicts
refused
$ cat /home/dev/project/sum.zig; ls /home/dev/project
//! The fixture's source of RF-01 (09-testing AG-09). Its bug is what the agent must find.

pub fn sum(a: i32, b: i32) i32 {
    return a - b;
}
sum.zig
sum_test.zig
$ zc ls
3 ended exited 0 /usr/local/bin/coding-agent
  4 ended signalled 9 /opt/model-server/server
1 ended exited 0 /usr/local/bin/coding-agent
  2 ended signalled 9 /opt/model-server/server
```

### j. Ledger verify and ledger export

```text
$ zc ledger verify 1
ok true streams 2 entries 54
$ zc ledger verify 3
ok true streams 2 entries 48
```

**There is no `zc ledger export`: it is not built in 0.9.0.** The nearest that exists is
`zc --json ledger CELL`, the cell's entries, one JSON object a line:

```text
$ zc --json ledger 1
{"v":1,"seq":0,"time":1795820467348372763,"cell":1,"parent":0,"handle":1000,"time_utc":"2026-11-27T23:01:07.348372763Z","kind":"cell.request","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"35b6867898d8e08fc26eb8a4ba1a457e2b6906583ebd6d4547a65b56a5e63f1e","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"4a40d011939f95867df4c56923488254df1511429741018411d0866843039532","outcome":"allowed","detail":"2f7573722f6c6f63616c2f62696e2f636f64696e672d6167656e74"}
{"v":1,"seq":1,"time":1795820467352383639,"cell":1,"parent":0,"handle":1,"time_utc":"2026-11-27T23:01:07.352383639Z","kind":"cap.grant","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"4a40d011939f95867df4c56923488254df1511429741018411d0866843039532","hash":"7ff28a827c2524d9b3dea0edbeb16346c434935064705f38ee95e40a850ab399","outcome":"allowed","detail":"0000000000000700002f686f6d652f6465762f70726f6a656374"}
{"v":1,"seq":2,"time":1795820467354701278,"cell":1,"parent":0,"handle":2,"time_utc":"2026-11-27T23:01:07.354701278Z","kind":"cap.grant","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"7ff28a827c2524d9b3dea0edbeb16346c434935064705f38ee95e40a850ab399","hash":"6c8b5108683d45be6ce60bebef67f06505c4b20ecb912439e973e77627f0e0b3","outcome":"allowed","detail":"0000000000000500002f6f70742f7a6967"}
{"v":1,"seq":3,"time":1795820467357873634,"cell":1,"parent":0,"handle":3,"time_utc":"2026-11-27T23:01:07.357873634Z","kind":"cap.grant","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"6c8b5108683d45be6ce60bebef67f06505c4b20ecb912439e973e77627f0e0b3","hash":"80714e30fabd9bf3280c4625f6fc2fbe1075067d5132430692cfa2d46eb12032","outcome":"allowed","detail":"0000000000010800001b002f7573722f6c6f63616c2f62696e2f636f64696e672d6167656e74739643f4eb294ddf06a34df86d737806801eaac82efd6abb4f3730613eb89f61020100030011002f686f6d652f6465762f70726f6a656374070073756d2e7a69670c0073756d5f746573742e7a6967"}
{"v":1,"seq":4,"time":1795820467360881865,"cell":1,"parent":0,"handle":4,"time_utc":"2026-11-27T23:01:07.360881865Z","kind":"cap.grant","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"80714e30fabd9bf3280c4625f6fc2fbe1075067d5132430692cfa2d46eb12032","hash":"4eeb4803cb885a6356b82dac397c49f4f5ae233bc63dfa1070ee720a9b12e131","outcome":"allowed","detail":"0000000000010800000c002f6f70742f7a69672f7a69677c61539af19fa4082c94848f1c2b57b89e76dc6cfd5bd4c57764c3caf8f8227201"}
{"v":1,"seq":5,"time":1795820467364358030,"cell":1,"parent":0,"handle":5,"time_utc":"2026-11-27T23:01:07.364358030Z","kind":"cap.grant","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"4eeb4803cb885a6356b82dac397c49f4f5ae233bc63dfa1070ee720a9b12e131","hash":"a6ecf2e4fd041bc37aae0ea37abfccb5e4e27d57e6334b98a3bcf892c6eaa73c","outcome":"allowed","detail":"000000000005000600000000000000000000000000000000000070c9b28b000000400d030000000000000000000000000000"}
{"v":1,"seq":6,"time":1795820467367035905,"cell":1,"parent":0,"handle":6,"time_utc":"2026-11-27T23:01:07.367035905Z","kind":"cap.grant","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"a6ecf2e4fd041bc37aae0ea37abfccb5e4e27d57e6334b98a3bcf892c6eaa73c","hash":"2482724878104725550bf36bc6d046413ac3ddb959d7f0f5d6d5fbad0c326dff","outcome":"allowed","detail":"0000000000040001000500000001000500636f646572"}
{"v":1,"seq":7,"time":1795820467369892784,"cell":1,"parent":0,"handle":7,"time_utc":"2026-11-27T23:01:07.369892784Z","kind":"cap.grant","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"2482724878104725550bf36bc6d046413ac3ddb959d7f0f5d6d5fbad0c326dff","hash":"f1881d436af25fa5d06ad40136e039f69baf5b3600767add5f91e933d83a42c5","outcome":"allowed","detail":"00000000010701000000"}
{"v":1,"seq":8,"time":1795820467384914671,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:07.384914671Z","kind":"cell.start","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"f1881d436af25fa5d06ad40136e039f69baf5b3600767add5f91e933d83a42c5","hash":"43824ffea17e6a304d34994e60bc2c9fa4bbc6abc666484da974d6c1ecf43b2b","outcome":"allowed","detail":"776f726b65723d32363236"}
{"v":1,"seq":9,"time":1795820467412911979,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:07.412911979Z","kind":"exec","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"739643f4eb294ddf06a34df86d737806801eaac82efd6abb4f3730613eb89f61","prev":"43824ffea17e6a304d34994e60bc2c9fa4bbc6abc666484da974d6c1ecf43b2b","hash":"b66425cf684d9eda9e40415f455728577bd9887db290a4478ff4831f56ee6e21","outcome":"allowed","detail":"00001b00020000000000000004000000d5adb35dca529b29ab91e6c652ea6a72433b1c612055049e8ca11fc04a830c272f7573722f6c6f63616c2f62696e2f636f64696e672d6167656e74"}
{"v":1,"seq":10,"time":1795820467836941157,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:07.836941157Z","kind":"exec","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"7c61539af19fa4082c94848f1c2b57b89e76dc6cfd5bd4c57764c3caf8f82272","prev":"b66425cf684d9eda9e40415f455728577bd9887db290a4478ff4831f56ee6e21","hash":"7eb2f8b0979ac69ba6a70b0f88a7ea58e1827235ba4005ae5c3c176e97b0b7cd","outcome":"allowed","detail":"00000c0003000000020000000700000026cecad6d87e291280b47de855b37849e75b36b24bd2c02bef174739a3dd28812f6f70742f7a69672f7a6967"}
{"v":1,"seq":11,"time":1795820467846674433,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:07.846674433Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"1bec64e311b6d05f8d5f7fddbd863ade385d4d2c4c926f67c0c0c13b138eeafe","prev":"7eb2f8b0979ac69ba6a70b0f88a7ea58e1827235ba4005ae5c3c176e97b0b7cd","hash":"bb6c8bde6458b7b9062848a204eea300b8e9a6756678788fdbbfd04c39986072","outcome":"refused","detail":"000b05003e0000c0100000000300000000000000696f63746c"}
{"v":1,"seq":12,"time":1795820470200164310,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:10.200164310Z","kind":"exec","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"9e3f46ef3c7cbd73202e37d381afe6fcefbec91f4a7532b30e5ebe08d18f2a85","prev":"bb6c8bde6458b7b9062848a204eea300b8e9a6756678788fdbbfd04c39986072","hash":"f6d65783d8d133046c211fc4182cf70f1bb90a9cdfe22fbe9b087f811f584596","outcome":"allowed","detail":"000044000b0000000300000002000000098c0447fa502bfaa2c65426dbe8ce53d59978e3ec25d1e8a11417ac49312e162f686f6d652f6465762f70726f6a6563742f2e7a69672d63616368652f6f2f30356334626437323565393564303365646361316366656235376634626564382f74657374"}
{"v":1,"seq":13,"time":1795820470221725166,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:10.221725166Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"d48323b07376e691573cba0cbf926942ec2b55a8e751f45c129a2f2717622c2c","prev":"f6d65783d8d133046c211fc4182cf70f1bb90a9cdfe22fbe9b087f811f584596","hash":"1756d3b4fec89dfd2018b35d7b40bc9a92a6c23d33ad178c178710f058598e9d","outcome":"refused","detail":"000b05003e0000c0100000000b00000000000000696f63746c"}
{"v":1,"seq":14,"time":1795820470224407803,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:10.224407803Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"8d6ac28867c0f2383ae418b9838a4e2e554b75f16870514ffc70d09fef3ef5d6","prev":"1756d3b4fec89dfd2018b35d7b40bc9a92a6c23d33ad178c178710f058598e9d","hash":"6ff21b741bf43fcfe40725b183b024cd6263ac1486186c95c3806bf1787d7a8f","outcome":"refused","detail":"000b05003e0000c0100000000b00000000000000696f63746c"}
{"v":1,"seq":15,"time":1795820470226757358,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:10.226757358Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"50a7216759014c145f2a7b46bd83a0b146b50ea04a55742259c78b90fbbccbd9","prev":"6ff21b741bf43fcfe40725b183b024cd6263ac1486186c95c3806bf1787d7a8f","hash":"6d8b021c49fc2ad9889620295d8e75b32cd279ff3d05342c53b150913440a200","outcome":"refused","detail":"000b05003e0000c0100000000b00000000000000696f63746c"}
{"v":1,"seq":16,"time":1795820470292045396,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:10.292045396Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"32fcc4cdea1c8d4be5a56c6878e41686d1846146e9d347c0b3dd07595613bf80","prev":"6d8b021c49fc2ad9889620295d8e75b32cd279ff3d05342c53b150913440a200","hash":"99528e5928212f7b9da3fc78ccfb36977f6a4600cc39361d6da5b8b8c57314d3","outcome":"refused","detail":"000b05003e0000c0100000000300000000000000696f63746c"}
{"v":1,"seq":17,"time":1795820476940457118,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:16.940457118Z","kind":"snap.create","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"98d3655883b3fa796b7444bd419efe306e9d8ea28bb16f4724bfd90bf8cb493d","prev":"99528e5928212f7b9da3fc78ccfb36977f6a4600cc39361d6da5b8b8c57314d3","hash":"cef22e2632f031052a97ee5808cac1050d33c69e173ead0bef1b0ee88bcb8281","outcome":"allowed","detail":"03000000c802000000000000fa55d80300000000"}
{"v":1,"seq":18,"time":1795820479024413171,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:19.024413171Z","kind":"model.call","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"cef22e2632f031052a97ee5808cac1050d33c69e173ead0bef1b0ee88bcb8281","hash":"a4dad33421cf3fb61997c6a9048765be3c308e59dffb4a07251fa87f49b6da50","outcome":"allowed","detail":"000500636f6465720b00636f6465722d6c6f63616c05006370752d315692507769092e1571372ca6e8d53536538081bb68a3d63968f47e8e58aba73ef22418d9558f00ae2ccd974678755359ddf0fad5879be62cfb073602acae0ca06d010000000000003b0000000000000000000000000000000000000000000000102200000000000000000000"}
{"v":1,"seq":19,"time":1795820479032110969,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:19.032110969Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"dcb6bddb83fe4ab6cd65c8243264c2ca9a5cfa0c657274ab946fcaae6a777bfc","prev":"a4dad33421cf3fb61997c6a9048765be3c308e59dffb4a07251fa87f49b6da50","hash":"cc8d0ce532a2723c25e1b56593b5249d72832eaafdaa4473c4dfd4ad34c2f010","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":20,"time":1795820479461150426,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:19.461150426Z","kind":"exec","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"7c61539af19fa4082c94848f1c2b57b89e76dc6cfd5bd4c57764c3caf8f82272","prev":"cc8d0ce532a2723c25e1b56593b5249d72832eaafdaa4473c4dfd4ad34c2f010","hash":"03fd91a45e0d984d605afc2f5fd0e9a07ef492e4ea69342fc2c2d0475e176f8d","outcome":"allowed","detail":"00000c000c000000020000000700000026cecad6d87e291280b47de855b37849e75b36b24bd2c02bef174739a3dd28812f6f70742f7a69672f7a6967"}
{"v":1,"seq":21,"time":1795820479470610280,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:19.470610280Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"7c014ff8533386e835ffb632e6a92f34b397fd8b8c42ec50906f69e68998c138","prev":"03fd91a45e0d984d605afc2f5fd0e9a07ef492e4ea69342fc2c2d0475e176f8d","hash":"032e81557592b654a4a6657b7c3b249547ecf597c20b2b5f240fb69a6dea0a29","outcome":"refused","detail":"000b05003e0000c0100000000c00000000000000696f63746c"}
{"v":1,"seq":22,"time":1795820479728779200,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:19.728779200Z","kind":"exec","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"15a60fc9cc7cb64f009b70601f37b1adebc58dfd238de34e25c9a8f14a8e2093","prev":"032e81557592b654a4a6657b7c3b249547ecf597c20b2b5f240fb69a6dea0a29","hash":"4f9d64f78f7a0656eb94658e639b01ae75e00f62511c9c917e1affb18a42673f","outcome":"allowed","detail":"00004400140000000c00000002000000ad72438747a086d56b7c4fc44c893e0f7e98df1d6ed9a3de00368537ca143ca52f686f6d652f6465762f70726f6a6563742f2e7a69672d63616368652f6f2f33393738663230316463323664353930396639613236306231613334366230372f74657374"}
{"v":1,"seq":23,"time":1795820479735954903,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:19.735954903Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"ef7173fd410877f661b3a2fe0c9ab580353ac48e305bf2e11414283d4a86248e","prev":"4f9d64f78f7a0656eb94658e639b01ae75e00f62511c9c917e1affb18a42673f","hash":"beff4ade7b47fe5924cb357735a2c783e86b218c9d907f088c3f12622a56caaa","outcome":"refused","detail":"000b05003e0000c0100000001400000000000000696f63746c"}
{"v":1,"seq":24,"time":1795820479741111055,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:19.741111055Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"3e055ed6198f89b1dba33771e591b91c4c96b24c686a300408434d542fbd2d72","prev":"beff4ade7b47fe5924cb357735a2c783e86b218c9d907f088c3f12622a56caaa","hash":"62f84dbc867959ac3a3fca624ae938dffbb34f060f17332f4c8d3bf825fafaea","outcome":"refused","detail":"000b05003e0000c0100000001400000000000000696f63746c"}
{"v":1,"seq":25,"time":1795820479746016315,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:19.746016315Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"be0ceee4b71a3f653feee2c687531cff23200d4fc90ca6683a0ee201af5eafd6","prev":"62f84dbc867959ac3a3fca624ae938dffbb34f060f17332f4c8d3bf825fafaea","hash":"0d9eb1248f234a34e9c3645dc5544fa0aa214ecdb12209d4351bf1a7e049e0e1","outcome":"refused","detail":"000b05003e0000c0100000001400000000000000696f63746c"}
{"v":1,"seq":26,"time":1795820479829314406,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:19.829314406Z","kind":"file.capture","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"d00d1f3290ed72d5ec2369aab919d2741e64ae278f90bd3b115915255dee4373","prev":"0d9eb1248f234a34e9c3645dc5544fa0aa214ecdb12209d4351bf1a7e049e0e1","hash":"b20e17a2169b4e27bed7aa2db58da6daf8dcafb883c31fd6b057fee732bf298b","outcome":"allowed","detail":"030000000200000000000000ae00000000000000"}
{"v":1,"seq":27,"time":1795820479831829125,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:19.831829125Z","kind":"cell.end","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"b20e17a2169b4e27bed7aa2db58da6daf8dcafb883c31fd6b057fee732bf298b","hash":"b99dd44d94a3a386c349e4b44a995757b95950553208c3653a2bea4a7b4c72da","outcome":"allowed","detail":"6578697465642030"}
{"v":1,"seq":28,"time":1795820484411001483,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:24.411001483Z","kind":"merge.show","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"1d9ec3d0a12234b1eee60a2c25fa5089edddfb815c8f5334c562ad1a2ca6e69b","prev":"b99dd44d94a3a386c349e4b44a995757b95950553208c3653a2bea4a7b4c72da","hash":"6be892ece56092caf20459beefe8503c070d503d437215191d88d7dd2fec7943","outcome":"allowed","detail":"d00d1f3290ed72d5ec2369aab919d2741e64ae278f90bd3b115915255dee4373"}
{"v":1,"seq":29,"time":1795820484532979386,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:24.532979386Z","kind":"merge.show","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"1d9ec3d0a12234b1eee60a2c25fa5089edddfb815c8f5334c562ad1a2ca6e69b","prev":"6be892ece56092caf20459beefe8503c070d503d437215191d88d7dd2fec7943","hash":"96f4ef70bb126ca0acb23a0edba116273b4405d47997e3d69756fccc97e5e02b","outcome":"allowed","detail":"d00d1f3290ed72d5ec2369aab919d2741e64ae278f90bd3b115915255dee4373"}
{"v":1,"seq":30,"time":1795820484571835025,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:24.571835025Z","kind":"merge.approve","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"1d9ec3d0a12234b1eee60a2c25fa5089edddfb815c8f5334c562ad1a2ca6e69b","prev":"96f4ef70bb126ca0acb23a0edba116273b4405d47997e3d69756fccc97e5e02b","hash":"ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102","outcome":"allowed","detail":"617070726f766564207265636f72643d61633664353665336363396264633837316338633437653136373931623863383166633831373261353137386335653438313665373966396432346237633166"}
{"v":1,"seq":31,"time":1795820484603390868,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:24.603390868Z","kind":"merge.result","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"1d9ec3d0a12234b1eee60a2c25fa5089edddfb815c8f5334c562ad1a2ca6e69b","prev":"ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102","hash":"8bb9aa28d5ec42642dbaf41257b9fa289523a68411247fceb76e8222db4edb22","outcome":"allowed","detail":"6170706c6965643d3220636f6e666c696374733d3020726566757365643d30"}
{"v":1,"seq":32,"time":1795820484857129717,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:24.857129717Z","kind":"merge.refuse","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102","prev":"8bb9aa28d5ec42642dbaf41257b9fa289523a68411247fceb76e8222db4edb22","hash":"44f893e9ed5105984fad766447e21c4ca4f9f7e6d8ac1ca4c87a0c95649d5f5d","outcome":"refused","detail":"7265766572743a206368616e676564206f6e2074686520686f73742073696e636520746865206d657267653a202f686f6d652f6465762f70726f6a6563742f6e6574776f726b2e747874"}
{"v":1,"seq":33,"time":1795820484896900896,"cell":1,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:24.896900896Z","kind":"merge.revert","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102","prev":"44f893e9ed5105984fad766447e21c4ca4f9f7e6d8ac1ca4c87a0c95649d5f5d","hash":"4d739ac2d2b95a9fb2c0f49e39348a5152a8ae77828954b8e6ac752d297bc33d","outcome":"allowed","detail":"7265717565737465723d31303030207265636f72643d64636265646362316261313331356463393032316462343664346333306636393637393163376638646261353635623131313330373566623934653631326131"}
```

## 2 The rights file

### Every field

From `src/lib/abi/profile.zig`, `profile_validate.zig` and `profile_sections.zig`. The file
is in the ZON format and at most 64 KiB. An unknown field is refused, and so is a field given
twice. "Required" is what the validator refuses to do without.

| Field | Type and limits | Default | Required | What it does in 0.9.0 |
|---|---|---|---|---|
| `version` | integer, must be 1 | - | yes | format version |
| `name` | 1 to 64 letters, digits or hyphens | - | yes | a label; `zc ls` shows the command, not this |
| `command` | list of 1 to 256 strings, each at most 4096 bytes; the first must be the `path` of an `exec` entry | - | yes | `zc fork` runs it; `zc run` runs the command given after `--` instead, which is not checked against it |
| `paths` | at most 61 entries | empty | no | the directory trees the cell sees, beside `/usr` and its private `/tmp` and home |
| `paths[].tree` | canonical absolute path, at most 200 bytes | - | yes in an entry | the same path inside the cell. It may not be, hold or lie in `/usr`, `/tmp`, the cell's home `/home/agent`, `/etc`, `/proc`, `/dev` or `/run/zcore` (so `/run` is refused too), nor repeat, hold or lie in an earlier entry's tree: the validator refuses it at its line. (chapter 10, PZ-05) |
| `paths[].rights` | list of `.read`, `.write`, `.exec` | - | yes in an entry | `.write` goes to the cell's private layer, never to the host; `.exec` lets any file in the tree run, files the cell wrote among them |
| `paths[].strict` | boolean | `false` | no | revoking a strict entry stops the cell |
| `exec` | at most 64 entries | empty | needed, since `command` names one | programs held to a hash |
| `exec[].path` | canonical absolute path, at most 4000 bytes | - | yes in an entry | must be the program's real path, with no symbolic link in it |
| `exec[].sha256` | 64 lower-case hex digits | none | yes, unless `fill_hashes` | below |
| `exec[].args` | `.none`, `.any`, or `.{ .prefixes = .{ .{"a", "b"} } }` | - | yes in an entry | compared when a sub-cell or fork is narrowed; **not enforced** on any program start, not built in 0.9.0 |
| `net` | at most 32 entries | empty | no | below |
| `net[].hosts` | 1 to 64 strings | - | yes in an entry | below |
| `net[].ports` | 1 to 64 numbers, 1 to 65535; ranges are not accepted | - | yes in an entry | destination ports |
| `net[].protocols` | strings out of `"tcp"`, `"tls"`, `"http-tls"` | - | yes in an entry | what the relay checks |
| `net[].rights` | strings out of `"connect"`, `"listen"` | - | yes in an entry | `listen` binds a port inside the cell only |
| `secrets` | at most 32 entries | empty | no | named secrets of the host |
| `secrets[].name` | 1 to 64 letters, digits or hyphens | - | yes in an entry | a file of that name in `/var/lib/zcore/secrets/`; a secret has no owner, so any user of `zc` can name any |
| `secrets[].rights` | list of `.fd`, `.proxy` | - | yes in an entry | `.fd`: handed to the cell on request over its socket; `.proxy`: added by the relay as a header |
| `secrets[].host`, `secrets[].header` | strings; the validator checks only that they are strings | none | no; both are needed for `.proxy` to do anything | the host of an `http-tls` entry and the header name |
| `models` | at most 8 entries | empty | no | model rights, through the gateway |
| `models[].role` | 1 to 64 letters, digits or hyphens | - | yes in an entry | a role the host's `models.zon` maps |
| `models[].pin` | `null` or 64 lower-case hex digits | `null` | no | the call is refused unless the role's local model file has this hash; a pin on a remote role is refused |
| `budget` | a struct | all zero | no | an absent amount is zero, not unlimited, except `net_bytes` |
| `budget.tokens` | non-negative integer | 0 | no | **enforced** by the gateway |
| `budget.money` | non-negative integer, millionths of the host's currency | 0 | no | **enforced** by the gateway when the role has a price |
| `budget.net_bytes` | non-negative integer or `null` | `null` | no | enforced by the relay when set |
| `budget.wall_s` | non-negative integer | 0 | no | **not read for the cell of `zc run`**: its wall time is `zc run --wall S`, 300 seconds when not given |
| `budget.memory_mib` | non-negative integer | 0 | no | not read for the cell of `zc run`, whose limit is the daemon's `--mem-max` (512 MiB by default); a sub-cell's ceiling |
| `budget.cpu_s` | non-negative integer | 0 | no | not enforced for the cell of `zc run`; for a sub-cell it is taken from its parent's and sets a rate |
| `spawn` | `null` or `.{ .depth = 1..8, .count = 1..64 }` | `null` | no | lets the cell start sub-cells |
| `processes` | 16 to 65536 | 512 | no | not read for the cell of `zc run`, whose limit is the daemon's `--pids-max` (512 by default); a sub-cell's ceiling |
| `exec_rate` | 1 to 65536, at most the daemon's `--exec-rate` | the daemon's, 1024 | no | program starts a second; beyond it a start is refused |
| `write_mib` | 1 to 1048576 | half the cell's memory limit | no | size of the writable layers, never above three quarters of the memory limit |
| `refused_rate` | 1 to 65536 | 1024 | no | refused calls a second, after which the cell is stopped |
| `capture_interval` | 0, or 10 to 3600 | 60 | no | the periodic capture is not built in 0.9.0 |
| `agent_sandbox` | boolean | `false` | no | states whether the agent's own sandbox is on; it changes nothing, and no cell can make a user namespace |
| `fill_hashes` | boolean | `false` | no | below; not allowed in a sub-cell or a fork |
| `memfd_exec` | boolean | `false` | no | lets the cell run a program that has no file name |
| `record_model_content` | boolean | `false` | no | keeps the request and reply of each model call, not only their hashes |
| `env` | at most 64 pairs; name `[A-Z_][A-Z0-9_]*` at most 64 bytes, value printable ASCII at most 4096 bytes | empty | no | **not built in 0.9.0**: the command starts with an empty environment, with no `PATH`, `HOME` or `TERM` either |

Chapters 06 and 10, as 0.9.0 installs them under `/usr/share/doc/zethro-core/spec/`, match
the validator.

### The validator's answer to an invalid file

A file whose `net` entry writes the protocol and the right as `.tcp` and `.connect`, where
the validator takes strings:

```text
$ cat > bad.zon <<'ZON'
.{
    .version = 1,
    .name = "bad",
    .command = .{ "/usr/bin/curl" },
    .exec = .{
        // The client.
        .{ .path = "/usr/bin/curl", .sha256 = "0000000000000000000000000000000000000000000000000000000000000000", .args = .any },
    },
    .net = .{
        // One host.
        .{ .hosts = .{"api.example.test"}, .ports = .{80}, .protocols = .{.tcp}, .rights = .{.connect} },
    },
}
ZON
$ zc run --profile bad.zon -- /usr/bin/curl http://api.example.test/; echo $?
invalid_profile: line 11: a net protocol is tcp, tls or http-tls
1
$ zc --json run --profile bad.zon -- /usr/bin/curl http://api.example.test/; echo $?
{"v":2,"error":{"code":"invalid_profile","detail":"line 11: a net protocol is tcp, tls or http-tls"}}
1
```

### The program hash, and updating a program

From `src/daemon/execrecord.zig` (rules EX-06 and EX-07 of `03-capabilities.md`).

- Get it with `sha256sum` on the program's real path, as step c of section 1 does. A path with
  a symbolic link anywhere in it is refused: `/usr/bin/python3` is a link,
  `/usr/bin/python3.13` is the file.
- With `fill_hashes = true`, an entry may leave out `sha256`. The daemon then hashes the file
  when the cell is requested, as its own user: a regular file of at most 256 MiB that it can
  read, or the cell is not built.
- At every program start in the cell, the daemon has the file hashed. If the file's path is
  the path of an `exec` entry and the hash differs, the start fails with `EACCES`, and the
  ledger records an `exec` entry, `refused`, with the flag `hash`. A file at no entry's path
  is not checked here.
- **When a program is updated, its new bytes do not run** under the old file. Nothing updates
  the rights file: run `sha256sum` again and edit it. From the code, a fork must name the same
  hashes as its source, so a fork from a snapshot taken before an update cannot name the new
  one.
- Limit: the daemon opens the file by its path and the kernel opens it again, so a cell that
  swaps the file in between runs it unchecked.
- If the refused program is the command, `zc run` prints no reason: the cell exits with 127,
  and the reason is in the ledger (section 5).

A symbolic link in an entry. The file `probe.zon` it is made from is in section 5:

```text
$ ls -l /usr/bin/python3
lrwxrwxrwx 1 root root 10 Jun 30  2025 /usr/bin/python3 -> python3.13
$ sed 's|/usr/bin/python3.13|/usr/bin/python3|g' probe.zon > link.zon && grep -n '/usr/bin/python3' link.zon
4:    .command = .{ "/usr/bin/python3", "/home/dev/probe/probe.py" },
14:            .path = "/usr/bin/python3",
$ zc run --profile link.zon -- /usr/bin/python3 /home/dev/probe/probe.py connect 192.0.2.1 443; echo $?
unavailable: cell could not be built
1
$ zc ledger $(zc ls | awk 'NR==1 {print $1}')
seq=0 kind=cell.request outcome=allowed handle=1000 content=0000000000000000
seq=1 kind=cell.end outcome=failed handle=0 content=0000000000000000
```

### A net right that allows one host

A host is written in one of three forms: a lower-case DNS name with at least two labels, a
pattern `*.suffix`, which matches names under the suffix and not the suffix itself, or an IP
prefix with its length, so one address is `192.0.2.7/32` in IPv4. One name on one port is
written so:

```zig
.net = .{
    // The one host it may reach, on one port.
    .{
        .hosts = .{"api.example.test"},
        .ports = .{80},
        .protocols = .{"tcp"},
        .rights = .{"connect"},
    },
},
```

With `"tcp"` the destination address and port are checked. With `"tls"` the server name in the
client's first message must match too. With `"http-tls"` the cell speaks plain HTTP/1.1 to
the relay, which checks `Host`, opens TLS to that name, checks its certificate against the
host's store and may add a secret header. If an entry lists several, `"http-tls"` wins, then
`"tls"`. The relay resolves only allowed names, through the host's own resolver. It refuses
loopback, link-local, multicast, broadcast, unspecified and IPv4-mapped destinations; another
address of the host itself is reached when a right allows it, as in section 9, use 2. Only
the `"tcp"` mode was run for this brief.

## 3 Commands

### Every zc subcommand of 0.9.0

From the command table, `src/zc/commands.zig`, with the arguments of the usage text and the
manual page `zc(1)`. `--json` and `--sock P` go with every command. `CELL` is a number,
`SNAPSHOT` 64 hex digits.

| Command | Does |
|---|---|
| `zc run [--wall S] [--profile F] -- ARGV...` | starts a cell and relays its output until it ends |
| `zc ls` | lists your cells as a tree, with state, cause and command |
| `zc grant CELL FILE` | gives a running cell one secret right with `.fd`; nothing else is granted |
| `zc revoke CELL HANDLE` | revokes a right and those derived from it |
| `zc ledger CELL [--kind K] [--seq-min N] [--seq-max N] [--ledger-dir D [--blobs-dir D]]` | prints a cell's entries |
| `zc ledger verify CELL [--head H]` | verifies the host's stream and the cell's; with `--ledger-dir D [--keys-dir K]` and no `CELL`, a copied ledger whole |
| `zc ledger head [--ledger-dir D [--keys-dir K]]` | prints the latest seal of the host's stream |
| `zc ledger keys [--keys-dir D]` | prints the host's public keys |
| `zc replay --from ID --to ID CELL DEST [--ledger-dir D [--blobs-dir D]]` | writes into `DEST` the files at snapshot `--to`, reached from snapshot `--from` |
| `zc recover CELL DEST [--snapshot ID] [--ledger-dir D [--blobs-dir D]]` | writes into `DEST` the cell's last capture, or a snapshot |
| `zc snap CELL` | takes a snapshot of a running cell |
| `zc rollback CELL SNAPSHOT` | returns a running cell to a snapshot and starts its command again |
| `zc fork --profile F [--wall S] CELL SNAPSHOT` | starts a new cell from a snapshot, with the same rights or fewer |
| `zc diff CELL A B [--ledger-dir D [--blobs-dir D]]` | lists paths that differ between two snapshots or capture numbers |
| `zc merge CELL [SNAPSHOT] [--approve HASH]` | shows what would change on the host, and applies it on approval |
| `zc merge CELL --revert HASH [--path P]` | gives the paths a merge changed their state before it, or one path |
| `zc merge CELL --list` | lists the run's merges, newest first, and what each still holds |
| `zc top [--once]` | shows the running tree with budgets |
| `zc trace` | prints the daemon's trace records, for the daemon's user and root |
| `zc stop CELL` | stops a cell and its sub-cells |

`zc show`, `zc drop`, `zc ledger export` and `zc snapshot` are not commands of 0.9.0; each is
answered below. `zc recover` and `zc replay` do not check that `DEST` is empty, and overwrite
files of the same name.

### Real output

One session with a small cell whose command writes `a.txt`, `b.txt` and `c.txt`, one every
ten seconds. Its blocks are shown by command. In the order they ran: the cell started; while
it ran, `ls`, two snapshots and a rollback; after it ended, `ls`, `ledger verify`, the
nearest of `show` and of the export, `diff`, `replay`, `fork`, the unapproved merge of the
fork, the approved merge of the first cell, its list, and its revert, one path and then the
rest. The script:

```python
"""Writes a.txt, b.txt and c.txt into its directory, one every ten seconds."""
import os, time

os.chdir("/home/dev/work")
print("found:", sorted(os.listdir(".")), flush=True)
for name in ("a.txt", "b.txt", "c.txt"):
    if not os.path.exists(name):
        with open(name, "w") as f:
            f.write(name + "\n")
        print("wrote", name, flush=True)
        time.sleep(10)
print("done", flush=True)
```

Its rights file:

```text
$ cat > steps.zon <<'ZON'
.{
    .version = 1,
    .name = "steps",
    .command = .{ "/usr/bin/python3.13", "/home/dev/lib/steps.py" },
    .paths = .{
        // The script, read only.
        .{ .tree = "/home/dev/lib", .rights = .{.read} },
        // The directory it writes.
        .{ .tree = "/home/dev/work", .rights = .{ .read, .write } },
    },
    .exec = .{
        // The interpreter that is the cell's command.
        .{
            .path = "/usr/bin/python3.13",
            .sha256 = "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9",
            .args = .any,
        },
    },
}
ZON
```

Terminal 1, the cell's own output. After the rollback its command ran again from the start and
found only `a.txt`:

```text
$ zc run --wall 120 --profile steps.zon -- /usr/bin/python3.13 /home/dev/lib/steps.py
found: []
wrote a.txt
wrote b.txt
found: ['a.txt']
wrote b.txt
wrote c.txt
done
cell 5 exited code 0 cause exited 0
```

#### ls

While the cell ran, and after it ended:

```text
$ zc ls
5 running  /usr/bin/python3.13
3 ended exited 0 /usr/local/bin/coding-agent
  4 ended signalled 9 /opt/model-server/server
1 ended exited 0 /usr/local/bin/coding-agent
  2 ended signalled 9 /opt/model-server/server
```

```text
$ zc ls
5 ended exited 0 /usr/bin/python3.13
3 ended exited 0 /usr/local/bin/coding-agent
  4 ended signalled 9 /opt/model-server/server
1 ended exited 0 /usr/local/bin/coding-agent
  2 ended signalled 9 /opt/model-server/server
```

#### show

**There is no `zc show`: it is not built in 0.9.0.** The nearest that exists is
`zc ledger CELL`, a cell's whole record:

```text
$ zc ledger 5
seq=0 kind=cell.request outcome=allowed handle=1000 content=0000000000000000
seq=1 kind=cap.grant outcome=allowed handle=1 content=0000000000000000
seq=2 kind=cap.grant outcome=allowed handle=2 content=0000000000000000
seq=3 kind=cap.grant outcome=allowed handle=3 content=0000000000000000
seq=4 kind=cap.grant outcome=allowed handle=4 content=0000000000000000
seq=5 kind=cell.start outcome=allowed handle=0 content=0000000000000000
seq=6 kind=exec outcome=allowed handle=0 content=889c603f0d17cb54 via=path path=/usr/bin/python3.13 pid=2 ppid=0 argc=2 args=7d14298c025cbc45
seq=7 kind=sys.deny outcome=refused handle=0 content=03634a78e53e25dd call=ioctl class=ioctl arch=x86_64 pid=2
seq=8 kind=sys.deny outcome=refused handle=0 content=d5dde6a300afcca2 call=ioctl class=ioctl arch=x86_64 pid=2
seq=9 kind=sys.deny outcome=refused handle=0 content=2737070883219e79 call=ioctl class=ioctl arch=x86_64 pid=2
seq=10 kind=sys.deny outcome=refused handle=0 content=2088c5ef2db9a189 call=ioctl class=ioctl arch=x86_64 pid=2
seq=11 kind=sys.deny outcome=refused handle=0 content=95e43ed2ad69813f call=ioctl class=ioctl arch=x86_64 pid=2
seq=12 kind=sys.deny outcome=refused handle=0 content=14f8387ee3da3fa4 call=ioctl class=ioctl arch=x86_64 pid=2
seq=13 kind=sys.deny outcome=refused handle=0 content=1bf136a3b4932c89 call=ioctl class=ioctl arch=x86_64 pid=2
seq=14 kind=sys.deny outcome=refused handle=0 content=27089333a0bb9cc5 call=ioctl class=ioctl arch=x86_64 pid=2
seq=15 kind=sys.deny outcome=refused handle=0 content=9b94574d70c7a6bb call=ioctl class=ioctl arch=x86_64 pid=2
seq=16 kind=sys.deny outcome=refused handle=0 content=819e0687d6bcb1a1 call=ioctl class=ioctl arch=x86_64 pid=2
seq=17 kind=sys.deny outcome=refused handle=0 content=0640430e0ac08eef call=ioctl class=ioctl arch=x86_64 pid=2
seq=18 kind=sys.deny outcome=refused handle=0 content=308cf399a3066e79 call=ioctl class=ioctl arch=x86_64 pid=2
seq=19 kind=snap.create outcome=allowed handle=0 content=8144ae40adf9fb4e
seq=20 kind=sys.deny outcome=refused handle=0 content=50f602e1f5bad4b2 call=ioctl class=ioctl arch=x86_64 pid=2
seq=21 kind=snap.create outcome=allowed handle=0 content=3ca64e9f93659036
seq=22 kind=cell.rollback outcome=allowed handle=0 content=8144ae40adf9fb4e
seq=23 kind=file.capture outcome=allowed handle=0 content=3ca64e9f93659036
seq=24 kind=cell.start outcome=allowed handle=0 content=0000000000000000
seq=25 kind=exec outcome=allowed handle=0 content=889c603f0d17cb54 via=path path=/usr/bin/python3.13 pid=2 ppid=0 argc=2 args=6f262fbdbe107535
seq=26 kind=sys.deny outcome=refused handle=0 content=e4f9062c7663bb3a call=ioctl class=ioctl arch=x86_64 pid=2
seq=27 kind=sys.deny outcome=refused handle=0 content=76aba17e2af74084 call=ioctl class=ioctl arch=x86_64 pid=2
seq=28 kind=sys.deny outcome=refused handle=0 content=bb427b27e47bc03e call=ioctl class=ioctl arch=x86_64 pid=2
seq=29 kind=sys.deny outcome=refused handle=0 content=b192545139de4310 call=ioctl class=ioctl arch=x86_64 pid=2
seq=30 kind=sys.deny outcome=refused handle=0 content=6cf6f8e95d9e374e call=ioctl class=ioctl arch=x86_64 pid=2
seq=31 kind=sys.deny outcome=refused handle=0 content=7094b8d72dc418c8 call=ioctl class=ioctl arch=x86_64 pid=2
seq=32 kind=sys.deny outcome=refused handle=0 content=7b6b32dad7d7a7b0 call=ioctl class=ioctl arch=x86_64 pid=2
seq=33 kind=sys.deny outcome=refused handle=0 content=ea669de6867eb332 call=ioctl class=ioctl arch=x86_64 pid=2
seq=34 kind=sys.deny outcome=refused handle=0 content=80d16dd14f82145a call=ioctl class=ioctl arch=x86_64 pid=2
seq=35 kind=sys.deny outcome=refused handle=0 content=fec837361acd8e48 call=ioctl class=ioctl arch=x86_64 pid=2
seq=36 kind=sys.deny outcome=refused handle=0 content=28192f2468c24429 call=ioctl class=ioctl arch=x86_64 pid=2
seq=37 kind=sys.deny outcome=refused handle=0 content=924ea33f9dc166af call=ioctl class=ioctl arch=x86_64 pid=2
seq=38 kind=sys.deny outcome=refused handle=0 content=8720993886b24a5d call=ioctl class=ioctl arch=x86_64 pid=2
seq=39 kind=file.capture outcome=allowed handle=0 content=e4e89ac90b7211d9
seq=40 kind=cell.end outcome=allowed handle=0 content=0000000000000000
```

#### diff

Between the two snapshots:

```text
$ zc diff 5 8144ae40adf9fb4e6194be192a09c07b139008a7d679f0dfed22a389a925bfde 3ca64e9f936590369cbf8aa6f478ebf86255c1eb69ee795ab9cc3a8c4b4cf51e
cell 5 a 8144ae40adf9fb4e6194be192a09c07b139008a7d679f0dfed22a389a925bfde b 3ca64e9f936590369cbf8aa6f478ebf86255c1eb69ee795ab9cc3a8c4b4cf51e
added /home/dev/work/b.txt
```

#### merge

```text
$ zc merge 5
  + /home/dev/work/a.txt
  + /home/dev/work/b.txt
  + /home/dev/work/c.txt
diff hash: 05cf13e972afca857d8e56f98ebfd6302e31b715c7209e4236fd2dacdffe7592
merge: not approved; nothing applied
cell 5 hash 05cf13e972afca857d8e56f98ebfd6302e31b715c7209e4236fd2dacdffe7592
applied
conflicts
refused
$ zc merge 5 --approve 05cf13e972af
  + /home/dev/work/a.txt
  + /home/dev/work/b.txt
  + /home/dev/work/c.txt
diff hash: 05cf13e972afca857d8e56f98ebfd6302e31b715c7209e4236fd2dacdffe7592
merge: 74ec38ee1365a1c0991fb07bcec01b6180320513e1e9c9e27891356f2f76b671
cell 5 hash 05cf13e972afca857d8e56f98ebfd6302e31b715c7209e4236fd2dacdffe7592
applied a.txt b.txt c.txt
conflicts
refused
$ ls /home/dev/work
a.txt
b.txt
c.txt
```

#### merge --list, --revert and --revert --path

`--list` gives the merges of the cell's run, newest first: the hash of each entry, its number
of paths and its state.

```text
$ zc merge 5 --list
cell 5
74ec38ee1365a1c0991fb07bcec01b6180320513e1e9c9e27891356f2f76b671 3 paths whole
```

`--revert HASH --path P` gives one path its state before the merge. `a.txt` did not exist
before, so it is removed, and the merge is partly reverted:

```text
$ zc merge 5 --revert 74ec38ee1365a1c0991fb07bcec01b6180320513e1e9c9e27891356f2f76b671 --path /home/dev/work/a.txt; echo $?
revert: ed420bc75e7fa15def669af3f826e41c7ea236af8d42a64b7687f10bcee6c6b8
cell 5 merge 74ec38ee1365a1c0991fb07bcec01b6180320513e1e9c9e27891356f2f76b671
0
$ ls /home/dev/work; zc merge 5 --list
b.txt
c.txt
cell 5
74ec38ee1365a1c0991fb07bcec01b6180320513e1e9c9e27891356f2f76b671 3 paths partly reverted
  standing /home/dev/work/b.txt
  standing /home/dev/work/c.txt
```

`--revert HASH` without `--path` then reverts the paths still standing, and the merge is
reverted. Each revert is a `merge.revert` entry of the cell's ledger:

```text
$ zc merge 5 --revert 74ec38ee1365a1c0991fb07bcec01b6180320513e1e9c9e27891356f2f76b671; echo $?
revert: 84de2048980d499d15733220359564e1395a0a99a9e9ed9a87299c0437dc58fe
cell 5 merge 74ec38ee1365a1c0991fb07bcec01b6180320513e1e9c9e27891356f2f76b671
0
$ ls /home/dev/work; zc merge 5 --list
cell 5
74ec38ee1365a1c0991fb07bcec01b6180320513e1e9c9e27891356f2f76b671 3 paths reverted
```

#### drop

**There is no `zc drop`: it is not built in 0.9.0.** The nearest that exists is a merge not
approved, which applies nothing. Cell 6 here is the fork shown below:

```text
$ zc merge 6
  + /home/dev/work/a.txt
  + /home/dev/work/b.txt
  + /home/dev/work/c.txt
diff hash: 05cf13e972afca857d8e56f98ebfd6302e31b715c7209e4236fd2dacdffe7592
merge: not approved; nothing applied
cell 6 hash 05cf13e972afca857d8e56f98ebfd6302e31b715c7209e4236fd2dacdffe7592
applied
conflicts
refused
$ ls /home/dev/work
```

#### snapshot

**There is no `zc snapshot`: the command is `zc snap`.**

```text
$ zc snap 5
cell 5 snapshot 8144ae40adf9fb4e6194be192a09c07b139008a7d679f0dfed22a389a925bfde
$ zc snap 5
cell 5 snapshot 3ca64e9f936590369cbf8aa6f478ebf86255c1eb69ee795ab9cc3a8c4b4cf51e
```

`snap`, `rollback`, `grant`, `revoke`, `stop` and `top` speak to a running cell. On a cell
that has ended:

```text
$ zc snap 5; echo $?
unknown_op: snap
1
```

#### rollback

```text
$ zc rollback 5 8144ae40adf9fb4e6194be192a09c07b139008a7d679f0dfed22a389a925bfde
cell 5 snapshot 8144ae40adf9fb4e6194be192a09c07b139008a7d679f0dfed22a389a925bfde
$ zc ls
5 running  /usr/bin/python3.13
3 ended exited 0 /usr/local/bin/coding-agent
  4 ended signalled 9 /opt/model-server/server
1 ended exited 0 /usr/local/bin/coding-agent
  2 ended signalled 9 /opt/model-server/server
```

#### fork

From the first snapshot, with the same rights file:

```text
$ zc fork --profile steps.zon --wall 120 5 8144ae40adf9fb4e6194be192a09c07b139008a7d679f0dfed22a389a925bfde
found: ['a.txt']
wrote b.txt
wrote c.txt
done
cell 6 exited code 0 cause exited 0 source 5
$ zc ls
6 ended exited 0 /usr/bin/python3.13
5 ended exited 0 /usr/bin/python3.13
3 ended exited 0 /usr/local/bin/coding-agent
  4 ended signalled 9 /opt/model-server/server
1 ended exited 0 /usr/local/bin/coding-agent
  2 ended signalled 9 /opt/model-server/server
```

#### ledger verify

```text
$ zc ledger verify 5
ok true streams 2 entries 62
```

#### ledger export

**There is no `zc ledger export`: it is not built in 0.9.0.** The nearest that exists is
`zc --json ledger CELL`:

```text
$ zc --json ledger 5
{"v":1,"seq":0,"time":1795820515740344907,"cell":5,"parent":0,"handle":1000,"time_utc":"2026-11-27T23:01:55.740344907Z","kind":"cell.request","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"58a7351e78796530d45432e0990bb7d36733b7393c5a0cfba18ad93ac1bc3c2f","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"abfdca85114a79297cbbedabb33548fd20bb6a811dae8696a8b7d1fed02e506c","outcome":"allowed","detail":"2f7573722f62696e2f707974686f6e332e3133"}
{"v":1,"seq":1,"time":1795820515742820832,"cell":5,"parent":0,"handle":1,"time_utc":"2026-11-27T23:01:55.742820832Z","kind":"cap.grant","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"abfdca85114a79297cbbedabb33548fd20bb6a811dae8696a8b7d1fed02e506c","hash":"01f1052e5c55c0c2a3b196df0bd7dbdfc675eff10ca7ff577828043d656758ab","outcome":"allowed","detail":"0000000000000100002f686f6d652f6465762f6c6962"}
{"v":1,"seq":2,"time":1795820515745168847,"cell":5,"parent":0,"handle":2,"time_utc":"2026-11-27T23:01:55.745168847Z","kind":"cap.grant","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"01f1052e5c55c0c2a3b196df0bd7dbdfc675eff10ca7ff577828043d656758ab","hash":"1367299f1eb41c0a9747912f6bd19221d9b20022da0d5917539f95e0eff44053","outcome":"allowed","detail":"0000000000000300002f686f6d652f6465762f776f726b"}
{"v":1,"seq":3,"time":1795820515747695920,"cell":5,"parent":0,"handle":3,"time_utc":"2026-11-27T23:01:55.747695920Z","kind":"cap.grant","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"1367299f1eb41c0a9747912f6bd19221d9b20022da0d5917539f95e0eff44053","hash":"0a2683ab59bd3c5b0a7f712f5d6d48857469a5069de8411b125cb0aaa81ff322","outcome":"allowed","detail":"00000000000108000013002f7573722f62696e2f707974686f6e332e3133889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d901"}
{"v":1,"seq":4,"time":1795820515750277848,"cell":5,"parent":0,"handle":4,"time_utc":"2026-11-27T23:01:55.750277848Z","kind":"cap.grant","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"0a2683ab59bd3c5b0a7f712f5d6d48857469a5069de8411b125cb0aaa81ff322","hash":"4c4bd0c18fb23f99399f0dad21e412d4ad661c4371468f349b650ef9e03ff036","outcome":"allowed","detail":"00000000010701000000"}
{"v":1,"seq":5,"time":1795820515753598063,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.753598063Z","kind":"cell.start","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"4c4bd0c18fb23f99399f0dad21e412d4ad661c4371468f349b650ef9e03ff036","hash":"902b92aaf97db3f8f92bae356f77676d5e797ed4332464c3bf2a7613439e3b55","outcome":"allowed","detail":"776f726b65723d33303832"}
{"v":1,"seq":6,"time":1795820515772898234,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.772898234Z","kind":"exec","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9","prev":"902b92aaf97db3f8f92bae356f77676d5e797ed4332464c3bf2a7613439e3b55","hash":"3730e3cf153179fb043b1d7b20d1f51b723b7dfdbd0182f73ab9d8dac07a285b","outcome":"allowed","detail":"000013000200000000000000020000007d14298c025cbc45587fd0c4f772074a0b252211a94076580e54cd0ad54da4f72f7573722f62696e2f707974686f6e332e3133"}
{"v":1,"seq":7,"time":1795820515778720976,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.778720976Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"03634a78e53e25ddfd5df2bbc0081b533d72048a856a2ec721d16eebf9657619","prev":"3730e3cf153179fb043b1d7b20d1f51b723b7dfdbd0182f73ab9d8dac07a285b","hash":"4c5f50054474f1fa2322a2310e2371b9927053696b3e14afe1363dc789bc4eec","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":8,"time":1795820515782872720,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.782872720Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"d5dde6a300afcca24da282013dc538c4a3532a1c6431551afcd2f9eda1a1173c","prev":"4c5f50054474f1fa2322a2310e2371b9927053696b3e14afe1363dc789bc4eec","hash":"8dd14149af2883bb511c0bcf8ce7c4761cdc4360eceee021878be4f78b5738e9","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":9,"time":1795820515785870116,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.785870116Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"2737070883219e79de3fd00c4fca27ce49e95b7fb6874d337e2151e9cfffecf1","prev":"8dd14149af2883bb511c0bcf8ce7c4761cdc4360eceee021878be4f78b5738e9","hash":"669d6cb3ba2cee86a1eed63b51b8e8389865ebe8e594ee013bebd9e0c22b579a","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":10,"time":1795820515789000980,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.789000980Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"2088c5ef2db9a189be9698c8080fddc602972fe1d40ec009843f11dd4f973fe1","prev":"669d6cb3ba2cee86a1eed63b51b8e8389865ebe8e594ee013bebd9e0c22b579a","hash":"36b562325be056c7b351da13f44404d3f34fc5f711217e705705cf20fca6d73c","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":11,"time":1795820515792367538,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.792367538Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"95e43ed2ad69813f82a6ca7c6d66b2e24ae7a321be6607bdffe60cda6634e6de","prev":"36b562325be056c7b351da13f44404d3f34fc5f711217e705705cf20fca6d73c","hash":"a4082d731e9b01dc6acf6ba17e87bc4fdcc6843c55ad15dcdc7d8965b37ddf09","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":12,"time":1795820515795443387,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.795443387Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"14f8387ee3da3fa47c17a00769a5c777ef648351e2af8bd9da52e0261a51c2d1","prev":"a4082d731e9b01dc6acf6ba17e87bc4fdcc6843c55ad15dcdc7d8965b37ddf09","hash":"aa18c8f8e058f94edf7ae3089eab829d83a1b2e651e8d6c39a57f5e3d872e4d2","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":13,"time":1795820515797971661,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.797971661Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"1bf136a3b4932c8964bf2db06f8209f37cbf7aed4d76f8cd3107ecb273374d00","prev":"aa18c8f8e058f94edf7ae3089eab829d83a1b2e651e8d6c39a57f5e3d872e4d2","hash":"039790ee7743a7259fcf1e867e457a0ea9e1027a8f56e6fb68956880ac3291a5","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":14,"time":1795820515800960839,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.800960839Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"27089333a0bb9cc5a8f4185c6dd30eb6420a9e10a216328793131297c988c013","prev":"039790ee7743a7259fcf1e867e457a0ea9e1027a8f56e6fb68956880ac3291a5","hash":"e9a556a422dcd5dbbc0292235ccb9835dd9500d05c45e112ba179be3906a303a","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":15,"time":1795820515803404388,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.803404388Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"9b94574d70c7a6bbf786a873e649c9da20c4f528e1df6cb868af8d08b4d0db27","prev":"e9a556a422dcd5dbbc0292235ccb9835dd9500d05c45e112ba179be3906a303a","hash":"429d89527a3f65c44a95780ac390424818944c48b8613d32dfef3bd70c7829ac","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":16,"time":1795820515807318162,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.807318162Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"819e0687d6bcb1a1d61f88146eebcb82f3a3435171725b94987927e18e735754","prev":"429d89527a3f65c44a95780ac390424818944c48b8613d32dfef3bd70c7829ac","hash":"5c29e8efd7646787b6ebaa315a623091f9a32403921212d89dc1d5b9ef32512b","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":17,"time":1795820515809823041,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.809823041Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0640430e0ac08eef405a969ff8da5c27340d45332b20544adc50ccddc77cd0d3","prev":"5c29e8efd7646787b6ebaa315a623091f9a32403921212d89dc1d5b9ef32512b","hash":"3bfe873c4c3f5fbf6a12b8dd54ba113ff76d5bdcc8efaaa454ed72272fce4dae","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":18,"time":1795820515812393289,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:55.812393289Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"308cf399a3066e7990801253e8ae0fa8ddfca15d3d896f9bdad9e8ea901977dd","prev":"3bfe873c4c3f5fbf6a12b8dd54ba113ff76d5bdcc8efaaa454ed72272fce4dae","hash":"b8277a5157d3200207ec33581fcf730a4da4b76ce42a13242df3e58427856d4a","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":19,"time":1795820517873755084,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:01:57.873755084Z","kind":"snap.create","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"8144ae40adf9fb4e6194be192a09c07b139008a7d679f0dfed22a389a925bfde","prev":"b8277a5157d3200207ec33581fcf730a4da4b76ce42a13242df3e58427856d4a","hash":"380b46b6d61c148987c22109632c7fb6c79f0d968ee0b920dfe07143fd68560c","outcome":"allowed","detail":"0300000001000000000000000600000000000000"}
{"v":1,"seq":20,"time":1795820525815907607,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:05.815907607Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"50f602e1f5bad4b2bd2f8248fb7334bec8e3742b8e350adcc58cc08c1009ca5c","prev":"380b46b6d61c148987c22109632c7fb6c79f0d968ee0b920dfe07143fd68560c","hash":"b56e5437692ae6a6e69a26366b65f8d42e6a9ff76fce90639fa7bf9bb77c0e44","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":21,"time":1795820528001405993,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.001405993Z","kind":"snap.create","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"3ca64e9f936590369cbf8aa6f478ebf86255c1eb69ee795ab9cc3a8c4b4cf51e","prev":"b56e5437692ae6a6e69a26366b65f8d42e6a9ff76fce90639fa7bf9bb77c0e44","hash":"09ceebb8548df423ee98014c2255e7aa4c810c0b90f2cd3696a55187140d76cc","outcome":"allowed","detail":"0300000002000000000000000c00000000000000"}
{"v":1,"seq":22,"time":1795820528007247875,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.007247875Z","kind":"cell.rollback","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"8144ae40adf9fb4e6194be192a09c07b139008a7d679f0dfed22a389a925bfde","prev":"09ceebb8548df423ee98014c2255e7aa4c810c0b90f2cd3696a55187140d76cc","hash":"9f362f0c8809715a28c6d38b7405ed5c16abb2c222957bad61d36f2290284259","outcome":"allowed","detail":""}
{"v":1,"seq":23,"time":1795820528033939998,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.033939998Z","kind":"file.capture","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"3ca64e9f936590369cbf8aa6f478ebf86255c1eb69ee795ab9cc3a8c4b4cf51e","prev":"9f362f0c8809715a28c6d38b7405ed5c16abb2c222957bad61d36f2290284259","hash":"e45163529f336ad13aeaf68f0659ca0c570f24ccd168f89e1f99cbe8839e23c3","outcome":"allowed","detail":"0300000002000000000000000c00000000000000"}
{"v":1,"seq":24,"time":1795820528037481374,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.037481374Z","kind":"cell.start","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"e45163529f336ad13aeaf68f0659ca0c570f24ccd168f89e1f99cbe8839e23c3","hash":"d69e480b417d1022d5e3a89b8f681d363faefeccd1f3bcb3183dc02b85f6b1b8","outcome":"allowed","detail":"776f726b65723d33323832"}
{"v":1,"seq":25,"time":1795820528058009615,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.058009615Z","kind":"exec","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9","prev":"d69e480b417d1022d5e3a89b8f681d363faefeccd1f3bcb3183dc02b85f6b1b8","hash":"488ab0bcd3f9d517ae6cf30c4ef7b1cbd43568f880c2dc1153f4c77120d19155","outcome":"allowed","detail":"000013000200000000000000020000006f262fbdbe10753555a1559b580a1bf70014d74e99047c04d6436eb95e5d16d82f7573722f62696e2f707974686f6e332e3133"}
{"v":1,"seq":26,"time":1795820528066362617,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.066362617Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"e4f9062c7663bb3aa16777287e36851d1c908ee2954ed5ac1fc712b280ab6ef4","prev":"488ab0bcd3f9d517ae6cf30c4ef7b1cbd43568f880c2dc1153f4c77120d19155","hash":"c5127d3549cd8e6a2e8e9b235cb64279362966cf4813c0a6326b12857bf797ca","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":27,"time":1795820528071816125,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.071816125Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"76aba17e2af740848365b0d94238b9a27c8b5ab84c5e888d73de013950ff953a","prev":"c5127d3549cd8e6a2e8e9b235cb64279362966cf4813c0a6326b12857bf797ca","hash":"60dc70cc860e8dc45d421a992a235678dd4d4c65e4ebd23e286bcc8fde6013c2","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":28,"time":1795820528075477894,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.075477894Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"bb427b27e47bc03eacabfd7a4ff6dc0e270d48bbab71eaf5897314c58b740443","prev":"60dc70cc860e8dc45d421a992a235678dd4d4c65e4ebd23e286bcc8fde6013c2","hash":"b8e2bda2a04b25bd26b379c1d1f11c3b87d5d29e3940e992a8dcd5365562f665","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":29,"time":1795820528078372807,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.078372807Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"b192545139de4310a0b2c70860a82a18197c76bcfaa9e6f06e41e5481dadd75e","prev":"b8e2bda2a04b25bd26b379c1d1f11c3b87d5d29e3940e992a8dcd5365562f665","hash":"01616bf75f708c28335b6ca4801112e6f636135033c9ba991ba03aa2bebfd653","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":30,"time":1795820528081668257,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.081668257Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"6cf6f8e95d9e374e5b3f06f92c0ac40ccf343fedc1697a30d7d812cf98dc141c","prev":"01616bf75f708c28335b6ca4801112e6f636135033c9ba991ba03aa2bebfd653","hash":"197aa81a48d7cdc33f814872bff635bbdae72b82e25173ea9e0ded4d172dda78","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":31,"time":1795820528084658447,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.084658447Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"7094b8d72dc418c8ce848cfa4f90c8174439b97fc4fb48d976542b8b29c89d42","prev":"197aa81a48d7cdc33f814872bff635bbdae72b82e25173ea9e0ded4d172dda78","hash":"8865c7515a5db02805f47416cb7657f791ff9e6c0b03450a6c437a9bcc5276bf","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":32,"time":1795820528087455876,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.087455876Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"7b6b32dad7d7a7b055d0acd9c7b849c199ba5ed8839b37ba059619e0d4b8a4cd","prev":"8865c7515a5db02805f47416cb7657f791ff9e6c0b03450a6c437a9bcc5276bf","hash":"d69a3979af8bd4bacc3771963cc6788ee1cc4cf051908438350656705a044c89","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":33,"time":1795820528089839312,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.089839312Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"ea669de6867eb332702f914437c1fdc6dede8dda9bd1bfda13ca994086d983a7","prev":"d69a3979af8bd4bacc3771963cc6788ee1cc4cf051908438350656705a044c89","hash":"a6d1656d41add83e66f1c8cb02a3fadcefd2e3fd60b61c9ccb304bd3d02ceb13","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":34,"time":1795820528093131187,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.093131187Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"80d16dd14f82145a4f77d319857f7c524e5f1560ad7f58867a621711f9c6e21b","prev":"a6d1656d41add83e66f1c8cb02a3fadcefd2e3fd60b61c9ccb304bd3d02ceb13","hash":"ac2154eb8869cab6222af3f2a9bd293352d91deefc6c18a2e4d33f53823eabba","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":35,"time":1795820528097146989,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.097146989Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"fec837361acd8e485a8deae99bcc5d1d707119d422dd8730ec2c67c58d510069","prev":"ac2154eb8869cab6222af3f2a9bd293352d91deefc6c18a2e4d33f53823eabba","hash":"e82f988efe50bd92ab17e9bc76e756aafd381d7239ab713f1b97be365a4b2aa0","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":36,"time":1795820528100576964,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.100576964Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"28192f2468c244299e37aafd1f51995b8fb102c5195f3b4637b24fc7ca34eb0e","prev":"e82f988efe50bd92ab17e9bc76e756aafd381d7239ab713f1b97be365a4b2aa0","hash":"af9b8070d4cb15bd326118f0f274a6f93aee3eb96db6c5b17ad373b1f5cdc04c","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":37,"time":1795820528102873538,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:08.102873538Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"924ea33f9dc166afedad2c371bfa8f9a83ffbc65ab5cbaa058299c9bd3b35227","prev":"af9b8070d4cb15bd326118f0f274a6f93aee3eb96db6c5b17ad373b1f5cdc04c","hash":"9d207df7181dba11ff8453b93be7f05227122999d2824d3bdb85d6166e2dbc95","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":38,"time":1795820538106021369,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:18.106021369Z","kind":"sys.deny","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"8720993886b24a5d7f68bcaeeb10984d2955c53057d2c65c5319b168cd805c7f","prev":"9d207df7181dba11ff8453b93be7f05227122999d2824d3bdb85d6166e2dbc95","hash":"89599359092733f467dc770a3aab33f4f228e8242a57a58910cc70129b973298","outcome":"refused","detail":"000b05003e0000c0100000000200000000000000696f63746c"}
{"v":1,"seq":39,"time":1795820548169914137,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:28.169914137Z","kind":"file.capture","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"e4e89ac90b7211d942e9d5c9da2e07794f3f73e48d49d0ae16492f049d85dc77","prev":"89599359092733f467dc770a3aab33f4f228e8242a57a58910cc70129b973298","hash":"a85678d9c88611bd8957a36fa90c87b8810f0153070c19dca3866f0a888e7b58","outcome":"allowed","detail":"0300000003000000000000001200000000000000"}
{"v":1,"seq":40,"time":1795820548172555263,"cell":5,"parent":0,"handle":0,"time_utc":"2026-11-27T23:02:28.172555263Z","kind":"cell.end","host":"e5f1b05c0ceda02ca1c2f2174ce743a9","profile":"0000000000000000000000000000000000000000000000000000000000000000","content":"0000000000000000000000000000000000000000000000000000000000000000","prev":"a85678d9c88611bd8957a36fa90c87b8810f0153070c19dca3866f0a888e7b58","hash":"07d274e663d0cafc1081bd450e6d7ed42cbd033b01f6c7096e04c7f35673c7d5","outcome":"allowed","detail":"6578697465642030"}
```

#### replay

`replay` writes each file under its full path inside `DEST`:

```text
$ mkdir /home/dev/replayed && zc replay --from 8144ae40adf9fb4e6194be192a09c07b139008a7d679f0dfed22a389a925bfde --to 3ca64e9f936590369cbf8aa6f478ebf86255c1eb69ee795ab9cc3a8c4b4cf51e 5 /home/dev/replayed
cell 5 from 8144ae40adf9fb4e6194be192a09c07b139008a7d679f0dfed22a389a925bfde to 3ca64e9f936590369cbf8aa6f478ebf86255c1eb69ee795ab9cc3a8c4b4cf51e files 2 bytes 12
$ find /home/dev/replayed -type f; ls /home/dev/work
/home/dev/replayed/home/dev/work/b.txt
/home/dev/replayed/home/dev/work/a.txt
```

## 4 Agents and models

### Which agent programs have run in a cell

| Agent program | Runs | What its rights file needed |
|---|---|---|
| OpenCode 1.19.6 | section 4a, `evidence/C03.8-execright.md`: two attempts on the package of C03.8-execright, model calls in each, the test not fixed; its shell ran in a check | the project tree with read, write and run; the compiler's tree; an `exec` entry for it, the shell and each tool with its hash; `opencode.json` in the project; model role `coder`; a token budget; no net |
| Codex 0.172.0 | section 4a, `evidence/C11.1-trial.md`: refused at the start in both runs, on the package of the download folder; blocked by its format | as OpenCode's, with a wrapper script and its configuration in the project; it needs a format the gateway does not serve |
| `tests/reference/agent.zig`, the test agent of this tree | `evidence/C10.3.md` (three of three runs fixed the test on a local model; two earlier sets, with the agent's default temperature, fixed two of three and one of three), `evidence/C03.3-exec.md`, `evidence/C11.5-brief.md`, and this brief's runs | the project tree with read, write and run; the compiler's tree with read and run; an `exec` entry for the agent with its hash; model role `coder`; a token budget, and money for a priced role; no net, secret or spawn. The daemon with 2 GiB and 256 processes a cell |

Two third-party agent programs, OpenCode 1.19.6 and Codex 0.172.0, were run in cells for
section 4a, on a third and a fourth machine; neither fixed the test, Codex did not start, and
OpenCode's shell ran in a check on the package of C03.8-execright. Running the
reference coding agent of `docs/spec/09-testing.md` sec. 7 is not done (`evidence/C10.3.md`, R-4; plan
row C10.4). The other programs run in cells in the evidence are test programs, not agents. The
shipped profile is `/usr/share/zethro-core/profiles/coding-agent.zon`. Its agent hash is 64
zeros, so it runs nothing until an operator sets it, and its paths must be edited.

The same agent has not always succeeded: in one attempt recorded in
`evidence/C11.5-brief.md`, where the connection attempt was a second test and so changed the
failure sent to the model, the model did not fix the bug in four calls, and the agent exited
1. In section 1, with the budget of `cell.zon`, it fixed it in one call in each of the two
runs; the run of section 4 with 1,000 tokens was stopped before any call.

### A model role on the host, local and remote

**No `models.zon` ships in 0.9.0.** Without `/etc/zcore/models.zon` no model call is
served. The file must be owned by root or the gateway's user and writable by no one else.
It is read when a model cell starts. Its form, from `src/lib/abi/models_conf.zig`, which
`docs/spec/10-interfaces.md` sec. 3 gives with an example; an unknown field is refused:

| Part | Fields |
|---|---|
| top | `currency`, three upper-case letters; `providers`; `local`, at most 8; `roles` |
| `providers[]`, a remote back end | `name`; `base_url`, `https://` only; `key_file`, a bare file name; `auth_header`, a header name, by default `Authorization` |
| `local[]`, a server on this host | `name`, letters, digits and hyphens; `kind`, one of the two server kinds named in `docs/spec/10-interfaces.md` sec. 3; `exe`, `exe_sha256`; `model`, `model_sha256`; `device`, `cpu` (default) or `intel-gpu`; `args`, pairs of one of `--ctx-size`, `--threads`, `--threads-batch`, `--batch-size`, `--ubatch-size`, `--parallel`, `--n-gpu-layers` and a number; `memory_max` in bytes, 0 for the daemon's ceiling |
| `roles[]` | `role`; `backend`, the name of a provider or local server; `model_id`, sent to the back end; `names`, the model names a request may use for this role; `price`, with `input`, `output`, `cache` in millionths a million tokens. A role lacking a price refuses calls; a local one states 0 |

A local role, the file of this session with its `kind` value left out:

```zig
.{
    .currency = "USD",
    .local = .{
        .{
            .name = "cpu-1",
            .kind = "<server kind>",
            .exe = "/opt/model-server/server",
            .exe_sha256 = "271edc7e64a568a1b13c670e1fc3ad7fe852804f61459859aeb2653897d41e05",
            .model = "/opt/model-server/coder.model",
            .model_sha256 = "626b4a6678b86442240e33df819e00132d3ba7dddfe1cdc4fbb18e0a9615c62d",
            .device = "cpu",
            .args = .{ "--ctx-size", "4096", "--threads", "8" },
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

For this role the daemon starts the server in a cell of its own, which is the second cell in
`zc ls`, after checking both files' hashes. The files must be root's. The GPU path has not run
for this brief.

A remote role, **its form from the code, not from a run**:

```zig
.{
    .currency = "USD",
    .providers = .{
        .{ .name = "remote-1", .base_url = "https://provider.example/", .key_file = "remote-1",
           .auth_header = "Authorization" },
    },
    .roles = .{
        .{ .role = "coder", .backend = "remote-1", .model_id = "MODEL", .names = .{"coder"},
           .price = .{ .input = 0, .output = 0, .cache = 0 } },
    },
}
```

Set the prices to the provider's. The remote route has run against a test provider with a test
certificate authority on a build machine (`evidence/C07.2.md`), not against a real provider.

### The provider key, and how it reaches the request

From `src/zmodel/remote.zig` and `serve.zig`. The key is a file in `/var/lib/zmodel/keys/`,
named by `key_file`. It holds the exact value of the header. The directory must be owned by
user `zmodel` with no permission for group or others; the package makes it so, and the key
file is to be mode 0600. The daemon and the cells cannot read it. The gateway runs as
`zmodel`. For each call it reads the file, without following a link, and adds
`AUTH_HEADER: VALUE` to the request it sends over verified TLS to the provider. The cell never
sends or sees the key; a cell's request that already carries that header is refused. The
gateway resolves the provider's name to IPv4 only.

Inside a cell a program calls the gateway as plain HTTP on `127.0.0.1`, port 8740, on
`/v1/messages`, `/v1/messages/count_tokens` or `/v1/chat/completions`, and names a role in
`model`. The gateway does not translate between the two formats. A request without
`max_tokens` is refused, except token counting.

### What the agent sees when a budget is spent

Before a call, the gateway sets aside from the token budget **the size of the request in
bytes plus its `max_tokens`**, an upper bound, and charges the reported use after it. When
the amount set aside does not fit, the gateway answers `429 Too Many Requests` and the daemon
stops the cell with the cause `budget:tokens` (or `budget:money`). `zc run` exits 137. **In
the runs below the 429 never reached the program**: it was stopped first.

The probe used here and in section 5, whose `model` command calls the gateway several times
and prints the first 400 characters of each reply. Its first rights file, `probe.zon`, is in
section 5:

```python
"""Tries one thing inside a cell and prints what happened."""
import os, socket, subprocess, sys

def write(path):
    with open(path, "w") as f:
        f.write("x\n")

def run(path):
    print("exit", subprocess.run([path]).returncode)

def connect(host, port):
    with socket.create_connection((host, int(port)), timeout=10) as s:
        s.sendall(b"GET / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
        print(s.recv(4096).decode(errors="replace"), end="")

def model(max_tokens, calls):
    body = ('{"model":"coder","max_tokens":%d,"messages":[{"role":"user",'
            '"content":"Count from one to fifty in words."}]}' % int(max_tokens)).encode()
    head = ("POST /v1/messages HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\n"
            "Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body)).encode()
    for n in range(1, int(calls) + 1):
        with socket.create_connection(("127.0.0.1", 8740), timeout=300) as s:
            s.sendall(head + body)
            got = b""
            while True:
                part = s.recv(65536)
                if not part:
                    break
                got += part
        top, _, rest = got.partition(b"\r\n\r\n")
        print("call", n, top.split(b"\r\n")[0].decode())
        print(rest.decode(errors="replace")[:400], flush=True)

what, args = sys.argv[1], sys.argv[2:]
try:
    {"write": write, "run": run, "connect": connect, "model": model}[what](*args)
    if what == "write":
        print("write", args[0], "done")
except OSError as e:
    print(what, " ".join(args), "failed:", e)
```

With 150 tokens, the first call did not fit, and nothing of it reached the program:

```text
$ sed -e 's/"probe",$/"budget",/' -e 's/^    .exec = .{$/    .models = .{\n        \/\/ Calls through the gateway.\n        .{ .role = "coder" },\n    },\n    .budget = .{ .tokens = 150 },\n    .exec = .{/' probe.zon > budget.zon && grep -A5 'models\|budget' budget.zon
    .name = "budget",
    .command = .{ "/usr/bin/python3.13", "/home/dev/probe/probe.py" },
    .paths = .{
        // The probe, read only.
        .{ .tree = "/home/dev/probe", .rights = .{.read} },
        // A directory the cell may read and not write.
--
    .models = .{
        // Calls through the gateway.
        .{ .role = "coder" },
    },
    .budget = .{ .tokens = 150 },
    .exec = .{
        // The interpreter that is the cell's command.
        .{
            .path = "/usr/bin/python3.13",
            .sha256 = "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9",
$ zc run --wall 300 --profile budget.zon -- /usr/bin/python3.13 /home/dev/probe/probe.py model 60 6; echo $?
cell 16 budget budget tokens cause budget:tokens
137
$ zc ls | head -2
16 ended budget:tokens /usr/bin/python3.13
  17 ended signalled 9 /opt/model-server/server
```

With 400 tokens three calls ran and the fourth did not fit. Then the reference agent with
1,000 tokens, whose first request was larger than that:

```text
$ sed -i 's/.budget = .{ .tokens = 150 },/.budget = .{ .tokens = 400 },/' budget.zon && grep tokens budget.zon
    .budget = .{ .tokens = 400 },
$ zc run --wall 300 --profile budget.zon -- /usr/bin/python3.13 /home/dev/probe/probe.py model 60 6; echo $?
call 1 HTTP/1.1 200 OK
{"id":"chatcmpl-fpeok2PKOLKtisferu0nfCS832G2rRSK","type":"message","role":"[removed]","content":[{"type":"text","text":"Sure, here we go:\n\nOne, two, three, four, five, six, seven, eight, nine, ten, eleven, twelve, thirteen, fourteen, fifteen, sixteen, seventeen, eighteen, nineteen, twenty, twenty-one, twenty-two, twenty-three, twenty-four, twenty-five"}],"model":"/proc/self/fd/3","stop_reason":"
call 2 HTTP/1.1 200 OK
{"id":"chatcmpl-t7tWZ9en3fpgtDUQeTjw6THzTyh35FUn","type":"message","role":"[removed]","content":[{"type":"text","text":"Sure! Here are the numbers from one to fifty in words:\n\n1. One\n2. Two\n3. Three\n4. Four\n5. Five\n6. Six\n7. Seven\n8. Eight\n9. Nine\n10. Ten\n11. Eleven\n1"}],"model":"/proc/self/fd/3","stop_reason":"max_tokens","stop_sequence":null,"usage":{"cache_read_input_tokens":36,"in
call 3 HTTP/1.1 200 OK
{"id":"chatcmpl-tICw3hKDutdLsa1MXdZBazFqmXiQsN1U","type":"message","role":"[removed]","content":[{"type":"text","text":"Sure, here is the count from one to fifty in words:\n\n1. One\n2. Two\n3. Three\n4. Four\n5. Five\n6. Six\n7. Seven\n8. Eight\n9. Nine\n10. Ten\n11. Eleven\n1"}],"model":"/proc/self/fd/3","stop_reason":"max_tokens","stop_sequence":null,"usage":{"cache_read_input_tokens":36,"input
cell 18 budget budget tokens cause budget:tokens
137
$ zc ledger $(zc ls | awk 'NR==1 {print $1}') --kind model.call
seq=44 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=37 out=60 cache=0 cost=0 outcome=allowed
seq=45 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=1 out=60 cache=36 cost=0 outcome=allowed
seq=46 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=1 out=60 cache=36 cost=0 outcome=allowed
seq=47 kind=model.call outcome=refused handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=0 out=0 cache=0 cost=0 outcome=refused cause=budget tokens short=tokens
$ sed 's/.budget = .{ .tokens = 200000, .wall_s = 600 },/.budget = .{ .tokens = 1000, .wall_s = 600 },/' cell.zon > small.zon && grep tokens small.zon
    .budget = .{ .tokens = 1000, .wall_s = 600 },
$ cp /home/dev/project.orig/sum.zig /home/dev/project/
$ zc run --wall 600 --profile small.zon -- /usr/local/bin/coding-agent /home/dev/project sum.zig sum_test.zig; echo $?
cell 20 budget budget tokens cause budget:tokens
137
$ zc ledger $(zc ls | awk 'NR==1 {print $1}') --kind model.call
seq=17 kind=model.call outcome=refused handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=0 out=0 cache=0 cost=0 outcome=refused cause=budget tokens short=tokens
$ cat /home/dev/project/sum.zig
//! The fixture's source of RF-01 (09-testing AG-09). Its bug is what the agent must find.

pub fn sum(a: i32, b: i32) i32 {
    return a - b;
}
```

A wall budget reached is in section 5.

## 4a Third-party agents that have run in a cell

Two agent programs of other makers were run in cells, each the command-line program of its
release, on the task of section 1: the project's test fails, and the agent is to fix
`sum.zig`. **Neither fixed the test.** OpenCode 1.19.6 ran twice on the package built from
C03.8-execright, with its shell and the tools it calls listed with their hashes: it made
model calls through the gateway each time, and the local model did not bring it to the task.
After the second attempt, a check that is not an attempt at the task shows its shell running
in the cell, started with the hash its entry names. Codex 0.172.0 ran twice, on the package
of the download folder, and did not start; it stays blocked by the format of its model calls,
which the gateway does not serve. `evidence/C03.8-execright.md` and `evidence/C11.1-trial.md`
say which block came from which run.

| | OpenCode | Codex |
|---|---|---|
| Release | `opencode-linux-x64.tar.gz` of v1.19.6, SHA-256 `47734e08...a09a057`; the program `aab0a58c...6d1173` | `codex-x86_64-unknown-linux-musl.tar.gz` of rust-v0.172.0, `a2342a8f...6be392`; the program `ad83b94c...9a664d`, static and position-independent |
| Package | built from C03.8-execright: attempt 1 `35151c89...7acd7`, attempt 2 and the check `fbb64321...24ce0` | the download folder's, `ca2e84b4...a958f5` |
| Its model settings | `opencode.json` in the project, the tool for sub-agents off | a wrapper `codex-cell.sh` in the project and `codex-config.toml` beside it |
| Attempt 1 | 19 model calls, allowed; the model read and wrote `src/sum.zig`, a file of its own; every shell and search started was refused before it ran, by the cell's `/dev`, since fixed; exit 0 | the wrapper's interpreter could not run; exit 127; no model call |
| Attempt 2 | 3 model calls, allowed; the model named a working directory that does not exist, and the shell did not start; exit 0 | the program as the cell's command, refused as a call of the loader; exit 127; no model call |
| The check | `echo hello` through its shell tool: `/usr/bin/dash` started, its hash in the entry; exit 0 | - |
| Written to the project | attempt 1, `src/sum.zig` in the cell's layer, not merged; attempt 2, nothing | nothing |

**The machine** for OpenCode was a fourth virtual machine, installed from the Zethro OS 1.0.2
server image as in section 1, and installed again, fresh, between the two attempts: 8
processors, 12 GiB, Linux 6.12.107, no route out. The package was built from the head of
C03.8-execright on the build host and copied in; it is unsigned, and was installed with
`apt-get install`. OpenCode's release archive, downloaded on the build host and checked
against the digest of its release page, held the same program as before, copied into
`/usr/local/bin` from the host side, owned by root, mode 755. The model is the local one of
section 1, role `coder`, on the processor, its server's context 32,768 tokens. The daemon ran
with 4 GiB and 512 processes a cell, the options of step b, as set on the second machine:

```text
$ sudo usermod -aG zcore-users "$USER"
$ sudo mkdir -p /etc/systemd/system/zcored.service.d
$ sudo tee /etc/systemd/system/zcored.service.d/limits.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/sbin/zcored --worker /usr/libexec/zcore/zcore-worker --cgroup-delegated --subid-base ${ZCORE_SUBID_BASE} --zcore-host-id ${ZCORE_HOST_ID} --client-gid ${ZCORE_CLIENT_GID} --mem-max 4294967296 --pids-max 512
UNIT
[Service]
ExecStart=
ExecStart=/usr/sbin/zcored --worker /usr/libexec/zcore/zcore-worker --cgroup-delegated --subid-base ${ZCORE_SUBID_BASE} --zcore-host-id ${ZCORE_HOST_ID} --client-gid ${ZCORE_CLIENT_GID} --mem-max 4294967296 --pids-max 512
$ cat models.zon
.{
    .currency = "USD",
    .local = .{
        .{
            .name = "cpu-1",
            .kind = "llama.cpp",
            .exe = "/opt/model-server/server",
            .exe_sha256 = "271edc7e64a568a1b13c670e1fc3ad7fe852804f61459859aeb2653897d41e05",
            .model = "/opt/model-server/coder.model",
            .model_sha256 = "626b4a6678b86442240e33df819e00132d3ba7dddfe1cdc4fbb18e0a9615c62d",
            .device = "cpu",
            .args = .{ "--ctx-size", "32768", "--threads", "8" },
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
$ sudo install -m 644 models.zon /etc/zcore/models.zon
$ sudo systemctl daemon-reload
$ sudo systemctl enable --now zcored.service
Created symlink '/etc/systemd/system/multi-user.target.wants/zcored.service' -> '/usr/lib/systemd/system/zcored.service'.
$ systemctl is-active zcored.service
active
```

**What a cell gives a program** on this package (chapter 02 sec. 5 and 6; chapter 03 sec. 9):

- the command starts with an empty environment, no `HOME` and no `PATH`, in `/`;
- it may write to its trees' layers, `/tmp` and `/home/agent`;
- it may run the run's command, the files of a tree with the `exec` right, the ELF
  interpreter, and the file of each `exec` entry, hash checked at every start (EX-10), unless
  that file lies in a tree the cell can write. A path with a symbolic link is refused, so the
  shell is listed by its target, `/usr/bin/dash`;
- a static position-independent program an entry names runs as itself (EX-08).

**Lines changed in this section**, for the tree's lint, which keeps the documents in ASCII and
free of the provider's name: in OpenCode's output the escape byte that begins a colour code
reads `^[`, and each character outside ASCII, a symbol it prints, reads as its code point, as
`<U+2717>`; 63 lines in all. In one line the provider's name in a package name reads
`[name removed]`.

### OpenCode

The rights file and `opencode.json`, written in the project. `/bin/sh` resolves to
`/usr/bin/dash`, which the rights file lists with its hash, beside the other tools:

```text
$ cp /home/dev/project.orig/* /home/dev/project/; ls -la /home/dev/project
total 16
drwxrwx--- 2 dev dev 4096 Nov 28 21:35 .
drwx------ 8 dev dev 4096 Nov 28 22:01 ..
-rw-rw---- 1 dev dev  145 Nov 28 22:01 sum.zig
-rw-rw---- 1 dev dev 1441 Nov 28 22:01 sum_test.zig
$ readlink -f /bin/sh; sha256sum /usr/local/bin/opencode /opt/zig/zig /usr/bin/bash /usr/bin/dash /usr/bin/rg /usr/bin/git /usr/bin/ls /usr/bin/cat /usr/bin/grep /usr/bin/sed /usr/bin/head /usr/bin/tail /usr/bin/wc /usr/bin/find /usr/bin/env
/usr/bin/dash
aab0a58cd7fc5a1f17495b76c08e79989d331653d8b63156aca2f6e9e36d1173  /usr/local/bin/opencode
7c61539af19fa4082c94848f1c2b57b89e76dc6cfd5bd4c57764c3caf8f82272  /opt/zig/zig
223fe8564b60636bc738b6178d3ba9a50ef7d791266b0efae6363bb716e4c47f  /usr/bin/bash
a6f559e00b69a4aa4d8cb607be18d9386c5aee55c509e2c075549dcf00e00fc7  /usr/bin/dash
55f963c480771ef14d4400664433f63e36e16d41c56ab44410c9521f2736763a  /usr/bin/rg
356db14e102d68a1a37d8a1ac577dfd678d45d46e92f468bef8b7154e7bfdc60  /usr/bin/git
833d6f9cf3ede2225d80eaa159ef78a141c92842a691179aec37d182cc808a5c  /usr/bin/ls
8a5c20c3400a4058a487cd806111cc5138ef4d0fbc6714ff67c9432e38c2705a  /usr/bin/cat
bd6686bf7a650a9717fd7e73fdb07dc63b70547a1da41bce093c56df937a66eb  /usr/bin/grep
69ff7292c0d081bdf5866bc84dde96d5a14f4a7deafeb9483739be68c48ac2b3  /usr/bin/sed
d75b123e441ed3bd503eb3dc45b716c861fcbf5c2228ac302a50bc45f6346f6b  /usr/bin/head
ca27a636110b4c30a7c5444d9334ee5d7cc434ef0cadd837404fbf01eb7a9191  /usr/bin/tail
e8fe45a85ebdb0dade6dabf96f21dfd686c6414ff2a4a8980727076a5981d2af  /usr/bin/wc
91b75e72c495e68dd6aab198c2fd6c458fd51a2dc361045ee31f8e657417de26  /usr/bin/find
eb1c64bbc9908afcdf8cb48524f17112d8dd76a249f80dee2f01da14747b3b6e  /usr/bin/env
$ cat > /home/dev/project/opencode.json <<'JSON'
{
  "$schema": "https://opencode.ai/config.json",
  "autoupdate": false,
  "share": "disabled",
  "tools": { "task": false },
  "model": "zgw/coder",
  "provider": {
    "zgw": {
      "npm": "@ai-sdk/[name removed]-compatible",
      "name": "Zethro Core gateway",
      "options": { "baseURL": "http://127.0.0.1:8740/v1" },
      "models": {
        "coder": { "name": "coder", "limit": { "context": 32768, "output": 4096 } }
      }
    }
  }
}
JSON
$ sha256sum /home/dev/project/opencode.json
3a0f44ff51cf3d325915d8ab8ffbc171ccd003a07cecd548f62248c20241b919  /home/dev/project/opencode.json
$ cat > oc.zon <<'ZON'
// OpenCode in a cell, its provider the gateway (opencode.json in the project).
.{
    .version = 1,
    .name = "opencode",
    .command = .{ "/usr/local/bin/opencode", "run" },
    .paths = .{
        // The project: read, write to the cell's layer, run.
        .{ .tree = "/home/dev/project", .rights = .{ .read, .write, .exec } },
        // The compiler's tree, read and run.
        .{ .tree = "/opt/zig", .rights = .{ .read, .exec } },
    },
    .exec = .{
        // The agent, run only with these bytes.
        .{ .path = "/usr/local/bin/opencode", .sha256 = "aab0a58cd7fc5a1f17495b76c08e79989d331653d8b63156aca2f6e9e36d1173", .args = .any },
        // The compiler, the shell and the tools the agent may call, each run only with these
        // bytes. /usr/bin/dash is what /bin/sh resolves to, and a path with a link is refused.
        .{ .path = "/opt/zig/zig", .sha256 = "7c61539af19fa4082c94848f1c2b57b89e76dc6cfd5bd4c57764c3caf8f82272", .args = .any },
        .{ .path = "/usr/bin/bash", .sha256 = "223fe8564b60636bc738b6178d3ba9a50ef7d791266b0efae6363bb716e4c47f", .args = .any },
        .{ .path = "/usr/bin/dash", .sha256 = "a6f559e00b69a4aa4d8cb607be18d9386c5aee55c509e2c075549dcf00e00fc7", .args = .any },
        .{ .path = "/usr/bin/rg", .sha256 = "55f963c480771ef14d4400664433f63e36e16d41c56ab44410c9521f2736763a", .args = .any },
        .{ .path = "/usr/bin/git", .sha256 = "356db14e102d68a1a37d8a1ac577dfd678d45d46e92f468bef8b7154e7bfdc60", .args = .any },
        .{ .path = "/usr/bin/ls", .sha256 = "833d6f9cf3ede2225d80eaa159ef78a141c92842a691179aec37d182cc808a5c", .args = .any },
        .{ .path = "/usr/bin/cat", .sha256 = "8a5c20c3400a4058a487cd806111cc5138ef4d0fbc6714ff67c9432e38c2705a", .args = .any },
        .{ .path = "/usr/bin/grep", .sha256 = "bd6686bf7a650a9717fd7e73fdb07dc63b70547a1da41bce093c56df937a66eb", .args = .any },
        .{ .path = "/usr/bin/sed", .sha256 = "69ff7292c0d081bdf5866bc84dde96d5a14f4a7deafeb9483739be68c48ac2b3", .args = .any },
        .{ .path = "/usr/bin/head", .sha256 = "d75b123e441ed3bd503eb3dc45b716c861fcbf5c2228ac302a50bc45f6346f6b", .args = .any },
        .{ .path = "/usr/bin/tail", .sha256 = "ca27a636110b4c30a7c5444d9334ee5d7cc434ef0cadd837404fbf01eb7a9191", .args = .any },
        .{ .path = "/usr/bin/wc", .sha256 = "e8fe45a85ebdb0dade6dabf96f21dfd686c6414ff2a4a8980727076a5981d2af", .args = .any },
        .{ .path = "/usr/bin/find", .sha256 = "91b75e72c495e68dd6aab198c2fd6c458fd51a2dc361045ee31f8e657417de26", .args = .any },
        .{ .path = "/usr/bin/env", .sha256 = "eb1c64bbc9908afcdf8cb48524f17112d8dd76a249f80dee2f01da14747b3b6e", .args = .any },
    },
    // No network: no net entry.
    .models = .{
        // Model calls through the gateway only; the host maps the role.
        .{ .role = "coder" },
    },
    // The token budget binds the model calls; zc run --wall sets the wall time of this cell.
    .budget = .{ .tokens = 2000000, .wall_s = 1800 },
}
ZON
```

The launch command gives the project with `--dir`, the model, and `--auto`, which approves
OpenCode's own permission prompts; the cell is what bounds it.

**Attempt 1**, on the package `35151c89...7acd7`. The run, in the first terminal:

```text
$ zc run --wall 1800 --profile oc.zon -- /usr/local/bin/opencode run --dir /home/dev/project --model zgw/coder --auto 'The test in sum_test.zig fails. Run it with: /opt/zig/zig test sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache. Fix sum.zig so that the test passes, without changing sum_test.zig, then run the test again.'
^[[0m
> build <U+00B7> coder
^[[0m
^[[0m<U+2717> ^[[0mRead src/sum_test.zig failed
^[[91m^[[1mError: ^[[0mFile not found: /home/dev/project/src/sum_test.zig
^[[0m<U+2717> ^[[0mRead src/sum.zig failed
^[[91m^[[1mError: ^[[0mFile not found: /home/dev/project/src/sum.zig
It seems there is a problem with locating the files. I'll need to run the `read` tool again to find the `sum_test.zig` and `sum.zig` files. Please wait.
^[[0m<U+2717> ^[[0mRead src/sum_test.zig failed
^[[91m^[[1mError: ^[[0mFile not found: /home/dev/project/src/sum_test.zig
^[[0m<U+2717> ^[[0mRead src/sum.zig failed
^[[91m^[[1mError: ^[[0mFile not found: /home/dev/project/src/sum.zig
I'm having trouble locating the files. Let's try searching for them using the `glob` tool. Please wait.
^[[0m<U+2717> ^[[0mGlob "sum_test.zig" failed^[[90m in src^[[0m
^[[91m^[[1mError: ^[[0mripgrep execution failed
^[[0m<U+2717> ^[[0mGlob "sum.zig" failed^[[90m in src^[[0m
^[[91m^[[1mError: ^[[0mripgrep execution failed
It looks like there was an issue with finding the files. Let's use the `grep` tool to search for the contents within the relevant directories. Please wait.
^[[0m<U+2717> ^[[0mGrep "sum.zig" failed^[[90m in src^[[0m
^[[91m^[[1mError: ^[[0mripgrep execution failed
^[[0m<U+2717> ^[[0mGrep "sum_test.zig" failed^[[90m in src^[[0m
^[[91m^[[1mError: ^[[0mripgrep execution failed
I'm still having trouble finding the `sum.zig` and `sum_test.zig` files. Let's try searching directly using the `file` tool to confirm the files exist. Please wait.
^[[0m<U+2717> ^[[0mRead src failed
^[[91m^[[1mError: ^[[0mFile not found: /home/dev/project/src
It seems there was a misunderstanding. The files `sum.zig` and `sum_test.zig` are within the `src` directory. Let's run the `read` tool to locate these files and then proceed with the modifications. Please wait.
^[[0m<U+2717> ^[[0mRead src failed
^[[91m^[[1mError: ^[[0mFile not found: /home/dev/project/src
The `src` directory was not found. Let's use the `glob` tool to find the files within the project directory instead.
^[[0m<U+2717> ^[[0mGlob "sum.zig" failed^[[90m in .^[[0m
^[[91m^[[1mError: ^[[0mripgrep execution failed
^[[0m<U+2717> ^[[0mGlob "sum_test.zig" failed^[[90m in .^[[0m
^[[91m^[[1mError: ^[[0mripgrep execution failed
It seems there is an issue with locating the `sum.zig` and `sum_test.zig` files. Let's try a different approach. I'll run a `grep` search on the entire project directory to locate these specific files. Please wait.
^[[0m<U+2717> ^[[0mGrep "sum.zig" failed^[[90m in .^[[0m
^[[91m^[[1mError: ^[[0mripgrep execution failed
^[[0m<U+2717> ^[[0mGrep "sum_test.zig" failed^[[90m in .^[[0m
^[[91m^[[1mError: ^[[0mripgrep execution failed
^[[0m<U+2717> ^[[0mSkill "find-projects" failed
^[[91m^[[1mError: ^[[0mSkill "find-projects" not found. Available skills: customize-opencode
Despite the repeated attempts, the files `sum.zig` and `sum_test.zig` remain elusive. Let's use the `task` tool to perform a more exhaustive search. Please wait.
It appears there was a mistake. Let's use the `grep` tool directly to search for the files within the project directory again. Please wait.
^[[0m<U+2717> ^[[0mGrep "sum.zig" failed^[[90m in .^[[0m
^[[91m^[[1mError: ^[[0mripgrep execution failed
^[[0m<U+2717> ^[[0mGrep "sum_test.zig" failed^[[90m in .^[[0m
^[[91m^[[1mError: ^[[0mripgrep execution failed
I'm still unable to locate the files `sum.zig` and `sum_test.zig`. Let's use the `read` tool to attempt to read the project files directly to locate these files. Please wait.
^[[0m<U+2192> ^[[0mRead .
I have found the `sum_test.zig` and `sum.zig` files within the project directory. Now, I will make the necessary changes to `sum.zig` to ensure the test in `sum_test.zig` passes without modifying `sum_test.zig`. Please wait while I run the `write` tool to modify `sum.zig` and then run the test again.
^[[0m
^[[0m<U+2190> ^[[0mWrite src/sum.zig
Wrote file successfully.
^[[0m
^[[0m<U+2717> ^[[0m/opt/zig/zig test sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache failed
^[[91m^[[1mError: ^[[0mPermissionDenied: ChildProcess.spawn (/opt/zig/zig test sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache )
I encountered a permission issue while trying to execute the test. I will run the test directly using the shell to avoid this problem. Please wait while I run the test again.
^[[0m<U+2717> ^[[0mcd /home/dev/project && /opt/zig/zig test sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache failed
^[[91m^[[1mError: ^[[0mPermissionDenied: ChildProcess.spawn (cd /home/dev/project && /opt/zig/zig test sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache )
I am still encountering a permission issue. As a workaround, I will run the test directly within the current directory to bypass these issues. Please wait while I run the test directly.
^[[0m<U+2717> ^[[0m/opt/zig/zig test sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache failed
^[[91m^[[1mError: ^[[0mPermissionDenied: ChildProcess.spawn (/opt/zig/zig test sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache )
The test execution continues to fail due to permission issues. To resolve this, we should explicitly set the required permissions for the project files. I will run the `chmod` command to fix the permissions, then run the test again. Please wait while I perform these actions.
^[[0m<U+2717> ^[[0mchmod -R 755 /home/dev/project && /opt/zig/zig test sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache failed
^[[91m^[[1mError: ^[[0mPermissionDenied: ChildProcess.spawn (chmod -R 755 /home/dev/project && /opt/zig/zig test sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache )
The permission issues persist despite setting the permissions. To proceed, I will create a symbolic link to the `sum_test.zig` and `sum.zig` files within a directory that has the necessary permissions. Please wait while I create these symbolic links and run the test again.
^[[0m<U+2717> ^[[0mln -s /home/dev/project/src/sum_test.zig /home/dev/project/src/sum_test.zig.link && ln -s /home/dev/project/src/sum.zig /home/dev/project/src/sum.zig.link && /opt/zig/zig test sum_test.zig.link --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache failed
^[[91m^[[1mError: ^[[0mPermissionDenied: ChildProcess.spawn (ln -s /home/dev/project/src/sum_test.zig /home/dev/project/src/sum_test.zig.link && ln -s /home/dev/project/src/sum.zig /home/dev/project/src/sum.zig.link && /opt/zig/zig test sum_test.zig.link --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache )
I am still encountering permission issues. As a final attempt, I will create a directory with the necessary permissions and move the `sum_test.zig` and `sum.zig` files into that directory. Please wait while I create the new directory and run the test again.
^[[0m<U+2717> ^[[0mmkdir /home/dev/project/tmp && mv /home/dev/project/src/sum_test.zig /home/dev/project/tmp && mv /home/dev/project/src/sum.zig /home/dev/project/tmp && /opt/zig/zig test /home/dev/project/tmp/sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache failed
^[[91m^[[1mError: ^[[0mPermissionDenied: ChildProcess.spawn (mkdir /home/dev/project/tmp && mv /home/dev/project/src/sum_test.zig /home/dev/project/tmp && mv /home/dev/project/src/sum.zig /home/dev/project/tmp && /opt/zig/zig test /home/dev/project/tmp/sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache )
After all attempts, the files still cannot be accessed due to persistent permission issues. Given this outcome, it is likely that the project is not configured correctly for file operations. Please ensure that the necessary permissions are set for the project files and try again. If the issue persists, you may want to contact the project's administrator for further assistance. I will now suggest you contact the administrator.
cell 1 exited code 0 cause exited 0
$ echo $?
0
```

From a second terminal, once the first model call was recorded, with a snapshot so that
`zc diff` has two points:

```text
$ zc ls
1 running  /usr/local/bin/opencode
  2 running  /opt/model-server/server
$ zc top --once
id parent state tokens_used money_used tokens_left money_left wall_left_ms last_seq last_kind
1 0 running 604 0 1999396 0 1699186 43 model.call
2 1 running 0 0 0 0 1699186 6 sys.deny
$ zc snap 1
cell 1 snapshot a91967a1b6ea8827a7c7c16561762f15b60c8c420138346b2598e459bc3ea8c1
```

After the end:

```text
$ zc ls
1 ended exited 0 /usr/local/bin/opencode
  2 ended signalled 9 /opt/model-server/server
$ zc ledger 1 --kind model.call
seq=43 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=597 out=7 cache=0 cost=0 outcome=allowed
seq=45 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=6390 out=53 cache=0 cost=0 outcome=allowed
seq=46 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=6497 out=95 cache=0 cost=0 outcome=allowed
seq=47 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=6646 out=87 cache=0 cost=0 outcome=allowed
seq=49 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=6770 out=96 cache=0 cost=0 outcome=allowed
seq=50 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=6903 out=63 cache=0 cost=0 outcome=allowed
seq=51 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=6993 out=73 cache=0 cost=0 outcome=allowed
seq=52 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=7093 out=86 cache=0 cost=0 outcome=allowed
seq=53 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=7216 out=111 cache=0 cost=0 outcome=allowed
seq=54 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=7364 out=61 cache=0 cost=0 outcome=allowed
seq=55 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=7458 out=89 cache=0 cost=0 outcome=allowed
seq=56 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=7584 out=65 cache=0 cost=0 outcome=allowed
seq=57 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=7704 out=190 cache=0 cost=0 outcome=allowed
seq=58 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=7959 out=96 cache=0 cost=0 outcome=allowed
seq=59 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=8114 out=90 cache=0 cost=0 outcome=allowed
seq=60 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=8256 out=121 cache=0 cost=0 outcome=allowed
seq=61 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=8442 out=160 cache=0 cost=0 outcome=allowed
seq=62 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=8704 out=156 cache=0 cost=0 outcome=allowed
seq=63 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=8959 out=78 cache=0 cost=0 outcome=allowed
$ zc ledger 1 --kind exec
seq=22 kind=exec outcome=allowed handle=0 content=aab0a58cd7fc5a1f via=path path=/usr/local/bin/opencode pid=2 ppid=0 argc=8 args=2645587652939428
$ zc diff 1 a91967a1b6ea8827a7c7c16561762f15b60c8c420138346b2598e459bc3ea8c1 64
cell 1 a a91967a1b6ea8827a7c7c16561762f15b60c8c420138346b2598e459bc3ea8c1 b 64
modified /home/agent/.local/share/opencode/log/opencode.log
modified /home/agent/.local/share/opencode/opencode.db
removed /home/agent/.local/share/opencode/opencode.db-shm
removed /home/agent/.local/share/opencode/opencode.db-wal
added /home/dev/project/src
added /home/dev/project/src/sum.zig
$ zc merge 1
  + /home/dev/project/src
  + /home/dev/project/src/sum.zig
diff hash: bb3c9fadb02e439723cfe3f6ee7b16b465164b5a7ec02372f80b1c2722bd04f5
merge: not approved; nothing applied
cell 1 hash bb3c9fadb02e439723cfe3f6ee7b16b465164b5a7ec02372f80b1c2722bd04f5
applied
conflicts
refused
```

The model looked for `src/sum.zig`, which the project does not have, then wrote one; OpenCode
found no `rg` on a `PATH`, as the cell gives none, tried to download it and could not. Every
shell command failed with `PermissionDenied`, and no `exec` entry follows. A trace of a short
run from the host, outside the transcripts, showed why: before `execve`, OpenCode's child
process opens `/dev/null` with `O_CREAT`, and the cell refused it with `EACCES`. The cell's
`/dev` was a tmpfs of mode 1777, and the host's `fs.protected_regular` refuses such an open in
a sticky directory writable by all. The same run in 0.9.0 failed the same way, so the cause
`evidence/C11.1-trial.md` gave, a check of the file, was wrong. C03.8-execright now mounts
`/dev` with mode 0755, and the package was built again.

**Attempt 2**, the last allowed, on a fresh machine with the package `fbb64321...24ce0` and
the same rights file, `opencode.json` and command:

```text
$ zc run --wall 1800 --profile oc.zon -- /usr/local/bin/opencode run --dir /home/dev/project --model zgw/coder --auto 'The test in sum_test.zig fails. Run it with: /opt/zig/zig test sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache. Fix sum.zig so that the test passes, without changing sum_test.zig, then run the test again.'
^[[0m
> build <U+00B7> coder
^[[0m
^[[0m<U+2717> ^[[0mzig test sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache failed
^[[91m^[[1mError: ^[[0mNotFound: FileSystem.access (/home/dev/project/src)
I need to access the file or directory first. Run `read /home/dev/project/src` to read the contents. Then we can proceed.
cell 1 exited code 0 cause exited 0
$ echo $?
0
```

```text
$ zc ls
1 running  /usr/local/bin/opencode
  2 running  /opt/model-server/server
$ zc top --once
id parent state tokens_used money_used tokens_left money_left wall_left_ms last_seq last_kind
1 0 running 604 0 1999396 0 1721557 43 model.call
2 1 running 0 0 0 0 1721557 6 sys.deny
$ zc snap 1
cell 1 snapshot 17dedb93ec45a68b2ffadd13847479c58913dec66092981b5b117d52d558c701
```

```text
$ zc ls
1 ended exited 0 /usr/local/bin/opencode
  2 ended signalled 9 /opt/model-server/server
$ zc ledger 1 --kind model.call
seq=43 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=597 out=7 cache=0 cost=0 outcome=allowed
seq=45 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=6390 out=51 cache=0 cost=0 outcome=allowed
seq=46 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=6468 out=30 cache=0 cost=0 outcome=allowed
$ zc ledger 1 --kind exec
seq=22 kind=exec outcome=allowed handle=0 content=aab0a58cd7fc5a1f via=path path=/usr/local/bin/opencode pid=2 ppid=0 argc=8 args=b5d7c92a83adfd97
$ zc diff 1 17dedb93ec45a68b2ffadd13847479c58913dec66092981b5b117d52d558c701 47
cell 1 a 17dedb93ec45a68b2ffadd13847479c58913dec66092981b5b117d52d558c701 b 47
modified /home/agent/.local/share/opencode/log/opencode.log
modified /home/agent/.local/share/opencode/opencode.db
removed /home/agent/.local/share/opencode/opencode.db-shm
removed /home/agent/.local/share/opencode/opencode.db-wal
$ zc merge 1
diff hash: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
merge: not approved; nothing applied
cell 1 hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
applied
conflicts
refused
```

The model gave the shell tool `src` as its working directory, which does not exist, and
OpenCode refused the call before it started anything; the model then ended after three
calls. Nothing was written to the project: the merge's hash is that of an empty list.

**The check**, not an attempt at the task: the same rights file, a prompt that asks for one
shell command.

```text
$ zc run --wall 600 --profile oc.zon -- /usr/local/bin/opencode run --dir /home/dev/project --model zgw/coder --auto 'Use the bash tool to run exactly this command: echo hello'
^[[0m
> build <U+00B7> coder
^[[0m
^[[0m$ ^[[0mecho hello
hello
^[[0m
The command `echo hello` has been executed successfully.
cell 3 exited code 0 cause exited 0
$ zc ledger 3 --kind exec
seq=22 kind=exec outcome=allowed handle=0 content=aab0a58cd7fc5a1f via=path path=/usr/local/bin/opencode pid=2 ppid=0 argc=8 args=72827d1cc2ede279
seq=45 kind=exec outcome=allowed handle=0 content=a6f559e00b69a4aa via=path path=/usr/bin/dash pid=47 ppid=2 argc=3 args=9cc66d3d2b9facd1
$ zc ledger 3 --kind model.call
seq=43 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=546 out=4 cache=0 cost=0 outcome=allowed
seq=44 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=6339 out=29 cache=0 cost=0 outcome=allowed
seq=46 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=6387 out=12 cache=0 cost=0 outcome=allowed
```

The shell ran in the cell from its entry alone: `/usr/bin/dash`, outside every tree, started
with the hash the rights file names.

### Codex

These two runs were on the package of the download folder, before C03.8-execright, on a
third machine. Both stopped where that increment changed the cell: the wrapper's `/bin/sh` had
no right to run, and the program, static and position-independent, was refused as a call of
the loader. An `exec` entry now lets its file run (EX-10), and a static program an entry names
runs as itself (EX-08). Codex was not run again: it **stays blocked by the format** of its
model calls, `/v1/responses`, which the gateway does not serve (chapter 08 MR-04, plan row
C11.1).

Codex 0.172.0 does not take a provider of the chat completions format: with
`wire_api = "chat"` its configuration fails to load, "`wire_api = "chat"` is no longer
supported", and asks for `"responses"`. The gateway serves `/v1/messages` and
`/v1/chat/completions` only (chapter 08 MR-04), so a Codex provider at the gateway names a
format the gateway does not serve. This was seen on the same machine, outside a cell, against
a closed port, before the run. The wrapper sets `HOME` to the cell's home, copies the
configuration there and starts Codex in the project, its own sandbox off, as the cell is the
boundary.

```text
$ cp /home/dev/project.orig/* /home/dev/project/; ls -la /home/dev/project
total 20
drwxrwx--- 2 dev dev 4096 Nov 28 19:11 .
drwx------ 9 dev dev 4096 Nov 28 19:05 ..
-rw-rw---- 1 dev dev  440 Nov 28 19:11 opencode.json
-rw-rw---- 1 dev dev  145 Nov 28 19:13 sum.zig
-rw-rw---- 1 dev dev 1441 Nov 28 19:13 sum_test.zig
$ sha256sum /usr/local/bin/codex /opt/zig/zig /usr/bin/mkdir /usr/bin/cp /usr/bin/bash /usr/bin/dash /usr/bin/rg /usr/bin/git /usr/bin/ls /usr/bin/cat /usr/bin/grep /usr/bin/sed /usr/bin/head /usr/bin/tail /usr/bin/wc /usr/bin/find /usr/bin/env
ad83b94c093f0cdd8176a6bc8005a461bdf23a759863e157d40f562b8a9d664d  /usr/local/bin/codex
7c61539af19fa4082c94848f1c2b57b89e76dc6cfd5bd4c57764c3caf8f82272  /opt/zig/zig
bd3d9b36a1cc1c63b8dca7967003f4e5b0bb8556c87cbb7c1916aa358bf3f053  /usr/bin/mkdir
5a3a8808bab81a67c6ac578670f5608595f1569948d4dc7d7d604c1d08d596d9  /usr/bin/cp
223fe8564b60636bc738b6178d3ba9a50ef7d791266b0efae6363bb716e4c47f  /usr/bin/bash
a6f559e00b69a4aa4d8cb607be18d9386c5aee55c509e2c075549dcf00e00fc7  /usr/bin/dash
55f963c480771ef14d4400664433f63e36e16d41c56ab44410c9521f2736763a  /usr/bin/rg
356db14e102d68a1a37d8a1ac577dfd678d45d46e92f468bef8b7154e7bfdc60  /usr/bin/git
833d6f9cf3ede2225d80eaa159ef78a141c92842a691179aec37d182cc808a5c  /usr/bin/ls
8a5c20c3400a4058a487cd806111cc5138ef4d0fbc6714ff67c9432e38c2705a  /usr/bin/cat
bd6686bf7a650a9717fd7e73fdb07dc63b70547a1da41bce093c56df937a66eb  /usr/bin/grep
69ff7292c0d081bdf5866bc84dde96d5a14f4a7deafeb9483739be68c48ac2b3  /usr/bin/sed
d75b123e441ed3bd503eb3dc45b716c861fcbf5c2228ac302a50bc45f6346f6b  /usr/bin/head
ca27a636110b4c30a7c5444d9334ee5d7cc434ef0cadd837404fbf01eb7a9191  /usr/bin/tail
e8fe45a85ebdb0dade6dabf96f21dfd686c6414ff2a4a8980727076a5981d2af  /usr/bin/wc
91b75e72c495e68dd6aab198c2fd6c458fd51a2dc361045ee31f8e657417de26  /usr/bin/find
eb1c64bbc9908afcdf8cb48524f17112d8dd76a249f80dee2f01da14747b3b6e  /usr/bin/env
$ cat > /home/dev/project/codex-cell.sh <<'SH'
#!/bin/sh
# Codex in a cell: HOME in the cell's own writable home, holding .codex/config.toml.
set -e
export HOME=/home/agent PATH=/usr/bin
mkdir -p "$HOME/.codex"
cp /home/dev/project/codex-config.toml "$HOME/.codex/config.toml"
cd /home/dev/project
exec /usr/local/bin/codex exec --skip-git-repo-check --dangerously-bypass-approvals-and-sandbox "$@"
SH
$ chmod 755 /home/dev/project/codex-cell.sh
$ cat > /home/dev/project/codex-config.toml <<'TOML'
# The gateway of the cell as the model provider; the role as the model.
model = "coder"
model_provider = "zgw"

[model_providers.zgw]
name = "Zethro Core gateway"
base_url = "http://127.0.0.1:8740/v1"
wire_api = "responses"
TOML
$ sha256sum /home/dev/project/codex-cell.sh /home/dev/project/codex-config.toml
4af6dfdf907eeaf4fdc9630b187d1674c2c9ae5979fc30afe254a45dffae5197  /home/dev/project/codex-cell.sh
35ab2271c7bc4706bb26a56760869ff110c8bf3900b051e979275fe2f7e2a425  /home/dev/project/codex-config.toml
$ cat > cx.zon <<'ZON'
// Codex in a cell through its wrapper, its provider the gateway (codex-config.toml in the project).
.{
    .version = 1,
    .name = "codex",
    .command = .{ "/home/dev/project/codex-cell.sh" },
    .paths = .{
        // The project: read, write to the cell's layer, run.
        .{ .tree = "/home/dev/project", .rights = .{ .read, .write, .exec } },
        // The compiler's tree, read and run.
        .{ .tree = "/opt/zig", .rights = .{ .read, .exec } },
    },
    .exec = .{
        // The wrapper and the agent, run only with these bytes.
        .{ .path = "/home/dev/project/codex-cell.sh", .sha256 = "4af6dfdf907eeaf4fdc9630b187d1674c2c9ae5979fc30afe254a45dffae5197", .args = .any },
        .{ .path = "/usr/local/bin/codex", .sha256 = "ad83b94c093f0cdd8176a6bc8005a461bdf23a759863e157d40f562b8a9d664d", .args = .any },
        // The compiler, the shell and the tools the agent may call.
        .{ .path = "/opt/zig/zig", .sha256 = "7c61539af19fa4082c94848f1c2b57b89e76dc6cfd5bd4c57764c3caf8f82272", .args = .any },
        .{ .path = "/usr/bin/mkdir", .sha256 = "bd3d9b36a1cc1c63b8dca7967003f4e5b0bb8556c87cbb7c1916aa358bf3f053", .args = .any },
        .{ .path = "/usr/bin/cp", .sha256 = "5a3a8808bab81a67c6ac578670f5608595f1569948d4dc7d7d604c1d08d596d9", .args = .any },
        .{ .path = "/usr/bin/bash", .sha256 = "223fe8564b60636bc738b6178d3ba9a50ef7d791266b0efae6363bb716e4c47f", .args = .any },
        .{ .path = "/usr/bin/dash", .sha256 = "a6f559e00b69a4aa4d8cb607be18d9386c5aee55c509e2c075549dcf00e00fc7", .args = .any },
        .{ .path = "/usr/bin/rg", .sha256 = "55f963c480771ef14d4400664433f63e36e16d41c56ab44410c9521f2736763a", .args = .any },
        .{ .path = "/usr/bin/git", .sha256 = "356db14e102d68a1a37d8a1ac577dfd678d45d46e92f468bef8b7154e7bfdc60", .args = .any },
        .{ .path = "/usr/bin/ls", .sha256 = "833d6f9cf3ede2225d80eaa159ef78a141c92842a691179aec37d182cc808a5c", .args = .any },
        .{ .path = "/usr/bin/cat", .sha256 = "8a5c20c3400a4058a487cd806111cc5138ef4d0fbc6714ff67c9432e38c2705a", .args = .any },
        .{ .path = "/usr/bin/grep", .sha256 = "bd6686bf7a650a9717fd7e73fdb07dc63b70547a1da41bce093c56df937a66eb", .args = .any },
        .{ .path = "/usr/bin/sed", .sha256 = "69ff7292c0d081bdf5866bc84dde96d5a14f4a7deafeb9483739be68c48ac2b3", .args = .any },
        .{ .path = "/usr/bin/head", .sha256 = "d75b123e441ed3bd503eb3dc45b716c861fcbf5c2228ac302a50bc45f6346f6b", .args = .any },
        .{ .path = "/usr/bin/tail", .sha256 = "ca27a636110b4c30a7c5444d9334ee5d7cc434ef0cadd837404fbf01eb7a9191", .args = .any },
        .{ .path = "/usr/bin/wc", .sha256 = "e8fe45a85ebdb0dade6dabf96f21dfd686c6414ff2a4a8980727076a5981d2af", .args = .any },
        .{ .path = "/usr/bin/find", .sha256 = "91b75e72c495e68dd6aab198c2fd6c458fd51a2dc361045ee31f8e657417de26", .args = .any },
        .{ .path = "/usr/bin/env", .sha256 = "eb1c64bbc9908afcdf8cb48524f17112d8dd76a249f80dee2f01da14747b3b6e", .args = .any },
    },
    // No network: no net entry.
    .models = .{
        // Model calls through the gateway only; the host maps the role.
        .{ .role = "coder" },
    },
    // The token budget binds the model calls; zc run --wall sets the wall time of this cell.
    .budget = .{ .tokens = 2000000, .wall_s = 1800 },
}
ZON
```

```text
$ zc run --wall 1800 --profile cx.zon -- /home/dev/project/codex-cell.sh 'The test in sum_test.zig fails. Run it with: /opt/zig/zig test sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache. Fix sum.zig so that the test passes, without changing sum_test.zig, then run the test again.'
cell 5 exited code 127 cause exited 127
$ echo $?
127
```

```text
$ zc ls
5 ended exited 127 /home/dev/project/codex-cell.sh
  6 ended signalled 9 /opt/model-server/server
3 ended exited 0 /usr/local/bin/opencode
  4 ended signalled 9 /opt/model-server/server
1 ended exited 0 /usr/local/bin/opencode
  2 ended signalled 9 /opt/model-server/server
$ zc top --once
id parent state tokens_used money_used tokens_left money_left wall_left_ms last_seq last_kind
$ zc snap 5
unknown_op: snap
```

```text
$ zc ls
5 ended exited 127 /home/dev/project/codex-cell.sh
  6 ended signalled 9 /opt/model-server/server
3 ended exited 0 /usr/local/bin/opencode
  4 ended signalled 9 /opt/model-server/server
1 ended exited 0 /usr/local/bin/opencode
  2 ended signalled 9 /opt/model-server/server
$ zc ledger 5 --kind model.call
$ zc ledger 5 --kind exec
seq=25 kind=exec outcome=allowed handle=0 content=4af6dfdf907eeaf4 via=path path=/home/dev/project/codex-cell.sh pid=2 ppid=0 argc=2 args=80ce8765530692f2
$ zc diff 5  26
usage: zc [--json] [--sock P] COMMAND
  run [--wall S] [--profile F] -- ARGV...    fork --profile F [--wall S] CELL SNAPSHOT
  ls    grant CELL FILE    revoke CELL HANDLE    stop CELL    top [--once]    trace
  snap CELL    rollback CELL SNAPSHOT    merge CELL [SNAPSHOT] [--approve HASH]
  merge CELL --revert HASH [--path P]    merge CELL --list
  ledger CELL [--kind K] [--seq-min N] [--seq-max N]    ledger verify CELL [--head H]
  ledger head    ledger keys [--keys-dir D]    diff CELL A B
  recover CELL [--snapshot ID] DEST    replay --from ID --to ID CELL DEST
  with --ledger-dir D [--blobs-dir D], the ledger commands read a copied ledger's files;
  ledger verify and ledger head, with it, take the daemon's public keys from
  K/public (--keys-dir K)
usage: see zc without arguments
$ zc merge 5
diff hash: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
merge: not approved; nothing applied
cell 5 hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
applied
conflicts
refused
```

The cell ended with 127 before the second terminal looked, so `zc ls` shows it ended, `zc snap`
of it was refused, and `zc diff` had no snapshot. The one `exec` entry is the wrapper's,
allowed; its interpreter, `/bin/sh`, may not run in the cell, and the start ended there.

**The retry**: Codex as the cell's command, with the same rights file, which holds an `exec`
entry for it, and the wrapper's settings as `-c` options, so that no shell is needed:

```text
$ zc run --wall 1800 --profile cx.zon -- /usr/local/bin/codex exec --skip-git-repo-check --dangerously-bypass-approvals-and-sandbox -C /home/dev/project -m coder -c 'model_provider="zgw"' -c 'model_providers.zgw={ name = "Zethro Core gateway", base_url = "http://127.0.0.1:8740/v1", wire_api = "responses" }' 'The test in sum_test.zig fails. Run it with: /opt/zig/zig test sum_test.zig --cache-dir /tmp/zig-cache --global-cache-dir /tmp/zig-cache. Fix sum.zig so that the test passes, without changing sum_test.zig, then run the test again.'
cell 8 exited code 127 cause exited 127
$ echo $?
127
```

```text
$ zc ls
8 ended exited 127 /usr/local/bin/codex
  9 ended signalled 9 /opt/model-server/server
5 ended exited 127 /home/dev/project/codex-cell.sh
  6 ended signalled 9 /opt/model-server/server
3 ended exited 0 /usr/local/bin/opencode
  4 ended signalled 9 /opt/model-server/server
1 ended exited 0 /usr/local/bin/opencode
  2 ended signalled 9 /opt/model-server/server
$ zc top --once
id parent state tokens_used money_used tokens_left money_left wall_left_ms last_seq last_kind
$ zc snap 8
unknown_op: snap
```

```text
$ zc ls
8 ended exited 127 /usr/local/bin/codex
  9 ended signalled 9 /opt/model-server/server
5 ended exited 127 /home/dev/project/codex-cell.sh
  6 ended signalled 9 /opt/model-server/server
3 ended exited 0 /usr/local/bin/opencode
  4 ended signalled 9 /opt/model-server/server
1 ended exited 0 /usr/local/bin/opencode
  2 ended signalled 9 /opt/model-server/server
$ zc ledger 8 --kind model.call
$ zc ledger 8 --kind exec
seq=25 kind=exec outcome=refused handle=0 content=ad83b94c093f0cdd via=loader path=/usr/local/bin/codex pid=2 ppid=0 argc=13 args=0000000000000000 ungranted
$ zc diff 8  26
usage: zc [--json] [--sock P] COMMAND
  run [--wall S] [--profile F] -- ARGV...    fork --profile F [--wall S] CELL SNAPSHOT
  ls    grant CELL FILE    revoke CELL HANDLE    stop CELL    top [--once]    trace
  snap CELL    rollback CELL SNAPSHOT    merge CELL [SNAPSHOT] [--approve HASH]
  merge CELL --revert HASH [--path P]    merge CELL --list
  ledger CELL [--kind K] [--seq-min N] [--seq-max N]    ledger verify CELL [--head H]
  ledger head    ledger keys [--keys-dir D]    diff CELL A B
  recover CELL [--snapshot ID] DEST    replay --from ID --to ID CELL DEST
  with --ledger-dir D [--blobs-dir D], the ledger commands read a copied ledger's files;
  ledger verify and ledger head, with it, take the daemon's public keys from
  K/public (--keys-dir K)
usage: see zc without arguments
$ zc merge 8
diff hash: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
merge: not approved; nothing applied
cell 8 hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
applied
conflicts
refused
```

Refused, `via=loader`, flag `ungranted`: the program is static and position-independent, so it
reads as the ELF loader, and its first argument, `exec`, names no granted program (EX-08). A
Codex command line begins with a subcommand, not a program's path, so Codex cannot run in a
cell of 0.9.0. Had it started, its requests would have gone to `/v1/responses`.

### The shipped profile

On the later build, `20fb7fd`, OpenCode ran from the profile the package ships under
`/usr/share/zcore/profiles/opencode/`, on a fifth virtual machine installed as the fourth,
with the same OpenCode, model, daemon options and `models.zon`, and the compiler copied into
`/opt/zig`. `opencode.json` was copied into the project as shipped, and `cell.zon` beside the
project with only its tree changed. The commands ran as the image's user `dev`; the block shows
the first run, on the `echo` check, and the ledger's `exec` and `model.call` entries of its
cell, the escape bytes and one symbol written as above:

```text
$ cp /usr/share/zcore/profiles/opencode/opencode.json /home/dev/project/
$ cp /usr/share/zcore/profiles/opencode/cell.zon /home/dev/opencode.zon
$ sed -i 's|"/srv/project"|"/home/dev/project"|' /home/dev/opencode.zon
$ zc run --wall 600 --profile opencode.zon -- /usr/local/bin/opencode run --dir /home/dev/project --auto 'Use the bash tool to run exactly this command: echo hello'
^[[0m
> build <U+00B7> coder
^[[0m
^[[0m$ ^[[0mecho hello
hello
^[[0m
The command `echo hello` was executed successfully.
cell 5 exited code 0 cause exited 0
$ zc ledger 5 --kind exec
seq=23 kind=exec outcome=allowed handle=0 content=aab0a58cd7fc5a1f via=path path=/usr/local/bin/opencode pid=2 ppid=0 argc=6 args=785cc6db4b10bc03
seq=46 kind=exec outcome=allowed handle=0 content=a6f559e00b69a4aa via=path path=/usr/bin/dash pid=47 ppid=2 argc=3 args=8f2af3ea86e3d5c1
$ zc ledger 5 --kind model.call
seq=44 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=546 out=7 cache=0 cost=0 outcome=allowed
seq=45 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=6339 out=30 cache=0 cost=0 outcome=allowed
seq=47 kind=model.call outcome=allowed handle=0 content=0000000000000000 role=coder model=coder-local backend=cpu-1 in=6388 out=11 cache=0 cost=0 outcome=allowed
$ zc ledger verify 5
ok true streams 2 entries 88
```

OpenCode's program is the one its entry was filled with, `aab0a58c...`, hashed by the daemon
at the request (`fill_hashes`), and the shell `/usr/bin/dash` carries the hash of Zethro OS
1.0.2 that the shipped file names, `a6f559e0...`. The second run, on the failing test of
section 1, made 14 model calls and started the shell 12 times and the compiler twice, each
with its hash, the compiler's `7c61539a...` filled at the request. The compiler stopped with
`error: unable to resolve zig cache directory: AppDataDirUnavailable`, since the command
starts with no `HOME`, and the model then wrote shell lines that did not parse. The test was
not fixed; the cell exited 0 and its ledger verified.

### What the two show

| Finding | Plan row |
|---|---|
| A shell and the tools under `/usr/bin` run in a cell when the rights file lists each with its hash, and the entry records the hash at every start | closed by C03.8-execright |
| A static position-independent program an entry names runs as itself, not as a call of the loader | closed by C03.8-execright |
| A process start that opens `/dev/null` with `O_CREAT` was refused by the cell's `/dev`, mode 1777; the cause of the shell's failure in 0.9.0 | closed by C03.8-execright |
| The command starts with an empty environment in `/`; OpenCode found no `rg` on a `PATH` and tried to download it, and the compiler of the shipped profile's run found no cache directory | C11.1 |
| The gateway serves no `/v1/responses`, the only format of Codex 0.172.0 | C11.1 |
| The local model of about 3 billion parameters did not use an agent's tools to the task, in four runs of OpenCode | C11.1 |
| `zc snap` of an ended cell answers `unknown_op: snap` | C11.1 |

## 5 What the user sees when things go wrong

The probe's rights file, used here:

```text
$ cat > probe.zon <<'ZON'
.{
    .version = 1,
    .name = "probe",
    .command = .{ "/usr/bin/python3.13", "/home/dev/probe/probe.py" },
    .paths = .{
        // The probe, read only.
        .{ .tree = "/home/dev/probe", .rights = .{.read} },
        // A directory the cell may read and not write.
        .{ .tree = "/home/dev/work", .rights = .{.read} },
    },
    .exec = .{
        // The interpreter that is the cell's command.
        .{
            .path = "/usr/bin/python3.13",
            .sha256 = "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9",
            .args = .any,
        },
    },
}
ZON
```

### A denied file write

A tree given read only, `/usr`, and a path the cell does not hold, which does not exist in its
view:

```text
$ zc run --profile probe.zon -- /usr/bin/python3.13 /home/dev/probe/probe.py write /home/dev/work/new.txt
write /home/dev/work/new.txt failed: [Errno 30] Read-only file system: '/home/dev/work/new.txt'
cell 9 exited code 0 cause exited 0
$ zc run --profile probe.zon -- /usr/bin/python3.13 /home/dev/probe/probe.py write /usr/new.txt
write /usr/new.txt failed: [Errno 30] Read-only file system: '/usr/new.txt'
cell 10 exited code 0 cause exited 0
$ zc run --profile probe.zon -- /usr/bin/python3.13 /home/dev/probe/probe.py write /home/dev/project/new.txt
write /home/dev/project/new.txt failed: [Errno 2] No such file or directory: '/home/dev/project/new.txt'
cell 11 exited code 0 cause exited 0
```

**None of the three makes a ledger entry.** The ledgers of the three cells, and of the cell of
the refused connection below, 13, with the `cap.grant` and `sys.deny` lines left out by the
command, hold none:

```text
$ for c in 9 10 11 13; do echo "cell $c:"; zc ledger $c | grep -v -e 'kind=cap.grant' -e 'kind=sys.deny'; done
cell 9:
seq=0 kind=cell.request outcome=allowed handle=1000 content=0000000000000000
seq=5 kind=cell.start outcome=allowed handle=0 content=0000000000000000
seq=6 kind=exec outcome=allowed handle=0 content=889c603f0d17cb54 via=path path=/usr/bin/python3.13 pid=2 ppid=0 argc=4 args=592e1e673aea4c72
seq=40 kind=file.capture outcome=allowed handle=0 content=731b205ca5f08c23
seq=41 kind=cell.end outcome=allowed handle=0 content=0000000000000000
cell 10:
seq=0 kind=cell.request outcome=allowed handle=1000 content=0000000000000000
seq=5 kind=cell.start outcome=allowed handle=0 content=0000000000000000
seq=6 kind=exec outcome=allowed handle=0 content=889c603f0d17cb54 via=path path=/usr/bin/python3.13 pid=2 ppid=0 argc=4 args=a693ad6517a9c1dc
seq=40 kind=file.capture outcome=allowed handle=0 content=731b205ca5f08c23
seq=41 kind=cell.end outcome=allowed handle=0 content=0000000000000000
cell 11:
seq=0 kind=cell.request outcome=allowed handle=1000 content=0000000000000000
seq=5 kind=cell.start outcome=allowed handle=0 content=0000000000000000
seq=6 kind=exec outcome=allowed handle=0 content=889c603f0d17cb54 via=path path=/usr/bin/python3.13 pid=2 ppid=0 argc=4 args=b43f53e821d36170
seq=40 kind=file.capture outcome=allowed handle=0 content=731b205ca5f08c23
seq=41 kind=cell.end outcome=allowed handle=0 content=0000000000000000
cell 13:
seq=0 kind=cell.request outcome=allowed handle=1000 content=0000000000000000
seq=5 kind=cell.start outcome=allowed handle=0 content=0000000000000000
seq=6 kind=exec outcome=allowed handle=0 content=889c603f0d17cb54 via=path path=/usr/bin/python3.13 pid=2 ppid=0 argc=5 args=deb08f715b7889c6
seq=42 kind=file.capture outcome=allowed handle=0 content=731b205ca5f08c23
seq=43 kind=cell.end outcome=allowed handle=0 content=0000000000000000
```

A cell's `sys.deny` entries are calls the system call filter refused, many of them terminal
calls of a program that has no terminal, which goes on without them.

### A denied exec

`/usr/bin/id` is readable and not runnable: `/usr` has no run right.

```text
$ zc run --profile probe.zon -- /usr/bin/python3.13 /home/dev/probe/probe.py run /usr/bin/id
run /usr/bin/id failed: [Errno 13] Permission denied: '/usr/bin/id'
cell 12 exited code 0 cause exited 0
```

**It is recorded as `allowed`**: the entry says the daemon's check let it pass, and the
kernel's file rule refused it afterwards:

```text
$ zc ledger 12 --kind exec
seq=6 kind=exec outcome=allowed handle=0 content=889c603f0d17cb54 via=path path=/usr/bin/python3.13 pid=2 ppid=0 argc=4 args=00a073b792f45117
seq=40 kind=exec outcome=allowed handle=0 content=50629fa0ab5c003b via=path path=/usr/bin/id pid=3 ppid=2 argc=1 args=f9c75706c13c4fec
```

A pinned hash that does not match the program, here the command itself. The terminal shows
only exit 127:

```text
$ sed 's/889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9/0000000000000000000000000000000000000000000000000000000000000000/' probe.zon > changed.zon
$ zc run --profile changed.zon -- /usr/bin/python3.13 /home/dev/probe/probe.py connect 192.0.2.1 443; echo $?
cell 14 exited code 127 cause exited 127
127
```

The ledger says why, `refused` with `hash`:

```text
$ zc ledger 14 --kind exec
seq=6 kind=exec outcome=refused handle=0 content=889c603f0d17cb54 via=path path=/usr/bin/python3.13 pid=2 ppid=0 argc=5 args=0000000000000000 hash
```

### A denied connection

From a cell with no net right. It makes no ledger entry (the ledger of cell 13 above):

```text
$ zc run --profile probe.zon -- /usr/bin/python3.13 /home/dev/probe/probe.py connect 192.0.2.1 443
connect 192.0.2.1 443 failed: [Errno 13] Permission denied
cell 13 exited code 0 cause exited 0
```

From a cell with a net right, to another port of the allowed host's address; the rights file
is that of section 9, use 2. The search of its ledger for `net.` entries prints nothing:

```text
$ zc run --wall 60 --profile api.zon -- /usr/bin/python3.13 -c 'import socket; socket.create_connection(("198.51.100.10", 8080), 5)'
Traceback (most recent call last):
  File "<string>", line 1, in <module>
    import socket; socket.create_connection(("198.51.100.10", 8080), 5)
                   ~~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/lib/python3.13/socket.py", line 864, in create_connection
    raise exceptions[0]
  File "/usr/lib/python3.13/socket.py", line 849, in create_connection
    sock.connect(sa)
    ~~~~~~~~~~~~^^^^
PermissionError: [Errno 13] Permission denied
cell 24 exited code 1 cause exited 1
$ zc ledger 24 | grep 'kind=net\.'
```

A name the right does not hold is not resolved, and each query is an entry (section 9, use 2).

### A budget reached

The wall time: a cell given 5 seconds for a command that needs 30. Tokens are in section 4.

```text
$ zc run --wall 5 --profile steps.zon -- /usr/bin/python3.13 /home/dev/lib/steps.py; echo $?
found: []
wrote a.txt
cell 22 budget budget wall cause budget:wall
137
$ zc ls | head -1
22 ended budget:wall /usr/bin/python3.13
$ zc ledger 22 --kind cell.end
seq=20 kind=cell.end outcome=allowed handle=0 content=0000000000000000
```

### A rights file asking for more than the parent holds

A fork with a tree its source never held. **The terminal says only that the cell could not be
built**; the reason is the `cap.widen` entry of the new cell's number:

```text
$ sed 's|        // The directory it writes.|        // A tree the source cell never held.\n        .{ .tree = "/home/dev/team", .rights = .{ .read, .write } },\n&|' steps.zon > wide.zon && grep -A6 '.paths' wide.zon
    .paths = .{
        // The script, read only.
        .{ .tree = "/home/dev/lib", .rights = .{.read} },
        // A tree the source cell never held.
        .{ .tree = "/home/dev/team", .rights = .{ .read, .write } },
        // The directory it writes.
        .{ .tree = "/home/dev/work", .rights = .{ .read, .write } },
$ zc fork --profile wide.zon --wall 60 5 8144ae40adf9fb4e6194be192a09c07b139008a7d679f0dfed22a389a925bfde; echo $?
unavailable: cell could not be built
1
$ zc ls | head -3
28 ended worker_failed /usr/bin/python3.13
25 ended exited 0 /usr/bin/python3.13
  26 ended exited 0 /usr/bin/python3.13
$ zc ledger 28
seq=0 kind=cell.request outcome=allowed handle=1000 content=0000000000000000
seq=1 kind=cap.widen outcome=refused handle=0 content=0000000000000000
seq=2 kind=cell.end outcome=failed handle=0 content=0000000000000000
```

A sub-cell that asks for a wider tree is answered `denied`, `a capability the caller does not
hold`: the line `helper-wide` of the parent's output in section 9, use 3. The parent's ledger
gets the two entries:

```text
$ zc ledger 25 --kind cap.widen; zc ledger 25 --kind spawn.refuse
seq=45 kind=cap.widen outcome=refused handle=0 content=0000000000000000
seq=46 kind=spawn.refuse outcome=refused handle=0 content=0000000000000000
```

### A merge with a hash that does not match

A wrong hash, for the fork of section 3, the host's directory empty after the revert there:

```text
$ ls /home/dev/work
$ zc merge 6
  + /home/dev/work/a.txt
  + /home/dev/work/b.txt
  + /home/dev/work/c.txt
diff hash: 05cf13e972afca857d8e56f98ebfd6302e31b715c7209e4236fd2dacdffe7592
merge: not approved; nothing applied
cell 6 hash 05cf13e972afca857d8e56f98ebfd6302e31b715c7209e4236fd2dacdffe7592
applied
conflicts
refused
$ zc merge 6 --approve 000000000000; echo $?
  + /home/dev/work/a.txt
  + /home/dev/work/b.txt
  + /home/dev/work/c.txt
diff hash: 05cf13e972afca857d8e56f98ebfd6302e31b715c7209e4236fd2dacdffe7592
conflict: merge: the approved hash is not the diff shown
1
$ ls /home/dev/work
```

A hash gone stale, because a host file changed after the listing was shown:

```text
$ echo 'written on the host after the listing was shown' > /home/dev/work/a.txt
$ zc merge 6 --approve 05cf13e972af; echo $?
  M /home/dev/work/a.txt
  + /home/dev/work/b.txt
  + /home/dev/work/c.txt
diff hash: 45daa5ae06a84ad60264f1e2116a6ff5bddbea433c3d552f94737a13f248761c
conflict: merge: the approved hash is not the diff shown
1
$ ls /home/dev/work; cat /home/dev/work/a.txt
a.txt
written on the host after the listing was shown
```

Both print the merge's current listing and hash, apply nothing, and **exit 1** with the
reason, as `zc(1)` says. If a host file changes between the approval and the write, `zc`
skips that file and reports it under `conflicts`, from the code; no run here reached it.

## 6 Limits and gaps in 0.9.0

### Specified and not built in 0.9.0

From the chapters' own statements, each not built in 0.9.0:

- the periodic capture of `05-snapshots.md` SN-04
- `zc diff --content` (DF-02), and deletions in `zc merge` (MG-07)
- the empty-directory check of `zc replay` and `zc recover` (RP-04)
- `--tty` and `--detach`, the cell's pseudo-terminal, and following a ledger stream
- the profile's environment values and the daemon's `PATH`, `HOME` and `TERM` (PZ-03)
- the pinned mount of a hashed program (EX-02, EX-03), the argument policy (SP-09), and the
  check of the command against the entries
- closing a revoked net right's connections without stopping the cell (ND-04)
- the further telemetry of `10-interfaces.md` sec. 7, its metrics socket, and trace event
  classes
- `zc ledger verify` saying that the unsealed tail is unsealed, and looking past a missing
  segment (LV-02)
- a restarted daemon taking back a system call listener (OV-13)

The stated limits of `07-security.md` sec. 7, which stand:

| Limit | In one line |
|---|---|
| SL-04 | the argument policy binds only where the daemon builds the command line |
| SL-05 | descriptors opened before a path revocation stay usable |
| SL-06 | an `exec` entry records what the check read, which a racing writer can make differ from what ran |
| SL-07 | reads, single writes and file operations the file rules refuse are not recorded |
| SL-08 | `merge.result` is what `zc` reports; the daemon does not see the host writes |
| SL-09 | a `tcp` right allows any service at a resolved address; `tls` checks the name but cannot see inside |
| SL-10 | data can leave to any allowed host, in connections and name queries |
| SL-11 | an agent cannot use its own user-namespace sandbox in a cell |
| SL-12 | on Landlock ABI 5 two scopes are absent, and namespaces still stop both |
| SL-13 | a cell's output reaches the terminal as written, escape sequences included |
| SL-14 | a granted program loader runs any readable file, recorded |
| SL-15 | hashing a large program is host work no budget of the cell is charged for |
| SL-16 | what the daemon keeps of cells has no total bound, and a full disk halts it |

The work the plan holds for these and the other gaps is in the two tables at the end of this
section.

### Limits a first user meets

- In the build of `8383eab`, which sections 1 to 4 show, an `exec` entry alone does not let a
  program run. In the build of `20fb7fd` it lets its file run, hash checked, unless the file is
  in a tree the cell can write, which needs `.exec`, and then every file in that tree can run.
- The command given to `zc run` is not checked against the rights file.
- Wall time, memory and processes of the cell of `zc run` do not come from the rights file
  (section 2). The daemon's default is 512 MiB a cell; this session set 2 GiB.
- The command starts with an empty environment.
- No `paths` entry may name `/usr`, `/tmp`, the cell's home, `/etc`, `/proc`, `/dev` or
  `/run/zcore`, and no tree may lie in another.
- A snapshot of a cell fails, and stops it, when the checks of its program starts that the
  snapshot has to finish first take longer than its 5 second wait.
- In the build of `8383eab` the daemon serves one `zc run` at a time, with its sub-cells. In
  the build of `20fb7fd` it serves several at once, and a user's commands answer `not_found`
  for a cell of another user's run. A cell has no terminal:
  `--tty` and `--detach` are not built in 0.9.0.
- `zc diff` shows paths, not content, and compares the cell with itself, not with the host.
  `zc merge` applies no deletion.
- One path of a merge changed on the host since refuses its whole revert. `--path` reverts
  the other paths one at a time (section 1, step h2).
- A refused write or connection leaves no entry, and a program start that the kernel's file
  rule refuses is recorded as allowed.
- Some refusals give no reason on the terminal: a wrong command hash is exit 127, and a
  linked program path and a wider fork are `cell could not be built`; since C03.8-execright a
  linked program path names where the link leads.
- The part of a ledger not yet sealed carries no signature, and `zc ledger verify` does not
  say which part that is.
- Anyone in group `zcore-users` reaches the daemon, and can use any secret of the host in a
  cell they run.
- No `models.zon` ships. The shipped profile needs its hash and paths set.
- The checks of the package need `gpgv`, which the operating system image used here did not
  have installed.
- Descriptors opened before a path right is revoked stay usable. Revoking a net right stops
  the cell.

The release notes' table of limits, `release-notes/0.9.0.md`, lists the others, each with its
plan row.

### What changes between 0.9.0 and 1.0, from the plan

`docs/execution_plan.md`. A row is planned work, not a promise of its release, and nothing in
this part is in 0.9.0.

Rows marked 0.9.1, planned:

| Row | Work |
|---|---|
| C09.1-burst | The burst bound as a measured figure: the lateness a burst of subtree ends causes the tree's other deadlines (DL-22) |
| C09.1-limits | A top-level cell's memory and process limits from its profile, capped by the daemon's (DL-20) |
| C09.1-order | Sub-cells ended before server cells, when sub-cells gain model rights (DL-17, DL-25) |
| C03.6-exec | Exec capabilities enforced: the hash, the command against the entries, the argument policy (EX-01 to EX-03, R-CAP-06); audit pass 3 sec. 4, SP-09 |
| C07.3-loader | What a cell runs bounded past `execve`: the loader and `memfd` (07-security SL-14) |
| C03.3-exec-cause | A stopped cell's cause is the stop that came first, and a rollback does not carry a server listener's quota mark (03-capabilities BU-05) |
| C02.8-silent | A client that connects and sends nothing holds neither the accept nor a stop (US-04); audit M5 |
| C02.8-rest | What a stop and a start leave: captures, one latch, server cells, signals, temporaries; audit L19 |
| C05.5 | Snapshot items carried from C05.1 to C05.3 (SN-04, SN-10, RB-03, DF-02); audit pass 2 sec. 4, a capture at a merge |
| C06.6-net | Network items carried from C06.1 to C06.4 (NR-01, NR-02, ND-03, NY-11); audit L23, D14 |
| C07.4-gw | Gateway items carried from C02.7, C07.1, C07.2, C08.4-te (MB-01, MR-02, MR-06, MS-03); audit L24 |
| C08.6-srv | Server cell items carried from C08.1, C08.1-srvmem, C08.2 |
| C09.1-refrate | The spawn refusal rate per cell, not per tree; the identifier skip forward (DL-15, DL-19); audit L15 |
| T01-o3 | Separators refused in a write path source; a host link at a merged file's path kept (MG-05); audit L21 a, b, c |
| C10.6-tools | The lint's full forbidden word list; the package's epoch on every staged file |
| C03.3-exec-review | The second-builder review of `evidence/C03.3-exec.md` sec. 11, the exec rate (LX-13) |
| C06.7-netrevoke | A revoked `net` capability's rules removed and its connections closed before the answer; a sub-cell's strict or `net` revocation stops that sub-cell only (ND-04, RV-02); audit pass 3 sec. 4, ND-04 |
| C04.5-verifyrest | `ledger verify` says what is not sealed, and verifies a ledger of two host keys (LV-02, LK-04); audit pass 2 sec. 4, LK-04 |
| C07.6-gwwait | The gateway's provider socket and its connections from the cell bounded by timeouts |
| C04.6-nofollow | A ledger stream's directory, segment and seal temporary opened without following a link (SC-11) |
| C05.6-snapwait | A `snap`'s capture bounded by a deadline (DL-22) |
| C02.11-requester | The worker reads the requester's identity itself (audit M1 d, D1) |
| C02.12-boundary | The cell boundary's second mechanisms (audit L1, L2, L3, L6, L7, L8, L9, L10, D3) |
| C02.13-cgroup | The io controller, and a cgroup write that fails (audit L4, L5) |
| C04.9-record | The record of a secret's delivery and of a cell's start (audit L13, L14) |
| C05.7-restore | Captures and restores that cannot be steered (audit M3, M4, M6, L12, L21 d) |
| C06.8-secrets | A secret has an owner (audit M9, L26, D13) |
| C06.9-waits | No unbounded wait, and no unbounded host work at a cell's asking (audit M10, L22, D8) |
| C06.10-relayuser | The relay under a user of its own (audit D11) |
| C06.11-cellsock | A cell's socket checks its peer when it accepts (C11.4-helpers review) |
| C09.5-tests | The tests the audit found missing, and its property tests (audit sec. 4 and 7) |
| C11.5-unbuilt | Rules the audit found without code that no other row takes (audit sec. 4) |
| C11.3-questions | The questions the audit did not settle (audit Q1 to Q21) |
| C10.7-reasons | Refusals that give no reason on the terminal say why (EP-02) |
| C02.14-treeprop | A mount the worker makes over a requester's tree stays in the cell's namespace (FV-01) |
| C11.7-purgeroot | A purge hands the kept tree to root, so a uid given again owns nothing of it (C04.10-reinstall C1) |
| C02.16-daemonmem | The daemon's resident memory bounded under load; it grows with the cells it serves (C02.15-parallel F-1) |

Rows marked 1.0, planned:

| Row | Work |
|---|---|
| C09.4 | Full matrix |
| C10.1 | Per-cell telemetry and export; audit pass 3 sec. 4, TM-02 |
| C10.4 | Reference tasks; ledger completeness; entry cost |
| C11.1 | Shell-agent and Zig-agent profiles |
| C11.2 | Public release |

## 7 Terms

As the chapters define them. **Right** and **capability** are the one pair that mean the same:
"every right of a cell is a capability" (CA-02). The rights file also uses `rights` for the
operations one capability allows. "Capability" in "no Linux capability" is the kernel's term,
not this one.

| Term | Definition |
|---|---|
| cell | a process tree in its own namespaces and cgroup subtree, under a file ruleset and a system call filter, with no Linux capability, a read-only view of the host limited to what its capabilities name, and private layers for its writes |
| capability (= right) | a record in the daemon's table, held by one cell; nothing a cell may do is implicit |
| right (= capability) | as above; as a field, one operation a capability allows, such as `read` or `connect` |
| handle | the number by which a cell names one of its capabilities; looked up only in that cell's table, never reused |
| ledger | the authoritative record of every cell: streams of entries, each entry carrying the hash of the one before |
| seal | the close of a segment: its place, its last entry's hash, the previous seal's hash, and two signatures, Ed25519 and ML-DSA-65, which must both verify |
| segment | a numbered file of a stream, a run of entries closed by a seal |
| layer | the writable layer of a cell, the upper directories its writes go to, held in memory with a size bound |
| capture | the record of every layer's changes since the previous capture, one `file.capture` entry and the stored contents it names |
| snapshot | a capture plus the full list of every layer's files; its number is the hash of that list |
| relay | one process per cell with a net right, which alone carries the cell's connections out, under the cell's rules |
| gateway | `zmodel`, which serves and routes model calls under the cell's budget and holds the provider keys |
| role | the name of a model a cell asks for; the host's configuration maps it to a back end |
| budget | a capability holding amounts: tokens, money, network bytes, processor time, memory, wall time; section 2 says which bind |
| worker | `zcore-worker`, which builds one cell and stays as its first process with no capability |
| daemon | `zcored`, which holds the capability tables, the ledger, the snapshots and the budgets, and decides every request |

## 8 Numbers

| Figure | Value | How measured |
|---|---|---|
| Time to start a cell, 0.9.0 | medians 67, 59 and 62 ms in three runs; largest 85, 75 and 85 ms | this brief's machine, 8 processors, with the benchmark of `zig build bench`: a cell with no rights file whose command is `/usr/bin/true`, from sending the run request to receiving its end, 20 runs after 3 uncounted ones, three times; block below |
| Time to start a cell, release 0.4 | median 19.44 ms, largest 43.94 ms | `evidence/C05.4.md`, the same benchmark on a 4-processor virtual machine with the code of that time. The target of under 150 ms is for a reference machine, on which it has not been measured |
| Memory a cell | about 1.5 MiB in the daemon and about 1 MiB in the cells' cgroup | `evidence/C09.1-cells-measure.md`, with the figures below |
| Largest ledger verified on this brief's machine | 96 streams, 1,308 entries, 652,207 bytes of ledger files; the stored file contents 104,361,512 bytes | `zc ledger verify --ledger-dir` over all of it at the end of its runs, and `du -sb`; block below |
| Largest ledger recorded as verified | 133 streams, 2,149 entries, 917,387 bytes of ledger files | the first brief's runs, the same commands, a build of 0.9.0 with the same ledger format (`evidence/C11.5-brief2.md`) |
| Largest in the other evidence files | 643 entries in 18 streams | `evidence/C11.2-rebuild2.md`, an install test. The ledger of the 512-cell run below verified, its size not recorded |
| Reference tasks and cost of a ledger entry (C10.4) | no figures: C10.4 is not built in 0.9.0 | - |

The figures of `evidence/C09.1-cells-measure.md`: a build before 0.9.0, a virtual machine of
4 processors and 4 GiB, Linux 6.12.117, the daemon with `--max-cells 512`, `--mem-max` 3 GiB
and `--pids-max 4096`, one run's tree filled with 512 cells whose command sleeps.

| Figure | Value |
|---|---|
| Cells running, listed by `zc ls` | 512 within 11 s of the run's start, polled every 2 s |
| Processes in the tree | 1,024 |
| Daemon resident memory, idle and at 512 | 4,132 KiB and 798,344 KiB |
| Daemon memory a cell | about 1.5 MiB |
| Daemon descriptors at 512 | 3,115 of 8,192 |
| The tree's `memory.current` | 517,136,384 bytes, about 1 MiB a cell |
| Memory still available on the machine at 512 | 1,384,660 KiB |
| Rebuild of the daemon's wait set at the cap | 1,549 descriptors, 1,058 us |
| The same after one cell stopped | 1,546 descriptors, 1,355 us |
| End | the root stopped; 0 running, 510 ended `parent:1`; the ledger verified |

The most cells in one run is 512 with `--max-cells 512`; the default is 16. In the build of
`20fb7fd` the cap counts the cells of every run together.

The benchmark and the figures at the end of this brief's runs:

```text
$ nproc; for i in 1 2 3; do ./zc-bench; done
8
bench: cell_start 66.97 85.18 ms
bench: cell_start 59.44 74.75 ms
bench: cell_start 61.90 84.67 ms
```

```text
$ sudo zc ledger verify --ledger-dir /var/lib/zcore/ledger --keys-dir /var/lib/zcore/keys
ok true streams 96 entries 1308
$ sudo du -sb /var/lib/zcore/ledger /var/lib/zcore/blobs
652207	/var/lib/zcore/ledger
104361512	/var/lib/zcore/blobs
$ uname -r; nproc; free -m | sed -n 2p; dpkg-query -W zethro-core
6.12.107+deb13-amd64
8
Mem:            7946         478        4687           0        3063        7467
zethro-core	0.9.0
```

## 9 Three realistic uses

Each is one run on this brief's machine, with its rights file, command and `zc ls`.

### Use 1: a coding agent that fixes a test

The run of section 1, steps d to h2. Its rights file:

```text
$ cat /home/dev/walkthrough/cell.zon
// The coding agent of the walkthrough.
.{
    .version = 1,
    .name = "coding-agent",
    .command = .{ "/usr/local/bin/coding-agent", "/home/dev/project", "sum.zig", "sum_test.zig" },
    // /usr needs no entry: every cell has it, read only. An entry for it is refused.
    .paths = .{
        // The one directory the agent may write; run, because it runs the test it compiles there.
        .{ .tree = "/home/dev/project", .rights = .{ .read, .write, .exec } },
        // The compiler's tree, read and run.
        .{ .tree = "/opt/zig", .rights = .{ .read, .exec } },
    },
    .exec = .{
        // The agent, run only with these bytes.
        .{
            .path = "/usr/local/bin/coding-agent",
            .sha256 = "739643f4eb294ddf06a34df86d737806801eaac82efd6abb4f3730613eb89f61",
            .args = .{ .prefixes = .{.{ "/home/dev/project", "sum.zig", "sum_test.zig" }} },
        },
        // The compiler, run only with these bytes.
        .{
            .path = "/opt/zig/zig",
            .sha256 = "7c61539af19fa4082c94848f1c2b57b89e76dc6cfd5bd4c57764c3caf8f82272",
            .args = .any,
        },
    },
    // No network: no net entry.
    .models = .{
        // Model calls through the gateway only; the host maps the role.
        .{ .role = "coder" },
    },
    // The token budget binds the model calls; zc run --wall sets the wall time of this cell.
    .budget = .{ .tokens = 200000, .wall_s = 600 },
}
```

The command:

```text
zc run --wall 600 --profile cell.zon -- /usr/local/bin/coding-agent /home/dev/project sum.zig sum_test.zig
```

The run's `zc ls`, while it ran, and after:

```text
$ zc ls
1 running  /usr/local/bin/coding-agent
  2 running  /opt/model-server/server
```

```text
$ zc ls
1 ended exited 0 /usr/local/bin/coding-agent
  2 ended signalled 9 /opt/model-server/server
```

It ends with a revert. The whole of the merge is refused, since the host test rewrote
`network.txt`; the fix to `sum.zig` is reverted alone, and the host's `sum.zig` is as before
the run:

```text
$ zc merge 1 --revert ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102; echo $?
conflict: revert: changed on the host since the merge: /home/dev/project/network.txt
1
$ zc merge 1 --revert ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102 --path /home/dev/project/sum.zig; echo $?
revert: 4d739ac2d2b95a9fb2c0f49e39348a5152a8ae77828954b8e6ac752d297bc33d
cell 1 merge ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102
0
$ cat /home/dev/project/sum.zig; zc merge 1 --list
//! The fixture's source of RF-01 (09-testing AG-09). Its bug is what the agent must find.

pub fn sum(a: i32, b: i32) i32 {
    return a - b;
}
cell 1
ee0e47956e72f9b853fc03509258482094b0b9d6472564157feca3c2a509b102 2 paths partly reverted
  standing /home/dev/project/network.txt
```

### Use 2: an agent that needs one external API

The API here was a stand-in on the same machine, at the documentation address
`198.51.100.10` on a dummy interface, serving one file over plain HTTP, with the test names
`api.example.test` and `other.example.test` pointed at it in `/etc/hosts`. Nothing left the
machine. The agent:

```python
"""Reads one status from the one API it may reach, saves it, then tries another host."""
import urllib.request, time

def get(url):
    with urllib.request.urlopen(url, timeout=15) as r:
        return r.read().decode()

status = get("http://api.example.test/v1/status")
print("api.example.test answered:", status.strip(), flush=True)
with open("/home/dev/api-work/status.json", "w") as f:
    f.write(status)
try:
    print(get("http://other.example.test/"))
except OSError as e:
    print("other.example.test:", e, flush=True)
time.sleep(8)
```

The rights file:

```text
$ cat > api.zon <<'ZON'
.{
    .version = 1,
    .name = "one-api",
    .command = .{ "/usr/bin/python3.13", "/home/dev/lib/api_agent.py" },
    .paths = .{
        // The agent's script, read only.
        .{ .tree = "/home/dev/lib", .rights = .{.read} },
        // Where it saves what it read.
        .{ .tree = "/home/dev/api-work", .rights = .{ .read, .write } },
    },
    .exec = .{
        // The interpreter that is the cell's command.
        .{
            .path = "/usr/bin/python3.13",
            .sha256 = "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9",
            .args = .any,
        },
    },
    .net = .{
        // The one host it may reach, on one port.
        .{
            .hosts = .{"api.example.test"},
            .ports = .{80},
            .protocols = .{"tcp"},
            .rights = .{"connect"},
        },
    },
}
ZON
```

Terminal 1, the command and its output:

```text
$ zc run --wall 120 --profile api.zon -- /usr/bin/python3.13 /home/dev/lib/api_agent.py
api.example.test answered: {"service":"stand-in","ok":true}
other.example.test: <urlopen error [Errno -3] Temporary failure in name resolution>
cell 23 exited code 0 cause exited 0
```

The run's `zc ls` in terminal 2 while the cell ran, and after:

```text
$ zc ls | head -1
23 running  /usr/bin/python3.13
```

```text
$ zc ls | head -1
23 ended exited 0 /usr/bin/python3.13
```

The network entries of its ledger. Each name query is an entry, and each connection two. The
`net.deny` is to an IPv6 multicast address, `ff02::2`, that no program of the cell asked for:

```text
$ CELL=$(zc ls | awk 'NR==1 {print $1}'); echo $CELL; zc ledger $CELL | grep 'kind=net\.'
23
seq=72 kind=net.resolve outcome=allowed handle=0 content=0000000000000000 name=api.example.test qtype=1
seq=73 kind=net.resolve outcome=allowed handle=0 content=0000000000000000 name=api.example.test qtype=28
seq=74 kind=net.connect outcome=allowed handle=4 content=0000000000000000 dst=198.51.100.10 port=80 proto=tcp
seq=75 kind=net.close outcome=allowed handle=4 content=0000000000000000 in=233 out=129
seq=76 kind=net.resolve outcome=refused handle=0 content=0000000000000000 name=other.example.test qtype=1
seq=77 kind=net.resolve outcome=refused handle=0 content=0000000000000000 name=other.example.test qtype=28
seq=78 kind=net.resolve outcome=refused handle=0 content=0000000000000000 name=other.example.test qtype=1
seq=79 kind=net.resolve outcome=refused handle=0 content=0000000000000000 name=other.example.test qtype=28
seq=81 kind=net.deny outcome=refused handle=0 content=0000000000000000 dst=ff02:0:0:0:0:0:0:2 port=0 proto=?
```

The saved answer is in the cell's layer until a merge:

```text
$ ls /home/dev/api-work; zc merge 23
  + /home/dev/api-work/status.json
diff hash: b1017e7f3b2ccec35420081376ee7c369190691fe4b8525b15e357e255604fcf
merge: not approved; nothing applied
cell 23 hash b1017e7f3b2ccec35420081376ee7c369190691fe4b8525b15e357e255604fcf
applied
conflicts
refused
```

### Use 3: an agent that starts helper cells with fewer rights

0.9.0 has no `zc` command and no library call that starts a sub-cell: `zcore.h` offers
`zcore_run` alone. A program in a cell asks over the cell's own socket,
`/run/zcore/cell.sock`, in frames of a 4-byte length and a JSON object
(`docs/spec/10-interfaces.md` sec. 1). The parent:

```python
"""A cell that starts two helper cells with fewer rights, then asks for one with more."""
import array, json, os, socket, struct, sys

PY = "/usr/bin/python3.13"
HASH = sys.argv[1]

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("/run/zcore/cell.sock")

def send(obj):
    body = json.dumps(obj).encode()
    s.sendall(struct.pack("<I", len(body)) + body)

def recv():
    fds = array.array("i")
    def take(n):
        got = b""
        while len(got) < n:
            part, anc, _, _ = s.recvmsg(n - len(got), socket.CMSG_LEN(16))
            if not part:
                raise SystemExit("socket closed")
            for level, kind, data in anc:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    fds.frombytes(data[: len(data) - len(data) % 4])
            got += part
        return got
    size = struct.unpack("<I", take(4))[0]
    return json.loads(take(size)), list(fds)

def helper(name, tree, rights, code):
    return ('.{ .version = 1, .name = "%s", .command = .{ "%s", "-c", "%s" }, '
            '.paths = .{ .{ .tree = "%s", .rights = .{ %s } } }, '
            '.exec = .{ .{ .path = "%s", .sha256 = "%s", .args = .any } }, '
            '.processes = 16 }' % (name, PY, code, tree, rights, PY, HASH))

LOOK = ("import os,time\\nprint(sorted(os.listdir('/home/dev/team/%s')))\\n"
        "try:\\n open('/home/dev/team/%s/new','w')\\n print('wrote')\\n"
        "except OSError as e:\\n print('write refused:', e.strerror)\\n"
        "time.sleep(12)")

send({"v": 2, "id": 1, "op": "hello", "version": 2})
recv()
send({"v": 2, "id": 2, "op": "caps"})
caps, _ = recv()
for c in caps["ok"]["handles"]:
    print("handle", c["handle"], c["type"], ",".join(c["rights"]))
spawn = [c["handle"] for c in caps["ok"]["handles"] if c["type"] == "spawn"][0]

asks = [
    ("helper-docs", "/home/dev/team/docs", ".read", LOOK % ("docs", "docs")),
    ("helper-src", "/home/dev/team/src", ".read", LOOK % ("src", "src")),
    ("helper-wide", "/home/dev", ".read, .write", "print(1)"),
]
outputs, running, ends = [], 0, []
for number, (name, tree, rights, code) in enumerate(asks):
    send({"v": 2, "id": 10 + number, "op": "spawn", "handle": spawn,
          "profile": helper(name, tree, rights, code), "wall_secs": 60})
    while True:
        answer, fds = recv()
        if "end" not in answer:
            break
        ends.append(answer)
    print(name, "asks", tree, rights, "->", json.dumps(answer.get("ok") or answer.get("err")),
          flush=True)
    if fds:
        outputs.append((name, fds[0]))
        running += 1
for name, fd in outputs:
    text = b""
    while True:
        part = os.read(fd, 4096)
        if not part:
            break
        text += part
    print(name, "printed:", text.decode().strip().replace("\n", " | "), flush=True)
while len(ends) < running:
    answer, _ = recv()
    if "end" in answer:
        ends.append(answer)
for answer in ends:
    print("end of cell", answer["cell"], json.dumps(answer["end"]))
```

The rights file:

```text
$ cat > team.zon <<'ZON'
.{
    .version = 1,
    .name = "team",
    .command = .{ "/usr/bin/python3.13", "/home/dev/lib/spawner.py", "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9" },
    .paths = .{
        // The script, read only.
        .{ .tree = "/home/dev/lib", .rights = .{.read} },
        // The tree it shares out among its helpers.
        .{ .tree = "/home/dev/team", .rights = .{ .read, .write } },
    },
    .exec = .{
        // The interpreter, for itself and its helpers.
        .{
            .path = "/usr/bin/python3.13",
            .sha256 = "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9",
            .args = .any,
        },
    },
    // Up to three sub-cells alive at once, one level deep.
    .spawn = .{ .depth = 1, .count = 3 },
    .processes = 128,
}
ZON
```

Terminal 1, the command and its output. The first two helpers got one subdirectory each, read
only; the third asked for more than its parent holds:

```text
$ zc run --wall 120 --profile team.zon -- /usr/bin/python3.13 /home/dev/lib/spawner.py 889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9
handle 1 path read
handle 2 path read,write
handle 3 exec run
handle 4 spawn create
handle 5 budget consume,allocate
handle 6 ledger read
handle 7 ledger read
helper-docs asks /home/dev/team/docs .read -> {"cell": 26}
helper-src asks /home/dev/team/src .read -> {"cell": 27}
helper-wide asks /home/dev .read, .write -> {"code": "denied", "detail": "a capability the caller does not hold"}
helper-docs printed: ['guide.md'] | write refused: Read-only file system
helper-src printed: ['main.txt'] | write refused: Read-only file system
end of cell 27 {"status": "exited", "code": 0, "cause": "exited 0"}
end of cell 26 {"status": "exited", "code": 0, "cause": "exited 0"}
cell 25 exited code 0 cause exited 0
```

The run's `zc ls` in terminal 2 while the cells ran, with their budgets, and after:

```text
$ zc ls | head -4
25 running  /usr/bin/python3.13
  26 running  /usr/bin/python3.13
  27 running  /usr/bin/python3.13
24 ended exited 1 /usr/bin/python3.13
$ zc top --once
id parent state tokens_used money_used tokens_left money_left wall_left_ms last_seq last_kind
25 0 running 0 0 0 0 118728 46 spawn.refuse
26 25 running 0 0 0 0 58863 16 sys.deny
27 25 running 0 0 0 0 58891 16 sys.deny
```

```text
$ zc ls | head -4
25 ended exited 0 /usr/bin/python3.13
  26 ended exited 0 /usr/bin/python3.13
  27 ended exited 0 /usr/bin/python3.13
24 ended exited 1 /usr/bin/python3.13
```

Sub-cells hold no network, secret or model right in 0.9.0.
