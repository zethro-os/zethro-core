# Dependencies and licences

Zethro Core is licensed under the Apache License, Version 2.0 (`LICENSE`, `NOTICE`). This
document lists every third-party component the Core depends on and its licence, so the
distribution stays within Apache-2.0's obligations.

The rule (STANDARD LG-02, REQUIREMENTS D-12): own code is Zig; outside the Zig standard
library the only dependencies are unmodified Debian 13 components. A C library is used only
by **dynamic linking** and only when its licence permits linking into an Apache-2.0 binary.
A component whose licence does not (a GPL library) is used only by **invoking its command as
a subprocess** with an argument vector, never by linking. Nothing is vendored, patched, or
redistributed in source by this repository.

## Linked libraries (dynamic)

Each is bound with `zig translate-c` into one module and linked by its shared-object name
(11-packaging BL-02). All are dynamically linked, which is the form these licences permit in
an Apache-2.0 distribution.

| Library | SONAME | Debian package | Licence | Used by | Compatible because |
|---|---|---|---|---|---|
| Zig standard library | (static, toolchain) | -- | MIT | all modules | MIT is permissive; compatible with Apache-2.0 |
| libseccomp | `libseccomp.so.2` | `libseccomp2` | LGPL-2.1-only | `linux` (seccomp filters) | LGPL-2.1 permits dynamic linking into a work under any licence, including Apache-2.0 |
| OpenSSL | `libssl.so.3` | `libssl3t64` | Apache-2.0 | `zmodel` (TLS under libcurl) | same licence as the Core |
| libcurl | `libcurl.so.4` | `libcurl4t64` | curl licence (MIT/X11-style) | `zmodel` (provider calls) | permissive; compatible with Apache-2.0 |

libssl is reached only through libcurl (OV-08); the Core does not link it directly. Ledger
signatures and the relay's TLS use the Zig standard library, not OpenSSL (04-ledger LS-03,
06-network NY-03).

## Invoked tools (subprocess, not linked)

These are run as separate processes with an argument vector (ZC-03, execve, no shell per
LG-03). Running a program as a subprocess is not linking, so a GPL tool can be used this way
without placing the Core under the GPL.

| Tool | Debian package | Licence | Used by | Why a subprocess, not a library |
|---|---|---|---|---|
| `/usr/sbin/nft` | `nftables` | GPL-2.0-only | `linux` (the cell firewall, 06-network) | **libnftables is GPL-2.0-only and cannot be linked into an Apache-2.0 binary.** The firewall rules are rendered to a file and applied by running `nft -f <file>`; a rule set is validated with `nft -c`. No linking against `libnftables`. |
| `setcap`, `getcap` | `libcap2-bin` | BSD-3-Clause or GPL-2.0 (dual) | package maintainer scripts (grant the daemon its capabilities) | a command-line tool, run by the Debian maintainer scripts; never linked |
| `useradd`, `usermod` | `passwd` | BSD-3-Clause / GPL-2.0 (shadow) | package maintainer scripts (create the `zcore` user) | a command-line tool, run by the maintainer scripts; never linked |
| `systemctl`, unit management | `systemd` | LGPL-2.1-or-later (tools GPL-2.0) | package install (the daemon's service) | the init system; the Core is not linked against any systemd library |

## Build and test tools

`nft -c` (package `nftables`) validates generated rule sets in the tests (STANDARD check V);
`dpkg-deb`/`lintian` build and check the package; `shellcheck` checks the maintainer scripts.
These run the Core's tests and build; they are not part of the shipped binary.
