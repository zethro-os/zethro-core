# 06 Network

Specification chapter 6. Revision 11, 2026-11-27. Depends on: 02-cells, 03-capabilities,
04-ledger. Related: 08-models (the gateway is reached the same way). Groups: NET.

How a cell reaches the network: not at all without a `net` capability; with one, only the
hosts, ports and protocols it names, through rules in the cell's own network namespace and
a relay outside the cell that opens every connection. No setting of the host's network is
changed, and no process of the Core holds a network capability in the host's namespaces.

## 1. Model

| Part | Where | Role |
|---|---|---|
| Network namespace | The cell's own | `lo` always; `zc0`, a dummy device carrying the default routes, only when the cell holds a `net` capability |
| nftables table `inet zcore` | The cell's namespace | Redirects allowed connections to the relay; logs and rejects everything else |
| Relay | `zcored --relay <id>`: a process of the daemon's executable, user `zcore`, no Linux capability, one per cell with `net` capabilities | Resolver, connection relay, byte counts, ledger entries of this chapter |
| Listening sockets | Created inside the cell's namespace by a short-lived worker, passed to the relay | The relay answers in the cell's namespace and connects out from the host's |

| # | Rule |
|---|---|
| NC-01 | A cell without a `net` capability has `lo` and nothing else: no route out, no table, no relay (R-NET-01). |
| NC-02 | The relay is the only path out. It opens every outbound connection itself, from the host's namespace, after its own check; the cell's packets never leave the cell's namespace. |
| NC-03 | The relay carries a cell's bytes and nothing else: it holds no capability table and decides only by the rules it was given at start and on change. The daemon's decision process stays off every data path (01-overview sec. 7). |
| NC-04 | The relay is started with an argument vector (ZC-03); it receives its rules and secrets from the daemon over a pipe, and sends its entries back the same way to be appended (OV-12). |

## 2. Net capability

| Field | Form | Validation |
|---|---|---|
| `hosts` | DNS names (`api.example.com`), suffix patterns (`*.npmjs.org`: one or more labels before the suffix), IPv4 and IPv6 prefixes (`192.0.2.0/24`) | 1 to 64; names lower-case LDH, at least two labels, at most 253 bytes, labels at most 63; no IP literal as a name; prefixes canonical, with their length |
| `ports` | Numbers, 1 to 65535 | 1 to 64; a range is not accepted |
| `protocols` | `tcp`, `tls`, `http-tls`, each written as a string | Closed set |
| `rights` | `connect`, `listen`, each written as a string | Closed set |

| Protocol | The relay checks before connecting |
|---|---|
| `tcp` | The destination address is in the capability's set (sec. 3) and the port is listed |
| `tls` | As `tcp`, and the server name of the TLS client hello, read before connecting, matches a name of the capability; a hello without a server name is refused for a name-based capability |
| `http-tls` | The cell speaks HTTP/1.1 in clear to the relay; the request's `Host` matches a name of the capability; the relay opens TLS to that name, verifies the server certificate against the host's certificate store, and may add a secret header (sec. 6) |

| # | Rule |
|---|---|
| NC-05 | `connect` lets the cell open outbound connections as the table states. `listen` lets the cell bind the listed TCP ports in its own namespace, for local servers such as test servers; it never makes a port reachable from outside the cell (LL-06 as revised). |
| NC-06 | A derived `net` capability is a subset by 03-capabilities sec. 6: every host equal to or beneath a source name or inside a source prefix; ports, protocols and rights subsets. |
| NC-07 | UDP is not relayed. DNS reaches only the relay's resolver. Other UDP, ICMP and every other protocol are rejected. |

## 3. Rules in the cell's namespace

Rendered from the capability table by a short-lived worker that enters the cell's user and
network namespaces; applied before the request that changed them is acknowledged (CK-02).

| Chain | Hook | Rules, in order |
|---|---|---|
| `redir` | `nat output`, priority -100 | For each capability: destination in its address set, port listed, TCP: `redirect` to the relay's port for that capability |
| `filter` | `filter output`, priority 0, policy `drop` | `oif lo accept`; `ct status dnat accept` (only the redirects above set it); `log group <n>`, then `reject` (TCP reset, ICMP administratively prohibited) |

| # | Rule |
|---|---|
| NF-01 | Each capability has one IPv4 and one IPv6 set. Prefix capabilities fill them with their prefixes; name capabilities with the addresses the resolver returned, each with a timeout of the answer's TTL, at least 60 s and at most 3,600 s (R-NET-02). |
| NF-02 | The redirect target is a port on `127.0.0.1` or `::1` on which the relay listens for that capability; the relay recovers the destination with `SO_ORIGINAL_DST` (`IP6T_SO_ORIGINAL_DST` for IPv6). Each capability has one listener of each family on the same port, so the IPv4 and IPv6 redirects of a capability reach the same relay path (NY-11). Mark V for both families in a namespace owned by an unprivileged user namespace. |
| NF-03 | The filter chain accepts redirected packets by connection state, not by destination, because after the redirect the output device is still `zc0` and the port is the relay's. Mark V. |
| NF-04 | `zc0` carries `10.255.255.1/32` and `fdff:ffff::1/128` and the default routes for both families; these are the same in every cell, whose namespaces are separate. |
| NF-05 | The rules are generated as nftables text by `linux` (ZC-07), written to a rules file, and applied by running `/usr/sbin/nft -f <file>` as a subprocess with an argument vector (ZC-03, execve, no shell per LG-03). `libnftables` is **not** linked: it is GPL-2.0-only and cannot be linked into the Apache-2.0 Core (D-12, docs/dependencies.md). Every generated rule set is checked with `nft -c <file>` in the tests (STANDARD check V). No part of a rule comes from a cell except through the validated fields of sec. 2, and the file path is the daemon's, never a cell's (SC-05). |
| NF-06 | Netfilter modules used: `nf_tables`, `nft_chain_nat`, `nft_redir`, `nf_nat`, `nf_conntrack`, `nfnetlink_log`, `nft_log`, `nft_reject_inet`, `dummy`. The package loads them at boot (11-packaging); whether they load on demand from a namespace owned by an unprivileged user namespace is not relied on. Mark K. |

## 4. Resolver

| # | Rule |
|---|---|
| NR-01 | The cell's `/etc/resolv.conf` names `127.0.0.53` and nothing else, so the cell asks for both families (an `options no-aaaa` would keep it from IPv6 peers, NY-11); the relay answers there on UDP and TCP port 53 (02-cells sec. 5). |
| NR-02 | A query of type A, AAAA or CNAME for a name that matches a capability is resolved by the relay through the host's own resolver configuration and answered; the addresses enter that capability's sets (NF-01) before the answer is sent. |
| NR-03 | A query for any other name is answered `REFUSED`; a query of another type for an allowed name is answered with no data. |
| NR-04 | Every query is a `net.resolve` entry with the name, the type and the answer or the refusal (R-NET-03). |
| NR-05 | Queries are parsed by a validator with the limits of RFC 1035 (names, labels, message size); a malformed query is dropped and counted. |
| NR-06 | Each A or AAAA query asks the host's resolver for both families and the answer keeps the query's: an AAAA query for a name the host knows by IPv4 only is answered with no data as fast as the A query, never after a separate IPv6 lookup that the host's own name sources pass on to its DNS server. |

## 5. Relay

| # | Rule |
|---|---|
| NY-01 | For each redirected connection the relay takes the destination from `SO_ORIGINAL_DST`, finds the capability whose set and ports match, applies the check of its protocol (sec. 2), connects to that address and port, never to a name resolved again, and then copies bytes both ways with `splice`. |
| NY-02 | The TLS client hello and the HTTP request head are read with a limit of 16 KiB and parsed by validators; anything they reject closes the connection with a `net.deny` entry. |
| NY-03 | `http-tls` uses `std.crypto.tls.Client` of Zig 0.17.0 and the host's certificate store; certificate or name failure closes the connection. Only HTTP/1.1 is relayed. Mark K. |
| NY-04 | Every connection is a `net.connect` entry when it opens (destination, port, name, protocol, capability) and a `net.close` entry with the bytes in each direction when it closes. |
| NY-05 | Bytes in and out are counted per cell and charged to the budget dimension `net_bytes` when the profile sets one; exhaustion closes every connection and stops the cell (R-NET-05, BE-01). |
| NY-08 | A relay connection on which no byte moves in either direction for 300 s is closed, with its `net.close` entry; a read or a write on either of its sockets that blocks for 300 s ends it the same way. A silent peer cannot hold a relay copier. The bound is per read or write, not per exchange: a peer that moves a byte within each 300 s keeps the connection, within the relay's cap on copiers; an upstream that takes longer than 300 s to begin a response that is not streamed is cut off. |
| NY-09 | An `http-tls` connection carries any number of requests, in sequence or pipelined, on one TLS session to the host its first request named. Every request head is read and checked as the first is (NY-02, NY-07: its own limit of 16 KiB; one `Host`, equal to the session's; a target in origin form, or `*` for `OPTIONS`; no `CONNECT` or `TRACE`; no `Transfer-Encoding`; at most one `Content-Length`, of digits only, and none but 0 on `GET`, `HEAD` or `OPTIONS`; no copy of the proxy header) and rewritten with the proxy header (NY-06); a request that fails a check ends the connection with a `net.deny`, and nothing of it is forwarded. Responses are relayed as they arrive, while the cell is still sending (full duplex), in one thread of the relay's copier, so the TLS session's state is never shared between threads. The cell's `Connection: close` is forwarded; no other hop-by-hop header is. Writes block: a cell and a host that both send without reading wait until the idle bound (NY-08) ends the connection. |
| NY-10 | The relay holds the cell's `net_bytes` bound and one count of the bytes its copiers have moved, in and out, shared by all of them. A copier adds each read to the count before forwarding it; a read that would pass the bound is not forwarded, its connection ends, and the copier reports the exhaustion, so a cell moves no more than its bound and every later read of every connection is refused. Each connection also reports the bytes it moved whenever 64 KiB have moved since its last report, and the rest when it closes; the daemon charges every report to the cell's `net_bytes` record, and a report of exhaustion, or a charge past the record, stops the cell, cause `budget:net_bytes`. The relay and every copier it forks run in the cell's cgroup leaf `relay/` (02-cells sec. 8): the cell's memory and process limits bound them, and the cell's stop ends them and closes every connection. The count is of the bytes the cell sends and receives on its connections: the proxy header the relay adds (NY-06) and the resolver's queries and answers (sec. 4) are not counted. A connection cut by the cell's stop has no `net.close`, and the bytes it moved since its last report are not charged; the bound still holds them. |
| NY-11 | An IPv6 connection takes the IPv4 path: the same capability, protocol checks (NY-02, NY-03, NY-07), idle bound (NY-08), byte count and bound (NY-10) and reports with the 16-byte address (NY-04); the relay connects out in the destination's family. In both families the relay refuses, as a `net.deny`, a connection that was not redirected (its destination is the relay's own listener) and a destination that is unspecified, loopback, link-local, multicast, broadcast or IPv4-mapped (any other address of a set is dialled, the host's own and private ones included); an IPv6 destination's flow label and scope are cleared. A name's IPv6 addresses enter the capability's IPv6 set from an AAAA answer (NR-02), so a name the host knows by IPv6 only is reached as one known by IPv4. |
| NY-12 | A cell with a `net` capability does not run its command before its relay listens. After step 7 and its firewall, and before the privilege drop of step 8, the cell's process 1 writes one byte `w` on its return channel and waits for one byte `g` back. The daemon, on `w`, starts the relay; the relay, once it holds its listening sockets and its configuration, sends a `ready` frame on its report pipe; the daemon, on that frame, writes `g` and only then tells the client the cell started. Readiness is waited on descriptors, never on a time: a cell whose channel ends, or carries another byte, before `w`, and a relay that ends before it is ready (it sends `ready` only with its whole configuration), give the daemon end of file or the wrong byte, and the run ends as a failed build with a `zcored:` line, the cell stopped and its worker reaped. The wait for `w` is bounded only by the cell's own wall time and by a stop of the daemon, so a cell hung before step 7 cannot hold the daemon. A cell rebuilt by a rollback gets `g` at once, its relay not restarted (carried). |

## 6. Secrets through the relay

| # | Rule |
|---|---|
| NY-06 | A `secret` capability with the `proxy` right names a host of an `http-tls` capability and a header name. The relay adds the header with the secret's value to every request to that host; the cell never sees the value (R-CAP-05). |
| NY-07 | The relay holds a secret only in memory, receives it from the daemon over its pipe, and never writes it to a log, an entry or a file (TB-03). A request that already carries that header from the cell is refused, so the cell cannot learn the value by echo from a misconfigured server. |

## 7. Denials

| # | Rule |
|---|---|
| ND-01 | Packets the filter chain logs reach the relay through an `nfnetlink_log` socket created in the cell's namespace. Each becomes a `net.deny` entry with protocol, destination and port, and the capability that would have allowed it: one whose hosts match but whose port or protocol does not, or none (R-NET-04). An IPv6 packet's extension headers (hop-by-hop, routing, fragment, destination options, authentication) are walked to the transport header within the copied bytes; a header past them, a fragment after the first, or a chain of more than 8 headers records port 0, the address still attributed. Mark K. |
| ND-02 | Denials of the same destination and port within one second are one entry with a count. |
| ND-03 | Refusals by the resolver (NR-03) and by the relay's checks (NY-02, NY-07) are `net.deny` entries as well. |

## 8. Revocation

| # | Rule |
|---|---|
| ND-04 | Revoking a `net` capability removes its rules and sets from the cell's table, and the relay closes every connection opened under it at once; both happen before the revocation is acknowledged (R-CAP-04). This is stricter than 03-capabilities RV-02 allowed. Not built yet (plan row C06.7-netrevoke): as built, revoking a `net` capability stops the cell. |

## 9. Kernel facts

V marks of this chapter were checked with `unshare -Urn` on Linux 6.12.38: a dummy device
and default route; an `inet` table with a `nat output` redirect; `SO_ORIGINAL_DST` returning
the original IPv4 destination; a `log group` and `reject` rule refusing a connection to an
address outside the set; acceptance of redirected packets by `ct status dnat`. The evidence
is in `evidence/C01.2.md`. The IPv6 redirect to `::1` and `IP6T_SO_ORIGINAL_DST` returning
the original IPv6 destination were checked in a cell on core-dev (incus VM, Debian 13,
Linux 6.12.113), the evidence in `evidence/C06.1-ipv6.md`.

## Revisions

| Rev | Date | Change |
|---|---|---|
| 11 | 2026-11-27 | C05.7-snapbusy. Sec. 2 as the validator is: ports are numbers, no ranges; protocols and rights are strings; the bounds of hosts and ports. |
| 10 | 2026-11-25 | C11.2-docs. ND-04 marked unbuilt, with what the code does; no rule changed. |
| 9 | 2026-11-03 | NY-12: a net cell waits for its relay's readiness before step 8; the daemon waits on descriptors, never on time (C06.4-relayorder) |
| 8 | 2026-11-03 | NR-01, NF-02, NY-11, ND-01: the cell's resolver configuration without `no-aaaa`; the relay's IPv6 listener and path with the limits, counts and refusals of IPv4; IPv6 extension headers walked for a denial, carried from C06.1 and C06.2 |
| 7 | 2026-11-03 | NY-10: the relay holds `net_bytes`, the daemon charges and stops, the relay in the cell's cgroup, carried from C06.1 |
| 6 | 2026-11-03 | NR-06: an A or AAAA query asks the host for both families, carried from C06.3 |
| 5 | 2026-11-03 | NY-09: `http-tls` keep-alive and full duplex, every request checked, carried from C06.3 |
| 4 | 2026-11-03 | NY-08: the relay's idle bound, 300 s, on every relay connection (`tcp`, `tls`, `http-tls`), carried from C06.3 |
| 3 | 2026-10-30 | The cell firewall is applied by invoking `/usr/sbin/nft -f` as a subprocess, not by linking `libnftables` (GPL-2.0-only, incompatible with the Apache-2.0 Core); NF-05 updated (C02.6, D-12) |
| 2 | 2026-10-23 | Example host name without a provider name |
| 1 | 2026-10-23 | First revision |
