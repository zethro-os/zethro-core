ZETHRO CORE VERIFICATION AUDIT
PASS 3 OF 3: NETWORK AND MODELS, THEN THE PLAN ACROSS ALL THREE PASSES
Tree: zethro-os/zethro-core, main, head dd086bc

Coverage of this pass, stated exactly
  Rules read: docs/spec 06, 08, 10 and 11 by every numbered rule row (06 and 11 also
  in the tables around them in earlier passes).
  Read line by line:
    src/daemon: relay.zig, relaydst.zig, resolver.zig, secrets.zig, httptls.zig
    (lines 40 to 222).
    src/lib/abi: http_head.zig (lines 20 to 150).
    src/zmodel: main.zig, setup.zig, serve.zig, gateway.zig (lines 20 to 247),
    remote.zig (to line 99).
    packaging: every file (pass 1).
  Searched, not read through: httpduplex.zig, profile_caps.zig (secrets),
    serverstart.zig (modes), the profile validator (environment).
  Not read: relaystart.zig, relaygate.zig, netbytes.zig, denylog.zig,
    gatewayreport.zig, gatewaystart.zig, modelsconf.zig, the body of serverstart.zig;
    abi: dns.zig, tls_hello.zig, net_host.zig, net_wire.zig, relay_conf.zig,
    model_budget.zig, model_fields.zig, model_req.zig, model_wire.zig,
    models_conf.zig, model_server.zig; zmodel: hold.zig, local.zig, report.zig; the
    test files of all of these.
Nothing was compiled or run. The three parsers of cell bytes that I did not read
(DNS query, TLS hello, host matching) are named in section 9 as the first place for a
human sitting, for that reason.


====================================================================================
1. THE TRUST MODEL AS IMPLEMENTED
====================================================================================

  Network. A cell with a net capability has a dummy device, an nftables table that
  redirects allowed destinations to loopback ports and rejects the rest, and Landlock
  rules for the capability's TCP ports. The relay runs in the host's network
  namespace as the daemon's uid, one process per cell, and forks one copier per
  connection. The capability is identified by which listener the redirect reached;
  the destination comes from SO_ORIGINAL_DST; the relay refuses a destination that is
  not unicast beyond the host and a connection that was not redirected. In http-tls
  mode it parses the request head strictly (no control byte, no space in a name, one
  Host equal to the session's, origin-form target, one digit-only Content-Length, no
  Transfer-Encoding), opens a verified TLS session to the named host at the
  redirected address, and adds the proxy secret only to a host the secret covers,
  refusing a request that already carries the header. I found this path careful and
  have no finding against its checks.

  Models. The gateway is a set-user-ID executable of user zmodel, group zcore, mode
  4750. It reads the host configuration and the key directory by fixed paths and
  refuses a configuration others may write. Everything else it is told on inherited
  descriptors: the roles it may serve, the remaining tokens and money, where to
  listen, where to report. It trusts those.

  Secrets. Files in one directory of the daemon's. A profile or a grant names a
  secret; nothing ties a secret to the requesters who may name it.

The three weakest points

  A. Group zcore again. The gateway, like the worker, is startable by every user of
     zc, and it takes its budget and its report channel from whoever starts it. The
     socket directory of a local model server is mode 0733 without the sticky bit
     under a directory that group may traverse. The separation between requesters
     that the daemon enforces is not enforced by the helpers it starts.

  B. Secrets are host-wide. Any requester can name any secret with the fd right and
     receive it in a cell of their own. The rule that a cell never sees a proxied
     secret holds; the rule that a requester gets only what is theirs has no code.

  C. The name path drives privileged work in the daemon. Each resolved query makes
     the daemon fork the worker and nft and wait for them in the monitor loop, with
     no rate and no memory of what is already in the set.


====================================================================================
2. FINDINGS
====================================================================================

------------------------------------------------------------------------------------
M7. The gateway takes its budget, roles, listener and report channel from its caller
------------------------------------------------------------------------------------
Where       src/zmodel/serve.zig:19-21, :28-60 (descriptors 3, 4, 5; no caller check)
            src/zmodel/setup.zig:25-48 (`=budget`, roles and `=content` from the pipe)
            packaging/postinst:13-14 (4750 zmodel:zcore)
Rules       08-models GW-03, MB-01, ML-01; 11-packaging PK-05, MS-03; SG-07, SG-08.
Condition   Any member of group zcore starts the gateway with descriptors of their
            own. It then serves the roles it is told, against the remainder it is
            told, and reports to the descriptor it was given. Calls made that way
            use the host's provider key, are charged to no cell and reach no ledger.
            PK-05 considers that the daemon's user cannot point the gateway at other
            paths; it does not consider the budget.
Intent      Tokens and money are reserved before a call and settled after; every
            call is a model.call entry.
Severity    Medium: a user of zc, not a cell.
Fix         The group split of pass 1 (M1 a) removes the caller. In addition, the
            gateway refuses any real uid but the installed daemon's:

    serve.zig, first lines of run:

        const inst = caller.install() catch l.exit(2);
        if (l.getuid() != inst.zcore_uid) l.exit(2);

            with `caller` the file of pass 1 (M1) moved to src/lib/abi or duplicated
            under src/zmodel, since zmodel may import only std and abi.
Test        A unit test of the check with an injected Install; a matrix test that the
            packaged gateway started by another member of the group exits 2.

------------------------------------------------------------------------------------
M8. A local server's socket directory can be rewritten by any user of zc
------------------------------------------------------------------------------------
Where       src/daemon/serverstart.zig:120-121 (mkdir and chmod 0733, no sticky bit)
            packaging/tmpfiles.conf:4, packaging/run-zmodel.mount:12 (/run/zmodel is
            0710 zcore:zcore, so the group may traverse it)
            src/worker/build_cell.zig:238 (umask 0 in a server cell)
Rules       08-models MP-06, MP-08, MP-09; 02-cells SV-02, SV-04; 11-packaging sec. 2
            ("reached on the host by the daemon and the gateway only").
Condition   A member of group zcore reaches /run/zmodel/<id>/, whose mode lets
            others create and remove names. The socket of a running server can be
            removed and another put in its place, or the markers `unverified` and
            `ended` created. The gateway then sends another requester's prompts to a
            socket that is not the verified server's, or refuses that requester's
            calls. Directory names are serial cell identifiers.
Intent      What was verified is what runs; a cell never reaches a server's socket;
            only the daemon and the gateway reach the directory.
Severity    Medium: a user of zc.
Fix         (a) The group split: /run/zmodel reachable by zcore and zmodel only.
            (b) The sticky bit: mode 01733, so only the owner of a name removes it.
            (c) The gateway checks who listens. The daemon adds the server cell's
            host uid to the `=local` line; after connect the gateway reads
            SO_PEERCRED and refuses a peer of another uid:

    local.zig, after a successful connect to the server's socket:

        var cred: extern struct { pid: i32, uid: u32, gid: u32 } = undefined;
        var len: u32 = @sizeOf(@TypeOf(cred));
        const rc = l.getsockopt(fd, l.SOL.SOCKET, l.SO.PEERCRED, @ptrCast(&cred), &len);
        if (l.errno(rc) != .SUCCESS or cred.uid != server.uid) return fail("local server not verified");

Test        gateway_server_test.zig: a listener of another uid at the socket path is
            refused with "local server not verified".

------------------------------------------------------------------------------------
M9. Any requester may name any host secret
------------------------------------------------------------------------------------
Where       src/daemon/profile_caps.zig:212-219 (issue by name), :122-143 (proxy)
            src/daemon/ctlops.zig:95-123 (grant: checks only that the secret exists)
            src/daemon/secrets.zig:36-55
Rules       03-capabilities SE-01, SE-02; 07-security SR-01, SG-06; the separation
            of requesters that CA-06 and MG-02 state for files and merges.
Condition   A profile or a `zc grant` names a secret with the fd right. The daemon
            delivers it to the requester's cell, whose code is the requester's. Every
            secret in the store is therefore readable by every user of zc. For the
            proxy right the cell does not see the value, but any requester can spend
            it against the host it is bound to.
Intent      Not stated. The specification binds trees to the requester's own reach
            and says nothing for secrets; I report it because the rest of the design
            makes the same distinction everywhere else.
Severity    Medium: a user of zc.
Fix         A decision first. The smallest mechanism: secrets live in
            /var/lib/zcore/secrets/<uid>/<name>, and the store opens the directory of
            the requester's uid (already known from SO_PEERCRED; root-installed
            shared secrets under `shared/` by explicit choice). Cost: a migration and
            one more argument to Store.open.
Test        cellsock_secret_test.zig: a secret under uid 1000 is not_found for a
            cell requested by uid 1001.

------------------------------------------------------------------------------------
M10. Every resolved query makes the daemon run the worker and nft, unbounded
------------------------------------------------------------------------------------
Where       src/daemon/resolver.zig:52-84 (set-add for every answered A or AAAA
            query; the per-second cap at :43 gates only the ledger frame)
            src/daemon/monitor.zig:296-334 (fork, exec, wait in the monitor loop)
            src/worker/nftadd.zig:34 (raises a host capability each time)
Rules       02-cells DL-22, sec. 8; 07-security SG-05, SG-08; SL-15 by analogy.
Condition   A cell with a name capability repeats queries for an allowed name. Each
            one costs a host resolver call in the relay and, in the daemon, a fork of
            the privileged worker and of nft, during which the monitor serves nothing
            else of the run. The work is charged to no cgroup of the cell. This
            settles L22 of pass 2: a cell does drive the rate.
Severity    A cell triggers it, so by the letter of the scale it is High. I place it
            at Medium because what leaks is host CPU of the kind SL-15 already
            declares for the exec probe, and the stall is confined to the cell's own
            run. Move it if you read the scale strictly.
Fix         Remember what the set holds and skip the round trip while it holds.

    resolver.zig:

    const Seen = struct { index: u8 = 0, alen: u8 = 0, addr: [16]u8 = @splat(0), until: i64 = 0 };
    var seen: [128]Seen = @splat(.{});
    var seen_next: usize = 0;

    /// Whether `addr` was added to capability `index`'s set less than half a TTL
    /// ago; records it otherwise.
    fn fresh(index: usize, addr: []const u8, now: i64) bool {
        for (&seen) |*s| {
            if (s.until > now and s.index == index and s.alen == addr.len and
                std.mem.eql(u8, s.addr[0..s.alen], addr)) return true;
        }
        var s = &seen[seen_next];
        s.* = .{ .index = @intCast(index), .alen = @intCast(addr.len), .until = now + 500 * resolve_ttl };
        @memcpy(s.addr[0..addr.len], addr);
        seen_next = (seen_next + 1) % seen.len;
        return false;
    }

            setAdd sends only the addresses for which `fresh` is false and returns
            without a frame when none is left. Add the bound of L22 to the daemon's
            wait, and a cap of set-adds per second after which the query is answered
            REFUSED.
Test        resolver_stack: 1,000 queries for one name produce one nftadd.

------------------------------------------------------------------------------------
L23. Denied packets and queries past the per-second cap leave nothing
------------------------------------------------------------------------------------
Where       src/daemon/relay.zig:320-356 (100 a second, then dropped; a repeat within
            a second dropped without a count)
            src/daemon/resolver.zig:43, :143-151
Rules       06-network ND-01, ND-02 ("one entry with a count"), NR-04, R-NET-04.
Condition   More than 100 distinct denials or queries in a second, or repeats. The
            sys.deny path writes a summary line with the count; these two paths
            write none, so the ledger cannot say that anything was dropped.
Fix         Count what is dropped and send one summary frame when the window turns,
            as denyrate.Window does. Reuse that type.
Test        relay_test.zig: 150 distinct denials in a window yield 100 entries and
            one summary with count 50.

------------------------------------------------------------------------------------
L24. The gateway parses Content-Length more loosely than the relay
------------------------------------------------------------------------------------
Where       src/zmodel/gateway.zig:217-221 (first header, parseInt)
            src/daemon/httptls.zig:133-150 (one header, digits only)
Rule        08-models MR-06.
Condition   Two Content-Length headers, or a value such as "+5" or "1_0". The relay
            refuses them and says why in its comment; the gateway accepts them.
Fix         Move contentLength into abi.http_head and call it from both.
Test        gateway_test.zig: the three forms are answered 400.

------------------------------------------------------------------------------------
L25. Processes that hold secrets can leave them in a core file
------------------------------------------------------------------------------------
Where       packaging/zcored.service (no LimitCORE); no call in src/daemon or
            src/zmodel that clears the dumpable flag or limits core size
Rules       07-security SG-06, SR-04, SC-09; 04-ledger LK-02.
Condition   A safety check fires (ReleaseSafe aborts) in the daemon, a relay copier
            or the daemon's children while the ledger seed, a cell secret or a proxy
            secret is in memory, on a host that collects cores. The gateway is
            protected by being set-user-ID.
Fix         LimitCORE=0 in the unit; prctl(PR_SET_DUMPABLE, 0) at the start of zcored
            and of the relay.
Test        A unit test that /proc/self/status of a started relay shows no core
            limit above 0.

------------------------------------------------------------------------------------
L26. Secret names and files are checked less than SR-03 and SR-01 say
------------------------------------------------------------------------------------
Where       src/daemon/secrets.zig:99-106 (upper case accepted), :36-55 (no check of
            type, owner or mode)
Rules       07-security SR-01, SR-03.
Fix         Lower case only; statx the open descriptor and require a regular file of
            the daemon's uid with no group or other bits.
Test        secrets: "Token" is refused; a 0644 file is refused.


====================================================================================
3. QUESTIONS THE CODE OF THIS PASS DID NOT SETTLE
====================================================================================

Q16  src/lib/abi/dns.zig, tls_hello.zig, net_host.zig (unread). They parse bytes of a
     cell in a process of the daemon's uid. Confirm bounds on every length field,
     that compression pointers in a query are refused, that the server name is
     compared in one case, and how `*.suffix` matches a name with a trailing dot or
     an empty label.

Q17  src/daemon/relaydst.zig:103-115. Refused: 0/8, 127/8, 169.254/16, 224/4 and
     above; ::, ::1, fe80::/10, ff00::/8, ::ffff:0:0/96. Not refused: ::/96 other
     than :: and ::1 (IPv4-compatible), 64:ff9b::/96 (NAT64). On a host with NAT64
     the second form reaches an IPv4 address the IPv4 check would have refused.
     Decide whether to refuse both.

Q18  src/daemon/relay.zig:240-270. The relay reports a connection and starts copying
     without waiting for the entry (only model calls wait, GW-04). NY-04 says "an
     entry when it opens". With H2 fixed a failed append halts; confirm that is the
     intended guarantee for network entries.

Q19  src/daemon/gatewayreport.zig (unread). GW-04: the byte that releases a response
     is written after the sync. Confirm the charge to the budget record and the
     entry cannot disagree, and that usage above 2^32 is refused (MB-02).

Q20  src/zmodel/hold.zig, local.zig (unread). Confirm reads from a local server have
     a time bound, and that a response above 32 MiB is cut, not buffered.

Q21  src/daemon/relaystart.zig (unread). The configuration with the proxy secret
     goes to the relay on a pipe. Confirm the pipe's other end is closed in every
     child the daemon forks afterwards, so no worker inherits it.


====================================================================================
4. RULES AGAINST CODE AND TESTS
====================================================================================

Rules with no enforcing code
  NR-01 "answers on UDP and TCP port 53": only a UDP socket is bound
  (worker/relaysock.zig:55-64); Landlock still grants connect to TCP 53.
  NR-02 CNAME queries are answered with no data (resolver.zig:53-54).
  NR-04 "with the answer": the entry holds the type and the name only (:45).
  ND-02 counts (L23). ND-04 is declared unbuilt.
  PZ-03: profile environment values are validated (profile_sections.zig:238-246) and
  never given to the command; PATH, HOME and TERM are not set; no check compares a
  value with a held secret (the only caller of Store.holds is ctlops.zig:114).
  SP-07 and SL-01 pseudo-terminal: the worker opens none (pass 1).
  SP-09 `exec` on the per-cell socket: answered unknown_op (cellsock.zig:192-193);
  the argument policy is therefore enforced nowhere yet. Declared in 03 sec. 9.
  TM-02 metrics socket: not searched for; unread.
  11-packaging US-01 further hardening: declared pending. LimitCORE is the one
  option that cannot stop cell construction and is still absent (L25).

Rules with code and no unit test found in the files read
  The gateway's trust in its descriptors (M7). The socket directory's mode (M8).
  Deny and resolve caps (L23). unicastBeyondHost has tests by its file list
  (relayv6_test.zig); I did not read them.

Tests and the install path
  The matrix starts a test instance of the daemon with its own state directory and
  cgroup subtree. The packaged path differs in three ways the tests do not
  exercise as far as the files I read show: the delegated cgroup of the unit
  (cgroup.initDelegated), the environment file that carries the two identities, and
  the modes and groups the post-install script sets. M1, M7 and M8 all live in that
  difference. One matrix cell that installs the package and runs as two users of
  the group would have shown them.


====================================================================================
5. CRYPTOGRAPHY IN THIS PASS
====================================================================================

  TLS. Both the relay and the gateway use the standard library's client with the
  host's certificate bundle and the host name given explicitly; no option turns
  verification off (SC-10 holds in the code read). `allow_truncation_attacks` is set
  in the relay with a stated reason: the cell detects truncation by Content-Length.
  That is sound for responses with a length; for a response delimited by close, a
  cut is indistinguishable from the end. Say so in 06-network next to NY-03.

  Secrets in transit inside the host. To a cell: a memory file sealed against
  write, grow and shrink, sent by SCM_RIGHTS. To the relay: over a pipe, held in
  process memory, checked for CR and LF before use. Neither is written to a log in
  the code read. Core files: L25.

  Provider keys. Read by the gateway from a directory it requires to be its own
  with no group or other bits. The key enters only the outbound request; a request
  from a cell that carries the provider's header is refused before the key is read.

  No signature or hash chain is made in this pass's code.


====================================================================================
6. DESIGN FLAWS NO SINGLE LINE SHOWS
====================================================================================

D11 One uid for everything that is not a cell or the gateway. The relay and its
    copiers parse a cell's bytes as user zcore, which can read the ledger seed and
    execute the worker. The memory safety of the language and the strict parsers
    stand between a parsing fault and that reach.
    Fix   Run the relay under its own user in the cell's relay cgroup, with a
          Landlock ruleset that grants nothing on the file system and a seccomp
          filter for sockets and pipes only. It needs no file after it has its
          descriptors.
    Cost  A third system user and, as for the gateway, a way for the capless
          daemon to stop it (the cgroup kill it already uses).

D12 Three helpers, one admission rule missing. Worker, gateway and the socket
    directories all assume their caller is the daemon. The group split is the one
    change that restores that assumption for all three; the per-helper checks (M1 b,
    M7, M8 c) are the second mechanism ES-01 asks for.

D13 Secrets have no owner (M9). Cost of the fix above: a directory level and a
    migration; the alternative is to declare in 07-security that every user of zc
    may use every secret.

D14 NY-11 lets the relay dial the host's own and private addresses when a name
    resolves to them. It is declared. It pairs badly with a `*.suffix` capability
    for a domain the operator does not control, since whoever answers for that
    domain chooses the address. Consider a profile flag that must be set for
    private ranges, default off.


====================================================================================
7. PROPERTY TESTS
====================================================================================

  P7  The request head parser accepts only what it can re-emit unchanged in
      meaning. Input: heads assembled from fragments (methods, targets, header
      names with spaces, tabs and control bytes, values with bare CR or LF,
      duplicate Host, missing final CRLF). Invariant: when parse accepts, head_len
      is within the input and ends CRLF CRLF; no byte below 0x20 other than CRLF
      pairs and tabs inside values; every header line has a name without space or
      tab; hasHeader and the iterator agree on every name.

  P8  The DNS query parser. Input: random bytes, and valid queries with one field
      mutated. Invariant: it never reads past the buffer, a returned name is at most
      253 bytes with labels of 1 to 63, and buildRcode of an accepted query has the
      same identifier and question.

  P9  Destination refusal. Input: random IPv4 and IPv6 addresses weighted toward
      the special ranges. Invariant: unicastBeyondHost is false for every address in
      a table of ranges written once from the registry (loopback, unspecified,
      link-local, multicast, broadcast, IPv4-mapped; and the two of Q17 once
      decided), and true for a set of known public addresses.

Harness for P7, in the style of http_head.zig's own tests:

    const frags = [_][]const u8{
        "GET",  "POST",  "/",      "/a",     " ",     "\t",    "HTTP/1.1", "HTTP/1.0",
        "\r\n", "\r",    "\n",     ":",      "Host",  "host",  "X-A",      "a.example",
        "\x00", "\x7f",  "Content-Length", "5",       "",
    };

    fn gen(r: std.Random, buf: []u8) []const u8 {
        var n: usize = 0;
        const count = 3 + r.uintLessThan(usize, 24);
        for (0..count) |_| {
            const f = frags[r.uintLessThan(usize, frags.len)];
            if (n + f.len > buf.len) break;
            @memcpy(buf[n .. n + f.len], f);
            n += f.len;
        }
        return buf[0..n];
    }

    fn clean(head: []const u8) bool {
        var i: usize = 0;
        while (i < head.len) : (i += 1) {
            const c = head[i];
            if (c == '\r') {
                if (i + 1 >= head.len or head[i + 1] != '\n') return false;
                i += 1;
            } else if (c == '\t') {
                continue;
            } else if (c < 0x20 or c == 0x7f) return false;
        }
        return true;
    }

    test "an accepted head has no stray control byte and one reading (NY-02, NY-07)" {
        var prng = std.Random.DefaultPrng.init(0x6865_6164);
        const r = prng.random();
        var accepted: usize = 0;
        for (0..500_000) |_| {
            var buf: [512]u8 = undefined;
            const text = gen(r, &buf);
            const req = parse(text) orelse continue;
            accepted += 1;
            const head = text[0..req.head_len];
            try std.testing.expect(std.mem.endsWith(u8, head, "\r\n\r\n"));
            try std.testing.expect(clean(head));
            var it = iterate(head);
            while (it.next()) |h| {
                try std.testing.expect(h.name.len > 0);
                try std.testing.expect(std.mem.indexOfAny(u8, h.name, " \t") == null);
                try std.testing.expect(hasHeader(head, h.name));
            }
        }
        try std.testing.expect(accepted > 0);
    }

    One thing to watch on the first run: parse rejects a space in a header name but
    line 56 does not reject a tab, while the comment above it names the tab case;
    hasControl(name, false) does reject it, since a tab is below 0x20. The harness
    asserts the outcome either way.


====================================================================================
8. THE FIX PLAN ACROSS THE THREE PASSES
====================================================================================

Ordered by what each protects divided by its size. Increment, findings, files, and
the test that closes it.

A. The record fails closed. (H1 a b, H2)                                small
   src/daemon/ledger.zig, main.zig, capture_spawn.zig, rollback.zig
   Closes with: an append that fails calls the halt hook; a failed capture is a
   file.capture entry with outcome failed; a rollback after it is refused.
   Ship together with B, or a full disk becomes a halt a cell can cause.

B. A quota on what a cell writes. (pass 1 D2, D4)                       medium
   packaging (a file system or project quota for cells/), a profile field,
   src/daemon/linux/cgroup.zig (capture and restore children in a leaf of the cell)
   Closes with: a cell that writes past its quota gets ENOSPC and the ledger still
   appends.

C. Only the daemon starts the helpers. (M1, M2, M7, M8, L25, D12)       small
   packaging/sysusers.conf, postinst, tmpfiles.conf, run-zmodel.mount,
   zcored.service; new src/worker/caller.zig; src/worker/main.zig,
   capture_worker.zig, restore_worker.zig, reqtree.zig; src/zmodel/serve.zig,
   local.zig; src/daemon/serverstart.zig, control.zig (socket group)
   Closes with: a matrix cell that installs the package and runs as two users of the
   client group: neither can start the worker or the gateway or reach the other's
   server socket.

D. The format, before it is frozen. (pass 2 sec. 5 a to d, L20, D10)    medium
   src/lib/abi/ledger_seal.zig, ledger_wire.zig, cap_wire.zig, ledger_check.zig;
   src/daemon/keys.zig, ledger.zig, subspawn.zig, caps.zig; src/lib/ledger_verify.zig;
   src/zc (a head command)
   Closes with: property test P5; replay equality including origin and parent;
   `zc ledger verify --head` fails on a ledger cut back to an earlier seal.

E. Captures and restores that cannot be steered. (H1 c, M3, M4, M6, L12, L21 d)
   src/worker/capture.zig, restore.zig, blobs.zig; src/lib/abi/manifest.zig;   medium
   src/daemon/mergeop.zig
   Closes with: property test P3 (round trip to depth 400); dirFor test; a manifest
   above the cap is refused.

F. Durability and recovery. (L11, L16, L17, L18)                        small
   src/worker/blobs.zig; src/daemon/keys.zig, stream.zig
   Closes with: the short-seed test; the gap test; the bad-signature test.

G. No unbounded wait in the daemon. (M5, M10, L22, L23)                 small
   src/daemon/main.zig, control.zig, mergeop.zig, monitor.zig, resolver.zig,
   relay.zig
   Closes with: the silent-client test; 1,000 queries make one nftadd; the summary
   count test.

H. Requesters and secrets. (M9, L26, D13)                               small, after
   src/daemon/secrets.zig, profile_caps.zig, ctlops.zig                 a decision
   Closes with: a secret of one uid is not_found for another.

I. The cell boundary's second mechanisms. (L1, L2, L3, L6, L7, L8, L9, L10)
   src/worker/view.zig, filter.zig, nftadd.zig, build_cell.zig;          medium
   src/daemon/linux/landlock.zig, seccomp.zig, nsrevoke.zig, cgroup.zig
   Closes with: the additions to familyProbe; the ABI test; the two-cell revoke
   test; held tests for /dev/shm and /proc.

J. What the record says. (L13, L14, L15, L19, SN-04 at merge, PZ-03)     medium
   src/daemon/cellsock.zig, subspawn.zig, endcause.zig, mergeop.zig, a new start
   check; src/worker/build_cell.zig (ready byte, environment)
   Closes with: entry-before-send for secrets; "build:<n>" distinct from an exit;
   per-cell refusal windows; one refusal per platform row.

K. Merge on the requester's side. (L21 a b c)                           small
   src/lib/mergeapply.zig
   Closes with: the link-at-path test.

L. Close or strike. (L4, L5, L24, D11, D14)                             as decided
   io controller or the text; errors from kill and freeze; one Content-Length
   parser; the relay's own user; the private-range flag.

Before 0.9.0: A with B, C, D. D cannot be done after the release without breaking
every ledger written by it.


====================================================================================
9. THREE PLACES FOR A HUMAN REVIEWER'S SITTING
====================================================================================

1. The parsers of cell bytes I did not read: src/lib/abi/dns.zig, tls_hello.zig,
   net_host.zig, and src/daemon/denylog.zig. They run in the relay as the daemon's
   uid on input a cell chooses byte by byte. A sitting with the three property tests
   of section 7 running beside the reading.

2. Every caller of Ledger.record and Ledger.appendCell, with one question at each:
   if this append fails, what has already left the daemon? src/daemon/ledger.zig,
   cellsock.zig, subspawn.zig, monitor.zig, mergeop.zig, gatewayreport.zig. H2 and
   L13 came from two of those sites; I did not visit all of them.

3. The worker's inputs, field by field: src/worker/main.zig, build_cell.zig,
   reqtree.zig, capture_worker.zig, restore_worker.zig with
   src/lib/abi/spec_validate.zig open beside them. For each field of the
   specification and each argument: what is the widest thing this value can make a
   process with three host capabilities do. That reading is what M1 and M2 are, and
   it should be repeated by someone who did not write the worker.

A fourth, if there is one more sitting: src/daemon/readops.zig and subcells.zig, which
hold the subtree relation and the budget return and which I did not read.


====================================================================================
10. READINESS FOR A PUBLIC 0.9.0 WITH THE REPOSITORY OPEN
====================================================================================

Ship with the named fixes first: increments A with B, C and D.
The cell boundary itself held in everything I read; no finding lets a cell out.
The ledger does not yet keep its own promise: it fails open (H2, H1), and its format
needs four changes that cannot be made after a release (D).
The helpers trust a group that every user of zc is in (M1, M7, M8); opening the
repository shows that to every such user on every install.
My reading covered about half of the daemon and library and none of src/zc or the
excluded tests, so "no finding" there means unread, not clean.


END OF PASS 3
