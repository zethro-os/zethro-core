# Release Runbook, Zethro Core 0.9.0

For launch day. The project owner runs it, or orders it run (PROCESS rule 10): from step 33
on, the steps publish. One command a step, in order, in one shell, from any directory. Stop
at the first step whose result is not the one stated.

## Names

| Name | Meaning |
|---|---|
| `SRC` | Address of the repository of record |
| `REV` | Full id of the commit of `main` to publish; it holds `release-notes/0.9.0.md` |
| `SIGNED` | The signed release directory, with `request/` and `signed/` |
| `WWW` | The assembled download directory, five files, `SHA256SUMS` among them |
| `KEYRING` | The release public key, from a source other than the download |
| `PUBLIC`, `REPO` | The public repository, still empty: its git address, and `owner/name` |
| `BUCKET` | The https address of the downloads, above `core/` |

Set these first, directories as absolute paths. Needed: Zig 0.17.0 under `/opt/zig`, `git`, `gpgv`, `gpg`, `curl`, `gh`
signed in, and Debian 13 for the packages. The release key's fingerprint is
`2E86F711F7565CB0060620968986AD054C013545`.

## Prepare

1. `export GIT_AUTHOR_NAME=Geo GIT_AUTHOR_EMAIL=zethro.nest@gmail.com GIT_COMMITTER_NAME=Geo GIT_COMMITTER_EMAIL=zethro.nest@gmail.com`
2. `export EPOCH=1796014236`
3. `export W="$(mktemp -d)"`
4. `mkdir "$W/dl" "$W/gl" "$W/bucket"`
5. `(cd "$W/dl" && apt-get download gitleaks=8.16.0-1+b12)`
6. `sha256sum "$W"/dl/*.deb` gives `77da749c812cb875e95bcd7a3dd48cd0ac2420a1c88487f15c996197b81cdfa9`.
7. `dpkg-deb -x "$W"/dl/*.deb "$W/gl"`
8. `gpg --show-keys "$KEYRING"` shows the fingerprint above.

## Squash

The squash is the whole tree of `REV`. By the owner's decision of 2026-11-26 it includes
`docs/audit/` and the rows of `docs/execution_plan.md` for open faults, which say how those
faults are reached, so step 33 publishes them.

9. `git clone -q --no-local --no-tags "$SRC" "$W/source"`
10. `git -C "$W/source" diff --stat 20fb7fd "$REV" -- build.zig build.zig.zon src packaging profiles/coding-agent.zon profiles/opencode tools/debstage.zig README.md docs/spec` prints nothing: the signed package is of these files as at `20fb7fd`.
11. `C=$(git -C "$W/source" commit-tree "$REV^{tree}" -m 'Zethro Core 0.9.0' -m 'Authored-By: Geo & team')`
12. `git -C "$W/source" branch squash "$C"`
13. `git clone -q --no-local --no-tags --single-branch --branch squash "$W/source" "$W/public"`
14. `git -C "$W/public" branch -m main`
15. `git -C "$W/public" remote remove origin`

## Check the squash

16. `git -C "$W/public" rev-list --all --count` prints `1`.
17. `git -C "$W/public" for-each-ref` prints one line, `refs/heads/main`.
18. `git -C "$W/public" log -1 --format='%an <%ae> / %cn <%ce> / parents %p%n%B'` shows `Geo` twice, no parent, the message and its trailer.
19. `test "$(git -C "$W/public" rev-parse 'HEAD^{tree}')" = "$(git -C "$W/source" rev-parse "$REV^{tree}")" && echo equal` prints `equal`.
20. `git -C "$W/public" fsck --unreachable --no-reflogs` prints nothing.
21. `git clone -q --no-local "$W/public" "$W/check"`
22. `(cd "$W/check" && /opt/zig/zig build ci --summary all)` exits 0.
23. `(cd "$W/check" && "$(find .zig-cache/o -name lint -type f -perm -u+x | head -1)")` ends with `0 findings`.
24. `"$W/gl/usr/bin/gitleaks" detect --source "$W/public" --redact --no-banner --report-format json --report-path "$W/gitleaks.json"` exits 0, one commit, no leak.

## Rebuild against the signed hash

25. `git clone -q --no-local "$W/public" "$W/pkg"`
26. `(cd "$W/pkg" && /opt/zig/zig build install -Dsource-date-epoch="$EPOCH")`
27. `gpgv --keyring "$KEYRING" "$SIGNED/signed/SHA256SUMS.sig" "$SIGNED/request/SHA256SUMS"` reports a good signature.
28. `(cd "$W/pkg/zig-out/deb" && sha256sum -c "$SIGNED/request/SHA256SUMS")` reports `OK`.
29. `cmp "$W/pkg/zig-out/deb/zethro-core_0.9.0_amd64.deb" "$WWW/zethro-core_0.9.0_amd64.deb"` prints nothing.

## Tag and publish

30. `git -C "$W/public" tag -a v0.9.0 -m 'Zethro Core 0.9.0'`
31. `git -C "$W/public" remote add public "$PUBLIC"`
32. `git ls-remote "$PUBLIC"` prints nothing: the public repository is empty.
33. `git -C "$W/public" push public main`
34. `git -C "$W/public" push public v0.9.0`
35. `git ls-remote "$PUBLIC"` shows `main` and `v0.9.0^{}` at the id `echo "$C"` prints.
36. `gh release create v0.9.0 --repo "$REPO" --verify-tag --title 'Zethro Core 0.9.0' --notes-file "$W/public/release-notes/0.9.0.md" "$WWW/zethro-core_0.9.0_amd64.deb" "$WWW/SHA256SUMS" "$WWW/SHA256SUMS.sig" "$WWW/InRelease" "$WWW/zethro-archive-keyring.pgp"`

## Verify what is public

37. `curl -fsSL --proto '=https' --remote-name-all --output-dir "$W/bucket" "$BUCKET/core/0.9.0/{zethro-core_0.9.0_amd64.deb,SHA256SUMS,SHA256SUMS.sig,InRelease,zethro-archive-keyring.pgp}"`
38. `diff -r "$W/bucket" "$WWW"` prints nothing.
39. `gpgv --keyring "$KEYRING" "$W/bucket/SHA256SUMS.sig" "$W/bucket/SHA256SUMS"` reports a good signature.
40. `gpgv --keyring "$KEYRING" "$W/bucket/InRelease"` reports a good signature.
41. `(cd "$W/bucket" && sha256sum -c SHA256SUMS)` reports `OK`.
42. `gh release download v0.9.0 --repo "$REPO" --dir "$W/github"`
43. `diff -r "$W/github" "$WWW"` prints nothing.

## Protect `main`

After the first run of the workflow `check` on the public `main`.

44. `gh run list --repo "$REPO" --workflow check --branch main --limit 1` shows it passed.
45. `printf '%s' '{"required_status_checks":{"strict":true,"contexts":["check"]},"enforce_admins":true,"required_pull_request_reviews":{"required_approving_review_count":0},"restrictions":null,"allow_force_pushes":false,"allow_deletions":false}' | gh api -X PUT "repos/$REPO/branches/main/protection" --input -`
46. `gh api "repos/$REPO/branches/main/protection"` shows the check required, and force pushes and deletions off.

No approval is required of a pull request, since its author cannot give it; the owner alone
merges. The release notes give the downloads' address as `https://repo.zethro.pro/core/0.9.0/`.
