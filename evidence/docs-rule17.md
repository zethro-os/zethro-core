# docs-rule17: the code rules, and four rows

On the owner's direction. Branch `dev/docs-rule17`, stacked on `dev/C09.1-b` (`a4cea41`, not
merged). **Closes:** none. **Met.**

## 1. What was written

| File | What |
|---|---|
| `docs/PROCESS.md` (rev 6) | Rule 17: the owner's code rules, word for word as given |
| `docs/execution_plan.md` | Rows and entries C09.1-cells (the sixteen-cell cap lifted from the poll set), C09.1-limits (DL-20 top-level limits from the profile), C09.1-restart (recovery from the last seal, not a fixed window), C09.1-order (sub-cells ended before server cells once they gain model rights); this row |

The header of `docs/PROCESS.md` read revision 4 though its table had a revision 5; it now reads 6.

## 2. Gates and review

```
def4f23  zig build ci  exit 1: lint check 3 (D-2, D-3, D-5 read as decision IDs), check 7 (fixed bba838c)
bba838c  zig build ci  exit 0; lint: 338 files, 0 findings
```

Diff against `a4cea41`: sec. 5. Second-builder review of `a4cea41..bba838c`: rule 17 matches the
owner's text byte for byte; the four rows say the owner's items and no more; the cited rules exist.

| # | Finding | Disposition |
|---|---|---|
| 1 | C09.1-order cited SV-05 in 08; it is 02's (sec. 15) | Fixed |
| 2 | C09.1-restart contradicts DL-26 as written without saying DL-26 is revised first | Fixed: the task names the revision first |
| 3 | This file's gate lines and review were placeholders; no diff size | Fixed: this section, sec. 5 |
| 4 | Rule 16 has an increment touch its own row; this one adds five | The owner's direction; recorded |

## 3. Builder decisions, owner to confirm

| # | Decision | Why |
|---|---|---|
| D-1 | Rule 17 says files under five hundred lines; the lint keeps CS-04 at 400 | The stricter bound holds both; the lint is not changed by a documents increment |
| D-2 | Stacked on `dev/C09.1-b` | It is not on `main` (overnight mode) |

## 5. Diff size

Against `a4cea41`: 4 files changed, 99 insertions(+), 1 deletion(-) (the line of this sentence included).
