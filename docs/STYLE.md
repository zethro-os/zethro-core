# Coding Manner

Revision 4, 2026-10-18. The discipline behind the checkable rules of STANDARD.md: the kernel
development manner translated to Zig, and the Zig rules proper. STANDARD.md wins on conflict.

## Part A. Discipline

| # | Rule |
|---|---|
| A1 | Lean and direct: straightforward control flow, low overhead, no abstraction that does not remove a repeated decision. |
| A2 | Formatting is `zig fmt`; it is not discussed. |
| A3 | Never reinvent what the platform provides: Debian's C libraries, the kernel's interfaces and the Zig standard library are used as they are (LG-02); a wrapper exists only to add a check or a type. |
| A4 | Every byte from outside the process is untrusted until a typed validator has accepted it (ZC-04, TB-02); lengths checked before use, integers from input range-checked. |
| A5 | Every lock, atomic, shared buffer and ordering assumption is documented at its declaration: what it protects, who may hold it, in what order. Kernel-version and hardware assumptions are in the file header with their reference. |
| A6 | Concurrency is the minimum the design needs: processes and file descriptors before threads, threads before shared state, one lock before clever lockless code; lockless only with a measurement. |
| A7 | Builds are ReleaseSafe; bounds, overflow and null checks stay on in production. No `unreachable` on a path input can reach; no `@ptrCast` without a comment proving soundness. |
| A8 | Verification before review: `zig fmt --check`, `zig build check`, and for the Core the security review by a second builder of R-SEC-06 in `docs/REQUIREMENTS.md`. |
| A9 | Upstream manner: one change per commit, subject `area: summary`, body with the why and the requirement IDs, trailers as PROCESS.md states. Written for a stranger in five years. |

## Part B. Zig

Memory and allocation

| # | Rule |
|---|---|
| B1 | Pass `allocator: std.mem.Allocator` explicitly into every function or constructor that allocates; no hidden global allocator (ZC-02). |
| B2 | Long-lived structs store their allocator so that `deinit` frees with the one that allocated. |
| B3 | Every acquisition is followed on the next line by its `defer` or `errdefer`; a resource and its release are never separated by logic. |
| B4 | Tests use `std.testing.allocator`, so a leak fails the test. |

Types

| # | Rule |
|---|---|
| B5 | Slices (`[]T`, `[]const T`) over pointer-and-length pairs; bounds checks stay. |
| B6 | Absence is `?T`, unwrapped with `if (x) \|v\|` or `orelse`; never a null pointer convention. |
| B7 | Mutually exclusive states are `union(enum)`, switched exhaustively; no boolean flags that must agree with each other. |
| B8 | Complex `comptime` generation lives in its own file or type; call sites stay readable. |

Errors and flow

| # | Rule |
|---|---|
| B9 | Errors are error sets and unions (`Error!T`), propagated with `try` or handled with `catch` that does something; never swallowed, never encoded in a return value. |
| B10 | Flow is explicit: no implicit conversion, no clever operator use, no control flow hidden in `comptime`. |
| B11 | `const` by default; `var` only where mutation is the point. |

Structure

| # | Rule |
|---|---|
| B12 | A vtable or `*anyopaque` interface only where a second implementation exists or a requirement plans one (the gateway's model back ends, the snapshot back ends); otherwise a concrete type. |
| B13 | Naming as the standard library: `TitleCase` types and type functions, `camelCase` functions, `snake_case` variables and fields, `SCREAMING_CASE` only for comptime constants standing for protocol or hardware facts. |
| B14 | `std` first: `ArrayList`, `StringHashMap`, `std.mem`, `std.io` readers and writers, before any own container. |
| B15 | I/O and system boundaries go through readers, writers and the one wrapper module per kernel interface (ZC-07), so a test can substitute them. |

Maintainability

| # | Rule |
|---|---|
| B16 | Functions tight and single-purpose (CS-04); no redundant checks of validated data, no dead paths. |
| B17 | Comments explain why, lifetimes, thread-safety and ordering; never what, never who (CS-01, CS-02). |
| B18 | Unit tests as `test "..."` blocks in the file they test; integration and escape tests under `tests/`. |
| B19 | Targets, options and the Debian library links live in `build.zig` only; no flags in source. |
| B20 | Zero warnings, `zig fmt` clean, on every target the matrix builds. |

## Part C. Conciseness

| # | Rule |
|---|---|
| C1 | Code for the immediate requirement only; no speculative abstraction, generic layer or configuration without a requirement ID that asks for it. |
| C2 | `std` and language primitives before any own utility: slices, tagged unions, optionals, `std.mem`, `std.fmt`, `std.ArrayList`, `std.SegmentedList`. |
| C3 | `comptime` removes boilerplate: table-driven validation, generated dispatch, static checks; it never hides control flow (B10). |
| C4 | Flattened flow: input to output in one direct path; `try`, `catch`, `orelse` and `switch` used as expressions; no temporary that is read once; no step hidden by the flattening. |
| C5 | Allocation explicit and immediate: allocator passed, resource paired with its `defer` on the next line, naming that makes the lifetime obvious. Comments state invariants and reasons (CS-01); they never narrate the code. |

## Output of a builder

Code only, complete and compiling; `defer` and `errdefer` paired with every resource;
comments on the technical choices and nothing else; the evidence of A8 attached to the
increment.

## Revisions

| Rev | Date | Change |
|---|---|---|
| 4 | 2026-10-18 | `STANDARD.md` for the standard; the builder for the working party (A8, last section) |
