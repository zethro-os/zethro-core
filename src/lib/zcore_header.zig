//! The text of `zcore.h`, the C ABI header of `libzcore` (01-overview sec. 2, R-ARCH-06).
//! It is held here as Zig text, not as a committed C header, because the repository carries
//! no C source (STANDARD LG-02); `build.zig` writes this text to `usr/include/zcore.h` in the
//! package. This file imports nothing, so the host header generator can build it alone; the
//! declarations mirror `c_api.zig` and `abi`, and a test in `c_api.zig` pins the numeric
//! values so the header cannot drift from the library.

pub const text =
    \\/* zcore.h: the C ABI of libzcore (01-overview sec. 2, R-ARCH-06).
    \\ *
    \\ * libzcore is the whole API of the Core. A C caller links against libzcore.so and uses
    \\ * the functions below; anything the `zc` command does, a programme can do through this
    \\ * header (OV-07). The wire protocol is the library's; this header is only the boundary.
    \\ *
    \\ * This form carries one operation, `run` (release 0.1). The per-cell socket operations
    \\ * (10-interfaces sec. 1) are added here as they are built. The ABI changes only with a
    \\ * protocol revision (10-interfaces SP-08). Generated from src/lib/zcore_header.zig.
    \\ */
    \\#ifndef ZCORE_H
    \\#define ZCORE_H
    \\
    \\#include <stdint.h>
    \\
    \\#ifdef __cplusplus
    \\extern "C" {
    \\#endif
    \\
    \\/* Return status of a library call. Zero is success; a negative value is an error. */
    \\typedef enum {
    \\    ZCORE_OK = 0,
    \\    ZCORE_ERR_USAGE = -1,    /* a null or empty argument, or too many arguments */
    \\    ZCORE_ERR_CONNECT = -2,  /* the daemon socket could not be reached */
    \\    ZCORE_ERR_SEND = -3,     /* the request could not be sent */
    \\    ZCORE_ERR_RECEIVE = -4,  /* the reply could not be read */
    \\    ZCORE_ERR_PROTOCOL = -5, /* the reply did not follow the protocol */
    \\    ZCORE_ERR_INTERNAL = -6  /* out of memory, or the request did not fit the protocol */
    \\} zcore_status;
    \\
    \\/* How a cell ended (the `kind` field of zcore_result). */
    \\typedef enum {
    \\    ZCORE_EXITED = 0,        /* the command exited; `value` is its status */
    \\    ZCORE_SIGNALLED = 1,     /* the command was killed by signal `value` */
    \\    ZCORE_BUDGET = 2,        /* a budget stopped the cell; `value` is a zcore_budget */
    \\    ZCORE_WORKER_FAILED = 3  /* the cell could not be built; `value` is zero */
    \\} zcore_kind;
    \\
    \\/* Which budget stopped a cell, when `kind` is ZCORE_BUDGET (02-cells sec. 8). */
    \\typedef enum {
    \\    ZCORE_BUDGET_WALL = 0,
    \\    ZCORE_BUDGET_MEMORY = 1,
    \\    ZCORE_BUDGET_PIDS = 2
    \\} zcore_budget;
    \\
    \\/* How a cell ended, filled by zcore_run on success. */
    \\typedef struct {
    \\    uint8_t kind;  /* a zcore_kind */
    \\    uint8_t value; /* exit status, signal, or zcore_budget; zero if it could not build */
    \\} zcore_result;
    \\
    \\/* Run one command in a cell through the daemon.
    \\ *
    \\ *   sock       path of the daemon control socket, or NULL for the default
    \\ *   wall_secs  the cell's wall-clock budget in seconds (BE-02)
    \\ *   argv       NULL-terminated array of C strings; argv[0] is the binary
    \\ *   out        filled with how the cell ended on success; untouched on error
    \\ *
    \\ * The command's output is streamed to this process's standard output. Returns ZCORE_OK,
    \\ * or a negative zcore_status. */
    \\int zcore_run(const char *sock, uint32_t wall_secs,
    \\              const char *const *argv, zcore_result *out);
    \\
    \\#ifdef __cplusplus
    \\}
    \\#endif
    \\
    \\#endif /* ZCORE_H */
    \\
;
