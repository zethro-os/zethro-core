//! The only build entry point (LG-04, BL-01). Steps of 11-packaging sec. 1: the default
//! step builds the executables, the library and the package; `test` runs the unit tests;
//! `check` adds the format check and the lint tool; `matrix` and `release` refuse until
//! the increments that build them.
//!
//! Every artifact is built for x86_64-linux-gnu, x86-64-v3, ReleaseSafe (BL-01); there is
//! no option to change either, so no build weakens a check (SC-10).

const std = @import("std");
const builtin = @import("builtin");
// The text of the generated C header `zcore.h` (STANDARD LG-02: the repository holds no C
// source). The module imports nothing, so the build may read it directly.
const zcore_header = @import("src/lib/zcore_header.zig");

comptime {
    // BL-04: one toolchain, installed by checksum (LG-01).
    if (builtin.zig_version.order(.{ .major = 0, .minor = 17, .patch = 0 }) != .eq)
        @compileError("Zig 0.17.0 is required (LG-01)");
}

const manifest = @import("build.zig.zon");

/// The target every product is built for: x86-64-v3 Linux, ReleaseSafe (BL-01).
fn productTarget(b: *std.Build) std.Build.ResolvedTarget {
    return b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .linux,
        .abi = .gnu,
        .cpu_model = .{ .explicit = &std.Target.x86.cpu.x86_64_v3 },
    });
}

/// The products and the test modules, so that the step wiring stays separate from how each
/// executable, the library and the package are built.
const Products = struct {
    /// The modules whose unit tests `zig build test` runs.
    tested: [7]*std.Build.Module,
    /// Every executable and the library, so `ci` can compile them all (a test build analyses only
    /// the functions its tests reach, so an executable-only path -- a `main` dispatch, a worker
    /// mode -- could carry a compile error past a green `ci`; depending on these artifacts closes
    /// that, 11-packaging BL-07).
    artifacts: [5]*std.Build.Step.Compile,
    /// Shared modules the held-mode cell test reuses.
    abi: *std.Build.Module,
    linux: *std.Build.Module,
    worker: *std.Build.Step.Compile,
};

/// Builds the four executables, the library and the package from the module table of
/// 01-overview sec. 4; the lint tool checks every import against that table.
fn products(b: *std.Build, target: std.Build.ResolvedTarget) Products {
    const optimize: std.builtin.OptimizeMode = .ReleaseSafe;
    const abi = b.createModule(.{ .root_source_file = b.path("src/lib/abi/abi.zig"), .target = target, .optimize = optimize });
    const from_abi: []const std.Build.Module.Import = &.{.{ .name = "abi", .module = abi }};
    // The C libraries are bound with `zig translate-c` (Zig 0.17 replaces `@cImport`), only
    // in the modules OV-08 names. `cseccomp` is libseccomp for the worker's filter (SF-01).
    const cseccomp = b.addTranslateC(.{
        .root_source_file = .{ .cwd_relative = "/usr/include/seccomp.h" },
        .target = target,
        .optimize = optimize,
    }).createModule();
    const linux = b.createModule(.{
        .root_source_file = b.path("src/daemon/linux/linux.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{ .{ .name = "abi", .module = abi }, .{ .name = "cseccomp", .module = cseccomp } },
    });
    linux.linkSystemLibrary("seccomp", .{});
    // The products are built for an explicit x86-64-v3 gnu target (BL-01), which Zig treats
    // as cross even on a matching host, so the Debian/Ubuntu multiarch path is named for the
    // system C libraries. The build hosts and CI are x86-64 Debian or Ubuntu (PROCESS sec. 4).
    linux.addLibraryPath(.{ .cwd_relative = "/usr/lib/x86_64-linux-gnu" });
    const lib = b.createModule(.{ .root_source_file = b.path("src/lib/lib.zig"), .target = target, .optimize = optimize, .imports = from_abi });
    const abi_linux: []const std.Build.Module.Import = &.{ .{ .name = "abi", .module = abi }, .{ .name = "linux", .module = linux } };
    const daemon = exe(b, target, "zcored", "src/daemon/main.zig", abi_linux);
    const worker = exe(b, target, "zcore-worker", "src/worker/main.zig", abi_linux);
    const zc = exe(b, target, "zc", "src/zc/main.zig", &.{.{ .name = "lib", .module = lib }});
    zc.root_module.addAnonymousImport("zc.1", .{ .root_source_file = b.path("packaging/zc.1") }); // CM-13
    const zmodel = exe(b, target, "zmodel", "src/zmodel/main.zig", from_abi);
    zmodel.root_module.link_libc = true; // the gateway resolves provider hosts with getaddrinfo (MP-01)
    // Position-independent, so the loader randomizes their addresses (11-packaging sec. 2, lintian).
    for ([_]*std.Build.Step.Compile{ daemon, worker, zmodel }) |c| c.pie = true;
    const libzcore = b.addLibrary(.{ .name = "zcore", .linkage = .dynamic, .root_module = lib, .version = .{ .major = 1, .minor = 0, .patch = 0 } });
    for ([_]*std.Build.Step.Compile{ daemon, worker, zc, zmodel, libzcore }) |a| b.installArtifact(a);
    b.getInstallStep().dependOn(&package(b, daemon, worker, zc, zmodel, libzcore).step);
    return .{
        .tested = .{ abi, linux, lib, daemon.root_module, worker.root_module, zc.root_module, zmodel.root_module },
        .artifacts = .{ daemon, worker, zc, zmodel, libzcore },
        .abi = abi,
        .linux = linux,
        .worker = worker,
    };
}

/// The held-mode cell test (09-testing TK-05): it builds a real cell, so it needs
/// `CAP_SYS_ADMIN`/`CAP_SETUID`/`CAP_SETGID` and a delegated cgroup, and runs on a host or
/// VM, never in `check` or Actions. On a host without those it skips itself.
fn heldStep(b: *std.Build, p: Products, target: std.Build.ResolvedTarget) void {
    const cat = b.createModule(.{ .root_source_file = b.path("tests/escape/catalogue.zig"), .target = target, .optimize = .ReleaseSafe });
    // `-Dheld-filter=NY-09` and so on run only the held tests whose names hold one of them (the
    // repeated runs of C06.4-relayorder).
    const filters = b.option([]const []const u8, "held-filter", "Run only the held tests whose names hold one of these") orelse &.{};
    const held = b.addTest(.{ .filters = filters, .root_module = b.createModule(.{
        .root_source_file = b.path("tests/cell/held.zig"),
        .target = target,
        .optimize = .ReleaseSafe,
        .imports = &.{
            .{ .name = "abi", .module = p.abi },
            .{ .name = "linux", .module = p.linux },
            .{ .name = "worker", .module = p.worker.root_module },
            .{ .name = "cat", .module = cat },
        },
    }) });
    held.root_module.addAnonymousImport("coding_agent_profile", .{ .root_source_file = b.path("profiles/coding-agent.zon") });
    const run = b.addRunArtifact(held);
    run.has_side_effects = true;
    b.step("held", "Held-mode escape tests in a cell (needs CAP_SYS_ADMIN and a cgroup)").dependOn(&run.step);
}

pub fn build(b: *std.Build) void {
    const target = productTarget(b);
    const p = products(b, target);

    // The quick-matrix backend (MX-01): local on a clean clone and in Actions, incus on the hosts.
    const matrix_backend = b.option([]const u8, "matrix", "Quick matrix backend: local (default) or incus") orelse "local";

    // Unit tests of the code only. The escape suite needs an unprivileged user namespace that
    // GitHub Actions does not give, so it runs in `check` on the hosts (09-testing MX-03).
    const test_step = b.step("test", "Unit tests of the code");
    for (p.tested) |m| test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = m })).step);
    referenceStep(b, p, target, test_step);

    // The lint tool and the matrix runner are host programs (01-overview sec. 4, tools).
    const lint = hostExe(b, "lint", "tools/lint.zig");
    const matrix = hostExe(b, "matrix", "tools/matrix.zig");
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = lint.root_module })).step);
    const repro = addRepro(b, test_step);

    // The escape catalogue (R-SEC-04); it forks and touches /tmp, so it always runs (no cache).
    const escape_tests = b.addTest(.{ .root_module = hostModule(b, "tests/escape/catalogue.zig") });

    // The quick matrix runs the escape test binary in the matrix cell (MX-01); in detect
    // mode, before the cell exists, this is the escape suite's detection run (decision 5).
    const quick = b.addRunArtifact(matrix);
    quick.addArgs(&.{ "--backend", matrix_backend, "--" });
    quick.addArtifactArg(escape_tests);
    quick.has_side_effects = true;

    // GitHub Actions runs `ci`: format, lint and the unit tests of the code, no escape suite
    // and no cell (MX-03). The hosts run `check`, which adds the escape suite as the quick
    // matrix, where it is a gate (the owner's decision on the C02.2 CI failure).
    const ci = b.step("ci", "Format, lint, compile every product, and the unit tests of the code");
    ci.dependOn(&b.addFmt(.{ .paths = &.{ b.path("build.zig"), b.path("build.zig.zon"), b.path("src"), b.path("tools"), b.path("tests") }, .check = true }).step);
    ci.dependOn(&runLint(b, lint, false).step);
    ci.dependOn(test_step);
    for (p.artifacts) |a| ci.dependOn(&a.step); // compile every product, not only its tests (BL-07)
    ciPackage(b, ci);
    const check = b.step("check", "ci and the quick matrix with the escape suite (R-PIPE-01)");
    check.dependOn(ci);
    check.dependOn(&quick.step);

    heldStep(b, p, target);

    // The cell-start benchmark (R-CELL-05, 09-testing BM-01): a host program (the `tools` module,
    // `std` only) run against a daemon on the reference box; `zig build bench` builds it.
    const bench = hostExe(b, "zc-bench", "tools/bench.zig");
    b.step("bench", "Build the cell-start benchmark (R-CELL-05); run it against a daemon").dependOn(&b.addInstallArtifact(bench, .{}).step);

    const full = b.step("matrix", "The full matrix (R-PIPE-02)");
    full.dependOn(&b.addFail("the full matrix across operating systems and file systems is built by C09.4 (09-testing MX-02)").step);

    // R-DOC-01: release also fails on a defined rule ID that nothing cites (DR-02).
    const release = b.step("release", "Everything, signed (R-PIPE-04)");
    release.dependOn(check);
    release.dependOn(b.getInstallStep());
    release.dependOn(&runLint(b, lint, true).step);
    release.dependOn(&repro.step); // RE-04
    release.dependOn(&b.addFail("release signing is built by C11.2").step);
}

/// The first reference run's two programs (09-testing AG-10), built by `zig build reference`,
/// with the unit tests of the profile and of both.
fn referenceStep(b: *std.Build, p: Products, target: std.Build.ResolvedTarget, tests: *std.Build.Step) void {
    tests.dependOn(profileTest(b, p, target));
    const step = b.step("reference", "Build the coding agent and the reference runner");
    for ([_][2][]const u8{ .{ "coding-agent", "tests/reference/agent.zig" }, .{ "reference", "tests/reference/run.zig" } }) |e| {
        step.dependOn(&b.addInstallArtifact(hostExe(b, e[0], e[1]), .{}).step);
        tests.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = hostModule(b, e[1]) })).step);
    }
}

/// The coding agent's profile and its document (09-testing AG-01, AG-07); on every commit.
fn profileTest(b: *std.Build, p: Products, target: std.Build.ResolvedTarget) *std.Build.Step {
    const m = b.createModule(.{
        .root_source_file = b.path("tests/reference/profile_test.zig"),
        .target = target,
        .imports = &.{.{ .name = "abi", .module = p.abi }},
    });
    m.addAnonymousImport("coding_agent_profile", .{ .root_source_file = b.path("profiles/coding-agent.zon") });
    m.addAnonymousImport("agent_profile_document", .{ .root_source_file = b.path("docs/agent-profile.md") });
    for (shipped_profiles) |f| m.addAnonymousImport(f[0], .{ .root_source_file = b.path(b.fmt("profiles/{s}", .{f[1]})) });
    const chapter = b.path("docs/spec/10-interfaces.md");
    m.addAnonymousImport("interfaces_chapter", .{ .root_source_file = chapter });
    return &b.addRunArtifact(b.addTest(.{ .root_module = m })).step;
}

/// A host-target module, for the lint tool, the matrix runner and the escape tests.
fn hostModule(b: *std.Build, root: []const u8) *std.Build.Module {
    return b.createModule(.{ .root_source_file = b.path(root), .target = b.graph.host, .optimize = .ReleaseSafe });
}

fn hostExe(b: *std.Build, name: []const u8, root: []const u8) *std.Build.Step.Compile {
    return b.addExecutable(.{ .name = name, .root_module = hostModule(b, root) });
}

fn exe(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    name: []const u8,
    root: []const u8,
    imports: []const std.Build.Module.Import,
) *std.Build.Step.Compile {
    return b.addExecutable(.{ .name = name, .root_module = b.createModule(.{
        .root_source_file = b.path(root),
        .target = target,
        .optimize = .ReleaseSafe,
        .imports = imports,
    }) });
}

/// The lint tool runs from the repository root on every invocation: its input is the whole
/// tree, which the build cache cannot hash.
fn runLint(b: *std.Build, lint: *std.Build.Step.Compile, release: bool) *std.Build.Step.Run {
    const run = b.addRunArtifact(lint);
    run.setCwd(b.path("."));
    run.has_side_effects = true;
    if (release) run.addArg("--release");
    return run;
}

/// `ci` builds the package as `zig build` does and checks its maintainer scripts (LG-03, BL-08).
fn ciPackage(b: *std.Build, ci: *std.Build.Step) void {
    ci.dependOn(b.getInstallStep());
    const sc = b.addSystemCommand(&.{ "shellcheck", "--shell=sh" });
    for ([_][]const u8{ "postinst", "prerm", "postrm" }) |f| sc.addFileArg(b.path(b.fmt("packaging/{s}", .{f})));
    ci.dependOn(&sc.step);
}

/// The one package of 11-packaging sec. 2: the products stripped, the tree staged by
/// `tools/debstage.zig` with the chapter's modes in byte order of its paths (RE-02), and built
/// with `dpkg-deb`. Owners other than root, the worker's file capabilities and the gateway's
/// set-user-ID bit are set by the post-install script (MS-02).
fn package(
    b: *std.Build,
    daemon: *std.Build.Step.Compile,
    worker: *std.Build.Step.Compile,
    zc: *std.Build.Step.Compile,
    zmodel: *std.Build.Step.Compile,
    libzcore: *std.Build.Step.Compile,
) *std.Build.Step.InstallFile {
    const gen = b.addWriteFiles();
    const header = gen.add("zcore.h", zcore_header.text); // from its one source, no C (STANDARD LG-02)
    const control = gen.add("control", controlText(b));
    const doc = "usr/share/doc/zethro-core/";
    const Entry = struct { mode: []const u8, path: []const u8, src: std.Build.LazyPath };
    var list: std.ArrayListUnmanaged(Entry) = .empty;
    const fixed = [_]Entry{
        .{ .mode = "755", .path = "usr/sbin/zcored", .src = stripped(b, daemon) },
        .{ .mode = "755", .path = "usr/libexec/zcore/zcore-worker", .src = stripped(b, worker) },
        .{ .mode = "755", .path = "usr/sbin/zmodel", .src = stripped(b, zmodel) },
        .{ .mode = "755", .path = "usr/bin/zc", .src = stripped(b, zc) },
        .{ .mode = "644", .path = "usr/lib/x86_64-linux-gnu/libzcore.so.1", .src = stripped(b, libzcore) },
        .{ .mode = "644", .path = "usr/include/zcore.h", .src = header },
        .{ .mode = "644", .path = "usr/share/zethro-core/profiles/coding-agent.zon", .src = b.path("profiles/coding-agent.zon") },
        .{ .mode = "644", .path = "usr/lib/systemd/system/zcored.service", .src = b.path("packaging/zcored.service") },
        .{ .mode = "644", .path = "usr/lib/systemd/system/run-zmodel.mount", .src = b.path("packaging/run-zmodel.mount") }, // MP-07
        .{ .mode = "644", .path = "usr/lib/sysusers.d/zethro-core.conf", .src = b.path("packaging/sysusers.conf") },
        .{ .mode = "644", .path = "usr/lib/tmpfiles.d/zethro-core.conf", .src = b.path("packaging/tmpfiles.conf") }, // MP-07
        .{ .mode = "644", .path = "usr/lib/modules-load.d/zethro-core.conf", .src = b.path("packaging/modules-load.conf") }, // NF-06
        .{ .mode = "644", .path = doc ++ "copyright", .src = b.path("packaging/copyright") },
        .{ .mode = "644", .path = doc ++ "changelog.gz", .src = gzip(b, b.path("packaging/changelog"), "changelog.gz") },
        .{ .mode = "644", .path = doc ++ "README.md", .src = b.path("README.md") },
        .{ .mode = "644", .path = "usr/share/lintian/overrides/zethro-core", .src = b.path("packaging/lintian-overrides") },
        .{ .mode = "644", .path = "usr/share/man/man1/zc.1.gz", .src = gzip(b, b.path("packaging/zc.1"), "zc.1.gz") },
        .{ .mode = "644", .path = "usr/share/man/man8/zcored.8.gz", .src = gzip(b, b.path("packaging/zcored.8"), "zcored.8.gz") },
        .{ .mode = "644", .path = "usr/share/man/man8/zmodel.8.gz", .src = gzip(b, b.path("packaging/zmodel.8"), "zmodel.8.gz") },
        .{ .mode = "755", .path = "DEBIAN/postinst", .src = b.path("packaging/postinst") },
        .{ .mode = "755", .path = "DEBIAN/prerm", .src = b.path("packaging/prerm") },
        .{ .mode = "755", .path = "DEBIAN/postrm", .src = b.path("packaging/postrm") },
        .{ .mode = "644", .path = "DEBIAN/control", .src = control },
        .{ .mode = "644", .path = "DEBIAN/shlibs", .src = b.path("packaging/shlibs") },
        .{ .mode = "644", .path = "DEBIAN/triggers", .src = b.path("packaging/triggers") },
    };
    list.appendSlice(b.allocator, &fixed) catch @panic("OOM");
    for (shipped_profiles) |f| list.append(b.allocator, .{ .mode = "644", .path = b.fmt("usr/share/zcore/profiles/{s}", .{f[1]}), .src = b.path(b.fmt("profiles/{s}", .{f[1]})) }) catch @panic("OOM");
    for (spec_chapters) |ch| list.append(b.allocator, .{ .mode = "644", .path = b.fmt(doc ++ "spec/{s}", .{ch}), .src = b.path(b.fmt("docs/spec/{s}", .{ch})) }) catch @panic("OOM");
    const stage = b.addRunArtifact(hostExe(b, "debstage", "tools/debstage.zig"));
    const root = stage.addOutputDirectoryArg("root");
    for (list.items) |e| {
        stage.addArgs(&.{ e.mode, e.path });
        stage.addFileArg(e.src);
    }
    const deb_name = b.fmt("zethro-core_{s}_amd64.deb", .{manifest.version});
    // BL-05; argument vector, no shell (ZC-03).
    // The compressor, level and threads named, not dpkg's defaults (RE-01).
    const deb = b.addSystemCommand(&.{ "dpkg-deb", "--root-owner-group", "-Zxz", "-z6", "--threads-max=1", "--build" });
    cleanEnv(b, deb);
    deb.setEnvironmentVariable("SOURCE_DATE_EPOCH", sourceDateEpoch(b)); // RE-02
    deb.addDirectoryArg(root);
    const out = deb.addOutputFileArg(deb_name);
    return b.addInstallFile(out, b.fmt("deb/{s}", .{deb_name}));
}

/// The reproducibility test (11-packaging RE-04): two fresh clones built apart, compared; its
/// unit tests join `test_step`.
fn addRepro(b: *std.Build, test_step: *std.Build.Step) *std.Build.Step.Run {
    const repro_tool = hostExe(b, "repro", "tools/repro.zig");
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = repro_tool.root_module })).step);
    const repro = b.addRunArtifact(repro_tool);
    const here = b.root.toString(b.allocator) catch @panic("OOM");
    repro.addArgs(&.{ b.graph.zig_exe, here });
    _ = repro.addOutputDirectoryArg("repro"); // the work directory, under this build's cache
    repro.has_side_effects = true;
    b.step("repro", "Build the package twice from fresh clones and compare (RE-04)").dependOn(&repro.step);
    return repro;
}

/// A packaging step's environment: only the search path, the C locale and UTC, so nothing of the
/// host's (`TAR_OPTIONS`, `GZIP`, the locale) reaches an output or the step's cache key (RE-03).
fn cleanEnv(b: *std.Build, r: *std.Build.Step.Run) void {
    r.clearEnvironment();
    r.setEnvironmentVariable("PATH", b.graph.environ_map.get("PATH") orelse "/usr/bin:/bin");
    r.setEnvironmentVariable("LC_ALL", "C");
    r.setEnvironmentVariable("TZ", "UTC");
}

/// RE-02: `-Dsource-date-epoch` (an unsigned integer), else the commit time of this tree's own
/// repository, else 0 with a warning -- never the clock.
fn sourceDateEpoch(b: *std.Build) []const u8 {
    if (b.option([]const u8, "source-date-epoch", "Archive time of the package (RE-02); default the commit time")) |v| {
        _ = std.fmt.parseInt(u64, v, 10) catch @panic("-Dsource-date-epoch: not an unsigned integer");
        return v;
    }
    const here = b.root.toString(b.allocator) catch @panic("OOM");
    var code: u8 = 0;
    // The tree must be the repository's top, not a directory inside another repository.
    const top = b.runAllowFail(&.{ "git", "-C", here, "rev-parse", "--show-toplevel" }, &code, .ignore) catch return noEpoch();
    if (!std.mem.eql(u8, std.mem.trim(u8, top, " \n"), here)) return noEpoch();
    const out = b.runAllowFail(&.{ "git", "-C", here, "-c", "log.showSignature=false", "show", "-s", "--format=%ct", "HEAD" }, &code, .ignore) catch return noEpoch();
    const t = std.mem.trim(u8, out, " \n");
    _ = std.fmt.parseInt(u64, t, 10) catch return noEpoch();
    return t;
}

fn noEpoch() []const u8 {
    std.debug.print("warning: no commit time for the package; SOURCE_DATE_EPOCH=0 (RE-02)\n", .{});
    return "0";
}

/// The package's control file (11-packaging sec. 2, PK-01).
fn controlText(b: *std.Build) []const u8 {
    return b.fmt(
        \\Package: zethro-core
        \\Version: {s}
        \\Architecture: amd64
        \\Maintainer: Geo <zethro.nest@gmail.com>
        \\Depends: libc6, libseccomp2, nftables, libcap2-bin, passwd, systemd
        \\Section: admin
        \\Priority: optional
        \\Description: supervisor for software agents on Linux
        \\ Runs each agent in a cell under every boundary Linux offers, with its rights as
        \\ capabilities, its actions in a signed ledger, and its state in snapshots.
        \\
    , .{manifest.version});
}

/// The chapters of `docs/spec/` the package carries (11-packaging sec. 2).
const spec_chapters = [_][]const u8{
    "01-overview.md", "02-cells.md",  "03-capabilities.md", "04-ledger.md",     "05-snapshots.md", "06-network.md",
    "07-security.md", "08-models.md", "09-testing.md",      "10-interfaces.md", "11-packaging.md",
};
/// The shipped profiles' files under `profiles/`, and the names their test embeds them by (PK-06).
const shipped_profiles = [_][2][]const u8{ .{ "opencode_cell", "opencode/cell.zon" }, .{ "opencode_json", "opencode/opencode.json" }, .{ "opencode_readme", "opencode/README" } };

/// A product without debug sections or symbol table, by binutils' `strip` (`zig objcopy` does not, in 0.17.0).
fn stripped(b: *std.Build, c: *std.Build.Step.Compile) std.Build.LazyPath {
    const r = b.addSystemCommand(&.{ "strip", "--strip-all", "--remove-section=.comment", "-o" });
    const out = r.addOutputFileArg(c.name);
    r.addFileArg(c.getEmittedBin());
    return out;
}

/// `src` compressed with `gzip -9n` (no name or time in the header, RE-03).
fn gzip(b: *std.Build, src: std.Build.LazyPath, name: []const u8) std.Build.LazyPath {
    const r = b.addSystemCommand(&.{ "gzip", "-9nc" });
    cleanEnv(b, r); // no `GZIP` options from the host (RE-03)
    r.addFileArg(src);
    return r.captureStdOut(.{ .basename = name });
}
