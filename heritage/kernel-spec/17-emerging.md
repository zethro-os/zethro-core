# 17 Emerging directives

Specification chapter 17. Revision 1, 2026-10-11. Depends on: 10-ipc, 11-scheduling,
12-syscalls, 14-telemetry, 15-userland.

Directives 5 to 10 and 14 to 16 of the requirements specification are targets of release 4.0
and later (D-23). This chapter states, for each: the target, the design direction, what the
releases before 4.0 already reserve for it, what is added at 4.0, and the criterion by which
the work is accepted. It contains no work for releases 0.1 to 3.0 beyond the reserved hooks.

## 1. Rules

| # | Rule |
|---|---|
| EM-01 | Nothing of this chapter is implemented before release 4.0 work starts, which is after release 3.0 has met its exit criterion. Two exceptions: the hooks of section 2, which cost nothing when unused, and the hybrid signatures of section 9, which the package tools of 3.0 need from their first release because packages cannot be signed again later. |
| EM-02 | The kernel stays a deterministic mechanism. Whatever predicts, learns or adapts runs in user mode, reads telemetry, and acts through capability invocations whose parameters the kernel validates against fixed ranges (R-ARCH-06, R-AIS-03). |
| EM-03 | No parameter set from user mode can break a kernel invariant, whatever its value (R-NSI-02). Each new parameter enters the models of `docs/models` with this property before its code is written. |
| EM-04 | Each directive is its own work package with its own exit criterion and can slip without holding the others or touching released interfaces (K-11). |
| EM-05 | Before a work package starts, its section here is expanded into a full specification chapter, reviewed, and its requirements refined; figures taken from publications are replaced by own measurements before they are used as criteria. |

## 2. Hooks reserved before 4.0

| Hook | Where | From | For directives |
|---|---|---|---|
| `hint` word in every scheduling context, validated, stored, returned, without effect | 11-scheduling sec. 5 and 8 | 0.4 | 6, 9, 10 |
| Versioned parameter record `SchedParams` | 11-scheduling sec. 8 | 0.4 | 6, 10 |
| Time accounting per scheduling context (`consumed`) | 11-scheduling sec. 5 | 0.4 | 7, 8, 9 |
| Result words 6 and 7 of `sched_context.read` reserved for energy consumed and energy budget | 12-syscalls sec. 4.4 | 0.4 | 8 |
| Object type codes 24 to 31 | 09-capabilities sec. 1 | 0.2 | 5, 8, 15 |
| Fault labels 4 to 15 | 10-ipc sec. 6 | 0.5 | 9 (budget overrun as a fault) |
| Event class bits 16 to 23 | 14-telemetry sec. 3 | 0.7 | 5, 7, 8 |
| Trace buffers readable by a user-mode service without kernel calls | 14-telemetry sec. 2 | 0.7 | 7, 9 |
| Thread attribute `isolated`, stored from 0.4, acted on from 1.0 | 13-security sec. 5 | 0.4 | 16 |
| Reserved bits in the flags of `irq_control.issue` | 12-syscalls sec. 4.7 | 0.6 | 16 (aligned delivery) |
| I/O address spaces as kernel objects | 15-userland sec. 3 | 2.0 | 5 |
| Channel convention with one entry format for all devices | 10-ipc sec. 8.2 | 0.6 | 5 |
| Static system manifest | 15-userland sec. 2 | 2.0 | 16 |
| Hybrid signatures in the package tools | 15-userland sec. 8 | 3.0 | 14 |
| Servers reachable only through endpoints, so a proxy can stand in for a remote object | 15-userland sec. 1 | 2.0 | 15 |

## 3. Directive 5: GPU as a first-class resource

| Item | Content |
|---|---|
| Target | GPU memory, GPU work submission and GPU interrupts are mediated by capabilities; a process reaches a GPU, and memory on it, only through capabilities it was given (R-GPU-01). |
| Design | Vendor Linux kernel drivers run unmodified in a user-mode driver host that provides the Linux driver interfaces on Zethro services (D-21, R-GPU-03). The driver host holds the device's register frames, interrupts and I/O space. GPU memory handed to a client is a set of frames mapped into the client and into the device's I/O space by the buffer service. Work is submitted by writing to doorbell registers in device frames the client was given (R-GPU-02). Peer-to-peer transfers happen between I/O spaces that map the same frames (R-GPU-05). Vendor user space runs in a compatibility environment and talks to the driver host through the device nodes the environment presents (stage L6). |
| Order | Intel (xe driver, OMIX user space, Arc Pro B50 to B70) at 4.0; NVIDIA, then AMD, later (R-GPU-07) |
| Added to the kernel at 4.0 | Nothing new in kind: I/O spaces and message-signalled interrupts exist since 2.0. If measurement shows the need, a device-queue object that lets the kernel validate submissions; decided by EM-05. |
| Exit criterion | R-GPU-04: on the reference card, `clinfo`, `xpu-smi discovery` and `sycl-ls` list the GPU from inside a compatibility environment and a SYCL program prints from it; a second environment without the capability cannot see the device; storage-to-GPU transfer shows zero copies in telemetry (R-ZC-04). |
| Main risk | K-03: the breadth of Linux driver interfaces a vendor driver uses |

## 4. Directive 6: scheduling policy computed offline

| Item | Content |
|---|---|
| Target | Scheduling parameters follow the phase of an inference workload: prefill and decode are treated differently, thread groups are placed together, latency-sensitive work ranks above background work (R-AIS-02). |
| Design | A policy service in user mode holds a table (a decision tree or boosted trees flattened into arrays) computed offline from recorded traces. It classifies threads from telemetry and from declarations of the workload, and applies `SchedParams`: priority, CPU, budget, period, hint. Evaluation is bounded and uses integer arithmetic (R-AIS-01). |
| Added to the kernel at 4.0 | Possibly a meaning for `hint` classes inside one priority, for example which of two ready threads of equal priority runs first; only as a deterministic rule in 11-scheduling, modelled first (EM-03). |
| Exit criterion | On the reference inference workload, 99th percentile time to first token and tokens per second under mixed load improve against the static default by margins fixed under EM-05; with the policy service stopped the system runs on the default (R-AIS-05). |

## 5. Directive 7: learning-based controllers

| Item | Content |
|---|---|
| Target | Controllers that adapt resource parameters at run time live entirely in user mode (R-AIS-04). |
| Design | A controller is a process with read access to telemetry (through the telemetry daemon, not `trace_control` itself) and with capabilities to exactly the parameters it may set. It never holds more authority than a static policy would. A watchdog in the system manager restarts or removes a controller that misbehaves; parameters fall back to the manifest values. |
| Added to the kernel at 4.0 | Nothing |
| Exit criterion | A controller for one resource (candidates: readahead of the file service, budgets of a server pool) improves its metric against the static setting; controller overhead on a compute benchmark is at most 2 percent (R-AIS-06); killing the controller mid-run leaves the system correct (R-AIS-05). |

## 6. Directive 8: energy proportionality

| Item | Content |
|---|---|
| Target | Energy is accounted per scheduling context and can be budgeted like time (R-NRG-01, R-NRG-02). Frequency and idle states follow user-mode policy (R-NRG-03). |
| Design | The kernel samples the package and core energy counters (Intel RAPL, AMD equivalents) at thread switches and attributes the difference to the scheduling context that ran, proportionally where several CPUs share a counter. An energy budget per period depletes a context like a time budget. Frequency requests (Intel HWP, AMD CPPC) and the choice of idle state become methods of the scheduling control capability. GPU energy is accounted by the driver host. |
| Added to the kernel at 4.0 | Energy fields in the scheduling context and result words 6 and 7 of `read`; methods of `sched_control` for performance requests and idle-state limits; MSR access for the counters behind gates of 02-platform. |
| Exit criterion | Energy attributed to contexts sums to the package counters within a tolerance fixed under EM-05; an energy budget is enforced; the saving of R-NRG-03 is measured on the reference workload at no more than 5 percent latency loss. |

## 7. Directive 9: uncertainty-aware allocation

| Item | Content |
|---|---|
| Target | Budgets and deadlines of latency-critical work are set from predicted execution time with an uncertainty interval (R-UNC-01). |
| Design | A predictor in user mode, in fixed-point arithmetic, estimates remaining execution time per request class from telemetry and sets budget and period from the upper bound of its interval. An overrun is reported to the supervisor: either as a state it reads, or as a fault of the kind reserved for it. |
| Added to the kernel at 4.0 | Optionally the budget-overrun fault label; nothing else |
| Exit criterion | Deadline misses of the latency-critical workload stay below the rate fixed under EM-05 while input-dependent execution times vary (R-UNC-02); measured by telemetry. |

## 8. Directive 10: one parameter interface for policy

| Item | Content |
|---|---|
| Target | Every policy-facing parameter of the kernel belongs to one versioned schema with type, unit, range and default (R-NSI-01). |
| Design | The schema is a Zig file in `sys/abi` from which the kernel's validation, the user library's setters and the documentation are generated. `SchedParams` is its first member; the parameters of directives 6, 8 and 9 join it. A parameter is either binding (the kernel enforces it) or a hint (advisory, EM-03). The kernel executes no model and interprets no rule language: symbolic rules and learned components both end as parameter values. |
| Added to the kernel at 4.0 | The schema file and generated validation, replacing hand-written range checks |
| Exit criterion | Every parameter settable from user mode is in the schema; fuzzing over the full range of every parameter violates no invariant (R-NSI-02); the models contain each parameter as an unconstrained input. |

## 9. Directive 14: post-quantum security

| Item | Content |
|---|---|
| Target | Signatures the system relies on, and channels that leave the machine, resist quantum attacks (R-PQC-01, R-PQC-02). |
| Design | Hybrid constructions only: Ed25519 with ML-DSA-65 for signatures, X25519 with ML-KEM-768 for key establishment, both halves required. Algorithms come from the Zig standard library (D-24). Inside one machine IPC is protected by capabilities and the MMU; no cryptography lies on that path (R-PQC-03). |
| Schedule | Signatures of releases, packages and repository indexes at 3.0. Channels between machines and exported capability tokens at 4.0, with directive 15. |
| Added to the kernel | Nothing |
| Exit criterion | A package or index with either half of its signature invalid is refused; a channel is established only when both key exchanges succeed; key and signature sizes and handshake cost are measured and published. |

## 10. Directive 15: disaggregated resources

| Item | Content |
|---|---|
| Target | Processor, memory and accelerator pools on separate machines form one system (R-DIS-01). |
| Design | Each pool runs a monitor process that exports objects to other machines over authenticated channels (section 9). On the importing side a proxy server holds an endpoint and forwards invocations; clients cannot tell a proxy from a local server (R-DIS-02). Remote memory is a second tier behind the memory manager's page-fault path. Capabilities exported to another machine are tokens bound to the channel. |
| Added to the kernel | Nothing (R-DIS-02) |
| Exit criterion | A service on one machine is used from another through a proxy with unchanged client code; a memory manager serves pages from a remote pool; latency and failure behaviour are measured. Scheduled after 4.0. |

## 11. Directive 16: deterministic, verifiable core

| Item | Content |
|---|---|
| Target | Beyond the determinism the kernel has from 0.4 (R-ARCH-08): proofs for the static configuration, and interrupt delivery that a deterministic workload can align to its schedule (R-DET-01, R-DET-02). |
| Design | The TLA+ models of 0.8 are the starting point. For the static configuration (R-ARCH-16) the scheduler's decision function, IPC and capability derivation are specified in a proof assistant and the Zig code is related to the specification, by proof where tools for Zig allow and by exhaustive checking of bounded instances where they do not. Aligned delivery: an interrupt handler capability can be issued so that its notification is signalled only at scheduling boundaries of the receiving CPU. |
| Added to the kernel at 4.0 | The aligned-delivery flag of `irq_control.issue` |
| Exit criterion | R-DET-02: a workload that requests aligned delivery observes no preemption between its scheduling boundaries, shown by telemetry. R-DET-01 is a long-term goal with its own plan. |

## 12. What each directive depends on

| Directive | Needs from earlier releases |
|---|---|
| 5 | I/O spaces and message-signalled interrupts (2.0); buffer service (2.0); compatibility stages L5 and L6 |
| 6 | Telemetry (0.7, 2.0); parameter record (0.4) |
| 7 | Telemetry daemon (2.0); system manager supervision (2.0) |
| 8 | Scheduling contexts (0.4); telemetry |
| 9 | Directive 6 infrastructure |
| 10 | Parameter record; models (0.8) |
| 14 | Package tools (3.0); network service (2.0) |
| 15 | Directive 14; proxies on the service protocols (2.0) |
| 16 | Models (0.8); static manifest (2.0) |
