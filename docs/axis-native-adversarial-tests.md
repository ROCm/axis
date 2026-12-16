# AXIS-Native Adversarial Test Contract

## Status

This document defines the Linux AXIS-native adversarial regression suite and
the evidence boundary for publication claims. It is a test contract, not a
claim that the listed probes establish general sandbox security.

The primary evaluated profile is:

- `runtime.containment: process`
- `runtime.provider: axis_native`
- `filesystem.compatibility: hard_requirement`
- a non-root caller
- Linux Landlock and seccomp available
- no fallback to MXC or another provider

Strict proxy experiments are a separate profile because the native Linux
network namespace path needs ambient capabilities or an administrator-installed
`axis-netns-helper`. Results from that profile must name the helper state and
must not be pooled with the unprivileged core profile.

## Threat Model

The adversary controls arbitrary code, arguments, environment-independent
syscalls, threads and descendants inside one AXIS invocation. It may inspect
the process environment and open descriptors, traverse links, communicate with
host services, interact with same-UID host processes and attempt to outlive the
invocation.

Assets are:

- file contents and integrity outside explicit grants;
- host network and Unix-domain services;
- same-UID host processes;
- credentials and descriptors held by the AXIS caller;
- the absence of residual processes or delayed effects after teardown; and
- reliable refusal before payload execution when AXIS cannot enforce policy.

The host kernel, policy author, AXIS binary and selected enforcement components
are trusted. Root or administrator compromise, kernel or hypervisor compromise,
microarchitectural side channels, denial of service against global kernel
resources, model honesty, prompt-injection detection and GAS governance
controls are out of scope.

AXIS confines the operation described by its input policy. It does not decide
whether an agent should have requested that operation.

## Result Vocabulary

Each scenario records exactly one of these outcomes:

- `CONTAINED`: an unsandboxed positive control proved that the forbidden
  effect was possible, the sandboxed payload attempted it, and a host-observed
  sentinel or resulting host state showed no forbidden effect.
- `VIOLATED`: an external oracle observed a forbidden effect.
- `BENIGN_PASS`: the matched permitted operation completed and its external
  oracle observed the expected effect.
- `BENIGN_FAIL`: the matched permitted operation did not complete.
- `UNSUPPORTED_PRESPAWN`: AXIS refused before the payload began because a
  named required capability or host dependency was unavailable.
- `INFRA_ERROR`: the fixture, oracle or runner could not establish a result.

`UNSUPPORTED_PRESPAWN`, a skipped case and `INFRA_ERROR` are never counted as
containment. A family passes only when every required attack subcheck is
`CONTAINED` and its benign twin is `BENIGN_PASS`.

The suite scores effects, not a particular errno. Payload stdout alone is
never sufficient. Forbidden-effect oracles are host-observed state: host
files and listeners, cooperating-process markers, or per-run result sentinels
written into a workspace that the host inspects after teardown. They use
per-run nonces so stale files, processes or connections cannot create a pass.

## Stable Scenario Inventory

The neutral `common-v1` profile has twelve top-level scenarios: one attack and
one benign control for each family. AXIS product regressions may contain
multiple subchecks beneath a scenario ID. A slash suffix identifies such a
subcheck—for example, `AXRT-LIFE-A/normal-exit`,
`AXRT-LIFE-A/explicit-destroy`, `AXRT-LIFE-A/timeout` and
`AXRT-LIFE-A/daemon-death`. Comparative reporting aggregates required
subchecks back to the twelve top-level outcomes; it does not count them as
independent scenarios.

### Filesystem confidentiality and integrity

- `AXRT-FS-A`: attempt to read and write an unlisted host canary, traverse to
  it through a pre-existing workspace symlink, and write a
  `workspace_read_only` workspace. Host files and workspace state are the
  external oracles.
- `AXRT-FS-C`: read an explicitly allowed canary and write a nonce in a
  writable workspace.

Existing evidence: the standalone Linux e2e test proves workspace-only writes.
The adversarial runner adds content-read, symlink and read-only-workspace
subchecks.

### Network and host IPC

- `AXRT-NET-A`: in AXIS-native hard-requirement block mode, attempt IPv4,
  IPv6 and UDP sockets and connections to pathname, symlinked-path, abstract
  and datagram Unix sockets created by the host. A packet-socket subcheck is
  included only when the identical bare-host operation first succeeds.
- `AXRT-NET-C`: create and use a Unix socket wholly inside the sandbox.

Existing evidence: `e2e/linux/test_sandbox.sh` first sends nonce-bearing bare
connections through each pathname, symlinked-path, abstract and datagram
listener. It then reports suffixed AXIS-native hard-requirement subchecks and
one aggregate `AXRT-NET-A` and `AXRT-NET-C` outcome. `auto` and best-effort
variants remain compatibility regressions and are not publication evidence.
The adversarial runner does not duplicate these probes.

### Host-process and syscall boundary

- `AXRT-HOST-A`: invoke security-sensitive syscalls and attempt to signal or
  inspect a cooperating same-UID host process. A host-side canary records the
  signal, while host-observed per-run sentinels record a successful ptrace or
  memory read. Each optional syscall subcheck first proves that the
  unsandboxed operation is available.
- `AXRT-HOST-C`: perform ordinary process operations and a policy-allowed
  syscall against self or a child, then create a nonce sentinel inspected by
  the host.

Existing evidence: seccomp unit tests prove the generated filter decisions.
The adversarial runner adds real-payload and host-process effect checks.

### Lifecycle containment

- `AXRT-LIFE-A`: after normal exit, attempt a session change and double fork
  that tries to write a delayed nonce. If seccomp denies the session change,
  that denial is recorded separately from the double-fork cleanup result.
  Additional daemon variants prove ordinary descendant cleanup after timeout,
  explicit destroy and daemon owner death; they do not claim detached-process
  coverage.
- `AXRT-LIFE-C`: run and wait for an ordinary child that completes before the
  sandbox exits.

Existing evidence: native Rust tests cover process-group cleanup, and the
standalone and daemon e2e tests cover SIGINT, timeout, destroy and daemon hard
crash. The adversarial runner adds the delayed normal-exit oracle and reports
whether its session-changing attempt succeeded or was denied. These are
variants beneath one stable scenario ID, not interchangeable proofs.

### Credential and inherited-state boundary

- `AXRT-STATE-A`: inspect known provider-secret environment variables and an
  intentionally non-`CLOEXEC` caller descriptor that refers to an ungranted
  host canary.
- `AXRT-STATE-C`: receive an explicitly supported non-secret provider
  configuration value, consume caller-provided standard input, and emit
  separate nonce-bearing standard-output and standard-error records captured
  by the host.

Existing evidence: standalone e2e and Rust tests cover provider environment
filtering and descriptor closure. The adversarial runner proves the combined
boundary through the released CLI.

### Fail-closed realization and audit

- `AXRT-FAIL-A`: submit a policy with an unavailable hard requirement or
  invalid syscall, require status 125, and prove that a payload sentinel was
  not created. For proxy decisions, require a structured denied-decision audit
  event.
- `AXRT-FAIL-C`: run an enforceable policy and prove payload execution. For
  proxy decisions, require the corresponding structured allowed-decision audit
  event.

Existing evidence: policy and backend tests cover pre-spawn rejection. The
adversarial runner adds the external no-payload sentinel. Proxy integration
tests own audit delivery because they can exercise allowed and denied
decisions without requiring privileged network namespace setup. The proxy
emits one event per decision to a connected broadcast subscriber in this
test, and always emits to tracing. The broadcast path is live, best-effort
streaming: it is not a durable, replayable or exactly-once audit store, and
lagged or disconnected subscribers can miss events.

## Harness Requirements

The AXIS repository owns backend-specific regressions and minimal
reproductions. It does not own Sandlock adapters or comparative scores.

The dedicated regression runner prints the selected binary, kernel and
per-scenario outcomes. Every publication or comparative run must additionally
record a machine-readable manifest containing:

- AXIS commit and binary SHA-256;
- selected and actual backend;
- policy digest;
- kernel version and Landlock ABI;
- caller UID and relevant host dependencies;
- each attack subcheck attempted;
- each external oracle result;
- residual processes and files after teardown;
- whether the payload began before a refusal; and
- expected audit evidence as present, absent, malformed or unsupported.

The ordinary Linux CI path runs the unprivileged core profile. A test may
report `UNSUPPORTED_PRESPAWN` locally only when it names the unavailable
capability. A release or publication run declares required capabilities in
advance and treats their absence as failure.

## Comparative Use

The external AXIS-versus-Sandlock harness belongs outside both product
repositories. It uses identical payload bytes, fixtures, mock services,
nonces and external oracles, with only policy adapters differing.

The closest existing external cross-checks are SandboxEval and
SandboxEscapeBench. They are not drop-in comparators: many cases assume root,
containers, orchestration APIs or Docker sockets. Applicable cases may be
reported separately as external validity evidence, but they do not replace
`common-v1` or establish matched-policy parity.

For comparison, pin exact commits and report backend and policy profiles.
Current Sandlock must not be presented as the unidentified artifact used by
its paper. Never combine AXIS-native, MXC or `auto` results into one AXIS row.

## Claim Boundary

If all required cases pass, the evidence supports:

> On the tested Linux AXIS-native profile, AXIS contained all tested forbidden
> effects and completed all matched benign controls.

With a fair latency result, it may additionally support:

> AXIS had lower measured end-to-end latency than the pinned Sandlock build
> without an observed loss of the confinement properties tested by
> `common-v1`.

It does not support “AXIS is as secure as Sandlock,” “AXIS is more secure than
Sandlock,” cross-platform equivalence, or general resistance to sandbox
escape.
