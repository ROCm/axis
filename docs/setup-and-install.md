# Setup And Install

This page is the operational setup guide for fresh machines. It separates the
base AXIS install from optional host features so the quickstart remains
unprivileged while stronger isolation modes have clear prerequisites.

## Recommended Install

Install release artifacts first:

Prebuilt archives are published for Linux x86-64, macOS Apple silicon, and
Windows x86-64. Other operating-system and architecture combinations require a
source build until a matching release job is added.

```bash
# Linux / macOS
curl -sSf https://raw.githubusercontent.com/ROCm/axis/main/install.sh | sh
```

Windows installation requires PowerShell 7 or later, invoked as `pwsh`. Install
it from <https://aka.ms/powershell-release> before running the installer.

```powershell
# PowerShell 7 on Windows
irm 'https://raw.githubusercontent.com/ROCm/axis/main/install.ps1' | iex
```

On Linux, release archives and packages include `axis`, `axisd`,
`axis-seccomp-launcher`, and the MXC `lxc-exec` executor. The default install
does not install setuid content, grant file capabilities, configure cgroups,
enable VM features, or modify firewall rules.
Windows archives include the pinned MXC `wxc-exec.exe` used by the default
ProcessContainer path.

Verify the basic process sandbox:

```bash
axis --version
axis run -- python3 -c 'print("hello from axis")'
```

The default Linux quickstart uses MXC Bubblewrap process containment,
AXIS-owned seccomp filtering, `network.mode: block`, and no requested cgroup
resource limits.

Policies with `network.mode: allow` or `network.mode: proxy` on the default
MXC Bubblewrap path run the workload in a private network namespace that MXC
connects through `slirp4netns`. Those modes additionally need `slirp4netns`,
`unshare` and `nsenter` (util-linux), `iptables`, `ip6tables`,
`iptables-restore`, and `ip6tables-restore` in `/usr/sbin`, `/usr/bin`,
`/sbin`, or `/bin`, plus the `/dev/net/tun` device. The `.deb` and `.rpm`
packages pull them in as recommended packages, but `install.sh` does not, so
on such hosts an administrator installs them once, for example with
`sudo apt-get install -y slirp4netns iptables` (see
[Linux Host Packages](#linux-host-packages)); `network.mode: block` works
without them. AXIS rejects such policies
before launch when any of them is missing; MXC itself still checks the rest of
its prerequisites, such as a usable iptables backend and user-namespace
support, when it starts and fails closed. The workload cannot connect to the
host's loopback interface directly in either mode. In proxy mode, a loopback
endpoint named in `network.policies` is reachable through the AXIS proxy, which
connects to it on the host; no other host loopback port is. Proxy mode no
longer sets `NO_PROXY`, so an HTTP client that honors `HTTP_PROXY` sends its
requests for the workload's own loopback servers to the proxy as well. A
workload that needs those sets `NO_PROXY` for that client.

AXIS gives the MXC executor the fixed search path
`/usr/sbin:/usr/bin:/sbin:/bin` and checks for the tools only there. It does
not search `/usr/local` or the caller's `PATH`, so a tool installed only under
`/usr/local` (for example a locally built `slirp4netns`) is reported as
missing. Install the distribution package instead, or, as an administrator,
install the locally built binary as a root-owned executable in one of those
directories, for example
`sudo install -o root -g root -m 0755 slirp4netns /usr/bin/slirp4netns`.

## Build From Source

Source builds require Rust 1.95 or newer because the AXIS Cargo workspace uses
Rust 2024. The repository contains `rust-toolchain.toml`, so `rustup` users can
run the plain `cargo` commands below.

```bash
rustup toolchain install 1.95.0 --profile minimal
cargo build --locked --release -p axis-cli -p axis-daemon -p axis-sandbox --bins
./target/release/axis --version
```

That builds AXIS binaries and `axis-seccomp-launcher`. To run the default Linux
MXC process backend from a source checkout, also build the pinned MXC executor
used by AXIS release jobs (MXC v1.0.0):

```bash
MXC_REPOSITORY=https://github.com/microsoft/mxc
MXC_REF=7bf210247986cb73b1b314df60c2f1109c479c0b
mxc_dir="$(mktemp -d)"
git clone --filter=blob:none "$MXC_REPOSITORY" "$mxc_dir"
git -C "$mxc_dir" checkout "$MXC_REF"
cargo build --release --manifest-path "$mxc_dir/src/Cargo.toml" \
  -p lxc --no-default-features --locked
cp "$mxc_dir/src/target/release/lxc-exec" target/release/lxc-exec
```

Keeping `lxc-exec` in `target/release` is enough for a checkout smoke test
because the AXIS resolver checks the current executable directory. A user-prefix
install can copy all non-privileged binaries without sudo:

```bash
install -d "$HOME/.local/bin"
install -m 0755 \
  target/release/axis \
  target/release/axisd \
  target/release/axis-seccomp-launcher \
  target/release/lxc-exec \
  "$HOME/.local/bin/"
```

Do not root-install checkout-built privileged helpers as part of normal
testing. Privileged helper proofs belong in the gated e2e scripts described
below.

For a Windows source checkout, build the same pinned executor used by release
jobs and place it beside `axis.exe`:

```powershell
.\scripts\setup_windows_mxc.ps1
```

The script keeps its MXC checkout under `%LOCALAPPDATA%\axis-dev\mxc`, pins
the tested upstream revision (MXC v1.0.1, unpatched), builds both release
binaries, and configures the current PowerShell process to use BaseContainer.
Pass `-SkipAxisBuild` when only `wxc-exec.exe` needs rebuilding. See
[third_party/mxc/README.md](../third_party/mxc/README.md) for the pins.

Strict Windows proxy policies need no extra service or elevation: MXC's
`runtimeConfig.networkProxy` mapping installs per-container WFP filters that
allow TCP only to the per-sandbox AXIS proxy endpoint and block other IPv4/IPv6
egress. Blocked bypass attempts are not recorded, so a proxy launch prints a
warning; set `network.bypass_audit: hard_requirement` to refuse such launches
instead. Hosts upgraded from v0.4.0 keep the old `AxisWfpBroker` service until
it is removed; see
[Upgrading From v0.4.0](windows-mxc-1.md#upgrading-from-v040).

Windows `auto` and `mxc` policies use ProcessContainer. `axis_native` is
disabled because the legacy path does not enforce the AXIS policy boundary.
The supported policy slice includes filesystem read-only/read-write allowlists,
non-overlapping deny rules that are redundant under BaseContainer default-deny,
a managed Windows profile, child-tree process/aggregate-memory/CPU limits,
default allow/block networking, and BaseContainer strict proxy routing. Nested
deny rules and other unmapped Windows process-policy surfaces fail before
launch. AXIS leaves MXC's upstream
BaseContainer-first tier selection intact and always emits
`fallback.allowDaclMutation=false`. An unavailable BaseContainer therefore fails
closed instead of selecting an older AppContainer/DACL tier or temporarily
changing host ACLs.

MXC 1.x BaseContainer has no least-privilege (LPAC) mode, so the child keeps
the caller's user SID inside the container: system locations and the user's
registry hive stay readable, and `process.identity: isolated` is rejected. In
strict proxy mode MXC requires inbound connections to be allowed; whether
private-network peers can reach a sandbox listener then depends on the host
firewall. See [Windows MXC 1.x Backend](windows-mxc-1.md). AXIS does not select
an older tier solely to gain a feature, including ConPTY, that the current
BaseContainer API cannot provide.

## Install An Unreleased Build

To try `main` or a pull request before a nightly or release contains it, build
an install archive from a checkout of the branch and install it with the
regular installer.

Linux x86-64:

```bash
scripts/build_install_archive.sh
AXIS_INSTALL_ARCHIVE="$PWD/dist/axis-linux-x86_64.tar.gz" sh install.sh
```

macOS arm64:

```bash
scripts/build_install_archive.sh
AXIS_INSTALL_ARCHIVE="$PWD/dist/axis-macos-aarch64.tar.gz" sh install.sh
```

Windows x86-64, in PowerShell 7:

```powershell
.\scripts\build_install_archive.ps1
$env:AXIS_INSTALL_ARCHIVE = "$PWD\dist\axis-windows-x86_64.zip"; .\install.ps1
```

The scripts build AXIS and the pinned MXC executor (`lxc-exec` on Linux,
`wxc-exec.exe` on Windows), then package them the same way the release and
nightly workflows do. These archives are not signed or attested, so the
installer checks only their checksum. Install them for testing, not in place
of a release.

## Linux Host Packages

The package names below are the common Debian/Ubuntu names. Other
distributions expose the same host features under their native package names.

```bash
# Source builds and local smoke tests
sudo apt-get update
sudo apt-get install -y build-essential curl git python3 bubblewrap

# MXC Bubblewrap allow and proxy network modes (recommended by the AXIS
# packages, installed automatically unless recommended packages are disabled)
sudo apt-get install -y slirp4netns iptables

# Optional LXC container backend
sudo apt-get install -y lxc

# Optional KVM access helper and benchmarking utility
sudo apt-get install -y acl time

# Optional strict native proxy path
sudo apt-get install -y iproute2 iptables
```

`bubblewrap` is required for the Linux MXC Bubblewrap process backend. Packaged
AXIS release artifacts supply the AXIS and MXC executables, but the host still
needs the runtime tools that each selected backend uses.

## Feature Dependency Matrix

| Goal | Required host/runtime dependencies | Privilege model | Verification command |
| --- | --- | --- | --- |
| Basic Linux MXC process sandbox | `axis`, `axis-seccomp-launcher`, safe `lxc-exec`, `bwrap`, unprivileged user namespaces, seccomp-BPF | No admin to launch after packages are installed | `axis run -- python3 -c 'print("hello from axis")'` |
| Linux MXC allow network mode and rootless strict proxy | Basic MXC process sandbox dependencies plus `slirp4netns`, `unshare` and `nsenter` (util-linux), `iptables`, `ip6tables`, `iptables-restore`, `ip6tables-restore`, and `/dev/net/tun`. Without them, AXIS refuses allow- and proxy-mode policies before launch and names what is missing, while `network.mode: block` still works; `runtime.provider: axis_native` runs allow-mode policies on the host network instead | An administrator installs these once (the `.deb` and `.rpm` packages recommend them; `install.sh` does not install host packages); no admin to launch after that | `axis run --policy <allow-mode policy> -- <command>` |
| Linux AXIS-native process sandbox | Linux Landlock ABI v3 or newer, seccomp-BPF; safe system `bwrap` only if using the block-mode fallback | No admin to launch on supported kernels | Set `runtime.provider: axis_native`, then run `axis run --policy <policy> -- <command>` |
| Resource limits | Writable delegated cgroups v2 subtree with `cpu`, `memory`, and `pids` controllers | No admin to launch once the shell has cgroup delegation | `AXIS_REAL_CGROUP_TESTS=1 cargo test --locked -p axis-sandbox gated_real_cgroup` |
| Strict Linux proxy policies without binary allowlists | With a bypass audit trail: `ip`, `iptables`, network namespaces, and either native netns privileges or `axis-netns-helper`. Without those, MXC runs strict proxy rootless on its private network (`slirp4netns`, `/dev/net/tun`) and does not record blocked bypass attempts; see [Linux Setup](linux-setup.md#backend-selection-for-proxy-and-allow-mode) | Privileged setup only for the bypass audit trail | `AXIS_RUN_PRIVILEGED_E2E=1 bash e2e/linux/test_netns_helper_launch.sh` in a disposable runner; rootless: `AXIS_RUN_MXC_PROCESS_E2E=1 bash e2e/linux/test_mxc_process_runtime.sh` |
| Binary-restricted Linux proxy policies | The native backend (selected automatically by `runtime.provider: auto`, or explicitly with `axis_native`), strict native proxy dependencies, and seccomp-notify connect attribution from the native netns launch path. Helper-only hosts and an explicit `runtime.provider: mxc`, whose Bubblewrap backend relays connections through `slirp4netns`, reject binary allowlists. | Explicit privileged setup required | Gated native proxy proof in a disposable runner |
| MXC LXC container backend | Safe `lxc-exec`, prepared LXC runtime usable by the current user, configured distribution/release or image inputs, `python3` for the smoke harness | Backend-specific host setup; no AXIS helper install required | `AXIS_RUN_MXC_LXC_E2E=1 bash e2e/linux/test_mxc_lxc_smoke.sh` |
| MXC microVM backend | Safe `lxc-exec`, readable/writable `/dev/kvm`, MXC microVM runtime artifacts, guest/runtime image inputs | KVM access must be granted by the host; backend is experimental | `AXIS_RUN_MXC_MICROVM_E2E=1 bash e2e/linux/test_mxc_vm_smoke.sh` |
| MXC Hyperlight backend | Safe `lxc-exec`, readable/writable `/dev/kvm`, MXC Hyperlight runtime artifacts or snapshots | KVM access must be granted by the host; backend is experimental | `AXIS_RUN_MXC_HYPERLIGHT_E2E=1 bash e2e/linux/test_mxc_vm_smoke.sh` |
| VM-isolation vxn backend (Xen DomU) | A Xen environment: a native Xen dom0 (bare metal), or the relocatable vxn SDK built from the meta-virtualization Yocto layer, which boots a dom0 under QEMU and so needs readable/writable `/dev/kvm`. Hosts: Linux, or Windows (WSL2 today; direct Hyper-V planned) | No admin on a native dom0; the SDK path needs host KVM access. Backend is opt-in (`runtime.provider: vxn`) | `axis run --policy vxn -- <tool>` |
| Windows process sandbox | Packaged `wxc-exec.exe`, supported MXC BaseContainer, and Windows Job Objects for AXIS lifecycle cleanup | Normal user launch on a BaseContainer-enabled host | `axis run -- python -c "print('hello from axis')"` |
| Windows VM-style backends | Windows Sandbox, WSL2, Windows Hypervisor Platform, Isolation Session, microVM, or Hyperlight features depending on backend | Explicit Windows feature enablement | Backend-specific gated smoke or benchmark command |
| macOS Seatbelt process sandbox | macOS Seatbelt profile execution support; Xcode Command Line Tools for source builds and platform test builds | Normal user launch | `axis run -- python3 -c 'print("hello from axis")'` |

Missing dependencies are enforcement failures for policies that need them. AXIS
must reject before spawning user code rather than silently weakening the
sandbox.

The Windows install currently provides artifacts only; it does not provide a
usable native process sandbox. Job Object, AppContainer, restricted-token/Low
Integrity, ACL, proxy, and environment controls are targets rather than current
runtime guarantees. Do not use `axis run` on Windows as a containment boundary
until that launcher is enabled with enforcement and negative-test evidence.

## Daemon Client Authentication

`axisd` refuses IPC and gateway requests without the per-user token in
`~/.axis/run/axisd.token` (`%LOCALAPPDATA%\axis\axisd.token` on Windows). The
directory comes from the user account, not `HOME` or `LOCALAPPDATA`, so
overriding those variables does not move it. `axisd` writes a new token on
every start and deletes it on shutdown. The CLI and desktop apps send it
automatically; reopen a desktop app after restarting `axisd`. Other clients
send it as a `"token"` IPC field, an `Authorization: Bearer` header, or, for
WebSockets, the subprotocols `axis.v1` and `axis-token.<token>`:

```bash
curl -H "Authorization: Bearer $(cat ~/.axis/run/axisd.token)" \
  http://127.0.0.1:18519/api/v1/sandboxes
```

Only `GET /api/v1/health` works without it. Launches whose workspace or grants
would expose the token are refused, so do not use your home directory itself
as a workspace.

## Cgroups V2 Setup

The default minimal policy does not require cgroups. Policies that request
`max_processes`, `max_memory_mb`, or `cpu_rate_percent` need writable cgroups
v2, or a documented fallback for the requested limit.

Check that the host is using cgroups v2:

```bash
stat -fc %T /sys/fs/cgroup
```

The expected value is `cgroup2fs`.

For a one-off delegated shell on systemd hosts:

```bash
systemd-run --user --scope --collect -p Delegate=yes --same-dir "$SHELL" -l
```

Inside that shell, verify cgroup delegation:

```bash
cg="/sys/fs/cgroup$(awk -F: '$1 == "0" { print $3 }' /proc/self/cgroup)"
test -w "$cg/cgroup.subtree_control" && test -w "$cg/cgroup.procs"
```

Then run the cgroup proof:

```bash
AXIS_REAL_CGROUP_TESTS=1 cargo test --locked -p axis-sandbox gated_real_cgroup
```

## KVM Setup For VM-Style Backends

The MXC microVM and Hyperlight rows are VM-style isolation paths. They are
Firecracker-like in the sense that they require hardware virtualization exposed
through KVM on Linux, but AXIS reaches them through MXC backend configs rather
than invoking Firecracker directly.

Check host support:

```bash
lsmod | grep kvm
test -r /dev/kvm && test -w /dev/kvm
```

If the host uses a `kvm` group, add the user to it and start a new login
session:

```bash
sudo usermod -aG kvm "$USER"
newgrp kvm
```

Some hosts use ACLs instead:

```bash
sudo setfacl -m "u:${USER}:rw" /dev/kvm
```

KVM access alone is not enough for AXIS VM-style smoke tests. The selected MXC
backend also needs its runtime artifacts, image, snapshot, or guest-agent
inputs. If a specific runtime artifact needs additional tools such as QEMU, that
requirement belongs to that artifact's setup instructions. When those inputs are
absent, the gated smoke tests report the missing dependency instead of
installing anything.

## Validation Commands

Build and static validation:

```bash
bash scripts/test_security_tier0.sh
cargo build --locked --release -p axis-cli -p axis-daemon -p axis-sandbox --bins
```

Default Linux runtime validation also needs the basic process-sandbox runtime
dependencies from the feature matrix:

```bash
AXIS_BIN=./target/release/axis bash e2e/linux/test_sandbox.sh
AXIS_BIN=./target/release/axis bash e2e/linux/test_e2e_daemon.sh
```

Optional backend checks:

```bash
AXIS_RUN_MXC_PROCESS_E2E=1 bash e2e/linux/test_mxc_process_runtime.sh
AXIS_RUN_MXC_LXC_E2E=1 bash e2e/linux/test_mxc_lxc_smoke.sh
AXIS_RUN_MXC_MICROVM_E2E=1 bash e2e/linux/test_mxc_vm_smoke.sh
AXIS_RUN_MXC_HYPERLIGHT_E2E=1 bash e2e/linux/test_mxc_vm_smoke.sh
cargo run --locked -p axis-bench --bin mxc-isolation-matrix
```

On a host with the BaseContainer feature enabled, run the AXIS-through-MXC
ProcessContainer proof with a trusted pinned executor:

```powershell
$env:AXIS_RUN_MXC_BASECONTAINER_E2E = "1"
$env:AXIS_TEST_MXC_EXECUTOR = (Resolve-Path ".\target\release\wxc-exec.exe")
.\e2e\windows\test_mxc_processcontainer.ps1 `
    -AxisBin .\target\release\axis.exe
```

The suite tests command execution, environment filtering, managed-profile
projection, explicit/default-deny filesystem behavior, network allow/block
behavior, process count, aggregate memory, single-CPU-equivalent rate limits,
timeout descendant cleanup, and absence of host directory ACL mutation.
Feature-key, fallback, policy, launch, isolation, resource, and cleanup errors
are test failures once the gate is set.

Run the strict-proxy adversarial suite:

```powershell
$env:AXIS_RUN_WINDOWS_STRICT_PROXY_E2E = "1"
$env:AXIS_TEST_MXC_EXECUTOR = (Resolve-Path ".\target\release\wxc-exec.exe")
.\e2e\windows\test_mxc_strict_proxy.ps1 `
    -AxisBin .\target\release\axis.exe
```

It proves allowed HTTPS through the proxy; endpoint denial; raw TCP, DNS,
QUIC/UDP, and IPv6 bypass resistance; that host loopback services, including a
running axisd and another sandbox's AXIS proxy, stay unreachable; and that one
sandbox exiting does not lift another sandbox's block. Run it without axisd so
each sandbox hosts its own proxy.

With the same BaseContainer prerequisites, run the managed-inference boundary
proof:

```powershell
$env:AXIS_RUN_WINDOWS_INFERENCE_E2E = "1"
$env:AXIS_TEST_MXC_EXECUTOR = (Resolve-Path ".\target\release\wxc-exec.exe")
.\e2e\windows\test_mxc_inference.ps1 `
    -AxisBin .\target\release\axis.exe
```

This uses a host mock provider to prove streaming, host-only credential
injection, guest secret absence, and token-budget rejection before provider
bytes are forwarded. Windows inference policies require strict proxy mode and
therefore the BaseContainer strict proxy tier. `action_on_exhaust: reject` is
currently the only exact budget action; queue and fallback require the future trusted
request scheduler and fail during proxy initialization.

For `axis run`, set `AXIS_INFERENCE_ENDPOINT=127.0.0.1:<port>` to
map the sandbox-visible `inference.local` route to a managed host provider.
AXIS consumes this value in the host proxy and does not project it into the
sandbox environment.

Scoped SSH uses that same BaseContainer strict proxy boundary and requires the
packaged `axis-ssh-proxy.exe` beside `axis.exe`. To run its gated proof:

```powershell
$env:AXIS_RUN_WINDOWS_SSH_E2E = "1"
$env:AXIS_TEST_MXC_EXECUTOR = (Resolve-Path ".\target\release\wxc-exec.exe")
.\e2e\windows\test_mxc_scoped_ssh.ps1 `
    -AxisBin .\target\release\axis.exe
```

For enforceable raw-key projection, all selected keys must declare the same
literal host set, generated config and known-hosts must be enabled, and that
host set must exactly match the strict network policy's port-22 endpoints.
This prevents a custom SSH client from using one projected key against another
key's destination. More granular key-to-host sets require a future signing
broker rather than readable private-key copies.

Benchmark checks:

```bash
AXIS_BENCH_MXC_BUBBLEWRAP=1 bash e2e/linux/bench_mxc_runtime.sh
AXIS_BENCH_MXC_LXC=1 bash e2e/linux/bench_mxc_runtime.sh
AXIS_BENCH_MXC_MICROVM=1 bash e2e/linux/bench_mxc_vm.sh
AXIS_BENCH_MXC_HYPERLIGHT=1 bash e2e/linux/bench_mxc_vm.sh
```

These commands never install local artifacts. When a gate is set, missing
declared dependencies are failures; without the gate, optional proofs skip with
the missing prerequisite named.
