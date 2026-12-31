# Loopback Network Mode

## Problem

Many workloads talk to themselves over TCP. A test suite starts a server on
`127.0.0.1` and runs its clients against it; a build starts a dev server and
probes it; a tool runs a local database. None of this needs a network, and
none of it works in a sandbox that should have no network:

- `network.mode: block` refuses IPv4 and IPv6 sockets outright, so the server
  cannot even bind.
- `network.mode: allow` lets the workload bind and connect, but it also
  reaches the internet, and on the native backends it shares the host's
  loopback, so it reaches every host-local service and its listeners are
  visible to the host.
- `network.mode: proxy` gives the workload a private namespace, but its
  loopback traffic is routed through the AXIS proxy, which serves only
  endpoints the policy names.

What is missing is a mode in which the workload has a loopback of its own and
nothing else.

## Options

1. Allow IP sockets in block mode and filter `bind` and `connect` by address
   with seccomp. Seccomp cannot read the `sockaddr` a pointer argument names,
   so it cannot tell `127.0.0.1` from any other address.
2. Landlock network rules (ABI 4 and later). They restrict TCP `bind` and
   `connect` by port only, not by address, and do not cover UDP, so they
   cannot keep the workload off the host's loopback or the internet.
3. A network namespace created by the parent, as strict proxy mode does with
   `ip netns` or `axis-netns-helper`. This needs `CAP_NET_ADMIN` or the
   setuid helper, and leaves host state for AXIS to clean up.
4. The sandbox child enters a new unprivileged user namespace and a new
   network namespace itself, before exec, and brings up `lo`.

## Decision

Option 4, as a new mode, `network.mode: loopback`.

Between fork and exec, after it enters its cgroup and before
`no_new_privs`, Landlock and seccomp, the native Linux child:

1. calls `unshare(CLONE_NEWUSER | CLONE_NEWNET)`;
2. writes a single-line identity map to `/proc/self/uid_map` and, after
   writing `deny` to `/proc/self/setgroups`, to `/proc/self/gid_map`, so its
   user and group are the same inside the namespace as outside;
3. brings up `lo` with `SIOCSIFFLAGS`.

It needs no privilege and no helper, and leaves nothing on the host: the
namespaces end with the sandbox's processes. The capabilities the child holds
inside its new user namespace are dropped before exec, with the bounding and
ambient sets, as on every native launch. Seccomp already refuses `unshare`
and `clone` with namespace flags, and `setns`, so the workload cannot leave
the namespaces or make new ones. The seccomp filter allows the unix, IPv4 and
IPv6 socket families only; netlink, packet, vsock and every other family
stay refused.

The workload can listen on and connect to its own `127.0.0.1` and `::1`. It
has no other interface, so it reaches no outside address and none of the
host's loopback services, and nothing outside the sandbox can connect in.
Abstract unix sockets are private to it as well, because their namespace
belongs to the network namespace. AXIS injects no proxy variables, and
endpoint policies are rejected.

### Who enforces it

Only the native Linux backend. Every other backend refuses the policy before
user code runs:

- The capability planner reports `network.loopback` as `Unsupported` on every
  backend but `axis-native-linux`, and the MXC process, container and VM spec
  translators refuse it.
- `Sandbox::create_inner_with_backend` refuses it on any backend but native
  Linux, which covers vxn and an explicit `runtime.provider: mxc`.
- Linux `runtime.provider: auto` selects the native backend for it.

The native backend also refuses it:

- with `run_as_user`. The map names only the user AXIS runs as, and the
  identity drop happens after the namespace is entered.
- with the bubblewrap filesystem fallback (Landlock ABI below 3).
- on a host where unprivileged user namespaces are disabled or restricted.
  The child fails before exec with "enter private user and network namespaces
  for loopback mode", and the launch fails.

### What the mode does not do

- It has no DNS. No resolver is reachable. Names in `/etc/hosts`, such as
  `localhost`, still resolve.
- Files owned by a user or group outside the map, such as root, show as the
  overflow ids (usually `nobody` and `nogroup`) inside the sandbox. Access
  checks still use the real owners, so this changes what `ls -l` prints, not
  what the workload can open.
- The workload cannot change its supplementary groups, because `setgroups`
  is denied in the namespace. Native launches do not need to.

## Evidence

The tier-0 tests check the planner and the refusals on every backend:

- `loopback_mode_plans_a_private_loopback_with_landlock`,
  `loopback_mode_refuses_the_bubblewrap_filesystem_fallback`,
  `loopback_mode_refuses_run_as_user` and
  `loopback_mode_rejects_endpoint_policies` in `linux/strategy.rs`;
- `loopback_socket_domain_policy_allows_only_unix_and_ip` in
  `linux/seccomp.rs`, against both the decision model and the generated BPF;
- `create_refuses_loopback_network_on_non_native_linux_backends`,
  `auto_provider_selects_native_backend_for_loopback_network` and
  `unenforced_loopback_network_is_refused` in `sandbox.rs`;
- the process, container and VM spec tests in `axis-core`.

The tier-3 proof `gated_private_loopback_serves_locally_and_reaches_nothing_else`
in `linux/mod.rs` starts a real native sandbox in loopback mode. Inside it,
Python serves and connects on `127.0.0.1`, and the test fails if any of these
succeeds:

- connecting to a port the test holds open on the host's loopback (it is
  refused);
- a UDP connect to an outside address (`ENETUNREACH`);
- opening a netlink socket (`EPERM`). `AXIS_REQUIRE_PRIVATE_LOOPBACK_TESTS=1`
turns a missing user namespace into a failure; see
[Security Test Tiers](security-test-tiers.md).
