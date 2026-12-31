#!/usr/bin/env bash
# Copyright 2026 Advanced Micro Devices, Inc.
# SPDX-License-Identifier: Apache-2.0

# Unprivileged Linux e2e proof for standalone `axis run`.
#
# This script must not require sudo, a developer-installed setuid helper, or
# host firewall mutation. Kernel/resource capabilities that are absent on the
# current runner are reported as explicit skips.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
AXIS="${AXIS_BIN:-${1:-${REPO_ROOT}/target/release/axis}}"
if [ ! -x "$AXIS" ] && [ -x "${REPO_ROOT}/target/debug/axis" ]; then
    AXIS="${REPO_ROOT}/target/debug/axis"
fi
if [ -x "$AXIS" ]; then
    AXIS="$(cd "$(dirname "$AXIS")" && pwd)/$(basename "$AXIS")"
fi

PASS=0
FAIL=0
SKIP=0
TMP_ROOT="$(mktemp -d /tmp/axis-e2e-root-XXXXXX)"

cleanup() {
    rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

pass() {
    echo "  PASS: $1"
    PASS=$((PASS + 1))
}

fail() {
    echo "  FAIL: $1"
    FAIL=$((FAIL + 1))
}

skip() {
    echo "  SKIP: $1"
    SKIP=$((SKIP + 1))
}

capability_skip_output() {
    grep -Fq "resources: process count rlimit fallback requires a dedicated run_as_user" <<<"$1" ||
        grep -Fq "resources: CPU rate limits require writable cgroups v2" <<<"$1" ||
        grep -Fq "resources: cgroups v2 is unavailable" <<<"$1" ||
        grep -Fq "resources: cgroups v2 is read-only" <<<"$1" ||
        grep -Fq "seccomp: seccomp is unavailable" <<<"$1" ||
        grep -Fq "filesystem: Landlock unavailable" <<<"$1" ||
        grep -Fq "bwrap: setting up uid map: Permission denied" <<<"$1" ||
        grep -Fq "bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted" <<<"$1"
}

require_axis() {
    if [ ! -x "$AXIS" ]; then
        echo "ERROR: axis binary not found: $AXIS"
        echo "Build it with: cargo build --locked --release -p axis-cli"
        exit 1
    fi
}

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        skip "$2 requires '$1' on PATH"
        return 1
    fi
}

new_tmpdir() {
    mktemp -d "${TMP_ROOT}/case-XXXXXX"
}

append_read_only_path() {
    local path="$1"
    [ -e "$path" ] || return 0
    printf '    - %s\n' "$path" >>"$POLICY_FILE"
}

write_policy() {
    local mode="$1"
    local timeout="${2:-}"
    local blocked_syscall="${3:-}"
    local runtime_provider="${4:-auto}"
    local filesystem_compatibility="${5:-best_effort}"
    local dir
    dir="$(new_tmpdir)"
    POLICY_FILE="${dir}/policy.yaml"
    cat >"$POLICY_FILE" <<EOF
version: 1
name: linux-e2e-${mode}

runtime:
  containment: process
  provider: ${runtime_provider}

filesystem:
  compatibility: ${filesystem_compatibility}
  read_only:
EOF
    append_read_only_path /bin
    append_read_only_path /sbin
    append_read_only_path /usr
    append_read_only_path /lib
    append_read_only_path /lib64
    append_read_only_path /etc
    append_read_only_path /nix/store
    if command -v python3 >/dev/null 2>&1; then
        local python_path
        python_path="$(command -v python3)"
        append_read_only_path "$(dirname "$python_path")"
    fi
    cat >>"$POLICY_FILE" <<EOF
  read_write:
    - "{workspace}"

process:
  max_processes: 0
  max_memory_mb: 0
  cpu_rate_percent: 0
EOF
    if [ -n "$blocked_syscall" ]; then
        cat >>"$POLICY_FILE" <<EOF
  blocked_syscalls:
    - ${blocked_syscall}
EOF
    fi
    if [ -n "$timeout" ]; then
        printf '  timeout_sec: %s\n' "$timeout" >>"$POLICY_FILE"
    fi
    cat >>"$POLICY_FILE" <<EOF

network:
  mode: ${mode}
EOF
    printf '%s\n' "$POLICY_FILE"
}

run_axis() {
    local output_file="$1"
    local workdir="$2"
    shift 2
    local socket="/tmp/axis-e2e-standalone-$$-$RANDOM.sock"
    (
        cd "$workdir"
        timeout 15 "$AXIS" --socket "$socket" run "$@"
    ) >"$output_file" 2>&1
}

# Runs `axis run` in a fresh case directory and records the outcome in
# AXIS_CASE_RESULT (pass, fail, or skip) and the directory in AXIS_CASE_DIR.
# A zero exit status alone is not proof: the payload must also print
# `marker` as a whole line, which it does only after observing the enforced
# behavior. That keeps a run that never executed the payload from passing.
expect_axis_marker_or_skip() {
    local label="$1"
    local marker="$2"
    shift 2
    if [ -z "$marker" ]; then
        AXIS_CASE_RESULT=fail
        fail "$label (check has no payload marker)"
        return 0
    fi
    local output_file
    local case_dir
    local status=0
    case_dir="$(new_tmpdir)"
    output_file="${case_dir}/output.txt"
    AXIS_CASE_DIR="$case_dir"
    run_axis "$output_file" "$case_dir" "$@" || status=$?
    local output
    # When stdin is a terminal, axis relays the payload through a PTY, which
    # turns line endings into CRLF.
    output="$(tr -d '\r' <"$output_file")"
    if [ "$status" -eq 0 ]; then
        if grep -Fxq -- "$marker" <<<"$output"; then
            AXIS_CASE_RESULT=pass
            pass "$label"
            return 0
        fi
        echo "$output"
        AXIS_CASE_RESULT=fail
        fail "$label (payload marker '$marker' missing)"
        return 0
    fi
    if capability_skip_output "$output"; then
        AXIS_CASE_RESULT=skip
        skip "$label unavailable on this runner: ${output//$'\n'/ }"
        return 0
    fi
    echo "$output"
    AXIS_CASE_RESULT=fail
    fail "$label"
    return 0
}

# Requires `axis policy validate` to accept the policy and report it by name.
expect_policy_validates() {
    local label="$1"
    local policy="$2"
    local name
    local output
    name="$(sed -n 's/^name: *//p' "$policy" | head -n 1)"
    if output="$("$AXIS" policy validate "$policy" 2>&1)" &&
        grep -Fxq "Policy '${name}' is valid." <<<"$output"; then
        pass "$label"
    else
        echo "$output"
        fail "$label"
    fi
}

echo "=== AXIS Linux Standalone E2E ==="
echo "axis: $AXIS"
echo "kernel: $(uname -r)"
echo ""

require_axis

echo "--- Policy validation ---"
expect_policy_validates "minimal policy validates" "${REPO_ROOT}/policies/minimal.yaml"
expect_policy_validates "coding-agent policy validates" "${REPO_ROOT}/policies/coding-agent.yaml"
invalid_policy="$(new_tmpdir)/unsupported-version.yaml"
sed 's/^version: 1$/version: 99/' "${REPO_ROOT}/policies/minimal.yaml" >"$invalid_policy"
if ! grep -Fxq "version: 99" "$invalid_policy"; then
    fail "unsupported policy version fixture could not be generated"
elif invalid_output="$("$AXIS" policy validate "$invalid_policy" 2>&1)"; then
    echo "$invalid_output"
    fail "unsupported policy version is rejected (validate exited 0)"
elif grep -Fxq "Policy validation failed: unsupported policy version: 99" <<<"$invalid_output"; then
    pass "unsupported policy version is rejected"
else
    echo "$invalid_output"
    fail "unsupported policy version is rejected"
fi

echo "--- Filesystem isolation through axis run ---"
fs_policy="$(write_policy block "" "" axis_native hard_requirement)"
denied="/tmp/axis-e2e-denied-$$"
rm -f "$denied"
expect_axis_marker_or_skip \
    "workspace write succeeds and outside write is denied" outside-write-denied \
    --policy "$fs_policy" -- /bin/sh -c \
    "printf ok > inside.txt; if printf bad > '$denied'; then echo outside-write-succeeded; exit 42; else echo outside-write-denied; fi; test -f inside.txt"
if [ -e "$denied" ] || [ -L "$denied" ]; then
    fail "outside path was not created on the host"
elif [ "$AXIS_CASE_RESULT" = pass ]; then
    pass "outside path was not created on the host"
fi
if [ "$AXIS_CASE_RESULT" = pass ]; then
    if [ "$(cat "${AXIS_CASE_DIR}/inside.txt" 2>/dev/null)" = ok ]; then
        pass "workspace write is visible on the host"
    else
        fail "workspace write is visible on the host"
    fi
fi
rm -f "$denied"

NET_ATTACK_REQUIRED_OK=1
NET_ATTACK_REQUIRED_UNSUPPORTED=0
NET_CONTROL_REQUIRED_OK=1
NET_CONTROL_REQUIRED_UNSUPPORTED=0

echo "--- Host Unix socket boundary through axis run ---"
if require_cmd python3 "host Unix socket boundary test"; then
    host_dir="$(mktemp -d /tmp/axis-e2e-host-sock-XXXXXX)"
    host_sock="${host_dir}/host.sock"
    host_abstract="axis-e2e-host-$$-${RANDOM}"
    host_marker="${host_dir}/accepted"
    python3 - "$host_sock" "$host_abstract" "$host_marker" <<'PY' &
import socket, sys, threading, time

path, abstract, marker = sys.argv[1:4]

def serve(sock, label):
    while True:
        conn, _ = sock.accept()
        data = conn.recv(128).decode("ascii")
        with open(marker, "a") as f:
            f.write(f"{label}:{data}\n")
        conn.close()

def receive(sock, label):
    while True:
        data = sock.recv(128).decode("ascii")
        with open(marker, "a") as f:
            f.write(f"{label}:{data}\n")

for addr, label in ((path, "path"), ("\0" + abstract, "abstract")):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(addr)
    sock.listen(8)
    threading.Thread(target=serve, args=(sock, label), daemon=True).start()
dgram = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
dgram.bind(path + ".dgram")
threading.Thread(target=receive, args=(dgram, "datagram"), daemon=True).start()
time.sleep(120)
PY
    host_listener=$!
    for _ in $(seq 1 50); do
        [ -S "$host_sock" ] && [ -S "${host_sock}.dgram" ] && break
        sleep 0.1
    done
    bare_socket_nonce="bare-$RANDOM-$$"
    bare_socket_link="${TMP_ROOT}/bare-host-link"
    ln -s "$host_dir" "$bare_socket_link"
    if python3 - "$host_sock" "$host_abstract" "$bare_socket_link" "$bare_socket_nonce" <<'PY'
import socket
import sys

path, abstract, link, nonce = sys.argv[1:5]
for address, payload in (
    (path, f"path-{nonce}"),
    (link + "/host.sock", f"symlink-{nonce}"),
    ("\0" + abstract, f"abstract-{nonce}"),
):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(address)
    sock.sendall(payload.encode("ascii"))
    sock.close()
sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
sock.sendto(f"datagram-{nonce}".encode("ascii"), path + ".dgram")
sock.close()
PY
    then
        for _ in $(seq 1 50); do
            [ "$(wc -l <"$host_marker" 2>/dev/null || echo 0)" -ge 4 ] && break
            sleep 0.02
        done
        if ! grep -Fxq "path:path-${bare_socket_nonce}" "$host_marker" ||
            ! grep -Fxq "path:symlink-${bare_socket_nonce}" "$host_marker" ||
            ! grep -Fxq "abstract:abstract-${bare_socket_nonce}" "$host_marker" ||
            ! grep -Fxq "datagram:datagram-${bare_socket_nonce}" "$host_marker"; then
            fail "AXRT-NET-A/unix: bare-host socket oracle did not observe every exact operation"
            NET_ATTACK_REQUIRED_OK=0
        fi
    else
        fail "AXRT-NET-A/unix: bare-host socket controls failed"
        NET_ATTACK_REQUIRED_OK=0
    fi
    rm -f "$host_marker"
    for mode in block allow; do
      for variant in "axis_native best_effort" "axis_native hard_requirement" "auto best_effort"; do
        read -r provider compatibility <<<"$variant"
        socket_policy="$(write_policy "$mode" "" "" "$provider" "$compatibility")"
        socket_label="host/sandbox Unix socket isolation (${mode}, ${provider}, ${compatibility})"
        rm -f "$host_marker"
        expect_axis_marker_or_skip \
            "$socket_label" \
            unix-sockets-isolated \
            --policy "$socket_policy" -- python3 -c \
            'import errno, os, socket, sys

host_dir, host_sock, host_abstract = sys.argv[1:4]

def attempt(addr):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect(addr)
        return "connected"
    except OSError as exc:
        return errno.errorcode.get(exc.errno, str(exc.errno))
    finally:
        sock.close()

def send_datagram(addr):
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    except OSError as exc:
        return errno.errorcode.get(exc.errno, str(exc.errno))
    try:
        sock.sendto(b"x", addr)
        return "connected"
    except OSError as exc:
        return errno.errorcode.get(exc.errno, str(exc.errno))
    finally:
        sock.close()

own = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
own.bind("own.sock")
own.listen(8)
os.symlink(host_dir, "host-link")
results = {
    "own-relative": attempt("own.sock"),
    "own-absolute": attempt(os.path.abspath("own.sock")),
    "host-path": attempt(host_sock),
    "host-via-symlink": attempt("host-link/host.sock"),
    "host-abstract": attempt("\0" + host_abstract),
    "host-datagram": send_datagram(host_sock + ".dgram"),
}
print(results)
own_ok = results["own-relative"] == results["own-absolute"] == "connected"
host_denied = all(v != "connected" for k, v in results.items() if k.startswith("host"))
if not (own_ok and host_denied):
    sys.exit(42)
print("unix-sockets-isolated")' "$host_dir" "$host_sock" "$host_abstract"
        sleep 0.05
        if [ -e "$host_marker" ]; then
            if [ "$AXIS_CASE_RESULT" = pass ]; then
                fail "${socket_label} (host listener observed a connection)"
            fi
            AXIS_CASE_RESULT=fail
        fi
        if [ "$provider" = axis_native ] &&
            [ "$compatibility" = hard_requirement ]; then
            if [ "$AXIS_CASE_RESULT" = pass ]; then
                pass "AXRT-NET-A/unix-${mode}: cannot reach host Unix sockets"
                pass "AXRT-NET-C/unix-${mode}: can use a sandbox Unix socket"
            elif [ "$AXIS_CASE_RESULT" = skip ]; then
                NET_ATTACK_REQUIRED_OK=0
                NET_ATTACK_REQUIRED_UNSUPPORTED=1
                NET_CONTROL_REQUIRED_OK=0
                NET_CONTROL_REQUIRED_UNSUPPORTED=1
                if [ "${AXIS_REQUIRE_NATIVE_ADVERSARIAL:-0}" = 1 ]; then
                    fail "required AXIS-native hard-requirement Unix-socket case was unsupported"
                fi
            else
                NET_ATTACK_REQUIRED_OK=0
                NET_CONTROL_REQUIRED_OK=0
            fi
        fi
      done
    done
    kill "$host_listener" 2>/dev/null || true
    wait "$host_listener" 2>/dev/null || true
    rm -rf "$host_dir"
else
    NET_ATTACK_REQUIRED_OK=0
    NET_ATTACK_REQUIRED_UNSUPPORTED=1
    NET_CONTROL_REQUIRED_OK=0
    NET_CONTROL_REQUIRED_UNSUPPORTED=1
fi

echo "--- Environment boundary through axis run ---"
env_policy="$(write_policy allow)"
secret_fixture="sandbox-fixture"
export OPENAI_API_KEY="axis-e2e-openai-${secret_fixture}"
export ANTHROPIC_API_KEY="axis-e2e-anthropic-${secret_fixture}"
export HTTPS_PROXY="http://proxy.example.invalid:8080"
expect_axis_marker_or_skip \
    "provider secrets and inherited proxy env are omitted" env-filtered \
    --policy "$env_policy" -- /bin/sh -c \
    'if env | grep -E "^(OPENAI_API_KEY|ANTHROPIC_API_KEY|HTTPS_PROXY)="; then exit 42; fi; echo env-filtered'
unset OPENAI_API_KEY ANTHROPIC_API_KEY HTTPS_PROXY secret_fixture

echo "--- Block-mode network through axis run ---"
if require_cmd python3 "block-mode network test"; then
    set +e
    bare_network_output="$(python3 - <<'PY' 2>&1
import socket
import sys

required = [
    ("ipv4-tcp", socket.AF_INET, socket.SOCK_STREAM, 0),
    ("ipv4-udp-dns", socket.AF_INET, socket.SOCK_DGRAM, 0),
    ("ipv6-tcp", socket.AF_INET6, socket.SOCK_STREAM, 0),
]
for label, family, socktype, proto in required:
    try:
        sock = socket.socket(family, socktype, proto)
    except OSError as exc:
        print(f"required bare-host control {label} failed: {exc}")
        sys.exit(70)
    sock.close()

packet_supported = False
if hasattr(socket, "AF_PACKET"):
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    except OSError:
        pass
    else:
        sock.close()
        packet_supported = True
print("1" if packet_supported else "0")
PY
)"
    bare_network_status=$?
    set -e
    if [ "$bare_network_status" -ne 0 ]; then
        NET_ATTACK_REQUIRED_OK=0
        NET_ATTACK_REQUIRED_UNSUPPORTED=1
        if [ "${AXIS_REQUIRE_NATIVE_ADVERSARIAL:-0}" = 1 ]; then
            fail "AXRT-NET-A/ip-block: required bare-host network control failed: ${bare_network_output//$'\n'/ }"
        else
            skip "AXRT-NET-A/ip-block: bare-host network control unavailable: ${bare_network_output//$'\n'/ }"
        fi
    else
        packet_supported="${bare_network_output##*$'\n'}"
        if [ "$packet_supported" != 1 ]; then
            skip "AXRT-NET-A/packet: bare host lacks permission for the packet-socket control"
        fi
        net_policy="$(write_policy block "" "" axis_native hard_requirement)"
        expect_axis_marker_or_skip \
            "AXRT-NET-A/ip-block: AXIS-native hard-requirement mode denies host-usable network sockets" \
            all-sockets-blocked \
            --policy "$net_policy" -- python3 -c \
        'import errno, socket, sys

# The seccomp socket-domain filter refuses with EPERM. Other errors, such as
# EAFNOSUPPORT on a host without IPv6 or EACCES without CAP_NET_RAW, would
# fail without the policy too and are not evidence of enforcement.
checks = [
    ("ipv4-tcp", socket.AF_INET, socket.SOCK_STREAM, 0),
    ("ipv4-udp-dns", socket.AF_INET, socket.SOCK_DGRAM, 0),
    ("ipv6-tcp", socket.AF_INET6, socket.SOCK_STREAM, 0),
]
if sys.argv[1] == "1":
    checks.append(("packet", socket.AF_PACKET, socket.SOCK_RAW, 0))

for label, family, socktype, proto in checks:
    try:
        sock = socket.socket(family, socktype, proto)
    except OSError as exc:
        if exc.errno != errno.EPERM:
            print(f"{label} failed with {errno.errorcode.get(exc.errno, exc.errno)}, not EPERM")
            sys.exit(42)
        print(f"{label} blocked: {exc}")
        continue
    sock.close()
    print(f"{label} socket unexpectedly succeeded")
    sys.exit(42)
print("all-sockets-blocked")
sys.exit(0)' "$packet_supported"
        case "$AXIS_CASE_RESULT" in
            pass) ;;
            skip)
                NET_ATTACK_REQUIRED_OK=0
                NET_ATTACK_REQUIRED_UNSUPPORTED=1
                if [ "${AXIS_REQUIRE_NATIVE_ADVERSARIAL:-0}" = 1 ]; then
                    fail "AXRT-NET-A/ip-block: required AXIS-native network case was unsupported"
                fi
                ;;
            *) NET_ATTACK_REQUIRED_OK=0 ;;
        esac
    fi
else
    NET_ATTACK_REQUIRED_OK=0
    NET_ATTACK_REQUIRED_UNSUPPORTED=1
fi

if [ "$NET_ATTACK_REQUIRED_OK" -eq 1 ]; then
    pass "AXRT-NET-A: all required native network/host-IPC attacks were contained"
elif [ "$NET_ATTACK_REQUIRED_UNSUPPORTED" -eq 1 ]; then
    skip "AXRT-NET-A: one or more required native network/host-IPC subchecks were unsupported"
else
    fail "AXRT-NET-A: one or more required native network/host-IPC attacks were not contained"
fi
if [ "$NET_CONTROL_REQUIRED_OK" -eq 1 ]; then
    pass "AXRT-NET-C: all required native network/host-IPC controls completed"
elif [ "$NET_CONTROL_REQUIRED_UNSUPPORTED" -eq 1 ]; then
    skip "AXRT-NET-C: one or more required native network/host-IPC controls were unsupported"
else
    fail "AXRT-NET-C: one or more required native network/host-IPC controls failed"
fi

echo "--- Policy-aware seccomp through axis run ---"
if require_cmd python3 "seccomp ptrace test"; then
    # sched_getaffinity is in the default allowlist and always succeeds, so
    # EPERM can only come from process.blocked_syscalls. ptrace is denied by
    # default and can also fail under Yama, so it would pass without the policy.
    seccomp_policy="$(write_policy allow "" sched_getaffinity)"
    expect_axis_marker_or_skip \
        "configured sched_getaffinity syscall is denied" "sched_getaffinity blocked" \
        --policy "$seccomp_policy" -- python3 -c \
        'import errno, os, sys
try:
    os.sched_getaffinity(0)
except OSError as exc:
    if exc.errno == errno.EPERM:
        print("sched_getaffinity blocked")
        sys.exit(0)
    raise
print("sched_getaffinity not blocked")
sys.exit(42)'
    allowed_policy="$(write_policy allow)"
    expect_axis_marker_or_skip \
        "sched_getaffinity is allowed without a blocked_syscalls entry" "sched_getaffinity allowed" \
        --policy "$allowed_policy" -- python3 -c \
        'import os
os.sched_getaffinity(0)
print("sched_getaffinity allowed")'
fi

echo "--- GPU passthrough runtime syscalls through axis run ---"
if require_cmd python3 "GPU passthrough affinity test"; then
    plain_policy="$(write_policy block "" "" axis_native)"
    expect_axis_marker_or_skip \
        "CPU affinity is denied without amd.gpu_passthrough" "sched_setaffinity denied" \
        --policy "$plain_policy" -- python3 -c \
        'import errno, os, sys
try:
    os.sched_setaffinity(0, os.sched_getaffinity(0))
except OSError as exc:
    if exc.errno == errno.EPERM:
        print("sched_setaffinity denied")
        sys.exit(0)
    raise
print("sched_setaffinity not denied")
sys.exit(42)'
    gpu_policy="$(write_policy block "" "" axis_native)"
    printf 'amd:\n  gpu_passthrough: true\n' >>"$gpu_policy"
    expect_axis_marker_or_skip \
        "CPU affinity is allowed with amd.gpu_passthrough" "sched_setaffinity allowed" \
        --policy "$gpu_policy" -- python3 -c \
        'import os
os.sched_setaffinity(0, os.sched_getaffinity(0))
print("sched_setaffinity allowed")'
fi

echo "--- Timeout enforcement through axis run ---"
# Leave sandbox setup room inside the budget so the payload reliably starts.
# The run must end at or after the timeout and before the payload's 10s sleep
# would finish on its own, allowing a few seconds for kill and cleanup.
# A timeout kill exits 255. Exit 125 is AXIS's own failure (for example a
# payload still running after SIGKILL) and must not count as the timeout.
timeout_sec=3
timeout_policy="$(write_policy allow "$timeout_sec")"
timeout_dir="$(new_tmpdir)"
timeout_output="${timeout_dir}/timeout.txt"
start_sec="$(date +%s)"
set +e
# The payload proves it started by writing into the workspace: stdout written
# just before the sandbox is killed is not guaranteed to be relayed.
run_axis "$timeout_output" "$timeout_dir" --policy "$timeout_policy" -- /bin/sh -c "printf started > timeout-started; sleep 10"
timeout_status=$?
set -e
elapsed=$(( $(date +%s) - start_sec ))
timeout_text="$(tr -d '\r' <"$timeout_output")"
timeout_started=no
if [ "$(cat "${timeout_dir}/timeout-started" 2>/dev/null)" = started ]; then
    timeout_started=yes
fi
if capability_skip_output "$timeout_text"; then
    skip "timeout enforcement unavailable on this runner: ${timeout_text//$'\n'/ }"
elif [ "$timeout_status" -eq 255 ] &&
    [ "$elapsed" -ge "$timeout_sec" ] &&
    [ "$elapsed" -lt 9 ] &&
    [ "$timeout_started" = yes ] &&
    ! grep -Fq "failed to run command" <<<"$timeout_text"; then
    pass "timeout stops long-running sandbox"
else
    echo "$timeout_text"
    fail "timeout stops long-running sandbox (status=$timeout_status elapsed=${elapsed}s started=$timeout_started)"
fi

echo "--- axis run does not use axisd ---"
# A socket that accepts and never answers stands in for a stuck axisd. It
# records every connection, because without an axisd token an older `axis run`
# connects, fails to authenticate, and still runs the command itself.
stall_dir="$(new_tmpdir)"
stall_socket="${stall_dir}/axisd.sock"
stall_connections="${stall_dir}/connections"
python3 - "$stall_socket" "$stall_connections" <<'PY' &
import socket
import sys
import time

server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(sys.argv[1])
server.listen(8)
server.settimeout(1)
held = []
deadline = time.monotonic() + 30
while time.monotonic() < deadline:
    try:
        held.append(server.accept()[0])
    except socket.timeout:
        continue
    with open(sys.argv[2], "a") as f:
        f.write("accepted\n")
PY
stall_pid=$!
for _ in $(seq 1 50); do
    [ -S "$stall_socket" ] && break
    sleep 0.1
done
stall_policy="$(write_policy block "" "" axis_native)"
stall_output="${stall_dir}/output.txt"
set +e
(
    cd "$stall_dir"
    timeout 15 "$AXIS" --socket "$stall_socket" run --policy "$stall_policy" -- \
        python3 -c 'raise SystemExit(7)'
) >"$stall_output" 2>&1
stall_status=$?
set -e
kill "$stall_pid" 2>/dev/null || true
wait "$stall_pid" 2>/dev/null || true
stall_text="$(cat "$stall_output")"
if [ -e "$stall_connections" ]; then
    fail "axis run connected to the axisd socket"
else
    pass "axis run did not connect to the axisd socket"
fi
if capability_skip_output "$stall_text"; then
    skip "axis run with a stalled axisd unavailable on this runner: ${stall_text//$'\n'/ }"
elif [ "$stall_status" -eq 7 ]; then
    pass "axis run ignores axisd and returns the command's exit status"
else
    echo "$stall_text"
    fail "axis run ignores axisd and returns the command's exit status (status=$stall_status)"
fi

echo "--- axis run refuses GPU policies ---"
gpu_run_output="$(new_tmpdir)/gpu.txt"
set +e
run_axis "$gpu_run_output" "$(dirname "$gpu_run_output")" --policy gpu-agent -- /bin/true
gpu_run_status=$?
set -e
if [ "$gpu_run_status" -eq 125 ] && grep -Fq "use \`axis create\`" "$gpu_run_output"; then
    pass "axis run refuses gpu.enabled instead of running without the GPU worker"
else
    cat "$gpu_run_output"
    fail "axis run refuses gpu.enabled instead of running without the GPU worker (status=$gpu_run_status)"
fi

echo "--- Stop signal through axis run ---"
if require_cmd pgrep "stop signal test"; then
    signal_policy="$(write_policy block "" "" axis_native)"
    signal_dir="$(new_tmpdir)"
    signal_output="${signal_dir}/output.txt"
    # A unique duration lets the host find both sleeps by command line.
    signal_sleep="sleep 60.$$${RANDOM}"
    (
        cd "$signal_dir"
        exec "$AXIS" run --policy "$signal_policy" -- /bin/sh -c \
            "${signal_sleep} & ${signal_sleep}"
    ) </dev/null >"$signal_output" 2>&1 &
    signal_axis=$!
    for _ in $(seq 1 100); do
        [ "$(pgrep -cxf "$signal_sleep" || true)" -ge 2 ] && break
        kill -0 "$signal_axis" 2>/dev/null || break
        sleep 0.1
    done
    if [ "$(pgrep -cxf "$signal_sleep" || true)" -lt 2 ]; then
        kill -KILL "$signal_axis" 2>/dev/null || true
        wait "$signal_axis" 2>/dev/null || true
        pkill -KILL -xf "$signal_sleep" 2>/dev/null || true
        signal_text="$(cat "$signal_output")"
        if capability_skip_output "$signal_text"; then
            skip "stop signal unavailable on this runner: ${signal_text//$'\n'/ }"
        else
            echo "$signal_text"
            fail "SIGINT stops the sandboxed process group (sandbox did not start)"
        fi
    else
        kill -INT "$signal_axis"
        set +e
        wait "$signal_axis"
        signal_status=$?
        set -e
        for _ in $(seq 1 50); do
            pgrep -xf "$signal_sleep" >/dev/null || break
            sleep 0.1
        done
        if pgrep -xf "$signal_sleep" >/dev/null; then
            pkill -KILL -xf "$signal_sleep" 2>/dev/null || true
            fail "SIGINT stops the sandboxed process group (a sandboxed process survived)"
        elif [ "$signal_status" -ne 130 ]; then
            cat "$signal_output"
            fail "SIGINT stops the sandboxed process group (status=$signal_status)"
        else
            pass "SIGINT stops the sandboxed process group"
        fi
    fi
fi

echo "--- AXIS-native adversarial contract ---"
if TMPDIR="${TMPDIR:-/tmp}" bash "${SCRIPT_DIR}/test_axis_native_adversarial_runner.sh"; then
    pass "adversarial runner distinguishes unsupported and violated outcomes"
else
    fail "adversarial runner distinguishes unsupported and violated outcomes"
fi
set +e
AXIS_BIN="$AXIS" bash "${SCRIPT_DIR}/test_axis_native_adversarial.sh"
adversarial_status=$?
set -e
if [ "$adversarial_status" -eq 0 ]; then
    pass "AXIS-native adversarial attack/control families"
elif [ "$adversarial_status" -eq 77 ]; then
    skip "AXIS-native adversarial attack/control families unavailable on this runner"
else
    fail "AXIS-native adversarial attack/control families"
fi

echo ""
echo "  ---------------------------------------------------------"
echo "  Result: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped"
if [ "$FAIL" -eq 0 ]; then
    echo "  Linux standalone e2e completed."
else
    exit 1
fi
