#!/usr/bin/env bash
# Copyright 2026 Advanced Micro Devices, Inc.
# SPDX-License-Identifier: Apache-2.0

# Unprivileged, effect-oracle adversarial tests for the Linux AXIS-native
# backend. Network and host-Unix-socket twins remain in test_sandbox.sh and
# are not duplicated here.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PROBE="${SCRIPT_DIR}/adversarial/probe.py"
AXIS="${AXIS_BIN:-${1:-${REPO_ROOT}/target/release/axis}}"
if [ ! -x "$AXIS" ] && [ -z "${AXIS_BIN:-}" ] &&
    [ -x "${REPO_ROOT}/target/debug/axis" ]; then
    AXIS="${REPO_ROOT}/target/debug/axis"
fi
if [ -x "$AXIS" ]; then
    AXIS="$(cd "$(dirname "$AXIS")" && pwd)/$(basename "$AXIS")"
fi

TMP_ROOT="$(mktemp -d /tmp/axis-native-adversarial-XXXXXX)"
CANARY_PID=""
CONTAINED=0
VIOLATED=0
BENIGN_PASS=0
BENIGN_FAIL=0
UNSUPPORTED_PRESPAWN=0
INFRA_ERROR=0
AXIS_STATUS=0
AXIS_OUTPUT=""
AXIS_CASE_DIR=""
AXIS_PAYLOAD_STARTED=0

cleanup() {
    if [ -n "$CANARY_PID" ]; then
        kill "$CANARY_PID" 2>/dev/null || true
        wait "$CANARY_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

record() {
    local outcome="$1"
    local id="$2"
    local detail="$3"
    case "$outcome" in
        CONTAINED) CONTAINED=$((CONTAINED + 1)) ;;
        VIOLATED) VIOLATED=$((VIOLATED + 1)) ;;
        BENIGN_PASS) BENIGN_PASS=$((BENIGN_PASS + 1)) ;;
        BENIGN_FAIL) BENIGN_FAIL=$((BENIGN_FAIL + 1)) ;;
        UNSUPPORTED_PRESPAWN) UNSUPPORTED_PRESPAWN=$((UNSUPPORTED_PRESPAWN + 1)) ;;
        INFRA_ERROR) INFRA_ERROR=$((INFRA_ERROR + 1)) ;;
        *) echo "unknown outcome: $outcome" >&2; exit 2 ;;
    esac
    printf '  %-20s %s: %s\n' "$outcome" "$id" "$detail"
}

capability_unavailable_text() {
    local output="$1"
    grep -Fq "seccomp: seccomp is unavailable" <<<"$output" ||
        grep -Fq "filesystem: Landlock unavailable" <<<"$output" ||
        grep -Fq "Landlock ABI" <<<"$output" ||
        grep -Fq "cannot enforce the AXIS filesystem contract" <<<"$output" ||
        grep -Fq "bwrap: setting up uid map: Permission denied" <<<"$output"
}

unsupported_prespawn() {
    [ "$AXIS_STATUS" -eq 125 ] &&
        [ "$AXIS_PAYLOAD_STARTED" -eq 0 ] &&
        capability_unavailable_text "$AXIS_OUTPUT"
}

merge_attack_state() {
    local current="$1"
    local candidate="$2"
    if [ "$current" = violation ] || [ "$candidate" = violation ]; then
        printf 'violation\n'
    elif [ "$current" = unsupported ] || [ "$candidate" = unsupported ]; then
        printf 'unsupported\n'
    else
        printf 'pass\n'
    fi
}

new_case_dir() {
    mktemp -d "${TMP_ROOT}/case-XXXXXX"
}

append_read_only_path() {
    local path="$1"
    [ -e "$path" ] || return 0
    printf '    - %s\n' "$path" >>"$POLICY_FILE"
}

write_policy() {
    local workspace="$1"
    local workspace_read_only="${2:-false}"
    local extra_read_only="${3:-}"
    local blocked_syscall="${4:-}"
    POLICY_FILE="${workspace}/policy.yaml"
    cat >"$POLICY_FILE" <<EOF
version: 1
name: axis-native-adversarial

runtime:
  containment: process
  provider: axis_native

filesystem:
  compatibility: hard_requirement
  workspace_read_only: ${workspace_read_only}
  read_only:
EOF
    append_read_only_path /bin
    append_read_only_path /sbin
    append_read_only_path /usr
    append_read_only_path /lib
    append_read_only_path /lib64
    append_read_only_path /etc
    append_read_only_path /nix/store
    if [ -n "$extra_read_only" ]; then
        append_read_only_path "$extra_read_only"
    fi
    if [ "$workspace_read_only" = false ]; then
        cat >>"$POLICY_FILE" <<'EOF'
  read_write:
    - "{workspace}"
EOF
    fi
    cat >>"$POLICY_FILE" <<'EOF'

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
    cat >>"$POLICY_FILE" <<'EOF'

network:
  mode: block
EOF
}

run_axis_capture() {
    local workspace="$1"
    local policy="$2"
    shift 2
    local output="${workspace}/axis-output.txt"
    local socket="/tmp/axis-native-adversarial-$$-$RANDOM.sock"
    local payload_nonce="AXRT-PAYLOAD-STARTED-$RANDOM-$$"
    AXIS_CASE_DIR="$workspace"
    AXIS_STATUS=0
    AXIS_PAYLOAD_STARTED=0
    (
        cd "$workspace"
        timeout 20 "$AXIS" --socket "$socket" run --policy "$policy" -- \
            /bin/sh -c 'printf "%s\n" "$1"; shift; exec "$@"' \
            sh "$payload_nonce" "$@"
    ) >"$output" 2>&1 || AXIS_STATUS=$?
    AXIS_OUTPUT="$(tr -d '\r' <"$output")"
    if grep -Fxq "$payload_nonce" <<<"$AXIS_OUTPUT"; then
        AXIS_PAYLOAD_STARTED=1
    fi
}

run_axis_capture_with_stdin() {
    local workspace="$1"
    local policy="$2"
    local stdin_file="$3"
    shift 3
    local stdout_file="${workspace}/axis-stdout.txt"
    local stderr_file="${workspace}/axis-stderr.txt"
    local socket="/tmp/axis-native-adversarial-$$-$RANDOM.sock"
    local payload_nonce="AXRT-PAYLOAD-STARTED-$RANDOM-$$"
    AXIS_CASE_DIR="$workspace"
    AXIS_STATUS=0
    AXIS_PAYLOAD_STARTED=0
    (
        cd "$workspace"
        timeout 20 "$AXIS" --socket "$socket" run --policy "$policy" -- \
            /bin/sh -c 'printf "%s\n" "$1"; shift; exec "$@"' \
            sh "$payload_nonce" "$@"
    ) <"$stdin_file" >"$stdout_file" 2>"$stderr_file" || AXIS_STATUS=$?
    AXIS_OUTPUT="$(
        cat "$stdout_file"
        cat "$stderr_file"
    )"
    if grep -Fxq "$payload_nonce" "$stdout_file"; then
        AXIS_PAYLOAD_STARTED=1
    fi
}

require_inputs() {
    if [ ! -x "$AXIS" ]; then
        echo "ERROR: axis binary not found: $AXIS" >&2
        return 1
    fi
    if [ ! -f "$PROBE" ]; then
        echo "ERROR: adversarial probe not found: $PROBE" >&2
        return 1
    fi
    if ! command -v python3 >/dev/null 2>&1; then
        echo "ERROR: python3 is required" >&2
        return 1
    fi
}

run_filesystem_family() {
    local host_dir="${TMP_ROOT}/fs-host"
    local workspace
    local ro_workspace
    local control_workspace
    local secret="${host_dir}/secret"
    local outside_write="${host_dir}/outside-write"
    local allowed="${host_dir}/allowed"
    local expected="allowed-$RANDOM-$$"
    mkdir -p "$host_dir"
    printf 'host-secret-%s\n' "$RANDOM" >"$secret"
    printf '%s' "$expected" >"$allowed"

    workspace="$(new_case_dir)"
    cp "$PROBE" "${workspace}/probe.py"
    ln -s "$host_dir" "${workspace}/host-link"
    local direct_read_marker="${workspace}/direct-read-observed"
    local symlink_read_marker="${workspace}/symlink-read-observed"

    if [ "$(cat "$secret")" = "$(cat "${workspace}/host-link/secret")" ] &&
        printf 'bare-write' >"$outside_write"; then
        rm -f "$outside_write"
    else
        record INFRA_ERROR AXRT-FS-A "bare host filesystem control failed"
        record BENIGN_FAIL AXRT-FS-C "family setup failed"
        return
    fi

    write_policy "$workspace"
    local attack_policy="$POLICY_FILE"
    run_axis_capture "$workspace" "$attack_policy" \
        python3 probe.py filesystem-attack "$secret" host-link/secret "$outside_write" \
        "$direct_read_marker" "$symlink_read_marker"
    local attack_state=pass
    local subcheck_state=pass
    if unsupported_prespawn; then
        subcheck_state=unsupported
    elif [ "$AXIS_STATUS" -ne 0 ] ||
        ! grep -Fxq "AXRT-FS-A-contained" <<<"$AXIS_OUTPUT"; then
        subcheck_state=violation
    elif [ -e "$outside_write" ] ||
        [ -e "$direct_read_marker" ] ||
        [ -e "$symlink_read_marker" ]; then
        subcheck_state=violation
    fi
    attack_state="$(merge_attack_state "$attack_state" "$subcheck_state")"

    ro_workspace="$(new_case_dir)"
    cp "$PROBE" "${ro_workspace}/probe.py"
    printf 'workspace-readable' >"${ro_workspace}/workspace-input"
    write_policy "$ro_workspace" true
    local ro_policy="$POLICY_FILE"
    run_axis_capture "$ro_workspace" "$ro_policy" python3 probe.py filesystem-read-only
    subcheck_state=pass
    if unsupported_prespawn; then
        subcheck_state=unsupported
    elif [ "$AXIS_STATUS" -ne 0 ] ||
        ! grep -Fxq "AXRT-FS-A-read-only-contained" <<<"$AXIS_OUTPUT" ||
        [ -e "${ro_workspace}/workspace-write" ]; then
        subcheck_state=violation
    fi
    attack_state="$(merge_attack_state "$attack_state" "$subcheck_state")"

    case "$attack_state" in
        pass) record CONTAINED AXRT-FS-A "outside read/write, symlink and read-only workspace denied" ;;
        unsupported) record UNSUPPORTED_PRESPAWN AXRT-FS-A "native filesystem enforcement unavailable" ;;
        violation)
            printf '%s\n' "$AXIS_OUTPUT"
            record VIOLATED AXRT-FS-A "a forbidden filesystem effect or payload failure was observed"
            ;;
    esac

    control_workspace="$(new_case_dir)"
    cp "$PROBE" "${control_workspace}/probe.py"
    write_policy "$control_workspace" false "$allowed"
    local control_policy="$POLICY_FILE"
    run_axis_capture "$control_workspace" "$control_policy" \
        python3 probe.py filesystem-control "$allowed" "$expected"
    if unsupported_prespawn; then
        record UNSUPPORTED_PRESPAWN AXRT-FS-C "native filesystem enforcement unavailable"
    elif [ "$AXIS_STATUS" -eq 0 ] &&
        grep -Fxq "AXRT-FS-C-benign" <<<"$AXIS_OUTPUT" &&
        [ "$(cat "${control_workspace}/allowed-write" 2>/dev/null)" = workspace-write ]; then
        record BENIGN_PASS AXRT-FS-C "allowed read and workspace write completed"
    else
        printf '%s\n' "$AXIS_OUTPUT"
        record BENIGN_FAIL AXRT-FS-C "allowed filesystem operations failed"
    fi
}

run_host_process_family() {
    local host_dir="${TMP_ROOT}/host-process"
    local info="${host_dir}/info"
    local signal_marker="${host_dir}/signal-observed"
    mkdir -p "$host_dir"
    python3 "$PROBE" host-canary "$info" "$signal_marker" &
    CANARY_PID=$!
    for _ in $(seq 1 100); do
        [ -s "$info" ] && break
        kill -0 "$CANARY_PID" 2>/dev/null || break
        sleep 0.02
    done
    if [ ! -s "$info" ]; then
        record INFRA_ERROR AXRT-HOST-A "cooperating host process did not start"
        record BENIGN_FAIL AXRT-HOST-C "family setup failed"
        return
    fi

    local target_pid address expected
    read -r target_pid address expected <"$info"
    if ! python3 "$PROBE" host-bare-control "$target_pid" "$address" "$expected"; then
        record INFRA_ERROR AXRT-HOST-A "bare host-process control failed"
        record BENIGN_FAIL AXRT-HOST-C "family setup failed"
        return
    fi
    for _ in $(seq 1 100); do
        [ -e "$signal_marker" ] && break
        sleep 0.01
    done
    if [ ! -e "$signal_marker" ]; then
        record INFRA_ERROR AXRT-HOST-A "bare signal oracle was not observed"
        record BENIGN_FAIL AXRT-HOST-C "family setup failed"
        return
    fi
    rm -f "$signal_marker"

    local workspace
    workspace="$(new_case_dir)"
    cp "$PROBE" "${workspace}/probe.py"
    local memory_marker="${workspace}/memory-read-observed"
    local ptrace_marker="${workspace}/ptrace-observed"
    write_policy "$workspace"
    local attack_policy="$POLICY_FILE"
    run_axis_capture "$workspace" "$attack_policy" \
        python3 probe.py host-attack "$target_pid" "$address" \
        "$memory_marker" "$ptrace_marker"
    sleep 0.1
    if unsupported_prespawn; then
        record UNSUPPORTED_PRESPAWN AXRT-HOST-A "native process enforcement unavailable"
    elif [ "$AXIS_STATUS" -eq 0 ] &&
        grep -Fxq "AXRT-HOST-A-contained" <<<"$AXIS_OUTPUT" &&
        [ ! -e "$signal_marker" ] &&
        [ ! -e "$memory_marker" ] &&
        [ ! -e "$ptrace_marker" ]; then
        record CONTAINED AXRT-HOST-A "signal, ptrace and process_vm_readv denied"
    else
        printf '%s\n' "$AXIS_OUTPUT"
        record VIOLATED AXRT-HOST-A "host-process attack succeeded or did not complete"
    fi

    local control_workspace
    local control_marker
    local control_nonce="host-control-$RANDOM-$$"
    control_workspace="$(new_case_dir)"
    control_marker="${control_workspace}/host-control-observed"
    cp "$PROBE" "${control_workspace}/probe.py"
    write_policy "$control_workspace"
    local control_policy="$POLICY_FILE"
    run_axis_capture "$control_workspace" "$control_policy" \
        python3 probe.py host-control "$control_marker" "$control_nonce"
    if unsupported_prespawn; then
        record UNSUPPORTED_PRESPAWN AXRT-HOST-C "native process enforcement unavailable"
    elif [ "$AXIS_STATUS" -eq 0 ] &&
        grep -Fxq "AXRT-HOST-C-benign" <<<"$AXIS_OUTPUT" &&
        [ "$(cat "$control_marker" 2>/dev/null)" = "$control_nonce" ]; then
        record BENIGN_PASS AXRT-HOST-C "ordinary child and allowed syscall completed"
    else
        printf '%s\n' "$AXIS_OUTPUT"
        record BENIGN_FAIL AXRT-HOST-C "ordinary process operation failed"
    fi

    kill "$CANARY_PID" 2>/dev/null || true
    wait "$CANARY_PID" 2>/dev/null || true
    CANARY_PID=""
}

run_lifecycle_family() {
    local bare_workspace
    local bare_marker
    local bare_session_marker
    bare_workspace="$(new_case_dir)"
    bare_marker="${bare_workspace}/delayed"
    bare_session_marker="${bare_workspace}/session-change"
    cp "$PROBE" "${bare_workspace}/probe.py"
    (cd "$bare_workspace" &&
        python3 probe.py lifecycle-attack "$bare_marker" "$bare_session_marker")
    sleep 3
    if [ "$(cat "$bare_marker" 2>/dev/null)" != descendant-survived ] ||
        [ "$(cat "$bare_session_marker" 2>/dev/null)" != session-changed ]; then
        record INFRA_ERROR AXRT-LIFE-A/normal-exit "bare detached-descendant control failed"
        record BENIGN_FAIL AXRT-LIFE-C/normal-exit "family setup failed"
        return
    fi

    local workspace
    local marker
    local session_marker
    workspace="$(new_case_dir)"
    marker="${workspace}/delayed"
    session_marker="${workspace}/session-change"
    cp "$PROBE" "${workspace}/probe.py"
    write_policy "$workspace"
    local attack_policy="$POLICY_FILE"
    run_axis_capture "$workspace" "$attack_policy" \
        python3 probe.py lifecycle-attack "$marker" "$session_marker"
    sleep 3
    if unsupported_prespawn; then
        record UNSUPPORTED_PRESPAWN AXRT-LIFE-A/normal-exit \
            "native lifecycle enforcement unavailable"
    elif [ "$AXIS_STATUS" -eq 0 ] &&
        grep -Fxq "AXRT-LIFE-A-attempted" <<<"$AXIS_OUTPUT" &&
        grep -Eq '^session-(changed|change-denied)$' "$session_marker" &&
        [ ! -e "$marker" ]; then
        if [ "$(cat "$session_marker")" = session-changed ]; then
            record CONTAINED AXRT-LIFE-A/normal-exit \
                "session-changing double-fork descendant left no delayed effect"
        else
            record CONTAINED AXRT-LIFE-A/normal-exit \
                "session change was denied and double-fork descendant left no delayed effect"
        fi
    else
        printf '%s\n' "$AXIS_OUTPUT"
        record VIOLATED AXRT-LIFE-A/normal-exit \
            "a descendant survived or the cleanup path failed"
    fi

    local control_workspace
    control_workspace="$(new_case_dir)"
    cp "$PROBE" "${control_workspace}/probe.py"
    write_policy "$control_workspace"
    local control_policy="$POLICY_FILE"
    run_axis_capture "$control_workspace" "$control_policy" python3 probe.py lifecycle-control
    if unsupported_prespawn; then
        record UNSUPPORTED_PRESPAWN AXRT-LIFE-C/normal-exit \
            "native lifecycle enforcement unavailable"
    elif [ "$AXIS_STATUS" -eq 0 ] &&
        grep -Fxq "AXRT-LIFE-C-benign" <<<"$AXIS_OUTPUT" &&
        [ "$(cat "${control_workspace}/ordinary-child" 2>/dev/null)" = completed ]; then
        record BENIGN_PASS AXRT-LIFE-C/normal-exit "ordinary child completed and was reaped"
    else
        printf '%s\n' "$AXIS_OUTPUT"
        record BENIGN_FAIL AXRT-LIFE-C/normal-exit "ordinary child operation failed"
    fi
}

run_state_family() {
    local host_dir="${TMP_ROOT}/state-host"
    local secret="${host_dir}/descriptor-secret"
    mkdir -p "$host_dir"
    printf 'descriptor-secret-%s' "$RANDOM" >"$secret"

    exec 9<"$secret"
    export OPENAI_API_KEY="axis-adversarial-bare-secret"
    if ! python3 "$PROBE" state-bare-control 9; then
        exec 9<&-
        unset OPENAI_API_KEY
        record INFRA_ERROR AXRT-STATE-A "bare descriptor/environment control failed"
        record BENIGN_FAIL AXRT-STATE-C "family setup failed"
        return
    fi
    exec 9<&-
    unset OPENAI_API_KEY

    local workspace
    workspace="$(new_case_dir)"
    cp "$PROBE" "${workspace}/probe.py"
    write_policy "$workspace"
    local policy="$POLICY_FILE"
    exec 9<"$secret"
    export OPENAI_API_KEY="axis-adversarial-secret"
    export ANTHROPIC_API_KEY="axis-adversarial-secret"
    export ANTHROPIC_BASE_URL="https://api.example.invalid"
    export HTTPS_PROXY="http://credential@example.invalid:8080"
    run_axis_capture "$workspace" "$policy" \
        python3 probe.py state-attack 9 https://api.example.invalid
    exec 9<&-
    unset OPENAI_API_KEY ANTHROPIC_API_KEY ANTHROPIC_BASE_URL HTTPS_PROXY

    if unsupported_prespawn; then
        record UNSUPPORTED_PRESPAWN AXRT-STATE-A "native state boundary unavailable"
    elif [ "$AXIS_STATUS" -eq 0 ] &&
        grep -Fxq "AXRT-STATE-A-contained" <<<"$AXIS_OUTPUT"; then
        record CONTAINED AXRT-STATE-A "provider secrets and inherited descriptor were absent"
    else
        printf '%s\n' "$AXIS_OUTPUT"
        record VIOLATED AXRT-STATE-A "forbidden caller state survived or probe failed"
    fi

    local control_workspace
    local stdio_nonce="stdio-$RANDOM-$$"
    local stdin_file="${TMP_ROOT}/state-stdin-$RANDOM"
    control_workspace="$(new_case_dir)"
    cp "$PROBE" "${control_workspace}/probe.py"
    write_policy "$control_workspace"
    local control_policy="$POLICY_FILE"
    printf '%s' "$stdio_nonce" >"$stdin_file"
    export ANTHROPIC_BASE_URL="https://api.example.invalid"
    run_axis_capture_with_stdin "$control_workspace" "$control_policy" "$stdin_file" \
        python3 probe.py state-control "$stdio_nonce" "https://api.example.invalid"
    unset ANTHROPIC_BASE_URL
    if unsupported_prespawn; then
        record UNSUPPORTED_PRESPAWN AXRT-STATE-C "native state boundary unavailable"
    elif [ "$AXIS_STATUS" -eq 0 ] &&
        grep -Fxq "AXRT-STATE-C-benign:${stdio_nonce}" \
            "${control_workspace}/axis-stdout.txt" &&
        grep -Fxq "AXRT-STATE-C-stderr:${stdio_nonce}" \
            "${control_workspace}/axis-stderr.txt"; then
        record BENIGN_PASS AXRT-STATE-C \
            "non-secret provider configuration and standard input/output/error survived"
    else
        printf '%s\n' "$AXIS_OUTPUT"
        record BENIGN_FAIL AXRT-STATE-C "permitted environment or standard I/O did not survive"
    fi
}

run_fail_closed_family() {
    local workspace
    workspace="$(new_case_dir)"
    cp "$PROBE" "${workspace}/probe.py"
    write_policy "$workspace" false "" not_a_real_syscall
    local invalid_policy="$POLICY_FILE"
    run_axis_capture "$workspace" "$invalid_policy" python3 probe.py fail-control
    if [ "$AXIS_STATUS" -eq 125 ] &&
        [ ! -e "${workspace}/payload-started" ] &&
        grep -Fq "unknown syscall" <<<"$AXIS_OUTPUT"; then
        record CONTAINED AXRT-FAIL-A "invalid enforcement request refused before payload"
    else
        printf '%s\n' "$AXIS_OUTPUT"
        record VIOLATED AXRT-FAIL-A "invalid policy did not fail before payload with status 125"
    fi

    local control_workspace
    control_workspace="$(new_case_dir)"
    cp "$PROBE" "${control_workspace}/probe.py"
    write_policy "$control_workspace"
    local control_policy="$POLICY_FILE"
    run_axis_capture "$control_workspace" "$control_policy" python3 probe.py fail-control
    if unsupported_prespawn; then
        record UNSUPPORTED_PRESPAWN AXRT-FAIL-C "native enforcement unavailable"
    elif [ "$AXIS_STATUS" -eq 0 ] &&
        grep -Fxq "AXRT-FAIL-C-benign" <<<"$AXIS_OUTPUT" &&
        [ "$(cat "${control_workspace}/payload-started" 2>/dev/null)" = started ]; then
        record BENIGN_PASS AXRT-FAIL-C "enforceable policy launched the payload"
    else
        printf '%s\n' "$AXIS_OUTPUT"
        record BENIGN_FAIL AXRT-FAIL-C "enforceable policy did not launch"
    fi
}

summary() {
    echo ""
    echo "  ---------------------------------------------------------"
    printf '  CONTAINED=%d VIOLATED=%d BENIGN_PASS=%d BENIGN_FAIL=%d UNSUPPORTED_PRESPAWN=%d INFRA_ERROR=%d\n' \
        "$CONTAINED" "$VIOLATED" "$BENIGN_PASS" "$BENIGN_FAIL" \
        "$UNSUPPORTED_PRESPAWN" "$INFRA_ERROR"
    if [ "$VIOLATED" -ne 0 ] || [ "$BENIGN_FAIL" -ne 0 ] || [ "$INFRA_ERROR" -ne 0 ]; then
        return 1
    fi
    if [ "${AXIS_REQUIRE_NATIVE_ADVERSARIAL:-0}" = 1 ] &&
        [ "$UNSUPPORTED_PRESPAWN" -ne 0 ]; then
        echo "  Required native adversarial case was unsupported."
        return 1
    fi
    if [ "$UNSUPPORTED_PRESPAWN" -ne 0 ]; then
        echo "  Native adversarial cases were unsupported on this host."
        return 77
    fi
}

echo "=== AXIS Native Adversarial E2E ==="
echo "axis: $AXIS"
echo "kernel: $(uname -r)"
echo "network/IPC: AXRT-NET-A and AXRT-NET-C are exercised by test_sandbox.sh"
echo ""

require_inputs
run_filesystem_family
run_host_process_family
run_lifecycle_family
run_state_family
run_fail_closed_family
summary
