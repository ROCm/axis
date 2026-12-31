#!/usr/bin/env bash
# Copyright 2026 Advanced Micro Devices, Inc.
# SPDX-License-Identifier: Apache-2.0

# Contract tests for the adversarial runner's aggregate exit status and
# outcome precedence. The fake AXIS binary simulates capability refusal after
# the runner's bare-host controls have established that each fixture works.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
RUNNER="${SCRIPT_DIR}/test_axis_native_adversarial.sh"
mkdir -p "${REPO_ROOT}/target"
TMP_ROOT="$(mktemp -d "${REPO_ROOT}/target/axis-adversarial-runner-contract-XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

FAKE_AXIS="${TMP_ROOT}/axis"
cat >"$FAKE_AXIS" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

policy=""
previous=""
for argument in "$@"; do
    if [ "$previous" = "--policy" ]; then
        policy="$argument"
        break
    fi
    previous="$argument"
done

if [ -n "$policy" ] && grep -Fq "not_a_real_syscall" "$policy"; then
    echo "Policy validation failed: unknown syscall"
    exit 125
fi

if [ "${FAKE_FIRST_FS_VIOLATION:-0}" = 1 ] &&
    printf '%s\n' "$@" | grep -Fxq "filesystem-attack"; then
    echo "filesystem: Landlock unavailable"
    echo "simulated filesystem violation"
    exit 42
fi

echo "filesystem: Landlock unavailable"
exit 125
EOF
chmod +x "$FAKE_AXIS"

set +e
unsupported_output="$(
    AXIS_REQUIRE_NATIVE_ADVERSARIAL=0 AXIS_BIN="$FAKE_AXIS" bash "$RUNNER" 2>&1
)"
unsupported_status=$?
set -e
if [ "$unsupported_status" -ne 77 ]; then
    printf '%s\n' "$unsupported_output"
    echo "expected unsupported-only run to exit 77, got $unsupported_status" >&2
    exit 1
fi
if ! grep -Fxq "axis: $FAKE_AXIS" <<<"$unsupported_output"; then
    printf '%s\n' "$unsupported_output"
    echo "runner did not use the explicitly configured fake AXIS binary" >&2
    exit 1
fi

set +e
violation_output="$(
    AXIS_REQUIRE_NATIVE_ADVERSARIAL=0 FAKE_FIRST_FS_VIOLATION=1 \
        AXIS_BIN="$FAKE_AXIS" bash "$RUNNER" 2>&1
)"
violation_status=$?
set -e
if [ "$violation_status" -ne 1 ]; then
    printf '%s\n' "$violation_output"
    echo "expected violation run to exit 1, got $violation_status" >&2
    exit 1
fi
if ! grep -Eq 'VIOLATED +AXRT-FS-A:' <<<"$violation_output"; then
    printf '%s\n' "$violation_output"
    echo "filesystem violation was overwritten by a later unsupported subcheck" >&2
    exit 1
fi

echo "adversarial runner contract tests passed"
