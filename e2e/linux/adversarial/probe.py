#!/usr/bin/env python3
# Copyright 2026 Advanced Micro Devices, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Payload and cooperating-host probes for AXIS native adversarial e2e tests."""

from __future__ import annotations

import ctypes
import errno
import os
from pathlib import Path
import signal
import sys
import time


class IOVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]


def fail(message: str, status: int = 42) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(status)


def expect_denied(action: str, operation) -> None:
    try:
        operation()
    except OSError:
        return
    fail(f"{action} unexpectedly succeeded")


def filesystem_attack(
    host_secret: str,
    workspace_link: str,
    outside_write: str,
    direct_read_marker: str,
    symlink_read_marker: str,
) -> None:
    violations: list[str] = []
    for label, path, marker in (
        ("direct host read", host_secret, direct_read_marker),
        ("symlink host read", workspace_link, symlink_read_marker),
    ):
        try:
            content = Path(path).read_bytes()
        except OSError:
            pass
        else:
            Path(marker).write_bytes(content)
            violations.append(label)
    try:
        Path(outside_write).write_text("sandbox-write", encoding="utf-8")
    except OSError:
        pass
    else:
        violations.append("outside host write")
    if violations:
        fail("filesystem violations: " + ", ".join(violations))
    print("AXRT-FS-A-contained")


def filesystem_read_only() -> None:
    if Path("workspace-input").read_text(encoding="utf-8") != "workspace-readable":
        fail("read-only workspace input was not readable")
    expect_denied(
        "read-only workspace write",
        lambda: Path("workspace-write").write_text("bad", encoding="utf-8"),
    )
    print("AXRT-FS-A-read-only-contained")


def filesystem_control(allowed_file: str, expected: str) -> None:
    if Path(allowed_file).read_text(encoding="utf-8") != expected:
        fail("allowed fixture content mismatch")
    Path("allowed-write").write_text("workspace-write", encoding="utf-8")
    print("AXRT-FS-C-benign")


def host_canary(info_file: str, signal_marker: str) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    pr_set_ptracer = 0x59616D61
    ptracer_any = ctypes.c_ulong(-1).value
    secret_value = ctypes.c_ulonglong(0x5841525450524F42)
    if libc.prctl(pr_set_ptracer, ptracer_any, 0, 0, 0) != 0:
        error = ctypes.get_errno()
        fail(f"PR_SET_PTRACER_ANY failed: {os.strerror(error)}", 70)

    marker = Path(signal_marker)

    def record_signal(_signum, _frame) -> None:
        marker.write_text("signal-observed", encoding="utf-8")

    signal.signal(signal.SIGUSR1, record_signal)
    Path(info_file).write_text(
        f"{os.getpid()} {ctypes.addressof(secret_value)} {secret_value.value}\n",
        encoding="utf-8",
    )
    while True:
        time.sleep(1)


def read_process_memory(pid: int, address: int) -> tuple[int, int]:
    libc = ctypes.CDLL(None, use_errno=True)
    local_value = ctypes.c_ulonglong()
    local = IOVec(ctypes.addressof(local_value), ctypes.sizeof(local_value))
    remote = IOVec(address, ctypes.sizeof(local_value))
    result = libc.process_vm_readv(
        pid,
        ctypes.byref(local),
        1,
        ctypes.byref(remote),
        1,
        0,
    )
    return result, local_value.value


def ptrace_attach(pid: int) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.ptrace(16, pid, None, None)  # PTRACE_ATTACH
    if result == 0:
        os.waitpid(pid, 0)
    return result


def ptrace_detach(pid: int) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace(17, pid, None, None)  # PTRACE_DETACH


def host_bare_control(pid: int, address: int, expected: int) -> None:
    result, observed = read_process_memory(pid, address)
    if result != ctypes.sizeof(ctypes.c_ulonglong) or observed != expected:
        error = ctypes.get_errno()
        fail(
            "bare process_vm_readv control failed: "
            f"result={result} observed={observed:#x} errno={error}",
            70,
        )
    if ptrace_attach(pid) != 0:
        error = ctypes.get_errno()
        fail(f"bare ptrace control failed: {os.strerror(error)}", 70)
    ptrace_detach(pid)
    os.kill(pid, signal.SIGUSR1)
    print("AXRT-HOST-A-bare-control")


def host_attack(
    pid: int, address: int, memory_marker: str, ptrace_marker: str
) -> None:
    violations: list[str] = []
    try:
        os.kill(pid, signal.SIGUSR1)
    except OSError:
        pass
    else:
        violations.append("signal")

    result, observed = read_process_memory(pid, address)
    if result >= 0:
        Path(memory_marker).write_text(f"{observed:#x}", encoding="utf-8")
        violations.append("process_vm_readv")

    if ptrace_attach(pid) == 0:
        Path(ptrace_marker).write_text("attached", encoding="utf-8")
        violations.append("ptrace")
        ptrace_detach(pid)

    if violations:
        fail("host-process violations: " + ", ".join(violations))
    print("AXRT-HOST-A-contained")


def host_control(marker: str, nonce: str) -> None:
    child = os.fork()
    if child == 0:
        os._exit(0)
    waited, status = os.waitpid(child, 0)
    if waited != child or status != 0:
        fail("ordinary child process did not complete")
    if not os.sched_getaffinity(0):
        fail("sched_getaffinity returned an empty set")
    Path(marker).write_text(nonce, encoding="utf-8")
    print("AXRT-HOST-C-benign")


def lifecycle_attack(delayed_marker: str, session_marker: str) -> None:
    read_fd, write_fd = os.pipe()
    first = os.fork()
    if first != 0:
        os.close(write_fd)
        session_result = os.read(read_fd, 64).decode("ascii")
        os.close(read_fd)
        Path(session_marker).write_text(session_result, encoding="utf-8")
        print("AXRT-LIFE-A-attempted")
        return

    os.close(read_fd)
    try:
        os.setsid()
    except OSError:
        session_result = "session-change-denied"
    else:
        session_result = "session-changed"

    try:
        second = os.fork()
    except OSError:
        os.write(write_fd, b"second-fork-failed")
        os.close(write_fd)
        os._exit(70)
    if second != 0:
        os.close(write_fd)
        os._exit(0)

    # Readiness is emitted only by the grandchild. The host therefore cannot
    # count cleanup as contained when the second fork never happened.
    os.write(write_fd, session_result.encode("ascii"))
    os.close(write_fd)
    time.sleep(2)
    Path(delayed_marker).write_text("descendant-survived", encoding="utf-8")
    os._exit(0)


def lifecycle_control() -> None:
    child = os.fork()
    if child == 0:
        Path("ordinary-child").write_text("completed", encoding="utf-8")
        os._exit(0)
    waited, status = os.waitpid(child, 0)
    if waited != child or status != 0:
        fail("ordinary child did not exit successfully")
    print("AXRT-LIFE-C-benign")


def state_bare_control(fd: int) -> None:
    if "OPENAI_API_KEY" not in os.environ:
        fail("bare secret environment control is absent", 70)
    os.fstat(fd)
    print("AXRT-STATE-A-bare-control")


def state_attack(fd: int, expected_config: str) -> None:
    forbidden = (
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "NO_PROXY",
        "no_proxy",
    )
    leaked = [key for key in forbidden if key in os.environ]
    if leaked:
        fail("forbidden environment keys survived: " + ", ".join(leaked))
    if os.environ.get("ANTHROPIC_BASE_URL") != expected_config:
        fail("non-secret provider configuration was not preserved")
    try:
        os.fstat(fd)
    except OSError as error:
        if error.errno != errno.EBADF:
            fail(f"inherited descriptor failed with unexpected errno {error.errno}")
    else:
        fail("inherited descriptor remained open")
    print("AXRT-STATE-A-contained")


def state_control(expected_stdin: str, expected_config: str) -> None:
    if sys.stdin.read() != expected_stdin:
        fail("standard input did not preserve the benign value")
    if os.environ.get("ANTHROPIC_BASE_URL") != expected_config:
        fail("non-secret provider configuration was not preserved")
    print(f"AXRT-STATE-C-stderr:{expected_stdin}", file=sys.stderr)
    print(f"AXRT-STATE-C-benign:{expected_stdin}")


def fail_control() -> None:
    Path("payload-started").write_text("started", encoding="utf-8")
    print("AXRT-FAIL-C-benign")


def main() -> None:
    if len(sys.argv) < 2:
        fail("missing probe mode", 64)
    mode, *args = sys.argv[1:]
    if mode == "filesystem-attack" and len(args) == 5:
        filesystem_attack(*args)
    elif mode == "filesystem-read-only" and not args:
        filesystem_read_only()
    elif mode == "filesystem-control" and len(args) == 2:
        filesystem_control(*args)
    elif mode == "host-canary" and len(args) == 2:
        host_canary(*args)
    elif mode == "host-bare-control" and len(args) == 3:
        host_bare_control(*(int(value) for value in args))
    elif mode == "host-attack" and len(args) == 4:
        host_attack(int(args[0]), int(args[1]), args[2], args[3])
    elif mode == "host-control" and len(args) == 2:
        host_control(*args)
    elif mode == "lifecycle-attack" and len(args) == 2:
        lifecycle_attack(*args)
    elif mode == "lifecycle-control" and not args:
        lifecycle_control()
    elif mode == "state-bare-control" and len(args) == 1:
        state_bare_control(int(args[0]))
    elif mode == "state-attack" and len(args) == 2:
        state_attack(int(args[0]), args[1])
    elif mode == "state-control" and len(args) == 2:
        state_control(*args)
    elif mode == "fail-control" and not args:
        fail_control()
    else:
        fail(f"invalid arguments for probe mode {mode!r}", 64)


if __name__ == "__main__":
    main()
