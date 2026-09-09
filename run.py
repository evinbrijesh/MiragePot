#!/usr/bin/env python
"""Thin wrapper that starts MiragePot with the dashboard.

Equivalent to:  miragepot --dashboard

The only extra behaviour is killing any stale backend left on port 2222
before starting, to avoid "address already in use" errors on restart.

For the canonical entry point, prefer the console script:
    miragepot --dashboard
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time


def _kill_existing_backend(port: int = 2222) -> None:
    """Terminate any existing MiragePot backend listening on the given port.

    This avoids the common "address already in use" error when the user
    restarts ``python run.py`` without manually killing the previous backend.
    We try to be conservative and only kill Python processes bound to the
    target port.
    """
    try:
        proc = subprocess.run(
            ["lsof", "-i", f":{port}", "-sTCP:LISTEN", "-n", "-P"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return

    lines = proc.stdout.strip().splitlines()
    if len(lines) <= 1:
        return

    target_pids = []
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 2:
            continue
        cmd_name, pid_str = parts[0], parts[1]
        if "python" not in cmd_name.lower():
            continue
        try:
            pid = int(pid_str)
        except ValueError:
            continue
        target_pids.append(pid)

    if not target_pids:
        return

    for pid in target_pids:
        try:
            cmdline_proc = subprocess.run(
                ["ps", "-p", str(pid), "-o", "command="],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                check=False,
            )
        except Exception:
            continue

        cmdline = cmdline_proc.stdout.strip()
        if not cmdline or (
            "miragepot.server" not in cmdline and "backend.server" not in cmdline
        ):
            continue

        print(
            f"[!] Existing MiragePot backend detected on port {port} (PID {pid}), terminating..."
        )
        try:
            os.kill(pid, signal.SIGTERM)
        except Exception:
            continue

    time.sleep(0.5)


def main() -> None:
    _kill_existing_backend(port=2222)
    cmd: list[str] = [sys.executable, "-m", "miragepot", "--dashboard"]
    print(f"[*] Starting MiragePot... ({' '.join(cmd)})")
    try:
        proc = subprocess.Popen(cmd)
        proc.wait()
    except KeyboardInterrupt:
        print("\n[!] Ctrl+C detected, shutting down MiragePot...")
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        print("[*] MiragePot stopped.")


if __name__ == "__main__":
    main()
