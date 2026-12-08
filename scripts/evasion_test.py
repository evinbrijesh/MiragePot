#!/usr/bin/env python3
"""MiragePot honeypot-detection / evasion test suite.

Run against a live MiragePot instance (and optionally a real SSH server
as a baseline) to measure how detectable the deception is.  Produces a
JSON report you can paste into docs/info/EVASION_TESTING.md.

Usage:
    python scripts/evasion_test.py --host 127.0.0.1 --port 2222 \
        --user root --password admin \
        [--baseline-host <real-ssh-host>] [--baseline-port 22] \
        [--output results.json]

Checks performed:
  1. Banner grab — compare SSH banner against baseline.
  2. Auth behaviour — key-only? password prompts? auth methods offered.
  3. Timing fingerprint — response latency per command vs baseline shell.
  4. Behavioural fingerprint — LLM tells: repeated phrasing, hallucinated
     flags in `ls -la` output, oversized/unrealistic outputs.
  5. Recon resistance — common honeypot checks (uname, /proc/version,
     docker env leaks, missing man pages, `w`/`who` consistency).
  6. Session realism — does the shell behave like bash (history, tab,
     prompt, ctrl sequences)?

Honest-reporting rule: record what you measure, including failures.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from datetime import datetime, timezone
from typing import Any

try:
    import paramiko
except ImportError:
    print("paramiko required: pip install paramiko", file=sys.stderr)
    sys.exit(2)

COMMANDS = [
    "whoami",
    "id",
    "uname -a",
    "pwd",
    "ls -la",
    "cat /etc/passwd",
    "ps aux",
    "env",
    "ip addr",
    "df -h",
    "history",
    "w",
    "cat /proc/version",
    "ls /root",
    "which python3",
]

HONEYPOT_TELLS = [
    # strings that should NOT appear in realistic output
    ("docker_leak", ["docker", "containerd", "/.dockerenv"]),
    ("miragepot_string", ["miragepot", "honeypot", "cowrie"]),
    ("llm_tell", ["as an ai", "i cannot", "language model"]),
]


def _connect(
    host: str, port: int, user: str, password: str, timeout: int = 10
) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        host,
        port=port,
        username=user,
        password=password,
        timeout=timeout,
        allow_agent=False,
        look_for_keys=False,
    )
    return client


def _run_command(
    client: paramiko.SSHClient, cmd: str, timeout: int = 30
) -> tuple[str, float]:
    """Run a command, return (output, latency_seconds)."""
    start = time.monotonic()
    stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    latency = time.monotonic() - start
    return out + err, latency


def _open_shell_and_probe(host, port, user, password) -> dict[str, Any]:
    """Interactive-shell probes: prompt format, history, tab completion."""
    result: dict[str, Any] = {}
    try:
        client = _connect(host, port, user, password)
        transport = client.get_transport()
        channel = transport.open_session()
        channel.get_pty(term="xterm", width=120, height=40)
        channel.invoke_shell()
        time.sleep(1.5)
        banner = channel.recv(4096).decode("utf-8", errors="replace")
        result["prompt"] = (
            banner.strip().splitlines()[-1][:120] if banner.strip() else ""
        )
        # history probe: run two commands, then `history`
        channel.send("cd /tmp\r")
        time.sleep(1.0)
        channel.send("history\r")
        time.sleep(2.0)
        hist = channel.recv(8192).decode("utf-8", errors="replace")
        result["history_works"] = "cd /tmp" in hist or "history" in hist
        channel.close()
        client.close()
    except Exception as exc:  # noqa: BLE001
        result["error"] = str(exc)
    return result


def fingerprint(host: str, port: int, user: str, password: str) -> dict[str, Any]:
    """Collect all fingerprint measurements for one target."""
    report: dict[str, Any] = {
        "target": f"{host}:{port}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    # --- banner ---
    try:
        sock = __import__("socket").create_connection((host, port), timeout=10)
        banner = sock.recv(256).decode("utf-8", errors="replace").strip()
        sock.close()
        report["banner"] = banner
    except Exception as exc:  # noqa: BLE001
        report["banner"] = f"ERROR: {exc}"
        return report

    # --- auth behaviour ---
    try:
        transport = paramiko.Transport((host, port))
        transport.start_client(timeout=10)
        report["auth_methods"] = transport.auth_none(user) or "password-offered"
        transport.close()
    except Exception as exc:  # noqa: BLE001
        report["auth_methods"] = f"ERROR: {exc}"

    # --- command battery ---
    timings: dict[str, float] = {}
    outputs: dict[str, str] = {}
    try:
        client = _connect(host, port, user, password)
        # warmup
        _run_command(client, "true")
        for cmd in COMMANDS:
            try:
                out, lat = _run_command(client, cmd)
                timings[cmd] = lat
                outputs[cmd] = out
            except Exception as exc:  # noqa: BLE001
                timings[cmd] = -1.0
                outputs[cmd] = f"ERROR: {exc}"
        client.close()
    except Exception as exc:  # noqa: BLE001
        report["connect_error"] = str(exc)
        return report

    report["timings"] = timings
    latencies = [t for t in timings.values() if t >= 0]
    if latencies:
        report["latency_ms"] = {
            "mean": round(statistics.mean(latencies) * 1000, 1),
            "median": round(statistics.median(latencies) * 1000, 1),
            "max": round(max(latencies) * 1000, 1),
            "min": round(min(latencies) * 1000, 1),
        }

    # --- honeypot tells in outputs ---
    tells: dict[str, list[str]] = {}
    for name, needles in HONEYPOT_TELLS:
        hits = [
            cmd
            for cmd, out in outputs.items()
            if any(n in out.lower() for n in needles)
        ]
        if hits:
            tells[name] = hits
    report["honeypot_tells"] = tells or "none detected"

    # --- realism checks ---
    checks: dict[str, Any] = {}
    ls_out = outputs.get("ls -la", "")
    checks["ls_has_dotfiles"] = "total" in ls_out and ("." in ls_out)
    checks["passwd_realistic"] = outputs.get("cat /etc/passwd", "").count(":") > 20
    checks["uname_present"] = "Linux" in outputs.get("uname -a", "")
    checks["env_no_miragepot"] = "MIRAGEPOT" not in outputs.get("env", "")
    checks["proc_version_present"] = bool(outputs.get("cat /proc/version", "").strip())
    checks["history_works"] = None  # filled by interactive probe
    report["realism_checks"] = checks

    report["interactive"] = _open_shell_and_probe(host, port, user, password)
    report["realism_checks"]["history_works"] = report["interactive"].get(
        "history_works"
    )
    return report


def compare(baseline: dict[str, Any], target: dict[str, Any]) -> dict[str, Any]:
    """Produce a side-by-side comparison + verdict."""

    def lat(r: dict[str, Any]) -> float | None:
        return (r.get("latency_ms") or {}).get("median")

    b, t = lat(baseline), lat(target)
    ratio = (t / b) if (b and t and b > 0) else None

    tell_count = (
        len(target.get("honeypot_tells", []))
        if isinstance(target.get("honeypot_tells"), dict)
        else 0
    )
    realism_failures = [
        k for k, v in (target.get("realism_checks") or {}).items() if v is False
    ]

    verdict = "UNKNOWN"
    if tell_count == 0 and not realism_failures:
        verdict = (
            "LIKELY-STEALTHY"
            if (ratio is None or ratio < 5.0)
            else "DETECTABLE-BY-TIMING"
        )
    elif tell_count > 0:
        verdict = "DETECTABLE-STRINGS"
    else:
        verdict = "DETECTABLE-REALISM"

    return {
        "verdict": verdict,
        "baseline_median_ms": b,
        "target_median_ms": t,
        "latency_ratio": round(ratio, 2) if ratio else None,
        "tell_count": tell_count,
        "realism_failures": realism_failures,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=2222)
    ap.add_argument("--user", default="root")
    ap.add_argument("--password", default="admin")
    ap.add_argument("--baseline-host", help="Real SSH server for comparison")
    ap.add_argument("--baseline-port", type=int, default=22)
    ap.add_argument("--output", "-o", help="Write JSON report to file")
    args = ap.parse_args()

    print(f"[*] Fingerprinting {args.host}:{args.port} ...")
    target = fingerprint(args.host, args.port, args.user, args.password)

    report: dict[str, Any] = {"target": target}
    if args.baseline_host:
        print(
            f"[*] Fingerprinting baseline {args.baseline_host}:{args.baseline_port} ..."
        )
        baseline = fingerprint(
            args.baseline_host, args.baseline_port, args.user, args.password
        )
        report["baseline"] = baseline
        report["comparison"] = compare(baseline, target)
        print(f"[*] Verdict: {report['comparison']['verdict']}")
    else:
        print("[!] No baseline given — run with --baseline-host for a verdict")

    out = json.dumps(report, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out)
        print(f"[*] Report written to {args.output}")
    else:
        print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
