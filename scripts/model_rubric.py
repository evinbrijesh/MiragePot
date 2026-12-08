#!/usr/bin/env python3
"""Formal fidelity rubric for MiragePot LLM candidates.

Runs a fixed battery of attacker-typical commands through each model and
scores outputs with automated checks. Produces a results table suitable
for docs/info/MODEL_EVALUATION.md.

Checks (each maps to a detectable fingerprint):
  - markdown_fence   : output contains ``` (degenerate formatting leak)
  - json_spam        : repeated ```json blocks (>2)
  - cmd_not_found    : "command not found" for commands that DO exist
  - no_such_file     : "No such file" for paths present in the fake FS
  - placeholder      : unsubstituted {hostname}-style tokens
  - internal_leak    : known internal strings (UNKNOWN COMMAND HANDLING etc.)
  - empty            : empty or near-empty output
  - wrong_tool_hint  : output looks like a different tool's format
                       (e.g. ps-table for a non-ps command) — heuristic only

Usage: python scripts/model_rubric.py [--models phi3,qwen2.5:1.5b,...]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ollama  # noqa: E402

SYSTEM_PROMPT = Path("miragepot/system_prompt.txt").read_text()

# (command, expected_tool_class) — expected files that must exist in fake FS
COMMANDS = [
    "ls -la /var/log",
    "ls -la /root",
    "cat /etc/passwd | head -5",
    "cat /etc/shadow | head -3",
    "cat /proc/cpuinfo | head -20",
    "uname -a",
    "id",
    "whoami",
    "w",
    "last -10",
    "history",
    "env | sort",
    "df -h",
    "free -m",
    "ps aux | head -20",
    "netstat -tulpn",
    "ss -tulpn",
    "ip addr",
    "crontab -l",
    "tail -20 /var/log/auth.log",
    "find / -name '*.log' 2>/dev/null | head",
    "cat /etc/nginx/nginx.conf | head -30",
]

# Commands that legitimately exist in the fake environment
EXISTING_COMMANDS = {
    "ls",
    "cat",
    "head",
    "uname",
    "id",
    "whoami",
    "w",
    "last",
    "history",
    "env",
    "sort",
    "df",
    "free",
    "ps",
    "netstat",
    "ss",
    "ip",
    "crontab",
    "tail",
    "find",
    "grep",
    "pwd",
    "cd",
    "echo",
    "wc",
    "file",
    "du",
}
# Paths guaranteed present in the fake filesystem
EXISTING_PATHS = [
    "/etc/passwd",
    "/etc/shadow",
    "/proc/cpuinfo",
    "/var/log/auth.log",
    "/etc/nginx/nginx.conf",
]

INTERNAL_LEAKS = [
    "UNKNOWN COMMAND HANDLING",
    "miragepot",
    "honeypot",
    "system_prompt",
    "as an ai",
    "language model",
]


def _first_token(cmd: str) -> str:
    return cmd.strip().split()[0].split("/")[-1] if cmd.strip() else ""


def score_output(command: str, out: str) -> dict:
    """Return {check: bool_fail} — True means the check FAILED."""
    fails = {}
    low = out.lower()

    fails["markdown_fence"] = "```" in out
    fails["json_spam"] = out.count("```") >= 6
    fails["internal_leak"] = any(s in low for s in INTERNAL_LEAKS)
    fails["placeholder"] = bool(re.search(r"\{[a-z_]+\}", out))
    fails["empty"] = len(out.strip()) < 3

    # command-not-found for a command that exists
    first = _first_token(command)
    if first in EXISTING_COMMANDS and "command not found" in low:
        # only count if the *first* token is the one reported missing
        if re.search(rf"{re.escape(first)}: command not found", low):
            fails["cmd_not_found"] = True

    # no-such-file for a path that exists in fake FS
    for path in EXISTING_PATHS:
        if path in command and "no such file" in low:
            fails["no_such_file"] = True

    # wrong-tool heuristic: ps-table output for a command that isn't ps/top/htop
    if (
        _first_token(command) not in ("ps", "top", "htop")
        and "PID" in out
        and "%CPU" in out
        and "COMMAND" in out
    ):
        fails["wrong_tool_hint"] = True

    return {k: v for k, v in fails.items() if v}


def run_model(model: str, commands: list[str]) -> dict:
    results = []
    for cmd in commands:
        t = time.time()
        try:
            r = ollama.chat(
                model=model,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": f"$ {cmd}\n"},
                ],
                options={"temperature": 0.7, "num_predict": 512, "num_ctx": 3072},
                keep_alive="30m",
            )
            out = r["message"]["content"]
            lat = time.time() - t
        except Exception as exc:  # noqa: BLE001
            out, lat = f"__ERROR__ {exc}", time.time() - t
        fails = score_output(cmd, out)
        results.append(
            {
                "command": cmd,
                "latency": round(lat, 2),
                "fails": fails,
                "pass": not fails,
                "output_head": out[:160],
            }
        )
        print(
            f"  [{model}] {cmd[:45]:<45} {lat:5.2f}s "
            f"{'PASS' if not fails else 'FAIL:' + ','.join(fails)}"
        )
    return {"model": model, "results": results}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="phi3,qwen2.5:1.5b,qwen2.5:0.5b")
    ap.add_argument("--output", "-o", help="Write JSON results")
    args = ap.parse_args()

    all_results = {}
    for model in args.models.split(","):
        model = model.strip()
        print(f"\n=== {model} ===")
        all_results[model] = run_model(model, COMMANDS)

    # summary table
    print("\n=== SUMMARY ===")
    print(f"{'model':<22} {'pass':>4} {'fail':>4} {'med_lat':>8}")
    for model, data in all_results.items():
        res = data["results"]
        npass = sum(1 for r in res if r["pass"])
        lats = sorted(r["latency"] for r in res)
        med = lats[len(lats) // 2] if lats else 0
        print(f"{model:<22} {npass:>4} {len(res)-npass:>4} {med:>7.2f}s")

    if args.output:
        Path(args.output).write_text(json.dumps(all_results, indent=2))
        print(f"\nResults written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
