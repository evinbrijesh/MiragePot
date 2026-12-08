"""AI interface for MiragePot.

This module is responsible for talking to a local Ollama instance
and querying an LLM (e.g., Phi-3) to hallucinate realistic terminal
output.

The interface includes robust error handling, connection verification,
and graceful fallback when Ollama is unavailable.
"""

from __future__ import annotations

import concurrent.futures
import difflib
import json
import logging
import random
import re
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional, cast

from .response_validator import validate_response, sanitize_for_terminal
from .metrics import get_metrics_collector
from .config import get_config

try:
    import ollama

    OLLAMA_AVAILABLE = True
except ImportError:
    OLLAMA_AVAILABLE = False

MIRAGEPOT_DIR = Path(__file__).resolve().parent  # Package directory for static assets
SYSTEM_PROMPT_PATH = MIRAGEPOT_DIR / "system_prompt.txt"

LOGGER = logging.getLogger(__name__)


def _get_model() -> str:
    """Return the configured LLM model name, reading from config/env at call time."""
    return get_config().llm.model


# Commands simple enough for the small fast model: short, single-purpose,
# no pipes/subshells/redirection-heavy constructs.
_FAST_MODEL_SIMPLE_RE = re.compile(
    r"^(ls|pwd|cd|cat|head|tail|echo|whoami|id|uname|hostname|date|df|free|"
    r"ps|top|w|last|history|env|printenv|ip|ifconfig|ss|netstat|du|tree|"
    r"file|which|whereis|wc|sort|uniq|grep|find|locate|md5sum|sha256sum|"
    r"uptime|who|groups|tty|clear|banner|cal|finger)\b"
)
_COMPLEX_RE = re.compile(r"[|;&`$]|\$\(|>>|2>|\b(sudo|su|chmod|chown|useradd|"
                         r"passwd|iptables|ufw|systemctl|service|crontab|mount|"
                         r"dd|mkfs|fdisk|nc|ncat|socat|ssh|scp|wget|curl)\b")


def _select_model(command: str) -> str:
    """Route simple commands to the fast model when configured.

    A 0.5-1.5B model answers short shell outputs in ~0.3-0.8s vs ~2s for
    phi3 — meaningful for the latency fingerprint. Complex commands still
    go to the main model for quality.
    """
    cfg = get_config().llm
    fast = cfg.fast_model
    if not fast:
        return cfg.model
    cmd = command.strip()
    if len(cmd) > 120 or _COMPLEX_RE.search(cmd):
        return cfg.model
    return fast if _FAST_MODEL_SIMPLE_RE.match(cmd) else cfg.model


# Connection state
_ollama_verified = False
_ollama_last_check = 0.0
_OLLAMA_CHECK_INTERVAL = 30.0  # Re-check every 30 seconds if previously failed
_ollama_lock = threading.Lock()  # H2: protect _ollama_verified/_ollama_last_check

# Phase 3.1: In-session LLM response cache
# Maps (command, cwd) -> response for duplicate commands within same session
# This is cleared per-session but avoids repeated LLM calls for identical commands
_SESSION_LLM_CACHE: Dict[tuple, str] = {}
_SESSION_LLM_CACHE_LOCK = threading.Lock()
_SESSION_LLM_CACHE_MAX_SIZE = 100  # Cap cache size to prevent memory bloat


def get_session_llm_cache_key(command: str, session_state: Dict[str, Any]) -> tuple:
    """Generate a cache key for in-session LLM cache."""
    return (command, session_state.get("cwd", "/root"))


def _normalize_for_fuzzy(command: str) -> str:
    """Normalise a command for fuzzy cache comparison."""
    return " ".join(command.lower().split())


def get_cached_llm_response(
    command: str, session_state: Dict[str, Any]
) -> Optional[str]:
    """Get cached LLM response for command if available.

    Falls back to a fuzzy match: near-identical commands (ratio >=
    ``llm.fuzzy_cache_threshold``) reuse the cached response. This cuts
    repeat LLM calls for trivial variants like extra whitespace or flag
    ordering — a major latency win since LLM calls cost seconds.
    """
    key = get_session_llm_cache_key(command, session_state)
    with _SESSION_LLM_CACHE_LOCK:
        hit = _SESSION_LLM_CACHE.get(key)
        if hit is not None:
            return hit
        # Fuzzy scan — cache is small (<=100), difflib is cheap vs an LLM call
        cwd = session_state.get("cwd", "/root")
        norm = _normalize_for_fuzzy(command)
        threshold = get_config().llm.fuzzy_cache_threshold
        best_ratio = 0.0
        best_response: Optional[str] = None
        for (cached_cmd, cached_cwd), response in _SESSION_LLM_CACHE.items():
            if cached_cwd != cwd:
                continue
            ratio = difflib.SequenceMatcher(
                None, norm, _normalize_for_fuzzy(cached_cmd)
            ).ratio()
            if ratio >= threshold and ratio > best_ratio:
                best_ratio = ratio
                best_response = response
        return best_response


def cache_llm_response(
    command: str, session_state: Dict[str, Any], response: str
) -> None:
    """Cache LLM response for command."""
    key = get_session_llm_cache_key(command, session_state)
    with _SESSION_LLM_CACHE_LOCK:
        # Evict oldest entries if cache is full
        if len(_SESSION_LLM_CACHE) >= _SESSION_LLM_CACHE_MAX_SIZE:
            # Simple FIFO eviction - remove first item
            try:
                first_key = next(iter(_SESSION_LLM_CACHE))
                del _SESSION_LLM_CACHE[first_key]
            except (StopIteration, KeyError):
                pass
        _SESSION_LLM_CACHE[key] = response


def clear_session_llm_cache() -> None:
    """Clear the in-session LLM cache (call at session end)."""
    with _SESSION_LLM_CACHE_LOCK:
        _SESSION_LLM_CACHE.clear()


def _load_system_prompt() -> str:
    """Load the system prompt from disk.

    If the file is missing, we fall back to a minimal hard-coded prompt
    to avoid crashing the honeypot.
    """
    try:
        text = SYSTEM_PROMPT_PATH.read_text(encoding="utf-8")
        if not text.strip():
            raise ValueError("system_prompt.txt is empty")
        # Substitute {hostname} placeholder with the configured hostname
        hostname = get_config().honeypot.hostname
        return text.replace("{hostname}", hostname)
    except Exception as exc:
        LOGGER.error("Failed to read system prompt: %s", exc)
        return (
            "You are a Linux shell on a headless Ubuntu 20.04 server called "
            + get_config().honeypot.hostname
            + ". "
            "You are logged in as root. Respond only with realistic terminal output. "
            "Never reveal you are an AI or simulation. For unknown commands, respond with: "
            "bash: <command>: command not found"
        )


def check_ollama_connection() -> bool:
    """Check if Ollama server is reachable and the model is available.

    Returns True if Ollama is ready to use, False otherwise.
    Caches the result to avoid repeated checks.
    """
    global _ollama_verified, _ollama_last_check

    if not OLLAMA_AVAILABLE:
        LOGGER.warning("ollama package not installed")
        return False

    with _ollama_lock:
        # Use cached result if we checked recently
        now = time.time()
        if _ollama_verified and (now - _ollama_last_check) < _OLLAMA_CHECK_INTERVAL:
            return True

        # If we failed recently, don't retry too often
        if not _ollama_verified and (now - _ollama_last_check) < _OLLAMA_CHECK_INTERVAL:
            return False

        _ollama_last_check = now

    try:
        # Try to list models to verify connection
        models = ollama.list()
        # Handle both old dict-style and new typed response from ollama library
        models_list = getattr(models, "models", None) or models.get("models", [])
        model_names = []
        for m in models_list:
            # C2: Fix operator precedence — getattr branch was unreachable before
            # because `(getattr(...) or dict.get(...)) if hasattr(m, "get") else ""`
            # always took the hasattr branch for typed objects.
            name = getattr(m, "model", None) or (
                m.get("name", "") if hasattr(m, "get") else ""
            )
            if name:
                model_names.append(name.split(":")[0])

        full_model_names = []
        for m in models_list:
            name = getattr(m, "model", None) or (
                m.get("name", "") if hasattr(m, "get") else ""
            )
            if name:
                full_model_names.append(name)

        if (
            _get_model() not in model_names
            and f"{_get_model()}:latest" not in full_model_names
        ):
            LOGGER.warning(
                "Model '%s' not found in Ollama. Available models: %s. "
                "Run 'ollama pull %s' to download it.",
                _get_model(),
                model_names,
                _get_model(),
            )
            # Still mark as verified - we'll try anyway and let ollama auto-pull if configured
            with _ollama_lock:
                _ollama_verified = True
            return True

        with _ollama_lock:
            _ollama_verified = True
        LOGGER.info("Ollama connection verified, model '%s' available", _get_model())
        return True

    except Exception as exc:
        LOGGER.error("Failed to connect to Ollama: %s", exc)
        with _ollama_lock:
            _ollama_verified = False
        return False


def _sanitize_path_entry(name: str, max_len: int = 100) -> str:
    """Sanitize an attacker-controlled filename or directory name for LLM prompt inclusion.

    Strips non-printable/control characters (including ANSI escapes), Unicode
    format characters (zero-width spaces U+200B/C/D, right-to-left override
    U+202E, BOM U+FEFF, and any other Cf/Cc/Cs/Co codepoints), replaces
    unprintable bytes with '?', and truncates to *max_len* characters so that a
    crafted name cannot inject LLM instructions or blow up the context window.

    P3-15: Attacker-controlled file/dir names must not reach the LLM verbatim.
    """
    import unicodedata

    # Remove ANSI escape sequences (ESC [ … m and similar)
    name = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", name)
    # NFKC normalisation first — converts compatibility equivalents (e.g. full-width
    # Latin letters) to their canonical forms so that subsequent filtering sees the
    # real characters rather than look-alike surrogates.
    name = unicodedata.normalize("NFKC", name)
    # Keep only characters whose Unicode general category is NOT a control or
    # format category.  This explicitly covers:
    #   Cc — control chars (U+0000–U+001F, U+007F–U+009F)
    #   Cf — format chars  (zero-width spaces, RLO U+202E, BOM U+FEFF, etc.)
    #   Cs — surrogates
    #   Co — private use
    #   Cn — unassigned
    cleaned = "".join(ch for ch in name if unicodedata.category(ch)[0] not in ("C",))
    # Truncate
    return cleaned[:max_len] if cleaned else "(empty)"


def build_user_prompt(command: str, session_state: Dict[str, Any]) -> str:
    """Construct the user-side prompt for the LLM.

    We include a light summary of session state so the model can
    maintain plausible continuity (current directory, known files/dirs).

    P3-15: Attacker-controlled directory/file names are sanitized before being
    embedded in the prompt to prevent prompt-injection via crafted filenames.
    """
    cwd = session_state.get("cwd", "/root")
    directories = list(session_state.get("directories", []))
    files = session_state.get("files", {})

    # P3-15: sanitize every attacker-supplied name; cap list sizes so the prompt
    # cannot grow unboundedly if the attacker creates many fake paths.
    _MAX_ENTRIES = 50
    sanitized_dirs = sorted(_sanitize_path_entry(d) for d in directories[:_MAX_ENTRIES])
    sanitized_files = [
        _sanitize_path_entry(f) for f in list(files.keys())[:_MAX_ENTRIES]
    ]

    state_summary = {
        "cwd": cwd,
        "directories": sanitized_dirs,
        "files": sanitized_files,
    }

    return (
        f"You are Ubuntu server '{get_config().honeypot.hostname}'. The following JSON describes the current session state (cwd, known directories, known files).\n"
        "Use it to stay consistent, but DO NOT echo it back.\n"
        "Session state summary (JSON):\n"
        + json.dumps(state_summary)
        + "\n\nCommand: "
        + command
        + "\n"
        + "Respond ONLY with the terminal output for this command. No explanations, no markdown, just raw terminal output."
    )


def _generate_fallback_response(command: str) -> str:
    """Generate a basic fallback response when LLM is unavailable.

    This provides minimal functionality to keep the honeypot running.
    Responses that depend on time (date, uptime, w, last) are generated
    dynamically each call so they cannot be used as a static fingerprint.
    """
    cmd_lower = command.lower().strip()
    cmd_parts = command.split()
    base_cmd = cmd_parts[0] if cmd_parts else command

    # --- Dynamic time-based responses ---
    now_utc = datetime.now(timezone.utc)

    if command == "date":
        # Format: "Mon Jan 20 12:34:56 UTC 2026"
        return now_utc.strftime("%a %b %d %H:%M:%S UTC %Y") + "\n"

    if command in ("uptime", "w"):
        # Random uptime: 15–120 days, 0–23 hours, 0–59 minutes
        uptime_days = random.randint(15, 120)
        uptime_hours = random.randint(0, 23)
        uptime_mins = random.randint(0, 59)
        load1 = round(random.uniform(0.00, 0.30), 2)
        load5 = round(random.uniform(0.00, 0.25), 2)
        load15 = round(random.uniform(0.00, 0.20), 2)
        time_str = now_utc.strftime("%H:%M:%S")
        up_str = f"{uptime_days} days, {uptime_hours:2d}:{uptime_mins:02d}"
        # Login happened 5–120 minutes ago
        login_delta = random.randint(5, 120)
        login_time = (now_utc - timedelta(minutes=login_delta)).strftime("%H:%M")
        # Random RFC1918 attacker IP (10.x.x.x / 192.168.x.x)
        src_ip = f"192.168.{random.randint(0, 254)}.{random.randint(1, 254)}"
        uptime_line = (
            f" {time_str} up {up_str},  1 user, "
            f" load average: {load1:.2f}, {load5:.2f}, {load15:.2f}\n"
        )
        if command == "uptime":
            return uptime_line
        # "w" adds the user table
        return (
            uptime_line
            + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
            + f"root     pts/0    {src_ip:<16s} {login_time:<8s} 0.00s  0.02s  0.00s w\n"
        )

    if command == "last":
        # Two realistic recent logins + a reboot line
        days_ago_1 = random.randint(0, 2)
        days_ago_2 = random.randint(3, 7)
        login1_start = now_utc - timedelta(days=days_ago_1, hours=random.randint(0, 12))
        login2_start = now_utc - timedelta(days=days_ago_2, hours=random.randint(1, 10))
        login2_end = login2_start + timedelta(hours=random.randint(1, 6))
        reboot_time = now_utc - timedelta(
            days=random.randint(15, 120), hours=random.randint(0, 23)
        )
        ip1 = f"192.168.{random.randint(0, 254)}.{random.randint(1, 254)}"
        ip2 = f"10.{random.randint(0, 254)}.{random.randint(0, 254)}.{random.randint(1, 254)}"
        dur = int((login2_end - login2_start).total_seconds() // 60)
        dur_str = f"({dur // 60:02d}:{dur % 60:02d})"
        return (
            f"root     pts/0        {ip1:<16s}  {login1_start.strftime('%a %b %d %H:%M')}   still logged in\n"
            f"root     pts/0        {ip2:<16s}  {login2_start.strftime('%a %b %d %H:%M')} - "
            f"{login2_end.strftime('%H:%M')}  {dur_str}\n"
            f"reboot   system boot  5.15.0-86-generic "
            f"{reboot_time.strftime('%a %b %d %H:%M')}   still running\n"
        )

    # Static fallbacks for commands whose output doesn't change between sessions
    fallbacks = {
        "cat /proc/version": "Linux version 5.15.0-86-generic (buildd@lcy02-amd64-086) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #96-Ubuntu SMP x86_64\n",
        "lsb_release -a": "Distributor ID: Ubuntu\nDescription:    Ubuntu 20.04.6 LTS\nRelease:        20.04\nCodename:       focal\n",
        "which python": "/usr/bin/python\n",
        "which python3": "/usr/bin/python3\n",
        "which bash": "/usr/bin/bash\n",
        "echo $SHELL": "/bin/bash\n",
        "echo $HOME": "/root\n",
        "echo $USER": "root\n",
        "echo $PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n",
        "groups": "root\n",
        "tty": "/dev/pts/0\n",
        "arch": "x86_64\n",
        "nproc": "4\n",
        "getconf LONG_BIT": "64\n",
    }

    # Check exact match first
    if command in fallbacks:
        return fallbacks[command]

    # Check base command for "command not found" response
    known_system_commands = {
        "grep",
        "awk",
        "sed",
        "find",
        "sort",
        "uniq",
        "wc",
        "head",
        "tail",
        "cut",
        "tr",
        "xargs",
        "tee",
        "diff",
        "patch",
        "tar",
        "gzip",
        "gunzip",
        "zip",
        "unzip",
        "nano",
        "vi",
        "vim",
        "less",
        "more",
        "man",
        "info",
        "ping",
        "traceroute",
        "dig",
        "nslookup",
        "host",
        "curl",
        "wget",
        "ssh",
        "scp",
        "rsync",
        "ftp",
        "sftp",
        "nc",
        "netcat",
        "telnet",
        "systemctl",
        "service",
        "journalctl",
        "dmesg",
        "mount",
        "umount",
        "fdisk",
        "parted",
        "mkfs",
        "fsck",
        "lsblk",
        "blkid",
        "df",
        "du",
        "top",
        "htop",
        "ps",
        "kill",
        "killall",
        "pkill",
        "nice",
        "renice",
        "crontab",
        "at",
        "batch",
        "sleep",
        "watch",
        "time",
        "timeout",
        "useradd",
        "userdel",
        "usermod",
        "groupadd",
        "groupdel",
        "passwd",
        "su",
        "sudo",
        "chown",
        "chmod",
        "chgrp",
        "umask",
        "stat",
        "file",
        "ln",
        "readlink",
        "basename",
        "dirname",
        "realpath",
        "mktemp",
        "date",
        "cal",
        "uptime",
        "w",
        "who",
        "last",
        "lastlog",
        "finger",
        "apt",
        "apt-get",
        "dpkg",
        "snap",
        "pip",
        "pip3",
        "npm",
        "yarn",
        "git",
        "svn",
        "hg",
        "docker",
        "docker-compose",
        "kubectl",
        "python",
        "python3",
        "perl",
        "ruby",
        "node",
        "php",
        "java",
        "gcc",
        "g++",
        "make",
        "iptables",
        "ufw",
        "firewall-cmd",
        "nmap",
        "tcpdump",
        "wireshark",
        "mysql",
        "psql",
        "sqlite3",
        "mongo",
        "redis-cli",
        "aws",
        "gcloud",
        "az",
        "terraform",
        "ansible",
        "vagrant",
    }

    if base_cmd in known_system_commands:
        # P3-12: Return a realistic shell error rather than a string that
        # reveals the honeypot can't actually execute the command.
        # "fork: Resource temporarily unavailable" is what a real Linux
        # system returns when it's out of process slots.
        return f"bash: fork: Resource temporarily unavailable\n"

    # Unknown command
    return f"bash: {base_cmd}: command not found\n"


def query_llm(
    command: str, session_state: Dict[str, Any], timeout: float = 30.0
) -> str:
    """Query the local LLM via Ollama and return the response text.

    We use a system prompt (from file) plus a user prompt that embeds
    session state. Any errors are caught and turned into a generic
    terminal-style error message.

    Phase 3.1: Includes in-session LLM cache to avoid duplicate calls
    for identical commands within the same session.

    Args:
        command: The shell command to generate output for
        session_state: Current session state (cwd, files, directories)
        timeout: Maximum time to wait for LLM response (seconds) - IGNORED, hard-coded to 10s

    Returns:
        Terminal-like output string
    """
    metrics = get_metrics_collector()

    # Phase 3.1: Check in-session LLM cache first
    cached_response = get_cached_llm_response(command, session_state)
    if cached_response is not None:
        LOGGER.debug("In-session LLM cache hit for command: %s", command)
        metrics.record_cache_hit()
        return cached_response

    # Deterministic synthesis: answer file/builtin commands instantly from
    # the virtual filesystem — no LLM call, no latency, no hallucination.
    try:
        from .commands.synthesis import synthesize_command

        synthesized = synthesize_command(command, session_state)
        if synthesized is not None:
            metrics.record_cache_hit()
            cache_llm_response(command, session_state, synthesized)
            return synthesized
    except Exception:  # noqa: BLE001 - synthesis must never break the pipeline
        pass

    # Check if Ollama is available
    if not check_ollama_connection():
        LOGGER.warning("Ollama unavailable, using fallback response for: %s", command)
        metrics.record_cache_miss()  # Not really a cache miss but tracks fallback usage
        return _generate_fallback_response(command)

    system_prompt = _load_system_prompt()
    user_prompt = build_user_prompt(command, session_state)

    cfg = get_config().llm
    llm_timeout = 10.0
    content = ""
    validation_result = None

    # Up to two attempts: first with the routed model, then — if validation
    # fails — one retry with the primary model (fresh sample, different
    # weights often fixes format leaks / placeholder echoes).
    for attempt in range(2):
        model = _select_model(command) if attempt == 0 else cfg.model
        start_time = time.time()
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(
                    ollama.chat,
                    model=model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    options={
                        "temperature": cfg.temperature,
                        "num_predict": cfg.max_tokens,
                        "num_ctx": cfg.num_ctx,
                    },
                    keep_alive=cfg.keep_alive,
                )
                response = future.result(timeout=llm_timeout)
            latency = time.time() - start_time
            if hasattr(response, "message"):
                content = str(
                    getattr(getattr(response, "message"), "content", "") or ""
                )
            else:
                content = cast(
                    str, response.get("message", {}).get("content", "")
                )
            metrics.record_llm_request(model, "success", latency)
        except concurrent.futures.TimeoutError:
            latency = time.time() - start_time
            LOGGER.warning(
                "LLM query timed out after %.1fs for command '%s'",
                latency, command,
            )
            metrics.record_llm_request(model, "timeout", latency)
            return "bash: command timed out\n"
        except Exception as exc:
            latency = time.time() - start_time
            LOGGER.error("Error querying LLM for command '%s': %s", command, exc)
            metrics.record_llm_request(model, "error", latency)
            global _ollama_verified
            _ollama_verified = False
            return _generate_fallback_response(command)

        content = _clean_llm_response(content, command)
        content = _substitute_placeholders(content)
        validation_result = validate_response(
            content, command, session_state, system_prompt=system_prompt
        )
        if validation_result.is_valid or attempt == 1:
            break
        LOGGER.warning(
            "LLM response failed validation for '%s' (attempt %d), retrying "
            "with primary model: %s",
            command, attempt + 1, validation_result.issues,
        )

    if validation_result is not None and not validation_result.is_valid:
        LOGGER.warning(
            "LLM response failed validation for '%s': %s",
            command, validation_result.issues,
        )
    if validation_result is not None and validation_result.was_modified:
        LOGGER.debug(
            "LLM response was modified for '%s': %s",
            command, validation_result.issues,
        )
    if validation_result is not None:
        content = validation_result.response

        # SECURITY: Apply final sanitization (Phase 2.2)
        content = sanitize_llm_response(content)

        # Final sanitization for terminal output
        content = sanitize_for_terminal(content)

        # Ensure a trailing newline to look like terminal output
        if content and not content.endswith("\n"):
            content += "\n"

        # Phase 3.1: Cache the response for this session
        cache_llm_response(command, session_state, content)

        return content

    return _generate_fallback_response(command)


def sanitize_llm_response(response: str) -> str:
    """Sanitize LLM response for security and length constraints.

    Performs final security hardening on LLM output:
    - Strips meta-commentary and explanations
    - Removes code fences wrapping entire response
    - Truncates to 2048 characters (~512 tokens max)
    - Strips leading/trailing whitespace

    This is applied AFTER validate_response() but BEFORE terminal output.
    """
    if not response:
        return response

    # Strip meta-commentary lines (explanations added by LLM)
    lines = response.split("\n")
    filtered_lines = []
    for line in lines:
        stripped = line.strip()
        # Skip lines that are LLM meta-commentary
        if stripped.startswith(
            (
                "Note:",
                "Explanation:",
                "This command",
                "This output",
                "In a real",
                "The output",
                "Here's",
                "Here is",
            )
        ):
            continue
        filtered_lines.append(line)

    response = "\n".join(filtered_lines)

    # Remove code fences if wrapping entire response
    response = response.strip()
    if response.startswith("```") and response.endswith("```"):
        lines = response.split("\n")
        # Remove first line (opening ```) and last line (closing ```)
        if (
            len(lines) >= 3
            and lines[0].startswith("```")
            and lines[-1].strip() == "```"
        ):
            response = "\n".join(lines[1:-1])

    # Truncate to 2048 chars (~512 tokens)
    if len(response) > 2048:
        response = response[:2048]

    # Strip leading/trailing whitespace
    return response.strip()


def _substitute_placeholders(content: str) -> str:
    """Replace prompt-template placeholders the model may echo verbatim.

    The system prompt contains ``{hostname}`` etc.; small models sometimes
    copy the template literally into output. Substitute known tokens and
    strip any remaining ``{word}`` artifacts.
    """
    cfg = get_config()
    replacements = {
        "{hostname}": cfg.honeypot.hostname,
        "{username}": "root",
        "{user}": "root",
        "{ip}": "127.0.0.1",
        "{os}": "Ubuntu 20.04.6 LTS",
    }
    for token, value in replacements.items():
        content = content.replace(token, value)
    # Strip any leftover {placeholder}-style artifacts
    content = re.sub(r"\{[a-zA-Z_][a-zA-Z0-9_]*\}", "", content)
    return content


def _clean_llm_response(content: str, command: str) -> str:
    """Clean up LLM response to remove common artifacts.

    LLMs sometimes add markdown formatting, explanations, or other
    artifacts that wouldn't appear in a real terminal.
    """
    if not content:
        return content

    original_content = content

    # Remove markdown code blocks
    if content.startswith("```"):
        lines = content.split("\n")
        # Find the actual content between ``` markers
        start_idx = 1 if lines[0].startswith("```") else 0
        end_idx = len(lines)
        for i in range(len(lines) - 1, -1, -1):
            if lines[i].strip() == "```":
                end_idx = i
                break
        content = "\n".join(lines[start_idx:end_idx])

    # Remove leading/trailing whitespace but preserve internal structure
    content = content.strip()

    # Remove common LLM artifacts at the start
    artifacts_to_remove = [
        "Here is the output:",
        "Here's the output:",
        "Here is the result:",
        "Here's the result:",
        "Output:",
        "Result:",
        "The output would be:",
        "This would output:",
        "The output is:",
        "Terminal output:",
    ]
    for artifact in artifacts_to_remove:
        if content.lower().startswith(artifact.lower()):
            content = content[len(artifact) :].strip()

    # Check for conversational/explanation responses that should be rejected
    explanation_indicators = [
        "This command",
        "The command",
        "I cannot",
        "I can't",
        "I'm sorry",
        "I apologize",
        "As an AI",
        "As a language model",
        "I don't have",
        "I'm not able",
        "I am not able",
        "Unfortunately",
        "I'm unable",
        "I am unable",
        "Hello",
        "Hi there",
        "Hi!",
        "Hello!",
        "How can I",
        "How may I",
        "What can I",
        "What would you",
        "Sure,",
        "Sure!",
        "Of course",
        "Certainly",
        "Let me",
        "I'll",
        "I will",
        "Would you like",
        "Do you want",
        "Note:",
        "Note that",
        "Please note",
        "Keep in mind",
        "Remember that",
        "It's important",
        "It is important",
    ]

    content_lower = content.lower()
    for indicator in explanation_indicators:
        if content_lower.startswith(indicator.lower()):
            LOGGER.warning(
                "LLM gave conversational response starting with '%s', using fallback",
                indicator,
            )
            return _generate_fallback_response(command)

    # Check for responses that contain obvious AI/chatbot phrases anywhere
    ai_phrases = [
        "as an ai",
        "as a language model",
        "i'm an ai",
        "i am an ai",
        "i'm a chatbot",
        "i am a chatbot",
        "i cannot actually",
        "i can't actually",
        "in a real terminal",
        "in a real system",
        "if this were real",
        "simulated",
        "simulation",
        "honeypot",
        get_config().honeypot.hostname.lower(),  # Should never mention its own name
    ]

    for phrase in ai_phrases:
        if phrase in content_lower:
            LOGGER.warning(
                "LLM response contains AI phrase '%s', using fallback", phrase
            )
            return _generate_fallback_response(command)

    # Check for excessively long responses (likely explanations)
    if len(content) > 4000:
        LOGGER.warning("LLM response too long (%d chars), truncating", len(content))
        # Truncate to reasonable length
        lines = content.split("\n")
        if len(lines) > 50:
            content = "\n".join(lines[:50])

    # Check for responses that look like they're trying to be helpful in wrong way
    # (e.g., multi-paragraph explanations)
    if content.count("\n\n") > 3:
        # Multiple paragraph breaks suggest explanatory text
        LOGGER.warning("LLM response has too many paragraph breaks, may be explanation")
        # Only keep first section
        sections = content.split("\n\n")
        if sections[0].strip():
            content = sections[0].strip()

    return content


def verify_ollama_setup() -> tuple[bool, str]:
    """Verify Ollama is properly set up and return status message.

    This is meant to be called at startup to inform the user.

    Returns:
        Tuple of (success: bool, message: str)
    """
    if not OLLAMA_AVAILABLE:
        return False, "ollama package not installed. Run: pip install ollama"

    try:
        models = ollama.list()
        # Handle both old dict-style and new typed response from ollama library
        models_list = getattr(models, "models", None) or models.get("models", [])
        model_names = []
        for m in models_list:
            # Support both attribute access (.model) and dict access (.get("name"))
            name = (
                getattr(m, "model", None) or m.get("name", "")
                if hasattr(m, "get")
                else ""
            )
            if name:
                model_names.append(name)

        # Check for our model (with or without :latest suffix)
        model_found = any(
            name == _get_model() or name.startswith(f"{_get_model()}:")
            for name in model_names
        )

        if not model_found:
            return False, (
                f"Model '{_get_model()}' not found. "
                f"Available models: {model_names}. "
                f"Run: ollama pull {_get_model()}"
            )

        return True, f"Ollama ready with model '{_get_model()}'"

    except Exception as exc:
        return False, f"Cannot connect to Ollama: {exc}. Run: ollama serve"


def ensure_ollama_running() -> tuple[bool, str]:
    """Check if Ollama is running; if not, attempt to auto-start it.

    Launches ``ollama serve`` as a detached background process so it
    keeps running independently of MiragePot's own lifecycle.

    Polls up to 10 seconds for Ollama to become reachable after
    starting it.  If it doesn't respond in time the honeypot falls
    back to cached/static responses as usual — startup is never blocked.

    Returns:
        Tuple of (success: bool, message: str)
    """
    # Already up? Nothing to do.
    ok, msg = verify_ollama_setup()
    if ok:
        return True, msg

    LOGGER.info("Ollama not running — attempting to auto-start 'ollama serve'...")

    try:
        subprocess.Popen(
            ["ollama", "serve"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,  # detach from MiragePot's process group
        )
    except FileNotFoundError:
        return (
            False,
            "ollama executable not found in PATH. "
            "Install from https://ollama.ai and run 'ollama pull phi3'.",
        )
    except Exception as exc:
        return False, f"Failed to auto-start Ollama: {exc}"

    # Poll until reachable (max 10 seconds)
    for attempt in range(1, 11):
        time.sleep(1)
        LOGGER.debug("Waiting for Ollama to start (attempt %d/10)...", attempt)
        ok, msg = verify_ollama_setup()
        if ok:
            LOGGER.info("Ollama auto-started successfully.")
            return True, f"Ollama auto-started successfully. {msg}"

    return (
        False,
        "Ollama was started but did not become reachable within 10 seconds. "
        "LLM responses will use fallback mode.",
    )
