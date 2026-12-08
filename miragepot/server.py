"""Main SSH honeypot server for MiragePot.

This module wires together:
- SSH transport (Paramiko)
- Command handling (fake shell + AI)
- Active defense (threat scoring + tarpit)
- Per-session JSON logging for forensics and dashboard use.
"""

from __future__ import annotations

import json
import logging
import os
import random
import re
import secrets
import socket
import tempfile
import threading
import time
import traceback
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, cast

import paramiko
from colorama import Fore, Style, init as colorama_init

from .command_handler import handle_command, init_session_state, EXIT_SENTINEL
from .defense_module import calculate_threat_score, apply_tarpit
from .ssh_interface import (
    SSHServer,
    create_listening_socket,
    get_or_create_host_key,
    get_all_host_keys,
    extract_fingerprint_from_transport,
)
from .tty_handler import TTYHandler, handle_clear_command, ANSI_CLEAR_SCREEN
from .ai_interface import verify_ollama_setup, ensure_ollama_running
from .config import get_config
from .ttp_detector import get_attack_summary
from .honeytokens import get_honeytokens_summary
from .rate_limiter import get_rate_limiter
from .metrics import get_metrics_collector, start_metrics_server
from .notifications import get_notifier
from .enrichment import enrich_ip
from .victim_state import record_session as record_victim_session
from .siem_export import ship_session as ship_session_to_siem
from .session_export import SessionData as _SessionData

# Initialize color output for local console
colorama_init(autoreset=True)

# Basic logging configuration — level is read from config/env (MIRAGEPOT_LOG_LEVEL)
_log_level_str = get_config().logging.level.upper()
_log_level = getattr(logging, _log_level_str, logging.INFO)
logging.basicConfig(
    level=_log_level,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
LOGGER = logging.getLogger(__name__)

# Suppress Paramiko's noisy transport-level debug output unless explicitly in DEBUG mode
paramiko_logger = logging.getLogger("paramiko")
paramiko_logger.setLevel(
    logging.WARNING if _log_level > logging.DEBUG else logging.DEBUG
)

# Directories for logs
config = get_config()
LOG_DIR = config.logs_dir
LOG_DIR.mkdir(parents=True, exist_ok=True)
DATA_DIR = config.data_dir

SSH_PORT = 2222

# Live sessions tracking for real-time dashboard
LIVE_SESSIONS_FILE = LOG_DIR / "live_sessions.json"
_live_sessions_lock = threading.Lock()

# Artificial minimum response delay (ms) for cache/builtin paths — reduces timing
# side-channel that lets attackers distinguish fast (cache) vs slow (LLM) responses.
# P3-13: All responses get at least MIN_RESPONSE_DELAY_MS ms of artificial latency.
_MIN_RESPONSE_DELAY_S = 0.05  # 50 ms baseline
_MAX_EXTRA_DELAY_S = 0.15  # up to 150 ms random jitter → total 50–200 ms

# Strip ANSI escape sequences and ASCII control characters for safe logging.
# P1-02: Attacker-controlled strings (command, username, IP) may contain \n, \r, or
# ANSI codes that would spoof log entries in aggregators like Loki/ELK.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]|(?:\x1b\[[0-?]*[ -/]*[@-~])")


def _safe_log(s: str, max_len: int = 200) -> str:
    """Strip control/ANSI characters from attacker-controlled strings for logging."""
    cleaned = _CTRL_RE.sub("", s)
    return cleaned[:max_len] if len(cleaned) > max_len else cleaned


def _fake_last_login() -> str:
    """Generate a realistic pam_lastlog 'Last login' line.

    Real OpenSSH/pam_lastlog format:
        Last login: Mon Jan 15 08:23:41 2024 from 192.168.1.100

    We pick a random timestamp 1–30 days in the past and a random RFC1918
    address so each session gets a plausible but different last-login line.
    """
    days_ago = random.randint(1, 30)
    seconds_ago = days_ago * 86400 + random.randint(0, 86399)
    ts = datetime.utcnow() - timedelta(seconds=seconds_ago)
    # Format matches pam_lastlog: abbreviated weekday, month, day, time, year
    ts_str = ts.strftime("%a %b %d %H:%M:%S %Y")
    # Random RFC1918 source IP
    subnet = random.choice(["10", "172.16", "192.168"])
    if subnet == "172.16":
        ip = f"172.{random.randint(16, 31)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
    elif subnet == "10":
        ip = f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
    else:
        ip = f"192.168.{random.randint(0, 255)}.{random.randint(1, 254)}"
    return f"Last login: {ts_str} from {ip}"


def _generate_login_banner() -> str:
    """Generate a realistic Ubuntu 22.04 MOTD (Message of the Day) banner.

    Creates a fake system status banner that mimics what an attacker would see
    when logging into a real Ubuntu server. This enhances realism and helps
    the honeypot blend in as a legitimate target.

    Returns:
        str: Multi-line MOTD banner with system stats and package update info
    """
    now = datetime.utcnow()

    # Randomize system stats to look realistic but varied
    load_avg = [
        round(random.uniform(0.1, 2.5), 2),
        round(random.uniform(0.1, 2.0), 2),
        round(random.uniform(0.1, 1.5), 2),
    ]

    users = random.randint(1, 3)
    processes = random.randint(120, 250)
    memory_usage = random.randint(15, 45)  # percentage
    disk_usage = random.randint(20, 75)  # percentage
    packages_to_update = random.randint(0, 87)
    security_updates = random.randint(0, min(packages_to_update, 15))

    banner_lines = [
        "System information as of " + now.strftime("%a %b %d %H:%M:%S UTC %Y"),
        "",
        f"  System load:  {load_avg[0]}              Processes:             {processes}",
        f"  Usage of /:   {disk_usage}.{random.randint(0, 9)}% of 48.29GB   Users logged in:       {users}",
        f"  Memory usage: {memory_usage}%                 IPv4 address for eth0: 192.168.1.{random.randint(10, 250)}",
        f"  Swap usage:   0%",
        "",
    ]

    # Add package update notice if there are updates
    if packages_to_update > 0:
        banner_lines.append(f"{packages_to_update} updates can be applied immediately.")
        if security_updates > 0:
            banner_lines.append(
                f"{security_updates} of these updates are standard security updates."
            )
        banner_lines.append(
            "To see these additional updates run: apt list --upgradable"
        )
        banner_lines.append("")

    # Footer messages (common Ubuntu MOTD elements)
    banner_lines.extend(
        [
            "*** System restart required ***",
            "",
        ]
    )

    return "\r\n".join(banner_lines)


def _rotate_logs(log_dir: Path, max_age_days: int = 30, max_files: int = 10000) -> None:
    """P5-03: Delete session log files older than max_age_days, or if there are
    more than max_files session logs (keeps the most recent ones).

    Called once at server startup to prevent unbounded disk growth under sustained
    botnet attacks.  Only deletes session_*.json files, not live_sessions.json.
    """
    try:
        session_files = sorted(
            log_dir.glob("session_*.json"),
            key=lambda p: p.stat().st_mtime,
        )

        cutoff = datetime.utcnow() - timedelta(days=max_age_days)
        deleted = 0

        # Delete by age first
        for f in session_files:
            try:
                mtime = datetime.utcfromtimestamp(f.stat().st_mtime)
                if mtime < cutoff:
                    f.unlink()
                    deleted += 1
            except (OSError, ValueError) as e:
                LOGGER.error("Failed to delete old session file %s: %s", f.name, e)

        # Then enforce file count cap on the remainder
        remaining = sorted(
            log_dir.glob("session_*.json"),
            key=lambda p: p.stat().st_mtime,
        )
        if len(remaining) > max_files:
            to_delete = remaining[: len(remaining) - max_files]
            for f in to_delete:
                try:
                    f.unlink()
                    deleted += 1
                except OSError as e:
                    LOGGER.error(
                        "Failed to delete excess session file %s: %s", f.name, e
                    )

        if deleted:
            LOGGER.info("Log rotation: deleted %d old session log(s)", deleted)
    except Exception as exc:
        LOGGER.warning("Log rotation failed: %s", exc)


def _update_live_sessions(session_log: Dict[str, Any], remove: bool = False) -> None:
    """Update the live sessions file for real-time dashboard streaming.

    Args:
        session_log: Current session data
        remove: If True, remove this session from live tracking

    P1-03: Uses atomic write (write to temp file + os.rename) to prevent the
    dashboard from reading a partially-written file and getting a JSON parse error.
    """
    try:
        with _live_sessions_lock:
            # Load existing live sessions
            live_data: Dict[str, Any] = {"sessions": [], "last_updated": ""}
            if LIVE_SESSIONS_FILE.exists():
                try:
                    live_data = json.loads(
                        LIVE_SESSIONS_FILE.read_text(encoding="utf-8")
                    )
                except Exception as parse_exc:
                    LOGGER.warning(
                        "live_sessions.json is corrupt or unreadable, resetting: %s",
                        parse_exc,
                    )

            sessions: List[Dict[str, Any]] = cast(
                List[Dict[str, Any]], live_data.get("sessions", [])
            )
            session_id = cast(str, session_log.get("session_id", ""))

            # Remove existing entry for this session
            sessions = [s for s in sessions if s.get("session_id") != session_id]

            if not remove:
                # Add/update this session with recent commands only
                live_entry = {
                    "session_id": session_id,
                    "attacker_ip": session_log.get("attacker_ip", ""),
                    "login_time": session_log.get("login_time", ""),
                    "last_activity": datetime.utcnow().isoformat() + "Z",
                    "commands": session_log.get("commands", [])[
                        -20:
                    ],  # Last 20 commands
                    "command_count": len(session_log.get("commands", [])),
                }
                sessions.append(live_entry)

            # Keep only sessions from last 10 minutes
            last_updated = datetime.utcnow().isoformat() + "Z"
            live_data = {
                "sessions": sessions[-50:],  # Max 50 live sessions
                "last_updated": last_updated,
            }

            # P1-03: Atomic write — write to a temp file in the same directory then
            # rename() to replace the target.  os.rename() is atomic on POSIX.
            payload = json.dumps(live_data, indent=2).encode("utf-8")
            tmp_fd, tmp_path = tempfile.mkstemp(
                dir=LIVE_SESSIONS_FILE.parent, suffix=".tmp"
            )
            try:
                os.write(tmp_fd, payload)
                os.fsync(tmp_fd)
                os.close(tmp_fd)
                os.rename(tmp_path, LIVE_SESSIONS_FILE)
            except OSError as e:
                LOGGER.error("Failed to write live sessions file: %s", e)
                os.close(tmp_fd)
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass  # Best effort cleanup
                raise
    except (OSError, TypeError, ValueError) as exc:
        LOGGER.debug("Failed to update live sessions: %s", exc)


def _new_session_log(attacker_ip: str, attacker_port: int) -> Dict[str, Any]:
    """Create initial structure for a session log dict."""
    # P5-09: Use cryptographically random session IDs instead of timestamp+thread ID,
    # which is predictable and could allow an attacker to enumerate session log files.
    session_id = f"session_{secrets.token_hex(16)}"
    return {
        "session_id": session_id,
        "attacker_ip": attacker_ip,
        "attacker_port": attacker_port,
        "login_time": datetime.utcnow().isoformat() + "Z",
        "logout_time": None,
        "duration_seconds": None,
        "ssh_fingerprint": None,  # Will be populated after negotiation
        "auth": None,  # Will be populated with auth attempts
        "pty_info": None,  # Terminal info if PTY requested
        "commands": [],
        "download_attempts": [],  # Captured file download attempts
        "ttp_summary": None,  # TTP analysis summary
        "honeytokens_summary": None,  # Honeytoken access tracking
    }


def _make_json_safe(obj: Any) -> Any:
    """Recursively convert non-JSON-serializable types to safe forms."""
    if isinstance(obj, dict):
        return {k: _make_json_safe(v) for k, v in obj.items()}
    if isinstance(obj, set):
        return sorted(_make_json_safe(v) for v in obj)
    if isinstance(obj, (list, tuple)):
        return [_make_json_safe(v) for v in obj]
    return obj


def _enrich_and_export_session(session_log: Dict[str, Any]) -> None:
    """Attach IP enrichment and ship the session to the SIEM endpoint.

    Both features are opt-in via config and every failure path is
    swallowed — telemetry must never break session teardown.
    """
    try:
        session_log["enrichment"] = enrich_ip(session_log.get("attacker_ip", ""))
    except Exception as exc:  # noqa: BLE001
        LOGGER.debug("IP enrichment failed: %s", exc)
    try:
        ship_session_to_siem(_SessionData.from_dict(session_log))
    except Exception as exc:  # noqa: BLE001
        LOGGER.debug("SIEM export failed: %s", exc)
    try:
        cmds = [
            c.get("command", "")
            for c in session_log.get("commands", []) or []
            if isinstance(c, dict)
        ]
        record_victim_session(
            src_ip=session_log.get("attacker_ip", ""),
            username=(session_log.get("auth") or {}).get("successful_username", "root")
            or session_log.get("username", "root"),
            commands=cmds,
            duration_seconds=session_log.get("duration_seconds"),
        )
    except Exception as exc:  # noqa: BLE001
        LOGGER.debug("Victim state update failed: %s", exc)


def _save_session_log(session_log: Dict[str, Any]) -> None:
    """Persist a session log to JSON file."""
    session_id = session_log.get("session_id", f"session_{int(time.time())}")
    path = LOG_DIR / f"{session_id}.json"
    try:
        safe_log = _make_json_safe(session_log)
        path.write_text(json.dumps(safe_log, indent=2), encoding="utf-8")
    except Exception as exc:  # pragma: no cover
        LOGGER.error("Failed to write session log %s: %s", session_id, exc)


def _append_command(session_log: Dict[str, Any], entry: Dict[str, Any]) -> None:
    """P5-11: Append a command entry, capping the list at 1000 to prevent unbounded
    memory growth during long-running or automated attack sessions."""
    cmds: List[Dict[str, Any]] = session_log["commands"]
    if len(cmds) >= 1000:
        cmds.pop(0)
    cmds.append(entry)


def _estimate_skill_level(
    session_log: Dict[str, Any], tier_usage: Dict[str, int]
) -> str:
    """Estimate attacker skill level based on session behavior.

    Uses a heuristic combining:
    - Command tier usage (filesystem/cache/LLM distribution)
    - TTP detection results
    - Honeytoken interaction
    - Command sophistication

    Args:
        session_log: Complete session data
        tier_usage: Dict with keys "filesystem", "cache", "llm" and their counts

    Returns:
        str: "Script Kiddie", "Intermediate", or "Advanced"
    """
    # Extract relevant metrics
    total_commands = len(session_log.get("commands", []))
    if total_commands == 0:
        return "Script Kiddie"

    # Tier distribution analysis
    filesystem_ratio = tier_usage.get("filesystem", 0) / total_commands
    llm_ratio = tier_usage.get("llm", 0) / total_commands

    # TTP analysis
    ttp_summary = session_log.get("ttp_summary", {})
    risk_level = ttp_summary.get("risk_level", "low")
    current_stage = ttp_summary.get("current_stage", "reconnaissance")
    stages_seen = len(ttp_summary.get("stages_seen", []))

    # Honeytoken analysis
    honeytoken_summary = session_log.get("honeytokens_summary", {})
    tokens_accessed = honeytoken_summary.get("unique_tokens_accessed", 0)
    exfil_attempts = honeytoken_summary.get("exfiltration_attempts", 0)

    # Download attempts
    download_attempts = len(session_log.get("download_attempts", []))

    # Advanced indicators:
    # - High filesystem/cache usage (knows what they're looking for)
    # - Multiple attack stages
    # - Credential exfiltration attempts
    # - High-risk commands
    if (
        (filesystem_ratio > 0.6 or stages_seen >= 3)
        and (risk_level in ("high", "critical"))
        and (exfil_attempts > 0 or download_attempts > 2)
    ):
        return "Advanced"

    # Intermediate indicators:
    # - Mixed tier usage
    # - Some reconnaissance and exploitation
    # - Accessed honeytokens (knows where to look)
    if (filesystem_ratio > 0.3 or tokens_accessed > 0) and (
        stages_seen >= 2 or risk_level in ("medium", "high")
    ):
        return "Intermediate"

    # Script Kiddie indicators:
    # - High LLM usage (random/invalid commands)
    # - Low stages progression
    # - No sophisticated behavior
    return "Script Kiddie"


def _generate_attacker_profile(
    session_log: Dict[str, Any], tier_usage: Dict[str, int]
) -> Dict[str, Any]:
    """Generate a comprehensive attacker profile from session data.

    Analyzes the complete session to create a profile including:
    - Skill level estimation
    - Command tier usage breakdown
    - TTP summary
    - Honeytoken interaction
    - Behavioral patterns

    Args:
        session_log: Complete session log data
        tier_usage: Dict with keys "filesystem", "cache", "llm" and their counts

    Returns:
        Dict containing the attacker profile
    """
    total_commands = len(session_log.get("commands", []))

    # Calculate tier percentages
    tier_percentages = {
        "filesystem": round(
            tier_usage.get("filesystem", 0) / max(total_commands, 1) * 100, 1
        ),
        "cache": round(tier_usage.get("cache", 0) / max(total_commands, 1) * 100, 1),
        "llm": round(tier_usage.get("llm", 0) / max(total_commands, 1) * 100, 1),
    }

    # Estimate skill level
    skill_level = _estimate_skill_level(session_log, tier_usage)

    # Build profile
    profile = {
        "session_id": session_log.get("session_id", "unknown"),
        "attacker_ip": session_log.get("attacker_ip", "unknown"),
        "login_time": session_log.get("login_time", ""),
        "duration_seconds": session_log.get("duration_seconds", 0),
        "skill_level": skill_level,
        "total_commands": total_commands,
        "tier_usage": tier_usage,
        "tier_percentages": tier_percentages,
        "ttp_summary": session_log.get("ttp_summary", {}),
        "honeytokens_summary": session_log.get("honeytokens_summary", {}),
        "download_attempts_count": len(session_log.get("download_attempts", [])),
        "generated_at": datetime.utcnow().isoformat() + "Z",
    }

    return profile


def _save_attacker_profile(profile: Dict[str, Any]) -> None:
    """Save an attacker profile to the profiles directory.

    Args:
        profile: Attacker profile dict from _generate_attacker_profile
    """
    profiles_dir = DATA_DIR / "profiles"
    profiles_dir.mkdir(exist_ok=True)

    session_id = profile.get("session_id", "unknown")
    timestamp = int(time.time())
    filename = f"{session_id}_{timestamp}.json"
    path = profiles_dir / filename

    try:
        path.write_text(json.dumps(profile, indent=2), encoding="utf-8")
        LOGGER.info(
            "Saved attacker profile: %s (skill: %s)",
            filename,
            profile.get("skill_level"),
        )
    except Exception as exc:  # pragma: no cover
        LOGGER.error("Failed to write attacker profile %s: %s", filename, exc)


def _handle_client(
    client: socket.socket, addr, host_key: paramiko.PKey, extra_keys: list | None = None
) -> None:
    attacker_ip, attacker_port = addr[0], addr[1]
    metrics = get_metrics_collector()

    LOGGER.debug(
        "=== _handle_client() ENTRY === Connection from %s:%s",
        attacker_ip,
        attacker_port,
    )

    # Track active connection
    metrics.increment_active_connections()

    try:
        # Configure client socket for better compatibility
        client.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        # Set a reasonable timeout for the socket operations
        client.settimeout(60)  # 60 second timeout for SSH handshake
        LOGGER.debug("Configured client socket with keepalive and 60s timeout")
    except Exception as e:
        LOGGER.warning("Failed to configure client socket: %s", e)

    # P5-05: Atomically check + register in one lock acquisition to eliminate
    # the TOCTOU race between can_accept_connection and register_connection.
    rate_limiter = get_rate_limiter()
    can_accept, reason = rate_limiter.check_and_register(attacker_ip)
    if not can_accept:
        LOGGER.warning(
            "Connection from %s:%s rejected: %s", attacker_ip, attacker_port, reason
        )
        metrics.record_connection_attempt("rejected_ratelimit")
        metrics.decrement_active_connections()
        try:
            client.close()
        except Exception as close_exc:
            LOGGER.debug("Error closing rejected client socket: %s", close_exc)
        return

    # Connection accepted and already registered by check_and_register
    metrics.record_connection_attempt("success")
    metrics.record_attacker_ip(attacker_ip)

    LOGGER.debug(
        "Rate limiter: ACCEPTED connection from %s:%s", attacker_ip, attacker_port
    )

    LOGGER.info("New connection from %s:%s", _safe_log(attacker_ip), attacker_port)

    session_log = _new_session_log(attacker_ip, attacker_port)
    session_state = init_session_state()
    start_time = time.time()

    LOGGER.debug("Creating Paramiko transport for %s:%s", attacker_ip, attacker_port)
    transport = paramiko.Transport(client)

    # P2-01: Override Paramiko's default banner to match the configured OpenSSH version.
    # Without this, Paramiko sends "SSH-2.0-paramiko_X.Y.Z" which instantly fingerprints
    # the honeypot to any scanner.
    transport.local_version = config.ssh.banner

    # Configure transport for better compatibility with various SSH clients (including Windows)
    transport.set_keepalive(30)  # Send keepalive every 30 seconds

    # P2-02 & P2-10: Configure algorithm list to match OpenSSH 8.2 and disable weak/Paramiko-only algorithms.
    # Paramiko's defaults include 3des-cbc, hmac-md5, and non-standard KEX order which differ from OpenSSH.
    security_opts = transport.get_security_options()
    LOGGER.debug("Default key exchange algorithms: %s", security_opts.kex)
    LOGGER.debug("Default ciphers: %s", security_opts.ciphers)
    # KEX order matching OpenSSH 8.2
    _openssh_kex = [
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512",
        "diffie-hellman-group14-sha256",
    ]
    # Cipher order matching OpenSSH 8.2 (chacha20 first, no 3des)
    _openssh_ciphers = [
        "aes128-ctr",
        "aes192-ctr",
        "aes256-ctr",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
    ]
    # MAC order matching OpenSSH 8.2 (no hmac-md5)
    _openssh_macs = [
        "hmac-sha2-256",
        "hmac-sha2-512",
        "hmac-sha1",
    ]
    try:
        # Filter to only algorithms Paramiko supports
        available_kex = list(security_opts.kex)
        available_ciphers = list(security_opts.ciphers)
        available_macs = list(security_opts.digests)
        filtered_kex = [k for k in _openssh_kex if k in available_kex]
        filtered_ciphers = [c for c in _openssh_ciphers if c in available_ciphers]
        filtered_macs = [m for m in _openssh_macs if m in available_macs]
        if filtered_kex:
            security_opts.kex = filtered_kex
        if filtered_ciphers:
            security_opts.ciphers = filtered_ciphers
        if filtered_macs:
            security_opts.digests = filtered_macs
        LOGGER.debug("Applied OpenSSH-compatible algorithm list")
    except Exception as alg_exc:
        LOGGER.debug("Could not apply algorithm preferences: %s", alg_exc)

    transport.add_server_key(host_key)
    # P2-07: Register all available key types so the server can negotiate
    # the algorithm preferred by the connecting client (Ed25519, ECDSA, RSA).
    for key in extra_keys or []:
        try:
            transport.add_server_key(key)
        except (paramiko.SSHException, ValueError) as e:
            LOGGER.error("Failed to add extra host key: %s", e)
    LOGGER.debug("Added host key(s) to transport for %s:%s", attacker_ip, attacker_port)

    server = SSHServer()

    try:
        LOGGER.debug(
            "Starting SSH server negotiation with %s:%s", attacker_ip, attacker_port
        )
        transport.start_server(server=server)
        LOGGER.debug(
            "SSH server negotiation SUCCESSFUL with %s:%s", attacker_ip, attacker_port
        )
    except paramiko.SSHException as exc:
        LOGGER.error(
            "SSH negotiation FAILED with %s:%s - Exception: %s",
            attacker_ip,
            attacker_port,
            exc,
        )
        LOGGER.error("SSH negotiation FAILED - Exception type: %s", type(exc).__name__)
        LOGGER.error(
            "SSH negotiation FAILED - Full traceback:\n%s", traceback.format_exc()
        )
        metrics.record_connection_attempt("failed")
        metrics.decrement_active_connections()
        transport.close()
        rate_limiter.unregister_connection(attacker_ip)
        return
    except Exception as exc:
        LOGGER.error(
            "Unexpected error during SSH negotiation with %s:%s - %s",
            attacker_ip,
            attacker_port,
            exc,
        )
        LOGGER.error("Unexpected error - Full traceback:\n%s", traceback.format_exc())
        metrics.record_connection_attempt("failed")
        metrics.decrement_active_connections()
        transport.close()
        rate_limiter.unregister_connection(attacker_ip)
        return

    # Capture SSH fingerprint after successful negotiation
    try:
        ssh_fingerprint = extract_fingerprint_from_transport(transport)
        session_log["ssh_fingerprint"] = ssh_fingerprint.to_dict()
        LOGGER.info(
            "Client %s version: %s",
            _safe_log(attacker_ip),
            _safe_log(ssh_fingerprint.client_version or "unknown"),
        )
    except Exception as e:
        LOGGER.debug("Could not extract SSH fingerprint: %s", e)

    LOGGER.debug(
        "Waiting for channel from %s:%s (20 second timeout)", attacker_ip, attacker_port
    )
    chan = transport.accept(20)
    if chan is None:
        LOGGER.warning(
            "No channel received from %s:%s within 20 seconds",
            attacker_ip,
            attacker_port,
        )
        metrics.decrement_active_connections()
        transport.close()
        rate_limiter.unregister_connection(attacker_ip)
        return
    LOGGER.debug("Channel accepted from %s:%s", attacker_ip, attacker_port)

    # Capture auth and PTY metadata from server interface
    session_log["auth"] = server.get_auth_summary()
    session_log["pty_info"] = server.pty_info

    # Wait for the client to send a shell or exec request before we send
    # the welcome banner.  Without this wait the banner bleeds into the
    # password prompt because it arrives before the PTY is set up on the
    # client side.  10-second timeout; if no request arrives just continue
    # (the banner may still display fine in that edge case).
    server.event.wait(timeout=10)

    # ------------------------------------------------------------------ #
    # Non-interactive exec path (e.g. ssh user@host 'id')                 #
    # ------------------------------------------------------------------ #
    if server.exec_command is not None:
        _exec_cmd = server.exec_command
        LOGGER.info(
            "Exec command from %s: %s", _safe_log(attacker_ip), _safe_log(_exec_cmd)
        )
        # Record authentication metrics
        for attempt in server.auth_attempts:
            metrics.record_auth_attempt(attempt.username, attempt.credential or "")
        metrics.record_session_start()

        # Set up minimal session state for command execution
        _exec_username = server.successful_username or "root"
        session_state["username"] = _exec_username
        session_state["cwd"] = (
            "/root" if _exec_username == "root" else f"/home/{_exec_username}"
        )

        score = calculate_threat_score(_exec_cmd)
        apply_tarpit(score)
        try:
            response = handle_command(_exec_cmd, session_state)
        except Exception as _exc:
            _first = _exec_cmd.split()[0] if _exec_cmd.split() else "bash"
            response = f"bash: {_safe_log(_first)}: command not found\n"

        if response == EXIT_SENTINEL:
            response = ""

        _append_command(
            session_log,
            {
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "command": _exec_cmd,
                "response": response,
                "threat_score": score,
                "delay_applied": 0,
                "cwd": session_state.get("cwd", "/root"),
            },
        )
        session_log["auth"] = server.get_auth_summary()

        try:
            if response:
                response = response.replace("\n", "\r\n").replace("\r\r\n", "\r\n")
                chan.send(response.encode("utf-8"))
            chan.send_exit_status(0)
            chan.close()
        except (paramiko.SSHException, OSError) as e:
            LOGGER.error("Failed to send final response to client: %s", e)

        # Persist session log and finish
        end_time = time.time()
        session_log["logout_time"] = datetime.utcnow().isoformat() + "Z"
        session_log["duration_seconds"] = round(end_time - start_time, 2)
        metrics.record_session_end(session_log["duration_seconds"])
        metrics.decrement_active_connections()
        _enrich_and_export_session(session_log)
        _save_session_log(session_log)
        transport.close()
        rate_limiter.unregister_connection(attacker_ip)
        return

    # Record authentication metrics for ALL attempts (success + failure)
    for attempt in server.auth_attempts:
        metrics.record_auth_attempt(attempt.username, attempt.credential or "")

    # Record session start
    metrics.record_session_start()

    # Log credentials for forensics (only when explicitly enabled in config)
    security_config = config.security
    if server.successful_username:
        if security_config.log_passwords:
            LOGGER.info(
                "Attacker %s logged in as '%s' with password '%s'",
                _safe_log(attacker_ip),
                _safe_log(server.successful_username),
                _safe_log(
                    server.successful_password[:20] + "..."
                    if server.successful_password
                    and len(server.successful_password) > 20
                    else server.successful_password or ""
                ),
            )

    # P2-11: Use a bounded channel timeout derived from max_session_duration.
    # A static 300-second timeout is independent of the configured session limit;
    # cap at 30 s of idle wait so sessions don't linger past their deadline.
    _chan_timeout = (
        min(security_config.max_session_duration, 30)
        if security_config.max_session_duration > 0
        else 30
    )
    chan.settimeout(_chan_timeout)

    # Store username in session_state so command handlers can access it
    _login_username = server.successful_username or "root"
    session_state["username"] = _login_username

    # Set starting cwd to the correct home directory for the login username.
    # generate_prompt() maps cwd==home_dir to "~", so this ensures the initial
    # prompt shows "~" instead of "/root" for non-root usernames.
    if _login_username == "root":
        session_state["cwd"] = "/root"
    else:
        _user_home = f"/home/{_login_username}"
        session_state["cwd"] = _user_home
        # Ensure the attacker's home dir exists in the fake filesystem so that
        # 'cd', 'ls', and other commands work without "No such file" errors.
        session_state["directories"].add(_user_home)
        session_state["directories"].add(f"{_user_home}/.ssh")
        session_state["directories"].add(f"{_user_home}/.cache")

    # Initialize TTY handler for realistic terminal emulation
    tty_handler = TTYHandler(
        session_state=session_state,
        hostname=config.honeypot.hostname,
        username=_login_username,
    )
    # Store a reference to the TTY state in session_state so command handlers
    # (e.g. the 'history' builtin) can read the in-session command history.
    session_state["tty_state"] = tty_handler.tty_state

    # Send fake banner and initial prompt (use CRLF for terminals)
    os_banner = (
        f"Welcome to {config.honeypot.os_name} {config.honeypot.os_version} "
        f"(GNU/Linux {config.honeypot.kernel_version} x86_64)"
    )
    chan.send((os_banner + "\r\n").encode("utf-8"))
    chan.send((_fake_last_login() + "\r\n").encode("utf-8"))

    # Send MOTD (Message of the Day) banner
    motd_banner = _generate_login_banner()
    chan.send((motd_banner + "\r\n").encode("utf-8"))

    chan.send(tty_handler.get_prompt().encode("utf-8"))

    # Register this session as live for real-time dashboard
    _update_live_sessions(session_log)

    max_session_duration = security_config.max_session_duration

    try:
        while True:
            # Check session timeout
            if max_session_duration > 0:
                elapsed = time.time() - start_time
                if elapsed > max_session_duration:
                    LOGGER.warning(
                        "Session from %s exceeded max duration (%d seconds), terminating",
                        attacker_ip,
                        max_session_duration,
                    )
                    chan.send(b"\r\nSession timeout. Connection closed.\r\n")
                    chan.close()
                    break

            data = chan.recv(1024)
            if not data:
                break

            for byte in data:
                # Process byte through TTY handler
                command, output, needs_prompt = tty_handler.process_byte(byte)

                # Send any output
                if output:
                    chan.send(output.encode("utf-8"))

                # If we need to reprint prompt (after Ctrl+C, Ctrl+L, tab with multiple matches)
                if needs_prompt:
                    prompt = tty_handler.get_prompt()
                    chan.send(prompt.encode("utf-8"))
                    # Also reprint current buffer if any
                    if tty_handler.buffer:
                        chan.send(tty_handler.buffer.encode("utf-8"))

                # If command is ready to execute
                if command is not None:
                    # Handle 'clear' command specially
                    if command.strip() == "clear":
                        chan.send(ANSI_CLEAR_SCREEN.encode("utf-8"))
                        _append_command(
                            session_log,
                            {
                                "timestamp": datetime.utcnow().isoformat() + "Z",
                                "command": command,
                                "response": "[screen cleared]",
                                "threat_score": 0,
                                "delay_applied": 0,
                                "cwd": session_state.get("cwd", "/root"),
                            },
                        )
                        chan.send(tty_handler.get_prompt().encode("utf-8"))
                        continue

                    # Empty command (just pressed Enter)
                    if not command:
                        chan.send(tty_handler.get_prompt().encode("utf-8"))
                        continue

                    # Active defense: threat scoring and tarpit
                    score = calculate_threat_score(command)
                    delay_applied = apply_tarpit(score)

                    # Send real-time notification for high-threat commands
                    if score >= 80:
                        try:
                            notifier = get_notifier()
                            notifier.send_high_threat_command_alert(
                                command,
                                score,
                                session_log["session_id"],
                                attacker_ip,
                            )
                        except Exception as notif_exc:
                            LOGGER.error(
                                "Failed to send high-threat command notification: %s",
                                notif_exc,
                            )

                    try:
                        response = handle_command(command, session_state)
                    except Exception as cmd_exc:  # pragma: no cover - defensive
                        LOGGER.error(
                            "Command handling error for %s: %s",
                            _safe_log(attacker_ip),
                            cmd_exc,
                        )
                        # P3-16: Return a generic shell error that doesn't reveal the
                        # honeypot's internal architecture or the sentinel string.
                        _first = command.split()[0] if command.split() else "bash"
                        response = f"bash: {_safe_log(_first)}: command not found\n"

                    # Special token indicating the session should close
                    if response == EXIT_SENTINEL:
                        _append_command(
                            session_log,
                            {
                                "timestamp": datetime.utcnow().isoformat() + "Z",
                                "command": command,
                                "response": "",
                                "threat_score": score,
                                "delay_applied": delay_applied,
                                "cwd": session_state.get("cwd", "/root"),
                            },
                        )
                        chan.send(b"logout\r\n")
                        chan.close()
                        raise EOFError

                    # Log this command
                    _append_command(
                        session_log,
                        {
                            "timestamp": datetime.utcnow().isoformat() + "Z",
                            "command": command,
                            "response": response,
                            "threat_score": score,
                            "delay_applied": delay_applied,
                            "cwd": session_state.get("cwd", "/root"),
                        },
                    )

                    # Update live sessions for real-time dashboard
                    _update_live_sessions(session_log)

                    try:
                        if response:
                            # Normalize all bare LF → CRLF, then collapse any
                            # accidental \r\r\n (from a response that already
                            # ended with \r) back to a single \r\n.
                            response = response.replace("\n", "\r\n").replace(
                                "\r\r\n", "\r\n"
                            )
                            chan.send(response.encode("utf-8"))

                        # P3-13: Uniform minimum response delay for all paths (cache,
                        # builtins, LLM).  Without this, an attacker can distinguish fast
                        # (cached/builtin) from slow (LLM) responses and infer that an
                        # AI backend is in use, or map the cache.
                        time.sleep(
                            _MIN_RESPONSE_DELAY_S
                            + random.uniform(0, _MAX_EXTRA_DELAY_S)
                        )

                        chan.send(tty_handler.get_prompt().encode("utf-8"))
                    except Exception as send_exc:  # pragma: no cover - defensive
                        LOGGER.error(
                            "Error sending response to %s: %s", attacker_ip, send_exc
                        )
                        continue

    except EOFError:
        LOGGER.info("Session closed by client %s", attacker_ip)
    except Exception as exc:  # pragma: no cover - defensive
        LOGGER.error("Error in session with %s: %s", attacker_ip, exc)
    finally:
        # Unregister the connection from rate limiter
        rate_limiter = get_rate_limiter()
        rate_limiter.unregister_connection(attacker_ip)

        # Record session end time and duration
        end_time = time.time()
        session_log["logout_time"] = datetime.utcnow().isoformat() + "Z"
        session_log["duration_seconds"] = round(end_time - start_time, 2)

        # Record metrics for session end
        metrics.record_session_end(session_log["duration_seconds"])
        metrics.decrement_active_connections()

        # Copy download attempts from session state to session log
        session_log["download_attempts"] = session_state.get("download_attempts", [])

        # Generate TTP analysis summary
        ttp_state = session_state.get("ttp_state")
        if ttp_state:
            session_log["ttp_summary"] = get_attack_summary(ttp_state)
            risk_level = session_log["ttp_summary"].get("risk_level", "low")
            if risk_level in ("high", "critical"):
                LOGGER.warning(
                    "HIGH RISK SESSION from %s - risk: %s, stage: %s",
                    attacker_ip,
                    risk_level,
                    session_log["ttp_summary"].get("current_stage", "unknown"),
                )

        # Generate honeytokens summary
        honeytokens = session_state.get("honeytokens")
        if honeytokens:
            session_log["honeytokens_summary"] = get_honeytokens_summary(honeytokens)
            if session_log["honeytokens_summary"].get("high_risk"):
                LOGGER.warning(
                    "HONEYTOKEN EXFILTRATION DETECTED from %s - %d tokens accessed, %d exfil attempts",
                    attacker_ip,
                    session_log["honeytokens_summary"].get("unique_tokens_accessed", 0),
                    session_log["honeytokens_summary"].get("exfiltration_attempts", 0),
                )

        # Generate and save attacker profile (P4 enhancement)
        tier_usage = session_state.get(
            "tier_usage", {"filesystem": 0, "cache": 0, "llm": 0}
        )
        if (
            len(session_log.get("commands", [])) > 0
        ):  # Only generate profile if commands were executed
            profile = _generate_attacker_profile(session_log, tier_usage)
            _save_attacker_profile(profile)

        _enrich_and_export_session(session_log)
        _save_session_log(session_log)

        # Send notification for high-risk sessions
        try:
            notifier = get_notifier()
            notifier.send_session_end_summary(session_log)
        except Exception as notif_exc:
            LOGGER.error("Failed to send session end notification: %s", notif_exc)

        # Remove from live sessions tracking
        _update_live_sessions(session_log, remove=True)

        try:
            chan.close()
        except Exception as chan_exc:
            LOGGER.debug("Error closing SSH channel for %s: %s", attacker_ip, chan_exc)
        transport.close()
        LOGGER.info(
            "Session with %s ended (duration: %.1fs, commands: %d)",
            attacker_ip,
            session_log["duration_seconds"],
            len(session_log["commands"]),
        )


def start_server(host: str = "0.0.0.0", port: int = SSH_PORT) -> None:
    """Start the MiragePot SSH honeypot server."""
    # P2-07: Generate/load all key types; use Ed25519 as primary.
    host_key = get_or_create_host_key()
    all_host_keys = get_all_host_keys()

    # P5-03: Rotate old session logs at startup to prevent unbounded disk growth.
    _rotate_logs(LOG_DIR)

    # Bind metrics server to all interfaces when running in Docker so Prometheus
    # can scrape it. Host-side exposure is controlled by docker-compose port mapping.
    metrics_port = 9090
    try:
        start_metrics_server(port=metrics_port, host="0.0.0.0")
        print(
            Fore.GREEN
            + f"[+] Prometheus metrics available at http://0.0.0.0:{metrics_port}/metrics"
            + Style.RESET_ALL
        )
    except Exception as e:
        print(
            Fore.YELLOW + f"[!] Failed to start metrics server: {e}" + Style.RESET_ALL
        )

    # Ensure Ollama is running; auto-start it if not
    ollama_ok, ollama_msg = ensure_ollama_running()
    if ollama_ok:
        print(Fore.GREEN + f"[+] {ollama_msg}" + Style.RESET_ALL)
    else:
        print(Fore.YELLOW + f"[!] {ollama_msg}" + Style.RESET_ALL)
        print(
            Fore.YELLOW
            + "[!] LLM responses will use fallback mode (limited commands)"
            + Style.RESET_ALL
        )

    try:
        sock = create_listening_socket(host, port)
    except OSError as exc:
        LOGGER.error("Failed to bind to %s:%d - %s", host, port, exc)
        return

    print(Fore.GREEN + f"[+] MiragePot listening on {host}:{port}" + Style.RESET_ALL)

    # P2-06: Rate limiting is enforced inside _handle_client() via
    # check_and_register(), which is the single authoritative gate.
    # A pre-check here would block IPs as a side effect without registering
    # the connection, potentially causing permanent lockouts.

    try:
        while True:
            client, addr = sock.accept()
            LOGGER.debug(
                "=== SOCKET ACCEPT === New TCP connection from %s:%s", addr[0], addr[1]
            )
            thread = threading.Thread(
                target=_handle_client,
                args=(client, addr, host_key, all_host_keys),
                daemon=True,
            )
            thread.start()
            LOGGER.debug("Started handler thread for %s:%s", addr[0], addr[1])
    except KeyboardInterrupt:
        print("\n" + Fore.YELLOW + "[!] Shutting down MiragePot..." + Style.RESET_ALL)
    finally:
        sock.close()


class HoneypotServer:
    """Object-oriented wrapper for the SSH honeypot server.

    Provides a cleaner interface for starting/stopping the server,
    especially useful for the CLI entry point.
    """

    def __init__(self, host: str = "0.0.0.0", port: int = SSH_PORT):
        """Initialize the honeypot server.

        Args:
            host: Address to bind to (default: 0.0.0.0)
            port: Port to listen on (default: 2222)
        """
        self.host = host
        self.port = port
        self._socket: Optional[socket.socket] = None
        self._running = False
        self._host_key = get_or_create_host_key()
        # P2-07: Load all key types for multi-algorithm support.
        self._all_host_keys = get_all_host_keys()
        self._threads: list = []

    def run(self) -> None:
        """Start the honeypot server and block until stopped."""
        # P5-03: Rotate old session logs at startup.
        _rotate_logs(LOG_DIR)

        # Note: metrics server is started by start_server() / the CLI entry
        # point before HoneypotServer.run() is called.  Starting it a second
        # time here would fail silently and create a misleading log message.

        # Ensure Ollama is running; auto-start it if not
        ollama_ok, ollama_msg = ensure_ollama_running()
        if ollama_ok:
            LOGGER.info(ollama_msg)
        else:
            LOGGER.warning(ollama_msg)
            LOGGER.warning("LLM responses will use fallback mode (limited commands)")

        try:
            self._socket = create_listening_socket(self.host, self.port)
        except OSError as exc:
            LOGGER.error("Failed to bind to %s:%d - %s", self.host, self.port, exc)
            raise

        self._running = True
        LOGGER.info("MiragePot listening on %s:%d", self.host, self.port)

        # Start cleanup thread for finished threads
        cleanup_thread = threading.Thread(target=self._cleanup_threads, daemon=True)
        cleanup_thread.start()

        # P2-06: Rate limiting is enforced inside _handle_client() via
        # check_and_register(), which is the single authoritative gate.

        try:
            while self._running:
                try:
                    self._socket.settimeout(1.0)  # Allow periodic check of _running
                    client, addr = self._socket.accept()
                    LOGGER.debug(
                        "=== SOCKET ACCEPT === New TCP connection from %s:%s",
                        addr[0],
                        addr[1],
                    )
                    thread = threading.Thread(
                        target=_handle_client,
                        args=(client, addr, self._host_key, self._all_host_keys),
                        daemon=True,
                    )
                    thread.start()
                    LOGGER.debug("Started handler thread for %s:%s", addr[0], addr[1])
                    self._threads.append(thread)
                except socket.timeout:
                    continue
        except KeyboardInterrupt:
            LOGGER.info("Received interrupt signal")
        finally:
            self.shutdown()

    def _cleanup_threads(self) -> None:
        """Periodically clean up finished threads to prevent accumulation."""
        while self._running:
            time.sleep(30)  # Cleanup every 30 seconds
            if not self._threads:
                continue

            # Remove finished threads
            active_threads = [t for t in self._threads if t.is_alive()]
            removed = len(self._threads) - len(active_threads)
            self._threads = active_threads

            if removed > 0:
                LOGGER.debug("Cleaned up %d finished thread(s)", removed)

    def shutdown(self) -> None:
        """Stop the honeypot server gracefully."""
        self._running = False
        if self._socket:
            try:
                self._socket.close()
            except Exception as sock_exc:
                LOGGER.debug("Error closing server socket: %s", sock_exc)
            self._socket = None
        LOGGER.info("MiragePot server stopped")


if __name__ == "__main__":
    start_server()
