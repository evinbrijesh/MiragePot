"""SIEM integration: CEF/syslog export for MiragePot session data.

Produces ArcSight Common Event Format (CEF) records — the lingua franca
understood by Splunk (CEF add-on), IBM QRadar, and Elastic (via Logstash
CEF codec). Also supports shipping events over UDP/TCP syslog at session
end so a SIEM can ingest them in near-real-time.

Two usage modes:

1. Offline export (CLI): ``miragepot sessions export <id> --format cef``
   or ``--format syslog`` for a single recorded session.
2. Live shipping: set ``MIRAGEPOT_SIEM_ENABLED=true`` plus
   ``MIRAGEPOT_SIEM_SYSLOG_HOST``/``PORT`` and ``MIRAGEPOT_SIEM_FORMAT``
   (``cef`` or ``json``). Session-end events are sent automatically.
"""

from __future__ import annotations

import json
import logging
import socket
from datetime import datetime, timezone
from typing import Any, Dict, List

from .config import get_config
from .session_export import SessionData

LOGGER = logging.getLogger("miragepot.siem")

# CEF severity mapping from MiragePot risk levels
_RISK_TO_SEVERITY = {
    "low": 1,
    "medium": 3,
    "high": 7,
    "critical": 9,
    "unknown": 5,
}

_PRODUCT = "MiragePot"
_VENDOR = "MiragePot"
_PRODUCT_VERSION = "0.2.0"


def _cef_escape(value: Any) -> str:
    """Escape a value for inclusion in a CEF extension field."""
    if value is None:
        return ""
    s = str(value)
    return (
        s.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\n", " ")
        .replace("\r", " ")
    )


def _risk_level(session: SessionData) -> str:
    if session.ttp_summary:
        return str(session.ttp_summary.get("risk_level", "unknown")).lower()
    return "unknown"


def _session_summary_fields(session: SessionData) -> Dict[str, str]:
    """Build CEF extension fields describing a session."""
    ttp = session.ttp_summary or {}
    honey = session.honeytokens_summary or {}
    auth = session.auth or {}
    fingerprint = session.ssh_fingerprint or {}
    enrichment = session.enrichment or {}

    fields: Dict[str, str] = {
        "src": session.attacker_ip,
        "spt": str(session.attacker_port),
        "deviceCustomString_sessionId": session.session_id,
        "deviceCustomString_riskLevel": _risk_level(session),
        "deviceCustomString_attackStage": str(
            ttp.get("current_stage", "")
        ),
        "deviceCustomString_commandCount": str(len(session.commands)),
        "deviceCustomString_durationSeconds": str(
            session.duration_seconds or 0
        ),
        "deviceCustomString_honeytokensAccessed": str(
            honey.get("unique_tokens_accessed", 0)
        ),
        "deviceCustomString_exfilAttempts": str(
            honey.get("exfiltration_attempts", 0)
        ),
        "deviceCustomString_downloadAttempts": str(
            len(session.download_attempts)
        ),
        "deviceCustomString_username": str(auth.get("successful_username", "")),
        "deviceCustomString_authAttempts": str(auth.get("auth_attempts", 0)),
        "deviceCustomString_sshClient": str(
            fingerprint.get("client_version", "")
        ),
    }
    # Enrichment fields (country, ASN, reputation) when available
    if enrichment:
        for key in ("country", "city", "isp", "asn", "reputation"):
            val = enrichment.get(key)
            if val:
                fields[f"deviceCustomString_{key}"] = _cef_escape(val)
    return fields


def _cef_line(
    signature: str,
    name: str,
    severity: int,
    fields: Dict[str, str],
) -> str:
    """Assemble a single CEF record."""
    ext = " ".join(
        f"{k}={_cef_escape(v)}" for k, v in fields.items() if v != ""
    )
    return (
        f"CEF:0|{_VENDOR}|{_PRODUCT}|{_PRODUCT_VERSION}|"
        f"{signature}|{name}|{severity}|{ext}"
    )


def session_to_cef(session: SessionData, include_commands: bool = True) -> List[str]:
    """Convert a session into CEF log lines.

    Emits one ``session_end`` summary event, plus one ``command`` event
    per command whose threat score meets ``min_threat_score`` (default 40).
    """
    lines: List[str] = []
    risk = _risk_level(session)
    severity = _RISK_TO_SEVERITY.get(risk, 5)
    hostname = get_config().honeypot.hostname

    summary = _session_summary_fields(session)
    summary["deviceCustomString_honeypotHost"] = hostname
    summary["deviceCustomString_loginTime"] = str(session.login_time or "")
    lines.append(
        _cef_line(
            "session_end",
            "SSH Honeypot Session End",
            severity,
            summary,
        )
    )

    if include_commands:
        min_score = 40
        for cmd in session.commands:
            if cmd.threat_score < min_score:
                continue
            fields = {
                "src": session.attacker_ip,
                "spt": str(session.attacker_port),
                "deviceCustomString_sessionId": session.session_id,
                "deviceCustomString_command": _cef_escape(cmd.command[:500]),
                "deviceCustomString_threatScore": str(cmd.threat_score),
                "deviceCustomString_cwd": _cef_escape(cmd.cwd),
            }
            cmd_sev = min(10, max(3, cmd.threat_score // 10))
            lines.append(
                _cef_line(
                    "high_threat_command",
                    "High Threat Command",
                    cmd_sev,
                    fields,
                )
            )
    return lines


def session_to_json_events(session: SessionData) -> List[str]:
    """Convert a session into JSON-lines events (one per line)."""
    events: List[str] = []
    base = {
        "product": _PRODUCT,
        "version": _PRODUCT_VERSION,
        "event_type": "session_end",
        "timestamp": session.login_time,
        "src_ip": session.attacker_ip,
        "src_port": session.attacker_port,
        "session_id": session.session_id,
        "risk_level": _risk_level(session),
        "command_count": len(session.commands),
        "download_attempts": len(session.download_attempts),
        "ttp_summary": session.ttp_summary,
        "honeytokens_summary": session.honeytokens_summary,
        "auth": session.auth,
        "enrichment": session.enrichment or {},
    }
    events.append(json.dumps(base, default=str))
    for attempt in session.download_attempts:
        events.append(
            json.dumps(
                {
                    "product": _PRODUCT,
                    "event_type": "download_attempt",
                    "timestamp": session.login_time,
                    "src_ip": session.attacker_ip,
                    "session_id": session.session_id,
                    "attempt": attempt,
                },
                default=str,
            )
        )
    return events


def session_to_syslog(session: SessionData, fmt: str = "cef") -> List[str]:
    """Wrap CEF or JSON events in syslog PRI/header format (RFC 3164-ish)."""
    if fmt == "json":
        payloads = session_to_json_events(session)
    else:
        payloads = session_to_cef(session)

    hostname = get_config().honeypot.hostname or "miragepot"
    ts = datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")
    # facility local0 (16) * 8 + severity info (6) = 134
    pri = 134
    return [f"<{pri}>{ts} {hostname} miragepot: {p}" for p in payloads]


def ship_syslog(lines: List[str], host: str, port: int, proto: str = "udp") -> int:
    """Send syslog lines over UDP (default) or TCP. Returns lines sent."""
    if not host or not lines:
        return 0
    sock_type = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
    try:
        with socket.socket(socket.AF_INET, sock_type) as sock:
            if proto != "udp":
                sock.settimeout(5)
                sock.connect((host, port))
            sent = 0
            for line in lines:
                data = (line + "\n").encode("utf-8", errors="replace")
                if proto == "udp":
                    sock.sendto(data, (host, port))
                else:
                    sock.sendall(data)
                sent += 1
            return sent
    except OSError as exc:
        LOGGER.warning("SIEM syslog ship to %s:%s failed: %s", host, port, exc)
        return 0


def ship_session(session: SessionData) -> int:
    """Ship a finished session to the configured SIEM endpoint.

    Called from the session-end path when MIRAGEPOT_SIEM_ENABLED is set.
    Never raises — shipping failures are logged and swallowed so they
    cannot break session teardown.
    """
    cfg = get_config().siem
    if not cfg.enabled or not cfg.syslog_host:
        return 0
    try:
        fmt = cfg.format.lower()
        lines = session_to_syslog(session, fmt if fmt in ("cef", "json") else "cef")
        return ship_syslog(lines, cfg.syslog_host, cfg.syslog_port)
    except Exception as exc:  # noqa: BLE001 - never break session teardown
        LOGGER.warning("SIEM ship_session failed: %s", exc)
        return 0


def export_format(session_path, output_path, format: str) -> None:
    """Compatibility wrapper used by session_export.export_session."""
    from .session_export import load_session

    session = load_session(session_path)
    if format == "cef":
        content = "\n".join(session_to_cef(session)) + "\n"
    elif format == "syslog":
        content = "\n".join(session_to_syslog(session)) + "\n"
    elif format == "json-events":
        content = "\n".join(session_to_json_events(session)) + "\n"
    else:
        raise ValueError(f"Unknown SIEM format: {format}")
    output_path.write_text(content, encoding="utf-8")
