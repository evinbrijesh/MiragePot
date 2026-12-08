"""IOC extraction and export (MISP JSON + CSV).

Scans session logs and produces Indicators of Compromise suitable for
import into MISP ( Malware Information Sharing Platform ) or any
tool that consumes STIX-like attribute lists.

Extracted IoC types:

- ``ip-src``      — attacker source IPs
- ``url``         — URLs seen in download/exfil attempts
- ``filename``    — download destination filenames
- ``domain``      — domains embedded in download URLs
- ``comment``     — notable commands (honeytoken access, high threat)

Usage::

    miragepot ioc export --format misp --output iocs.json
    miragepot ioc export --format csv  --output iocs.csv
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .actor_correlation import _load_sessions
from .config import get_config

LOGGER = logging.getLogger("miragepot.ioc")

_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|top|xyz|info|biz|me|cc|su|tk)\b"
)

# Commands worth surfacing as 'other' IoCs (credential access patterns)
_NOTABLE_COMMAND_RE = re.compile(
    r"(/etc/shadow|\.ssh/id_|\.aws/credentials|\.env\b|history\s+-c|"
    r"crontab|authorized_keys|/etc/passwd)",
    re.IGNORECASE,
)


def _attr(
    misp_type: str, value: str, comment: str = "", category: str = "Network activity"
) -> dict[str, Any]:
    return {
        "type": misp_type,
        "category": category,
        "value": value,
        "comment": comment,
        "to_ids": True,
    }


def _extract_from_session(session: dict[str, Any]) -> list[dict[str, Any]]:
    attrs: list[dict[str, Any]] = []
    ip = session.get("attacker_ip", "")
    sid = session.get("session_id", "")
    ts = session.get("login_time", "")

    if ip and ip not in ("127.0.0.1", "::1", "localhost"):
        attrs.append(
            _attr(
                "ip-src",
                ip,
                f"MiragePot session {sid} @ {ts}",
                "External Attack Source",
            )
        )

    for attempt in session.get("download_attempts", []) or []:
        source = str(attempt.get("source") or attempt.get("url") or "")
        dest = str(attempt.get("destination") or attempt.get("dest") or "")
        if not source and not dest:
            continue
        comment = f"Download attempt ({attempt.get('tool', 'unknown')}) session {sid}"
        if source:
            attrs.append(_attr("url", source, comment))
            for domain in set(_DOMAIN_RE.findall(source)):
                attrs.append(_attr("domain", domain, comment))
        if dest:
            attrs.append(
                _attr("filename", dest.rsplit("/", 1)[-1], comment, "Payload delivery")
            )

    # Notable commands as 'other' attributes (bounded)
    seen_cmds: set = set()
    for cmd in session.get("commands", []) or []:
        c = str(cmd.get("command", ""))
        if _NOTABLE_COMMAND_RE.search(c) and c not in seen_cmds:
            seen_cmds.add(c)
            attrs.append(
                _attr(
                    "other",
                    f"cmd:{c[:200]}",
                    f"Notable command in session {sid}",
                    "Command and Control",
                )
            )
            if len(seen_cmds) >= 20:
                break

    return attrs


def build_iocs(logs_dir: Path | None = None) -> dict[str, Any]:
    """Collect all IoCs from session logs."""
    cfg = get_config()
    sessions = _load_sessions(logs_dir or cfg.logs_dir)

    # Dedup attributes by (type, value)
    seen: dict[tuple, dict[str, Any]] = {}
    for s in sessions:
        for a in _extract_from_session(s):
            key = (a["type"], a["value"])
            if key not in seen:
                seen[key] = a
            else:
                # merge comments
                seen[key]["comment"] = (
                    seen[key].get("comment", "") + " | " + a.get("comment", "")
                )[:500]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "session_count": len(sessions),
        "attribute_count": len(seen),
        "attributes": sorted(seen.values(), key=lambda a: (a["type"], a["value"])),
    }


def to_misp_event(
    iocs: dict[str, Any], event_info: dict[str, str] | None = None
) -> dict[str, Any]:
    """Wrap collected attributes in a MISP Event object."""
    info = event_info or {}
    return {
        "Event": {
            "info": {
                "uuid": hashlib.sha256(
                    (
                        iocs.get("generated_at", "") + str(iocs.get("attribute_count"))
                    ).encode()
                ).hexdigest(),
                "threat_level_id": "2",
                "analysis": "2",
                "date": iocs.get("generated_at", "")[:10],
                "timestamp": iocs.get("generated_at", ""),
                "published": False,
                "sharing_group_id": "0",
                "distribution": "0",
                "threat_level_id_desc": "Medium",
                **info,
            },
            "Attribute": iocs.get("attributes", []),
            "Object": [],
            "Galaxy": [],
        }
    }


def to_misp_json(iocs: dict[str, Any]) -> str:
    return json.dumps(to_misp_event(iocs), indent=2)


def to_csv(iocs: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["type", "category", "value", "comment", "to_ids"])
    for a in iocs.get("attributes", []):
        writer.writerow(
            [
                a.get("type"),
                a.get("category"),
                a.get("value"),
                a.get("comment"),
                a.get("to_ids"),
            ]
        )
    return buf.getvalue()


def export(logs_dir: Path | None = None, fmt: str = "misp") -> str:
    iocs = build_iocs(logs_dir)
    if fmt == "csv":
        return to_csv(iocs)
    return to_misp_json(iocs)
