"""Cross-session attacker correlation.

Clusters session logs into "actors" — groups of sessions likely belonging
to the same operator. This is what turns per-session logs into campaign
intelligence: repeat visitors, shared tooling, reused credentials.

Clustering is deliberately simple and deterministic (no ML deps):

- Sessions from the same IP always cluster together.
- Sessions sharing a rare credential pair (username+password) merge.
- Sessions sharing an identical SSH client version *and* a high command
  overlap (Jaccard ≥ 0.6 on normalized command sets) merge.

Clusters are merged transitively (union-find). Output is written to
``data/actors.json`` and consumed by ``miragepot actors`` CLI and the
Streamlit "Actors" dashboard view.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

from .config import get_config

LOGGER = logging.getLogger("miragepot.actors")

_ACTORS_PATH = get_config().data_dir / "actors.json"

# Minimum Jaccard similarity on normalized command sets for a
# client-version-assisted merge.
_COMMAND_OVERLAP_THRESHOLD = 0.6

_WS_RE = re.compile(r"\s+")


def _normalize_command(cmd: str) -> str:
    """Normalize a command for similarity comparison."""
    cmd = cmd.strip().lower()
    cmd = _WS_RE.sub(" ", cmd)
    # Strip volatile bits: IPs, numbers, paths with digits
    cmd = re.sub(r"\d+\.\d+\.\d+\.\d+", "<IP>", cmd)
    cmd = re.sub(r"/[^\s]*\d[^\s]*", "<PATH>", cmd)
    return cmd


def _command_set(session: dict[str, Any]) -> set[str]:
    return {
        _normalize_command(c.get("command", ""))
        for c in session.get("commands", [])
        if c.get("command")
    }


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _credentials(session: dict[str, Any]) -> set[tuple[str, str]]:
    """Extract (username, password) pairs tried in the session."""
    creds: set[tuple[str, str]] = set()
    auth = session.get("auth") or {}
    # auth block may contain attempted credentials depending on version
    for key in ("credentials_tried", "auth_attempts_list"):
        for entry in auth.get(key, []) or []:
            if isinstance(entry, dict):
                u, p = entry.get("username"), entry.get("password")
            elif isinstance(entry, (list, tuple)) and len(entry) >= 2:
                u, p = entry[0], entry[1]
            else:
                continue
            if u or p:
                creds.add((str(u or ""), str(p or "")))
    # Fallback: per-command honeypot accepts any creds; session may store
    # the successful pair
    if not creds:
        user = auth.get("successful_username")
        if user:
            creds.add((str(user), "*"))
    return creds


def _client_version(session: dict[str, Any]) -> str:
    fp = session.get("ssh_fingerprint") or {}
    return str(fp.get("client_version", ""))


def _ttp_techniques(session: dict[str, Any]) -> set[str]:
    ttp = session.get("ttp_summary") or {}
    out: set[str] = set()
    for t in ttp.get("techniques_used", []) or []:
        if isinstance(t, dict) and t.get("technique_id"):
            out.add(str(t["technique_id"]))
        elif isinstance(t, str):
            out.add(t)
    return out


def _session_features(session: dict[str, Any]) -> dict[str, Any]:
    commands = session.get("commands", []) or []
    scores = [c.get("threat_score", 0) for c in commands]
    return {
        "session_id": session.get("session_id", ""),
        "ip": session.get("attacker_ip", ""),
        "login_time": session.get("login_time", ""),
        "duration": session.get("duration_seconds") or 0,
        "command_count": len(commands),
        "max_threat": max(scores) if scores else 0,
        "client_version": _client_version(session),
        "commands": _command_set(session),
        "credentials": _credentials(session),
        "techniques": _ttp_techniques(session),
        "risk_level": (session.get("ttp_summary") or {}).get("risk_level", ""),
    }


class _UnionFind:
    def __init__(self, items: list[str]) -> None:
        self.parent = {i: i for i in items}

    def find(self, x: str) -> str:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def _load_sessions(logs_dir: Path) -> list[dict[str, Any]]:
    sessions: list[dict[str, Any]] = []
    for path in sorted(logs_dir.glob("session_*.json")):
        try:
            sessions.append(json.loads(path.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, OSError):
            continue
    return sessions


def correlate_sessions(logs_dir: Path | None = None) -> dict[str, Any]:
    """Cluster all session logs into actors. Returns the actors document."""
    cfg = get_config()
    logs_dir = logs_dir or cfg.logs_dir
    sessions = _load_sessions(logs_dir)
    feats = [(s.get("session_id", "unknown"), _session_features(s)) for s in sessions]

    ids = [sid for sid, _ in feats]
    uf = _UnionFind(ids)
    by_id = dict(feats)

    # Index for efficient candidate lookup
    by_ip: dict[str, list[str]] = {}
    by_cred: dict[tuple[str, str], list[str]] = {}
    by_client: dict[str, list[str]] = {}
    for sid, f in feats:
        if f["ip"]:
            by_ip.setdefault(f["ip"], []).append(sid)
        for cred in f["credentials"]:
            by_cred.setdefault(cred, []).append(sid)
        if f["client_version"]:
            by_client.setdefault(f["client_version"], []).append(sid)

    def _merge_group(sids: list[str]) -> None:
        for other in sids[1:]:
            uf.union(sids[0], other)

    for group in by_ip.values():
        _merge_group(group)
    for group in by_cred.values():
        _merge_group(group)

    # Client-version + command-overlap merge (only within same client version)
    for group in by_client.values():
        if len(group) < 2:
            continue
        for i in range(len(group)):
            for j in range(i + 1, len(group)):
                a, b = by_id[group[i]], by_id[group[j]]
                if _jaccard(a["commands"], b["commands"]) >= _COMMAND_OVERLAP_THRESHOLD:
                    uf.union(group[i], group[j])

    # Build actor records
    clusters: dict[str, list[str]] = {}
    for sid in ids:
        clusters.setdefault(uf.find(sid), []).append(sid)

    actors: list[dict[str, Any]] = []
    for root, member_ids in clusters.items():
        members = [by_id[m] for m in member_ids]
        ips = sorted({m["ip"] for m in members if m["ip"]})
        creds = sorted({f"{u}:{p}" for m in members for u, p in m["credentials"]})
        techniques = sorted({t for m in members for t in m["techniques"]})
        times = sorted(m["login_time"] for m in members if m["login_time"])
        actors.append(
            {
                "actor_id": "actor_" + hashlib.sha256(root.encode()).hexdigest()[:10],
                "session_ids": sorted(member_ids),
                "session_count": len(member_ids),
                "ips": ips,
                "credentials_seen": creds[:50],
                "client_versions": sorted(
                    {m["client_version"] for m in members if m["client_version"]}
                ),
                "techniques": techniques,
                "total_commands": sum(m["command_count"] for m in members),
                "max_threat_score": max(m["max_threat"] for m in members),
                "first_seen": times[0] if times else "",
                "last_seen": times[-1] if times else "",
                "risk_levels": sorted(
                    {m["risk_level"] for m in members if m["risk_level"]}
                ),
            }
        )

    actors.sort(key=lambda a: a["last_seen"], reverse=True)
    doc = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "session_count": len(sessions),
        "actor_count": len(actors),
        "actors": actors,
    }
    return doc


def save_actors(doc: dict[str, Any], path: Path | None = None) -> Path:
    path = path or _ACTORS_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return path


def load_actors(path: Path | None = None) -> dict[str, Any]:
    path = path or _ACTORS_PATH
    if not path.exists():
        return {"actors": [], "actor_count": 0, "session_count": 0}
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except (json.JSONDecodeError, OSError):
        return {"actors": [], "actor_count": 0, "session_count": 0}
