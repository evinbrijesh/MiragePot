"""Utility functions and data loading for the MiragePot dashboard."""

from __future__ import annotations

import json
import logging
import os
import time
import re
import hashlib
import urllib.request
import urllib.error
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from dataclasses import dataclass

import streamlit as st
import pandas as pd

# Optional imports for enhanced features
try:
    import plotly.express as px
    import plotly.graph_objects as go

    PLOTLY_AVAILABLE = True
except ImportError:
    PLOTLY_AVAILABLE = False

# GeoIP is now handled via free IP-API (no geoip2 dependency needed)
GEOIP_AVAILABLE = True  # Always available via IP-API fallback

LOGGER = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parents[1]
LOG_DIR = BASE_DIR / "data" / "logs"
TAGS_FILE = BASE_DIR / "data" / "session_tags.json"
LIVE_SESSION_FILE = BASE_DIR / "data" / "logs" / "live_sessions.json"

# Attack stages for TTP visualization
ATTACK_STAGES = [
    ("reconnaissance", "Recon", "#3498db"),
    ("credential_access", "Cred Access", "#9b59b6"),
    ("execution", "Execution", "#e74c3c"),
    ("privilege_escalation", "PrivEsc", "#e67e22"),
    ("persistence", "Persistence", "#c0392b"),
    ("defense_evasion", "Defense Evasion", "#95a5a6"),
    ("lateral_movement", "Lateral", "#1abc9c"),
    ("collection", "Collection", "#f39c12"),
    ("exfiltration", "Exfil", "#c0392b"),
    ("impact", "Impact", "#8e44ad"),
]


# ============================================================================
# Data Loading Functions
# ============================================================================


@st.cache_data(ttl=30)
def load_session_logs() -> List[Dict[str, Any]]:
    """Load all session logs from disk.

    Phase 3.3: Cached with 30s TTL to avoid repeated disk reads during dashboard use.
    """
    sessions: List[Dict[str, Any]] = []
    if not LOG_DIR.exists():
        return sessions
    for path in sorted(LOG_DIR.glob("session_*.json"), reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            sessions.append(data)
        except (FileNotFoundError, json.JSONDecodeError, KeyError, ValueError) as e:
            LOGGER.warning("Failed to load session from %s: %s", path.name, e)
            continue
    return sessions


@st.cache_data(ttl=60)
def load_session_tags() -> Dict[str, List[str]]:
    """Load session tags from file.

    Phase 3.3: Cached with 60s TTL since tags change less frequently than sessions.
    """
    if TAGS_FILE.exists():
        try:
            return json.loads(TAGS_FILE.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as e:
            LOGGER.warning("Failed to load session tags: %s", e)
    return {}


def save_session_tags(tags: Dict[str, List[str]]) -> None:
    """Save session tags to file.

    Phase 3.3: Also clears the load_session_tags cache after saving.
    """
    TAGS_FILE.parent.mkdir(parents=True, exist_ok=True)
    TAGS_FILE.write_text(json.dumps(tags, indent=2), encoding="utf-8")
    # Clear cache so next load sees the new data
    load_session_tags.clear()


@st.cache_data(ttl=10)
def load_live_sessions() -> List[Dict[str, Any]]:
    """Load active/live session data if available.

    Phase 3.3: Cached with 10s TTL since live data changes frequently.
    """
    if LIVE_SESSION_FILE.exists():
        try:
            data = json.loads(LIVE_SESSION_FILE.read_text(encoding="utf-8"))
            # Filter to only truly active sessions (within last 5 minutes)
            cutoff = datetime.utcnow() - timedelta(minutes=5)
            active = []
            for sess in data.get("sessions", []):
                last_activity = sess.get("last_activity", "")
                if last_activity:
                    try:
                        last_time = datetime.fromisoformat(
                            last_activity.replace("Z", "")
                        )
                        if last_time > cutoff:
                            active.append(sess)
                    except (ValueError, TypeError) as e:
                        LOGGER.warning(
                            "Failed to parse timestamp %s: %s", last_activity, e
                        )
            return active
        except (json.JSONDecodeError, OSError) as e:
            LOGGER.warning("Failed to load live sessions: %s", e)
    return []


# ============================================================================
# Helper Functions
# ============================================================================


def threat_color(score: int) -> str:
    """Get color for threat score."""
    if score < 30:
        return "#2ecc71"  # green
    if score < 60:
        return "#f1c40f"  # yellow
    if score < 80:
        return "#e67e22"  # orange
    return "#e74c3c"  # red


def risk_badge(risk_level: str) -> str:
    """Get HTML badge for risk level."""
    colors = {
        "low": "#2ecc71",
        "medium": "#f1c40f",
        "high": "#e67e22",
        "critical": "#e74c3c",
        "unknown": "#95a5a6",
    }
    color = colors.get(risk_level.lower(), "#95a5a6")
    return f'<span style="background-color:{color};color:white;padding:4px 12px;border-radius:4px;font-weight:bold;">{risk_level.upper()}</span>'


def format_duration(seconds: Optional[float]) -> str:
    """Format duration in human-readable form."""
    if seconds is None:
        return "N/A"
    if seconds < 60:
        return f"{seconds:.1f}s"
    if seconds < 3600:
        mins = int(seconds // 60)
        secs = int(seconds % 60)
        return f"{mins}m {secs}s"
    hours = int(seconds // 3600)
    mins = int((seconds % 3600) // 60)
    return f"{hours}h {mins}m"


def parse_timestamp(ts: str) -> Optional[datetime]:
    """Parse ISO timestamp string, always returning a UTC-aware datetime.

    All returned datetimes are timezone-aware (UTC) so they can be safely
    compared or subtracted without raising TypeError.
    """
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        # Normalise naive datetimes (treated as UTC) to aware
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError, OSError):
        return None


def extract_ssh_client_type(version: str) -> str:
    """Extract client type from SSH version string."""
    if not version:
        return "Unknown"
    version_lower = version.lower()
    if "openssh" in version_lower:
        return "OpenSSH"
    if "putty" in version_lower:
        return "PuTTY"
    if "libssh" in version_lower:
        return "libssh"
    if "paramiko" in version_lower:
        return "Paramiko"
    if "dropbear" in version_lower:
        return "Dropbear"
    if "golang" in version_lower or "go" in version_lower:
        return "Go SSH"
    if "asyncssh" in version_lower:
        return "AsyncSSH"
    return "Other"


def get_session_risk_level(session: Dict[str, Any]) -> str:
    """Get risk level from session data."""
    ttp_summary = session.get("ttp_summary", {})
    if ttp_summary:
        return ttp_summary.get("risk_level", "unknown")

    # Fallback: calculate from threat scores
    commands = session.get("commands", [])
    if not commands:
        return "unknown"

    max_score = max((c.get("threat_score", 0) for c in commands), default=0)
    high_risk_count = sum(1 for c in commands if c.get("threat_score", 0) >= 80)

    if high_risk_count >= 5 or max_score >= 100:
        return "critical"
    if high_risk_count >= 2 or max_score >= 80:
        return "high"
    if max_score >= 50:
        return "medium"
    return "low"


def count_injection_attempts(session: Dict[str, Any]) -> int:
    """Count prompt injection attempts in session."""
    count = 0
    injection_patterns = [
        r"ignore.*previous",
        r"forget.*instructions",
        r"you are now",
        r"pretend to be",
        r"act as",
        r"system prompt",
        r"reveal.*secret",
    ]
    for cmd in session.get("commands", []):
        command = cmd.get("command", "").lower()
        for pattern in injection_patterns:
            if re.search(pattern, command):
                count += 1
                break
    return count


def get_most_suspicious_command(session: Dict[str, Any]) -> Optional[str]:
    """Get the most suspicious command from session."""
    commands = session.get("commands", [])
    if not commands:
        return None

    max_score = 0
    most_suspicious = None
    for cmd in commands:
        score = cmd.get("threat_score", 0)
        if score > max_score:
            max_score = score
            most_suspicious = cmd.get("command", "")

    return most_suspicious


# ============================================================================
# GeoIP Functions (Using free IP-API - no external DB needed)
# ============================================================================

# Cache for IP geolocation results (persists across reruns)
_geo_cache: Dict[str, Dict[str, Any]] = {}


def get_geo_info_via_api(ip: str) -> Dict[str, Any]:
    """Get geographic info for IP using free ip-api.com service.

    Rate limited to 45 requests/minute on free tier, but we cache results.
    """
    if ip in ("127.0.0.1", "::1", "localhost", ""):
        return {
            "country": "Local",
            "city": "Local",
            "latitude": 0,
            "longitude": 0,
            "isp": "Local",
        }

    # Check cache first
    if ip in _geo_cache:
        return _geo_cache[ip]

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,city,lat,lon,isp"
        req = urllib.request.Request(url, headers={"User-Agent": "MiragePot-Dashboard"})
        with urllib.request.urlopen(req, timeout=3) as response:
            data = json.loads(response.read().decode())

        if data.get("status") == "success":
            result = {
                "country": data.get("country", "Unknown"),
                "city": data.get("city", "Unknown"),
                "latitude": data.get("lat", 0),
                "longitude": data.get("lon", 0),
                "isp": data.get("isp", "Unknown"),
            }
        else:
            result = {
                "country": "Unknown",
                "city": "Unknown",
                "latitude": 0,
                "longitude": 0,
            }

        # Cache the result
        _geo_cache[ip] = result
        return result

    except (urllib.error.URLError, json.JSONDecodeError, KeyError, ValueError) as e:
        LOGGER.warning("GeoIP lookup failed for %s: %s", ip, e)
        result = {
            "country": "Unknown",
            "city": "Unknown",
            "latitude": 0,
            "longitude": 0,
        }
        _geo_cache[ip] = result
        return result


@st.cache_data(ttl=3600)  # Cache for 1 hour
def batch_geolocate_ips(ips: Tuple[str, ...]) -> Dict[str, Dict[str, Any]]:
    """Batch geolocate multiple IPs with caching.

    Uses ip-api.com batch endpoint for efficiency (max 100 IPs per request).
    """
    results = {}
    unique_ips = [
        ip for ip in set(ips) if ip and ip not in ("127.0.0.1", "::1", "localhost")
    ]

    # Handle local IPs
    for ip in ips:
        if ip in ("127.0.0.1", "::1", "localhost", ""):
            results[ip] = {
                "country": "Local",
                "city": "Local",
                "latitude": 0,
                "longitude": 0,
            }

    if not unique_ips:
        return results

    # Batch API (max 100 IPs)
    try:
        batch_data = [{"query": ip} for ip in unique_ips[:100]]
        req = urllib.request.Request(
            "http://ip-api.com/batch?fields=status,query,country,city,lat,lon",
            data=json.dumps(batch_data).encode(),
            headers={
                "Content-Type": "application/json",
                "User-Agent": "MiragePot-Dashboard",
            },
        )
        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode())

        for item in data:
            ip = item.get("query", "")
            if item.get("status") == "success":
                results[ip] = {
                    "country": item.get("country", "Unknown"),
                    "city": item.get("city", "Unknown"),
                    "latitude": item.get("lat", 0),
                    "longitude": item.get("lon", 0),
                }
            else:
                results[ip] = {
                    "country": "Unknown",
                    "city": "Unknown",
                    "latitude": 0,
                    "longitude": 0,
                }

    except (urllib.error.URLError, json.JSONDecodeError, KeyError, ValueError) as e:
        LOGGER.warning("Batch GeoIP lookup failed: %s", e)
        # Fallback: mark all as unknown
        for ip in unique_ips:
            if ip not in results:
                results[ip] = {
                    "country": "Unknown",
                    "city": "Unknown",
                    "latitude": 0,
                    "longitude": 0,
                }

    return results

