"""Persistent "victim" host state across honeypot sessions.

Real servers accumulate state: ``~/.bash_history`` grows, ``auth.log``
collects entries from every login (including previous attackers). If every
MiragePot session shows an identical freshly-generated filesystem, that
repetition is itself a fingerprint.

This module keeps a small JSON document (``data/victim_state.json``) holding
the victim user's bash history and a rolling tail of ``auth.log``. It is
loaded lazily on first use and persisted after each recorded session.

Contents are generated once (via ``commands.fake_content``) and then mutated
across sessions — subsequent attackers see evidence of earlier ones, which
is both more realistic and better intelligence (auth.log shows prior IPs).
"""

from __future__ import annotations

import json
import logging
import random
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from .commands.fake_content import (
    _generate_auth_log,
    _generate_realistic_bash_history,
)
from .config import get_config

LOGGER = logging.getLogger("miragepot.victim_state")

_lock = threading.Lock()
_state: Optional[Dict[str, Any]] = None

_MAX_HISTORY_LINES = 500
_MAX_AUTH_LINES = 400


def _state_path() -> Path:
    return get_config().data_dir / "victim_state.json"


def _load() -> Dict[str, Any]:
    global _state
    if _state is not None:
        return _state
    path = _state_path()
    try:
        if path.exists():
            _state = json.loads(path.read_text(encoding="utf-8"))
            LOGGER.debug("Loaded victim state from %s", path)
            return _state
    except (json.JSONDecodeError, OSError) as exc:
        LOGGER.warning("Victim state unreadable (%s); regenerating", exc)
    _state = {
        "bash_history": _generate_realistic_bash_history().splitlines(),
        "auth_log": _generate_auth_log().splitlines(),
    }
    _save()
    return _state


def _save() -> None:
    global _state
    if _state is None:
        return
    try:
        path = _state_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(_state), encoding="utf-8")
    except OSError as exc:
        LOGGER.warning("Could not persist victim state: %s", exc)


def get_bash_history() -> str:
    """Victim user's accumulated bash history (newline-terminated)."""
    with _lock:
        lines = _load()["bash_history"][-_MAX_HISTORY_LINES:]
        return "\n".join(lines) + "\n"


def get_auth_log() -> str:
    """Rolling tail of auth.log including all recorded sessions."""
    with _lock:
        lines = _load()["auth_log"][-_MAX_AUTH_LINES:]
        return "\n".join(lines) + "\n"


def record_session(
    src_ip: str,
    username: str,
    commands: Optional[List[str]] = None,
    duration_seconds: Optional[float] = None,
) -> None:
    """Record a completed attacker session into victim state.

    Appends sshd session lines to auth.log and the attacker's commands to
    root's bash history (mirroring what a real shell would persist).
    Never raises — state persistence must not break session teardown.
    """
    try:
        with _lock:
            st = _load()
            hostname = get_config().honeypot.hostname
            now = datetime.now()
            ts = now.strftime("%b %d %H:%M:%S")
            pid = random.randint(1000, 60000)
            port = random.randint(40000, 60000)

            auth = st["auth_log"]
            auth.append(
                f"{ts} {hostname} sshd[{pid}]: Accepted password for {username} "
                f"from {src_ip} port {port} ssh2"
            )
            auth.append(
                f"{ts} {hostname} sshd[{pid}]: pam_unix(sshd:session): "
                f"session opened for user {username} by (uid=0)"
            )
            if duration_seconds:
                end = now + timedelta(seconds=duration_seconds)
                ets = end.strftime("%b %d %H:%M:%S")
                auth.append(
                    f"{ets} {hostname} sshd[{pid}]: pam_unix(sshd:session): "
                    f"session closed for user {username}"
                )
            del auth[:-_MAX_AUTH_LINES]

            if commands:
                hist = st["bash_history"]
                hist.extend(c for c in commands if c and not c.startswith(" "))
                del hist[:-_MAX_HISTORY_LINES]

            _save()
    except Exception as exc:  # noqa: BLE001 - never break teardown
        LOGGER.warning("record_session failed: %s", exc)


def reset_for_tests() -> None:
    """Clear the in-memory cache (tests only)."""
    global _state
    with _lock:
        _state = None
