"""Path normalization utilities for the virtual filesystem."""

from __future__ import annotations

from .constants import LOGGER


def _normalize_path(cwd: str, target: str) -> str:
    """Convert a target path (absolute or relative) into an absolute path.

    P1.1-01: Resolve '.' and '..' components so that paths like
    '/etc/../etc/passwd' or '../../root/.bashrc' work correctly and cannot
    be used to escape the virtual filesystem root.  Also expand leading '~'
    to '/root' (P1.1-02).
    """
    if not target:
        return cwd

    # P1.1-02: Expand leading ~ to home directory
    if target == "~" or target.startswith("~/"):
        target = "/root" + target[1:]

    if target.startswith("/"):
        path = target
    else:
        path = cwd.rstrip("/") + "/" + target

    # P1.1-01: Resolve . and .. components
    parts: list = []
    escape_attempts = 0  # Track attempts to go above root
    for component in path.split("/"):
        if component == "" or component == ".":
            continue
        elif component == "..":
            if parts:
                parts.pop()
            else:
                # SECURITY: Attempt to escape above root (Phase 2.3)
                escape_attempts += 1
        else:
            parts.append(component)

    # Log suspicious path traversal attempts
    if escape_attempts > 0:
        LOGGER.warning(
            "Path traversal attempt detected: '%s' tried to escape root %d time(s)",
            target,
            escape_attempts,
        )

    resolved = "/" + "/".join(parts)
    return resolved if resolved != "/" else "/"
