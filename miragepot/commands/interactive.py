"""Interactive command handlers (vi, vim, nano, less, more, top, htop)."""

from __future__ import annotations

from typing import Any, Dict, Optional, cast

from .paths import _normalize_path
from ..system_state import SystemState, handle_top_command


def _handle_interactive_command(command: str, state: Dict[str, Any]) -> Optional[str]:
    """Handle interactive commands like vi, vim, nano, etc.

    Returns response string if handled, None otherwise.
    """
    parts = command.split()
    if not parts:
        return None

    cmd = parts[0]
    args = parts[1:] if len(parts) > 1 else []

    # Text editors - in non-interactive SSH, these would typically fail or
    # show a brief message. We'll simulate them opening and immediately returning.
    if cmd in ("vi", "vim"):
        if not args:
            # Just "vi" with no file - opens empty buffer
            return ""  # Editor opens, no stdout

        filename = args[0]
        filepath = _normalize_path(state.get("cwd", "/root"), filename)
        files = state.get("files", {})

        if filepath in files:
            # File exists - editor would open it
            return ""  # No stdout when opening existing file
        else:
            # New file
            return f'"{filename}" [New File]\n'

    if cmd == "nano":
        if not args:
            return ""
        filename = args[0]
        filepath = _normalize_path(state.get("cwd", "/root"), filename)
        files = state.get("files", {})

        if filepath not in files:
            return f"  [ New File ]\n"
        return ""

    if cmd in ("less", "more"):
        if not args:
            return "Missing filename\n"
        filename = args[0]
        filepath = _normalize_path(state.get("cwd", "/root"), filename)
        files = state.get("files", {})

        if filepath not in files:
            return f"{cmd}: {filename}: No such file or directory\n"
        # Would show file content in pager - just return content
        from .fake_content import render_file_content
        return cast(str, render_file_content(files[filepath]))

    if cmd in ("top", "htop"):
        # These are interactive - in non-interactive context, return snapshot
        sys_state: SystemState = state.get("system_state", SystemState())
        return handle_top_command(sys_state)

    return None
