"""Command dispatch tables and the builtin command router."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple, cast

from .handlers import (
    _handle_cd,
    _handle_pwd,
    _handle_mkdir,
    _handle_touch,
    _handle_ls,
    _handle_cat,
    _handle_rm,
    _handle_echo,
    _handle_echo_redirection,
    _handle_history,
)
from .downloads import _handle_download_command
from ..filesystem import (
    handle_stat_command,
    handle_chmod_command,
    handle_chown_command,
    handle_find_command,
)
from ..system_state import (
    SystemState,
    init_system_state,
    handle_ps_command,
    handle_netstat_command,
    handle_ss_command,
    handle_free_command,
    handle_uptime_command,
    handle_w_command,
    handle_who_command,
    handle_hostname_command,
    handle_id_command,
    handle_uname_command,
    handle_whoami_command,
)
from ..download_capture import is_download_command


# Phase 3.1: O(1) dispatch dict for builtin commands
# Maps command name -> (handler_func, args_offset)
# handler_func takes (args, state) and returns str output
# args_offset is where args start after command name (e.g., "cd " = 3)
def _get_builtin_dispatch() -> Dict[str, tuple]:
    """Build dispatch dict for builtin commands (lazy initialization)."""
    return {
        "pwd": (lambda args, state: _handle_pwd(state), 3),
        "cd": (lambda args, state: _handle_cd(args, state), 3),
        "mkdir": (lambda args, state: _handle_mkdir(args, state), 6),
        "touch": (lambda args, state: _handle_touch(args, state), 6),
        "ls": (lambda args, state: _handle_ls(args, state), 3),
        "cat": (lambda args, state: _handle_cat(args, state), 4),
        "rm": (lambda args, state: _handle_rm(args, state), 3),
        "stat": (lambda args, state: handle_stat_command(args, state), 5),
        "chmod": (lambda args, state: handle_chmod_command(args, state), 6),
        "chown": (lambda args, state: handle_chown_command(args, state), 6),
        "find": (lambda args, state: handle_find_command(args, state), 5),
        "id": (lambda args, state: handle_id_command(args, state), 3),
        "uname": (lambda args, state: handle_uname_command(args), 6),
    }


# System state commands dispatch (need sys_state not just state)
def _get_sysstate_dispatch() -> Dict[str, tuple]:
    """Build dispatch dict for system state commands."""
    return {
        "ps": (lambda args, sys_state: handle_ps_command(args, sys_state), 3),
        "netstat": (lambda args, sys_state: handle_netstat_command(args, sys_state), 8),
        "ss": (lambda args, sys_state: handle_ss_command(args, sys_state), 3),
        "free": (lambda args, sys_state: handle_free_command(args, sys_state), 5),
    }


# Exact match commands (no args)
_EXACT_MATCH_COMMANDS: Dict[str, str] = {
    "uptime": "uptime",
    "w": "w",
    "who": "who",
    "hostname": "hostname",
    "whoami": "whoami",
}

# Lazy-initialized dispatch dicts (populated on first use)
_BUILTIN_DISPATCH: Optional[Dict[str, tuple]] = None
_SYSSTATE_DISPATCH: Optional[Dict[str, tuple]] = None


def handle_builtin(command: str, state: Dict[str, Any]) -> Tuple[bool, str]:
    """Handle built-in filesystem-related commands.

    Phase 3.1: Uses O(1) dispatch dict lookup instead of if/elif chain.
    Returns (handled, output).
    """
    global _BUILTIN_DISPATCH, _SYSSTATE_DISPATCH

    stripped = command.strip()
    if not stripped:
        return True, ""  # empty command, just re-prompt

    # Lazy initialization of dispatch dicts
    if _BUILTIN_DISPATCH is None:
        _BUILTIN_DISPATCH = _get_builtin_dispatch()
    if _SYSSTATE_DISPATCH is None:
        _SYSSTATE_DISPATCH = _get_sysstate_dispatch()

    # P3-02: Handle plain `echo` entirely in the builtin layer — never send echo
    # content to the LLM.  The LLM could inadvertently repeat attacker-supplied
    # text back into the response, or the content could be a prompt injection.
    if stripped == "echo" or stripped.startswith("echo "):
        return True, _handle_echo(stripped, state)

    # echo with redirection (very simple) — kept as fallback for non-echo-prefixed calls
    handled_redir, out_redir = _handle_echo_redirection(stripped, state)
    if handled_redir:
        return True, out_redir

    # Extract command name for O(1) dispatch
    parts = stripped.split(None, 1)  # Split on first whitespace
    cmd_name = parts[0]
    args = parts[1] if len(parts) > 1 else ""

    # Check O(1) dispatch dict for basic builtin commands
    if cmd_name in _BUILTIN_DISPATCH:
        handler, _ = _BUILTIN_DISPATCH[cmd_name]
        return True, handler(args, state)

    # System state commands need sys_state
    if cmd_name in _SYSSTATE_DISPATCH:
        sys_state_raw = state.get("system_state")
        if sys_state_raw is None:
            sys_state = init_system_state()
            state["system_state"] = sys_state
        else:
            sys_state = cast(SystemState, sys_state_raw)
        handler, _ = _SYSSTATE_DISPATCH[cmd_name]
        return True, handler(args, sys_state)

    # Exact match commands (no args)
    if cmd_name in _EXACT_MATCH_COMMANDS:
        sys_state_raw = state.get("system_state")
        if sys_state_raw is None:
            sys_state = init_system_state()
            state["system_state"] = sys_state
        else:
            sys_state = cast(SystemState, sys_state_raw)

        if cmd_name == "uptime":
            return True, handle_uptime_command(sys_state)
        if cmd_name == "w":
            return True, handle_w_command(sys_state)
        if cmd_name == "who":
            return True, handle_who_command(sys_state)
        if cmd_name == "hostname":
            return True, handle_hostname_command()
        if cmd_name == "whoami":
            return True, handle_whoami_command(state)

    # Download command handlers (wget, curl, scp, tftp, ftp, rsync)
    if is_download_command(stripped):
        return True, _handle_download_command(stripped, state)

    # history — return in-session command history (never send to LLM)
    if cmd_name == "history":
        return True, _handle_history(stripped, state)

    return False, ""
