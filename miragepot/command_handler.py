"""Command handling logic for MiragePot.

This module is a thin compatibility shim that re-exports the public API
from the :mod:`miragepot.commands` package.  All implementation now lives
in submodules under ``miragepot/commands/``.

The session_state dict (per connection) has the following structure:
{
    "cwd": str,                        # current working directory (e.g. "/root")
    "directories": set[str],           # known directories (as absolute paths)
    "files": dict[str, str],           # known files (abs path -> content)
    "file_metadata": dict[str, FileMetadata],  # path -> metadata
}
"""

from __future__ import annotations

# Re-export everything from the commands package so that existing imports
# like ``from miragepot.command_handler import handle_command`` keep working.
from .commands import (  # noqa: F401
    MIRAGEPOT_DIR,
    CACHE_PATH,
    LOGGER,
    MAX_COMMAND_LENGTH,
    EXIT_SENTINEL,
    KNOWN_COMMANDS,
    _load_cache,
    CACHE,
    _fake_file_content,
    _generate_realistic_bash_history,
    _generate_auth_log,
    _generate_syslog,
    init_session_state,
    _normalize_path,
    _cmd_matches,
    _handle_cd,
    _handle_pwd,
    _handle_mkdir,
    _handle_touch,
    _handle_ls,
    _handle_cat,
    _handle_rm,
    _handle_echo_redirection,
    _handle_echo,
    _handle_history,
    _handle_download_command,
    _generate_download_response,
    _generate_wget_response,
    _generate_curl_response,
    _generate_scp_response,
    _generate_tftp_response,
    _generate_ftp_response,
    _generate_rsync_response,
    _get_builtin_dispatch,
    _get_sysstate_dispatch,
    _EXACT_MATCH_COMMANDS,
    handle_builtin,
    INJECTION_PATTERNS,
    ENCODED_INJECTION_PATTERNS,
    INJECTION_REGEX,
    ENCODED_INJECTION_REGEX,
    _is_prompt_injection,
    _has_mixed_script,
    _has_suspicious_encoding,
    _get_first_word,
    _is_valid_command_name,
    _handle_interactive_command,
    handle_command,
)
