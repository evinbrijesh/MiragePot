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
    _EXACT_MATCH_COMMANDS,
    CACHE,
    CACHE_PATH,
    ENCODED_INJECTION_PATTERNS,
    ENCODED_INJECTION_REGEX,
    EXIT_SENTINEL,
    INJECTION_PATTERNS,
    INJECTION_REGEX,
    KNOWN_COMMANDS,
    LOGGER,
    MAX_COMMAND_LENGTH,
    MIRAGEPOT_DIR,
    _cmd_matches,
    _fake_file_content,
    _generate_auth_log,
    _generate_curl_response,
    _generate_download_response,
    _generate_ftp_response,
    _generate_realistic_bash_history,
    _generate_rsync_response,
    _generate_scp_response,
    _generate_syslog,
    _generate_tftp_response,
    _generate_wget_response,
    _get_builtin_dispatch,
    _get_first_word,
    _get_sysstate_dispatch,
    _handle_cat,
    _handle_cd,
    _handle_download_command,
    _handle_echo,
    _handle_echo_redirection,
    _handle_history,
    _handle_interactive_command,
    _handle_ls,
    _handle_mkdir,
    _handle_pwd,
    _handle_rm,
    _handle_touch,
    _has_mixed_script,
    _has_suspicious_encoding,
    _is_prompt_injection,
    _is_valid_command_name,
    _load_cache,
    _normalize_path,
    handle_builtin,
    handle_command,
    init_session_state,
)
