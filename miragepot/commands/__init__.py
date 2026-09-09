"""Command handling package for MiragePot.

Submodules:
- constants: KNOWN_COMMANDS, EXIT_SENTINEL, MAX_COMMAND_LENGTH, paths
- cache: cached command response loader
- fake_content: realistic fake file/log content generators
- session_state: init_session_state — seeds the fake filesystem
- paths: _normalize_path — virtual filesystem path resolution
- handlers: built-in fake-filesystem command handlers (ls, cd, cat, ...)
- downloads: download command handlers (wget, curl, scp, ...)
- dispatch: O(1) dispatch tables and handle_builtin
- validation: prompt-injection detection and command-name validation
- interactive: interactive command handlers (vi, nano, top, ...)
- engine: handle_command — the main entry point
"""

from .constants import (
    MIRAGEPOT_DIR,
    CACHE_PATH,
    LOGGER,
    MAX_COMMAND_LENGTH,
    EXIT_SENTINEL,
    KNOWN_COMMANDS,
)
from .cache import _load_cache, CACHE
from .fake_content import (
    _fake_file_content,
    _generate_realistic_bash_history,
    _generate_auth_log,
    _generate_syslog,
)
from .session_state import init_session_state
from .paths import _normalize_path
from .handlers import (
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
)
from .downloads import (
    _handle_download_command,
    _generate_download_response,
    _generate_wget_response,
    _generate_curl_response,
    _generate_scp_response,
    _generate_tftp_response,
    _generate_ftp_response,
    _generate_rsync_response,
)
from .dispatch import (
    _get_builtin_dispatch,
    _get_sysstate_dispatch,
    _EXACT_MATCH_COMMANDS,
    handle_builtin,
)
from .validation import (
    INJECTION_PATTERNS,
    ENCODED_INJECTION_PATTERNS,
    INJECTION_REGEX,
    ENCODED_INJECTION_REGEX,
    _is_prompt_injection,
    _has_mixed_script,
    _has_suspicious_encoding,
    _get_first_word,
    _is_valid_command_name,
)
from .interactive import _handle_interactive_command
from .engine import handle_command

__all__ = [
    # constants
    "MIRAGEPOT_DIR",
    "CACHE_PATH",
    "LOGGER",
    "MAX_COMMAND_LENGTH",
    "EXIT_SENTINEL",
    "KNOWN_COMMANDS",
    # cache
    "_load_cache",
    "CACHE",
    # fake content
    "_fake_file_content",
    "_generate_realistic_bash_history",
    "_generate_auth_log",
    "_generate_syslog",
    # session state
    "init_session_state",
    # paths
    "_normalize_path",
    # handlers
    "_cmd_matches",
    "_handle_cd",
    "_handle_pwd",
    "_handle_mkdir",
    "_handle_touch",
    "_handle_ls",
    "_handle_cat",
    "_handle_rm",
    "_handle_echo_redirection",
    "_handle_echo",
    "_handle_history",
    # downloads
    "_handle_download_command",
    "_generate_download_response",
    "_generate_wget_response",
    "_generate_curl_response",
    "_generate_scp_response",
    "_generate_tftp_response",
    "_generate_ftp_response",
    "_generate_rsync_response",
    # dispatch
    "_get_builtin_dispatch",
    "_get_sysstate_dispatch",
    "_EXACT_MATCH_COMMANDS",
    "handle_builtin",
    # validation
    "INJECTION_PATTERNS",
    "ENCODED_INJECTION_PATTERNS",
    "INJECTION_REGEX",
    "ENCODED_INJECTION_REGEX",
    "_is_prompt_injection",
    "_has_mixed_script",
    "_has_suspicious_encoding",
    "_get_first_word",
    "_is_valid_command_name",
    # interactive
    "_handle_interactive_command",
    # engine
    "handle_command",
]
