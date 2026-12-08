"""Main command processing engine — the handle_command entry point."""

from __future__ import annotations

from typing import Any, cast

from ..ai_interface import query_llm
from ..defense_module import calculate_threat_score
from ..honeytokens import (
    SessionHoneytokens,
    check_command_for_token_access,
    check_for_exfiltration,
    record_exfiltration_attempt,
    record_token_access,
)
from ..metrics import get_metrics_collector
from ..notifications import get_notifier
from ..ttp_detector import (
    SessionTTPState,
    analyze_command,
    init_ttp_state,
)
from .cache import CACHE
from .constants import EXIT_SENTINEL, LOGGER, MAX_COMMAND_LENGTH
from .dispatch import handle_builtin
from .interactive import _handle_interactive_command
from .validation import (
    _get_first_word,
    _is_prompt_injection,
    _is_valid_command_name,
)


def handle_command(command: str, session_state: dict[str, Any]) -> str:
    """Main command processing entry point.

    - Cleans the command.
    - Detects prompt injection attempts.
    - Handles built-ins and special cases (exit/logout).
    - Performs cache lookup.
    - Falls back to AI for everything else.
    - Analyzes command for TTP indicators.
    - Tracks honeytoken access and exfiltration attempts.
    - Records Prometheus metrics.
    """
    cmd = command.strip()
    if not cmd:
        return ""  # just re-prompt

    # SECURITY: Enforce maximum command length (Phase 2.3)
    if len(cmd) > MAX_COMMAND_LENGTH:
        return f"bash: command too long (max {MAX_COMMAND_LENGTH} chars)\n"

    # Get metrics collector
    metrics = get_metrics_collector()

    # Calculate threat score for metrics
    threat_score_value = calculate_threat_score(cmd)

    # Record command metrics
    metrics.record_command(cmd, threat_score_value)

    # Analyze command for TTP indicators
    ttp_state_raw = session_state.get("ttp_state")
    if ttp_state_raw is None:
        ttp_state = init_ttp_state()
        session_state["ttp_state"] = ttp_state
    else:
        ttp_state = cast(SessionTTPState, ttp_state_raw)

    # Analyze and record TTP detections
    ttp_indicators = analyze_command(cmd, ttp_state)

    # Record TTP detections in metrics
    for indicator in ttp_indicators:
        metrics.record_ttp_detection(indicator.stage.value, indicator.technique_name)

    # Check for honeytoken access
    honeytokens_raw = session_state.get("honeytokens")
    honeytokens = (
        cast(SessionHoneytokens, honeytokens_raw)
        if honeytokens_raw is not None
        else None
    )
    if honeytokens is not None:
        # Check if command accesses any honeytokens
        accessed_tokens = check_command_for_token_access(cmd, honeytokens)
        for token_id in accessed_tokens:
            record_token_access(honeytokens, token_id, cmd, "read")
            # Record honeytoken access in metrics
            metrics.record_honeytoken_triggered(token_id)

            # Send notification for honeytoken access
            try:
                notifier = get_notifier()
                # Get token details for notification
                token_info: Any = honeytokens.tokens.get(token_id, {})
                token_type = (
                    token_info.get("type", token_id)
                    if isinstance(token_info, dict)
                    else token_id
                )
                # Find file path where token is stored (approximate)
                file_path = "unknown"
                if "aws" in token_id.lower():
                    file_path = "~/.aws/credentials"
                elif "ssh" in token_id.lower():
                    file_path = "~/.ssh/id_rsa"
                elif "db" in token_id.lower():
                    file_path = "/root/.env"

                session_id = session_state.get("session_id", "unknown")
                attacker_ip = session_state.get("attacker_ip", "unknown")
                notifier.send_honeytoken_access_alert(
                    token_type, file_path, cmd, session_id, attacker_ip
                )
            except Exception as notif_exc:
                LOGGER.error(
                    "Failed to send honeytoken access notification: %s", notif_exc
                )

        # Check for exfiltration attempts
        is_exfil, destination = check_for_exfiltration(cmd, honeytokens)
        if is_exfil and accessed_tokens:
            record_exfiltration_attempt(honeytokens, accessed_tokens, cmd, destination)
            # Record exfiltration attempt in metrics
            metrics.record_honeytoken_triggered("exfiltration_attempt")

            # Send notification for exfiltration attempt
            try:
                notifier = get_notifier()
                session_id = session_state.get("session_id", "unknown")
                attacker_ip = session_state.get("attacker_ip", "unknown")
                # Convert token IDs to human-readable names
                token_names = []
                for token_id in accessed_tokens:
                    token_info = honeytokens.tokens.get(token_id, {})
                    if isinstance(token_info, dict):
                        token_names.append(token_info.get("type", token_id))
                    else:
                        token_names.append(token_id)

                notifier.send_exfiltration_alert(
                    destination or "unknown",
                    token_names,
                    cmd,
                    session_id,
                    attacker_ip,
                )
            except Exception as notif_exc:
                LOGGER.error("Failed to send exfiltration notification: %s", notif_exc)

    if cmd in ("exit", "logout"):
        # Signal upstream that session should close by returning
        # the per-process exit sentinel (P3-14).
        return EXIT_SENTINEL

    # Extract the command name (first word)
    first_word = _get_first_word(cmd)

    # Check for prompt injection attempts
    if _is_prompt_injection(cmd):
        return f"bash: {first_word}: command not found\n"

    # Check if the command name is valid
    if not _is_valid_command_name(first_word):
        return f"bash: {first_word}: command not found\n"

    # First, try built-in fake filesystem commands.
    handled, output = handle_builtin(cmd, session_state)
    if handled:
        # Track tier usage for attacker profiling
        tier_usage = session_state.get("tier_usage")
        if tier_usage is not None:
            tier_usage["filesystem"] += 1
        return output

    # Handle interactive commands specially
    interactive_output = _handle_interactive_command(cmd, session_state)
    if interactive_output is not None:
        # Track tier usage for attacker profiling
        tier_usage = session_state.get("tier_usage")
        if tier_usage is not None:
            tier_usage["filesystem"] += 1
        return interactive_output

    # Next, try the cache JSON.
    cached = CACHE.get(cmd)
    if cached is not None:
        metrics.record_cache_hit()
        # Track tier usage for attacker profiling
        tier_usage = session_state.get("tier_usage")
        if tier_usage is not None:
            tier_usage["cache"] += 1
        return cached

    # Finally, fall back to the AI model.
    metrics.record_cache_miss()
    # Track tier usage for attacker profiling
    tier_usage = session_state.get("tier_usage")
    if tier_usage is not None:
        tier_usage["llm"] += 1
    return query_llm(cmd, session_state)
