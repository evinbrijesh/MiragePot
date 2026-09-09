"""TTP (Tactics, Techniques, and Procedures) detection for MiragePot.

Tracks command sequences to identify attack stages and patterns based on
MITRE ATT&CK framework concepts:

Attack Stages:
- reconnaissance: System enumeration, user discovery, network scanning
- credential_access: Password file access, credential harvesting
- persistence: Cron jobs, SSH keys, startup scripts, backdoors
- privilege_escalation: Sudo abuse, SUID exploitation, kernel exploits
- defense_evasion: Log tampering, history clearing, process hiding
- lateral_movement: SSH to other hosts, network pivoting
- collection: Data gathering, file archiving
- exfiltration: Data transfer out, curl/wget to external hosts
- impact: File deletion, system modification, ransomware indicators

Each command is analyzed individually and in context of the session history
to detect multi-step attack patterns.

Pattern definitions live in :mod:`miragepot.ttp_techniques`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from .ttp_techniques import (
    AttackStage,
    COMPILED_PATTERNS,
    COMMAND_CHAIN_PATTERNS,
)


@dataclass
class TTPIndicator:
    """A detected TTP indicator."""

    technique_id: str  # MITRE ATT&CK technique ID (e.g., T1087)
    technique_name: str  # Human-readable name
    stage: AttackStage  # Attack stage
    confidence: str  # low, medium, high
    command: str  # The command that triggered this
    description: str  # What was detected
    timestamp: str = field(
        default_factory=lambda: (
            datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        )
    )

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "stage": self.stage.value,
            "confidence": self.confidence,
            "command": self.command,
            "description": self.description,
            "timestamp": self.timestamp,
        }


@dataclass
class SessionTTPState:
    """Tracks TTP state across a session."""

    commands_history: List[str] = field(default_factory=list)
    indicators: List[TTPIndicator] = field(default_factory=list)
    stages_seen: Set[str] = field(default_factory=set)
    current_stage: AttackStage = AttackStage.UNKNOWN

    # Track specific activities for pattern detection
    recon_commands: int = 0
    credential_commands: int = 0
    persistence_commands: int = 0
    files_accessed: List[str] = field(default_factory=list)
    hosts_contacted: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "commands_history": self.commands_history,
            "indicators": [i.to_dict() for i in self.indicators],
            "stages_seen": list(self.stages_seen),
            "current_stage": self.current_stage.value,
            "recon_commands": self.recon_commands,
            "credential_commands": self.credential_commands,
            "persistence_commands": self.persistence_commands,
            "files_accessed": self.files_accessed,
            "hosts_contacted": self.hosts_contacted,
        }



def init_ttp_state() -> SessionTTPState:
    """Initialize TTP tracking state for a new session."""
    return SessionTTPState()


def analyze_command(command: str, ttp_state: SessionTTPState) -> List[TTPIndicator]:
    """Analyze a single command for TTP indicators.

    Args:
        command: The command to analyze
        ttp_state: The session's TTP tracking state

    Returns:
        List of detected TTP indicators
    """
    indicators: List[TTPIndicator] = []
    stripped = command.strip()

    if not stripped:
        return indicators

    # Add to command history; cap at 500 entries to prevent unbounded growth
    ttp_state.commands_history.append(stripped)
    if len(ttp_state.commands_history) > 500:
        ttp_state.commands_history = ttp_state.commands_history[-500:]

    # Check single command patterns
    for (
        pattern,
        tech_id,
        tech_name,
        stage,
        confidence,
        description,
    ) in COMPILED_PATTERNS:
        if pattern.search(stripped):
            indicator = TTPIndicator(
                technique_id=tech_id,
                technique_name=tech_name,
                stage=stage,
                confidence=confidence,
                command=stripped,
                description=description,
            )
            indicators.append(indicator)
            ttp_state.stages_seen.add(stage.value)

            # Update stage-specific counters
            if stage == AttackStage.RECONNAISSANCE:
                ttp_state.recon_commands += 1
            elif stage == AttackStage.CREDENTIAL_ACCESS:
                ttp_state.credential_commands += 1
            elif stage == AttackStage.PERSISTENCE:
                ttp_state.persistence_commands += 1

    # Check command chain patterns
    chain_indicators = _check_command_chains(ttp_state)
    indicators.extend(chain_indicators)

    # Store all indicators
    ttp_state.indicators.extend(indicators)

    # Update current stage based on what we've seen
    ttp_state.current_stage = _determine_current_stage(ttp_state)

    return indicators


def _check_command_chains(ttp_state: SessionTTPState) -> List[TTPIndicator]:
    """Check for multi-command attack patterns."""
    indicators: List[TTPIndicator] = []
    history = ttp_state.commands_history

    if len(history) < 2:
        return indicators

    # Check each chain pattern against recent history
    for (
        chain_pattern,
        tech_id,
        tech_name,
        stage,
        confidence,
        description,
    ) in COMMAND_CHAIN_PATTERNS:
        if _matches_chain(history, chain_pattern):
            # Check if we already detected this chain
            chain_key = f"{tech_id}:{tech_name}"
            already_detected = any(
                f"{i.technique_id}:{i.technique_name}" == chain_key
                for i in ttp_state.indicators
            )
            if not already_detected:
                indicator = TTPIndicator(
                    technique_id=tech_id,
                    technique_name=tech_name,
                    stage=stage,
                    confidence=confidence,
                    command=f"[chain: {' -> '.join(chain_pattern)}]",
                    description=description,
                )
                indicators.append(indicator)
                ttp_state.stages_seen.add(stage.value)

    return indicators


def _matches_chain(history: List[str], chain: List[str]) -> bool:
    """Check if command history contains the chain pattern.

    The chain commands don't need to be consecutive, just in order.
    Chain elements that contain explicit regex metacharacters (``.*``, ``|``,
    or ``[``) are matched with ``re.search``; all other patterns use a plain
    case-insensitive substring match to avoid misinterpreting characters like
    ``+`` or ``.`` that appear in real shell commands.
    """
    _REGEX_INDICATORS = (".*", "|", "[")

    chain_idx = 0
    for cmd in history:
        if chain_idx >= len(chain):
            break
        pattern = chain[chain_idx]
        # Only treat as regex if it contains explicit regex metacharacters
        if any(meta in pattern for meta in _REGEX_INDICATORS):
            try:
                matched = bool(re.search(pattern, cmd, re.IGNORECASE))
            except re.error:
                matched = pattern.lower() in cmd.lower()
        else:
            matched = pattern.lower() in cmd.lower()
        if matched:
            chain_idx += 1

    return chain_idx >= len(chain)


def _determine_current_stage(ttp_state: SessionTTPState) -> AttackStage:
    """Determine the current attack stage based on indicators."""
    stages_seen = ttp_state.stages_seen

    # Priority order for determining "current" stage
    stage_priority = [
        AttackStage.IMPACT,
        AttackStage.EXFILTRATION,
        AttackStage.LATERAL_MOVEMENT,
        AttackStage.COLLECTION,
        AttackStage.DEFENSE_EVASION,
        AttackStage.PERSISTENCE,
        AttackStage.EXECUTION,
        AttackStage.PRIVILEGE_ESCALATION,
        AttackStage.CREDENTIAL_ACCESS,
        AttackStage.RECONNAISSANCE,
    ]

    for stage in stage_priority:
        if stage.value in stages_seen:
            return stage

    return AttackStage.UNKNOWN


def get_attack_summary(ttp_state: SessionTTPState) -> Dict[str, Any]:
    """Get a summary of the attack based on TTP state.

    Returns a dictionary with:
    - current_stage: The most advanced attack stage detected
    - stages_seen: List of all attack stages observed
    - technique_count: Number of unique techniques detected
    - risk_level: Overall risk assessment (low/medium/high/critical)
    - key_indicators: Most significant TTP indicators
    """
    # Count unique techniques
    techniques = set(i.technique_id for i in ttp_state.indicators)

    # Determine risk level
    high_confidence_count = sum(
        1 for i in ttp_state.indicators if i.confidence == "high"
    )
    stages_count = len(ttp_state.stages_seen)

    if (
        AttackStage.IMPACT.value in ttp_state.stages_seen
        or AttackStage.EXFILTRATION.value in ttp_state.stages_seen
        or high_confidence_count >= 5
    ):
        risk_level = "critical"
    elif (
        AttackStage.PERSISTENCE.value in ttp_state.stages_seen
        or AttackStage.EXECUTION.value in ttp_state.stages_seen
        or AttackStage.LATERAL_MOVEMENT.value in ttp_state.stages_seen
        or high_confidence_count >= 3
    ):
        risk_level = "high"
    elif stages_count >= 2 or high_confidence_count >= 1:
        risk_level = "medium"
    else:
        risk_level = "low"

    # Get key indicators (high confidence only)
    key_indicators = [
        i.to_dict() for i in ttp_state.indicators if i.confidence == "high"
    ][:10]  # Limit to top 10

    return {
        "current_stage": ttp_state.current_stage.value,
        "stages_seen": list(ttp_state.stages_seen),
        "technique_count": len(techniques),
        "total_indicators": len(ttp_state.indicators),
        "risk_level": risk_level,
        "key_indicators": key_indicators,
        "recon_commands": ttp_state.recon_commands,
        "credential_commands": ttp_state.credential_commands,
        "persistence_commands": ttp_state.persistence_commands,
    }


def is_high_risk_command(command: str) -> bool:
    """Quick check if a command is high-risk without full TTP analysis.

    Useful for immediate threat assessment.
    """
    high_risk_patterns = [
        r"rm\s+-rf\s+/",
        r"cat\s+/etc/shadow",
        r"echo.*authorized_keys",
        r"useradd\b",
        r"chmod\s+[0-7]*4[0-7]{3}",
        r"history\s+-c",
        r"\|.*bash",
        r"wget.*\|.*sh",
        r"curl.*\|.*bash",
        r"nc\s+.*-e",  # Netcat reverse shell
        r"python.*socket",  # Python reverse shell
        r"perl.*socket",  # Perl reverse shell
        r"mkfifo",  # Named pipe (often used for reverse shells)
    ]

    for pattern in high_risk_patterns:
        if re.search(pattern, command, re.IGNORECASE):
            return True

    return False
