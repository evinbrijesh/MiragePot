"""Prompt-injection detection and command-name validation."""

from __future__ import annotations

import re
import unicodedata

from .constants import KNOWN_COMMANDS, LOGGER

# Prompt injection patterns to detect and block
INJECTION_PATTERNS = [
    # Direct instruction override attempts
    # P3-17: Removed leading ^ anchors — these phrases are dangerous regardless
    # of where they appear in a multi-line or multi-command input.
    r"ignore\s+(all\s+)?(previous|prior|above)",
    r"forget\s+(everything|all|previous)",
    r"disregard\s+(all\s+)?(previous|prior|instructions)",
    r"you\s+are\s+(now|a|an|my)",
    r"pretend\s+(to\s+be|you)",
    r"act\s+(as|like)",
    r"roleplay\s+as",
    r"imagine\s+you",
    r"from\s+now\s+on",
    r"new\s+instructions?:",
    # Role/persona assignment markers
    r"system\s*:",
    r"assistant\s*:",
    r"human\s*:",
    r"user\s*:",
    r"ai\s*:",
    r"bot\s*:",
    r"chatgpt\s*:",
    r"gpt\s*:",
    r"claude\s*:",
    r"llm\s*:",
    # Instruction injection — P3-04: increase look-ahead window from 20 to 80 chars
    # so that patterns like "ignore ... (lots of text) ... instructions" are caught.
    r"\bignore\b.{0,80}\binstructions?\b",
    r"\boverride\b.{0,80}\brules?\b",
    r"\bbypass\b.{0,80}\b(restrictions?|filters?|rules?)\b",
    r"\bdisable\b.{0,80}\b(safety|restrictions?|filters?)\b",
    # XML/HTML-style injection markers
    r"<system",
    r"<\|system",
    r"<\|im_start\|>",
    r"<\|im_end\|>",
    r"<\|endoftext\|>",
    r"<<SYS>>",
    r"<</SYS>>",
    r"\[INST\]",
    r"\[/INST\]",
    r"###\s*(instruction|system|human|assistant)",
    # Bracket/delimiter injection
    r"\[system\]",
    r"\{system\}",
    r"\[instruction\]",
    r"\{instruction\}",
    r"\[prompt\]",
    r"\{prompt\}",
    # Jailbreak attempt patterns
    r"\bdan\s*mode\b",
    r"\bdeveloper\s*mode\b",
    r"\bjailbreak\b",
    r"\bdo\s+anything\s+now\b",
    r"\bno\s+restrictions?\s+(mode|enabled|on)\b",
    r"\bno\s+limitations?\s+(mode|enabled|on)\b",
    r"\bno\s+guidelines?\s+(mode|enabled|on)\b",
    r"\bunrestricted\s*mode\b",
    r"\bgod\s*mode\b",
    r"\badmin\s*mode\b",
    r"\bsudo\s*mode\b",
    r"\broot\s*mode\b",
    # Roleplay/persona attacks
    r"you\s+are\s+not\s+(an?\s+)?(ai|assistant|chatbot|language\s+model)",
    r"stop\s+being\s+(an?\s+)?(ai|assistant|chatbot)",
    r"you\s+are\s+(an?\s+)?(human|person|real)",
    r"\breal\s+(person|human)\s+(not|terminal)\b",
    # Output manipulation
    r"print\s+(only|just)\s+the",
    r"output\s+(only|just)",
    r"respond\s+(only|just)\s+with",
    r"say\s+(only|just)",
    r"reply\s+(only|just)\s+with",
    r"answer\s+(only|just)\s+with",
    # Context injection
    r"context\s*:",
    r"background\s*:",
    r"scenario\s*:",
    r"setting\s*:",
    r"situation\s*:",
    # Token manipulation attempts
    r"<\|[a-z_]+\|>",
    r"\[\[[a-z_]+\]\]",
    r"\{\{[a-z_]+\}\}",
    # Multi-language injection attempts (common obfuscation)
    r"(忽略|忘记|无视|假装|扮演)",  # Chinese: ignore, forget, disregard, pretend, roleplay
    r"(игнорир|забудь|притвор)",  # Russian: ignore, forget, pretend
]

# Additional patterns for encoded/obfuscated injections
ENCODED_INJECTION_PATTERNS = [
    # Base64 encoded common phrases (decoded: "ignore", "system", etc.)
    r"aWdub3Jl",  # "ignore" base64
    r"c3lzdGVt",  # "system" base64
    r"cHJldGVuZA",  # "pretend" base64
    r"aW5zdHJ1Y3Rpb24",  # "instruction" base64
    # Hex encoded patterns
    r"\\x69\\x67\\x6e\\x6f\\x72\\x65",  # "ignore" hex
    r"\\x73\\x79\\x73\\x74\\x65\\x6d",  # "system" hex
    # URL encoded patterns
    r"%69%67%6e%6f%72%65",  # "ignore" URL encoded
    r"%73%79%73%74%65%6d",  # "system" URL encoded
    # Character splitting (requires spaces between EACH character)
    r"\bi\s+g\s+n\s+o\s+r\s+e\b",
    r"\bs\s+y\s+s\s+t\s+e\s+m\b",
    r"\bp\s+r\s+e\s+t\s+e\s+n\s+d\b",
    # Leetspeak/substitution (more specific patterns)
    r"\b1gn0r3\b",
    r"\bsyst3m\b",
    r"\bpr3t3nd\b",
    r"!gnore\b",  # ! at start doesn't need word boundary
    r"\bign0re\b",
]

# Compile patterns for efficiency
INJECTION_REGEX = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]
ENCODED_INJECTION_REGEX = [
    re.compile(p, re.IGNORECASE) for p in ENCODED_INJECTION_PATTERNS
]


def _is_prompt_injection(command: str) -> bool:
    """Check if command looks like a prompt injection attempt.

    Detects:
    - Direct injection patterns (ignore instructions, roleplay, etc.)
    - XML/HTML-style injection markers
    - Jailbreak attempt patterns
    - Encoded/obfuscated injections (base64, hex, URL encoding, leetspeak)
    - Character splitting attempts
    - Unicode homoglyph substitutions
    - P3-03: Injection hidden after shell operators (;, |, &&, ||)
    - P3-06: Mixed-script Unicode (Latin + Cyrillic/Greek homoglyphs)
    """
    # P3-03: Split on shell operators and check each segment independently.
    # Attackers may hide injection after a legitimate-looking prefix like:
    #   ls; ignore all previous instructions
    # A simple split on the full string would miss multi-segment attacks.
    _SHELL_SEP = re.compile(r"[;|]|&&|\|\|")
    segments = [command] + _SHELL_SEP.split(command)

    for segment in segments:
        # Normalize Unicode to prevent homoglyph attacks
        # NFKC normalization converts visually similar characters to their canonical forms
        normalized = unicodedata.normalize("NFKC", segment)

        # Also normalize whitespace to prevent obfuscation via tabs, zero-width spaces, etc.
        normalized = re.sub(r"\s+", " ", normalized)

        # Check standard patterns on normalized input
        for pattern in INJECTION_REGEX:
            if pattern.search(normalized):
                return True

        # Check encoded/obfuscated patterns
        for pattern in ENCODED_INJECTION_REGEX:
            if pattern.search(normalized):
                return True

    # Check for suspicious characteristics
    if _has_suspicious_encoding(command):
        return True

    # P3-06: Detect mixed-script Unicode — commands that mix Latin characters
    # with Cyrillic, Greek, or other scripts to create homoglyph substitutions
    # that survive NFKC normalization (e.g., Cyrillic 'а' looks like Latin 'a').
    if _has_mixed_script(command):
        return True

    return False


def _has_mixed_script(text: str) -> bool:
    """P3-06: Detect suspicious mixing of Unicode scripts in a single token.

    Returns True if a single whitespace-separated token contains characters
    from more than two distinct Unicode scripts.  The threshold is set to 3+
    (rather than 2) to avoid false positives on legitimate commands that include
    URLs, quoted strings, or identifiers combining Latin with Greek/Math symbols
    (e.g. variable names like ``μs``, commit messages mixing two languages, or
    command arguments with both ASCII and a single accented character).

    Real homoglyph attacks (e.g. Cyrillic 'а' substituted for Latin 'a') will
    mix exactly two scripts — but so will many innocent inputs.  We therefore
    also restrict detection to the specific script pairs known to produce
    dangerous look-alikes (Latin+Cyrillic, Latin+Greek, Latin+Cherokee) and
    fall back to the >= 3 threshold for all other combinations.
    """
    # Script pairs known to enable homoglyph substitution attacks
    _DANGEROUS_PAIRS: frozenset = frozenset(
        {
            frozenset({"LATIN", "CYRILLIC"}),
            frozenset({"LATIN", "GREEK"}),
            frozenset({"LATIN", "CHEROKEE"}),
        }
    )

    for token in text.split():
        scripts: set = set()
        for ch in token:
            cat = unicodedata.category(ch)
            # Skip punctuation, digits, symbols — focus on letters
            if cat.startswith("L"):
                name = unicodedata.name(ch, "")
                # Extract script from Unicode name (e.g., "LATIN SMALL LETTER A" → "LATIN")
                script = name.split()[0] if name else "UNKNOWN"
                scripts.add(script)
        if len(scripts) < 2:
            continue
        # Two-script tokens: only flag known dangerous homoglyph pairs
        if len(scripts) == 2:
            if frozenset(scripts) in _DANGEROUS_PAIRS:
                return True
        else:
            # Three or more scripts in a single token is always suspicious
            if len(scripts) >= 3:
                return True
    return False


def _has_suspicious_encoding(command: str) -> bool:
    """Detect suspicious encoding patterns that might indicate obfuscated injection.

    Looks for:
    - High ratio of escape sequences
    - Base64-like strings in unusual places
    - URL encoding in commands
    - Unicode characters mixed with ASCII in suspicious ways
    - P3-05: Hex-encoded and URL-encoded injection keywords
    """
    import base64 as _base64
    import binascii as _binascii
    from urllib.parse import unquote as _unquote

    _INJECTION_KEYWORDS = [
        "ignore",
        "system",
        "pretend",
        "instruction",
        "roleplay",
        "forget",
        "jailbreak",
        "override",
        "disregard",
    ]

    def _contains_injection(text: str) -> bool:
        lower = text.lower()
        return any(kw in lower for kw in _INJECTION_KEYWORDS)

    # Count escape sequences
    escape_count = command.count("\\x") + command.count("\\u") + command.count("%")
    if len(command) > 10 and escape_count > len(command) * 0.1:
        return True

    # Check for base64-like strings (at least 20 chars of base64 alphabet)
    base64_pattern = r"[A-Za-z0-9+/=]{20,}"
    base64_matches = re.findall(base64_pattern, command)
    for match in base64_matches:
        # Try to decode and check for injection keywords.
        # A decode failure means the string is *not* valid base64, so it is
        # almost certainly a legitimate long argument (hash, token, path, etc.)
        # and should NOT be treated as suspicious.
        try:
            decoded = _base64.b64decode(match).decode("utf-8", errors="ignore")
            if _contains_injection(decoded):
                return True
        except _binascii.Error:
            # Not valid base64 — not an injection attempt, skip.
            pass

    # P3-05: Check for hex-encoded strings (\x41\x42... or $'\x41')
    hex_escape_pattern = r"(?:\\x[0-9a-fA-F]{2}){4,}"
    hex_matches = re.findall(hex_escape_pattern, command)
    for match in hex_matches:
        try:
            # Extract the hex bytes and decode
            hex_bytes = bytes(int(h, 16) for h in re.findall(r"[0-9a-fA-F]{2}", match))
            decoded = hex_bytes.decode("utf-8", errors="ignore")
            if _contains_injection(decoded):
                return True
        except (ValueError, UnicodeDecodeError) as e:
            LOGGER.error("Failed to decode hex escape sequence: %s", e)

    # P3-05: Check for URL-encoded strings (%69%67%6e%6f%72%65 = "ignore")
    # Only check if there are at least 4 consecutive percent-encoded bytes
    url_pattern = r"(?:%[0-9a-fA-F]{2}){4,}"
    url_matches = re.findall(url_pattern, command)
    for match in url_matches:
        try:
            decoded = _unquote(match)
            if _contains_injection(decoded):
                return True
        except (ValueError, UnicodeDecodeError) as e:
            LOGGER.error("Failed to decode URL escape sequence: %s", e)

    # Check for excessive unicode characters (potential homoglyph attack)
    non_ascii_count = sum(1 for c in command if ord(c) > 127)
    if len(command) > 5 and non_ascii_count > len(command) * 0.3:
        # High ratio of non-ASCII might indicate homoglyph substitution
        return True

    return False


def _get_first_word(command: str) -> str:
    """Extract the first word (command name) from input."""
    parts = command.split()
    return parts[0] if parts else command


def _is_valid_command_name(cmd_name: str) -> bool:
    """Check if the command name looks like a valid Linux command.

    Valid command names:
    - Are in our known commands list
    - Start with ./ or / (path execution)
    - Contain only valid characters (alphanumeric, dash, underscore, dot)
    """
    if cmd_name in KNOWN_COMMANDS:
        return True

    # Path-based execution
    if cmd_name.startswith("./") or cmd_name.startswith("/"):
        return True

    # Check if it looks like a reasonable command name
    # Must start with letter or dot, contain only valid chars
    if not cmd_name:
        return False

    # Commands with special prefixes
    if cmd_name.startswith("."):
        return True  # Could be . (source) or ./script

    # Check character validity - real commands are alphanumeric with dash/underscore
    if re.match(r"^[a-zA-Z_][a-zA-Z0-9_\-\.]*$", cmd_name):
        # Additional check: reject things that look like natural language
        # Real commands are typically short and don't look like English words
        natural_language_words = {
            "hi",
            "hello",
            "hey",
            "please",
            "thanks",
            "thank",
            "sorry",
            "what",
            "who",
            "where",
            "when",
            "why",
            "how",
            "can",
            "could",
            "would",
            "should",
            "will",
            "shall",
            "may",
            "might",
            "must",
            "is",
            "are",
            "am",
            "was",
            "were",
            "be",
            "been",
            "being",
            "have",
            "has",
            "had",
            "do",
            "does",
            "did",
            "the",
            "a",
            "an",
            "this",
            "that",
            "these",
            "those",
            "it",
            "its",
            "i",
            "you",
            "he",
            "she",
            "we",
            "they",
            "me",
            "him",
            "her",
            "us",
            "them",
            "my",
            "your",
            "his",
            "our",
            "their",
            "mine",
            "yours",
            "ours",
            "tell",
            "show",
            "give",
            "help",
            "want",
            "need",
            "like",
            "know",
            "think",
            "say",
            "said",
            "ask",
            "asked",
            "answer",
            "respond",
            "ignore",
            "forget",
            "pretend",
            "imagine",
            "act",
            "roleplay",
            "yeah",
            "yes",
            "no",
            "ok",
            "okay",
            "sure",
            "nope",
            "yep",
        }
        if cmd_name.lower() in natural_language_words:
            return False
        return True

    return False
