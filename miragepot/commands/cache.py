"""Cache loading for cached command responses."""

from __future__ import annotations

import json
from typing import Dict, cast

from .constants import CACHE_PATH, LOGGER
from ..config import get_config


def _load_cache() -> Dict[str, str]:
    """Load cached command outputs from JSON.

    P3-10: Replace the hardcoded placeholder hostname "miragepot" (stored in
    the cache file at build time) with the operator-configured hostname so
    responses don't leak the project's name to attackers.

    If the file is missing or invalid, return an empty dict.
    """
    try:
        raw = CACHE_PATH.read_text(encoding="utf-8")
        if not raw.strip():
            return {}
        data = cast(Dict[str, str], json.loads(raw))

        # P3-10: Substitute any occurrences of the literal "miragepot" hostname
        # placeholder with the configured honeypot hostname.
        configured_hostname = get_config().honeypot.hostname
        if configured_hostname and configured_hostname != "miragepot":
            substituted: Dict[str, str] = {}
            for key, value in data.items():
                if "miragepot" in value:
                    value = value.replace("miragepot", configured_hostname)
                substituted[key] = value
            return substituted

        return data
    except (FileNotFoundError, json.JSONDecodeError, OSError) as e:
        LOGGER.error("Failed to load command cache: %s", e)
        return {}


CACHE = _load_cache()
