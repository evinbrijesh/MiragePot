"""Centralized configuration for MiragePot.

All settings are loaded from environment variables with sensible defaults.
Use a .env file or export variables before running.

Example:
    export MIRAGEPOT_SSH_PORT=2222
    export MIRAGEPOT_LLM_MODEL=phi3
"""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# Try to load .env file if python-dotenv is available
try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass


def _get_env(key: str, default: str) -> str:
    """Get environment variable with fallback."""
    return os.environ.get(key, default)


def _get_env_int(key: str, default: int) -> int:
    """Get environment variable as integer with fallback."""
    try:
        return int(os.environ.get(key, str(default)))
    except ValueError:
        return default


def _get_env_float(key: str, default: float) -> float:
    """Get environment variable as float with fallback."""
    try:
        return float(os.environ.get(key, str(default)))
    except ValueError:
        return default


def _get_env_bool(key: str, default: bool) -> bool:
    """Get environment variable as boolean with fallback."""
    val = os.environ.get(key, "").lower()
    if val in ("true", "1", "yes", "on"):
        return True
    if val in ("false", "0", "no", "off"):
        return False
    return default


# Base paths
PROJECT_ROOT = Path(__file__).resolve().parents[1]
MIRAGEPOT_DIR = Path(__file__).resolve().parent  # Package directory for static assets
DATA_DIR = PROJECT_ROOT / "data"  # Runtime data (logs, profiles, host.key)
LOGS_DIR = DATA_DIR / "logs"


@dataclass
class SSHConfig:
    """SSH honeypot configuration."""

    host: str = field(default_factory=lambda: _get_env("MIRAGEPOT_SSH_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: _get_env_int("MIRAGEPOT_SSH_PORT", 2222))
    host_key_path: Path = field(
        default_factory=lambda: Path(
            _get_env("MIRAGEPOT_HOST_KEY", str(DATA_DIR / "host.key"))
        )
    )
    banner: str = field(
        default_factory=lambda: _get_env(
            "MIRAGEPOT_SSH_BANNER", "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"
        )
    )


@dataclass
class LLMConfig:
    """LLM/Ollama configuration."""

    model: str = field(default_factory=lambda: _get_env("MIRAGEPOT_LLM_MODEL", "phi3"))
    fast_model: str = field(
        default_factory=lambda: _get_env("MIRAGEPOT_LLM_FAST_MODEL", "")
    )
    timeout: float = field(
        default_factory=lambda: _get_env_float("MIRAGEPOT_LLM_TIMEOUT", 30.0)
    )
    temperature: float = field(
        default_factory=lambda: _get_env_float("MIRAGEPOT_LLM_TEMPERATURE", 0.4)
    )
    max_tokens: int = field(
        default_factory=lambda: _get_env_int("MIRAGEPOT_LLM_MAX_TOKENS", 512)
    )
    num_ctx: int = field(
        default_factory=lambda: _get_env_int("MIRAGEPOT_LLM_NUM_CTX", 3072)
    )
    keep_alive: str = field(
        default_factory=lambda: _get_env("MIRAGEPOT_LLM_KEEP_ALIVE", "30m")
    )
    fuzzy_cache_threshold: float = field(
        default_factory=lambda: _get_env_float("MIRAGEPOT_LLM_FUZZY_CACHE", 0.92)
    )
    check_interval: float = field(
        default_factory=lambda: _get_env_float("MIRAGEPOT_LLM_CHECK_INTERVAL", 30.0)
    )


@dataclass
class DashboardConfig:
    """Streamlit dashboard configuration."""

    host: str = field(
        default_factory=lambda: _get_env("MIRAGEPOT_DASHBOARD_HOST", "localhost")
    )
    port: int = field(
        default_factory=lambda: _get_env_int("MIRAGEPOT_DASHBOARD_PORT", 8501)
    )
    refresh_interval: int = field(
        default_factory=lambda: _get_env_int("MIRAGEPOT_DASHBOARD_REFRESH", 5)
    )


@dataclass
class LoggingConfig:
    """Logging configuration."""

    level: str = field(default_factory=lambda: _get_env("MIRAGEPOT_LOG_LEVEL", "INFO"))
    format: str = field(
        default_factory=lambda: _get_env(
            "MIRAGEPOT_LOG_FORMAT",
            "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        )
    )
    file: Optional[Path] = field(
        default_factory=lambda: (
            Path(_get_env("MIRAGEPOT_LOG_FILE", ""))
            if _get_env("MIRAGEPOT_LOG_FILE", "")
            else None
        )
    )


@dataclass
class HoneypotConfig:
    """Fake system configuration for the honeypot."""

    hostname: str = field(
        default_factory=lambda: _get_env("MIRAGEPOT_HOSTNAME", "miragepot")
    )
    os_name: str = field(
        default_factory=lambda: _get_env("MIRAGEPOT_OS_NAME", "Ubuntu")
    )
    os_version: str = field(
        default_factory=lambda: _get_env("MIRAGEPOT_OS_VERSION", "20.04.6 LTS")
    )
    kernel_version: str = field(
        default_factory=lambda: _get_env(
            "MIRAGEPOT_KERNEL_VERSION", "5.15.0-86-generic"
        )
    )


@dataclass
class SecurityConfig:
    """Security and rate limiting configuration."""

    max_connections_per_ip: int = field(
        default_factory=lambda: _get_env_int("MIRAGEPOT_MAX_CONNECTIONS_PER_IP", 3)
    )
    max_total_connections: int = field(
        default_factory=lambda: _get_env_int("MIRAGEPOT_MAX_TOTAL_CONNECTIONS", 50)
    )
    connection_time_window: int = field(
        default_factory=lambda: _get_env_int("MIRAGEPOT_CONNECTION_TIME_WINDOW", 60)
    )
    block_duration: int = field(
        default_factory=lambda: _get_env_int("MIRAGEPOT_BLOCK_DURATION", 300)
    )
    max_session_duration: int = field(
        default_factory=lambda: _get_env_int("MIRAGEPOT_MAX_SESSION_DURATION", 3600)
    )
    log_passwords: bool = field(
        default_factory=lambda: _get_env_bool("MIRAGEPOT_LOG_PASSWORDS", False)
    )


@dataclass
class NotificationConfig:
    """Real-time attack notification configuration."""

    enabled: bool = field(
        default_factory=lambda: _get_env_bool("MIRAGEPOT_NOTIFICATIONS_ENABLED", False)
    )
    discord_webhook_url: str = field(
        default_factory=lambda: _get_env("MIRAGEPOT_DISCORD_WEBHOOK_URL", "")
    )
    telegram_bot_token: str = field(
        default_factory=lambda: _get_env("MIRAGEPOT_TELEGRAM_BOT_TOKEN", "")
    )
    telegram_chat_id: str = field(
        default_factory=lambda: _get_env("MIRAGEPOT_TELEGRAM_CHAT_ID", "")
    )
    min_risk_level: str = field(
        default_factory=lambda: _get_env("MIRAGEPOT_NOTIFY_MIN_RISK", "high")
    )
    notify_session_end: bool = field(
        default_factory=lambda: _get_env_bool("MIRAGEPOT_NOTIFY_SESSION_END", True)
    )
    notify_realtime: bool = field(
        default_factory=lambda: _get_env_bool("MIRAGEPOT_NOTIFY_REALTIME", True)
    )
    notify_honeytokens_access: bool = field(
        default_factory=lambda: _get_env_bool(
            "MIRAGEPOT_NOTIFY_HONEYTOKENS_ACCESS", True
        )
    )
    notify_honeytokens_exfil: bool = field(
        default_factory=lambda: _get_env_bool(
            "MIRAGEPOT_NOTIFY_HONEYTOKENS_EXFIL", True
        )
    )
    notify_include_json: bool = field(
        default_factory=lambda: _get_env_bool("MIRAGEPOT_NOTIFY_INCLUDE_JSON", True)
    )
    notify_include_summary: bool = field(
        default_factory=lambda: _get_env_bool("MIRAGEPOT_NOTIFY_INCLUDE_SUMMARY", True)
    )
    notify_rate_limit: int = field(
        default_factory=lambda: _get_env_int("MIRAGEPOT_NOTIFY_RATE_LIMIT", 10)
    )


@dataclass
class EnrichmentConfig:
    """Attacker IP enrichment configuration (GeoIP + reputation)."""

    enabled: bool = field(
        default_factory=lambda: _get_env_bool("MIRAGEPOT_ENRICHMENT_ENABLED", False)
    )
    geoip_enabled: bool = field(
        default_factory=lambda: _get_env_bool("MIRAGEPOT_ENRICHMENT_GEOIP", True)
    )
    geoip_db_path: Optional[Path] = field(
        default_factory=lambda: (
            Path(_get_env("MIRAGEPOT_GEOIP_DB", ""))
            if _get_env("MIRAGEPOT_GEOIP_DB", "")
            else None
        )
    )
    geoip_timeout: float = field(
        default_factory=lambda: _get_env_float("MIRAGEPOT_ENRICHMENT_TIMEOUT", 3.0)
    )
    reputation_feeds: str = field(
        default_factory=lambda: _get_env("MIRAGEPOT_REPUTATION_FEEDS", "")
    )
    cache_ttl_days: int = field(
        default_factory=lambda: _get_env_int("MIRAGEPOT_ENRICHMENT_CACHE_TTL", 7)
    )


@dataclass
class SIEMConfig:
    """SIEM/syslog export configuration."""

    enabled: bool = field(
        default_factory=lambda: _get_env_bool("MIRAGEPOT_SIEM_ENABLED", False)
    )
    syslog_host: str = field(
        default_factory=lambda: _get_env("MIRAGEPOT_SIEM_SYSLOG_HOST", "")
    )
    syslog_port: int = field(
        default_factory=lambda: _get_env_int("MIRAGEPOT_SIEM_SYSLOG_PORT", 514)
    )
    format: str = field(
        default_factory=lambda: _get_env("MIRAGEPOT_SIEM_FORMAT", "cef")
    )


@dataclass
class Config:
    """Main configuration container."""

    ssh: SSHConfig = field(default_factory=SSHConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    dashboard: DashboardConfig = field(default_factory=DashboardConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    honeypot: HoneypotConfig = field(default_factory=HoneypotConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    notifications: NotificationConfig = field(default_factory=NotificationConfig)
    enrichment: EnrichmentConfig = field(default_factory=EnrichmentConfig)
    siem: SIEMConfig = field(default_factory=SIEMConfig)

    # Paths
    project_root: Path = PROJECT_ROOT
    data_dir: Path = DATA_DIR
    logs_dir: Path = LOGS_DIR
    cache_path: Path = field(default_factory=lambda: MIRAGEPOT_DIR / "cache.json")
    system_prompt_path: Path = field(
        default_factory=lambda: MIRAGEPOT_DIR / "system_prompt.txt"
    )


# Global configuration instance
_config: Optional[Config] = None
_config_lock: threading.Lock = threading.Lock()


def get_config() -> Config:
    """Get the global configuration instance (thread-safe).

    Creates a new instance if one doesn't exist.
    Configuration is loaded from environment variables.
    """
    global _config
    if _config is None:
        with _config_lock:
            # Double-checked locking: re-check inside the lock to avoid a
            # race where two threads both see _config as None simultaneously.
            if _config is None:
                _config = Config()
    return _config


def reload_config() -> Config:
    """Force reload of configuration from environment.

    Useful for testing or dynamic reconfiguration.
    Acquires _config_lock so that concurrent callers and get_config()
    see a consistent view of the global instance.
    """
    global _config
    with _config_lock:
        _config = Config()
        return _config


# Convenience exports
def get_ssh_config() -> SSHConfig:
    """Get SSH configuration."""
    return get_config().ssh


def get_llm_config() -> LLMConfig:
    """Get LLM configuration."""
    return get_config().llm


def get_dashboard_config() -> DashboardConfig:
    """Get dashboard configuration."""
    return get_config().dashboard


def get_logging_config() -> LoggingConfig:
    """Get logging configuration."""
    return get_config().logging


def get_honeypot_config() -> HoneypotConfig:
    """Get honeypot system configuration."""
    return get_config().honeypot


def get_security_config() -> SecurityConfig:
    """Get security configuration."""
    return get_config().security
