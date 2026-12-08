# Configuration Reference

MiragePot can be configured through environment variables or a `.env` file. This document describes all available configuration options.

## Configuration Methods

### 1. Environment Variables

Set variables directly in your shell:

```bash
export MIRAGEPOT_SSH_PORT=2222
export MIRAGEPOT_LLM_MODEL=phi3
miragepot
```

### 2. Environment File (.env)

Create a `.env` file in the project root:

```bash
cp .env.example .env
# Edit .env with your settings
```

### 3. Command Line Arguments

Some settings can be overridden via CLI:

```bash
miragepot --port 2222 --host 0.0.0.0 --log-level DEBUG
```

**Priority**: CLI > Environment Variables > Defaults

## Configuration Options

### SSH Server

| Variable | Default | Description |
|----------|---------|-------------|
| `MIRAGEPOT_SSH_HOST` | `0.0.0.0` | Address to bind the SSH server |
| `MIRAGEPOT_SSH_PORT` | `2222` | Port for SSH connections |
| `MIRAGEPOT_HOST_KEY` | `./data/host.key` | Path to SSH host key file |
| `MIRAGEPOT_SSH_BANNER` | `SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5` | SSH version banner |

**Examples:**

```bash
# Listen on all interfaces, port 2222
MIRAGEPOT_SSH_HOST=0.0.0.0
MIRAGEPOT_SSH_PORT=2222

# Listen only on localhost for testing
MIRAGEPOT_SSH_HOST=127.0.0.1
MIRAGEPOT_SSH_PORT=2222

# Production on standard port (requires root)
MIRAGEPOT_SSH_PORT=22
```

### LLM/Ollama

| Variable | Default | Description |
|----------|---------|-------------|
| `MIRAGEPOT_LLM_MODEL` | `phi3` | Ollama model to use |
| `MIRAGEPOT_LLM_TIMEOUT` | `30.0` | Request timeout (seconds) |
| `MIRAGEPOT_LLM_TEMPERATURE` | `0.4` | Response randomness (0.0-1.0) |
| `MIRAGEPOT_LLM_MAX_TOKENS` | `512` | Maximum response length |
| `MIRAGEPOT_LLM_CHECK_INTERVAL` | `30.0` | Connection check interval (seconds) |

**Model Recommendations:**

| Model | Size | Speed | Quality | Best For |
|-------|------|-------|---------|----------|
| `phi3` | ~2GB | Fast | Good | Default, balanced |
| `llama2` | ~4GB | Medium | Better | Higher quality responses |
| `mistral` | ~4GB | Medium | Good | Alternative to llama2 |
| `codellama` | ~4GB | Medium | Good | Code/technical commands |

**Examples:**

```bash
# Use Phi-3 (default, recommended)
MIRAGEPOT_LLM_MODEL=phi3

# Use Llama 2 for better quality
MIRAGEPOT_LLM_MODEL=llama2

# Lower temperature for more consistent responses
MIRAGEPOT_LLM_TEMPERATURE=0.3

# Higher temperature for more varied responses
MIRAGEPOT_LLM_TEMPERATURE=0.9
```

### Dashboard

| Variable | Default | Description |
|----------|---------|-------------|
| `MIRAGEPOT_DASHBOARD_HOST` | `localhost` | Dashboard bind address |
| `MIRAGEPOT_DASHBOARD_PORT` | `8501` | Dashboard port |
| `MIRAGEPOT_DASHBOARD_REFRESH` | `5` | Auto-refresh interval (seconds) |
| `MIRAGEPOT_DASHBOARD_PASSWORD` | (required) | Required password to protect dashboard access (dashboard refuses to start if unset) |

**Examples:**

```bash
# Default (local only)
MIRAGEPOT_DASHBOARD_HOST=localhost
MIRAGEPOT_DASHBOARD_PORT=8501

# Accessible from network with password protection
MIRAGEPOT_DASHBOARD_HOST=0.0.0.0
MIRAGEPOT_DASHBOARD_PORT=8080
MIRAGEPOT_DASHBOARD_PASSWORD=my-secret-password
```

### Logging

| Variable | Default | Description |
|----------|---------|-------------|
| `MIRAGEPOT_LOG_LEVEL` | `INFO` | Log verbosity level |
| `MIRAGEPOT_LOG_FORMAT` | See below | Python logging format |
| `MIRAGEPOT_LOG_FILE` | (none) | Optional log file path |

**Log Levels:**
- `DEBUG` - Detailed debugging information
- `INFO` - General operational messages
- `WARNING` - Warning messages
- `ERROR` - Error messages only
- `CRITICAL` - Critical errors only

**Default Format:**
```
%(asctime)s - %(name)s - %(levelname)s - %(message)s
```

**Examples:**

```bash
# Debug mode for troubleshooting
MIRAGEPOT_LOG_LEVEL=DEBUG

# Log to file
MIRAGEPOT_LOG_FILE=./data/logs/miragepot.log

# Custom format
MIRAGEPOT_LOG_FORMAT="[%(levelname)s] %(message)s"
```

### Honeypot Identity

| Variable | Default | Description |
|----------|---------|-------------|
| `MIRAGEPOT_HOSTNAME` | `miragepot` | Fake hostname |
| `MIRAGEPOT_OS_NAME` | `Ubuntu` | Fake OS name |
| `MIRAGEPOT_OS_VERSION` | `20.04.6 LTS` | Fake OS version |
| `MIRAGEPOT_KERNEL_VERSION` | `5.15.0-86-generic` | Fake kernel version |

**Examples:**

```bash
# Appear as a web server
MIRAGEPOT_HOSTNAME=webserver01

# Appear as CentOS
MIRAGEPOT_OS_NAME=CentOS
MIRAGEPOT_OS_VERSION=7.9.2009
MIRAGEPOT_KERNEL_VERSION=3.10.0-1160.el7.x86_64
```

### Security & Rate Limiting

| Variable | Default | Description |
|----------|---------|-------------|
| `MIRAGEPOT_MAX_CONNECTIONS_PER_IP` | `3` | Maximum concurrent connections per IP |
| `MIRAGEPOT_MAX_TOTAL_CONNECTIONS` | `50` | Maximum total concurrent connections |
| `MIRAGEPOT_CONNECTION_TIME_WINDOW` | `60` | Time window for connection tracking (seconds) |
| `MIRAGEPOT_BLOCK_DURATION` | `300` | Block duration for abusive IPs (seconds) |
| `MIRAGEPOT_MAX_SESSION_DURATION` | `3600` | Maximum session duration (seconds, 0=unlimited) |
| `MIRAGEPOT_LOG_PASSWORDS` | `false` | Log passwords to console (true/false) |

**Examples:**

```bash
# Stricter rate limiting
MIRAGEPOT_MAX_CONNECTIONS_PER_IP=1
MIRAGEPOT_MAX_TOTAL_CONNECTIONS=20
MIRAGEPOT_BLOCK_DURATION=600

# Relaxed settings for testing
MIRAGEPOT_MAX_CONNECTIONS_PER_IP=10
MIRAGEPOT_MAX_SESSION_DURATION=7200

# Enable password logging (use with caution)
MIRAGEPOT_LOG_PASSWORDS=true
```

### Notifications

| Variable | Default | Description |
|----------|---------|-------------|
| `MIRAGEPOT_NOTIFICATIONS_ENABLED` | `false` | Master switch for notifications |
| `MIRAGEPOT_DISCORD_WEBHOOK_URL` | (empty) | Discord webhook URL for alerts |
| `MIRAGEPOT_TELEGRAM_BOT_TOKEN` | (empty) | Telegram bot token (config only; sender not yet implemented) |
| `MIRAGEPOT_TELEGRAM_CHAT_ID` | (empty) | Telegram chat/channel ID |
| `MIRAGEPOT_NOTIFY_MIN_RISK` | `high` | Minimum risk level to notify (`low`, `medium`, `high`, `critical`) |
| `MIRAGEPOT_NOTIFY_SESSION_END` | `true` | Send session-end summary notifications |
| `MIRAGEPOT_NOTIFY_REALTIME` | `true` | Send real-time high-risk event alerts |
| `MIRAGEPOT_NOTIFY_HONEYTOKENS_ACCESS` | `true` | Alert on honeytoken file access |
| `MIRAGEPOT_NOTIFY_HONEYTOKENS_EXFIL` | `true` | Alert on honeytoken exfiltration attempts |
| `MIRAGEPOT_NOTIFY_INCLUDE_JSON` | `true` | Attach session JSON to notifications |
| `MIRAGEPOT_NOTIFY_INCLUDE_SUMMARY` | `true` | Include text summary in notifications |
| `MIRAGEPOT_NOTIFY_RATE_LIMIT` | `10` | Max notifications per minute |

**Examples:**

```bash
# Enable Discord notifications for high-risk events only
MIRAGEPOT_NOTIFICATIONS_ENABLED=true
MIRAGEPOT_DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/YOUR/WEBHOOK/HERE
MIRAGEPOT_NOTIFY_MIN_RISK=high
```

See `docs/info/NOTIFICATIONS.md` for the full setup guide.

## Sample Configurations

### Development Setup

```bash
# .env for development
MIRAGEPOT_SSH_HOST=127.0.0.1
MIRAGEPOT_SSH_PORT=2222
MIRAGEPOT_LOG_LEVEL=DEBUG
MIRAGEPOT_LLM_MODEL=phi3
```

### Production Setup

```bash
# .env for production
MIRAGEPOT_SSH_HOST=0.0.0.0
MIRAGEPOT_SSH_PORT=22
MIRAGEPOT_LOG_LEVEL=INFO
MIRAGEPOT_LOG_FILE=/var/log/miragepot/honeypot.log
MIRAGEPOT_LLM_MODEL=phi3
MIRAGEPOT_LLM_TEMPERATURE=0.5
```

### High-Interaction Setup

```bash
# .env for detailed logging and slower responses
MIRAGEPOT_SSH_HOST=0.0.0.0
MIRAGEPOT_SSH_PORT=2222
MIRAGEPOT_LOG_LEVEL=DEBUG
MIRAGEPOT_LLM_MODEL=llama2
MIRAGEPOT_LLM_TEMPERATURE=0.8
MIRAGEPOT_LLM_TIMEOUT=60.0
```

## Programmatic Access

You can also access configuration in Python:

```python
from miragepot.config import get_config

config = get_config()

# Access settings
print(config.ssh.port)        # 2222
print(config.llm.model)       # "phi3"
print(config.logging.level)   # "INFO"

# Reload configuration
from miragepot.config import reload_config
config = reload_config()
```

## See Also

- [INSTALL.md](../INSTALL.md) - Installation guide
- [USAGE.md](../USAGE.md) - Usage guide
- `.env.example` (project root) - Example configuration file

## Enrichment & SIEM (added 2026-09)

| Variable | Default | Description |
|---|---|---|
| `MIRAGEPOT_ENRICHMENT_ENABLED` | `false` | Enable GeoIP/reputation enrichment at session end |
| `MIRAGEPOT_ENRICHMENT_GEOIP` | `true` | Use ip-api.com (or `MIRAGEPOT_GEOIP_DB` MaxMind) |
| `MIRAGEPOT_GEOIP_DB` | — | Path to GeoLite2-City.mmdb (optional, offline) |
| `MIRAGEPOT_REPUTATION_FEEDS` | — | Comma-separated feed URLs (JSON IP lists) |
| `MIRAGEPOT_ENRICHMENT_CACHE_TTL` | `3600` | Enrichment cache TTL in seconds |
| `MIRAGEPOT_SIEM_ENABLED` | `false` | Ship session events to a syslog receiver |
| `MIRAGEPOT_SIEM_SYSLOG_HOST` | — | SIEM/syslog collector host |
| `MIRAGEPOT_SIEM_SYSLOG_PORT` | `514` | Collector port (UDP default) |
| `MIRAGEPOT_SIEM_FORMAT` | `cef` | `cef`, `syslog`, or `json-events` |

CLI additions: `miragepot sessions export <id> -f cef|syslog|json-events`,
`miragepot actors list|export`, `miragepot ioc export [-f misp|csv]`.
Dashboard gains an "Actor Correlation" page.

### LLM latency tuning (added 2026-09)

| Variable | Default | Description |
|---|---|---|
| `MIRAGEPOT_LLM_NUM_CTX` | `3072` | Ollama context window; smaller = faster prefill |
| `MIRAGEPOT_LLM_KEEP_ALIVE` | `30m` | Keep model loaded in VRAM between requests |
| `MIRAGEPOT_LLM_FUZZY_CACHE` | `0.92` | Similarity threshold for reusing cached LLM responses |

Measured on RTX 5050 Laptop (phi3, warm): median ~1.8s per novel LLM
command vs ~5.4s for a 7B model. Cache/fuzzy hits return in <10ms.
| `MIRAGEPOT_LLM_FAST_MODEL` | — (disabled) | Small model for simple commands; e.g. `qwen2.5:0.5b` |
