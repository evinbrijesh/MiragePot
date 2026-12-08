# Changelog

All notable changes to MiragePot are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **SIEM export** (`miragepot/siem_export.py`): ship session logs to any
  syslog/CEF receiver. Formats: CEF, syslog, JSON events. Configure via
  `MIRAGEPOT_SIEM_*` env vars. See `docs/info/SIEM_INTEGRATION.md`.
- **Session enrichment** (`miragepot/enrichment.py`): GeoIP + IP reputation
  lookup at session end (ip-api.com default, optional MaxMind DB and
  abuse.ch-style feeds). Fields merged into `SessionData.enrichment`.
- **Actor correlation** (`miragepot/actor_correlation.py`): clusters
  sessions into likely-same-operator actors using IP overlap, credential
  reuse, and SSH client + command similarity. CLI: `miragepot actors
  list|export`. Dashboard page: "Actor Correlation".
- **IOC export** (`miragepot/ioc_export.py`): extracts attacker IPs,
  credentials, commands, URLs, and file hashes into MISP JSON or CSV.
  CLI: `miragepot ioc export [-f misp|csv]`. See `docs/info/IOC_EXPORT.md`.
- **New session export formats**: `miragepot sessions export <id> -f
  cef|syslog|json-events`.
- **Evasion testing toolkit**: `scripts/evasion_test.py` fingerprints
  the honeypot vs a real SSH baseline (banner, auth, timing, strings,
  realism). See `docs/info/EVASION_TESTING.md`.
- **Docs**: `DEPLOYMENT_VPS.md` (hardened runbook), `SIEM_INTEGRATION.md`,
  `IOC_EXPORT.md`, `EVASION_TESTING.md`, `BUS_FACTOR.md`.

### Changed
- `SessionData` gains an `enrichment` field (backward-compatible;
  `from_dict` tolerates its absence).
- Session-end path now runs enrichment + SIEM ship before saving logs.

## [0.1.0] - 2025-09-09

### Added
- AI-driven adaptive SSH honeypot with Ollama Phi-3 integration.
- Three-tier command resolution (filesystem → cache → LLM).
- MITRE ATT&CK technique detection (50 techniques, 211 patterns + 12 chains).
- Honeytoken system, attacker profiling, credential analytics.
- Streamlit dashboard, Docker full stack, Prometheus/Grafana monitoring.
- Session export (text/JSON/HTML), session replay, offline mode.
