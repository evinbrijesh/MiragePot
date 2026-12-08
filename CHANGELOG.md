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

- **Victim-state persistence** (`miragepot/victim_state.py`): victim bash
  history and auth.log accumulate across sessions/restarts under
  `data/victim_state.json` — later attackers see earlier sessions.
- **Deterministic command synthesis** (`miragepot/commands/synthesis.py`):
  instant, hallucination-free answers for file readers (`cat`, `head`,
  `tail`, `grep`, `wc`, `stat`, `file`, pipelines), `ls`, and system-info
  commands (`whoami`, `id`, `uname`, `uptime`, `w`, `who`, `last`,
  `crontab`, `hostnamectl`, etc.) — sub-millisecond, no LLM call.
- **Model evaluation toolkit**: `scripts/model_rubric.py` scores local
  models on a 22-command battery; findings in
  `docs/info/MODEL_EVALUATION.md`.
- **LLM latency options**: `MIRAGEPOT_LLM_NUM_CTX`, `MIRAGEPOT_LLM_KEEP_ALIVE`,
  `MIRAGEPOT_LLM_FUZZY_CACHE`, `MIRAGEPOT_LLM_FAST_MODEL` (opt-in routing).

### Changed
- `SessionData` gains an `enrichment` field (backward-compatible;
  `from_dict` tolerates its absence).
- Session-end path now runs enrichment + SIEM ship before saving logs.
- MITRE ATT&CK coverage expanded to 53 technique IDs, 231 single-command
  patterns + 12 chains (adds T1496 cryptomining, T1046 network discovery,
  T1567 exfil, T1070.004, T1498 DoS).
- Fake filesystem hardened: realistic sha512crypt shadow hashes,
  `/etc/gshadow`, passwd/shadow/group backups, sudoers, motd, `/proc` +
  `/sys` entries, binary sentinels for wtmp/btmp/lastlog/faillog.
- LLM pipeline: placeholder sanitizer, one validation-retry with the
  primary model, temperature default lowered to 0.4.
- Synthesis tier now handles pipelines, `;`/`&&` chains and `>`/`>>`
  redirects (incl. `2>/dev/null`), writing results into the fake FS.
- Code quality: ruff E9/F clean, ~660 style fixes, black-formatted,
  mypy clean (0 errors); CI lint job now enforces ruff + black + mypy.
- Fixed dead code: `/root/passwords.txt` honeytoken file was generated
  but never added to the fake FS; `rm -f` now suppresses missing-file
  errors like real rm.

## [0.1.0] - 2025-09-09

### Added
- AI-driven adaptive SSH honeypot with Ollama Phi-3 integration.
- Three-tier command resolution (filesystem → cache → LLM).
- MITRE ATT&CK technique detection (50 techniques, 211 patterns + 12 chains).
- Honeytoken system, attacker profiling, credential analytics.
- Streamlit dashboard, Docker full stack, Prometheus/Grafana monitoring.
- Session export (text/JSON/HTML), session replay, offline mode.
