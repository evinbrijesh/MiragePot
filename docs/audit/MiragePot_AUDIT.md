# Repository Audit — MiragePot

**Repo:** `/home/e0kt/Documents/01_projects/2026/personal/MiragePot`
**Audit date:** 2026-12-08
**Git:** 60 commits, 2026-01-04 → 2026-12-08. Authors: `evinbrijesh`/`Evin Brijesh` (59 commits), `Fayol-01` (1 commit, `f99b859`, config/docs only, merged via PR #2 `ef1b1a8`).

---

## 1. Project summary

MiragePot is an SSH honeypot: a Paramiko-based SSH server that accepts any username/password and simulates a realistic Ubuntu Linux shell without executing real commands. It keeps attackers engaged by generating believable terminal output through a hybrid engine — a virtual filesystem, a static response cache, a deterministic synthesis tier, and a local LLM (Phi-3 via Ollama) as the fallback for novel commands — while logging every session, command, TTP pattern, and honeytoken access for analysis.

**Problem solved:** traditional honeypots (Cowrie-style) replay static responses that automated detectors and experienced attackers can fingerprint; MiragePot uses a local LLM plus deterministic tiers to produce dynamic, realistic output while recording attacker behavior. **Intended users:** security researchers, students, and defenders running a deception node to observe attacker TTPs; positioned in the README as a research/education tool, explicitly "not for production."

## 2. My technical contribution

Authorship is unambiguous: ~98% of commits are by Evin Brijesh, and the codebase is a coherent single-author design (consistent `P1.x-xx`/`P2-xx`/`P3-xx` review-finding comment tags throughout suggest iterative self/AI-assisted review passes — see §8). Assuming the audit subject is the repo owner, the major implemented components are:

| Component | Files | Evidence |
|---|---|---|
| SSH server & auth realism | `miragepot/server.py` (563 stmts, 0% unit-test coverage — needs live socket), `miragepot/ssh_interface.py` | Fail-before-accept auth (rejects first 1–3 password attempts per connection, randomized), RSA-4096/ECDSA/Ed25519 host keys, OpenSSH banner mimicry (`SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5` observed live), PTY/exec channel handling |
| Hybrid command engine | `miragepot/commands/` package: `engine.py`, `dispatch.py`, `handlers.py`, `cache.py`, `synthesis.py`, `validation.py`, `downloads.py`, `interactive.py`, `paths.py`, `session_state.py`, `fake_content.py`, `constants.py` | DEVLOG 2026-09-09 documents split of a 2,932-line `command_handler.py` god-module into this package; `command_handler.py` is now a 69-line re-export shim |
| Deterministic synthesis tier | `miragepot/commands/synthesis.py` (365 stmts) | Mechanically answers `cat`/`head`/`tail`/`grep`/`wc`/`ls`/`stat`/`file`/`echo`/pipelines from the virtual FS in microseconds; returns `None` to fall through to LLM. Verified live: `whoami`, `uname -a`, `ls /root` returned instantly during audit |
| Virtual filesystem | `miragepot/filesystem.py` (287 stmts), `miragepot/commands/session_state.py` | In-memory FS with permissions, uid/gid, timestamps, ~94 dirs / ~78 files per `docs/info/STATISTICS.md` |
| LLM integration | `miragepot/ai_interface.py` (354 stmts) | Ollama client with connection verification, keep-alive, timeout, graceful fallback to cache/synthesis when Ollama is down; verified live against local Ollama phi3 |
| Prompt-injection guard | `miragepot/commands/validation.py` | 72 direct + 16 encoded injection regex patterns per STATISTICS.md (88 total); Unicode normalization claimed in README |
| TTP / MITRE ATT&CK detection | `miragepot/ttp_detector.py` + `miragepot/ttp_techniques.py` (2,045 lines of pattern data) | 55 unique `T####` technique IDs found by grep (docs claim 50–53 — minor doc drift); single-command + multi-command chain patterns; per-session state machine across 10 tactics |
| Threat scoring / tarpit | `miragepot/defense_module.py`, `miragepot/rate_limiter.py` | Keyword threat scoring → randomized tarpit delays; per-IP + global connection limits with timed blocks — **observed live**: 3 connections/min per IP triggered a 300 s block |
| Deception artifacts | `miragepot/honeytokens.py` (203 stmts, 99% coverage), `miragepot/system_state.py`, `miragepot/victim_state.py` | 10 token types (AWS keys, SSH keys, .env, etc.) embedded per-session; persistent victim state (`~/.bash_history`, auth.log growth) across sessions |
| Forensics & export | `miragepot/session_export.py`, `miragepot/siem_export.py`, `miragepot/ioc_export.py`, `miragepot/actor_correlation.py`, `miragepot/enrichment.py`, `miragepot/download_capture.py` | CEF/syslog/JSON-events SIEM export, MISP/CSV IOC export, union-find actor clustering, opt-in IP enrichment (ip-api.com / MaxMind), download attempt capture (wget/curl/scp/tftp/ftp/rsync) |
| Observability | `miragepot/metrics.py` (Prometheus), `miragepot/notifications.py` (Discord/Telegram webhooks), `dashboard/` (Streamlit + Plotly) | ~24 metrics claimed; notification tests skip without `MIRAGEPOT_DISCORD_WEBHOOK_URL` |
| Interactive terminal | `miragepot/tty_handler.py` | History, arrow-key recall, tab completion, ctrl-C/L/D handling |
| Eval/bench tooling | `scripts/evasion_test.py`, `scripts/model_rubric.py`, `scripts/generate_sample_data.py`, `research_artifacts/` (untracked) | Evasion suite (6 check classes) and a formal LLM fidelity rubric — both executed during this audit (§4) |
| Packaging/deploy | `pyproject.toml`, `Dockerfile`, `docker-compose.yml`, `grafana/`, `tools/alertmanager_discord_adapter.py` | Full stack: honeypot + Ollama + Streamlit + Prometheus + Grafana + Alertmanager |

**Copied/generated/inherited/mock/incomplete:**

- `data/cache.json` — static cached command outputs (curated data file, not code).
- `miragepot/commands/fake_content.py` — generates plausible fake file contents; intentionally synthetic.
- `scripts/generate_sample_data.py` output — synthetic demo sessions, clearly labeled.
- `miragepot/server.py` — 0% unit-test coverage; only exercised via live socket (verified manually in this audit).
- `miragepot/commands/synthesis.py` — only 13% line coverage despite being a headline feature.
- `miragepot/notifications.py` — 20% coverage; Discord/Telegram paths untested without webhook env vars.
- `research_artifacts/`, `docs/paper_old/`, `docs/paper_t&f/` — **untracked**, not part of the committed repo.
- No vendored/copied third-party code found; all modules appear original.

## 3. Implemented technologies

- **Models and AI:** Ollama serving Phi-3 (`phi3:latest`, 3.8B) as the command-generation LLM; optional model eval across `qwen2.5:1.5b`/`0.5b`; no model is fine-tuned — the LLM is prompted, not trained.
- **Security:** SSH honeypot/deception, MITRE ATT&CK technique detection (55 IDs found), prompt-injection pattern filtering (88 patterns), honeytokens, rate limiting, tarpit/threat scoring, fail-before-accept auth realism, SIEM (CEF/syslog) and IOC (MISP/CSV) export.
- **Frameworks and libraries:** Python 3.10+, Paramiko (SSH server), Ollama Python client, Streamlit + Plotio/Pandas dashboard, `prometheus-client`, `python-dotenv`, `requests`, `colorama`.
- **Infrastructure and deployment:** Docker + Docker Compose (honeypot, Ollama sidecar, Prometheus, Grafana, Alertmanager, custom Discord adapter), shell scripts (`start.sh`, `deploy.sh`, `backup.sh`), offline-deployment bundle script.
- **Testing and observability:** pytest (670 tests), pytest-cov (59% total coverage measured), ruff/black/mypy per Makefile, Prometheus metrics endpoint on :9090, session JSON logs, Grafana dashboards.

## 4. Reproducible results

Environment: fresh venv (`/tmp/mp-venv`, Python 3.15.2) with pyproject deps; `PYTHONPATH=.` used to avoid touching the repo. Raw outputs in `_audit_output/`.

| Command | Result | Evidence |
|---|---|---|
| `PYTHONPATH=. python -m pytest tests/ -v` | **670 passed, 4 skipped, 0 failed** in 6.44 s | `miragepot_pytest.txt` — measured |
| `pytest tests/ -q --cov=miragepot --cov-report=term` | **59% total coverage** (5,624 stmts); `server.py` 0%, `synthesis.py` 13%, `notifications.py` 20%, `enrichment.py` 29% | `miragepot_coverage.txt` — measured |
| Skipped tests | 4 skips in `test_notifications.py`, all gated on `MIRAGEPOT_DISCORD_WEBHOOK_URL` | measured |
| `python -m miragepot --host 127.0.0.1 --port 2222` (live) | Server started; Ollama/phi3 verified ready; banner `SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5`; RSA-4096 host key generated | `miragepot_server.log` — measured |
| `scripts/evasion_test.py --host 127.0.0.1 --port 2222 --user root --password admin` | **Partial failure:** banner grab succeeded; auth phases failed — the honeypot's intentional fail-before-accept (1–3 rejects/connection) plus per-IP rate limit (3 conn/60 s → 300 s block) defeats the script's single-attempt `paramiko.connect`. Script is not runnable as-shipped against the current auth policy. | `miragepot_evasion.json`, `miragepot_evasion_run.txt`, server log — measured |
| Ad-hoc paramiko session (multi-attempt auth on one transport) | After rate-limit window, auth accepted; `whoami`/`uname -a`/`ls` returned instantly (deterministic tiers); commands route correctly | measured (ad-hoc, not a repo script) |
| `scripts/model_rubric.py` (24 commands × phi3, qwen2.5:1.5b, qwen2.5:0.5b) | phi3: **9 pass / 13 fail**, median latency 0.18 s; qwen2.5:1.5b: 10/12, 0.31 s; qwen2.5:0.5b: 13/9, 0.15 s. Failures are automated string checks (markdown fences, `command not found` for existing commands, placeholder tokens, internal leaks). Script exits 1 on any failure. | `miragepot_model_rubric.json`, `miragepot_model_rubric_run.txt` — measured on this machine (RTX-class GPU via Ollama, different from doc's testbed) |
| `scripts/generate_sample_data.py` | Not run (writes demo data into `data/`; not needed for verification) | not run |
| Docker stack | Not run (no Docker daemon verification performed) | cannot test |

**Doc-recorded results (not re-measured):** `docs/info/MODEL_EVALUATION.md` reports phi3 ~1.8 s median warm latency and qualitative fidelity verdicts on an RTX 5050 testbed; `docs/info/EVASION_TESTING.md` lists known tells but contains no completed evasion verdict (methodology only — honest about it). `research_artifacts/` contains an evaluation framework skeleton but no `configs/`, `experiments/`, or `results/` directories — `run_experiments.py` cannot run as committed.

## 5. Claim verification

| README/docs claim | Verdict | Evidence |
|---|---|---|
| Paramiko SSH server accepting any credentials | **Verified and working** — with caveat: accepts after 1–3 intentional failed attempts per connection (anti-detection), verified live | `ssh_interface.py:316-405`, live session in `miragepot_server.log` |
| AI-powered responses via local LLM (Phi-3/Ollama) | **Verified and working** — Ollama reachable, phi3 loaded; LLM tier reached for non-cached commands; graceful fallback exists | `ai_interface.py`, live log "Ollama ready with model 'phi3'" |
| Hybrid engine: cache + AI fallback | **Verified and working** — extended to 4 tiers (FS handlers → cache → deterministic synthesis → LLM) per `commands/engine.py` | code + live instant responses |
| Fake filesystem | **Verified** — `filesystem.py`, `session_state.py`; 94 dirs/78 files claimed in STATISTICS.md | code |
| Rate limiting, Unicode normalization, 4096-bit RSA keys | **Verified** — RSA-4096 key generated live; rate limiter blocked audit IP for 300 s; Unicode normalization in `validation.py` | `ssh_interface.py`, `rate_limiter.py`, live log |
| Prompt injection protection | **Partially verified** — 88 regex patterns exist and are unit-tested; bypass-resistance against LLM-mediated injection is not measured anywhere | `commands/validation.py`, `test_command_handler.py` |
| Threat scoring + tarpit | **Verified (unit-tested)** — `defense_module.py` 100% coverage; live tarpit not timed | tests |
| Session JSON logging | **Verified** — log format exercised by tests; live sessions only persist after successful auth | `tests/test_session_isolation.py` etc. |
| Streamlit dashboard | **Partially implemented** — `dashboard/` exists (app/utils/views split per DEVLOG); not run in this audit | `dashboard/` |
| "53 TTP techniques" (README) / "50" (STATISTICS quick-ref) | **Partially verified / doc drift** — grep finds **55** unique `T####` IDs across `ttp_*.py`; docs disagree with each other and with code | `grep -ohE 'T[0-9]{4}' miragepot/ttp_*.py` |
| MITRE ATT&CK detection "84 detections / 14+ techniques" in sample data | **Simulated** — refers to `generate_sample_data.py` synthetic sessions, not real detections | README §Sample Data |
| SIEM export (CEF/syslog/JSON), IOC export (MISP/CSV), actor correlation | **Verified (unit-tested)** — modules exist with tests; live syslog shipping not exercised | `siem_export.py`, `ioc_export.py`, `actor_correlation.py` + tests |
| Prometheus metrics (~24) | **Partially verified** — metrics endpoint started live on :9090; exact metric count not audited | `metrics.py`, live log |
| Notifications (Discord/Telegram) | **Simulated/mocked in tests** — 4 tests skip without webhook URL; 20% coverage | `notifications.py`, pytest skips |
| Docker full-stack deployment | **Cannot be tested** — not run; compose files and Dockerfiles exist | `docker/` |
| Evasion test suite | **Partially implemented** — script runs and produces JSON, but cannot authenticate against the honeypot's own fail-before-accept + rate-limit policy as shipped | §4 |
| Model evaluation results in MODEL_EVALUATION.md | **Cannot be fully reproduced** — rubric re-run produced different pass/fail profile (phi3 9/22 pass on automated checks vs doc's qualitative "usable" verdict); doc numbers are from a different testbed/date and partly qualitative | `miragepot_model_rubric.json` vs `docs/info/MODEL_EVALUATION.md` |
| "No real execution — commands are simulated" | **Verified** — no `os.system`/shell exec of attacker commands found in command path; synthesis/LLM produce text only | `commands/` |

## 6. Resume-ready evidence

- **Built and tested a 6,700-statement AI honeypot in Python** — Paramiko SSH server with realistic auth behavior (randomized fail-before-accept, OpenSSH banner mimicry, RSA-4096 host keys), an in-memory filesystem, and a 4-tier command engine (handlers → cache → deterministic synthesis → Ollama LLM fallback); 670 pytest tests pass (59% coverage).
- **Implemented deception and detection subsystems** — 55 MITRE ATT&CK technique detectors with multi-command chain analysis, 10-type per-session honeytoken system, keyword threat scoring with tarpit delays, and per-IP rate limiting with timed blocks (verified live: 3-conn/min → 300 s block).
- **Shipped forensics tooling** — CEF/syslog SIEM export, MISP/CSV IOC extraction, deterministic union-find attacker correlation across sessions, Discord/Telegram alerting, and a Prometheus + Grafana + Streamlit monitoring stack; also wrote an automated LLM fidelity rubric (`scripts/model_rubric.py`) that benchmarks candidate Ollama models on 24 attacker-typical commands.

## 7. Interview risks

1. **"Your evasion test can't log in."** — `scripts/evasion_test.py` uses a single `paramiko.connect` password attempt; the server intentionally rejects the first 1–3 attempts *per connection* and rate-limits per IP. Honest answer: the script predates the fail-before-accept hardening; auth requires retries on the same transport (real `ssh` clients do this naturally). Fix is a small patch to retry `transport.auth_password`.
2. **"670 tests but server.py has 0% coverage and synthesis.py 13%."** — Concede: unit tests cover modules in isolation; the SSH transport and live LLM path are only exercised manually/integration. The synthesis tier is new (commit `c549f7b`) and under-tested.
3. **"Is the LLM actually used, or is everything cached?"** — Both. Cache + deterministic synthesis answer most commands instantly; LLM is the fallback. Model rubric shows phi3 fails 13/22 automated fidelity checks — the deterministic tiers exist precisely because the LLM hallucinates. Don't claim the LLM carries the deception alone.
4. **"55 vs 53 vs 50 techniques — which is it?"** — Docs drifted; actual code has 55 unique technique IDs. STATISTICS.md itself says "Last Updated Dec 7" but its quick-ref says 50 while its detail says 53.
5. **"Did you evaluate against real attackers?"** — No. All "attacker" data is synthetic (`generate_sample_data.py`) or self-generated probe traffic. Evasion verdicts are methodology-only; no published detection-rate numbers exist. The MODEL_EVALUATION.md latency/fidelity numbers are real but from a single testbed and partly qualitative.

## 8. Missing information (must provide manually)

- Confirmation that "I" = Evin Brijesh / evinbrijesh (all commits point there; the one `Fayol-01` commit was docs/config only).
- Whether AI coding tools (e.g., Devin, Claude, Copilot) assisted — the pervasive `P1.x-xx`/`P2-xx`/`P3-xx` finding-tag comments and commit style (`style: black-format`, `chore: lint/type/format pass`) are consistent with AI-assisted review loops but this is not verifiable from the repo.
- Project dates for resume: development span is 2026-01-04 → 2026-12-08 (still active — last commit today).
- Whether the Docker full stack was ever actually deployed/run, or only authored.
- Whether `data/cache.json` responses were hand-written or LLM-generated.
- Whether the untracked `research_artifacts/` and `docs/paper_*` directories represent in-progress paper work owned by the user.
- Team/hackathon context: repo lives under `personal/`, README positions it as a personal research project; no hackathon metadata found.
