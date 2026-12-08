# MiragePot Evaluation Plan

Purpose: produce the Results/Evaluation section of the research paper with
reproducible measurements. Execute in order — each phase feeds the next.

**Golden rule: report what you measure, including failures.** A paper that
hides a `DETECTABLE-BY-TIMING` verdict loses all credibility.

---

## Phase 0 — Deployment prep (Week 1)

- [ ] Provision VPS per `DEPLOYMENT_VPS.md` (Ubuntu 24.04, ufw, systemd unit)
- [ ] `pip install -e .` + `ollama pull phi3`
- [ ] `.env`: `MIRAGEPOT_DASHBOARD_PASSWORD`, `MIRAGEPOT_ENRICHMENT_ENABLED=true`,
      `MIRAGEPOT_SIEM_ENABLED=true` (ship to a local `nc -u -l 5514` first)
- [ ] Verify: `miragepot sessions export <id> -f cef`, `miragepot actors list`,
      `miragepot ioc export` all work against a test session
- [ ] Enable `scripts/backup.sh` cron; confirm off-box copy works
- [ ] Record deployment date, VPS provider/region, public IP → **paper metadata**

**Deliverable:** live honeypot collecting data. Nothing else matters until
this is running.

## Phase 1 — Live observation (Weeks 2–5)

Let real opportunistic attackers find it. Weekly pull:

```bash
miragepot actors list --save
miragepot ioc export -o iocs-$(date +%F).json
scripts/backup.sh /backups
```

### Metrics to extract (paper Tables 1–3)

| Metric | Source | Paper claim it supports |
|---|---|---|
| Total sessions / unique IPs / countries | `actors.json`, enrichment | scale of observation |
| Session duration distribution (median, p90) | session logs `duration_seconds` | deception engagement |
| Commands per session (mean, histogram) | session logs | interaction depth |
| % sessions reaching stages (recon→cred→exec→exfil) | `ttp_summary.current_stage` | kill-chain coverage |
| Threat score distribution | session + per-command scores | classifier behaviour |
| TTPs observed (top-20 technique IDs) | `techniques_detected` | ATT&CK coverage in wild |
| Credentials captured (unique pairs) | `auth` + honeytokens | credential-access value |
| Download/exfil attempts | `download_attempts` | payload capture rate |
| Repeat actors (sessions per actor cluster) | `actors.json` | correlation value |
| Novel IOCs vs OTX/abuse.ch | `ioc export` ∩ public feeds | intelligence yield |

**Table templates:**

```
Table I.   Dataset summary — sessions, IPs, duration, commands, countries
Table II.  ATT&CK technique frequency (observed vs detected)
Table III. Actor clusters — size distribution, repeat-visitor rate
```

## Phase 2 — Evasion & fingerprinting (Week 6)

```bash
# Against MiragePot
python scripts/evasion_test.py --host <hp-ip> --port 2222 \
    --user root --password admin --output mp-report.json

# Against a REAL sshd baseline (same provider, second VPS or local container)
python scripts/evasion_test.py --host <real-ip> --port 22 \
    --user <realuser> --password <pw> --output real-report.json

# Ideally also vs Cowrie for a three-way comparison
```

Report honestly: verdict, latency ratio, tells found, realism failures.
Expected weak point: LLM-tier latency. If `DETECTABLE-BY-TIMING`, document
it and cite the tiered-latency mitigation roadmap (`EVASION_TESTING.md`).

**Table IV.** Fingerprint comparison: banner, auth flow, median latency,
tells — MiragePot vs real sshd vs Cowrie.

## Phase 3 — Detection accuracy (Week 6–7)

Red-team corpus: ~50 scripted sessions covering each tactic stage
(recon commands, cred stuffing, miner drop, webshell, log wiping,
exfil attempts, prompt-injection attempts).

Measure: TTP precision/recall per stage, threat-score calibration,
false-positive rate on benign commands, injection-block rate.

```
Table V.   Detection performance — precision/recall/F1 per ATT&CK stage
Table VI.  False-positive analysis on benign command corpus
```

## Phase 4 — Performance & overhead (Week 7)

- Per-tier latency: filesystem / cache / LLM (p50, p95, p99)
- Memory footprint at idle and under N concurrent sessions
- LLM timeout/ fallback rate
- SIEM ship success rate, enrichment cache hit rate

```
Table VII. Response latency by command tier
Table VIII. Resource usage (RAM, CPU, concurrent sessions)
```

## Phase 5 — Write-up (Week 7+)

- Results section maps 1:1 to Tables I–VIII
- Threats-to-validity: single VPS, opportunistic attackers only,
  LLM model dependence (phi3), short observation window
- Update `PARAGRAPHS_TO_FIX.md` numbers (see September 2026 update block)

## Reproducibility checklist

- [ ] Commit hash of deployed code recorded
- [ ] `.env` (minus secrets) archived with paper artifacts
- [ ] `evasion_test.py` reports + session-log sample committed to repo
- [ ] Analysis scripts (actors/ioc/metrics extraction) in `scripts/`
- [ ] Raw session logs retained per `backup.sh` schedule
