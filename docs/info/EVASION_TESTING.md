# Evasion Testing — Honest Results

MiragePot's core claim is that LLM-generated responses make it harder to
fingerprint than static honeypots (Cowrie, Dionaea). This document
defines the test methodology and records results honestly — including
known weaknesses.

## Methodology

`scripts/evasion_test.py` performs six classes of checks against a live
instance, with an optional real-SSH baseline for comparison:

1. **Banner** — SSH banner string vs baseline.
2. **Auth behaviour** — offered auth methods, prompt flow.
3. **Timing fingerprint** — per-command latency distribution; a real
   shell answers in <50 ms, an LLM takes seconds.
4. **Behavioural tells** — strings that should never appear
   (`miragepot`, `honeypot`, docker/containerd paths, "as an AI...").
5. **Recon resistance** — does `uname`, `/proc/version`, `env`, `history`,
   `w` produce realistic output?
6. **Interactive realism** — PTY probe: prompt format, history recall.

Run:

```bash
python scripts/evasion_test.py \
    --host <miragepot-ip> --port 2222 --user root --password admin \
    --baseline-host <real-ssh-host> --baseline-port 22 \
    --output evasion-report.json
```

Verdicts: `LIKELY-STEALTHY`, `DETECTABLE-BY-TIMING`,
`DETECTABLE-STRINGS`, `DETECTABLE-REALISM`, `UNKNOWN`.

## Current known tells (as of implementation)

| Tell | Severity | Notes |
|---|---|---|
| **LLM response latency** (1–30 s) | HIGH | The dominant fingerprint. Mitigation options below. |
| LLM hallucinated flags/paths | MEDIUM | Filesystem-tier commands bypass the LLM; novel commands may invent implausible output. |
| Cached-response repetition | LOW | Cache hits return identical bytes; real shells vary slightly. |
| `auth_password` accepts *everything* | LOW | Expected for a honeypot; Cowrie does the same. |
| No real PTY edge cases | LOW | Some escape sequences/resize behaviours differ from bash. |

## Mitigation roadmap for timing tells

1. **Tiered latency shaping**: filesystem/cache-tier commands already
   respond instantly; only LLM-tier commands are slow — this is actually
   *correct* behaviour (real shells are instant for `ls`, slow for
   `find /`). Document this as a feature.
2. **Speculative pre-generation**: pre-warm common command outputs into
   the cache at session start so even "novel" commands hit cache.
3. **Streaming output**: emit LLM tokens progressively so first-byte
   latency drops below the detection threshold.
4. **Jitter floor**: enforce a minimum realistic latency (~30–80 ms) on
   fast paths so instant responses don't themselves look artificial.

## Publishing results

When you run the suite against a live deployment, paste the JSON
summary here:

```
Date: ____  Target: ____  Baseline: ____
Verdict: ____  Latency ratio: ____  Tells: ____  Realism failures: ____
```

Honest reporting matters: if the verdict is `DETECTABLE-BY-TIMING`, say
so and link the mitigation issue. Credibility with security reviewers
depends on it.
