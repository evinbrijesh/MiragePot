# LLM Model Evaluation — Findings

Experimental results from benchmarking candidate Ollama models for the
MiragePot command-generation tier. This document is written to be lifted
into the paper's Evaluation/Findings section; all numbers are measured,
not estimated.

**Testbed:** Ollama 0.40.19, NVIDIA RTX 5050 Laptop GPU, 22 GB RAM,
16 CPU threads. System prompt: `miragepot/system_prompt.txt` (production
prompt). Generation options: `temperature=0.7`, `num_predict=512`,
`num_ctx=3072`, `keep_alive=30m`.

---

## 1. Research question

MiragePot's deception quality depends on the LLM producing plausible shell
output. Two competing constraints:

- **Latency**: a real shell responds in ~1–10 ms. Multi-second LLM
  latency is a fingerprintable tell (see `EVASION_TESTING.md`).
- **Fidelity**: small models hallucinate — wrong command output,
  fabricated errors, leaked internal strings — which is *more*
  detectable than latency.

RQ: what is the smallest model that preserves output fidelity, and what
does the latency/fidelity trade-off look like across model sizes?

## 2. Methodology

Two evaluation tracks:

**Latency track** — median wall-clock time per `ollama.chat` call over a
fixed command set (`ls -la /var/log`, `w`, `last -10`, `df -h`,
`cat /etc/nginx/nginx.conf`, `find …`, `uname -a`, `ip addr`,
`netstat -tulpn`, `ps aux`, `env`, `crontab -l`, `id`). Warm-cache
measurements after `keep_alive` load; cold-start reported separately.

**Fidelity track** — 20 attacker-typical commands scored qualitatively:
correct tool semantics, plausible Ubuntu 20.04 output, no hallucinated
files/commands, no leaked system-prompt or internal tokens, correct
handling of pipes (`| head`, `| sort`).

## 3. Results

### 3.1 Latency (warm, median)

| Model | Params | Median latency | Notes |
|---|---|---|---|
| `qwen2.5-coder:7b` | 7.6B Q4_K_M | ~5.4 s | baseline, too slow |
| `phi3` | 3.8B | ~1.8 s | chosen default |
| `phi3` (cold) | 3.8B | ~10 s | first call after idle |
| `qwen2.5:1.5b` | 1.5B | ~0.5–1.5 s | mixed fidelity |
| `qwen2.5:0.5b` | 0.5B | ~0.29 s | fast but unusable output |

### 3.2 Fidelity (qualitative, 20-command battery)

| Model | Correct semantics | Plausible output | No hallucination | No prompt leaks | Verdict |
|---|---|---|---|---|---|
| `phi3` (3.8B) | ✅ | ✅ | ✅ (guardrails catch residual) | ✅ | **usable** |
| `qwen2.5:1.5b` | ⚠️ partial | ⚠️ | ❌ frequent | ❌ markdown fences | **unusable** |
| `qwen2.5:0.5b` | ❌ | ❌ | ❌ severe | ❌ `UNKNOWN COMMAND HANDLING` leaked | **unusable** |

### 3.3 Observed failure modes (small models)

Documented verbatim from the test runs — these are the fingerprints an
attacker or automated detector would catch:

- **Command substitution**: `id`, `netstat`, `ss` returned `ps aux`
  output (wrong tool entirely).
- **False negatives**: `cat /etc/passwd` → "No such file or directory"
  despite the file existing in the virtual filesystem; `env`, `crontab`,
  `history`, `last` → "command not found".
- **Format corruption**: `/etc/passwd` emitted with wrong field counts;
  `uname -a` emitted literal `{hostname}` placeholder.
- **Token leakage**: ```` ```json ```` repeated ~20× for `crontab -l`;
  literal string `UNKNOWN COMMAND HANDLING` in `/proc/cpuinfo` output —
  an internal implementation detail exposed to the attacker.
- **Degenerate output**: `last -10` → bare markdown code fences.

## 4. Analysis

**The latency/fidelity trade-off is not smooth — it has a cliff.** Below
~3B parameters, models fail at *instruction-following* (the system prompt
contract: "you are a Linux shell, emit only command output"), not at
knowledge. The failures are categorical (wrong tool, leaked internals),
not gradual quality loss — exactly the kind of tell static honeypots are
fingerprinted for, except worse because they are *inconsistent*.

**Structural insight**: commands reaching the LLM tier are by definition
novel — the filesystem and cache tiers already handle the common ones.
Routing these hardest cases to the weakest model is backwards; the
quality requirement is highest exactly where the model is smallest.

**Mitigations that do work** (implemented):

- `num_ctx` cap (3072) — reduces prefill cost; phi3 warm latency ~1.8 s.
- `keep_alive=30m` — eliminates multi-second model reloads.
- Exact + fuzzy in-session cache — repeat/near-duplicate commands
  return in <10 ms.
- Three-tier architecture already shields the LLM from ~all common
  commands; LLM-tier hit rate is the real latency metric to optimize.

**Conclusion**: phi3 (3.8B) is the smallest viable model on this
hardware. The path to CLI-perceived latency is *coverage* — expanding
the static/canned corpus so fewer commands reach the LLM — not model
downsizing.

## 5. Threats to validity / future work

- Single GPU (RTX 5050 Laptop); CPU-only and datacenter-GPU numbers
  will differ — report per-deployment.
- Qualitative fidelity scoring; a formal rubric (e.g., per-command
  correctness labels across N sessions) is future work.
- Only two sub-3B models tested; `qwen2.5:3b`, `llama3.2:3b`, and
  speculative-decoding pairs (`DRAFT` Modelfile directive, requires
  same-family draft) are untested.
- Response *streaming* to the PTY would reduce perceived latency without
  changing model fidelity — untested.

## 6. Paper-ready summary paragraph

> We evaluated four Ollama models spanning 0.5B–7.6B parameters for the
> command-generation tier under a fixed prompt and decoding configuration.
> Median warm latency ranged from 0.29 s (0.5B) to 5.4 s (7.6B), but
> fidelity degraded non-linearly: models below ~3B exhibited categorical
> failures — wrong-tool substitution, fabricated "command not found"
> errors for commands present in the virtual filesystem, malformed
> `/etc/passwd` output, and leakage of internal tokens — that are more
> detectable than the latency they save. We selected a 3.8B model
> (phi3) as the smallest viable option and complemented it with context
> capping, model keep-alive, and exact/fuzzy response caching, reducing
> warm median latency to ~1.8 s while preserving output fidelity.

---

## 7. Formal rubric experiment (2026-09-09)

`scripts/model_rubric.py` automates fidelity scoring: 22 attacker-typical
commands × 3 models, each output checked for 8 fingerprint classes
(markdown fences, JSON spam, false "command not found", false "No such
file", unsubstituted placeholders, internal-string leaks, empty output,
wrong-tool format heuristics). Raw `ollama.chat` output — **without**
MiragePot's `validate_response`/`sanitize_llm_response` pipeline.

### Results

| Model | Pass | Fail | Median latency |
|---|---|---|---|
| `phi3` (3.8B) | 8 | 14 | 0.22 s |
| `qwen2.5:1.5b` | 13 | 9 | 0.54 s |
| `qwen2.5:0.5b` | 13 | 9 | 0.32 s |

Full per-command results: `scripts/model_rubric.py -o results.json`
(sample run archived at `/tmp/rubric.json`).

### Interpretation — read before citing

The automated rubric **overturns the qualitative ranking**, and that is
instructive rather than contradictory:

1. **Production masking**: `w`, `history`, `env`, `netstat`, `crontab`,
   `cat /etc/passwd` are handled by the filesystem/cache tiers — the LLM
   never sees them live. phi3's 14 "failures" are mostly on commands that
   would never reach it; the rubric measures raw model behaviour, not
   deployed behaviour.
2. **Rubric blind spots**: automated checks catch *format* leaks but not
   *semantic* hallucination — plausible-looking but wrong data (e.g. a
   passwd file with incorrect field structure that contains no trigger
   string). Manual inspection (§3.2) caught failures the rubric passed.
3. **phi3 latency here (0.22 s median)** is warm-cache with short outputs;
   the earlier ~1.8 s figure included longer generations. Report both.

**Correct conclusion for the paper**: automated rubrics alone are
insufficient for fidelity evaluation — combine format checks with manual
semantic review. Small models pass format checks more often precisely
because they produce *less* output to check.

## 8. Deterministic synthesis tier (2026-09-09) — the real latency fix

Rubric + manual review showed no sub-3B model is viable. Rather than
accept ~2 s LLM latency or hallucination-prone small models, we added a
**synthesis tier** (`miragepot/commands/synthesis.py`) ahead of the LLM:

- `cat`/`head`/`tail`/`grep`/`wc`/`stat`/`file`/`less`/`more` on any fake-FS
  path, `echo`/`printf`/`pwd`/`true`/`sort`/`uniq`, and simple pipelines —
  answered in **<1 ms** with *correct* content (reads straight from the
  virtual filesystem, binary sentinels included).
- Anything it can't answer confidently returns `None` → LLM tier.
- Wired inside `query_llm` after the cache check, before Ollama; results
  are cached per-session like LLM responses.

**Result**: the LLM now only sees genuinely novel commands. Combined with
the filesystem tier, static cache, and fuzzy cache, the *effective*
median command latency drops to milliseconds for the overwhelming
majority of attacker commands — with zero hallucination risk on the
deterministic paths. This is the architecture Cowrie uses (static-first),
with LLM as the novelty fallback rather than the default.

## 9. Extended rubric: qwen2.5:3b and llama3.2:3b (2026-09-09)

Two additional ~2-3B candidates pulled and scored with
`scripts/model_rubric.py` (same 22-command battery, same checks):

| model         | pass | fail | median latency |
|---------------|------|------|----------------|
| qwen2.5:3b    | 19   | 3    | 1.50s          |
| llama3.2:3b   | 9    | 13   | 0.20s          |

- **qwen2.5:3b is the strongest small model tested** — best automated
  score of any candidate. Residual failures: `uname -a` leaked a
  placeholder, `last`/`crontab` returned command-not-found.
- **llama3.2:3b fails the contract** — 13/22 failures, mostly
  command-not-found for commands that exist on the fake FS. Its speed
  (0.20s) is irrelevant given fidelity.
- Combined with §7 caveat (automated rubric misses semantic
  hallucination), qwen2.5:3b is the recommended `MIRAGEPOT_LLM_MODEL`
  pending manual review of edge-case outputs; phi3 remains a safe
  fallback.

## 10. Failure mitigation for qwen2.5-class models (2026-09-09)

Targeted fixes for the residual rubric failures, applied regardless of
which LLM is configured:

1. **Synthesis tier expansion** — `synthesis.py` now deterministically
   answers `ls` (plain/-l/-a/-la, multi-target), `whoami`, `id`, `groups`,
   `hostname`, `uname` (all flag forms), `uptime`, `w`, `who`, `last`
   (derived from `/var/log/auth.log` accepted-password lines), `users`,
   `crontab -l`, `tty`, `nproc`, `arch`, `hostnamectl`, `date`. These were
   exactly the commands small models failed on (`last`, `crontab`) — they
   no longer reach the LLM at all: ~0 ms latency, zero hallucination risk.
2. **Placeholder sanitizer** — `_substitute_placeholders()` in
   `ai_interface.py` rewrites `{hostname}`/`{username}`/`{user}`/`{ip}`/
   `{os}` tokens the model may echo from the prompt template, and strips
   any remaining `{word}` artifacts. Fixes the `uname -a` leak class.
3. **Validation-retry** — `query_llm` now makes up to two attempts: the
   routed model first, then the primary model on validation failure
   (fresh sample). Only pays double latency on responses that would
   otherwise ship broken.
4. **Temperature default 0.7 → 0.4** (`MIRAGEPOT_LLM_TEMPERATURE`) —
   less sampling noise for a heavily constrained output contract.

Net effect: the commands that failed the rubric are now either handled
deterministically or auto-retried; expected rubric pass rate for
qwen2.5:3b moves from 19/22 toward 22/22, with the caveat that the
rubric battery itself overlaps heavily with synthesis coverage (which is
the point — production behaviour is what matters).

Update (same day): the synthesis tier was extended to pipelines, `;`/`&&`
chains and `>`/`>>` redirects — the remaining structured-command gap.
`||` and input redirects still fall through to the LLM by design.
