# Maintainer & Bus Factor

MiragePot is currently a **single-maintainer project**. This document is
the honest statement of that risk and the plan to reduce it.

## Current state

- One maintainer owns all commits, releases, and domain knowledge.
- No formal release process, no signed tags, no second reviewer.
- Bus factor = 1. If the maintainer is unavailable, the project stalls.

## What exists to reduce the risk

- **Docs-first architecture**: `docs/info/INTERNALS.md`,
  `TECHNICAL_REFERENCE.md`, and `API_AND_CODE_REFERENCE.md` document the
  internals well enough for a new maintainer to onboard.
- **Test suite**: ~657 test functions under `tests/` catch regressions.
- **Deterministic offline mode**: the honeypot runs without Ollama or
  network access, so contributors can develop anywhere.
- **Modular package**: `miragepot/` is split into focused modules —
  no god-objects to reverse-engineer.

## Bus-factor reduction plan

1. **Good-first-issue labels**: tag docs fixes, test additions, and
   small features so new contributors can start without deep context.
2. **Monthly maintainer office hours**: async Q&A thread on GitHub
   Discussions for anyone wanting to take over a subsystem.
3. **Subsystem ownership**: invite one contributor to own the dashboard,
   another the LLM/command pipeline, another docs/ops.
4. **Release checklist**: every release needs a second pair of eyes on
   the changelog and a smoke test on a clean VPS (see
   `DEPLOYMENT_VPS.md`).
5. **Knowledge dump**: this file + `INTERNALS.md` + `DEVLOG.md` are the
   onboarding path; keep them current.

## If you want to take this over

Open an issue titled `maintainer-handoff` and we can discuss a phased
handover: docs access → CI secrets → release signing → repo transfer.
