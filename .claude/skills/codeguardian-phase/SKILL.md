---
name: codeguardian-phase
description: Build, continue, or verify one phase (1-14) of the CodeGuardian AI capstone project. Use when the user says "start phase N", "next phase", "continue phase", "check phase N checkpoint", or asks what phase the project is in.
---

# CodeGuardian AI — phase-by-phase build

The project is built one phase at a time. Each phase has a goal, steps, files it produces, and a
**checkpoint** that must pass before the next phase starts. Phase details are in
[references/phases.md](references/phases.md). Project-wide rules are in `CLAUDE.md` at the repo root.

## Workflow

1. **Find the phase.**
   - Read the "Phase status" table in `CLAUDE.md`.
   - If the user named a phase, use it. If they said "next", take the first phase not marked `done`.
   - If an earlier phase is not `done`, say so and ask whether to finish it first (do not silently skip).

2. **Load the phase spec.** Read only that phase's section in `references/phases.md`.
   Also read any existing files the phase builds on (e.g. `common/models.py`, `infra/phase1-outputs.env`).

3. **Plan briefly.** List the files you will create/change and the Azure resources (if any) you will
   touch. Anything that creates or changes Azure resources, GitHub settings, or pushes images:
   write the script, then ask the user before running it (it costs money / is outward-facing).

4. **Build.** Follow the rules in `CLAUDE.md` — especially: Finding schema only, evidence-first,
   gate policy in code, untrusted repo content, no secrets, path safety, limits, fail closed.
   - Infra: idempotent PowerShell in `infra/phaseN.ps1`, reusing the `Invoke-Az` / `Write-Step` pattern
     from `infra/phase1.ps1`; append new config keys to an outputs `.env` (no secrets).
   - Code: Python 3.11-compatible, typed, with unit tests in `tests/` for every deterministic piece.
   - Library APIs evolve: check the installed version / current docs instead of copying the spec's
     illustrative snippets. Record versions in the phase notes.

5. **Run the checkpoint.** Execute the phase's checkpoint (tests, script, or manual steps the user must
   do in the portal / GitHub). Show the real output. If it fails, fix and re-run; do not mark done.

6. **Update status.** In `CLAUDE.md`, set the phase row to `done` (or `in progress` with what is left)
   and put a one-line note in the Notes column (key files, versions, deviations from the spec).
   If the phase changed the layout or added config keys, update those sections of `CLAUDE.md` too.

7. **Hand off.** Summarise what was built, the checkpoint result, anything the user must do manually,
   and what the next phase needs.

## Guardrails

- Never put keys, tokens, or connection strings in files that are committed. `.env` stays gitignored.
- Never run or import code from the seeded/scanned repository; only analyse it.
- Test repositories must be ones the user owns or has permission to scan.
- Keep each phase's change scoped to that phase; note follow-ups instead of building later phases early.
