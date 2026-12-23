# Obsidian Foundry: Autonomous Exposure Engine

Autonomous 3-seat software factory built on **BAND Desktop** for the Starfield x BAND Dark Factory Hackathon.

## Track & Stage Reached
- **Track**: Exposure
- **Stage Reached**: `stage-1/` (13/13 `pytest` checks passed, verified hands-off by `@verifier`)

## Repository Layout
- `mandates/` — Generic, reusable seat mandates (`planner.md`, `builder.md`, `verifier.md`)
- `FACTORY.md` — Factory architecture, model/cost breakdown, and defect-recovery log
- `room.json` — Full BAND room session transcript
- `usage.json` — Token/model usage report from `python -m harness usage`
- `stage-1/` — Autonomous Stage 1 Exposure service (`Dockerfile`, `RUN.md`, source, and tests)
