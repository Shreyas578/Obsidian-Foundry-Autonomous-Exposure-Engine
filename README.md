# Exposure Dark Factory

Autonomous multi-agent software factory built on **BAND Desktop** for the Starfield x BAND Dark Factory Hackathon.

## Repository Layout

- `mandates/` — Generic, reusable seat mandates (`planner.md`, `builder.md`, `verifier.md`)
- `FACTORY.md` — Factory architecture, model choices, cost/time breakdown, and defect-recovery examples
- `room.json` — Exported BAND room session log
- `usage.json` — Token/model usage report from `python -m harness usage`
- `stage-1/` to `stage-4/` — Autonomous stage builds, each with `Dockerfile`, `RUN.md`, and source code

