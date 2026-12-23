# Obsidian Foundry: Autonomous Exposure Engine

Autonomous 3-seat software factory built on **BAND Desktop** for the **Starfield x BAND Dark Factory Hackathon** (Exposure track).

- **Stage Reached**: `stage-1/` (13/13 `pytest` checks passed, verified hands-off)
- **Model**: `Gemini Helium` (via Antigravity)
- **Seats**: `@planner` (`codex`), `@builder` (`claude-code`), `@verifier` (`codex`)

---

## 1. Autonomous Factory Workflow

```mermaid
flowchart LR
    H["Human: 1-shot stage-1.md dispatch"] --> P["@planner (codex)\nSpec breakdown & architecture"]
    P --> B["@builder (claude-code)\nService, SQLite WAL, Dockerfile, RUN.md"]
    B --> V["@verifier (codex)\nSpec audit, fuzzing & 54k load test"]
    V -- "Task #2 Rejected: 3 Defects" --> B
    B -- "Fixed & Re-tested" --> V
    V -- "13/13 Passed" --> S["Stage 1 Signed Off"]
```

---

## 2. What Happened in Stage 1 (Defect Recovery)

During Task #2 verification, `@verifier` caught **3 reproducible defects** and **2 minor notes**—all fixed autonomously by `@builder` without human steering:

| Defect | Root Cause | Fix Applied |
| :--- | :--- | :--- |
| **1. `500` on `day >= 2^63`** | SQLite `INTEGER` overflowed on arbitrary-precision days (`2^63`, `10**30`) | Added `db_day`/`py_day` (`NONE` affinity + lossless `TEXT` fallback) & exact Python aggregation |
| **2. `500 RecursionError` on deep JSON** | `b"[" * 5000 + b"]" * 5000` crashed `parse_strict_json` | Caught `RecursionError` and returned `422 validation_failed` |
| **3. `>1s` latency at 54k scale** | `read_tx` shared a global `RLock` with `write_tx` | Thread-local read-only WAL connections, `WITHOUT ROWID` tables, single-pass UTF-8 export |

---

## 3. Verified Performance (54,000 Open Exposures)

| Metric | Before Fix | After Fix |
| :--- | :---: | :---: |
| **50 Concurrent Mixed Reads (max)** | `1421.9 ms` *(at 28.8k)* | **`243.2 ms`** *(at 54k)* |
| **`GET /_test/export` (6.96 MB)** | `1028.2 ms` | **`948.4 ms`** |
| **`GET /summary` (cold)** | `133.7 ms` | **`174.2 ms`** *(54k)* / **`0.2–0.3 ms`** *(warm)* |
| **Pytest Suite** | `11/11` | **`13/13` passed** |

---

## 4. Repository Map

| Path | Description |
| :--- | :--- |
| `mandates/` | Strictly generic, reusable seat mandates (`planner.md`, `builder.md`, `verifier.md`) |
| `FACTORY.md` | Factory design, model/time breakdown, and defect-recovery log |
| `room.json` | Full BAND room session transcript |
| `usage.json` | Output from `python -m harness usage` |
| `stage-1/` | Complete, self-contained Stage 1 service (`Dockerfile`, `RUN.md`, source, `tests/test_stage1.py`) |

---

## 5. Running Stage 1
See [`stage-1/RUN.md`](stage-1/RUN.md) for container and local run instructions.
