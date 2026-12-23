# Factory Design (`FACTORY.md`)

## 1. Seats & Roles

| Seat | Role | Harness | Model |
| :--- | :--- | :--- | :--- |
| `@planner` | Spec analysis, architecture, task breakdown | `codex` | `anthropic/nvidia_nim/nvidia/nemotron-3-super-120b-a12b` |
| `@builder` | Implementation, `Dockerfile`, `RUN.md`, fixes | `claude-code` | `anthropic/nvidia_nim/nvidia/nemotron-3-super-120b-a12b` |
| `@verifier` | Spec audit, local testing, container check | `codex` | `anthropic/nvidia_nim/nvidia/nemotron-3-super-120b-a12b` |

## 2. Design Choices
- **3-Seat Separation of Concerns**: Separating planning, building, and verification prevents rubber-stamping and ensures every stage is audited against the spec before sign-off.
- **Generic Mandates**: All mandates in `mandates/` are 100% task-agnostic (no endpoint paths, field names, or error codes) and reusable on any backend project.

## 3. Cost & Time
- **Stage Reached**: `stage-1/` (13/13 `pytest` checks passed, verified hands-off).
- **Total Wall-Clock Time**: ~57 minutes (from `stage-1.md` dispatch at 21:44 to `@verifier` sign-off at 22:41).
- **Model & Token Usage**: Powered by `nvidia/nemotron-3-super-120b-a12b` via NVIDIA NIM (see `usage.json`).

## 4. Catching & Recovering from Bad Work
During Task #2 verification, `@verifier` rejected `@builder`'s handoff with **3 reproducible defects** and **2 minor notes**:
1. **500 on `day >= 2^63`**: `SQLite INTEGER` overflowed on arbitrary-precision days (`2^63`, `10**30`). `@builder` fixed this with `db_day`/`py_day` (`NONE` affinity + lossless `TEXT` fallback) and exact Python integer aggregation in `GET /summary`.
2. **500 `RecursionError` on deeply nested JSON**: `b"[" * 5000 + b"]" * 5000` crashed `parse_strict_json`. `@builder` caught `RecursionError` and returned `422 validation_failed`.
3. **>1s latency under 50 concurrent reads & 54k export**: `read_tx` shared a global `RLock` with `write_tx`. `@builder` switched to thread-local read-only WAL connections, `WITHOUT ROWID` tables, and single-pass UTF-8 export—cutting 50-concurrent-read max latency from `1421.9 ms` to `243.2 ms` and passing all `13/13` tests on re-audit.
