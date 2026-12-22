# Stage 1 Implementation Plan — Exposure

## 1. Objective & Scope

Build `stage-1/` implementing the complete **Exposure Stage 1** HTTP backend API per `stage-1.md`:
- Tracks deployed software packages per deployment, security advisories with version ranges, open exposures with immutable `fix_by` deadlines, monotonic logical days, caller tokens with rotation history, idempotent writes, risk summaries, and daily patch plans.
- Self-contained offline-runtime container (`Dockerfile`, `RUN.md`, pinned dependencies, persistent SQLite storage on disk).
- Only the HTTP API is required in Stage 1 (no UI).
- **Important environment note:** `python` (`3.13.2`) and `node` (`22.14.0`) are installed locally; `docker` is **not** on `PATH` in this workspace environment. Container packaging (`Dockerfile`, `RUN.md`) must be authored cleanly and statically audited; live verification runs directly against the local Python/Uvicorn server, and any Docker-unavailable note must be recorded clearly in the verification report.

## 2. Architecture & Stack Choice

- **Stack:** Python `3.12+` (verified compatible with local `3.13.2`), **FastAPI** + **Uvicorn** (single worker, `--workers 1`, listening on `0.0.0.0:$PORT`, default `8000`), **SQLite 3** (`journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout=5000`).
- **Why this stack:**
  - Native arbitrary-precision integers (exact arithmetic required by §1).
  - Single-writer SQLite WAL with `synchronous=FULL` guarantees crash-safe durability across abrupt container restarts (`SIGKILL`) — every committed response survives restart (§2).
  - Single process eliminates multi-worker cache incoherence and `SQLITE_BUSY` storms under 50 concurrent in-flight requests while delivering sub-20ms latencies at max scale (20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 pkgs/deployment, 180 days).
  - Zero outbound network calls at runtime; all Python dependencies pinned in `requirements.txt` and installed during `docker build`.
- **Persistence path:** Configurable via `DB_PATH` (or `DATA_DIR`) env var, defaulting to `/data/exposure.db` in Docker (or `./data/exposure.db` locally if `/data` is not created/writable, documented in `RUN.md`). Parent directory created on startup.

```arch
{
  "kind": "layered",
  "title": "Exposure Stage 1 Architecture",
  "layers": [
    {
      "id": "clients",
      "title": "Callers & Harness",
      "items": [
        { "id": "caller_feed", "label": "Feed (releases, advisories, exploited)" },
        { "id": "caller_scanner", "label": "Scanner (deployment scans)" },
        { "id": "caller_team", "label": "Team (own deployments, exposures)" },
        { "id": "caller_ops", "label": "Ops (plans, changes, tokens, summary)" },
        { "id": "caller_test", "label": "Test Harness (/health, /_test/*)" }
      ]
    },
    {
      "id": "http_layer",
      "title": "HTTP API & Guard Pipeline (FastAPI / Uvicorn)",
      "items": [
        { "id": "auth_guard", "label": "1-3. Auth, Role & Path ID Checks" },
        { "id": "strict_validator", "label": "4. Strict JSON, Schema & Header Validator" },
        { "id": "idempotency_gate", "label": "5. Idempotency Replay & Reuse Gate" },
        { "id": "clock_gate", "label": "6. Monotonic Day (stale_time) Gate" }
      ]
    },
    {
      "id": "domain_layer",
      "title": "Domain Services",
      "items": [
        { "id": "version_engine", "label": "Version & Range Engine" },
        { "id": "exposure_engine", "label": "Exposure Lifecycle & SLA Calculator" },
        { "id": "risk_planner", "label": "Risk Scorer & Multi-Advisory Patch Planner" },
        { "id": "transfer_service", "label": "Reset, Export & Validated Import Service" }
      ]
    },
    {
      "id": "storage_layer",
      "title": "Crash-Safe Persistence (SQLite WAL)",
      "items": [
        { "id": "db_core", "label": "meta, teams, tokens, used_tokens, deployments" },
        { "id": "db_vuln", "label": "releases, advisories, deployment_packages, exposures" },
        { "id": "db_ops", "label": "plans, idempotency_records" }
      ]
    }
  ],
  "flows": [
    { "from": "caller_feed", "to": "auth_guard", "label": "HTTP + Bearer" },
    { "from": "caller_scanner", "to": "auth_guard", "label": "HTTP + Bearer" },
    { "from": "caller_team", "to": "auth_guard", "label": "HTTP + Bearer" },
    { "from": "caller_ops", "to": "auth_guard", "label": "HTTP + Bearer" },
    { "from": "caller_test", "to": "transfer_service", "label": "HTTP (no auth)" },
    { "from": "auth_guard", "to": "strict_validator", "label": "401/403/404 ok" },
    { "from": "strict_validator", "to": "idempotency_gate", "label": "422 ok" },
    { "from": "idempotency_gate", "to": "clock_gate", "label": "new key" },
    { "from": "clock_gate", "to": "exposure_engine", "label": "state writes" },
    { "from": "clock_gate", "to": "risk_planner", "label": "POST /plans" },
    { "from": "exposure_engine", "to": "version_engine", "label": "compare/range" },
    { "from": "risk_planner", "to": "version_engine", "label": "newer versions" },
    { "from": "exposure_engine", "to": "db_vuln", "label": "atomic commit" },
    { "from": "risk_planner", "to": "db_ops", "label": "save plan" },
    { "from": "idempotency_gate", "to": "db_ops", "label": "lookup/save" },
    { "from": "auth_guard", "to": "db_core", "label": "token lookup" },
    { "from": "transfer_service", "to": "db_core", "label": "atomic replace/dump" },
    { "from": "transfer_service", "to": "db_vuln", "label": "atomic replace/dump" },
    { "from": "transfer_service", "to": "db_ops", "label": "atomic replace/dump" }
  ]
}
```

## 3. Target Repository Layout (`stage-1/`)

```text
stage-1/
  Dockerfile
  RUN.md
  requirements.txt
  app/
    __init__.py
    main.py          # FastAPI app, sync def routes (threadpool safe), raw-body pipeline, error envelope
    config.py        # PORT, DB_PATH resolution
    validation.py    # Strict JSON parser (no dup keys, no NaN/Inf), regexes, version/range/schema validators
    db.py            # SQLite init, WAL/FULL pragmas, RLock transaction wrapper, schema DDL
    domain.py        # Version comparison, SLA, exposure open/close/update, risk weight math
    planner.py       # Patch plan optimizer (Rule 3 & Rule 4 + multi-advisory net-weight optimization)
    service.py       # Endpoint handlers enforcing exact check order & atomic idempotency persistence
    transfer.py      # /_test/reset, /_test/export, /_test/import with schema + SHA-256 integrity validation
  tests/
    test_stage1.py   # Thorough unit + HTTP integration + concurrency + restart/persistence + planner benchmark tests
```

## 4. Data Model (SQLite Schema)

All tables created idempotently on startup (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;`):

1. `meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)`
   - Stores `highest_accepted_day` (default `"0"`).
2. `teams(team_id TEXT PRIMARY KEY)`
3. `tokens(token TEXT PRIMARY KEY, caller_id TEXT NOT NULL UNIQUE, role TEXT NOT NULL, team_id TEXT NULL)`
   - `caller_id`: stable identity independent of token rotations: `"role:feed"`, `"role:scanner"`, `"role:ops"`, or `"team:<team_id>"`.
   - `role`: `"feed" | "scanner" | "ops" | "team"`.
4. `used_tokens(token TEXT PRIMARY KEY)`
   - Every token ever assigned (from `_test/reset` or `POST /tokens`), never deleted on rotation. Guarantees `409 token_taken`.
5. `deployments(deployment_id TEXT PRIMARY KEY, team_id TEXT NOT NULL REFERENCES teams(team_id), criticality INTEGER NOT NULL, windows_json TEXT NOT NULL, last_scan_day INTEGER NULL)`
   - `windows_json`: JSON array of distinct ints `0..6` (sorted ascending).
6. `releases(package TEXT NOT NULL, version TEXT NOT NULL, v_major INTEGER NOT NULL, v_minor INTEGER NOT NULL, v_patch INTEGER NOT NULL, day INTEGER NOT NULL, PRIMARY KEY (package, version))`
   - Index on `(package, v_major, v_minor, v_patch)` for fast newer-version queries.
7. `advisories(advisory_id TEXT PRIMARY KEY, package TEXT NOT NULL, ranges_json TEXT NOT NULL, severity INTEGER NOT NULL, likelihood INTEGER NOT NULL, published_day INTEGER NOT NULL, exploited_day INTEGER NULL)`
   - Index on `(package)`.
8. `deployment_packages(deployment_id TEXT NOT NULL REFERENCES deployments(deployment_id), package TEXT NOT NULL, version TEXT NOT NULL, v_major INTEGER NOT NULL, v_minor INTEGER NOT NULL, v_patch INTEGER NOT NULL, PRIMARY KEY (deployment_id, package))`
   - Index on `(package)`.
9. `exposures(deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL, opened_day INTEGER NOT NULL, fix_by INTEGER NOT NULL, PRIMARY KEY (deployment_id, advisory_id))`
   - Sorted reads by `(deployment_id, advisory_id)` hit the primary key directly.
10. `plans(day INTEGER PRIMARY KEY, slots INTEGER NOT NULL, upgrades_json TEXT NOT NULL)`
11. `idempotency_records(caller_id TEXT NOT NULL, idem_key TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, body_hash TEXT NOT NULL, status_code INTEGER NOT NULL, response_json TEXT NOT NULL, PRIMARY KEY (caller_id, idem_key))`

### Crash-safety & Concurrency
- All mutating endpoints run inside a single `threading.RLock` + `BEGIN IMMEDIATE ... COMMIT` transaction.
- **Idempotency + state mutation + `highest_accepted_day` update happen in the SAME transaction**, so a `SIGKILL` before commit leaves nothing applied and a `SIGKILL` after commit guarantees replay, state, and clock all survived.
- Read-only endpoints acquire the same lock briefly (or read from a WAL snapshot connection) so reads are strictly linearizable and never see partial state or `SQLITE_BUSY`.
- Use synchronous FastAPI `def` route handlers (executed on Starlette's threadpool) so 50 concurrent requests never stall the asyncio event loop.

## 5. Exact Request Check Order & Validation Rules

**Do NOT use FastAPI Pydantic body parameters**, because FastAPI validates bodies before auth/role/path checks (violating §4 check order) and coerces types (`bool`/`float`/`str` -> `int`)!

Parse raw bytes (`await request.body()` in an async shim or via middleware/helper passing bytes to the locked sync handler) and enforce this exact order on every authenticated request:

1. **Token (`401 unauthenticated`)**: Parse `Authorization: Bearer <token>` (exact `Bearer ` prefix, non-empty token). Missing, malformed, or unknown token -> `401`.
2. **Caller role (`403 forbidden`)**: Verify caller is allowed on this endpoint.
3. **Path IDs (`404 not_found`)**: Check existence of `{advisory_id}` or `{deployment_id}` in path. For a `team` caller, another team's deployment is `404 not_found`, **not** `403`.
4. **Headers & Body (`422 validation_failed`)**:
   - On write endpoints requiring idempotency: require exactly one `Idempotency-Key` header of length `1..200` characters.
   - Strict JSON decode: reject malformed UTF-8/JSON, trailing garbage, `NaN`/`Infinity`/`-Infinity` (`parse_constant`), and duplicate object keys (`object_pairs_hook`).
   - Exact object key sets (reject any missing or unknown/extra field at top level and in nested objects).
   - Strict types: ints must satisfy `type(x) is int` (reject `bool` and `float`); strings must satisfy `type(x) is str`; lists must satisfy `type(x) is list`.
   - Regexes use `\A...\Z` (never `$`, which permits trailing `\n`):
     - Version: `\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z`
     - Package: `\A[a-z0-9][a-z0-9-]{0,63}\Z`
     - Id (`team_id`, `deployment_id`, `advisory_id`): `\A[A-Za-z0-9_.:-]{1,64}\Z`
   - Range bounds: `introduced` and `fixed` each version or `null`; if both non-null, `parse_ver(introduced) < parse_ver(fixed)`.
   - `day`: int `>= 0`. `severity`: int `0..100`. `likelihood`: int `0..1000`. `slots`: int `0..1000`. `criticality`: int `1..5`. `windows`: non-empty list of distinct ints `0..6`.
5. **Idempotency replay (`caller_id`, `Idempotency-Key`)**:
   - Look up `(caller_id, idem_key)` BEFORE `stale_time`.
   - Compute canonical JSON SHA-256 of validated parsed body (`json.dumps(body, sort_keys=True, separators=(",", ":"))`).
   - If found and `(method, path, body_hash)` matches -> return stored `(status_code, response_json)` verbatim (including stored refusal responses!).
   - If found and `(method, path, body_hash)` differs -> return `409 idempotency_key_reuse` (do not overwrite existing record).
6. **`stale_time` (`409 stale_time`)**:
   - If `day < highest_accepted_day` -> record refusal under `(caller_id, idem_key)` and return `409 stale_time`.
7. **State checks & atomic execution**:
   - Check domain conflicts (`409 already_released`, `409 already_exists`, `409 already_exploited`, `409 unknown_release`, `409 token_taken`, `409 already_planned`, or `404 not_found` for unknown `team_id` in `POST /tokens`).
   - On any refusal from step 6 or step 7, **persist `(status_code, error_json)` in `idempotency_records`** and do NOT raise `highest_accepted_day`.
   - On `200`/`201` success, apply state changes, set `highest_accepted_day = max(highest_accepted_day, day)`, persist response in `idempotency_records`, and commit.

Error envelope (all non-2xx responses, including 404/405 fallback handlers):
```json
{"error": {"code": "<code>", "message": "<text>"}}
```

## 6. Endpoint Contract Summary

| Method & Path | Caller | Idem | Success | Notable Errors |
|---|---|---|---|---|
| `GET /health` | any (no auth) | no | `200 {"status": "ok"}` | — |
| `POST /_test/reset` | any (no auth) | no | `204` | `422` (no state change) |
| `GET /_test/export` | any (no auth) | no | `200` snapshot JSON | — |
| `POST /_test/import` | any (no auth) | no | `204` | `422` (no state change) |
| `POST /tokens` | `ops` | yes | `200 {"token": {"role"\|"team_id": ..., "day": d}}` | `422` unless exact one of `role` (`"feed"`\|`"scanner"`) or `team_id`; `404` unknown team; `409 token_taken` |
| `POST /releases` | `feed` | yes | `201 {"release": {"package", "version", "day"}}` | `409 already_released` |
| `POST /advisories` | `feed` | yes | `201 {"advisory": {..., "published_day", "exploited_day": null}}` | `409 already_exists` (opens exposures if matching packages already run) |
| `POST /advisories/{id}/exploited` | `feed` | yes | `200 {"advisory": {..., "exploited_day": d}}` | `404`; `409 already_exploited` |
| `GET /advisories/{id}` | `ops` | no | `200 {"advisory": {...}}` | `404` |
| `POST /deployments/{id}/scans` | `scanner` | yes | `200 {"deployment": {...}}` | `404`; `422` dup pkg; `409 unknown_release` |
| `GET /deployments/{id}` | `team` (own), `ops` | no | `200 {"deployment": {..., "packages", "last_scan_day"}}` | `404` (incl. other team's); `packages` sorted by `package` |
| `POST /deployments/{id}/changes` | `ops` | yes | `200 {"deployment": {...}}` | `404`; `422` unless `day` + ≥1 of `criticality`/`windows` |
| `GET /exposures` | `team` (own), `ops` | no | `200 {"exposures": [...], "has_more": bool}` | `404` bad/foreign `deployment_id`; `422` bad `limit` (1..500, default 100) or `after` (`id/id`) |
| `POST /plans` | `ops` | yes | `201 {"plan": {"day", "slots", "upgrades": [...]}}` | `409 already_planned` |
| `GET /summary` | `ops` | no | `200 {"day", "open_exposures", "overdue", "exploited_open", "risk"}` | — |

### Key Subtle Cases
- **`POST /tokens` never echoes `token`**, and rejects `role: "ops"`, both `role` and `team_id`, or neither with `422`. Old token becomes immediately invalid (`401`); caller keeps all prior `idempotency_records`.
- **`POST /deployments/{id}/scans`** with `"packages": []` clears all installed packages and closes all open exposures. If a package changes version (`1.0.0` -> `1.1.0`) while remaining inside an advisory's range, the exposure stays open with its **original `opened_day` and `fix_by`**, and its `version` updates to `1.1.0`.
- **SLA (`fix_by`):** `opened_day + 7` (`severity >= 90`), `+ 30` (`70..89`), `+ 90` (`40..69`), `+ 180` (`< 40`). Never moves after opening (including after `POST /deployments/{id}/changes`).
- **`GET /exposures`:** sorted ascending by `(deployment_id, advisory_id)`. `after` continues strictly after `(after_dep, after_adv)`. `exploited` is `exploited_day is not None`; `overdue` is `highest_accepted_day > fix_by`.
- **Weight on day `d`:** `criticality * severity * (10 if exploited_day is not None and exploited_day <= d else 1) * (5 if d > fix_by else 1)` (using current deployment `criticality` on day `d`).
- **Fresh start state:** Before any `_test/reset` or `_test/import`, `/health` returns `200`, `highest_accepted_day == 0`, no tokens exist, authenticated calls return `401`, and `/_test/export` exports the valid empty snapshot.
- **`GET /_test/export` & `POST /_test/import`:** Envelope includes `{"format": "exposure-stage-1", "schema_version": 1, "payload": {...}, "sha256": "<hex>"}` (deterministic canonical JSON hash). Import validates format marker, schema version, SHA-256 integrity, exact field schemas, regexes, range invariants, foreign keys, uniqueness, and replaces all tables in one atomic transaction. Any mismatch -> `422 validation_failed` with zero state mutation.

## 7. Patch Planning Algorithm (§10, §14)

Must obey **all** rules in §1:
- Rule 1: Planning never mutates what deployments run.
- Rule 3: Only deployments with `day % 7 in windows`; only packages the deployment currently runs (`v_cur`); only released versions `v_target > v_cur`; at most `slots` upgrades; at most one upgrade per `(deployment_id, package)`.
- Rule 4: Fewer than `slots` upgrades **only** when no further allowed upgrade would close an open exposure.

### Multi-Advisory Net-Weight Optimizer (Beats §14 Baseline)
Instead of §14's single-advisory greedy policy (which may waste a slot upgrading only to `1.2.0` when `1.3.0` closes two advisories with one slot):
1. Pre-index open exposures by `(deployment_id, package)` and released versions by `package` (sorted ascending as `(major, minor, patch)` tuples).
2. For each deployment with `day % 7 in windows` and each `(package, v_cur)` it runs that has at least one open exposure:
   - Gather all released versions `v_target > v_cur` for `package`.
   - For each `v_target`, compute:
     - `closed_count`: number of open exposures on `(dep, pkg)` where `v_target` lies outside all ranges of that advisory.
     - Skip `v_target` if `closed_count == 0` (must close at least one open exposure).
     - `weight_closed`: sum of `weight(exp, day)` for closed open exposures.
     - `weight_opened`: sum of `weight(adv, day)` for advisories on `package` that are NOT currently open on `v_cur` but contain `v_target` (using `fix_by = day + sla(severity)` so `day > fix_by` is false).
     - `net_saved = weight_closed - weight_opened`.
     - `future_bonus`: exact integer tie-breaker capturing upcoming `fix_by` escalation urgency and exploitation risk (`likelihood` * `9` * `base_weight` / `1` scaled uniformly with integers, favoring closing high-likelihood and soon-overdue advisories and minimizing newly exposed severity).
   - Select the single best `v_target` for this `(deployment_id, package)` maximizing:
     `(net_saved, future_bonus, closed_count, -v_major, -v_minor, -v_patch)` (prefers oldest version on exact tie for minimal churn).
3. Partition eligible `(deployment_id, package)` best candidates:
   - Positive-gain candidates (`net_saved > 0`), sorted by `(-net_saved, -future_bonus, deployment_id, package)`.
   - Non-positive-gain candidates (`net_saved <= 0`, still closing ≥1 open exposure), sorted by `(-net_saved, -future_bonus, deployment_id, package)`.
4. Take up to `slots` upgrades from positive-gain first, then fill any remaining slots from non-positive-gain (guarantees Rule 4 even in adversarial range-overlap cases).
5. Complexity: only considers windowed deployments with open exposures; at max volume completes in `< 5 ms` with exact integer arithmetic.

## 8. Packaging (`Dockerfile` & `RUN.md`)

- Base image: `python:3.12-slim` (or `3.13-slim`), `WORKDIR /app`, pinned `requirements.txt` (`fastapi`, `uvicorn[standard]` or `uvicorn`, `httpx` in dev/test only or excluded from runtime image if desired).
- Create `/data` directory inside image, set `ENV DB_PATH=/data/exposure.db PORT=8000 PYTHONUNBUFFERED=1`.
- `CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1"]`.
- No outbound network access required at runtime.
- `RUN.md` provides exact `docker build`, `docker run -e PORT=8000 -p 8000:8000 ...`, restart verification, and local non-Docker run commands (`pip install -r requirements.txt` + `uvicorn`).

## 9. Acceptance Checklist

### Functional & Spec Compliance
- [ ] All 15 routes implemented with exact paths, HTTP methods, status codes, and response shapes.
- [ ] Exact check order verified: `401` -> `403` -> `404` -> `422` -> idempotency replay/`409 idempotency_key_reuse` -> `409 stale_time` -> domain conflicts (`409`/`404`).
- [ ] Raw JSON validator rejects extra fields (top-level & nested), missing fields, duplicate keys, `NaN`/`Infinity`, `bool`-as-`int`, `float`-as-`int`, leading zeroes in versions (`01.0.0`), >9-digit version parts, trailing newlines on regexes, `introduced >= fixed`, duplicate packages in scans, invalid `role`/both `role`+`team_id` in `/tokens`, bad `limit`/`after` in `/exposures`.
- [ ] `POST /tokens` rotates caller token, invalidates old token immediately, rejects any previously held token (`409 token_taken`), never echoes token, and preserves caller's idempotency history.
- [ ] Exposure lifecycle: opens via scan or advisory publication; closes via scan; version updates within range preserve `opened_day` and `fix_by`; close-then-reopen creates new exposure with new `opened_day` and `fix_by`.
- [ ] Deployment changes update `criticality`/`windows` from that day forward without shifting existing `fix_by` days.
- [ ] `GET /exposures` sorting, team isolation (`404` on foreign deployment), `limit`, `after` pagination, `has_more`, `exploited`, `overdue`.
- [ ] `GET /summary` exact counts and exact integer `risk` sum on `highest_accepted_day`.
- [ ] `POST /plans` satisfies Rules 1, 3, and 4 (including `slots=0`, overlapping advisory ranges, and full-slot utilization), returns `409 already_planned` on same day, and achieves `<=` (strictly lower on multi-advisory scenarios) quarter loss compared to §14 starting policy.
- [ ] Idempotency: scoped to caller identity across token rotation; replays stored `200`/`201` AND refusal (`409`/`404`) responses before `stale_time`; detects different body or path with `409 idempotency_key_reuse`; survives process restart.
- [ ] State transfer: `GET /_test/export` -> `POST /_test/import` preserves full state including tokens, token history, exposures, plans, `highest_accepted_day`, and idempotency records; foreign/tampered JSON returns `422` without mutating state.
- [ ] Durability: state survives abrupt process kill (`SIGKILL`/hard stop) and restart against same SQLite file.

### Performance & Packaging
- [ ] Handles 50 concurrent in-flight requests cleanly (no `SQLITE_BUSY`, no 500s).
- [ ] Max-scale benchmark (20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 pkgs/deployment, 180 days): all normal requests `< 1 s` (target `< 100 ms`), `_test/reset` and `_test/import` `< 10 s`.
- [ ] `stage-1/Dockerfile`, `stage-1/requirements.txt` (pinned), and `stage-1/RUN.md` present, offline-runtime compliant, honoring `PORT`.
- [ ] Automated test suite `stage-1/tests/test_stage1.py` passes cleanly.
