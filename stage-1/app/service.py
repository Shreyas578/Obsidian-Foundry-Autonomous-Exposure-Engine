"""Core endpoint handlers enforcing exact check order, bigint days, and atomic idempotency."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Callable

from .db import INT64_MAX, Database, db_day, py_day
from .domain import (
    exposure_weight,
    parse_ranges,
    parse_version,
    sla_days,
    version_in_parsed_ranges,
)
from .planner import compute_patch_plan
from .validation import (
    ApiError,
    body_sha256,
    canonical_json,
    parse_exposures_after,
    parse_exposures_limit,
    parse_strict_json,
    validate_advisory_body,
    validate_change_body,
    validate_exploited_body,
    validate_idempotency_key,
    validate_plan_body,
    validate_release_body,
    validate_scan_body,
    validate_token_body,
)

ALLOWED_EXPOSURE_QUERY_KEYS = frozenset({"deployment_id", "limit", "after"})


@dataclass(slots=True)
class Caller:
    caller_id: str
    role: str
    team_id: str | None


def _get_highest_day(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT value FROM meta WHERE key = 'highest_accepted_day'"
    ).fetchone()
    return int(row[0]) if row else 0


def _set_highest_day(conn: sqlite3.Connection, day: int) -> None:
    conn.execute(
        "UPDATE meta SET value = ? WHERE key = 'highest_accepted_day'",
        (str(day),),
    )


def _has_bigint_days(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT value FROM meta WHERE key = 'has_bigint_days'"
    ).fetchone()
    return bool(row and row[0] == "1")


def _mark_bigint_days(conn: sqlite3.Connection) -> None:
    conn.execute(
        "UPDATE meta SET value = '1' WHERE key = 'has_bigint_days'"
    )


def _authenticate(conn: sqlite3.Connection, auth_headers: list[str]) -> Caller:
    if len(auth_headers) != 1:
        raise ApiError(401, "unauthenticated", "Missing or invalid Authorization header")
    header = auth_headers[0]
    if not header.startswith("Bearer "):
        raise ApiError(401, "unauthenticated", "Authorization header must use Bearer scheme")
    token = header[7:]
    if not token or token.strip() != token or any(c.isspace() for c in token):
        raise ApiError(401, "unauthenticated", "Missing or invalid bearer token")
    row = conn.execute(
        "SELECT caller_id, role, team_id FROM tokens WHERE token = ?",
        (token,),
    ).fetchone()
    if row is None:
        raise ApiError(401, "unauthenticated", "Unknown bearer token")
    return Caller(caller_id=row[0], role=row[1], team_id=row[2])


def _require_role(caller: Caller, allowed: frozenset[str]) -> None:
    if caller.role not in allowed:
        raise ApiError(403, "forbidden", f"Role '{caller.role}' is not allowed on this endpoint")


def _check_idempotency(
    conn: sqlite3.Connection,
    caller_id: str,
    idem_key: str,
    method: str,
    path: str,
    bhash: str,
) -> tuple[int, str] | None:
    row = conn.execute(
        "SELECT method, path, body_hash, status_code, response_json "
        "FROM idempotency_records WHERE caller_id = ? AND idem_key = ?",
        (caller_id, idem_key),
    ).fetchone()
    if row is None:
        return None
    if row[0] != method or row[1] != path or row[2] != bhash:
        raise ApiError(
            409,
            "idempotency_key_reuse",
            "Idempotency-Key was already used with a different request path or body",
        )
    return (row[3], row[4])


def _save_idempotency(
    conn: sqlite3.Connection,
    caller_id: str,
    idem_key: str,
    method: str,
    path: str,
    bhash: str,
    status_code: int,
    response_json: str,
) -> None:
    conn.execute(
        "INSERT INTO idempotency_records "
        "(caller_id, idem_key, method, path, body_hash, status_code, response_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (caller_id, idem_key, method, path, bhash, status_code, response_json),
    )


def _advisory_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "advisory_id": row["advisory_id"],
        "package": row["package"],
        "ranges": json.loads(row["ranges_json"]),
        "severity": row["severity"],
        "likelihood": row["likelihood"],
        "published_day": py_day(row["published_day"]),
        "exploited_day": py_day(row["exploited_day"]),
    }


def _deployment_dict(conn: sqlite3.Connection, dep_row: sqlite3.Row) -> dict[str, Any]:
    pkgs = [
        {"package": r["package"], "version": r["version"]}
        for r in conn.execute(
            "SELECT package, version FROM deployment_packages "
            "WHERE deployment_id = ? ORDER BY package",
            (dep_row["deployment_id"],),
        ).fetchall()
    ]
    return {
        "deployment_id": dep_row["deployment_id"],
        "team_id": dep_row["team_id"],
        "criticality": dep_row["criticality"],
        "windows": json.loads(dep_row["windows_json"]),
        "packages": pkgs,
        "last_scan_day": py_day(dep_row["last_scan_day"]),
    }


class ExposureService:
    """Implements all Stage 1 authenticated endpoints with atomic SQLite semantics."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def _run_write(
        self,
        *,
        auth_headers: list[str],
        idem_headers: list[str],
        allowed_roles: frozenset[str],
        method: str,
        path: str,
        raw_body: bytes,
        path_check: Callable[[sqlite3.Connection, Caller], Any] | None,
        validator: Callable[[Any], dict[str, Any]],
        executor: Callable[[sqlite3.Connection, Caller, dict[str, Any], Any], tuple[int, dict[str, Any]]],
        mutates_summary: bool = False,
    ) -> tuple[int, str]:
        """Execute a mutating request following the exact §4 check order atomically."""
        with self.db.write_tx() as conn:
            # 1. Token -> 401
            caller = _authenticate(conn, auth_headers)
            # 2. Role -> 403
            _require_role(caller, allowed_roles)
            # 3. Path IDs -> 404
            path_obj = path_check(conn, caller) if path_check is not None else None
            # 4. Header & Body -> 422
            idem_key = validate_idempotency_key(idem_headers)
            parsed = parse_strict_json(raw_body)
            data = validator(parsed)
            # Hash validated raw parsed JSON so array order differences (e.g. windows [3,0] vs [0,3])
            # behave consistently with scan packages.
            bhash = body_sha256(parsed)
            # 5. Idempotency replay / reuse -> stored response or 409 idempotency_key_reuse
            replay = _check_idempotency(conn, caller.caller_id, idem_key, method, path, bhash)
            if replay is not None:
                return replay
            # 6. stale_time -> 409 (persisted in idempotency_records)
            highest_day = _get_highest_day(conn)
            day = data["day"]
            if day < highest_day:
                err = ApiError(
                    409,
                    "stale_time",
                    f"Request day {day} is lower than highest accepted day {highest_day}",
                )
                resp_json = canonical_json(err.to_payload())
                _save_idempotency(
                    conn, caller.caller_id, idem_key, method, path, bhash, err.status_code, resp_json
                )
                return (err.status_code, resp_json)
            # 7. State checks & mutation
            try:
                status_code, payload = executor(conn, caller, data, path_obj)
            except ApiError as err:
                resp_json = canonical_json(err.to_payload())
                _save_idempotency(
                    conn, caller.caller_id, idem_key, method, path, bhash, err.status_code, resp_json
                )
                return (err.status_code, resp_json)

            resp_json = canonical_json(payload)
            if status_code in (200, 201):
                if day > highest_day:
                    _set_highest_day(conn, day)
                    self.db.mark_summary_dirty()
                if day > INT64_MAX:
                    _mark_bigint_days(conn)
                if mutates_summary:
                    self.db.mark_summary_dirty()
            _save_idempotency(
                conn, caller.caller_id, idem_key, method, path, bhash, status_code, resp_json
            )
            return (status_code, resp_json)

    # ── POST /tokens ──────────────────────────────────────────────────────────
    def rotate_token(
        self, auth_headers: list[str], idem_headers: list[str], path: str, raw_body: bytes
    ) -> tuple[int, str]:
        def _exec(
            conn: sqlite3.Connection, _caller: Caller, data: dict[str, Any], _p: Any
        ) -> tuple[int, dict[str, Any]]:
            new_token = data["token"]
            day = data["day"]
            if "role" in data:
                target_role = data["role"]
                target_caller_id = f"role:{target_role}"
                target_team_id = None
                resp_body = {"token": {"role": target_role, "day": day}}
            else:
                target_team_id = data["team_id"]
                exists = conn.execute(
                    "SELECT 1 FROM teams WHERE team_id = ?", (target_team_id,)
                ).fetchone()
                if exists is None:
                    raise ApiError(404, "not_found", f"Unknown team_id: {target_team_id}")
                target_role = "team"
                target_caller_id = f"team:{target_team_id}"
                resp_body = {"token": {"team_id": target_team_id, "day": day}}

            taken = conn.execute(
                "SELECT 1 FROM used_tokens WHERE token = ?", (new_token,)
            ).fetchone()
            if taken is not None:
                raise ApiError(409, "token_taken", "Token is already held or was previously used")

            conn.execute("DELETE FROM tokens WHERE caller_id = ?", (target_caller_id,))
            conn.execute(
                "INSERT INTO tokens (token, caller_id, role, team_id) VALUES (?, ?, ?, ?)",
                (new_token, target_caller_id, target_role, target_team_id),
            )
            conn.execute("INSERT INTO used_tokens (token) VALUES (?)", (new_token,))
            return (200, resp_body)

        return self._run_write(
            auth_headers=auth_headers,
            idem_headers=idem_headers,
            allowed_roles=frozenset({"ops"}),
            method="POST",
            path=path,
            raw_body=raw_body,
            path_check=None,
            validator=validate_token_body,
            executor=_exec,
        )

    # ── POST /releases ────────────────────────────────────────────────────────
    def create_release(
        self, auth_headers: list[str], idem_headers: list[str], path: str, raw_body: bytes
    ) -> tuple[int, str]:
        def _exec(
            conn: sqlite3.Connection, _caller: Caller, data: dict[str, Any], _p: Any
        ) -> tuple[int, dict[str, Any]]:
            pkg = data["package"]
            ver = data["version"]
            day = data["day"]
            exists = conn.execute(
                "SELECT 1 FROM releases WHERE package = ? AND version = ?",
                (pkg, ver),
            ).fetchone()
            if exists is not None:
                raise ApiError(409, "already_released", f"Release {pkg}@{ver} already exists")
            vt = parse_version(ver)
            conn.execute(
                "INSERT INTO releases (package, version, v_major, v_minor, v_patch, day) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (pkg, ver, vt[0], vt[1], vt[2], db_day(day)),
            )
            return (201, {"release": {"package": pkg, "version": ver, "day": day}})

        return self._run_write(
            auth_headers=auth_headers,
            idem_headers=idem_headers,
            allowed_roles=frozenset({"feed"}),
            method="POST",
            path=path,
            raw_body=raw_body,
            path_check=None,
            validator=validate_release_body,
            executor=_exec,
        )

    # ── POST /advisories ──────────────────────────────────────────────────────
    def create_advisory(
        self, auth_headers: list[str], idem_headers: list[str], path: str, raw_body: bytes
    ) -> tuple[int, str]:
        def _exec(
            conn: sqlite3.Connection, _caller: Caller, data: dict[str, Any], _p: Any
        ) -> tuple[int, dict[str, Any]]:
            adv_id = data["advisory_id"]
            pkg = data["package"]
            ranges = data["ranges"]
            severity = data["severity"]
            likelihood = data["likelihood"]
            day = data["day"]

            exists = conn.execute(
                "SELECT 1 FROM advisories WHERE advisory_id = ?", (adv_id,)
            ).fetchone()
            if exists is not None:
                raise ApiError(409, "already_exists", f"Advisory {adv_id} already exists")

            conn.execute(
                "INSERT INTO advisories (advisory_id, package, ranges_json, severity, "
                "likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, NULL)",
                (adv_id, pkg, canonical_json(ranges), severity, likelihood, db_day(day)),
            )

            # Open exposures for any deployment currently running a matching version.
            parsed_rngs = parse_ranges(ranges)
            fix_by = day + sla_days(severity)
            if fix_by > INT64_MAX:
                _mark_bigint_days(conn)
            day_db = db_day(day)
            fix_by_db = db_day(fix_by)
            rows = conn.execute(
                "SELECT deployment_id, version, v_major, v_minor, v_patch "
                "FROM deployment_packages WHERE package = ?",
                (pkg,),
            ).fetchall()
            new_exposures: list[tuple[str, str, str, str, int | str, int | str]] = []
            for r in rows:
                vt = (r["v_major"], r["v_minor"], r["v_patch"])
                if version_in_parsed_ranges(vt, parsed_rngs):
                    new_exposures.append((r["deployment_id"], adv_id, pkg, r["version"], day_db, fix_by_db))
            if new_exposures:
                conn.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, package, version, "
                    "opened_day, fix_by) VALUES (?, ?, ?, ?, ?, ?)",
                    new_exposures,
                )

            return (
                201,
                {
                    "advisory": {
                        "advisory_id": adv_id,
                        "package": pkg,
                        "ranges": ranges,
                        "severity": severity,
                        "likelihood": likelihood,
                        "published_day": day,
                        "exploited_day": None,
                    }
                },
            )

        return self._run_write(
            auth_headers=auth_headers,
            idem_headers=idem_headers,
            allowed_roles=frozenset({"feed"}),
            method="POST",
            path=path,
            raw_body=raw_body,
            path_check=None,
            validator=validate_advisory_body,
            executor=_exec,
            mutates_summary=True,
        )

    # ── POST /advisories/{advisory_id}/exploited ──────────────────────────────
    def mark_exploited(
        self,
        advisory_id: str,
        auth_headers: list[str],
        idem_headers: list[str],
        path: str,
        raw_body: bytes,
    ) -> tuple[int, str]:
        def _path_check(conn: sqlite3.Connection, _caller: Caller) -> sqlite3.Row:
            row = conn.execute(
                "SELECT advisory_id, package, ranges_json, severity, likelihood, "
                "published_day, exploited_day FROM advisories WHERE advisory_id = ?",
                (advisory_id,),
            ).fetchone()
            if row is None:
                raise ApiError(404, "not_found", f"Unknown advisory_id: {advisory_id}")
            return row

        def _exec(
            conn: sqlite3.Connection, _caller: Caller, data: dict[str, Any], row: sqlite3.Row
        ) -> tuple[int, dict[str, Any]]:
            if row["exploited_day"] is not None:
                raise ApiError(409, "already_exploited", f"Advisory {advisory_id} is already exploited")
            day = data["day"]
            conn.execute(
                "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?",
                (db_day(day), advisory_id),
            )
            updated = conn.execute(
                "SELECT advisory_id, package, ranges_json, severity, likelihood, "
                "published_day, exploited_day FROM advisories WHERE advisory_id = ?",
                (advisory_id,),
            ).fetchone()
            return (200, {"advisory": _advisory_dict(updated)})

        return self._run_write(
            auth_headers=auth_headers,
            idem_headers=idem_headers,
            allowed_roles=frozenset({"feed"}),
            method="POST",
            path=path,
            raw_body=raw_body,
            path_check=_path_check,
            validator=validate_exploited_body,
            executor=_exec,
            mutates_summary=True,
        )

    # ── GET /advisories/{advisory_id} ─────────────────────────────────────────
    def get_advisory(self, advisory_id: str, auth_headers: list[str]) -> tuple[int, str]:
        with self.db.read_tx() as conn:
            caller = _authenticate(conn, auth_headers)
            _require_role(caller, frozenset({"ops"}))
            row = conn.execute(
                "SELECT advisory_id, package, ranges_json, severity, likelihood, "
                "published_day, exploited_day FROM advisories WHERE advisory_id = ?",
                (advisory_id,),
            ).fetchone()
            if row is None:
                raise ApiError(404, "not_found", f"Unknown advisory_id: {advisory_id}")
            return (200, canonical_json({"advisory": _advisory_dict(row)}))

    # ── POST /deployments/{deployment_id}/scans ───────────────────────────────
    def record_scan(
        self,
        deployment_id: str,
        auth_headers: list[str],
        idem_headers: list[str],
        path: str,
        raw_body: bytes,
    ) -> tuple[int, str]:
        def _path_check(conn: sqlite3.Connection, _caller: Caller) -> sqlite3.Row:
            row = conn.execute(
                "SELECT deployment_id, team_id, criticality, windows_json, last_scan_day "
                "FROM deployments WHERE deployment_id = ?",
                (deployment_id,),
            ).fetchone()
            if row is None:
                raise ApiError(404, "not_found", f"Unknown deployment_id: {deployment_id}")
            return row

        def _exec(
            conn: sqlite3.Connection, _caller: Caller, data: dict[str, Any], _dep: sqlite3.Row
        ) -> tuple[int, dict[str, Any]]:
            day = data["day"]
            packages = data["packages"]

            # Verify every (package, version) has been released.
            new_pkgs: dict[str, tuple[str, tuple[int, int, int]]] = {}
            for item in packages:
                pkg = item["package"]
                ver = item["version"]
                rel = conn.execute(
                    "SELECT 1 FROM releases WHERE package = ? AND version = ?",
                    (pkg, ver),
                ).fetchone()
                if rel is None:
                    raise ApiError(409, "unknown_release", f"Release {pkg}@{ver} has not been released")
                new_pkgs[pkg] = (ver, parse_version(ver))

            # Replace installed packages and update last_scan_day.
            conn.execute(
                "DELETE FROM deployment_packages WHERE deployment_id = ?",
                (deployment_id,),
            )
            if new_pkgs:
                conn.executemany(
                    "INSERT INTO deployment_packages "
                    "(deployment_id, package, version, v_major, v_minor, v_patch) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (deployment_id, pkg, ver, vt[0], vt[1], vt[2])
                        for pkg, (ver, vt) in new_pkgs.items()
                    ],
                )
            conn.execute(
                "UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?",
                (db_day(day), deployment_id),
            )

            # Reconcile exposures for this deployment.
            existing_exps = {
                r["advisory_id"]: (r["package"], r["version"])
                for r in conn.execute(
                    "SELECT advisory_id, package, version FROM exposures WHERE deployment_id = ?",
                    (deployment_id,),
                ).fetchall()
            }

            matching_advs: dict[str, tuple[str, str, int]] = {}
            if new_pkgs:
                pkg_list = list(new_pkgs.keys())
                placeholders = ",".join("?" for _ in pkg_list)
                adv_rows = conn.execute(
                    f"SELECT advisory_id, package, ranges_json, severity FROM advisories "
                    f"WHERE package IN ({placeholders})",
                    pkg_list,
                ).fetchall()
                for ar in adv_rows:
                    pkg = ar["package"]
                    ver, vt = new_pkgs[pkg]
                    if version_in_parsed_ranges(vt, parse_ranges(json.loads(ar["ranges_json"]))):
                        matching_advs[ar["advisory_id"]] = (pkg, ver, ar["severity"])

            # Close exposures no longer holding.
            to_close = [aid for aid in existing_exps if aid not in matching_advs]
            if to_close:
                conn.executemany(
                    "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                    [(deployment_id, aid) for aid in to_close],
                )

            # Keep open exposures (updating version only; preserving opened_day and fix_by).
            to_update = [
                (ver, deployment_id, aid)
                for aid, (_pkg, ver, _sev) in matching_advs.items()
                if aid in existing_exps and existing_exps[aid][1] != ver
            ]
            if to_update:
                conn.executemany(
                    "UPDATE exposures SET version = ? WHERE deployment_id = ? AND advisory_id = ?",
                    to_update,
                )

            # Open newly holding exposures.
            day_db = db_day(day)
            to_open: list[tuple[str, str, str, str, int | str, int | str]] = []
            for aid, (pkg, ver, sev) in matching_advs.items():
                if aid not in existing_exps:
                    fix_by = day + sla_days(sev)
                    if fix_by > INT64_MAX:
                        _mark_bigint_days(conn)
                    to_open.append((deployment_id, aid, pkg, ver, day_db, db_day(fix_by)))
            if to_open:
                conn.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, package, version, "
                    "opened_day, fix_by) VALUES (?, ?, ?, ?, ?, ?)",
                    to_open,
                )

            updated = conn.execute(
                "SELECT deployment_id, team_id, criticality, windows_json, last_scan_day "
                "FROM deployments WHERE deployment_id = ?",
                (deployment_id,),
            ).fetchone()
            return (200, {"deployment": _deployment_dict(conn, updated)})

        return self._run_write(
            auth_headers=auth_headers,
            idem_headers=idem_headers,
            allowed_roles=frozenset({"scanner"}),
            method="POST",
            path=path,
            raw_body=raw_body,
            path_check=_path_check,
            validator=validate_scan_body,
            executor=_exec,
            mutates_summary=True,
        )

    # ── GET /deployments/{deployment_id} ──────────────────────────────────────
    def get_deployment(self, deployment_id: str, auth_headers: list[str]) -> tuple[int, str]:
        with self.db.read_tx() as conn:
            caller = _authenticate(conn, auth_headers)
            _require_role(caller, frozenset({"team", "ops"}))
            row = conn.execute(
                "SELECT deployment_id, team_id, criticality, windows_json, last_scan_day "
                "FROM deployments WHERE deployment_id = ?",
                (deployment_id,),
            ).fetchone()
            if row is None:
                raise ApiError(404, "not_found", f"Unknown deployment_id: {deployment_id}")
            if caller.role == "team" and row["team_id"] != caller.team_id:
                raise ApiError(404, "not_found", f"Unknown deployment_id: {deployment_id}")
            return (200, canonical_json({"deployment": _deployment_dict(conn, row)}))

    # ── POST /deployments/{deployment_id}/changes ─────────────────────────────
    def change_deployment(
        self,
        deployment_id: str,
        auth_headers: list[str],
        idem_headers: list[str],
        path: str,
        raw_body: bytes,
    ) -> tuple[int, str]:
        def _path_check(conn: sqlite3.Connection, _caller: Caller) -> sqlite3.Row:
            row = conn.execute(
                "SELECT deployment_id, team_id, criticality, windows_json, last_scan_day "
                "FROM deployments WHERE deployment_id = ?",
                (deployment_id,),
            ).fetchone()
            if row is None:
                raise ApiError(404, "not_found", f"Unknown deployment_id: {deployment_id}")
            return row

        def _exec(
            conn: sqlite3.Connection, _caller: Caller, data: dict[str, Any], row: sqlite3.Row
        ) -> tuple[int, dict[str, Any]]:
            new_crit = data.get("criticality", row["criticality"])
            new_windows_json = (
                canonical_json(data["windows"]) if "windows" in data else row["windows_json"]
            )
            conn.execute(
                "UPDATE deployments SET criticality = ?, windows_json = ? WHERE deployment_id = ?",
                (new_crit, new_windows_json, deployment_id),
            )
            updated = conn.execute(
                "SELECT deployment_id, team_id, criticality, windows_json, last_scan_day "
                "FROM deployments WHERE deployment_id = ?",
                (deployment_id,),
            ).fetchone()
            return (200, {"deployment": _deployment_dict(conn, updated)})

        return self._run_write(
            auth_headers=auth_headers,
            idem_headers=idem_headers,
            allowed_roles=frozenset({"ops"}),
            method="POST",
            path=path,
            raw_body=raw_body,
            path_check=_path_check,
            validator=validate_change_body,
            executor=_exec,
            mutates_summary=True,
        )

    # ── GET /exposures ────────────────────────────────────────────────────────
    def list_exposures(
        self, auth_headers: list[str], query_items: list[tuple[str, str]]
    ) -> tuple[int, str]:
        with self.db.read_tx() as conn:
            caller = _authenticate(conn, auth_headers)
            _require_role(caller, frozenset({"team", "ops"}))

            # Collect query params preserving duplicate detection.
            grouped: dict[str, list[str]] = {}
            for k, v in query_items:
                grouped.setdefault(k, []).append(v)

            # Check deployment_id existence/ownership (404) before param validation (422).
            dep_filter: str | None = None
            if "deployment_id" in grouped and len(grouped["deployment_id"]) == 1:
                dep_id = grouped["deployment_id"][0]
                row = conn.execute(
                    "SELECT team_id FROM deployments WHERE deployment_id = ?",
                    (dep_id,),
                ).fetchone()
                if row is None:
                    raise ApiError(404, "not_found", f"Unknown deployment_id: {dep_id}")
                if caller.role == "team" and row[0] != caller.team_id:
                    raise ApiError(404, "not_found", f"Unknown deployment_id: {dep_id}")
                dep_filter = dep_id

            unknown = set(grouped.keys()) - ALLOWED_EXPOSURE_QUERY_KEYS
            if unknown:
                raise ApiError(422, "validation_failed", f"Unexpected query parameters: {sorted(unknown)}")
            for k, vals in grouped.items():
                if len(vals) != 1:
                    raise ApiError(422, "validation_failed", f"Duplicate query parameter: {k}")

            limit = parse_exposures_limit(grouped["limit"][0] if "limit" in grouped else None)
            after = parse_exposures_after(grouped["after"][0] if "after" in grouped else None)

            highest_day = _get_highest_day(conn)
            where_parts: list[str] = []
            params: list[Any] = []

            if caller.role == "team":
                where_parts.append("d.team_id = ?")
                params.append(caller.team_id)
            if dep_filter is not None:
                where_parts.append("e.deployment_id = ?")
                params.append(dep_filter)
            if after is not None:
                where_parts.append("(e.deployment_id > ? OR (e.deployment_id = ? AND e.advisory_id > ?))")
                params.extend([after[0], after[0], after[1]])

            where_sql = f"WHERE {' AND '.join(where_parts)}" if where_parts else ""
            params.append(limit + 1)

            cur = conn.cursor()
            cur.row_factory = None
            rows = cur.execute(
                f"SELECT e.deployment_id, e.advisory_id, e.package, e.version, "
                f"e.opened_day, e.fix_by, a.exploited_day "
                f"FROM exposures e "
                f"JOIN deployments d ON d.deployment_id = e.deployment_id "
                f"JOIN advisories a ON a.advisory_id = e.advisory_id "
                f"{where_sql} "
                f"ORDER BY e.deployment_id, e.advisory_id "
                f"LIMIT ?",
                params,
            ).fetchall()

            has_more = len(rows) > limit
            exposures = [
                {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "package": pkg,
                    "version": ver,
                    "opened_day": opened if type(opened) is int else int(opened),
                    "fix_by": fix_by_int,
                    "exploited": exp_day is not None,
                    "overdue": highest_day > fix_by_int,
                }
                for did, aid, pkg, ver, opened, fix_by, exp_day in rows[:limit]
                for fix_by_int in (fix_by if type(fix_by) is int else int(fix_by),)
            ]
            return (200, canonical_json({"exposures": exposures, "has_more": has_more}))

    # ── POST /plans ───────────────────────────────────────────────────────────
    def create_plan(
        self, auth_headers: list[str], idem_headers: list[str], path: str, raw_body: bytes
    ) -> tuple[int, str]:
        def _exec(
            conn: sqlite3.Connection, _caller: Caller, data: dict[str, Any], _p: Any
        ) -> tuple[int, dict[str, Any]]:
            day = data["day"]
            day_str = str(day)
            slots = data["slots"]
            exists = conn.execute("SELECT 1 FROM plans WHERE day_str = ?", (day_str,)).fetchone()
            if exists is not None:
                raise ApiError(409, "already_planned", f"A plan already exists for day {day}")
            upgrades = compute_patch_plan(conn, day, slots)
            conn.execute(
                "INSERT INTO plans (day_str, slots, upgrades_json) VALUES (?, ?, ?)",
                (day_str, slots, canonical_json(upgrades)),
            )
            return (201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}})

        return self._run_write(
            auth_headers=auth_headers,
            idem_headers=idem_headers,
            allowed_roles=frozenset({"ops"}),
            method="POST",
            path=path,
            raw_body=raw_body,
            path_check=None,
            validator=validate_plan_body,
            executor=_exec,
        )

    # ── GET /summary ──────────────────────────────────────────────────────────
    def get_summary(self, auth_headers: list[str]) -> tuple[int, str]:
        # Capture epoch before opening the SQLite snapshot so a concurrent write
        # cannot cause a pre-write snapshot to be stored under a newer epoch.
        epoch, cached = self.db.get_summary_cache()
        with self.db.read_tx() as conn:
            caller = _authenticate(conn, auth_headers)
            _require_role(caller, frozenset({"ops"}))
            if cached is not None:
                return (200, cached)

            highest_day = _get_highest_day(conn)
            if not _has_bigint_days(conn):
                row = conn.execute(
                    "SELECT "
                    "  COUNT(*), "
                    "  COALESCE(SUM(CASE WHEN ? > e.fix_by THEN 1 ELSE 0 END), 0), "
                    "  COALESCE(SUM(CASE WHEN a.exploited_day IS NOT NULL THEN 1 ELSE 0 END), 0), "
                    "  COALESCE(SUM("
                    "    d.criticality * a.severity "
                    "    * (CASE WHEN a.exploited_day IS NOT NULL AND a.exploited_day <= ? THEN 10 ELSE 1 END) "
                    "    * (CASE WHEN ? > e.fix_by THEN 5 ELSE 1 END)"
                    "  ), 0) "
                    "FROM exposures e "
                    "JOIN deployments d ON d.deployment_id = e.deployment_id "
                    "JOIN advisories a ON a.advisory_id = e.advisory_id",
                    (highest_day, highest_day, highest_day),
                ).fetchone()
                open_exposures, overdue, exploited_open, risk = row[0], row[1], row[2], row[3]
            else:
                cur = conn.cursor()
                cur.row_factory = None
                rows = cur.execute(
                    "SELECT d.criticality, a.severity, a.exploited_day, e.fix_by "
                    "FROM exposures e "
                    "JOIN deployments d ON d.deployment_id = e.deployment_id "
                    "JOIN advisories a ON a.advisory_id = e.advisory_id"
                ).fetchall()
                open_exposures = len(rows)
                overdue = 0
                exploited_open = 0
                risk = 0
                for crit, sev, exp_day_raw, fix_by_raw in rows:
                    fix_by_int = fix_by_raw if type(fix_by_raw) is int else int(fix_by_raw)
                    exp_day_int = py_day(exp_day_raw)
                    if highest_day > fix_by_int:
                        overdue += 1
                    if exp_day_int is not None:
                        exploited_open += 1
                    risk += exposure_weight(crit, sev, exp_day_int, fix_by_int, highest_day)

            body_json = canonical_json({
                "day": highest_day,
                "open_exposures": open_exposures,
                "overdue": overdue,
                "exploited_open": exploited_open,
                "risk": risk,
            })
            self.db.set_summary_cache(epoch, body_json)
            return (200, body_json)
