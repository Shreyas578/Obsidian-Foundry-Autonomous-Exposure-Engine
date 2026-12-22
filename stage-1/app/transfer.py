"""Atomic reset, fast single-pass SHA-256 export, and strictly validated import."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections import defaultdict
from typing import Any

from .db import INT64_MAX, Database, db_day, py_day
from .domain import (
    VersionTuple,
    parse_ranges,
    parse_version,
    sla_days,
    version_in_parsed_ranges,
)
from .validation import (
    ALL_ROLES,
    HEX64_RE,
    ApiError,
    body_sha256,
    canonical_json,
    parse_strict_json,
    require_dict,
    require_exact_keys,
    require_id,
    require_int,
    require_list,
    require_package,
    require_str,
    require_token_str,
    require_version,
    validate_range,
    validate_reset_body,
    validate_windows,
)

EXPORT_FORMAT = "exposure-stage-1"
EXPORT_SCHEMA_VERSION = 1

ENVELOPE_KEYS = frozenset({"format", "schema_version", "payload", "sha256"})
PAYLOAD_KEYS = frozenset({
    "highest_accepted_day",
    "teams",
    "tokens",
    "used_tokens",
    "deployments",
    "releases",
    "advisories",
    "deployment_packages",
    "exposures",
    "plans",
    "idempotency_records",
})
ALLOWED_IDEM_METHODS = frozenset({"POST"})
ALLOWED_IDEM_STATUSES = frozenset({200, 201, 404, 409})


def _wipe_all(conn: sqlite3.Connection) -> None:
    """Clear all tables in FK-safe order inside an open transaction."""
    conn.execute("DELETE FROM exposures")
    conn.execute("DELETE FROM deployment_packages")
    conn.execute("DELETE FROM advisories")
    conn.execute("DELETE FROM releases")
    conn.execute("DELETE FROM plans")
    conn.execute("DELETE FROM idempotency_records")
    conn.execute("DELETE FROM deployments")
    conn.execute("DELETE FROM tokens")
    conn.execute("DELETE FROM used_tokens")
    conn.execute("DELETE FROM teams")
    conn.execute("DELETE FROM meta")


def reset_state(db: Database, raw_body: bytes) -> None:
    """Validate and atomically replace all state per POST /_test/reset."""
    parsed = parse_strict_json(raw_body)
    data = validate_reset_body(parsed)

    with db.write_tx(invalidate_summary=True) as conn:
        _wipe_all(conn)
        conn.executemany(
            "INSERT INTO meta (key, value) VALUES (?, ?)",
            [("highest_accepted_day", "0"), ("has_bigint_days", "0")],
        )
        conn.executemany(
            "INSERT INTO teams (team_id) VALUES (?)",
            [(t["team_id"],) for t in data["teams"]],
        )
        token_rows = [
            (data["feed_token"], "role:feed", "feed", None),
            (data["scanner_token"], "role:scanner", "scanner", None),
            (data["ops_token"], "role:ops", "ops", None),
        ]
        for t in data["teams"]:
            token_rows.append((t["token"], f"team:{t['team_id']}", "team", t["team_id"]))

        conn.executemany(
            "INSERT INTO tokens (token, caller_id, role, team_id) VALUES (?, ?, ?, ?)",
            token_rows,
        )
        conn.executemany(
            "INSERT INTO used_tokens (token) VALUES (?)",
            [(r[0],) for r in token_rows],
        )
        conn.executemany(
            "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, last_scan_day) "
            "VALUES (?, ?, ?, ?, NULL)",
            [
                (d["deployment_id"], d["team_id"], d["criticality"], canonical_json(d["windows"]))
                for d in data["deployments"]
            ],
        )


def export_state_bytes(db: Database) -> bytes:
    """Export deterministic full state snapshot as UTF-8 bytes in a single pass.

    Every table emitted via f-strings contains strictly regex-validated ASCII
    identifiers/packages/versions/integers (no escaping required), and every
    key is written in exact alphabetical order so SHA-256 matches
    `canonical_json` identically while keeping 54k+ exposure exports well < 1 s.
    """
    _dumps = json.dumps
    with db.read_tx() as conn:
        cur = conn.cursor()
        cur.row_factory = None

        meta_row = cur.execute(
            "SELECT value FROM meta WHERE key = 'highest_accepted_day'"
        ).fetchone()
        highest_day_str = meta_row[0] if meta_row else "0"

        adv_json = "[" + ",".join(
            f'{{"advisory_id":"{aid}","exploited_day":{"null" if ed is None else ed},'
            f'"likelihood":{lik},"package":"{pkg}","published_day":{pd},'
            f'"ranges":{rjson},"severity":{sev}}}'
            for aid, pkg, rjson, sev, lik, pd, ed in cur.execute(
                "SELECT advisory_id, package, ranges_json, severity, likelihood, "
                "published_day, exploited_day FROM advisories ORDER BY advisory_id"
            ).fetchall()
        ) + "]"

        dp_json = "[" + ",".join(
            f'{{"deployment_id":"{d}","package":"{p}","version":"{v}"}}'
            for d, p, v in cur.execute(
                "SELECT deployment_id, package, version FROM deployment_packages "
                "ORDER BY deployment_id, package"
            ).fetchall()
        ) + "]"

        deps_json = "[" + ",".join(
            f'{{"criticality":{crit},"deployment_id":"{did}",'
            f'"last_scan_day":{"null" if lsd is None else lsd},'
            f'"team_id":"{tid}","windows":{wjson}}}'
            for did, tid, crit, wjson, lsd in cur.execute(
                "SELECT deployment_id, team_id, criticality, windows_json, last_scan_day "
                "FROM deployments ORDER BY deployment_id"
            ).fetchall()
        ) + "]"

        exps_json = "[" + ",".join(
            f'{{"advisory_id":"{a}","deployment_id":"{d}","fix_by":{f},'
            f'"opened_day":{o},"package":"{p}","version":"{v}"}}'
            for d, a, p, v, o, f in cur.execute(
                "SELECT deployment_id, advisory_id, package, version, opened_day, fix_by "
                "FROM exposures ORDER BY deployment_id, advisory_id"
            ).fetchall()
        ) + "]"

        idem_list = [
            {
                "body_hash": bh,
                "caller_id": cid,
                "idem_key": ik,
                "method": m,
                "path": p,
                "response_json": rj,
                "status_code": sc,
            }
            for cid, ik, m, p, bh, sc, rj in cur.execute(
                "SELECT caller_id, idem_key, method, path, body_hash, status_code, response_json "
                "FROM idempotency_records ORDER BY caller_id, idem_key"
            ).fetchall()
        ]
        idem_json = _dumps(idem_list, sort_keys=False, separators=(",", ":"), ensure_ascii=False)

        plans_json = "[" + ",".join(
            f'{{"day":{ds},"slots":{s},"upgrades":{uj}}}'
            for ds, s, uj in cur.execute(
                "SELECT day_str, slots, upgrades_json FROM plans ORDER BY LENGTH(day_str), day_str"
            ).fetchall()
        ) + "]"

        rels_json = "[" + ",".join(
            f'{{"day":{d},"package":"{p}","version":"{v}"}}'
            for p, v, d in cur.execute(
                "SELECT package, version, day FROM releases "
                "ORDER BY package, v_major, v_minor, v_patch"
            ).fetchall()
        ) + "]"

        teams_json = "[" + ",".join(
            f'{{"team_id":"{tid}"}}'
            for (tid,) in cur.execute("SELECT team_id FROM teams ORDER BY team_id").fetchall()
        ) + "]"

        tokens_list = [
            {"caller_id": cid, "role": r, "team_id": tid, "token": tok}
            for tok, cid, r, tid in cur.execute(
                "SELECT token, caller_id, role, team_id FROM tokens ORDER BY caller_id"
            ).fetchall()
        ]
        tokens_json = _dumps(tokens_list, sort_keys=False, separators=(",", ":"), ensure_ascii=False)

        used_list = [
            tok for (tok,) in cur.execute("SELECT token FROM used_tokens ORDER BY token").fetchall()
        ]
        used_json = _dumps(used_list, sort_keys=False, separators=(",", ":"), ensure_ascii=False)

    payload_bytes = (
        f'{{"advisories":{adv_json},"deployment_packages":{dp_json},'
        f'"deployments":{deps_json},"exposures":{exps_json},'
        f'"highest_accepted_day":{highest_day_str},'
        f'"idempotency_records":{idem_json},"plans":{plans_json},'
        f'"releases":{rels_json},"teams":{teams_json},'
        f'"tokens":{tokens_json},"used_tokens":{used_json}}}'
    ).encode("utf-8")
    digest = hashlib.sha256(payload_bytes).hexdigest().encode("ascii")
    return (
        b'{"format":"exposure-stage-1","payload":'
        + payload_bytes
        + b',"schema_version":1,"sha256":"'
        + digest
        + b'"}'
    )


def export_state_json(db: Database) -> str:
    """Return exported snapshot as a UTF-8 JSON string."""
    return export_state_bytes(db).decode("utf-8")


def export_state(db: Database) -> dict[str, Any]:
    """Return exported snapshot as a parsed dict."""
    return json.loads(export_state_bytes(db))


def _validate_import_envelope(raw_body: bytes) -> dict[str, Any]:
    parsed = parse_strict_json(raw_body)
    env = require_dict(parsed, "body")
    require_exact_keys(env, ENVELOPE_KEYS, "body")

    fmt = require_str(env["format"], "format")
    if fmt != EXPORT_FORMAT:
        raise ApiError(422, "validation_failed", "Unrecognized export format")
    schema_ver = require_int(env["schema_version"], "schema_version")
    if schema_ver != EXPORT_SCHEMA_VERSION:
        raise ApiError(422, "validation_failed", "Unsupported schema_version")
    sha = require_str(env["sha256"], "sha256")
    if not HEX64_RE.match(sha):
        raise ApiError(422, "validation_failed", "Invalid sha256 digest format")

    payload = require_dict(env["payload"], "payload")
    require_exact_keys(payload, PAYLOAD_KEYS, "payload")

    if body_sha256(payload) != sha:
        raise ApiError(422, "validation_failed", "Export integrity check failed (sha256 mismatch)")

    highest_day = require_int(payload["highest_accepted_day"], "highest_accepted_day", min_value=0)
    has_bigint = highest_day > INT64_MAX

    # Teams
    raw_teams = require_list(payload["teams"], "teams")
    team_ids: set[str] = set()
    teams: list[str] = []
    for i, item in enumerate(raw_teams):
        obj = require_dict(item, f"teams[{i}]")
        require_exact_keys(obj, {"team_id"}, f"teams[{i}]")
        tid = require_id(obj["team_id"], f"teams[{i}].team_id")
        if tid in team_ids:
            raise ApiError(422, "validation_failed", f"Duplicate team_id: {tid}")
        team_ids.add(tid)
        teams.append(tid)

    # Used tokens
    raw_used = require_list(payload["used_tokens"], "used_tokens")
    used_tokens_set: set[str] = set()
    used_tokens: list[str] = []
    for i, item in enumerate(raw_used):
        tok = require_token_str(item, f"used_tokens[{i}]")
        if tok in used_tokens_set:
            raise ApiError(422, "validation_failed", f"Duplicate used_tokens[{i}]")
        used_tokens_set.add(tok)
        used_tokens.append(tok)

    # Tokens
    raw_tokens = require_list(payload["tokens"], "tokens")
    seen_tokens: set[str] = set()
    seen_callers: set[str] = set()
    tokens: list[tuple[str, str, str, str | None]] = []
    for i, item in enumerate(raw_tokens):
        obj = require_dict(item, f"tokens[{i}]")
        require_exact_keys(obj, {"token", "caller_id", "role", "team_id"}, f"tokens[{i}]")
        tok = require_token_str(obj["token"], f"tokens[{i}].token")
        caller_id = require_str(obj["caller_id"], f"tokens[{i}].caller_id")
        role = require_str(obj["role"], f"tokens[{i}].role")
        tid = obj["team_id"]
        if role not in ALL_ROLES:
            raise ApiError(422, "validation_failed", f"Invalid role in tokens[{i}]")
        if role == "team":
            tid = require_id(tid, f"tokens[{i}].team_id")
            if tid not in team_ids:
                raise ApiError(422, "validation_failed", f"tokens[{i}].team_id references unknown team")
            if caller_id != f"team:{tid}":
                raise ApiError(422, "validation_failed", f"tokens[{i}].caller_id mismatch")
        else:
            if tid is not None:
                raise ApiError(422, "validation_failed", f"tokens[{i}].team_id must be null for role {role}")
            if caller_id != f"role:{role}":
                raise ApiError(422, "validation_failed", f"tokens[{i}].caller_id mismatch")
        if tok in seen_tokens:
            raise ApiError(422, "validation_failed", f"Duplicate token in tokens[{i}]")
        if caller_id in seen_callers:
            raise ApiError(422, "validation_failed", f"Duplicate caller_id in tokens[{i}]")
        if tok not in used_tokens_set:
            raise ApiError(422, "validation_failed", f"tokens[{i}].token missing from used_tokens")
        seen_tokens.add(tok)
        seen_callers.add(caller_id)
        tokens.append((tok, caller_id, role, tid))

    # Deployments
    raw_deps = require_list(payload["deployments"], "deployments")
    dep_ids: set[str] = set()
    deployments: list[tuple[str, str, int, str, int | str | None]] = []
    for i, item in enumerate(raw_deps):
        obj = require_dict(item, f"deployments[{i}]")
        require_exact_keys(
            obj, {"deployment_id", "team_id", "criticality", "windows", "last_scan_day"}, f"deployments[{i}]"
        )
        did = require_id(obj["deployment_id"], f"deployments[{i}].deployment_id")
        tid = require_id(obj["team_id"], f"deployments[{i}].team_id")
        crit = require_int(obj["criticality"], f"deployments[{i}].criticality", min_value=1, max_value=5)
        windows = validate_windows(obj["windows"], f"deployments[{i}].windows")
        last_scan_raw = obj["last_scan_day"]
        last_scan_db: int | str | None = None
        if last_scan_raw is not None:
            last_scan = require_int(last_scan_raw, f"deployments[{i}].last_scan_day", min_value=0)
            if last_scan > highest_day:
                raise ApiError(422, "validation_failed", f"deployments[{i}].last_scan_day exceeds highest_accepted_day")
            if last_scan > INT64_MAX:
                has_bigint = True
            last_scan_db = db_day(last_scan)
        if did in dep_ids:
            raise ApiError(422, "validation_failed", f"Duplicate deployment_id: {did}")
        if tid not in team_ids:
            raise ApiError(422, "validation_failed", f"deployments[{i}].team_id references unknown team")
        dep_ids.add(did)
        deployments.append((did, tid, crit, canonical_json(windows), last_scan_db))

    # Releases
    raw_releases = require_list(payload["releases"], "releases")
    release_set: set[tuple[str, str]] = set()
    releases: list[tuple[str, str, int, int, int, int | str]] = []
    for i, item in enumerate(raw_releases):
        obj = require_dict(item, f"releases[{i}]")
        require_exact_keys(obj, {"package", "version", "day"}, f"releases[{i}]")
        pkg = require_package(obj["package"], f"releases[{i}].package")
        ver = require_version(obj["version"], f"releases[{i}].version")
        day = require_int(obj["day"], f"releases[{i}].day", min_value=0)
        if day > highest_day:
            raise ApiError(422, "validation_failed", f"releases[{i}].day exceeds highest_accepted_day")
        if day > INT64_MAX:
            has_bigint = True
        if (pkg, ver) in release_set:
            raise ApiError(422, "validation_failed", f"Duplicate release: {pkg}@{ver}")
        release_set.add((pkg, ver))
        vt = parse_version(ver)
        releases.append((pkg, ver, vt[0], vt[1], vt[2], db_day(day)))

    # Advisories
    raw_advs = require_list(payload["advisories"], "advisories")
    adv_map: dict[str, tuple[str, list[tuple[VersionTuple | None, VersionTuple | None]], int, int, int | None]] = {}
    advisories: list[tuple[str, str, str, int, int, int | str, int | str | None]] = []
    advs_by_pkg: dict[str, list[str]] = defaultdict(list)
    for i, item in enumerate(raw_advs):
        obj = require_dict(item, f"advisories[{i}]")
        require_exact_keys(
            obj,
            {"advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"},
            f"advisories[{i}]",
        )
        aid = require_id(obj["advisory_id"], f"advisories[{i}].advisory_id")
        pkg = require_package(obj["package"], f"advisories[{i}].package")
        raw_ranges = require_list(obj["ranges"], f"advisories[{i}].ranges")
        if not (1 <= len(raw_ranges) <= 10):
            raise ApiError(422, "validation_failed", f"advisories[{i}].ranges must contain 1..10 items")
        ranges = [validate_range(r, f"advisories[{i}].ranges[{j}]") for j, r in enumerate(raw_ranges)]
        sev = require_int(obj["severity"], f"advisories[{i}].severity", min_value=0, max_value=100)
        lik = require_int(obj["likelihood"], f"advisories[{i}].likelihood", min_value=0, max_value=1000)
        pub = require_int(obj["published_day"], f"advisories[{i}].published_day", min_value=0)
        if pub > highest_day:
            raise ApiError(422, "validation_failed", f"advisories[{i}].published_day exceeds highest_accepted_day")
        if pub > INT64_MAX:
            has_bigint = True
        exp_raw = obj["exploited_day"]
        exp_day: int | None = None
        exp_db: int | str | None = None
        if exp_raw is not None:
            exp_day = require_int(exp_raw, f"advisories[{i}].exploited_day", min_value=0)
            if exp_day < pub or exp_day > highest_day:
                raise ApiError(422, "validation_failed", f"advisories[{i}].exploited_day out of range")
            if exp_day > INT64_MAX:
                has_bigint = True
            exp_db = db_day(exp_day)
        if aid in adv_map:
            raise ApiError(422, "validation_failed", f"Duplicate advisory_id: {aid}")
        adv_map[aid] = (pkg, parse_ranges(ranges), sev, pub, exp_day)
        advs_by_pkg[pkg].append(aid)
        advisories.append((aid, pkg, canonical_json(ranges), sev, lik, db_day(pub), exp_db))

    # Deployment packages
    raw_dp = require_list(payload["deployment_packages"], "deployment_packages")
    dp_map: dict[tuple[str, str], tuple[str, VersionTuple]] = {}
    deployment_packages: list[tuple[str, str, str, int, int, int]] = []
    for i, item in enumerate(raw_dp):
        obj = require_dict(item, f"deployment_packages[{i}]")
        require_exact_keys(obj, {"deployment_id", "package", "version"}, f"deployment_packages[{i}]")
        did = require_id(obj["deployment_id"], f"deployment_packages[{i}].deployment_id")
        pkg = require_package(obj["package"], f"deployment_packages[{i}].package")
        ver = require_version(obj["version"], f"deployment_packages[{i}].version")
        if did not in dep_ids:
            raise ApiError(422, "validation_failed", f"deployment_packages[{i}].deployment_id unknown")
        if (pkg, ver) not in release_set:
            raise ApiError(422, "validation_failed", f"deployment_packages[{i}] references unknown release")
        if (did, pkg) in dp_map:
            raise ApiError(422, "validation_failed", f"Duplicate deployment_package: {did}/{pkg}")
        vt = parse_version(ver)
        dp_map[(did, pkg)] = (ver, vt)
        deployment_packages.append((did, pkg, ver, vt[0], vt[1], vt[2]))

    # Compute exact expected exposure keys to guarantee Rule 2 completeness.
    expected_exposures: set[tuple[str, str]] = set()
    for (did, pkg), (_ver, vt) in dp_map.items():
        for aid in advs_by_pkg.get(pkg, ()):
            _apkg, parsed_rngs, _sev, _pub, _exp = adv_map[aid]
            if version_in_parsed_ranges(vt, parsed_rngs):
                expected_exposures.add((did, aid))

    # Exposures
    raw_exps = require_list(payload["exposures"], "exposures")
    seen_exps: set[tuple[str, str]] = set()
    exposures: list[tuple[str, str, str, str, int | str, int | str]] = []
    for i, item in enumerate(raw_exps):
        obj = require_dict(item, f"exposures[{i}]")
        require_exact_keys(
            obj, {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"}, f"exposures[{i}]"
        )
        did = require_id(obj["deployment_id"], f"exposures[{i}].deployment_id")
        aid = require_id(obj["advisory_id"], f"exposures[{i}].advisory_id")
        pkg = require_package(obj["package"], f"exposures[{i}].package")
        ver = require_version(obj["version"], f"exposures[{i}].version")
        opened = require_int(obj["opened_day"], f"exposures[{i}].opened_day", min_value=0)
        if opened > highest_day:
            raise ApiError(422, "validation_failed", f"exposures[{i}].opened_day exceeds highest_accepted_day")
        fix_by = require_int(obj["fix_by"], f"exposures[{i}].fix_by", min_value=0)
        if fix_by < opened:
            raise ApiError(422, "validation_failed", f"exposures[{i}].fix_by must be >= opened_day")
        if did not in dep_ids or aid not in adv_map:
            raise ApiError(422, "validation_failed", f"exposures[{i}] references unknown deployment or advisory")
        apkg, parsed_rngs, sev, _pub, _exp = adv_map[aid]
        if pkg != apkg:
            raise ApiError(422, "validation_failed", f"exposures[{i}].package mismatches advisory")
        dp_entry = dp_map.get((did, pkg))
        if dp_entry is None or dp_entry[0] != ver:
            raise ApiError(422, "validation_failed", f"exposures[{i}] version mismatches deployment_packages")
        if not version_in_parsed_ranges(dp_entry[1], parsed_rngs):
            raise ApiError(422, "validation_failed", f"exposures[{i}] version not inside advisory ranges")
        if fix_by != opened + sla_days(sev):
            raise ApiError(422, "validation_failed", f"exposures[{i}].fix_by inconsistent with opened_day and severity")
        if (did, aid) in seen_exps:
            raise ApiError(422, "validation_failed", f"Duplicate exposure: {did}/{aid}")
        if opened > INT64_MAX or fix_by > INT64_MAX:
            has_bigint = True
        seen_exps.add((did, aid))
        exposures.append((did, aid, pkg, ver, db_day(opened), db_day(fix_by)))

    if seen_exps != expected_exposures:
        raise ApiError(422, "validation_failed", "exposures do not match Rule 2 invariant")

    # Plans
    raw_plans = require_list(payload["plans"], "plans")
    seen_plan_days: set[int] = set()
    plans: list[tuple[str, int, str]] = []
    for i, item in enumerate(raw_plans):
        obj = require_dict(item, f"plans[{i}]")
        require_exact_keys(obj, {"day", "slots", "upgrades"}, f"plans[{i}]")
        day = require_int(obj["day"], f"plans[{i}].day", min_value=0)
        if day > highest_day:
            raise ApiError(422, "validation_failed", f"plans[{i}].day exceeds highest_accepted_day")
        if day > INT64_MAX:
            has_bigint = True
        slots = require_int(obj["slots"], f"plans[{i}].slots", min_value=0, max_value=1000)
        if day in seen_plan_days:
            raise ApiError(422, "validation_failed", f"Duplicate plan day: {day}")
        seen_plan_days.add(day)
        raw_upgrades = require_list(obj["upgrades"], f"plans[{i}].upgrades")
        if len(raw_upgrades) > slots:
            raise ApiError(422, "validation_failed", f"plans[{i}].upgrades exceeds slots")
        seen_up: set[tuple[str, str]] = set()
        upgrades: list[dict[str, str]] = []
        for j, u in enumerate(raw_upgrades):
            uo = require_dict(u, f"plans[{i}].upgrades[{j}]")
            require_exact_keys(uo, {"deployment_id", "package", "version"}, f"plans[{i}].upgrades[{j}]")
            udid = require_id(uo["deployment_id"], f"plans[{i}].upgrades[{j}].deployment_id")
            upkg = require_package(uo["package"], f"plans[{i}].upgrades[{j}].package")
            uver = require_version(uo["version"], f"plans[{i}].upgrades[{j}].version")
            if udid not in dep_ids:
                raise ApiError(422, "validation_failed", f"plans[{i}].upgrades[{j}] references unknown deployment")
            if (upkg, uver) not in release_set:
                raise ApiError(422, "validation_failed", f"plans[{i}].upgrades[{j}] references unknown release")
            if (udid, upkg) in seen_up:
                raise ApiError(422, "validation_failed", f"plans[{i}].upgrades has duplicate deployment/package")
            seen_up.add((udid, upkg))
            upgrades.append({"deployment_id": udid, "package": upkg, "version": uver})
        plans.append((str(day), slots, canonical_json(upgrades)))

    # Idempotency records
    raw_idem = require_list(payload["idempotency_records"], "idempotency_records")
    seen_idem: set[tuple[str, str]] = set()
    idempotency_records: list[tuple[str, str, str, str, str, int, str]] = []
    valid_static_callers = {"role:feed", "role:scanner", "role:ops"}
    for i, item in enumerate(raw_idem):
        obj = require_dict(item, f"idempotency_records[{i}]")
        require_exact_keys(
            obj,
            {"caller_id", "idem_key", "method", "path", "body_hash", "status_code", "response_json"},
            f"idempotency_records[{i}]",
        )
        cid = require_str(obj["caller_id"], f"idempotency_records[{i}].caller_id")
        if cid not in valid_static_callers:
            if not (cid.startswith("team:") and cid[5:] in team_ids):
                raise ApiError(422, "validation_failed", f"idempotency_records[{i}].caller_id invalid")
        ikey = require_str(obj["idem_key"], f"idempotency_records[{i}].idem_key")
        if not (1 <= len(ikey) <= 200) or not ikey.strip():
            raise ApiError(422, "validation_failed", f"idempotency_records[{i}].idem_key invalid")
        method = require_str(obj["method"], f"idempotency_records[{i}].method")
        if method not in ALLOWED_IDEM_METHODS:
            raise ApiError(422, "validation_failed", f"idempotency_records[{i}].method invalid")
        path = require_str(obj["path"], f"idempotency_records[{i}].path")
        if not path.startswith("/"):
            raise ApiError(422, "validation_failed", f"idempotency_records[{i}].path invalid")
        bhash = require_str(obj["body_hash"], f"idempotency_records[{i}].body_hash")
        if not HEX64_RE.match(bhash):
            raise ApiError(422, "validation_failed", f"idempotency_records[{i}].body_hash invalid")
        status_code = require_int(obj["status_code"], f"idempotency_records[{i}].status_code")
        if status_code not in ALLOWED_IDEM_STATUSES:
            raise ApiError(422, "validation_failed", f"idempotency_records[{i}].status_code invalid")
        resp_json = require_str(obj["response_json"], f"idempotency_records[{i}].response_json")
        parse_strict_json(resp_json.encode("utf-8"))
        if (cid, ikey) in seen_idem:
            raise ApiError(422, "validation_failed", f"Duplicate idempotency record for {cid}")
        seen_idem.add((cid, ikey))
        idempotency_records.append((cid, ikey, method, path, bhash, status_code, resp_json))

    return {
        "highest_accepted_day": highest_day,
        "has_bigint_days": has_bigint,
        "teams": teams,
        "used_tokens": used_tokens,
        "tokens": tokens,
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "deployment_packages": deployment_packages,
        "exposures": exposures,
        "plans": plans,
        "idempotency_records": idempotency_records,
    }


def import_state(db: Database, raw_body: bytes) -> None:
    """Validate and atomically restore state from an exported snapshot."""
    data = _validate_import_envelope(raw_body)

    with db.write_tx(invalidate_summary=True) as conn:
        _wipe_all(conn)
        conn.executemany(
            "INSERT INTO meta (key, value) VALUES (?, ?)",
            [
                ("highest_accepted_day", str(data["highest_accepted_day"])),
                ("has_bigint_days", "1" if data["has_bigint_days"] else "0"),
            ],
        )
        conn.executemany(
            "INSERT INTO teams (team_id) VALUES (?)",
            [(tid,) for tid in data["teams"]],
        )
        conn.executemany(
            "INSERT INTO used_tokens (token) VALUES (?)",
            [(tok,) for tok in data["used_tokens"]],
        )
        conn.executemany(
            "INSERT INTO tokens (token, caller_id, role, team_id) VALUES (?, ?, ?, ?)",
            data["tokens"],
        )
        conn.executemany(
            "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, last_scan_day) "
            "VALUES (?, ?, ?, ?, ?)",
            data["deployments"],
        )
        conn.executemany(
            "INSERT INTO releases (package, version, v_major, v_minor, v_patch, day) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            data["releases"],
        )
        conn.executemany(
            "INSERT INTO advisories (advisory_id, package, ranges_json, severity, likelihood, "
            "published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, ?)",
            data["advisories"],
        )
        conn.executemany(
            "INSERT INTO deployment_packages (deployment_id, package, version, v_major, v_minor, v_patch) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            data["deployment_packages"],
        )
        conn.executemany(
            "INSERT INTO exposures (deployment_id, advisory_id, package, version, opened_day, fix_by) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            data["exposures"],
        )
        conn.executemany(
            "INSERT INTO plans (day_str, slots, upgrades_json) VALUES (?, ?, ?)",
            data["plans"],
        )
        conn.executemany(
            "INSERT INTO idempotency_records (caller_id, idem_key, method, path, body_hash, "
            "status_code, response_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
            data["idempotency_records"],
        )
