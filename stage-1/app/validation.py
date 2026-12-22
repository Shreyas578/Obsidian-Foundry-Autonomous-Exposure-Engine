"""Strict JSON parsing, regex checks, and exact schema validators."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .domain import parse_version

# Always use \A...\Z so trailing newlines are rejected.
VERSION_RE = re.compile(r"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")
PACKAGE_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z")
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
LIMIT_RE = re.compile(r"\A[1-9][0-9]*\Z")
MAX_DAY_BITS = 14000  # Supports arbitrary-precision days (e.g. 10**100+) while preventing str-conversion DoS

ALLOWED_ROLES_FOR_TOKEN_ROTATION = frozenset({"feed", "scanner"})
ALL_ROLES = frozenset({"feed", "scanner", "ops", "team"})


class ApiError(Exception):
    """Structured HTTP error matching the Stage 1 error envelope."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message

    def to_payload(self) -> dict[str, dict[str, str]]:
        return {"error": {"code": self.code, "message": self.message}}


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ApiError(422, "validation_failed", f"Duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def _reject_constant(token: str) -> Any:
    raise ApiError(422, "validation_failed", f"Invalid JSON numeric constant: {token}")


def parse_strict_json(raw: bytes) -> Any:
    """Parse raw UTF-8 JSON bytes strictly (no dup keys, no NaN/Infinity, no deep recursion)."""
    if not raw:
        raise ApiError(422, "validation_failed", "Request body must not be empty")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ApiError(422, "validation_failed", "Request body must be valid UTF-8") from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except ApiError:
        raise
    except RecursionError as exc:
        raise ApiError(422, "validation_failed", "JSON nesting depth exceeded") from exc
    except (json.JSONDecodeError, ValueError) as exc:
        raise ApiError(422, "validation_failed", f"Malformed JSON: {exc}") from exc


def canonical_json(obj: Any) -> str:
    """Deterministic compact JSON encoding for hashing and export."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def body_sha256(obj: Any) -> str:
    """Compute SHA-256 hex digest of canonical JSON representation."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def require_dict(value: Any, name: str = "body") -> dict[str, Any]:
    if type(value) is not dict:
        raise ApiError(422, "validation_failed", f"{name} must be a JSON object")
    return value


def require_list(value: Any, name: str) -> list[Any]:
    if type(value) is not list:
        raise ApiError(422, "validation_failed", f"{name} must be a JSON array")
    return value


def require_exact_keys(obj: dict[str, Any], keys: set[str] | frozenset[str], name: str = "body") -> None:
    actual = set(obj.keys())
    if actual != keys:
        missing = sorted(keys - actual)
        extra = sorted(actual - keys)
        parts: list[str] = []
        if missing:
            parts.append(f"missing {missing}")
        if extra:
            parts.append(f"unexpected {extra}")
        raise ApiError(422, "validation_failed", f"{name} keys invalid: {', '.join(parts)}")


def require_int(
    value: Any,
    name: str,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    # Reject bool (subclass of int) and float strictly.
    if type(value) is not int:
        raise ApiError(422, "validation_failed", f"{name} must be an integer")
    if min_value is not None and value < min_value:
        raise ApiError(422, "validation_failed", f"{name} must be >= {min_value}")
    if max_value is not None and value > max_value:
        raise ApiError(422, "validation_failed", f"{name} must be <= {max_value}")
    if max_value is None and value.bit_length() > MAX_DAY_BITS:
        raise ApiError(422, "validation_failed", f"{name} exceeds supported integer size")
    return value


def require_str(value: Any, name: str) -> str:
    if type(value) is not str:
        raise ApiError(422, "validation_failed", f"{name} must be a string")
    return value


def require_token_str(value: Any, name: str = "token") -> str:
    s = require_str(value, name)
    if not s or s.strip() != s or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in s):
        raise ApiError(422, "validation_failed", f"{name} must be a non-empty token string without whitespace or control characters")
    return s


def require_id(value: Any, name: str) -> str:
    s = require_str(value, name)
    if not ID_RE.match(s):
        raise ApiError(422, "validation_failed", f"{name} is not a valid identifier")
    return s


def require_package(value: Any, name: str = "package") -> str:
    s = require_str(value, name)
    if not PACKAGE_RE.match(s):
        raise ApiError(422, "validation_failed", f"{name} is not a valid package name")
    return s


def require_version(value: Any, name: str = "version") -> str:
    s = require_str(value, name)
    if not VERSION_RE.match(s):
        raise ApiError(422, "validation_failed", f"{name} is not a valid version")
    return s


def validate_windows(value: Any, name: str = "windows") -> list[int]:
    items = require_list(value, name)
    if not items:
        raise ApiError(422, "validation_failed", f"{name} must be non-empty")
    seen: set[int] = set()
    for i, item in enumerate(items):
        d = require_int(item, f"{name}[{i}]", min_value=0, max_value=6)
        if d in seen:
            raise ApiError(422, "validation_failed", f"{name} must contain distinct integers")
        seen.add(d)
    return sorted(seen)


def validate_range(value: Any, name: str = "range") -> dict[str, str | None]:
    obj = require_dict(value, name)
    require_exact_keys(obj, {"introduced", "fixed"}, name)
    intro = obj["introduced"]
    fixed = obj["fixed"]
    if intro is not None:
        intro = require_version(intro, f"{name}.introduced")
    if fixed is not None:
        fixed = require_version(fixed, f"{name}.fixed")
    if intro is not None and fixed is not None:
        if parse_version(intro) >= parse_version(fixed):
            raise ApiError(422, "validation_failed", f"{name}.introduced must be older than {name}.fixed")
    return {"introduced": intro, "fixed": fixed}


def validate_idempotency_key(values: list[str]) -> str:
    if len(values) != 1:
        raise ApiError(422, "validation_failed", "Exactly one Idempotency-Key header is required")
    key = values[0]
    if not (1 <= len(key) <= 200) or not key.strip() or any(ord(c) < 32 or ord(c) == 127 for c in key):
        raise ApiError(422, "validation_failed", "Idempotency-Key must be 1 to 200 valid characters")
    return key


def validate_reset_body(data: Any) -> dict[str, Any]:
    obj = require_dict(data, "body")
    require_exact_keys(obj, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}, "body")

    feed_token = require_token_str(obj["feed_token"], "feed_token")
    scanner_token = require_token_str(obj["scanner_token"], "scanner_token")
    ops_token = require_token_str(obj["ops_token"], "ops_token")

    used_tokens: set[str] = set()
    for name, tok in (("feed_token", feed_token), ("scanner_token", scanner_token), ("ops_token", ops_token)):
        if tok in used_tokens:
            raise ApiError(422, "validation_failed", f"Duplicate token in {name}")
        used_tokens.add(tok)

    raw_teams = require_list(obj["teams"], "teams")
    teams: list[dict[str, str]] = []
    team_ids: set[str] = set()
    for i, item in enumerate(raw_teams):
        t = require_dict(item, f"teams[{i}]")
        require_exact_keys(t, {"team_id", "token"}, f"teams[{i}]")
        tid = require_id(t["team_id"], f"teams[{i}].team_id")
        tok = require_token_str(t["token"], f"teams[{i}].token")
        if tid in team_ids:
            raise ApiError(422, "validation_failed", f"Duplicate team_id: {tid}")
        if tok in used_tokens:
            raise ApiError(422, "validation_failed", f"Duplicate token in teams[{i}]")
        team_ids.add(tid)
        used_tokens.add(tok)
        teams.append({"team_id": tid, "token": tok})

    raw_deps = require_list(obj["deployments"], "deployments")
    deployments: list[dict[str, Any]] = []
    dep_ids: set[str] = set()
    for i, item in enumerate(raw_deps):
        d = require_dict(item, f"deployments[{i}]")
        require_exact_keys(d, {"deployment_id", "team_id", "criticality", "windows"}, f"deployments[{i}]")
        did = require_id(d["deployment_id"], f"deployments[{i}].deployment_id")
        tid = require_id(d["team_id"], f"deployments[{i}].team_id")
        crit = require_int(d["criticality"], f"deployments[{i}].criticality", min_value=1, max_value=5)
        windows = validate_windows(d["windows"], f"deployments[{i}].windows")
        if did in dep_ids:
            raise ApiError(422, "validation_failed", f"Duplicate deployment_id: {did}")
        if tid not in team_ids:
            raise ApiError(422, "validation_failed", f"deployments[{i}].team_id references unknown team: {tid}")
        dep_ids.add(did)
        deployments.append({
            "deployment_id": did,
            "team_id": tid,
            "criticality": crit,
            "windows": windows,
        })

    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }


def validate_token_body(data: Any) -> dict[str, Any]:
    obj = require_dict(data, "body")
    keys = set(obj.keys())
    if keys == {"role", "token", "day"}:
        role = require_str(obj["role"], "role")
        if role not in ALLOWED_ROLES_FOR_TOKEN_ROTATION:
            raise ApiError(422, "validation_failed", "role must be 'feed' or 'scanner'")
        token = require_token_str(obj["token"], "token")
        day = require_int(obj["day"], "day", min_value=0)
        return {"role": role, "token": token, "day": day}
    if keys == {"team_id", "token", "day"}:
        team_id = require_id(obj["team_id"], "team_id")
        token = require_token_str(obj["token"], "token")
        day = require_int(obj["day"], "day", min_value=0)
        return {"team_id": team_id, "token": token, "day": day}
    raise ApiError(
        422,
        "validation_failed",
        "body must contain 'token', 'day', and exactly one of 'role' or 'team_id'",
    )


def validate_release_body(data: Any) -> dict[str, Any]:
    obj = require_dict(data, "body")
    require_exact_keys(obj, {"package", "version", "day"}, "body")
    return {
        "package": require_package(obj["package"], "package"),
        "version": require_version(obj["version"], "version"),
        "day": require_int(obj["day"], "day", min_value=0),
    }


def validate_advisory_body(data: Any) -> dict[str, Any]:
    obj = require_dict(data, "body")
    require_exact_keys(obj, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}, "body")
    raw_ranges = require_list(obj["ranges"], "ranges")
    if not (1 <= len(raw_ranges) <= 10):
        raise ApiError(422, "validation_failed", "ranges must contain 1 to 10 items")
    ranges = [validate_range(r, f"ranges[{i}]") for i, r in enumerate(raw_ranges)]
    return {
        "advisory_id": require_id(obj["advisory_id"], "advisory_id"),
        "package": require_package(obj["package"], "package"),
        "ranges": ranges,
        "severity": require_int(obj["severity"], "severity", min_value=0, max_value=100),
        "likelihood": require_int(obj["likelihood"], "likelihood", min_value=0, max_value=1000),
        "day": require_int(obj["day"], "day", min_value=0),
    }


def validate_exploited_body(data: Any) -> dict[str, Any]:
    obj = require_dict(data, "body")
    require_exact_keys(obj, {"day"}, "body")
    return {"day": require_int(obj["day"], "day", min_value=0)}


def validate_scan_body(data: Any) -> dict[str, Any]:
    obj = require_dict(data, "body")
    require_exact_keys(obj, {"day", "packages"}, "body")
    day = require_int(obj["day"], "day", min_value=0)
    raw_pkgs = require_list(obj["packages"], "packages")
    seen: set[str] = set()
    pkgs: list[dict[str, str]] = []
    for i, item in enumerate(raw_pkgs):
        p = require_dict(item, f"packages[{i}]")
        require_exact_keys(p, {"package", "version"}, f"packages[{i}]")
        pkg_name = require_package(p["package"], f"packages[{i}].package")
        ver = require_version(p["version"], f"packages[{i}].version")
        if pkg_name in seen:
            raise ApiError(422, "validation_failed", f"Duplicate package in scan: {pkg_name}")
        seen.add(pkg_name)
        pkgs.append({"package": pkg_name, "version": ver})
    return {"day": day, "packages": pkgs}


def validate_change_body(data: Any) -> dict[str, Any]:
    obj = require_dict(data, "body")
    keys = set(obj.keys())
    if "day" not in keys:
        raise ApiError(422, "validation_failed", "body must contain 'day'")
    allowed = {"day", "criticality", "windows"}
    extra = keys - allowed
    if extra:
        raise ApiError(422, "validation_failed", f"body contains unexpected fields: {sorted(extra)}")
    change_keys = keys - {"day"}
    if not change_keys:
        raise ApiError(422, "validation_failed", "body must include at least one of 'criticality' or 'windows'")
    out: dict[str, Any] = {"day": require_int(obj["day"], "day", min_value=0)}
    if "criticality" in obj:
        out["criticality"] = require_int(obj["criticality"], "criticality", min_value=1, max_value=5)
    if "windows" in obj:
        out["windows"] = validate_windows(obj["windows"], "windows")
    return out


def validate_plan_body(data: Any) -> dict[str, Any]:
    obj = require_dict(data, "body")
    require_exact_keys(obj, {"day", "slots"}, "body")
    return {
        "day": require_int(obj["day"], "day", min_value=0),
        "slots": require_int(obj["slots"], "slots", min_value=0, max_value=1000),
    }


def parse_exposures_limit(raw_limit: str | None) -> int:
    if raw_limit is None:
        return 100
    if not LIMIT_RE.match(raw_limit):
        raise ApiError(422, "validation_failed", "limit must be an integer between 1 and 500 without leading zeroes")
    limit = int(raw_limit)
    if not (1 <= limit <= 500):
        raise ApiError(422, "validation_failed", "limit must be between 1 and 500")
    return limit


def parse_exposures_after(raw_after: str | None) -> tuple[str, str] | None:
    if raw_after is None:
        return None
    parts = raw_after.split("/")
    if len(parts) != 2:
        raise ApiError(422, "validation_failed", "after must be '<deployment_id>/<advisory_id>'")
    dep_id, adv_id = parts
    if not ID_RE.match(dep_id) or not ID_RE.match(adv_id):
        raise ApiError(422, "validation_failed", "after must contain two valid ids separated by '/'")
    return (dep_id, adv_id)
