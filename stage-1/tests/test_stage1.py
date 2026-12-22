"""Comprehensive test suite for Exposure Stage 1."""

from __future__ import annotations

import hashlib
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

STAGE1_DIR = Path(__file__).resolve().parent.parent
if str(STAGE1_DIR) not in sys.path:
    sys.path.insert(0, str(STAGE1_DIR))

from app.domain import exposure_weight, parse_version, version_in_ranges  # noqa: E402
from app.main import create_app  # noqa: E402


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256(obj: Any) -> str:
    return hashlib.sha256(_canon(obj).encode("utf-8")).hexdigest()


def _hdr(token: str, idem: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {token}"}
    if idem is not None:
        h["Idempotency-Key"] = idem
    return h


def _basic_reset(client: TestClient) -> None:
    resp = client.post(
        "/_test/reset",
        json={
            "teams": [
                {"team_id": "t1", "token": "tok-t1"},
                {"team_id": "t2", "token": "tok-t2"},
            ],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d3", "team_id": "t2", "criticality": 4, "windows": [2, 5]},
            ],
            "feed_token": "tok-feed",
            "scanner_token": "tok-scan",
            "ops_token": "tok-ops",
        },
    )
    assert resp.status_code == 204, resp.text


@pytest.fixture()
def client(tmp_path: Path):
    db_file = str(tmp_path / "test.db")
    app = create_app(db_file)
    try:
        with TestClient(app) as tc:
            yield tc
    finally:
        app.state.db.close()


# ── 1. Fresh start & empty export/import ──────────────────────────────────────
def test_fresh_start_state(client: TestClient) -> None:
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}

    assert client.get("/summary", headers=_hdr("tok-ops")).status_code == 401
    assert client.get("/exposures").status_code == 401

    exp = client.get("/_test/export")
    assert exp.status_code == 200
    snap = exp.json()
    assert snap["format"] == "exposure-stage-1"
    assert snap["schema_version"] == 1
    assert snap["payload"]["highest_accepted_day"] == 0
    assert snap["payload"]["teams"] == []
    assert snap["payload"]["tokens"] == []

    imp = client.post("/_test/import", json=snap)
    assert imp.status_code == 204

    assert client.get("/no-such-route").status_code == 404
    assert client.get("/no-such-route").json()["error"]["code"] == "not_found"
    assert client.get("/releases").status_code == 405
    assert client.get("/releases").json()["error"]["code"] == "method_not_allowed"


# ── 2. Reset validation ───────────────────────────────────────────────────────
def test_reset_validation_no_state_change(client: TestClient) -> None:
    _basic_reset(client)
    bad_payloads = [
        {},
        {
            "teams": [{"team_id": "t1", "token": "a"}],
            "deployments": [{"deployment_id": "d1", "team_id": "missing", "criticality": 1, "windows": [0]}],
            "feed_token": "f",
            "scanner_token": "s",
            "ops_token": "o",
        },
        {
            "teams": [{"team_id": "t1", "token": "dup"}],
            "deployments": [],
            "feed_token": "dup",
            "scanner_token": "s",
            "ops_token": "o",
        },
        {
            "teams": [{"team_id": "t1", "token": "a", "extra": 1}],
            "deployments": [],
            "feed_token": "f",
            "scanner_token": "s",
            "ops_token": "o",
        },
        {
            "teams": [{"team_id": "t1", "token": "a"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 6, "windows": [0]}],
            "feed_token": "f",
            "scanner_token": "s",
            "ops_token": "o",
        },
        {
            "teams": [{"team_id": "t1", "token": "a"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0, 0]}],
            "feed_token": "f",
            "scanner_token": "s",
            "ops_token": "o",
        },
        {
            "teams": [{"team_id": "t1", "token": "a"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": []}],
            "feed_token": "f",
            "scanner_token": "s",
            "ops_token": "o",
        },
        {
            "teams": [{"team_id": "t1", "token": "a"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": True, "windows": [0]}],
            "feed_token": "f",
            "scanner_token": "s",
            "ops_token": "o",
        },
    ]
    for p in bad_payloads:
        r = client.post("/_test/reset", json=p)
        assert r.status_code == 422
        assert r.json()["error"]["code"] == "validation_failed"

    # Existing state intact.
    assert client.get("/summary", headers=_hdr("tok-ops")).status_code == 200


# ── 3. Exact check order & strict JSON ────────────────────────────────────────
def test_exact_check_order(client: TestClient) -> None:
    _basic_reset(client)

    # Advance day to 10.
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed", "rel-1"),
        json={"package": "libz", "version": "1.0.0", "day": 10},
    )
    assert r.status_code == 201

    # 1. Token (401) beats role (403), path (404), body (422), stale_time (409).
    r = client.post(
        "/deployments/no-such/scans",
        headers={"Authorization": "Bearer wrong"},
        content=b"{bad-json",
    )
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthenticated"

    # Also test malformed Authorization headers.
    for h in ("Basic tok-ops", "Bearer ", "Bearer", "Bearer  tok-ops"):
        r = client.get("/summary", headers={"Authorization": h})
        assert r.status_code == 401

    # 2. Role (403) beats path (404) and body (422).
    r = client.post(
        "/deployments/no-such/scans",
        headers=_hdr("tok-ops"),
        content=b"{bad-json",
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "forbidden"

    # 3. Path ID (404) beats missing Idempotency-Key and body (422).
    r = client.post(
        "/deployments/no-such/scans",
        headers=_hdr("tok-scan"),
        content=b"{bad-json",
    )
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"

    # Foreign team deployment is 404, not 403.
    r = client.get("/deployments/d3", headers=_hdr("tok-t1"))
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"

    # 4. 422 does NOT consume Idempotency-Key.
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed", "reusable-after-422"),
        content=b'{"package":"libz","version":"01.0.0","day":10}',
    )
    assert r.status_code == 422
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed", "reusable-after-422"),
        json={"package": "libz", "version": "1.1.0", "day": 10},
    )
    assert r.status_code == 201

    # 5. Idempotency replay beats stale_time (409) and domain conflict.
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed", "rel-2"),
        json={"package": "libz", "version": "1.2.0", "day": 12},
    )
    assert r.status_code == 201
    # Replay earlier day-10 release (now < highest_accepted_day=12).
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed", "rel-1"),
        json={"package": "libz", "version": "1.0.0", "day": 10},
    )
    assert r.status_code == 201
    assert r.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 10}}

    # Same key, different body -> 409 idempotency_key_reuse.
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed", "rel-1"),
        json={"package": "libz", "version": "1.9.9", "day": 12},
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "idempotency_key_reuse"

    # 6. stale_time (409) beats domain conflict (already_released).
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed", "stale-key"),
        json={"package": "libz", "version": "1.0.0", "day": 5},
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "stale_time"

    # Retrying the stale_key with same body replays the 409 stale_time even if day rises.
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed", "stale-key"),
        json={"package": "libz", "version": "1.0.0", "day": 5},
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "stale_time"

    # Same key with different body on stale-key -> idempotency_key_reuse.
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed", "stale-key"),
        json={"package": "libz", "version": "2.0.0", "day": 12},
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "idempotency_key_reuse"


def test_strict_json_and_regex_edge_cases(client: TestClient) -> None:
    _basic_reset(client)

    raw_bad_bodies = [
        b"",
        b'{"package":"libz","package":"libz","version":"1.0.0","day":0}',  # dup key
        b'{"package":"libz","version":"1.0.0","day":NaN}',
        b'{"package":"libz","version":"1.0.0","day":Infinity}',
        b'{"package":"libz","version":"1.0.0","day":-Infinity}',
        b'{"package":"libz","version":"1.0.0","day":0} trailing',
        b"\xff\xfe",
        b'{"package":"libz","version":"1.0.0","day":true}',
        b'{"package":"libz","version":"1.0.0","day":1.0}',
        b'{"package":"libz","version":"1.0.0","day":"1"}',
        b'{"package":"libz","version":"1.0.0","day":0,"extra":1}',
        b'{"package":"libz","version":"1.0.0\n","day":0}',
        b'{"package":"libz\n","version":"1.0.0","day":0}',
        b'{"package":"libz","version":"01.0.0","day":0}',
        b'{"package":"libz","version":"1000000000.0.0","day":0}',
        b'{"package":"LibZ","version":"1.0.0","day":0}',
        b'{"package":"-libz","version":"1.0.0","day":0}',
        b'{"package":"' + b"a" * 65 + b'","version":"1.0.0","day":0}',
    ]
    for idx, body in enumerate(raw_bad_bodies):
        r = client.post(
            "/releases",
            headers=_hdr("tok-feed", f"bad-{idx}"),
            content=body,
        )
        assert r.status_code == 422, f"Expected 422 for {body!r}, got {r.status_code}: {r.text}"

    # Missing/invalid Idempotency-Key
    for bad_key in (None, "", "   ", "x" * 201):
        headers = _hdr("tok-feed", bad_key)
        r = client.post(
            "/releases",
            headers=headers,
            json={"package": "libz", "version": "1.0.0", "day": 0},
        )
        assert r.status_code == 422

    # Valid advisory edge cases: both null allowed; introduced >= fixed rejected.
    r = client.post(
        "/advisories",
        headers=_hdr("tok-feed", "adv-null"),
        json={
            "advisory_id": "A-NULL",
            "package": "libz",
            "ranges": [{"introduced": None, "fixed": None}],
            "severity": 50,
            "likelihood": 1000,
            "day": 0,
        },
    )
    assert r.status_code == 201

    for bad_range in (
        [{"introduced": "1.2.0", "fixed": "1.2.0"}],
        [{"introduced": "1.10.0", "fixed": "1.9.0"}],
        [{"introduced": "1.0.0", "fixed": "2.0.0", "extra": "x"}],
        [],
        [{"introduced": "1.0.0", "fixed": "2.0.0"}] * 11,
    ):
        r = client.post(
            "/advisories",
            headers=_hdr("tok-feed", "adv-bad-range"),
            json={
                "advisory_id": "A-BAD",
                "package": "libz",
                "ranges": bad_range,
                "severity": 50,
                "likelihood": 100,
                "day": 0,
            },
        )
        assert r.status_code == 422


# ── 4. Token rotation & caller-scoped idempotency ─────────────────────────────
def test_token_rotation_and_idempotency_persistence(client: TestClient) -> None:
    _basic_reset(client)

    # Reject invalid combinations.
    for body in (
        {"role": "ops", "token": "new-ops", "day": 1},
        {"role": "team", "token": "new-t", "day": 1},
        {"role": "feed", "team_id": "t1", "token": "both", "day": 1},
        {"token": "neither", "day": 1},
        {"role": "feed", "token": "x", "day": 1, "extra": 2},
    ):
        r = client.post("/tokens", headers=_hdr("tok-ops", "tok-bad"), json=body)
        assert r.status_code == 422

    # Unknown team -> 404 (and persisted in idempotency_records).
    r = client.post(
        "/tokens",
        headers=_hdr("tok-ops", "tok-unknown-team"),
        json={"team_id": "nope", "token": "new-nope", "day": 1},
    )
    assert r.status_code == 404
    r2 = client.post(
        "/tokens",
        headers=_hdr("tok-ops", "tok-unknown-team"),
        json={"team_id": "nope", "token": "new-nope", "day": 1},
    )
    assert r2.status_code == 404

    # Feed publishes a release with key 'feed-k1'.
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed", "feed-k1"),
        json={"package": "libz", "version": "1.0.0", "day": 2},
    )
    assert r.status_code == 201

    # Rotate feed token.
    r = client.post(
        "/tokens",
        headers=_hdr("tok-ops", "rot-1"),
        json={"role": "feed", "token": "tok-feed-v2", "day": 5},
    )
    assert r.status_code == 200
    assert r.json() == {"token": {"role": "feed", "day": 5}}
    assert "tok-feed-v2" not in r.text  # never echoes token

    # Old token immediately invalid.
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed", "feed-k2"),
        json={"package": "libz", "version": "1.1.0", "day": 5},
    )
    assert r.status_code == 401

    # Reusing old token is 409 token_taken.
    r = client.post(
        "/tokens",
        headers=_hdr("tok-ops", "rot-reuse"),
        json={"role": "scanner", "token": "tok-feed", "day": 6},
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "token_taken"

    # New feed token retains idempotency history from caller role:feed.
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed-v2", "feed-k1"),
        json={"package": "libz", "version": "1.0.0", "day": 2},
    )
    assert r.status_code == 201
    assert r.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 2}}

    # Same key with different body via new token -> idempotency_key_reuse.
    r = client.post(
        "/releases",
        headers=_hdr("tok-feed-v2", "feed-k1"),
        json={"package": "libz", "version": "2.0.0", "day": 6},
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "idempotency_key_reuse"

    # Cross-path reuse of same key -> 409 idempotency_key_reuse.
    r = client.post(
        "/advisories",
        headers=_hdr("tok-feed-v2", "feed-k1"),
        json={
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 50,
            "likelihood": 10,
            "day": 6,
        },
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "idempotency_key_reuse"


# ── 5. Exposure lifecycle, SLA, changes, pagination, summary ──────────────────
def test_exposure_lifecycle_and_summary(client: TestClient) -> None:
    _basic_reset(client)

    # Releases: 1.0.0, 1.1.0, 1.9.0, 1.10.0, 2.0.0
    for i, ver in enumerate(("1.0.0", "1.1.0", "1.9.0", "1.10.0", "2.0.0")):
        assert client.post(
            "/releases",
            headers=_hdr("tok-feed", f"r-{i}"),
            json={"package": "libz", "version": ver, "day": 0},
        ).status_code == 201

    # Duplicate pkg in scan -> 422; unknown release -> 409.
    assert client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", "s-dup"),
        json={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.1.0"}]},
    ).status_code == 422
    assert client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", "s-unk"),
        json={"day": 1, "packages": [{"package": "libz", "version": "9.9.9"}]},
    ).status_code == 409

    # Scan d1 on day 1 with 1.0.0 (before advisory exists).
    r = client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", "s-1"),
        json={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
    )
    assert r.status_code == 200
    assert r.json()["deployment"]["last_scan_day"] == 1

    # Publish A1 (sev 95 -> SLA +7) on day 3 affecting [1.0.0, 1.10.0) -> opens exposure on d1!
    r = client.post(
        "/advisories",
        headers=_hdr("tok-feed", "adv-1"),
        json={
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.10.0"}],
            "severity": 95,
            "likelihood": 500,
            "day": 3,
        },
    )
    assert r.status_code == 201

    # Check A1 exposure: opened_day=3, fix_by=10.
    r = client.get("/exposures", headers=_hdr("tok-t1"))
    assert r.status_code == 200
    assert r.json()["exposures"] == [
        {
            "deployment_id": "d1",
            "advisory_id": "A1",
            "package": "libz",
            "version": "1.0.0",
            "opened_day": 3,
            "fix_by": 10,
            "exploited": False,
            "overdue": False,
        }
    ]

    # Version change staying inside range (1.0.0 -> 1.9.0) preserves opened_day & fix_by.
    r = client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", "s-2"),
        json={"day": 5, "packages": [{"package": "libz", "version": "1.9.0"}]},
    )
    assert r.status_code == 200
    ex = client.get("/exposures", headers=_hdr("tok-t1")).json()["exposures"][0]
    assert ex["version"] == "1.9.0"
    assert ex["opened_day"] == 3
    assert ex["fix_by"] == 10

    # Deployment change updates criticality/windows without shifting fix_by.
    assert client.post(
        "/deployments/d1/changes",
        headers=_hdr("tok-ops", "ch-bad"),
        json={"day": 6},
    ).status_code == 422
    r = client.post(
        "/deployments/d1/changes",
        headers=_hdr("tok-ops", "ch-1"),
        json={"day": 6, "criticality": 5, "windows": [4, 1]},
    )
    assert r.status_code == 200
    assert r.json()["deployment"]["criticality"] == 5
    assert r.json()["deployment"]["windows"] == [1, 4]
    ex = client.get("/exposures", headers=_hdr("tok-t1")).json()["exposures"][0]
    assert ex["fix_by"] == 10

    # Mark A1 exploited on day 10 (fix_by == 10, so NOT overdue yet!).
    r = client.post(
        "/advisories/A1/exploited",
        headers=_hdr("tok-feed", "ex-1"),
        json={"day": 10},
    )
    assert r.status_code == 200
    assert r.json()["advisory"]["exploited_day"] == 10
    assert client.post(
        "/advisories/A1/exploited",
        headers=_hdr("tok-feed", "ex-2"),
        json={"day": 10},
    ).status_code == 409

    s = client.get("/summary", headers=_hdr("tok-ops")).json()
    assert s == {"day": 10, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 5 * 95 * 10 * 1}

    # Advance to day 11 -> overdue becomes True (5x multiplier).
    assert client.post(
        "/releases",
        headers=_hdr("tok-feed", "rel-day11"),
        json={"package": "other", "version": "1.0.0", "day": 11},
    ).status_code == 201
    s = client.get("/summary", headers=_hdr("tok-ops")).json()
    assert s == {"day": 11, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 5 * 95 * 10 * 5}

    # Close via upgrade to 1.10.0 (numeric compare: 1.10.0 >= 1.10.0, outside range).
    assert client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", "s-close"),
        json={"day": 12, "packages": [{"package": "libz", "version": "1.10.0"}]},
    ).status_code == 200
    assert client.get("/exposures", headers=_hdr("tok-ops")).json()["exposures"] == []

    # Reopen on day 15 -> NEW exposure with opened_day=15, fix_by=22.
    assert client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", "s-reopen"),
        json={"day": 15, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200
    ex = client.get("/exposures", headers=_hdr("tok-ops")).json()["exposures"][0]
    assert ex["opened_day"] == 15
    assert ex["fix_by"] == 22
    assert ex["exploited"] is True
    assert ex["overdue"] is False

    # Empty scan closes all.
    assert client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", "s-empty"),
        json={"day": 16, "packages": []},
    ).status_code == 200
    assert client.get("/exposures", headers=_hdr("tok-ops")).json()["exposures"] == []

    # Pagination & query param validation on GET /exposures.
    for aid, sev in (("B1", 70), ("B2", 40), ("B3", 10)):
        assert client.post(
            "/advisories",
            headers=_hdr("tok-feed", f"adv-{aid}"),
            json={
                "advisory_id": aid,
                "package": "libz",
                "ranges": [{"introduced": "0.0.0", "fixed": "2.0.0"}],
                "severity": sev,
                "likelihood": 0,
                "day": 16,
            },
        ).status_code == 201
    assert client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", "s-pag"),
        json={"day": 16, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200

    p1 = client.get("/exposures?limit=2", headers=_hdr("tok-ops")).json()
    assert len(p1["exposures"]) == 2
    assert p1["has_more"] is True
    assert [e["advisory_id"] for e in p1["exposures"]] == ["A1", "B1"]
    assert p1["exposures"][1]["fix_by"] == 46  # 16 + 30

    p2 = client.get("/exposures?limit=2&after=d1/B1", headers=_hdr("tok-ops")).json()
    assert p2["has_more"] is False
    assert [e["advisory_id"] for e in p2["exposures"]] == ["B2", "B3"]
    assert p2["exposures"][0]["fix_by"] == 106  # 16 + 90
    assert p2["exposures"][1]["fix_by"] == 196  # 16 + 180

    # Team isolation & param validation.
    assert client.get("/exposures?deployment_id=d3", headers=_hdr("tok-t1")).status_code == 404
    assert client.get("/exposures?limit=0", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/exposures?limit=501", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/exposures?limit=1.0", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/exposures?limit=+2", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/exposures?after=onlyone", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/exposures?after=a/b/c", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/exposures?unknown=1", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/exposures?deployment_id=d1&limit=999", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/exposures?deployment_id=d3&limit=999", headers=_hdr("tok-t1")).status_code == 404


# ── 6. Planner Rules 1, 3, 4 & §14 Quarter-Loss Comparison ────────────────────
def test_planner_rules_and_multi_advisory_optimization(client: TestClient) -> None:
    _basic_reset(client)

    # Scenario: d2 runs libz 1.0.0.
    # A1 affects [1.0.0, 1.2.0), sev 80.
    # A2 affects [1.0.0, 1.3.0), sev 60.
    # A3 affects [1.2.0, 1.3.0), sev 100 (regression at 1.2.0!).
    for i, ver in enumerate(("1.0.0", "1.2.0", "1.3.0")):
        assert client.post(
            "/releases",
            headers=_hdr("tok-feed", f"pr-{i}"),
            json={"package": "libz", "version": ver, "day": 0},
        ).status_code == 201
    for aid, rng, sev in (
        ("A1", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 80),
        ("A2", [{"introduced": "1.0.0", "fixed": "1.3.0"}], 60),
        ("A3", [{"introduced": "1.2.0", "fixed": "1.3.0"}], 100),
    ):
        assert client.post(
            "/advisories",
            headers=_hdr("tok-feed", f"pa-{aid}"),
            json={"advisory_id": aid, "package": "libz", "ranges": rng, "severity": sev, "likelihood": 100, "day": 0},
        ).status_code == 201
    assert client.post(
        "/deployments/d2/scans",
        headers=_hdr("tok-scan", "ps-1"),
        json={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200

    # slots=0 returns empty upgrades.
    r0 = client.post("/plans", headers=_hdr("tok-ops", "plan-0"), json={"day": 0, "slots": 0})
    assert r0.status_code == 201
    assert r0.json() == {"plan": {"day": 0, "slots": 0, "upgrades": []}}
    assert client.post("/plans", headers=_hdr("tok-ops", "plan-0-dup"), json={"day": 0, "slots": 1}).status_code == 409

    # Day 1: planner must pick 1.3.0 (closes A1+A2, avoids A3 regression!).
    r1 = client.post("/plans", headers=_hdr("tok-ops", "plan-1"), json={"day": 1, "slots": 5})
    assert r1.status_code == 201
    assert r1.json()["plan"]["upgrades"] == [{"deployment_id": "d2", "package": "libz", "version": "1.3.0"}]

    # Rule 1: planning did NOT change what d2 runs.
    assert client.get("/deployments/d2", headers=_hdr("tok-ops")).json()["deployment"]["packages"] == [
        {"package": "libz", "version": "1.0.0"}
    ]

    # Rule 4 under adversarial overlapping range (net_saved <= 0):
    # d3 runs pkg-x 1.0.0; only newer release is 1.1.0 which closes X1 (sev 10) and opens X2 (sev 100).
    for i, ver in enumerate(("1.0.0", "1.1.0")):
        assert client.post(
            "/releases",
            headers=_hdr("tok-feed", f"rx-{i}"),
            json={"package": "pkg-x", "version": ver, "day": 2},
        ).status_code == 201
    assert client.post(
        "/advisories",
        headers=_hdr("tok-feed", "ax-1"),
        json={
            "advisory_id": "X1",
            "package": "pkg-x",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 10,
            "likelihood": 0,
            "day": 2,
        },
    ).status_code == 201
    assert client.post(
        "/advisories",
        headers=_hdr("tok-feed", "ax-2"),
        json={
            "advisory_id": "X2",
            "package": "pkg-x",
            "ranges": [{"introduced": "1.1.0", "fixed": None}],
            "severity": 100,
            "likelihood": 0,
            "day": 2,
        },
    ).status_code == 201
    assert client.post(
        "/deployments/d3/scans",
        headers=_hdr("tok-scan", "sx-1"),
        json={"day": 2, "packages": [{"package": "pkg-x", "version": "1.0.0"}]},
    ).status_code == 200

    # Day 2 is in d3's window [2, 5] and d2's window [0..6].
    # With slots=2, planner must pick d2 (positive) AND d3 (non-positive) to satisfy Rule 4!
    r2 = client.post("/plans", headers=_hdr("tok-ops", "plan-2"), json={"day": 2, "slots": 2})
    assert r2.status_code == 201
    ups = r2.json()["plan"]["upgrades"]
    assert len(ups) == 2
    assert {"deployment_id": "d2", "package": "libz", "version": "1.3.0"} in ups
    assert {"deployment_id": "d3", "package": "pkg-x", "version": "1.1.0"} in ups

    # With slots=1, planner picks d2 (positive) and skips d3 (negative).
    r3 = client.post("/plans", headers=_hdr("tok-ops", "plan-3"), json={"day": 5, "slots": 1})
    assert r3.status_code == 201
    assert r3.json()["plan"]["upgrades"] == [{"deployment_id": "d2", "package": "libz", "version": "1.3.0"}]


def _baseline_s14_plan(
    snap: dict[str, Any], day: int, slots: int
) -> list[dict[str, str]]:
    """Reference implementation of the §14 starting policy."""
    if slots <= 0:
        return []
    payload = snap["payload"]
    deps = {d["deployment_id"]: d for d in payload["deployments"]}
    advs = {a["advisory_id"]: a for a in payload["advisories"]}
    rels_by_pkg: dict[str, list[tuple[tuple[int, int, int], str]]] = {}
    for rel in payload["releases"]:
        rels_by_pkg.setdefault(rel["package"], []).append((parse_version(rel["version"]), rel["version"]))
    for pkg in rels_by_pkg:
        rels_by_pkg[pkg].sort()
    dp = {(r["deployment_id"], r["package"]): parse_version(r["version"]) for r in payload["deployment_packages"]}

    ranked = []
    for e in payload["exposures"]:
        d = deps[e["deployment_id"]]
        if day % 7 not in d["windows"]:
            continue
        adv = advs[e["advisory_id"]]
        cur_v = dp[(e["deployment_id"], e["package"])]
        fix_ver = None
        for vt, vs in rels_by_pkg.get(e["package"], []):
            if vt > cur_v and not version_in_ranges(vt, adv["ranges"]):
                fix_ver = vs
                break
        if fix_ver is None:
            continue
        w = exposure_weight(d["criticality"], adv["severity"], adv["exploited_day"], e["fix_by"], day)
        ranked.append((-w, e["deployment_id"], e["advisory_id"], e["package"], fix_ver))

    ranked.sort()
    chosen = []
    used: set[tuple[str, str]] = set()
    for _, dep_id, _aid, pkg, fix_ver in ranked:
        if (dep_id, pkg) in used:
            continue
        used.add((dep_id, pkg))
        chosen.append({"deployment_id": dep_id, "package": pkg, "version": fix_ver})
        if len(chosen) >= slots:
            break
    return chosen


def test_planner_beats_s14_baseline_quarter_loss(tmp_path: Path) -> None:
    """Compare quarter loss across a realistic 30-day multi-advisory workload."""
    def run_sim(use_baseline: bool) -> int:
        app = create_app(str(tmp_path / f"sim_{'base' if use_baseline else 'ours'}.db"))
        try:
            with TestClient(app) as c:
                c.post(
                    "/_test/reset",
                    json={
                        "teams": [{"team_id": "t1", "token": "t1"}],
                        "deployments": [
                            {"deployment_id": f"d{i}", "team_id": "t1", "criticality": (i % 5) + 1, "windows": [i % 7]}
                            for i in range(10)
                        ],
                        "feed_token": "f",
                        "scanner_token": "s",
                        "ops_token": "o",
                    },
                )
                for p in range(5):
                    for minor in range(4):
                        c.post(
                            "/releases",
                            headers=_hdr("f", f"rel-{p}-{minor}"),
                            json={"package": f"pkg-{p}", "version": f"1.{minor}.0", "day": 0},
                        )
                # Two overlapping advisories per package where 1.3.0 closes both and 1.1.0 opens a regression!
                for p in range(5):
                    c.post(
                        "/advisories",
                        headers=_hdr("f", f"a1-{p}"),
                        json={
                            "advisory_id": f"A1-{p}",
                            "package": f"pkg-{p}",
                            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                            "severity": 80,
                            "likelihood": 400,
                            "day": 0,
                        },
                    )
                    c.post(
                        "/advisories",
                        headers=_hdr("f", f"a2-{p}"),
                        json={
                            "advisory_id": f"A2-{p}",
                            "package": f"pkg-{p}",
                            "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}],
                            "severity": 70,
                            "likelihood": 700,
                            "day": 0,
                        },
                    )
                    c.post(
                        "/advisories",
                        headers=_hdr("f", f"a3-{p}"),
                        json={
                            "advisory_id": f"A3-{p}",
                            "package": f"pkg-{p}",
                            "ranges": [{"introduced": "1.1.0", "fixed": "1.3.0"}],
                            "severity": 95,
                            "likelihood": 500,
                            "day": 0,
                        },
                    )
                for i in range(10):
                    c.post(
                        f"/deployments/d{i}/scans",
                        headers=_hdr("s", f"init-{i}"),
                        json={"day": 0, "packages": [{"package": f"pkg-{p}", "version": "1.0.0"} for p in range(5)]},
                    )

                total_loss = 0
                for day in range(30):
                    if use_baseline:
                        snap = c.get("/_test/export").json()
                        ups = _baseline_s14_plan(snap, day, slots=2)
                    else:
                        r = c.post("/plans", headers=_hdr("o", f"plan-{day}"), json={"day": day, "slots": 2})
                        assert r.status_code == 201
                        ups = r.json()["plan"]["upgrades"]

                    # Apply upgrades via scanner reports.
                    by_dep: dict[str, dict[str, str]] = {}
                    for u in ups:
                        by_dep.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
                    for dep_id, changes in by_dep.items():
                        cur = c.get(f"/deployments/{dep_id}", headers=_hdr("o")).json()["deployment"]["packages"]
                        new_list = [
                            {"package": x["package"], "version": changes.get(x["package"], x["version"])}
                            for x in cur
                        ]
                        r = c.post(
                            f"/deployments/{dep_id}/scans",
                            headers=_hdr("s", f"scan-{day}-{dep_id}"),
                            json={"day": day, "packages": new_list},
                        )
                        assert r.status_code == 200
                    # Ensure clock reflects `day` for summary calculation.
                    c.post(
                        "/releases",
                        headers=_hdr("f", f"tick-{day}"),
                        json={"package": "tick", "version": f"0.0.{day}", "day": day},
                    )
                    total_loss += c.get("/summary", headers=_hdr("o")).json()["risk"]
                return total_loss
        finally:
            app.state.db.close()

    loss_baseline = run_sim(use_baseline=True)
    loss_ours = run_sim(use_baseline=False)
    assert loss_ours < loss_baseline, f"Expected ours ({loss_ours}) < baseline ({loss_baseline})"


# ── 7. Export / Import round-trip & tamper rejection ──────────────────────────
def test_export_import_round_trip_and_tamper(client: TestClient) -> None:
    _basic_reset(client)
    assert client.post(
        "/releases", headers=_hdr("tok-feed", "r1"), json={"package": "libz", "version": "1.0.0", "day": 1}
    ).status_code == 201
    assert client.post(
        "/advisories",
        headers=_hdr("tok-feed", "a1"),
        json={
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": None}],
            "severity": 80,
            "likelihood": 200,
            "day": 2,
        },
    ).status_code == 201
    assert client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", "s1"),
        json={"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200
    assert client.post(
        "/tokens", headers=_hdr("tok-ops", "rot"), json={"role": "feed", "token": "tok-feed-2", "day": 4}
    ).status_code == 200
    assert client.post("/plans", headers=_hdr("tok-ops", "p1"), json={"day": 4, "slots": 1}).status_code == 201

    snap = client.get("/_test/export").json()

    # Invalid imports must fail with 422 and change nothing.
    # 1. Foreign JSON
    assert client.post("/_test/import", json={"hello": "world"}).status_code == 422
    # 2. Tampered SHA-256
    bad_sha = json.loads(json.dumps(snap))
    bad_sha["sha256"] = "0" * 64
    assert client.post("/_test/import", json=bad_sha).status_code == 422
    # 3. Missing exposure with recomputed SHA-256
    bad_exp = json.loads(json.dumps(snap))
    bad_exp["payload"]["exposures"] = []
    bad_exp["sha256"] = _sha256(bad_exp["payload"])
    assert client.post("/_test/import", json=bad_exp).status_code == 422
    # 4. Tampered fix_by with recomputed SHA-256
    bad_fix = json.loads(json.dumps(snap))
    bad_fix["payload"]["exposures"][0]["fix_by"] += 1
    bad_fix["sha256"] = _sha256(bad_fix["payload"])
    assert client.post("/_test/import", json=bad_fix).status_code == 422

    # State still untouched.
    assert client.get("/summary", headers=_hdr("tok-ops")).json()["open_exposures"] == 1

    # Reset to empty, then import snapshot.
    assert client.post(
        "/_test/reset",
        json={"teams": [], "deployments": [], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
    ).status_code == 204
    assert client.get("/summary", headers=_hdr("o")).json()["day"] == 0

    assert client.post("/_test/import", json=snap).status_code == 204
    assert client.get("/summary", headers=_hdr("tok-ops")).json()["day"] == 4
    assert client.get("/summary", headers=_hdr("tok-ops")).json()["open_exposures"] == 1
    # Rotated token works; old token rejected; token_taken remembered.
    assert client.post(
        "/releases", headers=_hdr("tok-feed", "r-old"), json={"package": "libz", "version": "2.0.0", "day": 4}
    ).status_code == 401
    assert client.post(
        "/tokens", headers=_hdr("tok-ops", "rot-old"), json={"role": "scanner", "token": "tok-feed", "day": 5}
    ).status_code == 409
    # Idempotency preserved across import (and across rotated token).
    r = client.post(
        "/releases", headers=_hdr("tok-feed-2", "r1"), json={"package": "libz", "version": "1.0.0", "day": 1}
    )
    assert r.status_code == 201
    assert client.post("/plans", headers=_hdr("tok-ops", "p2"), json={"day": 4, "slots": 1}).status_code == 409


# ── 8 & 9. Concurrency (50 in-flight) & abrupt kill + restart durability ──────
def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_health(base_url: str, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            r = httpx.get(f"{base_url}/health", timeout=1.0)
            if r.status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    raise AssertionError(f"Server at {base_url} did not become healthy within {timeout}s")


def test_concurrency_and_abrupt_kill_restart(tmp_path: Path) -> None:
    db_file = str(tmp_path / "live.db")
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env["DB_PATH"] = db_file
    env["PORT"] = str(port)

    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port), "--workers", "1"],
        cwd=str(STAGE1_DIR),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_health(base_url)

        with httpx.Client(
            limits=httpx.Limits(max_connections=60, max_keepalive_connections=60),
            timeout=10.0,
        ) as http:
            r = http.post(
                f"{base_url}/_test/reset",
                json={
                    "teams": [{"team_id": "t1", "token": "t1"}],
                    "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 3]}],
                    "feed_token": "feed1",
                    "scanner_token": "scan1",
                    "ops_token": "ops1",
                },
            )
            assert r.status_code == 204

            # 50 concurrent identical idempotent release requests.
            def send_same(_i: int) -> tuple[int, dict[str, Any]]:
                resp = http.post(
                    f"{base_url}/releases",
                    headers=_hdr("feed1", "conc-same"),
                    json={"package": "libz", "version": "1.0.0", "day": 3},
                )
                return resp.status_code, resp.json()

            with ThreadPoolExecutor(max_workers=50) as ex:
                results = list(ex.map(send_same, range(50)))
            assert all(code == 201 for code, _ in results), results
            assert all(body == {"release": {"package": "libz", "version": "1.0.0", "day": 3}} for _, body in results)

            # 50 concurrent distinct reads/writes.
            def send_mixed(i: int) -> tuple[int, float]:
                t0 = time.perf_counter()
                if i % 2 == 0:
                    code = http.get(f"{base_url}/summary", headers=_hdr("ops1")).status_code
                else:
                    code = http.post(
                        f"{base_url}/releases",
                        headers=_hdr("feed1", f"conc-rel-{i}"),
                        json={"package": "libz", "version": f"1.0.{i}", "day": 3},
                    ).status_code
                return code, time.perf_counter() - t0

            with ThreadPoolExecutor(max_workers=50) as ex:
                mixed = list(ex.map(send_mixed, range(1, 51)))
            assert all(c in (200, 201) for c, _ in mixed), mixed
            assert max(dt for _, dt in mixed) < 1.0, f"slowest concurrent request: {max(dt for _, dt in mixed):.3f}s"

            # Rotate token, scan, record a refusal, create plan.
            assert http.post(
                f"{base_url}/advisories",
                headers=_hdr("feed1", "adv-live"),
                json={
                    "advisory_id": "AL1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.0.5"}],
                    "severity": 90,
                    "likelihood": 300,
                    "day": 3,
                },
            ).status_code == 201
            assert http.post(
                f"{base_url}/deployments/d1/scans",
                headers=_hdr("scan1", "scan-live"),
                json={"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ).status_code == 200
            assert http.post(
                f"{base_url}/releases",
                headers=_hdr("feed1", "stale-live"),
                json={"package": "libz", "version": "9.9.9", "day": 1},
            ).status_code == 409
            assert http.post(
                f"{base_url}/tokens",
                headers=_hdr("ops1", "rot-live"),
                json={"role": "feed", "token": "feed2", "day": 3},
            ).status_code == 200
            assert http.post(
                f"{base_url}/plans",
                headers=_hdr("ops1", "plan-live"),
                json={"day": 3, "slots": 1},
            ).status_code == 201

        # Abrupt kill (no graceful shutdown).
        proc.kill()
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)

    # Restart against the exact same DB_PATH.
    proc2 = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port), "--workers", "1"],
        cwd=str(STAGE1_DIR),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_health(base_url)
        summary = httpx.get(f"{base_url}/summary", headers=_hdr("ops1"), timeout=5.0).json()
        assert summary["day"] == 3
        assert summary["open_exposures"] == 1
        # Old token invalid, new token valid, old token still token_taken.
        assert httpx.post(
            f"{base_url}/releases",
            headers=_hdr("feed1", "after-kill"),
            json={"package": "libz", "version": "8.0.0", "day": 4},
        ).status_code == 401
        assert httpx.post(
            f"{base_url}/tokens",
            headers=_hdr("ops1", "reuse-after-kill"),
            json={"role": "scanner", "token": "feed1", "day": 4},
        ).status_code == 409
        # Idempotency survives restart (both 201 and 409).
        assert httpx.post(
            f"{base_url}/releases",
            headers=_hdr("feed2", "conc-same"),
            json={"package": "libz", "version": "1.0.0", "day": 3},
        ).status_code == 201
        assert httpx.post(
            f"{base_url}/releases",
            headers=_hdr("feed2", "stale-live"),
            json={"package": "libz", "version": "9.9.9", "day": 1},
        ).status_code == 409
        # Plan already exists on day 3.
        assert httpx.post(
            f"{base_url}/plans",
            headers=_hdr("ops1", "plan-again"),
            json={"day": 3, "slots": 1},
        ).status_code == 409
    finally:
        proc2.kill()
        proc2.wait(timeout=10)


# ── 10. Max-scale latency benchmark ───────────────────────────────────────────
def test_max_scale_latency(client: TestClient) -> None:
    rng = random.Random(42)
    n_teams = 20
    n_deps = 300
    n_pkgs = 100
    n_rels_per_pkg = 30  # 3,000 releases
    n_advs = 600
    n_pkgs_per_dep = 30

    teams = [{"team_id": f"team-{i:02d}", "token": f"tok-team-{i:02d}"} for i in range(n_teams)]
    deployments = [
        {
            "deployment_id": f"dep-{i:03d}",
            "team_id": f"team-{i % n_teams:02d}",
            "criticality": (i % 5) + 1,
            "windows": sorted(rng.sample(range(7), rng.randint(1, 4))),
        }
        for i in range(n_deps)
    ]

    t0 = time.perf_counter()
    r = client.post(
        "/_test/reset",
        json={
            "teams": teams,
            "deployments": deployments,
            "feed_token": "tok-feed",
            "scanner_token": "tok-scan",
            "ops_token": "tok-ops",
        },
    )
    t_reset = time.perf_counter() - t0
    assert r.status_code == 204
    assert t_reset < 10.0

    # Populate max-scale dataset directly via validated import envelope for speed.
    releases = []
    for p in range(n_pkgs):
        pkg = f"pkg-{p:03d}"
        for v in range(n_rels_per_pkg):
            releases.append({"package": pkg, "version": f"1.{v}.0", "day": v})

    advisories = []
    adv_by_pkg: dict[str, list[dict[str, Any]]] = {}
    for a in range(n_advs):
        pkg = f"pkg-{a % n_pkgs:03d}"
        fixed_m = rng.randint(5, 29)
        intro_m = rng.randint(0, fixed_m - 1)
        sev = rng.randint(10, 100)
        adv = {
            "advisory_id": f"ADV-{a:04d}",
            "package": pkg,
            "ranges": [{"introduced": f"1.{intro_m}.0", "fixed": f"1.{fixed_m}.0"}],
            "severity": sev,
            "likelihood": rng.randint(0, 1000),
            "published_day": 30,
            "exploited_day": 60 if a % 5 == 0 else None,
        }
        advisories.append(adv)
        adv_by_pkg.setdefault(pkg, []).append(adv)

    from app.domain import sla_days as _sla

    dp_rows = []
    exp_rows = []
    for i in range(n_deps):
        did = f"dep-{i:03d}"
        pkgs = rng.sample(range(n_pkgs), n_pkgs_per_dep)
        for p in pkgs:
            pkg = f"pkg-{p:03d}"
            ver_m = rng.randint(0, 20)
            ver = f"1.{ver_m}.0"
            dp_rows.append({"deployment_id": did, "package": pkg, "version": ver})
            vt = parse_version(ver)
            for adv in adv_by_pkg.get(pkg, []):
                if version_in_ranges(vt, adv["ranges"]):
                    exp_rows.append({
                        "deployment_id": did,
                        "advisory_id": adv["advisory_id"],
                        "package": pkg,
                        "version": ver,
                        "opened_day": 30,
                        "fix_by": 30 + _sla(adv["severity"]),
                    })

    deps_full = [
        {
            "deployment_id": d["deployment_id"],
            "team_id": d["team_id"],
            "criticality": d["criticality"],
            "windows": d["windows"],
            "last_scan_day": 180,
        }
        for d in deployments
    ]
    tokens_full = [
        {"token": "tok-feed", "caller_id": "role:feed", "role": "feed", "team_id": None},
        {"token": "tok-scan", "caller_id": "role:scanner", "role": "scanner", "team_id": None},
        {"token": "tok-ops", "caller_id": "role:ops", "role": "ops", "team_id": None},
    ] + [
        {"token": t["token"], "caller_id": f"team:{t['team_id']}", "role": "team", "team_id": t["team_id"]}
        for t in teams
    ]
    payload = {
        "highest_accepted_day": 180,
        "teams": [{"team_id": t["team_id"]} for t in teams],
        "tokens": tokens_full,
        "used_tokens": sorted(t["token"] for t in tokens_full),
        "deployments": deps_full,
        "releases": releases,
        "advisories": advisories,
        "deployment_packages": dp_rows,
        "exposures": exp_rows,
        "plans": [],
        "idempotency_records": [],
    }
    envelope = {
        "format": "exposure-stage-1",
        "schema_version": 1,
        "payload": payload,
        "sha256": _sha256(payload),
    }

    t0 = time.perf_counter()
    r = client.post("/_test/import", json=envelope)
    t_import = time.perf_counter() - t0
    assert r.status_code == 204, r.text
    assert t_import < 10.0, f"import took {t_import:.3f}s"

    # Measure normal request latencies (all must be < 1.0s).
    t0 = time.perf_counter()
    r = client.post("/plans", headers=_hdr("tok-ops", "scale-plan"), json={"day": 180, "slots": 50})
    t_plan = time.perf_counter() - t0
    assert r.status_code == 201
    assert t_plan < 1.0, f"plan took {t_plan:.3f}s"

    t0 = time.perf_counter()
    r = client.get("/summary", headers=_hdr("tok-ops"))
    t_summary = time.perf_counter() - t0
    assert r.status_code == 200
    assert t_summary < 1.0, f"summary took {t_summary:.3f}s"

    t0 = time.perf_counter()
    r = client.get("/exposures?limit=500", headers=_hdr("tok-ops"))
    t_exp = time.perf_counter() - t0
    assert r.status_code == 200
    assert t_exp < 1.0, f"exposures took {t_exp:.3f}s"

    scan_pkgs = [
        {"package": row["package"], "version": row["version"]}
        for row in dp_rows
        if row["deployment_id"] == "dep-000"
    ]
    t0 = time.perf_counter()
    r = client.post(
        "/deployments/dep-000/scans",
        headers=_hdr("tok-scan", "scale-scan"),
        json={"day": 180, "packages": scan_pkgs},
    )
    t_scan = time.perf_counter() - t0
    assert r.status_code == 200
    assert t_scan < 1.0, f"scan took {t_scan:.3f}s"

    t0 = time.perf_counter()
    r = client.get("/_test/export")
    t_export = time.perf_counter() - t0
    assert r.status_code == 200
    assert t_export < 10.0, f"export took {t_export:.3f}s"

    print(
        f"\n[SCALE] reset={t_reset*1000:.1f}ms import={t_import*1000:.1f}ms "
        f"export={t_export*1000:.1f}ms plan={t_plan*1000:.1f}ms "
        f"summary={t_summary*1000:.1f}ms exposures={t_exp*1000:.1f}ms scan={t_scan*1000:.1f}ms "
        f"(open_exposures={len(exp_rows)})"
    )


# ── 11. Verifier defect regressions (bigint days, deep JSON, minor notes) ─────
def test_bigint_days_and_deep_json_and_minor_notes(client: TestClient) -> None:
    _basic_reset(client)

    # Defect 2: deeply nested JSON must return 422 (never 500 RecursionError).
    for bad_raw in (
        b"[" * 5000 + b"]" * 5000,
        b'{"a":' * 2000 + b"1" + b"}" * 2000,
        b'{"package":"libz","version":"1.0.0","day":' + b"9" * 5000 + b"}",
    ):
        r = client.post("/releases", headers=_hdr("tok-feed", "deep"), content=bad_raw)
        assert r.status_code == 422, f"Expected 422, got {r.status_code}: {r.text}"
        assert r.json()["error"]["code"] == "validation_failed"

    # Minor note: leading zeroes on limit rejected.
    assert client.get("/exposures?limit=010", headers=_hdr("tok-ops")).status_code == 422
    assert client.get("/exposures?limit=01", headers=_hdr("tok-ops")).status_code == 422

    # Minor note: windows [3, 0] then [0, 3] under same key returns 409 idempotency_key_reuse.
    assert client.post(
        "/deployments/d1/changes",
        headers=_hdr("tok-ops", "win-order"),
        json={"day": 0, "windows": [3, 0]},
    ).status_code == 200
    r = client.post(
        "/deployments/d1/changes",
        headers=_hdr("tok-ops", "win-order"),
        json={"day": 0, "windows": [0, 3]},
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "idempotency_key_reuse"

    # Defect 1: day near 2^63 where fix_by = day + 180 >= 2^63, then day = 10^30.
    near_max = (1 << 63) - 10
    assert client.post(
        "/releases",
        headers=_hdr("tok-feed", "big-rel-1"),
        json={"package": "libz", "version": "1.0.0", "day": near_max},
    ).status_code == 201
    assert client.post(
        "/releases",
        headers=_hdr("tok-feed", "big-rel-2"),
        json={"package": "libz", "version": "1.1.0", "day": near_max},
    ).status_code == 201
    assert client.post(
        "/advisories",
        headers=_hdr("tok-feed", "big-adv-1"),
        json={
            "advisory_id": "BIG1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 10,  # SLA +180 -> crosses 2^63
            "likelihood": 100,
            "day": near_max,
        },
    ).status_code == 201
    assert client.post(
        "/deployments/d1/scans",
        headers=_hdr("tok-scan", "big-scan-1"),
        json={"day": near_max, "packages": [{"package": "libz", "version": "1.0.0"}]},
    ).status_code == 200
    ex = client.get("/exposures", headers=_hdr("tok-ops")).json()["exposures"][0]
    assert ex["opened_day"] == near_max
    assert ex["fix_by"] == near_max + 180
    assert ex["overdue"] is False

    # Advance to 10**30.
    huge = 10**30
    assert client.post(
        "/advisories/BIG1/exploited",
        headers=_hdr("tok-feed", "big-exp"),
        json={"day": huge},
    ).status_code == 200
    assert client.post(
        "/plans",
        headers=_hdr("tok-ops", "big-plan"),
        json={"day": huge, "slots": 1},
    ).status_code == 201
    assert client.post(
        "/plans",
        headers=_hdr("tok-ops", "big-plan-dup"),
        json={"day": huge, "slots": 1},
    ).status_code == 409

    ex = client.get("/exposures", headers=_hdr("tok-ops")).json()["exposures"][0]
    assert ex["overdue"] is True
    assert ex["exploited"] is True
    s = client.get("/summary", headers=_hdr("tok-ops")).json()
    assert s == {"day": huge, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 3 * 10 * 10 * 5}

    # stale_time below huge day -> 409.
    assert client.post(
        "/releases",
        headers=_hdr("tok-feed", "big-stale"),
        json={"package": "libz", "version": "2.0.0", "day": huge - 1},
    ).status_code == 409

    # Export/import round-trip preserves exact bigint days & SHA-256.
    snap = client.get("/_test/export").json()
    assert snap["payload"]["highest_accepted_day"] == huge
    assert snap["payload"]["plans"][0]["day"] == huge
    assert snap["payload"]["exposures"][0]["fix_by"] == near_max + 180
    assert snap["sha256"] == _sha256(snap["payload"])
    assert client.post("/_test/import", json=snap).status_code == 204
    assert client.get("/summary", headers=_hdr("tok-ops")).json() == s


# ── 12. 54,000-exposure worst-case scale & 50-concurrent live test ────────────
def test_54k_worst_case_scale_and_concurrent_reads(tmp_path: Path) -> None:
    """Matches verifier Repro B: 300 deps x 30 pkgs x 6 advs/pkg = 54,000 open exposures, all windows [0..6]."""
    from app.domain import sla_days as _sla

    n_teams = 20
    n_deps = 300
    n_pkgs = 30
    n_advs_per_pkg = 6
    all_windows = [0, 1, 2, 3, 4, 5, 6]

    teams = [{"team_id": f"team-{i:02d}", "token": f"tok-t-{i:02d}"} for i in range(n_teams)]
    deployments = [
        {
            "deployment_id": f"dep-{i:03d}",
            "team_id": f"team-{i % n_teams:02d}",
            "criticality": (i % 5) + 1,
            "windows": all_windows,
            "last_scan_day": 100,
        }
        for i in range(n_deps)
    ]
    releases = [
        {"package": f"pkg-{p:02d}", "version": f"1.{v}.0", "day": v}
        for p in range(n_pkgs)
        for v in range(10)
    ]
    advisories = []
    for p in range(n_pkgs):
        pkg = f"pkg-{p:02d}"
        for a in range(n_advs_per_pkg):
            advisories.append({
                "advisory_id": f"A-{p:02d}-{a}",
                "package": pkg,
                "ranges": [{"introduced": "1.0.0", "fixed": f"1.{a + 2}.0"}],
                "severity": 50 + a * 8,
                "likelihood": 100 * (a + 1),
                "published_day": 20,
                "exploited_day": 40 if a % 2 == 0 else None,
            })
    dp_rows = [
        {"deployment_id": f"dep-{i:03d}", "package": f"pkg-{p:02d}", "version": "1.0.0"}
        for i in range(n_deps)
        for p in range(n_pkgs)
    ]
    exp_rows = [
        {
            "deployment_id": f"dep-{i:03d}",
            "advisory_id": f"A-{p:02d}-{a}",
            "package": f"pkg-{p:02d}",
            "version": "1.0.0",
            "opened_day": 20,
            "fix_by": 20 + _sla(50 + a * 8),
        }
        for i in range(n_deps)
        for p in range(n_pkgs)
        for a in range(n_advs_per_pkg)
    ]
    assert len(exp_rows) == 54000

    tokens_full = [
        {"token": "tok-feed", "caller_id": "role:feed", "role": "feed", "team_id": None},
        {"token": "tok-scan", "caller_id": "role:scanner", "role": "scanner", "team_id": None},
        {"token": "tok-ops", "caller_id": "role:ops", "role": "ops", "team_id": None},
    ] + [
        {"token": t["token"], "caller_id": f"team:{t['team_id']}", "role": "team", "team_id": t["team_id"]}
        for t in teams
    ]
    payload = {
        "highest_accepted_day": 100,
        "teams": [{"team_id": t["team_id"]} for t in teams],
        "tokens": tokens_full,
        "used_tokens": sorted(t["token"] for t in tokens_full),
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "deployment_packages": dp_rows,
        "exposures": exp_rows,
        "plans": [],
        "idempotency_records": [],
    }
    envelope = {
        "format": "exposure-stage-1",
        "schema_version": 1,
        "payload": payload,
        "sha256": _sha256(payload),
    }

    db_file = str(tmp_path / "scale54k.db")
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env["DB_PATH"] = db_file
    env["PORT"] = str(port)

    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port), "--workers", "1"],
        cwd=str(STAGE1_DIR),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_health(base_url)
        with httpx.Client(
            limits=httpx.Limits(max_connections=60, max_keepalive_connections=60),
            timeout=15.0,
        ) as http:
            t0 = time.perf_counter()
            r = http.post(f"{base_url}/_test/import", json=envelope)
            t_import = time.perf_counter() - t0
            assert r.status_code == 204, r.text
            assert t_import < 10.0, f"54k import took {t_import:.3f}s"

            t0 = time.perf_counter()
            r = http.get(f"{base_url}/_test/export")
            t_export = time.perf_counter() - t0
            assert r.status_code == 200
            assert t_export < 1.0, f"54k export took {t_export:.3f}s"
            # Verify exported sha256 matches canonical JSON.
            exp_doc = r.json()
            assert exp_doc["sha256"] == _sha256(exp_doc["payload"])

            # Cold summary then warm summary.
            t0 = time.perf_counter()
            r = http.get(f"{base_url}/summary", headers=_hdr("tok-ops"))
            t_sum_cold = time.perf_counter() - t0
            assert r.status_code == 200
            assert r.json()["open_exposures"] == 54000
            assert t_sum_cold < 1.0, f"54k cold summary took {t_sum_cold:.3f}s"

            t0 = time.perf_counter()
            r = http.post(f"{base_url}/plans", headers=_hdr("tok-ops", "p-54k"), json={"day": 100, "slots": 50})
            t_plan = time.perf_counter() - t0
            assert r.status_code == 201
            assert t_plan < 1.0, f"54k plan took {t_plan:.3f}s"

            # 50 concurrent mixed requests (summary + exposures + releases).
            def send_op(i: int) -> tuple[int, float]:
                ts = time.perf_counter()
                if i % 3 == 0:
                    resp = http.get(f"{base_url}/summary", headers=_hdr("tok-ops"))
                elif i % 3 == 1:
                    resp = http.get(f"{base_url}/exposures?limit=100", headers=_hdr("tok-ops"))
                else:
                    resp = http.post(
                        f"{base_url}/releases",
                        headers=_hdr("tok-feed", f"conc54k-{i}"),
                        json={"package": "extra-pkg", "version": f"1.0.{i}", "day": 100},
                    )
                return resp.status_code, time.perf_counter() - ts

            with ThreadPoolExecutor(max_workers=50) as ex:
                mixed = list(ex.map(send_op, range(50)))
            max_lat = max(dt for _, dt in mixed)
            assert all(c in (200, 201) for c, _ in mixed), mixed
            assert max_lat < 1.0, f"54k 50-concurrent max latency took {max_lat:.3f}s"

            print(
                f"\n[SCALE-54K] import={t_import*1000:.1f}ms export={t_export*1000:.1f}ms "
                f"summary_cold={t_sum_cold*1000:.1f}ms plan={t_plan*1000:.1f}ms "
                f"conc50_max={max_lat*1000:.1f}ms"
            )
    finally:
        proc.kill()
        proc.wait(timeout=10)
