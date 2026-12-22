"""FastAPI HTTP transport for Exposure Stage 1.

All mutating endpoints read raw bytes directly instead of using Pydantic body
models so exact §4 check ordering (401 -> 403 -> 404 -> 422 -> idempotency ->
stale_time -> domain) and strict JSON validation are enforced without coercion.
"""

from __future__ import annotations

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from .config import resolve_db_path
from .db import Database
from .service import ExposureService
from .transfer import export_state_bytes, import_state, reset_state
from .validation import ApiError, canonical_json


def _json_resp(status_code: int, body_json: str) -> Response:
    return Response(content=body_json, status_code=status_code, media_type="application/json")


def _error_resp(status_code: int, code: str, message: str) -> Response:
    return _json_resp(status_code, canonical_json({"error": {"code": code, "message": message}}))


def create_app(db_path: str | None = None) -> FastAPI:
    app = FastAPI(
        title="Exposure Stage 1",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        redirect_slashes=False,
    )
    resolved_path = db_path if db_path is not None else resolve_db_path()
    db = Database(resolved_path)
    svc = ExposureService(db)
    app.state.db = db
    app.state.svc = svc

    @app.exception_handler(ApiError)
    async def api_error_handler(_request: Request, exc: ApiError) -> Response:
        return _json_resp(exc.status_code, canonical_json(exc.to_payload()))

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(_request: Request, exc: StarletteHTTPException) -> Response:
        if exc.status_code == 404:
            return _error_resp(404, "not_found", "Not found")
        if exc.status_code == 405:
            return _error_resp(405, "method_not_allowed", "Method not allowed")
        return _error_resp(exc.status_code, "http_error", str(exc.detail))

    @app.exception_handler(Exception)
    async def generic_error_handler(_request: Request, _exc: Exception) -> Response:
        return _error_resp(500, "internal_error", "Internal server error")

    # ── Health & Test harness endpoints (no auth) ─────────────────────────────
    @app.get("/health")
    def health() -> JSONResponse:
        db.ping()
        return JSONResponse(status_code=200, content={"status": "ok"})

    @app.post("/_test/reset")
    async def test_reset(request: Request) -> Response:
        raw = await request.body()
        await run_in_threadpool(reset_state, db, raw)
        return Response(status_code=204)

    @app.get("/_test/export")
    def test_export() -> Response:
        return Response(content=export_state_bytes(db), status_code=200, media_type="application/json")

    @app.post("/_test/import")
    async def test_import(request: Request) -> Response:
        raw = await request.body()
        await run_in_threadpool(import_state, db, raw)
        return Response(status_code=204)

    # ── Tokens ────────────────────────────────────────────────────────────────
    @app.post("/tokens")
    async def rotate_token(request: Request) -> Response:
        raw = await request.body()
        auth_headers = request.headers.getlist("authorization")
        idem_headers = request.headers.getlist("idempotency-key")
        status, body = await run_in_threadpool(
            svc.rotate_token, auth_headers, idem_headers, request.url.path, raw
        )
        return _json_resp(status, body)

    # ── Releases ──────────────────────────────────────────────────────────────
    @app.post("/releases")
    async def create_release(request: Request) -> Response:
        raw = await request.body()
        auth_headers = request.headers.getlist("authorization")
        idem_headers = request.headers.getlist("idempotency-key")
        status, body = await run_in_threadpool(
            svc.create_release, auth_headers, idem_headers, request.url.path, raw
        )
        return _json_resp(status, body)

    # ── Advisories ────────────────────────────────────────────────────────────
    @app.post("/advisories")
    async def create_advisory(request: Request) -> Response:
        raw = await request.body()
        auth_headers = request.headers.getlist("authorization")
        idem_headers = request.headers.getlist("idempotency-key")
        status, body = await run_in_threadpool(
            svc.create_advisory, auth_headers, idem_headers, request.url.path, raw
        )
        return _json_resp(status, body)

    @app.post("/advisories/{advisory_id}/exploited")
    async def mark_exploited(advisory_id: str, request: Request) -> Response:
        raw = await request.body()
        auth_headers = request.headers.getlist("authorization")
        idem_headers = request.headers.getlist("idempotency-key")
        status, body = await run_in_threadpool(
            svc.mark_exploited, advisory_id, auth_headers, idem_headers, request.url.path, raw
        )
        return _json_resp(status, body)

    @app.get("/advisories/{advisory_id}")
    def get_advisory(advisory_id: str, request: Request) -> Response:
        auth_headers = request.headers.getlist("authorization")
        status, body = svc.get_advisory(advisory_id, auth_headers)
        return _json_resp(status, body)

    # ── Deployments & Scans ───────────────────────────────────────────────────
    @app.post("/deployments/{deployment_id}/scans")
    async def record_scan(deployment_id: str, request: Request) -> Response:
        raw = await request.body()
        auth_headers = request.headers.getlist("authorization")
        idem_headers = request.headers.getlist("idempotency-key")
        status, body = await run_in_threadpool(
            svc.record_scan, deployment_id, auth_headers, idem_headers, request.url.path, raw
        )
        return _json_resp(status, body)

    @app.get("/deployments/{deployment_id}")
    def get_deployment(deployment_id: str, request: Request) -> Response:
        auth_headers = request.headers.getlist("authorization")
        status, body = svc.get_deployment(deployment_id, auth_headers)
        return _json_resp(status, body)

    @app.post("/deployments/{deployment_id}/changes")
    async def change_deployment(deployment_id: str, request: Request) -> Response:
        raw = await request.body()
        auth_headers = request.headers.getlist("authorization")
        idem_headers = request.headers.getlist("idempotency-key")
        status, body = await run_in_threadpool(
            svc.change_deployment, deployment_id, auth_headers, idem_headers, request.url.path, raw
        )
        return _json_resp(status, body)

    # ── Exposures, Plans, Summary ─────────────────────────────────────────────
    @app.get("/exposures")
    def list_exposures(request: Request) -> Response:
        auth_headers = request.headers.getlist("authorization")
        query_items = list(request.query_params.multi_items())
        status, body = svc.list_exposures(auth_headers, query_items)
        return _json_resp(status, body)

    @app.post("/plans")
    async def create_plan(request: Request) -> Response:
        raw = await request.body()
        auth_headers = request.headers.getlist("authorization")
        idem_headers = request.headers.getlist("idempotency-key")
        status, body = await run_in_threadpool(
            svc.create_plan, auth_headers, idem_headers, request.url.path, raw
        )
        return _json_resp(status, body)

    @app.get("/summary")
    def get_summary(request: Request) -> Response:
        auth_headers = request.headers.getlist("authorization")
        status, body = svc.get_summary(auth_headers)
        return _json_resp(status, body)

    return app


app = create_app()
