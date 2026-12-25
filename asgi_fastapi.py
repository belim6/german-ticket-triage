"""FastAPI app for Docker and cloud hosting: uvicorn asgi_fastapi:create_app --factory

All logic lives in triage/. Bodies are parsed there rather than by Pydantic models, because
FastAPI's default validation errors repeat the submitted text back to the caller.
"""

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse

from triage import __version__
from triage.api import DASHBOARD, MAX_BODY_BYTES, SECURITY_HEADERS, TRIAGE_REQUEST_SCHEMA, TriageService
from triage.config import Config

_KEY_PARAMETER = {"parameters": [
    {"name": "X-API-Key", "in": "header", "required": True, "schema": {"type": "string"}}]}


def create_app(service: TriageService | None = None) -> FastAPI:
    service = service or TriageService(Config.from_env())
    app = FastAPI(title="German Ticket Triage", version=__version__)

    async def respond(request: Request, body: bytes = b"") -> JSONResponse:
        # SQLite and optional model calls block, so they run outside the event loop.
        status, payload = await run_in_threadpool(
            service.handle, request.method, request.url.path, dict(request.query_params),
            request.headers.get("x-api-key"), body)
        return JSONResponse(payload, status_code=status, headers=SECURITY_HEADERS)

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def dashboard():
        return HTMLResponse(DASHBOARD.read_text(encoding="utf-8"), headers=SECURITY_HEADERS)

    @app.get("/health", summary="Liveness and settings")
    async def health(request: Request):
        return await respond(request)

    @app.post("/v1/triage", summary="Mask personal data, then route or escalate", openapi_extra={
        **_KEY_PARAMETER,
        "requestBody": {"required": True, "content": {"application/json": {"schema": TRIAGE_REQUEST_SCHEMA}}}})
    async def triage(request: Request):
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY_BYTES:
                return JSONResponse({"error": "Body too large"}, status_code=413, headers=SECURITY_HEADERS)
        return await respond(request, bytes(body))

    @app.get("/v1/kpis", summary="Totals from the audit log", openapi_extra=_KEY_PARAMETER)
    async def kpis(request: Request):
        return await respond(request)

    @app.get("/v1/audit", summary="Recent masked audit entries (?limit=50)", openapi_extra=_KEY_PARAMETER)
    async def audit(request: Request):
        return await respond(request)

    return app
