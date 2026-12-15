from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse

from knowgate.status.cf_access import CloudflareAccessVerifier, VerifiedAccessIdentity
from knowgate.status.service import StatusService

_TEMPLATE_PATH = Path(__file__).resolve().parent / "status_page.html"

_SECURITY_HEADERS = {
    "Cache-Control": "no-store, max-age=0",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'"
    ),
}


def register_status_routes(
    app: FastAPI,
    status_service: StatusService,
    *,
    verifier: CloudflareAccessVerifier | None,
    allow_demo_bypass: bool = False,
) -> None:
    """옵트인 /status HTML 대시보드 및 /status/api 엔드포인트를 등록한다."""

    def _authenticate(request: Request) -> VerifiedAccessIdentity:
        if verifier is None:
            if allow_demo_bypass:
                return VerifiedAccessIdentity(email="demo@local", subject="demo", issuer="demo")
            raise HTTPException(status_code=403, detail="Status page verifier is not configured")

        raw_jwt = request.headers.get("cf-access-jwt-assertion") or request.cookies.get("CF_Authorization")
        try:
            identity, _ = verifier.verify_token(raw_jwt)
            return identity
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail="Access key verification temporarily unavailable") from exc

    @app.get("/status", response_class=HTMLResponse)
    async def status_page(request: Request) -> HTMLResponse:
        await run_in_threadpool(_authenticate, request)
        html = _TEMPLATE_PATH.read_text(encoding="utf-8")
        return HTMLResponse(content=html, headers=_SECURITY_HEADERS)

    @app.get("/status/api")
    async def status_api(request: Request) -> JSONResponse:
        identity = await run_in_threadpool(_authenticate, request)
        raw_live = (request.query_params.get("live") or "false").strip().lower()
        live = raw_live in ("1", "true", "yes")
        data = await run_in_threadpool(status_service.collect, live=live)
        payload = {**data, "viewer": {"email": identity.email, "issuer": identity.issuer}}
        return JSONResponse(content=payload, headers=_SECURITY_HEADERS)
