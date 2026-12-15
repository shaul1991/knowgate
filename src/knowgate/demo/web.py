from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, Response

_DIR = Path(__file__).resolve().parent

_STRICT_HEADERS = {
    "Cache-Control": "no-store, max-age=0",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'"
    ),
}


def register_demo_routes(app: FastAPI) -> None:
    """로컬/데모 모드 전용 3화면 역할 전환 시연 콘솔(/demo)을 등록한다.

    server 모드나 token 모드에서는 절대 등록하지 않는다(404 fail-closed).
    """

    @app.get("/demo", response_class=HTMLResponse)
    def demo_page() -> HTMLResponse:
        return HTMLResponse(
            content=(_DIR / "demo.html").read_text(encoding="utf-8"),
            headers=_STRICT_HEADERS,
        )

    @app.get("/demo/app.css")
    def demo_css() -> Response:
        return Response(
            content=(_DIR / "demo.css").read_text(encoding="utf-8"),
            media_type="text/css; charset=utf-8",
            headers=_STRICT_HEADERS,
        )

    @app.get("/demo/app.js")
    def demo_js() -> Response:
        return Response(
            content=(_DIR / "demo.js").read_text(encoding="utf-8"),
            media_type="application/javascript; charset=utf-8",
            headers=_STRICT_HEADERS,
        )
