"""Local browser review for curated evaluation cases and captured observations."""

from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
from html import escape
import hmac
from pathlib import Path
import secrets
import sqlite3
from string import Template
from typing import Annotated, Literal
from urllib.parse import quote

from fastapi import FastAPI, Form, HTTPException, Query
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field, HttpUrl
from starlette.middleware.trustedhost import TrustedHostMiddleware

from knowgate.eval.dataset import EvalCase


Verdict = Literal["pass", "fail", "needs_review"]
VERDICT_LABELS = {"pass": "통과", "fail": "실패", "needs_review": "판단 보류"}
ISSUE_LABELS = {
    "wrong_target": "대상 식별 오류",
    "missing_source": "필요한 출처 없음",
    "incorrect_citation": "잘못된 인용",
    "unsupported_answer": "근거 없는 답변",
    "client_rewrite": "클라이언트 재서술 오류",
    "other": "기타",
}


class Observation(BaseModel):
    id: str = Field(pattern=r"^[A-Za-z0-9_-]+$", max_length=80)
    label: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    evidence: str = ""
    baseline: Verdict | None = None


class ReviewCase(EvalCase):
    id: str = Field(pattern=r"^[A-Za-z0-9_-]+$", max_length=80)
    workspace_id: str = ""
    target_repository: str = ""
    target_url: HttpUrl | None = None
    expected_outcome: str = Field(min_length=1)
    observations: list[Observation] = Field(min_length=1)


def load_cases(path: Path) -> dict[str, ReviewCase]:
    cases: dict[str, ReviewCase] = {}
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        try:
            case = ReviewCase.model_validate_json(raw)
        except ValueError as exc:
            raise ValueError(f"{path.name}의 {line_number}행이 평가 사례 형식에 맞지 않습니다.") from exc
        if case.id in cases or len({item.id for item in case.observations}) != len(case.observations):
            raise ValueError(f"{path.name}의 {line_number}행에 중복 ID가 있습니다.")
        cases[case.id] = case
    if not cases:
        raise ValueError("평가할 사례가 없습니다.")
    return cases


def initialize_database(database: Path) -> None:
    database.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    database.touch(mode=0o600, exist_ok=True)
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS reviews (
                case_id TEXT NOT NULL,
                observation_id TEXT NOT NULL,
                verdict TEXT NOT NULL CHECK (verdict IN ('pass', 'fail', 'needs_review')),
                issue TEXT NOT NULL,
                note TEXT NOT NULL,
                saved_at TEXT NOT NULL,
                PRIMARY KEY (case_id, observation_id)
            )
        """)


def _options(labels: dict[str, str], current: str, placeholder: str) -> str:
    choices = [f'<option value="">{escape(placeholder)}</option>']
    for value, label in labels.items():
        selected = " selected" if value == current else ""
        choices.append(f'<option value="{value}"{selected}>{label}</option>')
    return "".join(choices)


def _observation_card(
    item: Observation, case_id: str, review: sqlite3.Row | None, csrf: str, saved: bool,
) -> str:
    prefix = item.id
    baseline = VERDICT_LABELS[item.baseline] if item.baseline else "미판정"
    status = VERDICT_LABELS[review["verdict"]] if review else "미평가"
    evidence = f'<p class="evidence">{escape(item.evidence)}</p>' if item.evidence else ""
    receipt = '<p class="saved" role="status">판정을 저장했습니다.</p>' if saved else ""
    return f'''
      <article class="observation" id="{prefix}">
        <header class="observation-header">
          <h3>{escape(item.label)}</h3>
          <span class="status">내 판정 · {status}</span>
        </header>
        <p class="baseline">기존 기준선 · {baseline}</p>
        <p class="summary">{escape(item.summary)}</p>
        {evidence}
        <form action="/cases/{case_id}/observations/{prefix}" method="post">
          <input type="hidden" name="csrf" value="{csrf}">
          <div class="fields">
            <div><label for="verdict-{prefix}">판정</label>
              <select id="verdict-{prefix}" name="verdict" required>
                {_options(VERDICT_LABELS, review["verdict"] if review else "", "판정 선택")}
              </select>
            </div>
            <div><label for="issue-{prefix}">사유</label>
              <select id="issue-{prefix}" name="issue">
                {_options(ISSUE_LABELS, review["issue"] if review else "", "사유 선택 (선택)")}
              </select>
            </div>
          </div>
          <label for="note-{prefix}">메모 <span class="optional">(선택)</span></label>
          <textarea id="note-{prefix}" name="note" maxlength="2000" rows="3">{escape(review["note"]) if review else ""}</textarea>
          <div class="actions">
            <button type="submit">판정 저장</button>
            {receipt}
          </div>
        </form>
      </article>'''


def create_review_app(cases_file: Path, database: Path) -> FastAPI:
    cases = load_cases(cases_file)
    initialize_database(database)
    csrf = secrets.token_urlsafe(32)
    template = Template(Path(__file__).with_name("review_page.html").read_text(encoding="utf-8"))
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "[::1]"])

    @app.middleware("http")
    async def private_page(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/", response_class=HTMLResponse)
    def show_case(
        case: Annotated[str | None, Query(max_length=80)] = None,
        saved: Annotated[str | None, Query(max_length=80)] = None,
    ) -> HTMLResponse:
        current = cases.get(case) if case is not None else next(iter(cases.values()))
        if current is None:
            raise HTTPException(404, "평가 사례를 찾을 수 없습니다.")
        with closing(sqlite3.connect(database)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM reviews WHERE case_id = ?", (current.id,))
            reviews = {row["observation_id"]: row for row in rows}
        cards = "".join(
            _observation_card(item, current.id, reviews.get(item.id), csrf, item.id == saved and item.id in reviews)
            for item in current.observations
        )
        nav = "".join(
            f'<a {"aria-current=page" if item.id == current.id else ""} href="/?case={quote(item.id)}">'
            f'<span>{item.id}</span><span>{escape(item.query)}</span></a>' for item in cases.values()
        )
        target = escape(current.target_repository)
        if current.target_url is not None:
            target = f'<a href="{escape(str(current.target_url), quote=True)}">{target}</a>'
        return HTMLResponse(template.substitute(
            navigation=nav,
            case_id=current.id,
            workspace=escape(current.workspace_id) or "미지정",
            query=escape(current.query),
            target=target or "미지정",
            expected=escape(current.expected_outcome),
            cards=cards,
        ))

    @app.post("/cases/{case_id}/observations/{observation_id}")
    def save_review(
        case_id: str,
        observation_id: str,
        verdict: Annotated[Verdict, Form()],
        csrf_token: Annotated[str, Form(alias="csrf", max_length=64)],
        issue: Annotated[str, Form(max_length=40)] = "",
        note: Annotated[str, Form(max_length=2000)] = "",
    ) -> RedirectResponse:
        if not hmac.compare_digest(csrf_token.encode(), csrf.encode()):
            raise HTTPException(403, "페이지를 새로고침하고 다시 시도하세요.")
        case = cases.get(case_id)
        if case is None or not any(item.id == observation_id for item in case.observations):
            raise HTTPException(404, "평가 대상을 찾을 수 없습니다.")
        if issue and issue not in ISSUE_LABELS:
            raise HTTPException(422, "지원하지 않는 평가 사유입니다.")
        with closing(sqlite3.connect(database)) as conn, conn:
            conn.execute("""
                INSERT INTO reviews (case_id, observation_id, verdict, issue, note, saved_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (case_id, observation_id) DO UPDATE SET
                    verdict = excluded.verdict, issue = excluded.issue, note = excluded.note,
                    saved_at = excluded.saved_at
            """, (case_id, observation_id, verdict, issue, note.strip(), datetime.now(timezone.utc).isoformat()))
        return RedirectResponse(f"/?case={case_id}&saved={observation_id}#{observation_id}", status_code=303)

    return app


def main() -> None:
    import uvicorn

    parser = argparse.ArgumentParser(description="Run the local KnowGate evaluation review page")
    parser.add_argument("--cases", type=Path, required=True, help="Private review case JSONL")
    parser.add_argument(
        "--database", type=Path,
        default=Path("~/.local/state/knowgate/evaluation/reviews.sqlite3").expanduser(),
        help="Local SQLite file for reviewer verdicts",
    )
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    app = create_review_app(args.cases.expanduser(), args.database.expanduser())
    uvicorn.run(app, host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
